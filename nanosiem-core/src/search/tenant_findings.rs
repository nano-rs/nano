// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a caller limited to one tenant may do with nano's own findings in nPL
//! (NAN-6308).
//!
//! A finding carries the name of the rule that made it, and shared rules are not
//! the tenant's to see. Hiding the name in the answer is not enough: a query
//! could filter on it, group by it or copy it into another field first. So for
//! these callers a search
//!
//! * does not read findings at all, or
//! * is a plain `dataset=signals` / `dataset=risk` search that filters, groups
//!   and sorts only by the time, entity, severity and score fields below.
//!
//! Everyone else is not affected: see [`RuleReadScope::is_limited`].

use std::collections::HashSet;

use serde_json::Value;

use super::types::QueryWarningOutput;
use super::SearchError;
use crate::auth::{rule_tenant_scope_from_tags, HiddenRules, RuleReadScope, ScopeSet};
use crate::query::{Aggregation, Command, Comparator, Dataset, Query, SearchExpr};

/// Fields that do not tell one hidden rule from another.
const FINDING_FIELDS: &[&str] = &[
    "time", "timestamp", "_time", "event_time_ms", "time_bucket", "class_uid",
    "severity", "severity_id", "risk_score", "risk_level", "risk_level_id",
    "risk_entity", "entity", "entity_type",
    "actor.user.name", "user.name", "device.hostname", "device.ip", "src_endpoint.ip",
    "src_endpoint.hostname", "dst_endpoint.ip", "dst_endpoint.hostname",
];

/// The same for the rows of `dataset=risk`: one per entity.
const RISK_FIELDS: &[&str] = &[
    "score_24h", "score_7d", "raw_score_24h", "raw_score_7d", "findings_24h", "findings_7d",
    "last_finding_at", "last_severity",
];

/// Also shown on a finding of a hidden rule, but not for filters or groups.
const SHOWN_FIELDS: &[&str] = &[
    "id", "_id", "log_id", "event_id", "metadata.log_source", "source_type", "matched_log_id",
];

const RULE_REFUSAL: &str = "A rule that belongs to one tenant cannot read findings of other rules \
     (class_uid=2004, dataset=signals or dataset=risk). Use the events themselves in the rule.";

/// Where nano stores its own findings.
fn is_nano_source(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "detection_finding" | "detection_finding_ocsf" | "detection_findings" | "findings"
            | "nanosiem_detection" | "signal" | "signals"
    )
}

/// Whether the limits of this module apply to `scope`'s caller.
pub fn is_limited(scope: &ScopeSet) -> bool {
    RuleReadScope::for_caller(scope.watch_tenant()).is_limited()
}

/// `scope`, but without nano's findings when the caller is limited to one
/// tenant. For pages that show events next to findings.
pub fn without_findings(scope: &ScopeSet) -> ScopeSet {
    scope.clone().with_signals_denied(scope.signals_denied() || is_limited(scope))
}

/// Whether search field `name` may be used on findings by a limited caller.
pub fn is_open_field(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    FINDING_FIELDS.contains(&name.as_str()) || RISK_FIELDS.contains(&name.as_str())
}

fn refusal(what: &str) -> SearchError {
    SearchError::Forbidden(format!(
        "Your account is limited to one tenant, so you can filter, group and sort findings only by \
         time, entity, severity and risk score. This search also uses {what}."
    ))
}

/// How the answer of one search must be treated.
#[derive(Debug, Clone, PartialEq)]
pub enum Findings {
    /// The caller is not limited.
    AsStored,
    /// Rows of findings or of entity risk: see [`clean_row`].
    Rows,
    /// Groups and tables of open fields only.
    Columns,
    /// Not read. `true` when the search could have matched some.
    LeftOut(bool),
}

/// The scope a search runs with, and what its answer holds.
#[derive(Debug)]
pub struct Gate {
    pub scope: ScopeSet,
    pub findings: Findings,
}

impl Gate {
    /// Told to the caller when findings were left out.
    pub fn notice(&self) -> Option<QueryWarningOutput> {
        (self.findings == Findings::LeftOut(true)).then(|| QueryWarningOutput {
            severity: "info".to_string(),
            code: "FINDINGS_NOT_INCLUDED".to_string(),
            message: "Findings of detection rules are not included, because your account is \
                      limited to one tenant."
                .to_string(),
            suggestion: Some("Use dataset=signals to list your findings.".to_string()),
            impact: None,
        })
    }
}

/// Decide it for one search. `dataset` is the one the search runs on after its
/// `dataset=` prefix is read, `risk_view` is a bare `| risk`, and `query` is
/// `None` when it does not parse (the search then fails on its own).
pub fn gate(
    scope: &ScopeSet,
    dataset: Option<&str>,
    risk_view: bool,
    query: Option<&Query>,
) -> Result<Gate, SearchError> {
    if !is_limited(scope) {
        return Ok(Gate { scope: scope.clone(), findings: Findings::AsStored });
    }
    let dataset = Dataset::parse_optional(dataset).ok();
    let on_findings = risk_view || matches!(dataset, Some(Dataset::Signals | Dataset::Risk));
    // A caller without `detections:view` gets the usual answer to that.
    if on_findings && scope.signals_denied() {
        return Ok(Gate { scope: scope.clone(), findings: Findings::LeftOut(false) });
    }
    let Some(query) = query else {
        return Ok(Gate { scope: without_findings(scope), findings: Findings::LeftOut(false) });
    };
    if on_findings {
        let findings = match check(query)? {
            Some(_) => Findings::Columns,
            None => Findings::Rows,
        };
        return Ok(Gate { scope: scope.clone(), findings });
    }
    for dataset in [Dataset::Signals, Dataset::Risk] {
        if super::service::query_selects_dataset(query, dataset) {
            return Err(refusal("a subsearch on findings"));
        }
    }
    let could_match = dataset == Some(Dataset::Logs) && !leaves_out_findings(query);
    Ok(Gate {
        scope: without_findings(scope),
        findings: Findings::LeftOut(could_match && !scope.signals_denied()),
    })
}

/// The values of one field of a search, for the field list and autocomplete.
pub fn check_field_values(gate: &Gate, field: &str) -> Result<(), SearchError> {
    match gate.findings {
        Findings::Rows | Findings::Columns => check_field(field, None),
        _ => Ok(()),
    }
}

/// The columns after `query`, `None` while its rows are still whole findings.
fn check(query: &Query) -> Result<Option<HashSet<String>>, SearchError> {
    let (source, command) = match query {
        Query::Search(expr) => {
            check_expr(expr, None)?;
            return Ok(None);
        }
        Query::Piped { source, command } => (source, command),
    };
    let columns = check(source)?;
    let have = columns.as_ref();
    let open = |field: &str| check_field(field, have);
    let made = |names: Vec<String>| -> Option<HashSet<String>> {
        Some(names.iter().map(|name| name.trim().to_ascii_lowercase()).collect())
    };
    match command {
        Command::Where { condition } => {
            check_expr(condition, have)?;
            Ok(columns)
        }
        Command::Head { .. } | Command::Tail { .. } | Command::Reverse => Ok(columns),
        Command::Sort { fields, .. } => {
            fields.iter().try_for_each(|sort| open(&sort.field))?;
            Ok(columns)
        }
        Command::Dedup { fields, .. } => {
            fields.iter().try_for_each(|field| open(field))?;
            Ok(columns)
        }
        Command::Table { fields } => {
            fields.iter().try_for_each(|field| open(&field.name))?;
            let names = fields.iter().map(|f| f.alias.clone().unwrap_or_else(|| f.name.clone()));
            Ok(made(names.collect()))
        }
        Command::Fields { fields, keep: true } => {
            fields.iter().try_for_each(|field| open(field))?;
            Ok(made(fields.clone()))
        }
        Command::Stats { aggregations, group_by } | Command::Chart { aggregations, group_by } => {
            let mut names = group_by.clone().unwrap_or_default();
            names.iter().try_for_each(|field| open(field))?;
            names.extend(check_aggregations(aggregations, have)?);
            Ok(made(names))
        }
        Command::Timechart { aggregations, split_by, .. } => {
            split_by.iter().try_for_each(|field| open(field))?;
            let mut names = split_by.clone();
            names.extend(check_aggregations(aggregations, have)?);
            names.extend(["time_bucket", "timestamp", "time", "_time"].map(String::from));
            Ok(made(names))
        }
        Command::Top { field, by_fields, .. } | Command::Rare { field, by_fields, .. } => {
            open(field)?;
            by_fields.iter().try_for_each(|field| open(field))?;
            let mut names = by_fields.clone();
            names.extend([field.clone(), "count".to_string(), "percent".to_string()]);
            Ok(made(names))
        }
        _ => Err(refusal("a command that is not available on findings")),
    }
}

fn check_field(field: &str, columns: Option<&HashSet<String>>) -> Result<(), SearchError> {
    let known = match columns {
        Some(columns) => columns.contains(&field.trim().to_ascii_lowercase()),
        None => is_open_field(field),
    };
    if known { Ok(()) } else { Err(refusal(&format!("the field '{field}'"))) }
}

fn check_aggregations(
    aggregations: &[Aggregation],
    columns: Option<&HashSet<String>>,
) -> Result<Vec<String>, SearchError> {
    for aggregation in aggregations {
        if aggregation.condition.is_some() || aggregation.field_expr.is_some() {
            return Err(refusal("a calculation"));
        }
        if let Some(field) = aggregation.field.as_deref().filter(|field| *field != "*") {
            check_field(field, columns)?;
        }
    }
    let mut named = aggregations.to_vec();
    Aggregation::disambiguate_default_aliases(&mut named);
    Ok(named.iter().map(Aggregation::output_alias).collect())
}

fn check_expr(expr: &SearchExpr, columns: Option<&HashSet<String>>) -> Result<(), SearchError> {
    match expr {
        SearchExpr::Keyword(word) if matches!(word.trim(), "" | "*") => Ok(()),
        SearchExpr::Keyword(_) => Err(refusal("a search word")),
        SearchExpr::FieldFilter { field, .. } | SearchExpr::InList { field, .. } => {
            check_field(field, columns)
        }
        SearchExpr::And(left, right) | SearchExpr::Or(left, right) => {
            check_expr(left, columns)?;
            check_expr(right, columns)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => check_expr(inner, columns),
        SearchExpr::LiteralComparison { .. } => Ok(()),
        SearchExpr::InSubsearch { .. } => Err(refusal("a subsearch")),
        SearchExpr::IocMatch { .. } => Err(refusal("an indicator match")),
        SearchExpr::FunctionFilter { .. }
        | SearchExpr::FieldFunctionFilter { .. }
        | SearchExpr::BooleanFunction(_)
        | SearchExpr::EvalPredicate(_) => Err(refusal("a function")),
    }
}

/// The search part of a query, without its commands.
fn base(query: &Query) -> &SearchExpr {
    match query {
        Query::Search(expr) => expr,
        Query::Piped { source, .. } => base(source),
    }
}

/// `field`, `=` or `IN`, and the values it may have.
fn equals(expr: &SearchExpr) -> Option<(String, Vec<String>)> {
    match expr {
        SearchExpr::FieldFilter { field, op: Comparator::Eq, value } => {
            Some((field.to_ascii_lowercase(), vec![value.to_string()]))
        }
        SearchExpr::InList { field, values, negated: false } => {
            Some((field.to_ascii_lowercase(), values.iter().map(ToString::to_string).collect()))
        }
        _ => None,
    }
}

fn is_source_field(field: &str) -> bool {
    matches!(field, "metadata.log_source" | "source_type" | "log_source")
}

/// Whether only events of other products can match.
fn other_source(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(left, right) => other_source(left) || other_source(right),
        SearchExpr::Or(left, right) => other_source(left) && other_source(right),
        SearchExpr::Group(inner) => other_source(inner),
        _ => equals(expr).is_some_and(|(field, values)| {
            is_source_field(&field)
                && values.iter().all(|value| !is_nano_source(value) && !value.contains('*'))
        }),
    }
}

/// Whether the search part cannot match a finding of nano.
fn leaves_out_findings(query: &Query) -> bool {
    fn other_class(expr: &SearchExpr) -> bool {
        match expr {
            SearchExpr::And(left, right) => other_class(left) || other_class(right),
            SearchExpr::Or(left, right) => other_class(left) && other_class(right),
            SearchExpr::Group(inner) => other_class(inner),
            _ => equals(expr).is_some_and(|(field, values)| {
                field == "class_uid" && values.iter().all(|value| value != "2004")
            }),
        }
    }
    other_class(base(query)) || other_source(base(query))
}

/// Whether a filter asks for nano's findings by class or by source.
fn names_findings(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(left, right) => {
            !other_source(expr) && (names_findings(left) || names_findings(right))
        }
        SearchExpr::Or(left, right) => names_findings(left) || names_findings(right),
        SearchExpr::Group(inner) => names_findings(inner),
        SearchExpr::InSubsearch { subsearch, .. } => query_names_findings(subsearch),
        _ => equals(expr).is_some_and(|(field, values)| {
            values.iter().any(|value| match field.as_str() {
                "class_uid" => value == "2004",
                "type_uid" => value.starts_with("2004"),
                "class_name" => value.eq_ignore_ascii_case("detection finding"),
                field => is_source_field(field) && is_nano_source(value),
            })
        }),
    }
}

fn query_names_findings(query: &Query) -> bool {
    match query {
        Query::Search(expr) => names_findings(expr),
        Query::Piped { source, command } => {
            query_names_findings(source)
                || match command {
                    Command::Where { condition } => names_findings(condition),
                    Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                        query_names_findings(subsearch)
                    }
                    Command::Sequence { conditions, .. } => conditions.iter().any(names_findings),
                    Command::Funnel { steps, .. } => steps.iter().any(|(_, expr)| names_findings(expr)),
                    _ => false,
                }
        }
    }
}

/// Whether a rule with these tags belongs to one tenant of a shared install.
/// Its runs must not load findings.
pub fn is_tenant_rule(tags: &[String]) -> bool {
    rule_tenant_scope_from_tags(tags)
        .is_some_and(|tenant| RuleReadScope::for_caller(Some(&tenant)).is_limited())
}

/// The scope a rule runs with: everything, but no findings for a rule of one
/// tenant.
pub fn rule_run_scope(tags: &[String]) -> ScopeSet {
    ScopeSet::unrestricted().with_signals_denied(is_tenant_rule(tags))
}

/// Why this rule may not be saved or run, if it belongs to one tenant and asks
/// for findings.
pub fn refuse_tenant_rule(tags: &[String], dataset: Option<&str>, query: &str) -> Option<&'static str> {
    (is_tenant_rule(tags) && reads_findings(dataset, query)).then_some(RULE_REFUSAL)
}

/// The scope to try out a rule query with, for `scope`'s caller.
pub fn rule_test_scope(
    scope: &ScopeSet,
    dataset: Option<&str>,
    query: &str,
) -> Result<ScopeSet, SearchError> {
    if is_limited(scope) && reads_findings(dataset, query) {
        return Err(SearchError::Forbidden(RULE_REFUSAL.to_string()));
    }
    Ok(without_findings(scope))
}

fn reads_findings(dataset: Option<&str>, query: &str) -> bool {
    let (query, dataset) = super::query_processing::resolve_dataset_selector(query, dataset)
        .unwrap_or_else(|_| (query.to_string(), dataset.map(str::to_string)));
    if matches!(
        Dataset::parse_optional(dataset.as_deref()),
        Ok(Dataset::Signals | Dataset::Risk)
    ) {
        return true;
    }
    // A bare `| risk` reads entity risk. It is not part of the parsed language.
    let bare_risk = query.split('|').skip(1).any(|stage| stage.trim().eq_ignore_ascii_case("risk"));
    bare_risk
        || crate::query::parse_query(&query).is_ok_and(|parsed| {
            query_names_findings(&parsed)
                || [Dataset::Signals, Dataset::Risk]
                    .into_iter()
                    .any(|dataset| super::service::query_selects_dataset(&parsed, dataset))
        })
}

fn text_at<'a>(row: &'a Value, path: &str) -> Option<&'a str> {
    row.get(path)
        .or_else(|| row.pointer(&format!("/{}", path.replace('.', "/"))))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

/// Where a finding names its rule.
const RULE_IDS: [&str; 3] = ["finding_info.analytic.uid", "unmapped.rule_id", "rule_id"];

/// Whether `row` is a finding nano wrote. When in doubt it is.
pub fn is_nano_finding(row: &Value) -> bool {
    let finding = match row.get("class_uid") {
        Some(Value::String(class)) => class.trim() == "2004",
        Some(class) => class.as_f64() == Some(2004.0),
        None => row.get("finding_info").is_some() || RULE_IDS.iter().any(|id| text_at(row, id).is_some()),
    };
    finding
        && (text_at(row, "metadata.log_source").is_none_or(is_nano_source)
            || text_at(row, "source_type").is_some_and(is_nano_source))
}

/// Keep only what a limited caller may see of any finding.
pub fn keep_open_fields(row: &mut Value) {
    fn keep(value: &mut Value, path: &str) -> bool {
        if is_open_field(path) || SHOWN_FIELDS.contains(&path) {
            return true;
        }
        match value {
            Value::Object(map) => {
                map.retain(|name, value| keep(value, &format!("{path}.{name}")));
                !map.is_empty()
            }
            _ => false,
        }
    }
    if let Value::Object(map) = row {
        map.retain(|name, value| keep(value, name));
    }
}

/// Clean one row of [`Findings::Rows`], or one event read by its id.
pub fn clean_row(row: &mut Value, hidden: &HiddenRules) {
    if row.get("last_rule_name").is_some() {
        hidden.hide_name_at(row, "last_rule_name");
    }
    if !is_nano_finding(row) {
        return;
    }
    let own = {
        let mut ids = RULE_IDS.iter().filter_map(|path| text_at(row, path)).peekable();
        ids.peek().is_some() && ids.all(|id| !hidden.hides(id, id))
    };
    if own {
        hidden.replace_names(row);
    } else {
        keep_open_fields(row);
        if let Value::Object(map) = row {
            for name in ["rule_name", "finding_info.title", "message"] {
                map.insert(name.to_string(), crate::auth::PLATFORM_RULE_LABEL.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::parse_query;
    use serde_json::json;

    fn caller(tenant: Option<&str>) -> ScopeSet {
        ScopeSet::unrestricted().with_watch_tenant(tenant.map(str::to_string))
    }

    fn ask(dataset: &str, query: &str) -> Result<Gate, SearchError> {
        let query = parse_query(query).unwrap_or_else(|error| panic!("{query}: {error:?}"));
        gate(&caller(Some("acme")), Some(dataset), false, Some(&query))
    }

    #[test]
    fn findings_can_be_grouped_and_sorted_by_open_fields() {
        for (query, findings) in [
            ("*", Findings::Rows),
            ("severity=\"high\" risk_score>50 | sort -risk_score | head 5", Findings::Rows),
            ("* | where NOT device.hostname=\"h1\" | dedup risk_entity", Findings::Rows),
            ("* | stats count by severity | where count > 2 | sort -count", Findings::Columns),
            ("* | stats max(risk_score) as worst, dc(risk_entity) by severity | sort -worst", Findings::Columns),
            ("* | timechart span=1h count by severity", Findings::Columns),
            ("* | top risk_entity", Findings::Columns),
            ("* | table timestamp, severity, risk_score", Findings::Columns),
        ] {
            let gate = ask("signals", query).unwrap_or_else(|error| panic!("{query}: {error}"));
            assert_eq!(gate.findings, findings, "{query}");
            assert!(!gate.scope.signals_denied(), "{query}");
        }
        let risk = ask("risk", "score_24h>50 | sort -score_24h | head 10").unwrap();
        assert_eq!(risk.findings, Findings::Rows);
    }

    /// Leaks 1 to 5 of the review: each of these answers "which rule was it".
    #[test]
    fn nothing_that_tells_rules_apart_can_be_used() {
        for query in [
            "* | eval x=substr(finding_info.title, 1, 3) | stats count by x",
            "* | eval x=md5(rule_name)",
            "* | rename finding_info.title as t",
            "* | table finding_info.title as t",
            "* | stats count by finding_info.title",
            "* | stats count by rule_id",
            "* | stats dc(finding_info.analytic.uid) by risk_entity",
            "* | stats values(message)",
            "* | sort finding_info.title",
            "* | dedup dedup_hash",
            "* | where finding_info.title=\"Shared DCSync\"",
            "* | where like(message, \"%DCSync%\")",
            "* | top metadata.correlation_uid",
            "* | timechart span=1h count by attacks.technique.uid",
            "* | rex field=message \"(?<x>.*)\"",
            "* | fields - severity",
            "* | stats count by severity | eval x=1",
            "finding_info.title=/Shared.*/",
            "attacks.technique.uid=\"T1003\"",
            "severity=\"high\" OR unmapped.rule_name=\"x\"",
            "DCSync",
            "* | join risk_entity [search *]",
            "* | append [search *]",
        ] {
            let error = ask("signals", query).err().unwrap_or_else(|| panic!("allowed: {query}"));
            assert!(matches!(&error, SearchError::Forbidden(text) if text.contains("one tenant")), "{query}");
        }
        for query in ["last_rule_name=\"x\"", "* | sort -distinct_rules_24h", "* | stats count by last_rule_name"] {
            assert!(ask("risk", query).is_err(), "{query}");
        }
    }

    #[test]
    fn other_searches_leave_findings_out_and_say_so() {
        for (query, told) in [
            ("*", true),
            ("DCSync", true),
            ("class_uid=2004", true),
            ("class_uid=2004 OR class_uid=1007", true),
            ("class_uid=1007 process.name=\"a\" | stats count by process.name", false),
            ("class_uid IN (3002, 3003)", false),
            ("metadata.log_source=\"aws_guardduty\"", false),
            ("metadata.log_source=\"signals\"", true),
        ] {
            let gate = ask("logs", query).unwrap();
            assert!(gate.scope.signals_denied(), "{query}");
            assert_eq!(gate.notice().is_some(), told, "{query}");
        }
        for query in ["* | join device.hostname [dataset=signals search *]", "user.name IN [dataset=risk search * | table entity]"] {
            assert!(matches!(ask("logs", query), Err(SearchError::Forbidden(_))), "{query}");
        }
        // A query that does not parse must not run with findings either.
        assert!(gate(&caller(Some("acme")), None, false, None).unwrap().scope.signals_denied());
    }

    #[test]
    fn only_callers_of_one_tenant_are_limited() {
        let query = parse_query("* | stats count by finding_info.title").unwrap();
        for dataset in [None, Some("signals"), Some("risk")] {
            let gate = gate(&caller(None), dataset, false, Some(&query)).unwrap();
            assert_eq!((gate.findings, gate.scope), (Findings::AsStored, caller(None)));
        }
        assert_eq!(without_findings(&caller(None)), caller(None));
        // Without `detections:view` the usual refusal applies, not this one.
        let no_view = caller(Some("acme")).with_signals_denied(true);
        assert!(gate(&no_view, Some("signals"), false, Some(&query)).is_ok());
        // `| risk` counts as findings too.
        assert!(gate(&caller(Some("acme")), None, true, Some(&query)).is_err());
    }

    #[test]
    fn rules_of_one_tenant_cannot_ask_for_findings() {
        let own = vec!["tenant:acme".to_string()];
        for (dataset, query, refused) in [
            (None, "class_uid=2004 finding_info.title=\"x\"", true),
            (None, "class_uid=1007 OR class_uid=2004", true),
            (None, "class_uid IN (1007, 2004)", true),
            (None, "* | where class_uid=2004", true),
            (None, "metadata.log_source=\"signals\"", true),
            (Some("risk"), "score_24h>100", true),
            (None, "dataset=risk score_24h>100", true),
            (None, "* | risk", true),
            (None, "class_uid=1007 | join device.hostname [class_uid=2004]", true),
            (None, "class_uid=1007 | join device.hostname [dataset=signals search *]", true),
            // Findings of other products are the tenant's own events.
            (None, "metadata.log_source=\"aws_guardduty\" class_uid=2004", false),
            (None, "class_uid=3002 status_id=2 | stats count by user.name", false),
            (None, "class_uid=1007 | risk score=20 entity=device.hostname", false),
            // Runs, but its run does not load findings.
            (None, "finding_info.title=\"x\"", false),
        ] {
            assert_eq!(refuse_tenant_rule(&own, dataset, query).is_some(), refused, "{query}");
            assert_eq!(refuse_tenant_rule(&["mitre".into()], dataset, query), None, "{query}");
            let test = rule_test_scope(&caller(Some("acme")), dataset, query);
            assert_eq!(test.is_err(), refused, "{query}");
            assert_eq!(rule_test_scope(&caller(None), dataset, query).unwrap(), caller(None));
        }
        assert!(rule_run_scope(&own).signals_denied());
        assert!(!rule_run_scope(&["mitre".into()]).signals_denied());
    }

    #[test]
    fn a_hidden_finding_keeps_only_open_fields() {
        let hidden = HiddenRules::default();
        let mut row = json!({
            "class_uid": 2004, "severity": "high", "risk_score": 70, "risk_entity": "h1",
            "metadata": { "log_source": "signals", "correlation_uid": "c1" },
            "finding_info": { "title": "Old Name", "analytic": { "uid": uuid::Uuid::from_u128(9) } },
            "device.hostname": "h1", "message": "Old Name matched", "dedup_hash": "d1",
            "attacks": [{ "technique": { "uid": "T1003" } }], "risk_details": "Old Name +70",
        });
        clean_row(&mut row, &hidden);
        assert_eq!(row, json!({
            "class_uid": 2004, "severity": "high", "risk_score": 70, "risk_entity": "h1",
            "metadata": { "log_source": "signals" }, "device.hostname": "h1",
            "rule_name": "Platform rule", "finding_info.title": "Platform rule", "message": "Platform rule",
        }));
        // Another product's finding, and an ordinary event.
        for event in [
            json!({ "class_uid": 2004, "metadata.log_source": "aws_guardduty", "message": "m" }),
            json!({ "class_uid": 1007, "message": "m" }),
        ] {
            let mut same = event.clone();
            clean_row(&mut same, &hidden);
            assert_eq!(same, event);
        }
        let mut risk = json!({ "entity": "h1", "score_24h": 9, "last_rule_name": "Old Name" });
        clean_row(&mut risk, &hidden);
        assert_eq!(risk["last_rule_name"], "Platform rule");
    }

    #[test]
    fn the_callers_own_finding_stays_but_other_names_in_it_do_not() {
        let own = uuid::Uuid::from_u128(1);
        let hidden = HiddenRules::from_rules([
            (own, "Acme VPN logon".to_string(), true),
            (uuid::Uuid::from_u128(2), "Shared DCSync".to_string(), false),
        ]);
        let mut row = json!({
            "class_uid": 2004.0, "rule_id": own, "finding_info.title": "Acme VPN logon",
            "attacks": ["T1078"], "message": "follows Shared DCSync",
        });
        clean_row(&mut row, &hidden);
        assert_eq!(row, json!({
            "class_uid": 2004.0, "rule_id": own, "finding_info.title": "Acme VPN logon",
            "attacks": ["T1078"], "message": "follows Platform rule",
        }));
    }
}
