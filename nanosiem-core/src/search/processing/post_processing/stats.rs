// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stats, top/rare, and timechart aggregation post-processing
//!
//! This module provides aggregation functions applied after SQL query execution:
//! - Stats aggregation with group-by support
//! - Top/rare value analysis
//! - Timechart time-bucketed aggregation

use chrono::{DateTime, Timelike, Utc};

use crate::query::{AggFunc, Aggregation};
use crate::search::evaluator::helpers::parse_datetime_flexible;
use crate::search::SearchError;

use super::helpers::{json_value_to_raw_string, resolve_nested_value};

// ============================================================================
// Stats Aggregation
// ============================================================================

/// Prevalence fields to auto-preserve through stats aggregation.
/// These fields are added by prevalence enrichment and should be preserved
/// with sensible aggregation functions so they're available for post-stats filtering.
const PREVALENCE_FIELDS_TO_PRESERVE: &[(&str, AggFunc)] = &[
    ("host_count", AggFunc::Min), // Catches the rarest (most suspicious)
    ("is_rare", AggFunc::Max),    // If ANY was rare, flag it
    ("prevalence_score", AggFunc::Max), // Highest rarity score
    ("prevalence_first_seen", AggFunc::Min), // Earliest observation
    ("prevalence_last_seen", AggFunc::Max), // Most recent observation
    ("total_occurrences", AggFunc::Sum), // Total activity count
];

/// Default cap on post-processing group count to prevent OOM from high-cardinality GROUP BY
#[allow(dead_code)]
const DEFAULT_MAX_POST_PROCESSING_GROUPS: usize = 1_000_000;
/// Default maximum items per group for `values()` and `list()` (matches `SearchQueryLimitsConfig`).
pub const DEFAULT_MAX_GROUP_ARRAY_SIZE: usize = 100;
/// Maximum byte length of a single `values()` / `list()` cell (`16 KiB`).
pub const MAX_VALUES_LIST_CELL_BYTES: usize = 16 * 1024;
/// Maximum cumulative byte budget for `values()` / `list()` outputs across a single stage (`64 MiB`).
pub const MAX_VALUES_LIST_STAGE_BYTES: usize = 64 * 1024 * 1024;

#[inline]
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Apply stats aggregation with a configurable group limit and default array cap (`100`).
#[allow(dead_code)]
pub fn apply_stats_post_processing_with_limit(
    results: &[serde_json::Value],
    aggregations: &[Aggregation],
    group_by: Option<&Vec<String>>,
    max_groups: usize,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    apply_stats_post_processing_with_limits(
        results,
        aggregations,
        group_by,
        max_groups,
        DEFAULT_MAX_GROUP_ARRAY_SIZE,
    )
}

/// Apply stats aggregation with configurable group and `values()`/`list()` array limits plus
/// `16 KiB`/cell and `64 MiB`/stage byte caps.
pub fn apply_stats_post_processing_with_limits(
    results: &[serde_json::Value],
    aggregations: &[Aggregation],
    group_by: Option<&Vec<String>>,
    max_groups: usize,
    max_group_array_size: usize,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    apply_stats_post_processing_with_budgets(
        results,
        aggregations,
        group_by,
        max_groups,
        max_group_array_size,
        MAX_VALUES_LIST_CELL_BYTES,
        MAX_VALUES_LIST_STAGE_BYTES,
    )
}

fn apply_stats_post_processing_with_budgets(
    results: &[serde_json::Value],
    aggregations: &[Aggregation],
    group_by: Option<&Vec<String>>,
    max_groups: usize,
    max_group_array_size: usize,
    max_cell_bytes: usize,
    max_stage_bytes: usize,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    use std::collections::HashMap;
    use std::collections::HashSet;

    let max_groups = max_groups.max(1);
    let max_group_array_size = max_group_array_size.max(1);

    // Check which prevalence fields exist in the input data
    let prevalence_fields_present: HashSet<&str> = if let Some(first_row) = results.first() {
        if let Some(obj) = first_row.as_object() {
            PREVALENCE_FIELDS_TO_PRESERVE
                .iter()
                .filter(|(field, _)| obj.contains_key(*field))
                .map(|(field, _)| *field)
                .collect()
        } else {
            HashSet::new()
        }
    } else {
        HashSet::new()
    };

    // Check which fields are already being aggregated or in group_by
    let existing_output_fields: HashSet<String> = {
        let mut fields = HashSet::new();
        // Add explicit aggregation output fields
        for agg in aggregations {
            // NAN-4933: the SQL generator's column name (`count`, `avg`, …),
            // not `Count` / the field name, so a Nano-side stats (after a
            // lookup or prevalence) names its columns like the SQL path.
            fields.insert(agg.output_alias());
        }
        // Add group_by fields
        if let Some(gb) = group_by {
            for field in gb {
                fields.insert(field.clone());
            }
        }
        fields
    };

    // Build list of prevalence aggregations to auto-add
    let auto_prevalence_aggs: Vec<Aggregation> = PREVALENCE_FIELDS_TO_PRESERVE
        .iter()
        .filter(|(field, _)| {
            prevalence_fields_present.contains(*field) && !existing_output_fields.contains(*field)
        })
        .map(|(field, func)| Aggregation {
            func: func.clone(),
            field: Some(field.to_string()),
            alias: Some(field.to_string()),
            condition: None,
            field_expr: None,
        })
        .collect();

    if !auto_prevalence_aggs.is_empty() {
        tracing::debug!(
            "Auto-preserving {} prevalence fields through stats: {:?}",
            auto_prevalence_aggs.len(),
            auto_prevalence_aggs
                .iter()
                .map(|a| a.alias.as_ref().unwrap())
                .collect::<Vec<_>>()
        );
    }

    // Group results - store both the key string and original values for each field
    let mut groups: HashMap<String, (Vec<serde_json::Value>, Vec<&serde_json::Value>)> =
        HashMap::new();

    let mut groups_capped = false;
    for row in results {
        let (key, field_values) = match group_by {
            Some(fields) => {
                let values: Vec<serde_json::Value> = fields
                    .iter()
                    .map(|f| {
                        resolve_nested_value(row, f)
                            .map(|v| v.into_owned())
                            .unwrap_or(serde_json::Value::Null)
                    })
                    .collect();
                let key = values
                    .iter()
                    .map(|v| json_value_to_raw_string(v))
                    .collect::<Vec<_>>()
                    .join("|");
                (key, values)
            }
            None => (String::new(), vec![]),
        };
        // Cap the number of groups to prevent OOM from high-cardinality GROUP BY
        if !groups.contains_key(&key) && groups.len() >= max_groups {
            groups_capped = true;
            continue;
        }
        groups
            .entry(key)
            .or_insert_with(|| (field_values, Vec::new()))
            .1
            .push(row);
    }
    if groups_capped {
        tracing::warn!(
            "Post-processing stats: group count capped at {} (some groups dropped)",
            max_groups
        );
    }

    // Compute aggregations for each group
    let mut stage_bytes_remaining = max_stage_bytes;
    let mut output = Vec::with_capacity(groups.len());
    for (_key, (field_values, rows)) in groups {
        let mut result_obj = serde_json::Map::new();

        // Add group by fields - preserve original types
        if let Some(fields) = group_by {
            for (i, field) in fields.iter().enumerate() {
                if let Some(val) = field_values.get(i) {
                    result_obj.insert(field.clone(), val.clone());
                }
            }
        }

        // Compute each explicit aggregation
        for agg in aggregations {
            let agg_value = compute_aggregation_with_budgets(
                &rows,
                agg,
                max_group_array_size,
                max_cell_bytes,
                &mut stage_bytes_remaining,
                max_stage_bytes,
            )?;
            result_obj.insert(agg.output_alias(), agg_value);
        }

        // Compute auto-added prevalence aggregations
        for agg in &auto_prevalence_aggs {
            let agg_value = compute_aggregation_with_budgets(
                &rows,
                agg,
                max_group_array_size,
                max_cell_bytes,
                &mut stage_bytes_remaining,
                max_stage_bytes,
            )?;
            if let Some(output_name) = &agg.alias {
                result_obj.insert(output_name.clone(), agg_value);
            }
        }

        output.push(serde_json::Value::Object(result_obj));
    }

    Ok((output, groups_capped))
}

/// Compute a single aggregation over a set of rows
///
/// # Arguments
/// * `rows` - The rows to aggregate
/// * `agg` - The aggregation to compute
///
/// # Returns
/// * `serde_json::Value` - The aggregated value
#[allow(dead_code)]
pub fn compute_aggregation(rows: &[&serde_json::Value], agg: &Aggregation) -> serde_json::Value {
    let mut stage_remaining = MAX_VALUES_LIST_STAGE_BYTES;
    compute_aggregation_with_budgets(
        rows,
        agg,
        DEFAULT_MAX_GROUP_ARRAY_SIZE,
        MAX_VALUES_LIST_CELL_BYTES,
        &mut stage_remaining,
        MAX_VALUES_LIST_STAGE_BYTES,
    )
    .unwrap_or(serde_json::Value::Null)
}

fn compute_aggregation_with_budgets(
    rows: &[&serde_json::Value],
    agg: &Aggregation,
    max_group_array_size: usize,
    max_cell_bytes: usize,
    stage_bytes_remaining: &mut usize,
    max_stage_bytes: usize,
) -> Result<serde_json::Value, SearchError> {
    let max_group_array_size = max_group_array_size.max(1);
    // NAN-2361: honour CONDITIONAL aggregation (`func(eval(<predicate>))`).
    //
    // The parser builds these as `Aggregation.condition` and the ClickHouse
    // generator compiles them to `countIf`/`sumIf`/`avgIf` — but this
    // post-processing path ignored `condition` entirely, so `count(eval(x))`
    // returned `rows.len()`: the TOTAL row count, whatever the predicate said.
    // Measured live on 2,345 proxy events, `count(eval(query.hostname=<value>))`
    // returned 2,345 for a column that is NULL on every one of those rows,
    // while the same predicate in a `| where` correctly returned 0.
    //
    // Every branch below reads `agg.field`; none consulted `condition`. Rather
    // than special-case `Count`, restrict the row set ONCE up front so all
    // aggregates (sum/avg/min/max/dc/…) become conditional together and no
    // future variant can silently miss it.
    //
    // Truthiness matches the `where` seam (`condition.rs`): a row counts only
    // when the predicate evaluates to boolean true. A row whose fields are
    // missing evaluates to `None` and is EXCLUDED — the same "not proven true"
    // rule the filter path uses, so the two never disagree.
    let filtered: Vec<&serde_json::Value>;
    let rows = match &agg.condition {
        // Only the functions the SQL generator will actually compile
        // conditionally. `aggregation.rs` returns `UnsupportedOperation` for
        // every other `AggFunc` with a condition; honouring it here too would
        // make `min(eval(...))` succeed on this path and error on the compiled
        // one — the same nPL answering two different ways depending on which
        // lane ran it. Ignoring the predicate is the safe divergence (an
        // over-broad aggregate) versus inventing a result the other lane
        // refuses to produce.
        Some(_)
            if !matches!(
                agg.func,
                AggFunc::Count | AggFunc::Sum | AggFunc::Avg
            ) =>
        {
            rows
        }
        None => rows,
        Some(condition) => {
            filtered = rows
                .iter()
                .copied()
                .filter(|row| {
                    row.as_object().is_some_and(|object| {
                        crate::search::processing::post_processing::eval::
                            evaluate_eval_expression(condition, object)
                            .and_then(|value| value.as_bool())
                            .unwrap_or(false)
                    })
                })
                .collect();
            &filtered
        }
    };
    let value = match &agg.func {
        AggFunc::Count => serde_json::Value::Number(serde_json::Number::from(rows.len())),
        // NAN-2361: a CONDITIONAL aggregate with no field aggregates the
        // constant 1 per matching row, exactly as the ClickHouse generator
        // emits (`sumIf(1, cond)` / `avgIf(1, cond)`). `rows` is already
        // restricted to matches above. Without this, sum returned 0 and avg
        // returned null here while ClickHouse returned a count and 1.0 — the
        // same query answering differently per backend, silently.
        AggFunc::Sum if agg.condition.is_some() && agg.field.is_none() => {
            serde_json::json!(rows.len() as f64)
        }
        AggFunc::Avg if agg.condition.is_some() && agg.field.is_none() => {
            if rows.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(1.0)
            }
        }
        AggFunc::Sum => {
            let sum: f64 = rows
                .iter()
                .filter_map(|r| agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)))
                .flat_map(|v| match v.into_owned() {
                    serde_json::Value::Array(items) => items,
                    other => vec![other],
                })
                .filter_map(|v| super::eval::eval_value_as_f64(&v))
                .sum();
            serde_json::json!(sum)
        }
        AggFunc::Avg => {
            let values: Vec<f64> = rows
                .iter()
                .filter_map(|r| agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)))
                .flat_map(|v| match v.into_owned() {
                    serde_json::Value::Array(items) => items,
                    other => vec![other],
                })
                .filter_map(|v| super::eval::eval_value_as_f64(&v))
                .collect();
            if values.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::json!(values.iter().sum::<f64>() / values.len() as f64)
            }
        }
        AggFunc::Min => rows
            .iter()
            .filter_map(|r| agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)))
            .flat_map(|v| match v.into_owned() {
                serde_json::Value::Array(items) => items,
                other => vec![other],
            })
            .filter_map(|v| super::eval::eval_value_as_f64(&v))
            .min_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        AggFunc::Max => rows
            .iter()
            .filter_map(|r| agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)))
            .flat_map(|v| match v.into_owned() {
                serde_json::Value::Array(items) => items,
                other => vec![other],
            })
            .filter_map(|v| super::eval::eval_value_as_f64(&v))
            .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::Value::Null),
        // estdc() is approximate at the SQL layer only; client-side
        // post-processing over already-fetched rows counts exactly.
        // NAN-5339: a missing value (absent key, JSON null, or the empty
        // string a missing field reads as) is not a distinct value — same
        // rule as the SQL path (`distinct_count_sql`) and values()/list().
        AggFunc::Dc | AggFunc::EstDc => {
            let unique: std::collections::HashSet<String> = rows
                .iter()
                .filter_map(|r| agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)))
                .flat_map(|v| match v.into_owned() {
                    serde_json::Value::Array(items) => items,
                    other => vec![other],
                })
                .filter(|v| !v.is_null() && !json_value_to_raw_string(v).is_empty())
                .map(|v| v.to_string())
                .collect();
            serde_json::Value::Number(serde_json::Number::from(unique.len()))
        }
        AggFunc::Values => {
            // Return comma-separated unique values bounded by item count (`max_group_array_size`),
            // per-cell byte cap (`16 KiB`), and cumulative per-stage output byte budget (`64 MiB`).
            let mut seen = std::collections::HashSet::new();
            let mut joined = String::new();
            let mut push_item = |item: &serde_json::Value| -> bool {
                if seen.len() >= max_group_array_size {
                    return false;
                }
                let s = json_value_to_raw_string(item);
                if s.is_empty() || seen.contains(&s) {
                    return true;
                }
                let sep = if joined.is_empty() { 0 } else { 2 };
                if joined.is_empty() && s.len() > max_cell_bytes {
                    let truncated = truncate_utf8_bytes(&s, max_cell_bytes);
                    joined.push_str(truncated);
                    return false;
                }
                if joined.len().saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                    return false;
                }
                if sep > 0 {
                    joined.push_str(", ");
                }
                joined.push_str(&s);
                seen.insert(s);
                seen.len() < max_group_array_size
            };
            if max_group_array_size > 0 {
                'rows_values: for r in rows {
                    let Some(v) = agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)) else {
                        continue;
                    };
                    match v.as_ref() {
                        serde_json::Value::Array(items) => {
                            for item in items {
                                if !push_item(item) {
                                    break 'rows_values;
                                }
                            }
                        }
                        other => {
                            if !push_item(other) {
                                break 'rows_values;
                            }
                        }
                    }
                }
            }
            if joined.len() > *stage_bytes_remaining {
                return Err(SearchError::ResourceLimit(format!(
                    "values() cumulative output exceeded stage memory budget of {} bytes",
                    max_stage_bytes
                )));
            }
            *stage_bytes_remaining -= joined.len();
            serde_json::Value::String(joined)
        }
        AggFunc::First => rows
            .first()
            .and_then(|r| {
                agg.field
                    .as_ref()
                    .and_then(|f| resolve_nested_value(r, f).map(|v| v.into_owned()))
            })
            .unwrap_or(serde_json::Value::Null),
        AggFunc::Last => rows
            .last()
            .and_then(|r| {
                agg.field
                    .as_ref()
                    .and_then(|f| resolve_nested_value(r, f).map(|v| v.into_owned()))
            })
            .unwrap_or(serde_json::Value::Null),
        AggFunc::List => {
            // Return comma-separated values (including duplicates), bounded by item count,
            // per-cell byte cap (`16 KiB`), and cumulative per-stage output byte budget (`64 MiB`).
            let mut count = 0usize;
            let mut joined = String::new();
            let mut push_item = |item: &serde_json::Value| -> bool {
                if count >= max_group_array_size {
                    return false;
                }
                let s = json_value_to_raw_string(item);
                if s.is_empty() {
                    return true;
                }
                let sep = if joined.is_empty() { 0 } else { 2 };
                if joined.is_empty() && s.len() > max_cell_bytes {
                    let truncated = truncate_utf8_bytes(&s, max_cell_bytes);
                    joined.push_str(truncated);
                    return false;
                }
                if joined.len().saturating_add(sep).saturating_add(s.len()) > max_cell_bytes {
                    return false;
                }
                if sep > 0 {
                    joined.push_str(", ");
                }
                joined.push_str(&s);
                count += 1;
                count < max_group_array_size
            };
            if max_group_array_size > 0 {
                'rows_list: for r in rows {
                    let Some(v) = agg.field.as_ref().and_then(|f| resolve_nested_value(r, f)) else {
                        continue;
                    };
                    match v.as_ref() {
                        serde_json::Value::Array(items) => {
                            for item in items {
                                if !push_item(item) {
                                    break 'rows_list;
                                }
                            }
                        }
                        other => {
                            if !push_item(other) {
                                break 'rows_list;
                            }
                        }
                    }
                }
            }
            if joined.len() > *stage_bytes_remaining {
                return Err(SearchError::ResourceLimit(format!(
                    "list() cumulative output exceeded stage memory budget of {} bytes",
                    max_stage_bytes
                )));
            }
            *stage_bytes_remaining -= joined.len();
            serde_json::Value::String(joined)
        }
        _ => serde_json::Value::Null,
    };
    Ok(value)
}

// ============================================================================
// Top/Rare Analysis
// ============================================================================

/// Apply top/rare command as post-processing with the default group cap (`1_000_000`).
#[allow(dead_code)]
pub fn apply_top_rare_post_processing(
    results: &[serde_json::Value],
    field: &str,
    limit: usize,
    by_fields: &[String],
    show_count: bool,
    show_percent: bool,
    is_rare: bool,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    apply_top_rare_post_processing_with_limit(
        results,
        field,
        limit,
        by_fields,
        show_count,
        show_percent,
        is_rare,
        DEFAULT_MAX_POST_PROCESSING_GROUPS,
    )
}

/// Apply top/rare command as post-processing honoring `max_groups`.
#[allow(clippy::too_many_arguments)]
pub fn apply_top_rare_post_processing_with_limit(
    results: &[serde_json::Value],
    field: &str,
    limit: usize,
    _by_fields: &[String],
    show_count: bool,
    show_percent: bool,
    is_rare: bool,
    max_groups: usize,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    use std::collections::HashMap;

    let max_groups = max_groups.max(1);

    // Count occurrences (cap at `max_groups` unique values to prevent OOM)
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut counts_capped = false;
    for row in results {
        if let Some(val) = resolve_nested_value(row, field) {
            let mut record_key = |v: &serde_json::Value| {
                if v.is_null() {
                    return;
                }
                let key = v.to_string();
                if !counts.contains_key(&key) && counts.len() >= max_groups {
                    counts_capped = true;
                    return;
                }
                *counts.entry(key).or_default() += 1;
            };
            match val.as_ref() {
                serde_json::Value::Array(items) => {
                    for item in items {
                        record_key(item);
                    }
                }
                other => record_key(other),
            }
        }
    }
    if counts_capped {
        tracing::warn!(
            "Post-processing top/rare: unique value count capped at {} for field '{}'",
            max_groups,
            field
        );
    }

    // Sort by count
    let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
    if is_rare {
        sorted.sort_by(|a, b| a.1.cmp(&b.1)); // Ascending for rare
    } else {
        sorted.sort_by(|a, b| b.1.cmp(&a.1)); // Descending for top
    }
    sorted.truncate(limit);

    // Build output
    let total: usize = results.len();
    let output: Vec<serde_json::Value> = sorted
        .into_iter()
        .map(|(value, count)| {
            let mut obj = serde_json::Map::new();
            // Remove quotes from string values
            let clean_value = value.trim_matches('"');
            obj.insert(
                field.to_string(),
                serde_json::Value::String(clean_value.to_string()),
            );
            if show_count {
                obj.insert("count".to_string(), serde_json::Value::Number(count.into()));
            }
            if show_percent && total > 0 {
                let percent = (count as f64 / total as f64) * 100.0;
                obj.insert("percent".to_string(), serde_json::json!(percent));
            }
            serde_json::Value::Object(obj)
        })
        .collect();

    Ok((output, counts_capped))
}

// ============================================================================
// Timechart Aggregation
// ============================================================================

/// Apply timechart command as post-processing with default group/array limits.
#[allow(dead_code)]
pub fn apply_timechart_post_processing(
    results: &[serde_json::Value],
    span: std::time::Duration,
    aggregations: &[Aggregation],
    split_by: &[String],
) -> Result<Vec<serde_json::Value>, SearchError> {
    let (out, _capped) = apply_timechart_post_processing_with_limit(
        results,
        span,
        aggregations,
        split_by,
        DEFAULT_MAX_POST_PROCESSING_GROUPS,
        DEFAULT_MAX_GROUP_ARRAY_SIZE,
    )?;
    Ok(out)
}

/// Apply timechart command as post-processing with configurable group cap, `values()`/`list()`
/// item cap, `16 KiB` cell cap, and `64 MiB` cumulative stage byte budget.
pub fn apply_timechart_post_processing_with_limit(
    results: &[serde_json::Value],
    span: std::time::Duration,
    aggregations: &[Aggregation],
    split_by: &[String],
    max_groups: usize,
    max_group_array_size: usize,
) -> Result<(Vec<serde_json::Value>, bool), SearchError> {
    use std::collections::HashMap;

    // NAN-2010 (F28): a zero span (`timechart span=0s count`) would
    // divide-by-zero panic `round_to_bucket` below. Reject before touching rows.
    if span.as_secs() == 0 {
        return Err(SearchError::ParseError(
            "timechart span must be greater than 0".to_string(),
        ));
    }

    let max_groups = max_groups.max(1);
    let max_group_array_size = max_group_array_size.max(1);

    // Group results by time bucket (and optionally by split field), bounded by `max_groups`.
    let mut groups: HashMap<(String, Option<String>), Vec<&serde_json::Value>> = HashMap::new();
    let mut groups_capped = false;

    for row in results {
        // Extract timestamp
        let timestamp_str = row
            .get("timestamp")
            .or_else(|| row.get("_time"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SearchError::ParseError("Timechart requires timestamp field".to_string())
            })?;

        let dt = parse_datetime_flexible(timestamp_str).ok_or_else(|| {
            SearchError::ParseError(format!("Invalid timestamp: {}", timestamp_str))
        })?;

        // Round down to time bucket
        let bucket = round_to_bucket(dt, span);
        let bucket_str = bucket.to_rfc3339();

        // Get split value if specified (use first split_by field)
        let split_value = split_by.first().and_then(|field| {
            resolve_nested_value(row, field.as_str()).and_then(|v| match v.as_ref() {
                serde_json::Value::Null => None,
                serde_json::Value::String(s) => (!s.is_empty()).then(|| s.clone()),
                other => {
                    let s = json_value_to_raw_string(other);
                    (!s.is_empty()).then_some(s)
                }
            })
        });

        let key = (bucket_str, split_value);
        if !groups.contains_key(&key) && groups.len() >= max_groups {
            groups_capped = true;
            continue;
        }
        groups.entry(key).or_default().push(row);
    }

    if groups_capped {
        tracing::warn!(
            "Post-processing timechart: group count capped at {} (some buckets dropped)",
            max_groups
        );
    }

    // Compute aggregations for each group
    let mut stage_bytes_remaining = MAX_VALUES_LIST_STAGE_BYTES;
    let mut output = Vec::with_capacity(groups.len());
    for ((bucket, split_value), rows) in groups {
        let mut result_obj = serde_json::Map::new();

        // Add time bucket
        result_obj.insert("time_bucket".to_string(), serde_json::Value::String(bucket));

        // Add split field if present
        if let Some(field) = split_by.first() {
            if let Some(value) = &split_value {
                result_obj.insert(field.clone(), serde_json::Value::String(value.clone()));
            }
        }

        // Compute each aggregation
        for agg in aggregations {
            let agg_value = compute_aggregation_with_budgets(
                &rows,
                agg,
                max_group_array_size,
                MAX_VALUES_LIST_CELL_BYTES,
                &mut stage_bytes_remaining,
                MAX_VALUES_LIST_STAGE_BYTES,
            )?;
            let output_name = agg
                .alias
                .as_ref()
                .or(agg.field.as_ref())
                .map(|s| s.clone())
                .unwrap_or_else(|| "count".to_string());
            result_obj.insert(output_name, agg_value);
        }

        output.push(serde_json::Value::Object(result_obj));
    }

    // Sort by time bucket
    output.sort_by(|a, b| {
        let a_time = a.get("time_bucket").and_then(|v| v.as_str()).unwrap_or("");
        let b_time = b.get("time_bucket").and_then(|v| v.as_str()).unwrap_or("");
        a_time.cmp(b_time)
    });

    Ok((output, groups_capped))
}

/// Round a datetime down to the nearest time bucket
fn round_to_bucket(dt: DateTime<Utc>, span: std::time::Duration) -> DateTime<Utc> {
    let span_secs = span.as_secs() as i64;

    // Handle common intervals efficiently
    match span_secs {
        60 => dt.with_second(0).unwrap().with_nanosecond(0).unwrap(), // 1 minute
        300 => {
            // 5 minutes
            let minute = (dt.minute() / 5) * 5;
            dt.with_minute(minute)
                .unwrap()
                .with_second(0)
                .unwrap()
                .with_nanosecond(0)
                .unwrap()
        }
        600 => {
            // 10 minutes
            let minute = (dt.minute() / 10) * 10;
            dt.with_minute(minute)
                .unwrap()
                .with_second(0)
                .unwrap()
                .with_nanosecond(0)
                .unwrap()
        }
        900 => {
            // 15 minutes
            let minute = (dt.minute() / 15) * 15;
            dt.with_minute(minute)
                .unwrap()
                .with_second(0)
                .unwrap()
                .with_nanosecond(0)
                .unwrap()
        }
        1800 => {
            // 30 minutes
            let minute = (dt.minute() / 30) * 30;
            dt.with_minute(minute)
                .unwrap()
                .with_second(0)
                .unwrap()
                .with_nanosecond(0)
                .unwrap()
        }
        3600 => dt
            .with_minute(0)
            .unwrap()
            .with_second(0)
            .unwrap()
            .with_nanosecond(0)
            .unwrap(), // 1 hour
        86400 => {
            // 1 day
            dt.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc()
        }
        _ => {
            // NAN-2010 (F28): defensive — a zero/negative span must never
            // divide-by-zero panic here. Callers reject span=0 (a stack overflow
            // / abort is uncatchable), so this only guards a direct misuse.
            if span_secs <= 0 {
                return dt;
            }
            // Generic bucketing for other intervals
            let timestamp = dt.timestamp();
            let bucket_timestamp = (timestamp / span_secs) * span_secs;
            DateTime::from_timestamp(bucket_timestamp, 0).unwrap_or(dt)
        }
    }
}

#[cfg(test)]
mod tests {
    /// NAN-2361: `count(eval(<predicate>))` must count only MATCHING rows.
    ///
    /// This path ignored `Aggregation.condition` and returned `rows.len()`, so
    /// every conditional aggregate reported the total. Live proof before the
    /// fix: 2,345 proxy events, and `count(eval(query.hostname=<value>))`
    /// returned 2,345 for a column NULL on all of them — while the identical
    /// predicate in `| where` returned 0.
    ///
    /// The aggregation is built by PARSING REAL nPL rather than hand-assembled:
    /// an earlier version of this test constructed an `Aggregation` carrying
    /// both a field and a condition, which the parser cannot produce
    /// (`func(eval(..))` always yields `field: None`), so it proved nothing
    /// about real queries.
    #[test]
    fn nan2361_conditional_aggregation_counts_only_matching_rows() {
        use crate::query::{parse_query, Command, Query};

        fn aggregation_of(npl: &str) -> Aggregation {
            let query = parse_query(npl).expect("parses");
            let Query::Piped { command, .. } = query else {
                panic!("expected a piped query");
            };
            let Command::Stats { aggregations, .. } = command else {
                panic!("expected stats");
            };
            aggregations.into_iter().next().expect("one aggregation")
        }

        let rows = vec![
            serde_json::json!({"kind": "dns"}),
            serde_json::json!({"kind": "proxy"}),
            serde_json::json!({"kind": "proxy"}),
            serde_json::json!({"other": true}),
        ];
        let refs = rows.iter().collect::<Vec<_>>();

        // Sanity: the parser really does give us a condition and no field.
        let proxy_agg = aggregation_of(r#"* | stats count(eval(kind="proxy")) as c"#);
        assert!(proxy_agg.condition.is_some(), "parser must carry the predicate");
        assert!(proxy_agg.field.is_none(), "func(eval(..)) yields no field");

        assert_eq!(
            compute_aggregation(&refs, &proxy_agg),
            serde_json::json!(2),
            "must count matching rows, not the row total"
        );

        // A predicate true for NO row yields 0 — the exact failure that made
        // matched_fields report every path at the full hit count.
        let never = aggregation_of(r#"* | stats count(eval(kind="nothing-matches")) as c"#);
        assert_eq!(compute_aggregation(&refs, &never), serde_json::json!(0));

        // A row missing the field entirely is NOT proven true, so it is excluded
        // — matching the `where` seam rather than diverging from it.
        let unconditional = aggregation_of("* | stats count() as c");
        assert_eq!(
            compute_aggregation(&refs, &unconditional),
            serde_json::json!(4),
            "unconditional count is unchanged"
        );
    }

    use super::*;
    use chrono::TimeZone;

    /// NAN-2010 (F28): a zero timechart span must return a clean error, not a
    /// divide-by-zero panic in `round_to_bucket`.
    #[test]
    fn timechart_span_zero_is_rejected() {
        let rows = vec![serde_json::json!({ "timestamp": "2024-01-01T00:00:00Z" })];
        let out = apply_timechart_post_processing(
            &rows,
            std::time::Duration::from_secs(0),
            &[],
            &[],
        );
        assert!(out.is_err(), "timechart span=0 must error, not panic");
    }

    /// Defensive: `round_to_bucket` must not divide-by-zero even if handed a
    /// zero span directly.
    #[test]
    fn round_to_bucket_zero_span_returns_input() {
        let dt = Utc.with_ymd_and_hms(2024, 1, 1, 12, 34, 56).unwrap();
        assert_eq!(round_to_bucket(dt, std::time::Duration::from_secs(0)), dt);
    }

    #[test]
    fn stats_values_list_and_top_timechart_enforce_caps_and_byte_budgets() {
        // 1. `values()` and `list()` enforce max_group_array_size AND 16 KiB per-cell cap
        let big_rows: Vec<serde_json::Value> = (0..50)
            .map(|i| serde_json::json!({ "g": "k", "msg": format!("v{i:03}_{}", "X".repeat(1024)) }))
            .collect();
        let vals_agg = Aggregation {
            func: AggFunc::Values,
            field: Some("msg".to_string()),
            alias: Some("msgs".to_string()),
            condition: None,
            field_expr: None,
        };
        let list_agg = Aggregation {
            func: AggFunc::List,
            field: Some("msg".to_string()),
            alias: Some("all_msgs".to_string()),
            condition: None,
            field_expr: None,
        };
        let (out, capped) = apply_stats_post_processing_with_limits(
            &big_rows,
            &[vals_agg.clone(), list_agg.clone()],
            Some(&vec!["g".to_string()]),
            100,
            5,
        )
        .expect("stats with item cap succeeds");
        assert!(!capped);
        assert_eq!(out.len(), 1);
        let vals_str = out[0]["msgs"].as_str().unwrap();
        let list_str = out[0]["all_msgs"].as_str().unwrap();
        assert_eq!(vals_str.split(", ").count(), 5);
        assert_eq!(list_str.split(", ").count(), 5);

        // With large max_group_array_size=100, 50 x 1 KiB strings must be capped at <= 16 KiB/cell
        let (out_cell, _) = apply_stats_post_processing_with_limits(
            &big_rows,
            &[vals_agg.clone(), list_agg.clone()],
            Some(&vec!["g".to_string()]),
            100,
            100,
        )
        .expect("stats with 16 KiB cell cap succeeds");
        assert!(out_cell[0]["msgs"].as_str().unwrap().len() <= MAX_VALUES_LIST_CELL_BYTES);
        assert!(out_cell[0]["all_msgs"].as_str().unwrap().len() <= MAX_VALUES_LIST_CELL_BYTES);

        // 2. Cumulative stage byte budget rejects multi-group values() blowup
        let multi_group_rows: Vec<serde_json::Value> = (0..20)
            .map(|i| serde_json::json!({ "g": format!("g{i}"), "msg": "Y".repeat(2048) }))
            .collect();
        let err = apply_stats_post_processing_with_budgets(
            &multi_group_rows,
            &[vals_agg.clone()],
            Some(&vec!["g".to_string()]),
            100,
            100,
            MAX_VALUES_LIST_CELL_BYTES,
            8 * 1024,
        )
        .expect_err("cumulative values() stage byte budget must reject");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");

        // 3. `top` / `rare` honor `max_post_processing_groups`
        let top_rows: Vec<serde_json::Value> = (0..10)
            .map(|i| serde_json::json!({ "host": format!("h{i}") }))
            .collect();
        let (top_out, top_capped) =
            apply_top_rare_post_processing_with_limit(&top_rows, "host", 20, &[], true, false, false, 4)
                .expect("top with max_groups=4 succeeds");
        assert!(top_capped);
        assert_eq!(top_out.len(), 4);

        // 4. `timechart` honors `max_post_processing_groups`
        let tc_rows: Vec<serde_json::Value> = (0..10)
            .map(|i| {
                serde_json::json!({
                    "timestamp": format!("2026-01-01T00:{:02}:00Z", i),
                    "msg": "ok"
                })
            })
            .collect();
        let count_agg = Aggregation {
            func: AggFunc::Count,
            field: None,
            alias: Some("count".to_string()),
            condition: None,
            field_expr: None,
        };
        let (tc_out, tc_capped) = apply_timechart_post_processing_with_limit(
            &tc_rows,
            std::time::Duration::from_secs(60),
            &[count_agg],
            &[],
            3,
            10,
        )
        .expect("timechart with max_groups=3 succeeds");
        assert!(tc_capped);
        assert_eq!(tc_out.len(), 3);
    }
}
