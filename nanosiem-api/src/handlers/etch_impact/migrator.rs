// SPDX-License-Identifier: AGPL-3.0-or-later

//! Verified query migration engine, `pivt` AI fallback rewriter, 4-gate
//! validation harness, canonical surface applier, and atomic rollback handler.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::{http::StatusCode, Json};
use chrono::Utc;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::db::repository::{DashboardRepository, SavedSearchRepository};
use nanosiem_core::models::{DetectionMode, UpdateDashboard, UpdateDetectionRule};
use nanosiem_core::query::impact_analysis::{field_paths_match, normalize_impact_field_path};
use nanosiem_core::query::validation::validate_field_name_format;
use nanosiem_core::query::{
    deterministic_rewrite_npl, extract_query_field_refs, parse_query,
    validate_query_fields_with_profile, Dataset,
};
use nanosiem_core::reports::{ReportService, UpdateReportDefinition};
use nanosiem_core::schema::OcsfProfile;
use nanosiem_core::{SearchRequest, TimeRangeInput};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use super::repo;
use super::types::{EtchChangeProposal, EtchFieldDiff, EtchImpactItem, EtchValidationReport};
use crate::error::ApiError;
use crate::handlers::parsers_forge::{
    forge_delete_inner, forge_promote_inner_with_stores_and_backparse_guarded, forge_rollback_inner,
    resolve_forge_ingest_base_urls_dynamic, resolve_internal_control_token,
    DeletedForgedParserRecord, ExpectedForgeRowState, ForgePromoteGuardOptions, ForgeRegistryStore,
    ForgedParserRecord, ForgedParserRevisionItem, ParsersForgePromoteRequest,
    ParsersForgeRollbackRequest, PersistedForgedParserSummary, PgForgeRegistryStore,
    ServiceLogSourceStore, UpsertForgedParserInput,
};
use crate::handlers::AuditExt;
use crate::middleware::AuthContext;
use crate::state::AppState;

/// Timeout for live bounded query execution during validation Gate V3.
const LIVE_VALIDATION_TIMEOUT_SECS: u64 = 10;

/// Timeout for a single `pivt` AI migration completion request.
#[cfg(feature = "enterprise")]
const PIVT_MIGRATION_TIMEOUT_SECS: u64 = 45;

/// Output of generating and validating a candidate migration for one impact item.
#[derive(Debug, Clone)]
pub struct ItemMigrationOutcome {
    pub proposed_query: Option<String>,
    pub proposed_meta_json: Option<Value>,
    pub rewrite_source: Option<String>,
    pub rewrite_rationale: Option<String>,
    pub validation_status: String,
    pub validation_report: EtchValidationReport,
}

/// Output of rolling back a promoted proposal and its applied query migrations.
#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub proposal: EtchChangeProposal,
    pub items: Vec<EtchImpactItem>,
    pub rolled_back_items: usize,
    pub failed_items: usize,
    pub modified_since_items: usize,
    pub parser_rolled_back: bool,
}

/// Check whether `pivt` AI auto-migration is licensed, configured with a
/// servable AI provider, and loaded in `AppState`.
pub async fn is_pivt_migration_ready(state: &AppState) -> (bool, Option<String>) {
    #[cfg(feature = "enterprise")]
    {
        let license = state.license_status.read().await.clone();
        if !crate::license_admission::licensed_features_available(&license, Utc::now()) {
            return (
                false,
                Some(
                    "pivt AI auto-migration requires an active nano Enterprise license".to_string(),
                ),
            );
        }

        let gateway_configured = nanosiem_core::ai_provider::managed_gateway_url().is_some();
        let airgap = nanosiem_core::ai_provider::airgap_mode_enabled();
        let provider_ready = crate::handlers::settings::ai_providers::servable_provider_exists(
            &state.pool,
            gateway_configured,
            airgap,
        )
        .await
        .unwrap_or(false);
        if !provider_ready {
            return (
                false,
                Some(
                    "Configure and enable an AI provider in Settings → AI Providers to use pivt auto-migration"
                        .to_string(),
                ),
            );
        }

        let melod_loaded = state.melod_service.read().await.is_some();
        let registry_loaded = state.agent_config_registry.read().await.is_some();
        if !melod_loaded || !registry_loaded {
            return (
                false,
                Some(
                    "pivt AI assistant is currently disabled or initializing; enable it in Settings → AI"
                        .to_string(),
                ),
            );
        }

        (true, None)
    }

    #[cfg(not(feature = "enterprise"))]
    {
        let _ = state;
        (
            false,
            Some("pivt AI auto-migration requires nano Enterprise".to_string()),
        )
    }
}

/// Strip an optional leading `dataset=<name>` directive so `parse_query` validates the nPL body.
fn strip_leading_dataset(query: &str) -> &str {
    let trimmed = query.trim_start();
    let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    else {
        return trimmed;
    };
    let name_len = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(name_len);
    if !(tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('|')) {
        return trimmed;
    }
    if Dataset::from_selector_strict(name).is_none() {
        return trimmed;
    }
    let body = tail.trim_start();
    if body.is_empty() {
        "*"
    } else {
        body
    }
}

fn build_forbidden_fields_set(diff: &EtchFieldDiff) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for f in &diff.removed_fields {
        let norm = normalize_impact_field_path(f);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    for m in &diff.moved_fields {
        let norm = normalize_impact_field_path(&m.old_path);
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    set
}

fn build_breaking_old_class_uids(diff: &EtchFieldDiff) -> BTreeSet<u32> {
    diff.class_uid_changes
        .iter()
        .filter(|c| !c.is_base_event_recovery)
        .map(|c| c.old_class_uid)
        .collect()
}

/// Pure static validation gates (V1 syntax & OCSF fields, V2 removed-field clearance,
/// real-time compatibility, and V4 output projection / hunt required-field checks).
/// Exposed `pub(crate)` for deterministic unit testing without a live database.
pub(crate) fn validate_rewritten_query_static(
    object_type: &str,
    original_query: &str,
    proposed_query: &str,
    proposed_required_fields: Option<&[String]>,
    diff: &EtchFieldDiff,
    is_realtime_rule: bool,
    is_hunt_required_fields_only: bool,
) -> EtchValidationReport {
    let mut report = EtchValidationReport {
        parse_ok: false,
        removed_fields_cleared: false,
        live_exec_ok: false,
        live_exec_ms: 0,
        live_row_count: None,
        sample_check_ok: false,
        realtime_compat_ok: true,
        projection_ok: true,
        errors: Vec::new(),
        warnings: Vec::new(),
    };

    let forbidden_fields = build_forbidden_fields_set(diff);

    // Special case: hunt-level `required_fields` list item (not an nPL query).
    if is_hunt_required_fields_only {
        let fields: Vec<String> = match proposed_required_fields {
            Some(list) => list
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            None => proposed_query
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        if fields.is_empty() {
            report
                .errors
                .push("Proposed hunt required_fields list must not be empty".to_string());
            return report;
        }

        let mut parse_ok = true;
        let mut stale = Vec::new();
        for f in &fields {
            if let Err(err) = validate_field_name_format(f) {
                parse_ok = false;
                report
                    .errors
                    .push(format!("Invalid required_field `{f}`: {err}"));
            }
            if forbidden_fields.iter().any(|ff| field_paths_match(f, ff)) {
                stale.push(f.clone());
            }
        }
        report.parse_ok = parse_ok;
        if stale.is_empty() {
            report.removed_fields_cleared = true;
        } else {
            report.removed_fields_cleared = false;
            report.errors.push(format!(
                "Proposed required_fields still reference removed fields: {}",
                stale.join(", ")
            ));
        }
        report.sample_check_ok = report.parse_ok && report.removed_fields_cleared;
        report.live_exec_ok = report.sample_check_ok;
        report.projection_ok = true;
        report.realtime_compat_ok = true;
        return report;
    }

    let trimmed = proposed_query.trim();
    if trimmed.is_empty() {
        report
            .errors
            .push("Proposed query must not be empty".to_string());
        return report;
    }

    // Gate V1: Parse + OCSF schema profile field validation.
    let parse_body = strip_leading_dataset(trimmed);
    let parsed_ast = match parse_query(parse_body) {
        Ok(ast) => Some(ast),
        Err(err) => {
            report
                .errors
                .push(format!("Query syntax error: {err}"));
            None
        }
    };

    if let Some(ref ast) = parsed_ast {
        let profile = OcsfProfile::default();
        let field_errors = validate_query_fields_with_profile(ast, Some(&profile));
        if field_errors.is_empty() {
            report.parse_ok = true;
        } else {
            for fe in field_errors {
                report.errors.push(format!("Invalid query field: {fe}"));
            }
        }
    }

    // Gate V2: Confirm zero removed / moved-old fields (across outer + subsearches,
    // prefix & case aware) or breaking old class_uids remain.
    let proposed_refs = extract_query_field_refs(trimmed);
    let proposed_all_fields = proposed_refs.all_referenced_fields();
    let proposed_all_classes = proposed_refs.all_class_uids();
    let still_present: Vec<String> = forbidden_fields
        .iter()
        .filter(|ff| proposed_all_fields.iter().any(|rf| field_paths_match(rf, ff)))
        .cloned()
        .collect();
    let breaking_old_classes = build_breaking_old_class_uids(diff);
    let stale_classes: Vec<u32> = proposed_all_classes
        .intersection(&breaking_old_classes)
        .copied()
        .collect();

    if still_present.is_empty() && stale_classes.is_empty() && proposed_refs.parsed_ok {
        report.removed_fields_cleared = true;
    } else {
        report.removed_fields_cleared = false;
        if !still_present.is_empty() {
            report.errors.push(format!(
                "Rewritten query still references removed field(s): {}",
                still_present.join(", ")
            ));
        }
        if !stale_classes.is_empty() {
            let formatted: Vec<String> = stale_classes.iter().map(u32::to_string).collect();
            report.errors.push(format!(
                "Rewritten query still filters on replaced class_uid(s): {}",
                formatted.join(", ")
            ));
        }
    }

    // Real-time detection rule compatibility check.
    if is_realtime_rule && report.parse_ok {
        match crate::handlers::detections::crud::classify_realtime_for_nano(parse_body) {
            Ok(()) => {
                report.realtime_compat_ok = true;
            }
            Err(reason) => {
                report.realtime_compat_ok = false;
                report.errors.push(format!(
                    "Rewritten query is incompatible with real-time rule execution: {reason}"
                ));
            }
        }
    }

    // Gate V4: Output projection structure & hunt required_fields validation.
    let orig_refs = extract_query_field_refs(original_query);
    if !orig_refs.output_columns.is_empty() {
        if proposed_refs.output_columns.is_empty() {
            report.projection_ok = false;
            report.errors.push(
                "Rewritten query dropped projected output columns required by this view/stats stage"
                    .to_string(),
            );
        } else if proposed_refs.output_columns.len() != orig_refs.output_columns.len() {
            report.projection_ok = true;
            report.warnings.push(format!(
                "Output column count changed from {} to {}",
                orig_refs.output_columns.len(),
                proposed_refs.output_columns.len()
            ));
        } else if proposed_refs.output_columns != orig_refs.output_columns {
            report.projection_ok = true;
            report.warnings.push(
                "Output column names changed to reflect renamed OCSF fields".to_string(),
            );
        }
    }

    let mut req_fields_ok = true;
    if object_type == "hunt" {
        if let Some(req_fields) = proposed_required_fields {
            for f in req_fields {
                let norm = f.trim();
                if norm.is_empty() {
                    continue;
                }
                if let Err(err) = validate_field_name_format(norm) {
                    req_fields_ok = false;
                    report
                        .errors
                        .push(format!("Invalid hunt required_field `{norm}`: {err}"));
                }
                if forbidden_fields.iter().any(|ff| field_paths_match(norm, ff)) {
                    req_fields_ok = false;
                    report.errors.push(format!(
                        "Hunt required_field `{norm}` references a removed parser field"
                    ));
                }
            }
        }
    }

    report.sample_check_ok = report.parse_ok && report.removed_fields_cleared && req_fields_ok;
    report
}

/// Run all 4 validation gates (V1 parse + OCSF profile, V2 removed-field clearance,
/// V3 live bounded search execution, V4 projection + hunt required_fields + realtime compat).
#[allow(clippy::too_many_arguments)]
pub async fn validate_rewritten_query(
    state: &AppState,
    tenant_id: &str,
    scope: &ScopeSet,
    object_type: &str,
    original_query: &str,
    proposed_query: &str,
    proposed_required_fields: Option<&[String]>,
    diff: &EtchFieldDiff,
    is_realtime_rule: bool,
) -> EtchValidationReport {
    validate_rewritten_query_inner(
        state,
        tenant_id,
        scope,
        object_type,
        original_query,
        proposed_query,
        proposed_required_fields,
        diff,
        is_realtime_rule,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn validate_rewritten_query_inner(
    state: &AppState,
    tenant_id: &str,
    scope: &ScopeSet,
    object_type: &str,
    original_query: &str,
    proposed_query: &str,
    proposed_required_fields: Option<&[String]>,
    diff: &EtchFieldDiff,
    is_realtime_rule: bool,
    is_hunt_required_fields_only: bool,
) -> EtchValidationReport {
    let mut report = validate_rewritten_query_static(
        object_type,
        original_query,
        proposed_query,
        proposed_required_fields,
        diff,
        is_realtime_rule,
        is_hunt_required_fields_only,
    );

    if is_hunt_required_fields_only {
        return report;
    }

    // Only execute Gate V3 against live storage when static syntax & clearance passed.
    if !report.parse_ok || !report.removed_fields_cleared {
        return report;
    }

    let now = Utc::now();
    let start = now - chrono::Duration::hours(24);
    let search_req = SearchRequest {
        query: proposed_query.trim().to_string(),
        time_range: TimeRangeInput::new(start, now),
        limit: Some(25),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: Some("logs".to_string()),
    };

    let started = Instant::now();
    let exec_res = if let Some(ref nano) = state.nano_ocsf {
        tokio::time::timeout(
            Duration::from_secs(LIVE_VALIDATION_TIMEOUT_SECS),
            nano.execute_search_for_tenant(&search_req, scope, Some(tenant_id)),
        )
        .await
        .map(|inner| inner.map(|resp| resp.results.len()).map_err(|e| e.to_string()))
    } else {
        tokio::time::timeout(
            Duration::from_secs(LIVE_VALIDATION_TIMEOUT_SECS),
            state.search_service.search(search_req, scope),
        )
        .await
        .map(|inner| inner.map(|resp| resp.results.len()).map_err(|e| e.to_string()))
    };
    report.live_exec_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    match exec_res {
        Ok(Ok(row_count)) => {
            report.live_exec_ok = true;
            report.live_row_count = Some(row_count);
        }
        Ok(Err(err)) => {
            report.live_exec_ok = false;
            report
                .errors
                .push(format!("Live query validation failed: {err}"));
        }
        Err(_) => {
            report.live_exec_ok = false;
            report.errors.push(format!(
                "Live query validation timed out after {LIVE_VALIDATION_TIMEOUT_SECS}s"
            ));
        }
    }

    report
}

fn is_hunt_required_fields_item(item: &EtchImpactItem) -> bool {
    item.object_type == "hunt"
        && (item.sub_object_id == "required_fields"
            || item
                .original_meta_json
                .as_ref()
                .and_then(|m| m.get("kind"))
                .and_then(Value::as_str)
                == Some("hunt_required_fields"))
}

fn is_realtime_detection_item(item: &EtchImpactItem) -> bool {
    item.object_type == "detection_rule"
        && item
            .original_meta_json
            .as_ref()
            .and_then(|m| m.get("detection_mode"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("real-time"))
}

fn extract_meta_required_fields(meta: Option<&Value>) -> Option<Vec<String>> {
    let arr = meta?.get("required_fields")?.as_array()?;
    let list: Vec<String> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

fn extract_meta_scorer_field(meta: Option<&Value>) -> Option<String> {
    meta?
        .get("scorer_field")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn is_sql_impact_item(item: &EtchImpactItem) -> bool {
    item.original_meta_json
        .as_ref()
        .and_then(|m| m.get("is_sql"))
        .and_then(Value::as_bool)
        == Some(true)
}

fn remap_field_list(
    fields: &[String],
    rename_map: &BTreeMap<String, String>,
    forbidden: &BTreeSet<String>,
) -> (Vec<String>, bool, bool) {
    let mut out = Vec::with_capacity(fields.len());
    let mut changed = false;
    let mut has_unmapped_removed = false;

    for f in fields {
        let norm = normalize_impact_field_path(f);
        if let Some(target) = rename_map.get(&norm) {
            if !out
                .iter()
                .any(|existing: &String| normalize_impact_field_path(existing) == *target)
            {
                out.push(target.clone());
            }
            changed = true;
        } else if forbidden.iter().any(|ff| field_paths_match(&norm, ff)) {
            has_unmapped_removed = true;
            out.push(f.clone());
        } else if !out
            .iter()
            .any(|existing: &String| normalize_impact_field_path(existing) == norm)
        {
            out.push(f.clone());
        }
    }

    (out, changed, has_unmapped_removed)
}

fn pick_unambiguous_class_remap(
    query: &str,
    diff: &EtchFieldDiff,
) -> Option<(u32, u32)> {
    let refs = extract_query_field_refs(query);
    let all_classes = refs.all_class_uids();
    for cc in &diff.class_uid_changes {
        if cc.is_base_event_recovery {
            continue;
        }
        if all_classes.contains(&cc.old_class_uid) {
            let targets: BTreeSet<u32> = diff
                .class_uid_changes
                .iter()
                .filter(|c| !c.is_base_event_recovery && c.old_class_uid == cc.old_class_uid)
                .map(|c| c.new_class_uid)
                .collect();
            if targets.len() == 1 {
                return Some((cc.old_class_uid, cc.new_class_uid));
            }
        }
    }
    None
}

/// Generate and verify a query migration for one impact item:
/// 1. Deterministic AST rewrite (`deterministic_rewrite_npl` + mechanical hunt field remap)
/// 2. Optional `pivt` AI fallback (Enterprise only, sanitized diff + schema paths only, 1 retry)
///
/// Strictly fails closed: `validation_status` is set to `"passed"` IF AND ONLY IF
/// all 4 validation gates succeed (`report.is_passed()`).
pub async fn generate_and_validate_item_migration(
    state: &AppState,
    tenant_id: &str,
    scope: &ScopeSet,
    item: &EtchImpactItem,
    diff: &EtchFieldDiff,
    candidate_sample_outputs: &[Value],
    allow_pivt_ai: bool,
) -> Result<ItemMigrationOutcome, ApiError> {
    if is_sql_impact_item(item) {
        let report = EtchValidationReport {
            parse_ok: false,
            removed_fields_cleared: false,
            live_exec_ok: false,
            live_exec_ms: 0,
            live_row_count: None,
            sample_check_ok: false,
            realtime_compat_ok: true,
            projection_ok: false,
            errors: vec![
                "SQL-mode query requires manual operator review and cannot be auto-rewritten as nPL."
                    .to_string(),
            ],
            warnings: Vec::new(),
        };
        return Ok(ItemMigrationOutcome {
            proposed_query: None,
            proposed_meta_json: None,
            rewrite_source: None,
            rewrite_rationale: None,
            validation_status: "failed".to_string(),
            validation_report: report,
        });
    }

    let renames: Vec<(String, String)> = diff
        .moved_fields
        .iter()
        .map(|m| (m.old_path.clone(), m.new_path.clone()))
        .collect();
    let rename_map: BTreeMap<String, String> = renames
        .iter()
        .map(|(old, new)| (normalize_impact_field_path(old), normalize_impact_field_path(new)))
        .collect();
    let forbidden = build_forbidden_fields_set(diff);
    let is_realtime = is_realtime_detection_item(item);
    let is_req_fields_only = is_hunt_required_fields_item(item);

    let orig_req_fields = extract_meta_required_fields(item.original_meta_json.as_ref());
    let orig_scorer_field = extract_meta_scorer_field(item.original_meta_json.as_ref());

    // ── Tier 1: Deterministic AST / mechanical rewrite ────────────────────────
    let mut best_failed_outcome: Option<ItemMigrationOutcome> = None;

    if is_req_fields_only {
        if let Some(ref orig_fields) = orig_req_fields {
            let (remapped, changed, has_unmapped) =
                remap_field_list(orig_fields, &rename_map, &forbidden);
            if changed && !has_unmapped {
                let proposed_str = remapped.join(", ");
                let report = validate_rewritten_query_inner(
                    state,
                    tenant_id,
                    scope,
                    &item.object_type,
                    &item.original_query,
                    &proposed_str,
                    Some(&remapped),
                    diff,
                    false,
                    true,
                )
                .await;
                let proposed_meta = json!({
                    "kind": "hunt_required_fields",
                    "required_fields": remapped,
                });
                let passed = report.is_passed();
                let outcome = ItemMigrationOutcome {
                    proposed_query: Some(proposed_str),
                    proposed_meta_json: Some(proposed_meta),
                    rewrite_source: Some("deterministic_ast".to_string()),
                    rewrite_rationale: Some(
                        "Mechanically remapped moved OCSF paths in hunt required_fields."
                            .to_string(),
                    ),
                    validation_status: if passed { "passed" } else { "failed" }.to_string(),
                    validation_report: report,
                };
                if passed {
                    return Ok(outcome);
                }
                best_failed_outcome = Some(outcome);
            }
        }
    } else {
        let class_remap = pick_unambiguous_class_remap(&item.original_query, diff);
        let det_query = deterministic_rewrite_npl(&item.original_query, &renames, class_remap);

        let (remapped_req_fields, req_changed) = match orig_req_fields.as_ref() {
            Some(fields) => {
                let (next, changed, _) = remap_field_list(fields, &rename_map, &forbidden);
                (Some(next), changed)
            }
            None => (None, false),
        };
        let (remapped_scorer, scorer_changed) = match orig_scorer_field.as_ref() {
            Some(sf) => {
                if let Some(target) = rename_map.get(&normalize_impact_field_path(sf)) {
                    (Some(target.clone()), true)
                } else {
                    (Some(sf.clone()), false)
                }
            }
            None => (None, false),
        };

        let candidate_query = det_query
            .clone()
            .or_else(|| (req_changed || scorer_changed).then(|| item.original_query.clone()));

        if let Some(ref candidate) = candidate_query {
            let report = validate_rewritten_query_inner(
                state,
                tenant_id,
                scope,
                &item.object_type,
                &item.original_query,
                candidate,
                remapped_req_fields.as_deref(),
                diff,
                is_realtime,
                false,
            )
            .await;

            let proposed_meta = if item.object_type == "hunt"
                && (remapped_req_fields.is_some() || remapped_scorer.is_some())
            {
                Some(json!({
                    "kind": item.original_meta_json.as_ref().and_then(|m| m.get("kind")).and_then(Value::as_str).unwrap_or("pivot"),
                    "required_fields": remapped_req_fields,
                    "scorer_field": remapped_scorer,
                }))
            } else {
                None
            };

            let passed = report.is_passed();
            let rationale = build_deterministic_rationale(&renames, class_remap, &item.affected_fields);
            let outcome = ItemMigrationOutcome {
                proposed_query: Some(candidate.clone()),
                proposed_meta_json: proposed_meta,
                rewrite_source: Some("deterministic_ast".to_string()),
                rewrite_rationale: Some(rationale),
                validation_status: if passed { "passed" } else { "failed" }.to_string(),
                validation_report: report,
            };
            if passed {
                return Ok(outcome);
            }
            best_failed_outcome = Some(outcome);
        }
    }

    // ── Tier 2: pivt AI fallback (Enterprise only) ────────────────────────────
    #[cfg(feature = "enterprise")]
    if allow_pivt_ai && is_pivt_migration_ready(state).await.0 {
        if let Some(ai_outcome) = run_pivt_migration_with_retry(
            state,
            tenant_id,
            scope,
            item,
            diff,
            candidate_sample_outputs,
            is_realtime,
            is_req_fields_only,
            orig_req_fields.as_deref(),
            orig_scorer_field.as_deref(),
        )
        .await
        {
            if ai_outcome.validation_status == "passed" {
                return Ok(ai_outcome);
            }
            best_failed_outcome = Some(ai_outcome);
        }
    }

    #[cfg(not(feature = "enterprise"))]
    let _ = (candidate_sample_outputs, allow_pivt_ai);

    // Fail closed with diagnostic validation report.
    if let Some(failed) = best_failed_outcome {
        return Ok(failed);
    }

    let mut report = EtchValidationReport {
        parse_ok: false,
        removed_fields_cleared: false,
        live_exec_ok: false,
        live_exec_ms: 0,
        live_row_count: None,
        sample_check_ok: false,
        realtime_compat_ok: !is_realtime,
        projection_ok: false,
        errors: vec![
            "No deterministic field rename available for affected field(s); edit the query manually or enable pivt AI migration."
                .to_string(),
        ],
        warnings: Vec::new(),
    };
    if !item.affected_fields.is_empty() {
        report.warnings.push(format!(
            "Affected fields requiring migration: {}",
            item.affected_fields.join(", ")
        ));
    }

    Ok(ItemMigrationOutcome {
        proposed_query: None,
        proposed_meta_json: None,
        rewrite_source: None,
        rewrite_rationale: None,
        validation_status: "failed".to_string(),
        validation_report: report,
    })
}

fn build_deterministic_rationale(
    renames: &[(String, String)],
    class_remap: Option<(u32, u32)>,
    affected_fields: &[String],
) -> String {
    let mut parts = Vec::new();
    for (old, new) in renames {
        if affected_fields
            .iter()
            .any(|f| f.eq_ignore_ascii_case(old))
        {
            parts.push(format!("{old} → {new}"));
        }
    }
    if let Some((old_uid, new_uid)) = class_remap {
        parts.push(format!("class_uid {old_uid} → {new_uid}"));
    }
    if parts.is_empty() {
        "Deterministic AST rewrite applied.".to_string()
    } else {
        format!("Deterministic AST rewrite: {}.", parts.join(", "))
    }
}

/// Extract ONLY field paths and JSON type labels from candidate VRL outputs
/// (never raw log text or PII values) for sanitized `pivt` schema context.
#[cfg(feature = "enterprise")]
fn extract_sanitized_schema_paths(candidate_outputs: &[Value]) -> BTreeMap<String, &'static str> {
    fn walk(val: &Value, prefix: &str, out: &mut BTreeMap<String, &'static str>) {
        if out.len() >= 120 {
            return;
        }
        match val {
            Value::Null => {}
            Value::Object(map) => {
                let inside_unmapped = prefix == "unmapped" || prefix.starts_with("unmapped.");
                for (k, v) in map {
                    let seg = if inside_unmapped {
                        k.trim().to_string()
                    } else {
                        k.trim().to_ascii_lowercase()
                    };
                    if seg.is_empty() {
                        continue;
                    }
                    let next = if prefix.is_empty() {
                        seg
                    } else {
                        format!("{prefix}.{seg}")
                    };
                    walk(v, &next, out);
                }
            }
            Value::Array(_) => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_string(), "array");
                }
            }
            Value::String(_) => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_string(), "string");
                }
            }
            Value::Number(_) => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_string(), "number");
                }
            }
            Value::Bool(_) => {
                if !prefix.is_empty() {
                    out.insert(prefix.to_string(), "boolean");
                }
            }
        }
    }

    let mut paths = BTreeMap::new();
    for sample in candidate_outputs.iter().take(8) {
        walk(sample, "", &mut paths);
    }
    paths
}

#[cfg(feature = "enterprise")]
#[derive(Debug, serde::Deserialize)]
struct PivtMigrationReply {
    rewritten_query: String,
    #[serde(default)]
    updated_required_fields: Option<Vec<String>>,
    #[serde(default)]
    updated_scorer_field: Option<String>,
    #[serde(default)]
    rationale: Option<String>,
}

#[cfg(feature = "enterprise")]
fn parse_pivt_migration_reply(raw: &str) -> Option<PivtMigrationReply> {
    let trimmed = raw.trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .split_once('\n')
            .map(|(_, body)| body)
            .unwrap_or(rest);
        after_lang
            .rsplit_once("```")
            .map(|(body, _)| body)
            .unwrap_or(after_lang)
            .trim()
    } else {
        trimmed
    };

    if let Ok(parsed) = serde_json::from_str::<PivtMigrationReply>(stripped) {
        return Some(parsed);
    }
    // Fallback: locate outermost JSON object slice.
    let start = stripped.find('{')?;
    let end = stripped.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<PivtMigrationReply>(&stripped[start..=end]).ok()
}

#[cfg(feature = "enterprise")]
#[allow(clippy::too_many_arguments)]
async fn run_pivt_migration_with_retry(
    state: &AppState,
    tenant_id: &str,
    scope: &ScopeSet,
    item: &EtchImpactItem,
    diff: &EtchFieldDiff,
    candidate_sample_outputs: &[Value],
    is_realtime: bool,
    is_req_fields_only: bool,
    orig_req_fields: Option<&[String]>,
    orig_scorer_field: Option<&str>,
) -> Option<ItemMigrationOutcome> {
    use nanosiem_enterprise::melod::ai_gateway::with_usage_agent;
    use nanosiem_enterprise::melod::types::Message;
    use nanosiem_enterprise::melod::AgentId;

    let registry = state.agent_config_registry.read().await.clone()?;
    let client = match registry.get_client(&AgentId::QueryCorrection).await {
        Ok(c) => c,
        Err(_) => registry.default_client().await.ok()?,
    };

    let sanitized_schema = extract_sanitized_schema_paths(candidate_sample_outputs);
    let system_prompt = "You are pivt, the NanoSIEM OCSF 1.x nPL query migration specialist. \
Given a parser field diff (added, removed, moved, type_changes, class_uid_changes), the candidate parser's available OCSF field paths, and an impacted nPL query, rewrite the query so it preserves its exact security intent while referencing ONLY valid OCSF 1.x paths and ZERO removed fields. \
Never output UDM field names (`src_ip`, `dest_ip`, `user`, `process_name`, `command_line`, `ext.*`). \
Preserve output columns/aliases for stats/table/dashboard queries. \
If the rule is real-time, avoid adding piped aggregations or joins. \
Respond ONLY with a single JSON object matching this exact schema (no markdown prose): \
{\"rewritten_query\": \"<string>\", \"updated_required_fields\": [<optional array of strings or null>], \"updated_scorer_field\": \"<optional string or null>\", \"rationale\": \"<concise 1-sentence explanation>\"}";

    let mut prior_errors: Vec<String> = Vec::new();
    let mut last_failed: Option<ItemMigrationOutcome> = None;

    for attempt in 1..=2 {
        let user_payload = json!({
            "attempt": attempt,
            "surface": item.object_type,
            "object_name": item.object_name,
            "is_realtime_detection_rule": is_realtime,
            "is_hunt_required_fields_only": is_req_fields_only,
            "original_query": item.original_query,
            "original_required_fields": orig_req_fields,
            "original_scorer_field": orig_scorer_field,
            "affected_fields": item.affected_fields,
            "parser_field_diff": diff,
            "candidate_ocsf_schema_paths": sanitized_schema,
            "previous_validation_errors": prior_errors,
        });
        let prompt_str = serde_json::to_string_pretty(&user_payload).unwrap_or_default();

        let ai_res = tokio::time::timeout(
            Duration::from_secs(PIVT_MIGRATION_TIMEOUT_SECS),
            with_usage_agent(
                Some("etch_migration".to_string()),
                client.invoke(vec![Message::user(prompt_str)], system_prompt),
            ),
        )
        .await;

        let raw_reply = match ai_res {
            Ok(Ok(text)) => text,
            Ok(Err(err)) => {
                tracing::warn!(
                    item_id = %item.id,
                    attempt,
                    error = %err,
                    "pivt AI migration call failed"
                );
                prior_errors = vec![format!("AI provider error: {err}")];
                continue;
            }
            Err(_) => {
                tracing::warn!(
                    item_id = %item.id,
                    attempt,
                    "pivt AI migration call timed out"
                );
                prior_errors = vec!["AI provider request timed out".to_string()];
                continue;
            }
        };

        let Some(parsed) = parse_pivt_migration_reply(&raw_reply) else {
            prior_errors = vec![
                "Model response was not valid JSON matching {rewritten_query, updated_required_fields, rationale}"
                    .to_string(),
            ];
            continue;
        };

        let candidate_query = parsed.rewritten_query.trim().to_string();
        let req_fields = parsed.updated_required_fields.clone();
        let report = validate_rewritten_query_inner(
            state,
            tenant_id,
            scope,
            &item.object_type,
            &item.original_query,
            &candidate_query,
            req_fields.as_deref(),
            diff,
            is_realtime,
            is_req_fields_only,
        )
        .await;

        let proposed_meta = if item.object_type == "hunt"
            && (req_fields.is_some() || parsed.updated_scorer_field.is_some())
        {
            Some(json!({
                "kind": item.original_meta_json.as_ref().and_then(|m| m.get("kind")).and_then(Value::as_str).unwrap_or("pivot"),
                "required_fields": req_fields,
                "scorer_field": parsed.updated_scorer_field,
            }))
        } else {
            None
        };

        let passed = report.is_passed();
        let rationale = parsed
            .rationale
            .filter(|r| !r.trim().is_empty())
            .unwrap_or_else(|| "Rewritten and verified by pivt.".to_string());
        let outcome = ItemMigrationOutcome {
            proposed_query: Some(candidate_query),
            proposed_meta_json: proposed_meta,
            rewrite_source: Some("pivt_ai".to_string()),
            rewrite_rationale: Some(rationale),
            validation_status: if passed { "passed" } else { "failed" }.to_string(),
            validation_report: report,
        };

        if passed {
            return Some(outcome);
        }

        prior_errors = outcome.validation_report.errors.clone();
        last_failed = Some(outcome);
    }

    last_failed
}

fn build_report_service(state: &AppState) -> ReportService {
    let search = if state.nano_ocsf.is_some() {
        state.search_service.clone()
    } else {
        state.user_search_service.clone()
    };
    ReportService::with_node_id(state.pool.clone(), search, state.node_id.clone())
        .with_denied_source_audit(
            nanosiem_core::search::denied_source_audit::EmitterDeniedSourceAuditSink::new(
                state.audit_emitter.clone(),
            ),
        )
}

/// SHA-256 hex digest of raw bytes (matching `parsers_forge::yaml_content_sha256`
/// byte-for-byte without trimming for `ExpectedForgeRowState::MustMatch`).
pub(crate) fn raw_sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

/// SHA-256 hex digest of a trimmed query string for privacy-preserving audit logs (`P3`).
pub(crate) fn query_sha256_hex(query: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(query.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// Exact trimmed content comparison for optimistic content CAS (`P1-5`).
pub(crate) fn queries_match_cas(current: &str, expected: &str) -> bool {
    current.trim() == expected.trim()
}

/// Compare two `required_fields` lists for content CAS (case-preserving for `unmapped.*`).
#[cfg(feature = "enterprise")]
fn required_fields_match_cas(current: &[String], expected: &[String]) -> bool {
    let norm = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|s| normalize_impact_field_path(s))
            .filter(|s| !s.is_empty())
            .collect()
    };
    norm(current) == norm(expected)
}

#[derive(Debug)]
enum SurfaceMutationError {
    /// Stored query/fields no longer match expected content (modified concurrently
    /// before apply or edited by an analyst after promotion before rollback).
    ModifiedSince(String),
    /// Deterministic validation or compilation error safe to surface to the operator.
    ValidationFailed(String),
    /// Internal/DB failure: `raw` is logged server-side, `sanitized` is persisted in `apply_error`.
    Failed { sanitized: String, raw: String },
}

impl SurfaceMutationError {
    fn sanitized_message(&self) -> &str {
        match self {
            Self::ModifiedSince(m) | Self::ValidationFailed(m) => m.as_str(),
            Self::Failed { sanitized, .. } => sanitized.as_str(),
        }
    }

    fn raw_message(&self) -> &str {
        match self {
            Self::ModifiedSince(m) | Self::ValidationFailed(m) => m.as_str(),
            Self::Failed { raw, .. } => raw.as_str(),
        }
    }

    fn is_modified_since(&self) -> bool {
        matches!(self, Self::ModifiedSince(_))
    }
}

#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
enum SurfaceExpectation<'a> {
    ForwardApply {
        expected_query: &'a str,
        expected_meta: Option<&'a Value>,
    },
    Rollback {
        expected_query: &'a str,
        expected_meta: Option<&'a Value>,
        original_query: &'a str,
        original_meta: Option<&'a Value>,
    },
}

impl<'a> SurfaceExpectation<'a> {
    fn expected_query(&self) -> &'a str {
        match self {
            Self::ForwardApply { expected_query, .. } | Self::Rollback { expected_query, .. } => {
                expected_query
            }
        }
    }

    fn already_reverted_query(&self, current: &str) -> bool {
        match self {
            Self::ForwardApply { .. } => false,
            Self::Rollback { original_query, .. } => queries_match_cas(current, original_query),
        }
    }

    #[cfg(feature = "enterprise")]
    fn expected_req_fields(&self) -> Option<Vec<String>> {
        match self {
            Self::ForwardApply { expected_meta, .. } | Self::Rollback { expected_meta, .. } => {
                extract_meta_required_fields(*expected_meta)
            }
        }
    }

    #[cfg(feature = "enterprise")]
    fn already_reverted_req_fields(&self, current: &[String]) -> bool {
        match self {
            Self::ForwardApply { .. } => false,
            Self::Rollback {
                original_meta,
                original_query,
                ..
            } => {
                let expected_orig = extract_meta_required_fields(*original_meta).unwrap_or_else(|| {
                    original_query
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                });
                required_fields_match_cas(current, &expected_orig)
            }
        }
    }
}

/// Derive `restricted_editor` for report query updates (NAN-5039 / P2): `Some(user_id)`
/// whenever the authenticated caller has source-scope restrictions so editing a report
/// narrows future runs to the intersection of owner + editor scopes.
pub(crate) fn restricted_editor_from_auth(auth: Option<&AuthContext>) -> Option<Uuid> {
    auth.and_then(|a| {
        a.effective_viewer_scope()
            .is_artifact_restricted()
            .then(|| a.user_id())
    })
}

/// Validate a detection rule query statically (for dormant cron-less rules updated
/// directly via SQL CAS without invoking `default_updated_rule_cron`).
fn validate_dormant_detection_query(target_query: &str) -> Result<(), SurfaceMutationError> {
    let body = strip_leading_dataset(target_query);
    let ast = parse_query(body).map_err(|e| {
        SurfaceMutationError::ValidationFailed(format!("detection rule query syntax error: {e}"))
    })?;
    let profile = OcsfProfile::default();
    let errs = validate_query_fields_with_profile(&ast, Some(&profile));
    if let Some(first) = errs.first() {
        return Err(SurfaceMutationError::ValidationFailed(format!(
            "detection rule query field error: {first}"
        )));
    }
    Ok(())
}

/// Enforce fail-closed detection-rule tenant-scope authorization when a
/// user-driven caller auth context is present (`Some(caller_auth)`). Background
/// system auto-heal apply/rollback paths pass `None` symmetrically so system
/// recovery can restore unpinned default-tenant rules cleanly.
fn check_detection_rule_mutation_scope(
    rule_scope_auth: Option<&AuthContext>,
    rule_tags: &[String],
) -> Result<(), SurfaceMutationError> {
    if let Some(caller_auth) = rule_scope_auth {
        crate::handlers::detections::crud::ensure_caller_can_mutate_rule_scope(
            caller_auth,
            rule_tags,
        )
        .map_err(|e| SurfaceMutationError::Failed {
            sanitized: "detection rule is outside caller tenant scope".to_string(),
            raw: format!("detection rule tenant scope violation: {e}"),
        })?;
    }
    Ok(())
}

/// Apply one query/metadata mutation to its canonical downstream surface with
/// strict content Compare-And-Swap (`P1-5`) and surface safety invariants:
/// - Detection rules: content CAS + dormant cron-less rule non-activation guard (`P2`).
/// - Hunts: content CAS + `refuse_uncompilable_pivots` (`P1-1`).
/// - Dashboards: panel content CAS + `updated_at` optimistic concurrency + `validate_panels`.
/// - Saved searches: atomic SQL content CAS (`update_query_as_system_cas`).
/// - Reports: content CAS + `restricted_editor` propagation (`P2`).
#[allow(clippy::too_many_arguments)]
async fn apply_surface_query_mutation(
    state: &AppState,
    item: &EtchImpactItem,
    target_query: &str,
    target_meta: Option<&Value>,
    expectation: SurfaceExpectation<'_>,
    auth: Option<&AuthContext>,
    actor_id: Option<Uuid>,
    restricted_editor: Option<Uuid>,
    change_reason: &str,
) -> Result<(), SurfaceMutationError> {
    match item.object_type.as_str() {
        "detection_rule" => {
            let update = UpdateDetectionRule {
                query: Some(target_query.to_string()),
                ..Default::default()
            };
            if state.nano_ocsf.is_some() {
                let _lock = state
                    .detection_service
                    .acquire_rule_runtime_lock(item.object_id)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed acquiring detection rule lock".to_string(),
                        raw: format!("failed locking detection rule: {e}"),
                    })?;
                let old_rule = state
                    .detection_service
                    .get_rule(item.object_id)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "detection rule not found or unavailable".to_string(),
                        raw: format!("failed loading detection rule: {e}"),
                    })?;
                check_detection_rule_mutation_scope(auth, &old_rule.tags)?;
                if old_rule.archived {
                    return Err(SurfaceMutationError::ModifiedSince(
                        "detection rule was archived concurrently".to_string(),
                    ));
                }
                if expectation.already_reverted_query(&old_rule.query) {
                    return Ok(());
                }
                if !queries_match_cas(&old_rule.query, expectation.expected_query()) {
                    return Err(SurfaceMutationError::ModifiedSince(
                        "detection rule query was modified concurrently".to_string(),
                    ));
                }
                if old_rule.detection_mode == DetectionMode::RealTime {
                    crate::handlers::detections::crud::classify_realtime_for_nano(target_query)
                        .map_err(|reason| {
                            SurfaceMutationError::ValidationFailed(format!(
                                "real-time compatibility check failed: {reason}"
                            ))
                        })?;
                }
                // P2: Query-only update MUST NEVER accidentally activate a dormant
                // cron-less scheduled rule by filling in `DEFAULT_SCHEDULE_CRON`!
                if nanosiem_rules::detection::DetectionService::update_activates_schedule(
                    &old_rule, &update,
                ) {
                    validate_dormant_detection_query(target_query)?;
                    let res = sqlx::query(
                        r#"
                        UPDATE detection_rules
                           SET query = $2,
                               updated_at = NOW()
                         WHERE id = $1
                           AND archived = false
                           AND btrim(query) = btrim($3)
                        "#,
                    )
                    .bind(item.object_id)
                    .bind(target_query)
                    .bind(expectation.expected_query())
                    .execute(&state.pool)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed updating dormant detection rule query".to_string(),
                        raw: format!("dormant detection rule SQL update failed: {e}"),
                    })?;
                    if res.rows_affected() == 0 {
                        return Err(SurfaceMutationError::ModifiedSince(
                            "detection rule query was modified concurrently".to_string(),
                        ));
                    }
                    if let Ok(updated) = state.detection_service.get_rule(item.object_id).await {
                        crate::handlers::detections::crud::record_nano_rule_version(
                            &state.pool,
                            Some(&old_rule),
                            &updated,
                            actor_id,
                            change_reason,
                        )
                        .await;
                    }
                    return Ok(());
                }

                let updated = state
                    .detection_service
                    .update_rule(item.object_id, update)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed updating detection rule".to_string(),
                        raw: format!("failed updating detection rule: {e}"),
                    })?;
                crate::handlers::detections::crud::record_nano_rule_version(
                    &state.pool,
                    Some(&old_rule),
                    &updated,
                    actor_id,
                    change_reason,
                )
                .await;
                state.detection_service.sync_next_run_at(&updated).await;
                state.spawn_nano_tier0_rules_sync();
            } else {
                let old_rule = state
                    .detection_service
                    .get_rule(item.object_id)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "detection rule not found or unavailable".to_string(),
                        raw: format!("failed loading detection rule: {e}"),
                    })?;
                check_detection_rule_mutation_scope(auth, &old_rule.tags)?;
                if old_rule.archived {
                    return Err(SurfaceMutationError::ModifiedSince(
                        "detection rule was archived concurrently".to_string(),
                    ));
                }
                if expectation.already_reverted_query(&old_rule.query) {
                    return Ok(());
                }
                if !queries_match_cas(&old_rule.query, expectation.expected_query()) {
                    return Err(SurfaceMutationError::ModifiedSince(
                        "detection rule query was modified concurrently".to_string(),
                    ));
                }
                // P2: Never activate a dormant cron-less scheduled rule on query-only update!
                if nanosiem_rules::detection::DetectionService::update_activates_schedule(
                    &old_rule, &update,
                ) {
                    let _lock = state
                        .detection_service
                        .acquire_rule_runtime_lock(item.object_id)
                        .await
                        .map_err(|e| SurfaceMutationError::Failed {
                            sanitized: "failed acquiring detection rule lock".to_string(),
                            raw: format!("failed locking detection rule: {e}"),
                        })?;
                    validate_dormant_detection_query(target_query)?;
                    let res = sqlx::query(
                        r#"
                        UPDATE detection_rules
                           SET query = $2,
                               updated_at = NOW()
                         WHERE id = $1
                           AND archived = false
                           AND btrim(query) = btrim($3)
                        "#,
                    )
                    .bind(item.object_id)
                    .bind(target_query)
                    .bind(expectation.expected_query())
                    .execute(&state.pool)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed updating dormant detection rule query".to_string(),
                        raw: format!("dormant detection rule SQL update failed: {e}"),
                    })?;
                    if res.rows_affected() == 0 {
                        return Err(SurfaceMutationError::ModifiedSince(
                            "detection rule query was modified concurrently".to_string(),
                        ));
                    }
                    return Ok(());
                }

                state
                    .detection_service
                    .update_rule_with_mode(
                        item.object_id,
                        update,
                        &state.materialized_view_generator,
                        actor_id,
                    )
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed updating detection rule".to_string(),
                        raw: format!("failed updating detection rule: {e}"),
                    })?;
            }
            Ok(())
        }
        "hunt" => {
            #[cfg(feature = "enterprise")]
            {
                use nanosiem_hunts::{HuntRepository, UpdateHuntRequest};

                let repo = HuntRepository::new(state.pool.clone());
                let hunt = repo.get_hunt(item.object_id).await.map_err(|e| {
                    SurfaceMutationError::Failed {
                        sanitized: "hunt not found or unavailable".to_string(),
                        raw: format!("failed loading hunt: {e}"),
                    }
                })?;

                let req = if item.sub_object_id == "required_fields" {
                    if expectation.already_reverted_req_fields(&hunt.required_fields) {
                        return Ok(());
                    }
                    let expected_fields = expectation.expected_req_fields().unwrap_or_else(|| {
                        expectation
                            .expected_query()
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    });
                    if !required_fields_match_cas(&hunt.required_fields, &expected_fields) {
                        return Err(SurfaceMutationError::ModifiedSince(
                            "hunt required_fields were modified concurrently".to_string(),
                        ));
                    }
                    let fields = extract_meta_required_fields(target_meta).unwrap_or_else(|| {
                        target_query
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    });
                    UpdateHuntRequest {
                        required_fields: Some(fields),
                        ..Default::default()
                    }
                } else if item.sub_object_id == "sweep" {
                    if expectation.already_reverted_query(&hunt.sweep_query) {
                        return Ok(());
                    }
                    if !queries_match_cas(&hunt.sweep_query, expectation.expected_query()) {
                        return Err(SurfaceMutationError::ModifiedSince(
                            "hunt sweep query was modified concurrently".to_string(),
                        ));
                    }
                    UpdateHuntRequest {
                        sweep_query: Some(target_query.to_string()),
                        ..Default::default()
                    }
                } else {
                    let mut pivots = hunt.pivots.clone();
                    let Some(pivot) = pivots.iter_mut().find(|p| p.name == item.sub_object_id)
                    else {
                        return Err(SurfaceMutationError::ModifiedSince(format!(
                            "hunt pivot `{}` was removed or renamed concurrently",
                            item.sub_object_id
                        )));
                    };
                    if expectation.already_reverted_query(&pivot.query) {
                        return Ok(());
                    }
                    if !queries_match_cas(&pivot.query, expectation.expected_query()) {
                        return Err(SurfaceMutationError::ModifiedSince(
                            "hunt pivot query was modified concurrently".to_string(),
                        ));
                    }
                    pivot.query = target_query.to_string();
                    if let Some(req_fields) = extract_meta_required_fields(target_meta) {
                        pivot.required_fields = req_fields;
                    }
                    if let Some(scorer_field) = extract_meta_scorer_field(target_meta) {
                        if let Some(ref mut scorer) = pivot.scorer {
                            scorer.field = scorer_field;
                        }
                    }
                    // P1-1: Enforce canonical hunt pivot compiler gate before persisting.
                    crate::handlers::hunts::refuse_uncompilable_pivots(
                        state,
                        Some(&pivots),
                    )
                    .map_err(|e| {
                        SurfaceMutationError::ValidationFailed(format!(
                            "hunt pivot compilation validation failed: {e}"
                        ))
                    })?;
                    UpdateHuntRequest {
                        pivots: Some(pivots),
                        ..Default::default()
                    }
                };

                repo.update_hunt(item.object_id, &req, actor_id)
                    .await
                    .map_err(|e| SurfaceMutationError::Failed {
                        sanitized: "failed updating hunt".to_string(),
                        raw: format!("failed updating hunt: {e}"),
                    })?;
                Ok(())
            }
            #[cfg(not(feature = "enterprise"))]
            {
                let _ = (target_query, target_meta, expectation, restricted_editor, change_reason);
                Err(SurfaceMutationError::ValidationFailed(
                    "hunt migration requires nano Enterprise".to_string(),
                ))
            }
        }
        "dashboard" => {
            use nanosiem_core::db::repository::DashboardRepositoryError;

            let repo = DashboardRepository::new(state.pool.clone());
            let dashboard = repo.find_by_id(item.object_id).await.map_err(|e| {
                SurfaceMutationError::Failed {
                    sanitized: "dashboard not found or unavailable".to_string(),
                    raw: format!("failed loading dashboard: {e}"),
                }
            })?;
            let mut panels = dashboard.panels.clone();
            let arr = panels.as_array_mut().ok_or_else(|| SurfaceMutationError::Failed {
                sanitized: "dashboard panel structure is invalid".to_string(),
                raw: "dashboard panels is not a JSON array".to_string(),
            })?;
            let mut matched = false;
            for panel in arr.iter_mut() {
                if let Some(obj) = panel.as_object_mut() {
                    if obj.get("id").and_then(Value::as_str) == Some(item.sub_object_id.as_str()) {
                        let current_q = obj.get("query").and_then(Value::as_str).unwrap_or("");
                        if expectation.already_reverted_query(current_q) {
                            return Ok(());
                        }
                        if !queries_match_cas(current_q, expectation.expected_query()) {
                            return Err(SurfaceMutationError::ModifiedSince(
                                "dashboard panel query was modified concurrently".to_string(),
                            ));
                        }
                        obj.insert("query".to_string(), Value::String(target_query.to_string()));
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                return Err(SurfaceMutationError::ModifiedSince(format!(
                    "dashboard panel `{}` was removed concurrently",
                    item.sub_object_id
                )));
            }
            crate::handlers::dashboards::export::validate_panels(&panels).map_err(|e| {
                SurfaceMutationError::ValidationFailed(format!(
                    "dashboard panel validation failed: {e}"
                ))
            })?;
            let update = UpdateDashboard {
                name: None,
                description: None,
                layout: None,
                panels: Some(panels),
                refresh_interval: None,
            };
            repo.update_as_admin(item.object_id, &update, Some(dashboard.updated_at))
                .await
                .map_err(|e| match e {
                    DashboardRepositoryError::Conflict(_) => SurfaceMutationError::ModifiedSince(
                        "dashboard was modified concurrently".to_string(),
                    ),
                    other => SurfaceMutationError::Failed {
                        sanitized: "failed updating dashboard".to_string(),
                        raw: format!("failed updating dashboard: {other}"),
                    },
                })?;
            Ok(())
        }
        "saved_search" => {
            let repo = SavedSearchRepository::new(state.pool.clone());
            // Atomic SQL content CAS (`WHERE id = $1 AND btrim(query) = btrim($expected)`).
            let updated = repo
                .update_query_as_system_cas(
                    item.object_id,
                    target_query,
                    expectation.expected_query(),
                    None,
                )
                .await
                .map_err(|e| SurfaceMutationError::Failed {
                    sanitized: "failed updating saved search".to_string(),
                    raw: format!("failed updating saved search: {e}"),
                })?;
            if updated.is_some() {
                return Ok(());
            }
            // Distinguish already-reverted (on rollback), concurrent edit, or deleted row.
            match repo.find_by_id(item.object_id).await {
                Ok(existing) => {
                    if expectation.already_reverted_query(&existing.query) {
                        Ok(())
                    } else {
                        Err(SurfaceMutationError::ModifiedSince(
                            "saved search query was modified concurrently".to_string(),
                        ))
                    }
                }
                Err(_) => Err(SurfaceMutationError::Failed {
                    sanitized: "saved search no longer exists".to_string(),
                    raw: format!("saved search {} not found", item.object_id),
                }),
            }
        }
        "report" => {
            let svc = build_report_service(state);
            let existing = svc.get_definition(item.object_id).await.map_err(|e| {
                SurfaceMutationError::Failed {
                    sanitized: "report definition not found or unavailable".to_string(),
                    raw: format!("failed loading report definition: {e}"),
                }
            })?;
            let current_q = existing.source_query.as_deref().unwrap_or("");
            if expectation.already_reverted_query(current_q) {
                return Ok(());
            }
            if !queries_match_cas(current_q, expectation.expected_query()) {
                return Err(SurfaceMutationError::ModifiedSince(
                    "report query was modified concurrently".to_string(),
                ));
            }
            let update = UpdateReportDefinition {
                source_query: Some(target_query.to_string()),
                ..Default::default()
            };
            // P2 (NAN-5039): propagate `restricted_editor` whenever a source-restricted
            // human caller applies or rolls back a report query migration.
            svc.update_definition(item.object_id, update, restricted_editor)
                .await
                .map_err(|e| SurfaceMutationError::Failed {
                    sanitized: "failed updating report definition".to_string(),
                    raw: format!("failed updating report definition: {e}"),
                })?;
            Ok(())
        }
        other => Err(SurfaceMutationError::ValidationFailed(format!(
            "unsupported migration surface `{other}`"
        ))),
    }
}

fn audit_source_for_surface(surface: &str) -> AuditSource {
    match surface {
        "detection_rule" => AuditSource::Detection,
        "hunt" => AuditSource::Hunt,
        "dashboard" => AuditSource::Dashboard,
        "saved_search" => AuditSource::Search,
        "report" => AuditSource::Report,
        _ => AuditSource::Settings,
    }
}

/// Read the live query and surface metadata snapshot for an impact item from
/// its canonical backing store (`R2-P1-3`), used when resolving `modified_since`
/// items during `PUT /items/{item_id}` or `POST /migrate` so subsequent approve
/// content-CAS matches the current live artifact.
pub(crate) async fn snapshot_live_item_state(
    state: &AppState,
    item: &EtchImpactItem,
) -> Result<(String, Option<Value>), ApiError> {
    match item.object_type.as_str() {
        "detection_rule" => {
            let rule = state
                .detection_service
                .get_rule(item.object_id)
                .await
                .map_err(|e| {
                    ApiError::Conflict(format!(
                        "detection rule {} no longer exists or is unavailable: {e}",
                        item.object_id
                    ))
                })?;
            if rule.archived {
                return Err(ApiError::Conflict(format!(
                    "detection rule {} was archived and cannot be migrated",
                    item.object_id
                )));
            }
            let mode_str = match rule.detection_mode {
                DetectionMode::RealTime => "real-time",
                DetectionMode::Scheduled => "scheduled",
            };
            let mut meta = item
                .original_meta_json
                .clone()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("detection_mode".to_string(), json!(mode_str));
                obj.insert("updated_at".to_string(), json!(rule.updated_at));
            }
            Ok((rule.query, Some(meta)))
        }
        "hunt" => {
            #[cfg(feature = "enterprise")]
            {
                use nanosiem_hunts::HuntRepository;

                let repo = HuntRepository::new(state.pool.clone());
                let hunt = repo.get_hunt(item.object_id).await.map_err(|e| {
                    ApiError::Conflict(format!(
                        "hunt {} no longer exists or is unavailable: {e}",
                        item.object_id
                    ))
                })?;
                if hunt.status.eq_ignore_ascii_case("archived") {
                    return Err(ApiError::Conflict(format!(
                        "hunt {} was archived and cannot be migrated",
                        item.object_id
                    )));
                }
                if item.sub_object_id == "required_fields" {
                    let meta = json!({
                        "kind": "hunt_required_fields",
                        "required_fields": hunt.required_fields,
                        "edited_at": hunt.edited_at,
                    });
                    Ok((hunt.required_fields.join(", "), Some(meta)))
                } else if item.sub_object_id == "sweep" {
                    let meta = json!({
                        "kind": "sweep",
                        "edited_at": hunt.edited_at,
                    });
                    Ok((hunt.sweep_query, Some(meta)))
                } else {
                    let Some(pivot) = hunt.pivots.iter().find(|p| p.name == item.sub_object_id)
                    else {
                        return Err(ApiError::Conflict(format!(
                            "hunt pivot `{}` was removed or renamed concurrently",
                            item.sub_object_id
                        )));
                    };
                    let meta = json!({
                        "kind": "pivot",
                        "pivot_name": pivot.name,
                        "is_sql": pivot.is_sql(),
                        "scorer_field": pivot.scorer.as_ref().map(|s| &s.field),
                        "required_fields": pivot.required_fields,
                        "edited_at": hunt.edited_at,
                    });
                    Ok((pivot.query.clone(), Some(meta)))
                }
            }
            #[cfg(not(feature = "enterprise"))]
            {
                Err(ApiError::BadRequest(
                    "hunt migration requires nano Enterprise".to_string(),
                ))
            }
        }
        "dashboard" | "dashboard_panel" => {
            let repo = DashboardRepository::new(state.pool.clone());
            let dashboard = repo.find_by_id(item.object_id).await.map_err(|e| {
                ApiError::Conflict(format!(
                    "dashboard {} no longer exists or is unavailable: {e}",
                    item.object_id
                ))
            })?;
            let arr = dashboard.panels.as_array().ok_or_else(|| {
                ApiError::Conflict("dashboard panels structure is invalid".to_string())
            })?;
            let panel = arr
                .iter()
                .filter_map(Value::as_object)
                .find(|obj| {
                    obj.get("id").and_then(Value::as_str) == Some(item.sub_object_id.as_str())
                })
                .ok_or_else(|| {
                    ApiError::Conflict(format!(
                        "dashboard panel `{}` was removed concurrently",
                        item.sub_object_id
                    ))
                })?;
            let live_query = panel
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let is_sql = panel
                .get("queryMode")
                .and_then(Value::as_str)
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("sql"));
            let mut meta = item
                .original_meta_json
                .clone()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("panel_id".to_string(), json!(item.sub_object_id));
                obj.insert("is_sql".to_string(), json!(is_sql));
                obj.insert("updated_at".to_string(), json!(dashboard.updated_at));
            }
            Ok((live_query, Some(meta)))
        }
        "saved_search" => {
            let repo = SavedSearchRepository::new(state.pool.clone());
            let saved = repo.find_by_id(item.object_id).await.map_err(|e| {
                ApiError::Conflict(format!(
                    "saved search {} no longer exists or is unavailable: {e}",
                    item.object_id
                ))
            })?;
            let mut meta = item
                .original_meta_json
                .clone()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("updated_at".to_string(), json!(saved.updated_at));
            }
            Ok((saved.query, Some(meta)))
        }
        "report" => {
            let svc = build_report_service(state);
            let def = svc.get_definition(item.object_id).await.map_err(|e| {
                ApiError::Conflict(format!(
                    "report definition {} no longer exists or is unavailable: {e}",
                    item.object_id
                ))
            })?;
            let live_query = def.source_query.unwrap_or_default();
            let mut meta = item
                .original_meta_json
                .clone()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("updated_at".to_string(), json!(def.updated_at));
            }
            Ok((live_query, Some(meta)))
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported migration surface `{other}`"
        ))),
    }
}

/// Returns `true` when an impact item's `apply_status` means the downstream
/// artifact may have been mutated (or interrupted mid-mutation) and must be
/// reverted during rollback (`R2-P1-3`).
pub(crate) fn item_needs_rollback(apply_status: &str) -> bool {
    matches!(apply_status, "applied" | "applying" | "rollback_failed")
}

/// Apply every `breaking` impact item whose `validation_status == "passed"` and
/// `proposed_query.is_some()` through its canonical service/repository, claiming
/// each item (`pending | failed | modified_since -> applying`) while re-checking
/// parent proposal status (`promoting` / `auto_migrating`) BEFORE mutating the
/// downstream artifact (`R2-P1-3`), and emitting one audit event per updated
/// object with caller identity + SHA-256 query digests (`P3`).
pub async fn apply_validated_migrations(
    state: &AppState,
    proposal: &EtchChangeProposal,
    items: &[EtchImpactItem],
    auth: Option<&AuthContext>,
    client: Option<&ClientContext>,
) -> Result<Vec<EtchImpactItem>, ApiError> {
    let mut updated_items = Vec::with_capacity(items.len());
    let actor_id = auth.map(|a| a.user_id());
    let restricted_editor = restricted_editor_from_auth(auth);

    for item in items {
        if item.impact_severity != "breaking"
            || item.validation_status != "passed"
            || item.apply_status == "applied"
            || item.apply_status == "skipped"
        {
            updated_items.push(item.clone());
            continue;
        }
        if item.proposed_query.is_none() {
            updated_items.push(item.clone());
            continue;
        }

        // R2-P1-3: CLAIM item FIRST (`pending | failed | modified_since -> applying`)
        // AND re-verify parent proposal is STILL in `promoting` or `auto_migrating`
        // BEFORE mutating any downstream surface!
        let claimed_item = repo::cas_claim_impact_item_for_apply(
            &state.pool,
            &proposal.tenant_id,
            proposal.id,
            item.id,
        )
        .await?;

        let Some(ref proposed_query) = claimed_item.proposed_query else {
            let reverted = repo::cas_update_impact_item_apply_status(
                &state.pool,
                &proposal.tenant_id,
                claimed_item.id,
                &["applying"],
                "failed",
                Some("proposed_query missing on claimed impact item"),
                None,
            )
            .await?;
            updated_items.push(reverted);
            continue;
        };

        let effective_meta = if claimed_item.object_type == "saved_search" {
            claimed_item.original_meta_json.as_ref()
        } else {
            claimed_item
                .proposed_meta_json
                .as_ref()
                .or(claimed_item.original_meta_json.as_ref())
        };

        let expectation = SurfaceExpectation::ForwardApply {
            expected_query: &claimed_item.original_query,
            expected_meta: claimed_item.original_meta_json.as_ref(),
        };

        match apply_surface_query_mutation(
            state,
            &claimed_item,
            proposed_query,
            effective_meta,
            expectation,
            auth,
            actor_id,
            restricted_editor,
            "etch_parser_migration",
        )
        .await
        {
            Ok(()) => {
                let persisted = repo::cas_update_impact_item_apply_status(
                    &state.pool,
                    &proposal.tenant_id,
                    claimed_item.id,
                    &["applying"],
                    "applied",
                    None,
                    Some(Utc::now()),
                )
                .await?;

                let mut audit = AuditEvent::builder(
                    audit_source_for_surface(&claimed_item.object_type),
                    "etch_impact_migration_applied",
                )
                .actor(actor_id, None)
                .resource(
                    &claimed_item.object_type,
                    Some(claimed_item.object_id),
                    Some(claimed_item.object_name.clone()),
                )
                .details(json!({
                    "proposal_id": proposal.id,
                    "parser_name": proposal.parser_name,
                    "source_type": proposal.source_type,
                    "sub_object_id": claimed_item.sub_object_id,
                    "rewrite_source": claimed_item.rewrite_source,
                    "affected_fields": claimed_item.affected_fields,
                    "original_query_sha256": query_sha256_hex(&claimed_item.original_query),
                    "proposed_query_sha256": query_sha256_hex(proposed_query),
                }));
                if let Some(a) = auth {
                    audit = audit.api_key(a.api_key_id, a.api_key_name.clone());
                }
                if let Some(c) = client {
                    audit = audit.client_context(c);
                }
                state.emit_audit(audit.build());

                updated_items.push(persisted);
            }
            Err(err) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    item_id = %claimed_item.id,
                    object_type = %claimed_item.object_type,
                    object_id = %claimed_item.object_id,
                    error = %err.raw_message(),
                    "failed applying validated etch query migration"
                );
                let next_status = if err.is_modified_since() {
                    "modified_since"
                } else {
                    "failed"
                };
                let persisted = repo::cas_update_impact_item_apply_status(
                    &state.pool,
                    &proposal.tenant_id,
                    claimed_item.id,
                    &["applying"],
                    next_status,
                    Some(err.sanitized_message()),
                    None,
                )
                .await?;
                updated_items.push(persisted);
            }
        }
    }

    Ok(updated_items)
}

/// Returns `true` when the parser was already reverted to `proposal`'s prior
/// state — either recorded via `rolled_back_at` OR proven directly by the live
/// forged parser row matching `prior_yaml` (handling a crash between parser
/// revert and the `rolled_back_at` stamp during either explicit rollback or
/// fail-closed abort).
async fn parser_already_reverted_to_prior(
    pool: &PgPool,
    proposal: &EtchChangeProposal,
) -> Result<bool, ApiError> {
    if proposal.rolled_back_at.is_some() {
        return Ok(true);
    }
    let store = PgForgeRegistryStore::new(pool);
    let current = store
        .get_parser(&proposal.tenant_id, &proposal.parser_name)
        .await?;
    if proposal.prior_revision.is_none() && proposal.is_builtin_override {
        return Ok(current.is_none());
    }
    let Some(prior_yaml) = proposal.prior_yaml.as_deref() else {
        return Ok(false);
    };
    let prior_hash = raw_sha256_hex(prior_yaml);
    let candidate_hash = raw_sha256_hex(&proposal.candidate_yaml);
    if prior_hash == candidate_hash {
        return Ok(false);
    }
    Ok(current.is_some_and(|rec| {
        raw_sha256_hex(&rec.yaml_body) == prior_hash
            && proposal.promoted_revision != Some(rec.current_revision)
    }))
}

/// Pre-flight check before claiming a rollback (`P1-6`): verifies the currently
/// active forged parser revision still equals `proposal.promoted_revision` so
/// rolling back an older proposal can NEVER clobber a newer parser revision.
pub(crate) async fn verify_parser_matches_promoted_revision(
    pool: &PgPool,
    proposal: &EtchChangeProposal,
) -> Result<(), ApiError> {
    if parser_already_reverted_to_prior(pool, proposal).await? {
        // Parser was already reverted in an earlier partial rollback/abort attempt.
        return Ok(());
    }
    let Some(expected_rev) = proposal.promoted_revision else {
        return Ok(());
    };
    let store = PgForgeRegistryStore::new(pool);
    let current = store
        .get_parser(&proposal.tenant_id, &proposal.parser_name)
        .await?;
    match current {
        Some(rec) if rec.current_revision == expected_rev => Ok(()),
        Some(rec) => Err(ApiError::Conflict(format!(
            "cannot roll back proposal {}: parser `{}` is now at revision v{} (expected promoted revision v{})",
            proposal.id, proposal.parser_name, rec.current_revision, expected_rev
        ))),
        None => Err(ApiError::Conflict(format!(
            "cannot roll back proposal {}: parser `{}` no longer exists (expected promoted revision v{})",
            proposal.id, proposal.parser_name, expected_rev
        ))),
    }
}

/// [`ForgeRegistryStore`] wrapper enforcing `expected_promoted_revision` CAS
/// UNDER `parsers_forge::lock_forge_key` AND PostgreSQL's canonical
/// `pg_advisory_xact_lock` (`P1-6`) for `forge_rollback_inner` and
/// `forge_delete_inner`.
struct GuardedRollbackForgeStore<'a> {
    inner: PgForgeRegistryStore<'a>,
    expected_promoted_revision: Option<i32>,
    parser_name: String,
}

impl<'a> GuardedRollbackForgeStore<'a> {
    fn check_revision(&self, rec: Option<&ForgedParserRecord>) -> Result<(), ApiError> {
        let Some(expected_rev) = self.expected_promoted_revision else {
            return Ok(());
        };
        match rec {
            Some(cur) if cur.current_revision == expected_rev => Ok(()),
            Some(cur) => Err(ApiError::Conflict(format!(
                "stale rollback aborted for `{}`: parser is now at revision v{} (expected v{})",
                self.parser_name, cur.current_revision, expected_rev
            ))),
            None => Err(ApiError::Conflict(format!(
                "stale rollback aborted for `{}`: parser was deleted concurrently (expected v{})",
                self.parser_name, expected_rev
            ))),
        }
    }
}

#[async_trait]
impl<'a> ForgeRegistryStore for GuardedRollbackForgeStore<'a> {
    async fn upsert_parser_revision(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError> {
        self.inner.upsert_parser_revision(input).await
    }

    async fn upsert_parser_revision_exact_fingerprints(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError> {
        if let Some(expected_rev) = self.expected_promoted_revision {
            match input.expected_state.as_ref() {
                Some(ExpectedForgeRowState::RollbackFromRevision {
                    expected_current: Some((cur_rev, _, _)),
                    ..
                }) if *cur_rev == expected_rev => {}
                _ => {
                    return Err(ApiError::Conflict(format!(
                        "stale rollback aborted for `{}`: expected promoted revision v{}",
                        self.parser_name, expected_rev
                    )));
                }
            }
        }
        self.inner
            .upsert_parser_revision_exact_fingerprints(input)
            .await
    }

    async fn list_parsers(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
        self.inner.list_parsers(tenant_id).await
    }

    async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
        self.inner.list_all_parsers().await
    }

    async fn get_parser(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<Option<ForgedParserRecord>, ApiError> {
        let rec = self.inner.get_parser(tenant_id, name).await?;
        self.check_revision(rec.as_ref())?;
        Ok(rec)
    }

    async fn list_revisions(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
        self.inner.list_revisions(tenant_id, parser_name).await
    }

    async fn get_revision(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: i32,
    ) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
        self.inner
            .get_revision(tenant_id, parser_name, revision)
            .await
    }

    async fn set_status(
        &self,
        tenant_id: &str,
        name: &str,
        status: &str,
        actor: Option<&str>,
    ) -> Result<Option<ForgedParserRecord>, ApiError> {
        self.inner.set_status(tenant_id, name, status, actor).await
    }

    async fn delete_parser(
        &self,
        tenant_id: &str,
        name: &str,
        actor: Option<&str>,
        reason: &str,
    ) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
        // Executed while `forge_delete_inner` holds `lock_forge_key`.
        let cur = self.inner.get_parser(tenant_id, name).await?;
        self.check_revision(cur.as_ref())?;
        self.inner.delete_parser(tenant_id, name, actor, reason).await
    }

    async fn revert_uncommitted_promotion(
        &self,
        tenant_id: &str,
        name: &str,
        aborted_revision: i32,
        expected_aborted_yaml: Option<&str>,
        prior: Option<&ForgedParserRecord>,
    ) -> Result<(), ApiError> {
        self.inner
            .revert_uncommitted_promotion(
                tenant_id,
                name,
                aborted_revision,
                expected_aborted_yaml,
                prior,
            )
            .await
    }

    async fn link_log_source_id(
        &self,
        tenant_id: &str,
        name: &str,
        log_source_id: Uuid,
    ) -> Result<(), ApiError> {
        self.inner
            .link_log_source_id(tenant_id, name, log_source_id)
            .await
    }
}

/// Result of attempting to revert the parser revision during rollback.
enum ParserRevertResult {
    Reverted,
    RevisionConflict(String),
    Failed,
}

async fn revert_parser_with_revision_cas(
    state: &AppState,
    auth: &AuthContext,
    proposal: &EtchChangeProposal,
    reason: Option<&str>,
) -> ParserRevertResult {
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let guarded_store = GuardedRollbackForgeStore {
        inner: PgForgeRegistryStore::new(&state.pool),
        expected_promoted_revision: proposal.promoted_revision,
        parser_name: proposal.parser_name.clone(),
    };
    let rollback_reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| format!("proposal rollback: {r}"))
        .unwrap_or_else(|| format!("rollback of proposal {}", proposal.id));

    if let Some(prior_rev) = proposal.prior_revision.filter(|&r| r >= 1) {
        let req = ParsersForgeRollbackRequest {
            revision: Some(prior_rev),
            change_reason: Some(rollback_reason),
        };
        match forge_rollback_inner(
            auth,
            &proposal.parser_name,
            req,
            &base_urls,
            token.as_deref(),
            &guarded_store,
        )
        .await
        {
            Ok((status, Json(payload)))
                if status == StatusCode::OK
                    && payload.get("rolled_back").and_then(Value::as_bool) == Some(true) =>
            {
                ParserRevertResult::Reverted
            }
            Ok((status, _)) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    prior_rev,
                    status = %status,
                    "forged parser rollback did not complete cleanly"
                );
                ParserRevertResult::Failed
            }
            Err(ApiError::Conflict(msg)) => ParserRevertResult::RevisionConflict(msg),
            Err(err) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    prior_rev,
                    error = %err,
                    "failed rolling back forged parser to prior revision"
                );
                ParserRevertResult::Failed
            }
        }
    } else if proposal.is_builtin_override {
        // First-time tenant override of a global built-in parser (`prior_revision == None`):
        // removing the newly created tenant override cleanly restores the built-in parser.
        match forge_delete_inner(
            auth,
            &proposal.parser_name,
            &base_urls,
            token.as_deref(),
            &guarded_store,
        )
        .await
        {
            Ok((status, Json(payload)))
                if status == StatusCode::OK
                    && (payload.get("deleted").and_then(Value::as_bool) == Some(true)
                        || payload.get("persisted").and_then(Value::as_bool) == Some(true)) =>
            {
                ParserRevertResult::Reverted
            }
            Ok((status, _)) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    status = %status,
                    "deleting first-time built-in override did not complete cleanly"
                );
                ParserRevertResult::Failed
            }
            Err(ApiError::Conflict(msg)) => ParserRevertResult::RevisionConflict(msg),
            Err(err) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    error = %err,
                    "failed deleting first-time built-in override during proposal rollback"
                );
                ParserRevertResult::Failed
            }
        }
    } else if let Some(prior_yaml) = proposal
        .prior_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let log_source_store = ServiceLogSourceStore::new(&state.log_source_service);
        let expected_state = match proposal.promoted_revision {
            Some(exp_rev) => {
                match guarded_store
                    .inner
                    .get_parser(&proposal.tenant_id, &proposal.parser_name)
                    .await
                {
                    Ok(Some(cur)) if cur.current_revision == exp_rev => {
                        Some(ExpectedForgeRowState::MustMatch {
                            expected_revision: cur.current_revision,
                            expected_status: cur.status.clone(),
                            expected_yaml_sha256: raw_sha256_hex(&cur.yaml_body),
                        })
                    }
                    Ok(Some(cur)) => {
                        return ParserRevertResult::RevisionConflict(format!(
                            "stale rollback aborted for `{}`: parser is now at revision v{} (expected v{})",
                            proposal.parser_name, cur.current_revision, exp_rev
                        ));
                    }
                    Ok(None) => {
                        return ParserRevertResult::RevisionConflict(format!(
                            "stale rollback aborted for `{}`: parser was deleted concurrently (expected v{})",
                            proposal.parser_name, exp_rev
                        ));
                    }
                    Err(err) => {
                        tracing::warn!(
                            proposal_id = %proposal.id,
                            error = %err,
                            "failed reading forged parser before prior_yaml rollback"
                        );
                        return ParserRevertResult::Failed;
                    }
                }
            }
            None => None,
        };
        let promote_req = ParsersForgePromoteRequest {
            yaml: prior_yaml.to_string(),
            source_hint: proposal.source_hint.clone(),
            fingerprint: proposal.candidate_fingerprints.first().cloned(),
            change_reason: Some(rollback_reason),
            samples: Vec::new(),
            min_entity_coverage: None,
            log_source_id: None,
            allow_raw_vrl: false,
            backparse_recent: false,
            backparse_all_historical: false,
        };
        match forge_promote_inner_with_stores_and_backparse_guarded(
            auth,
            promote_req,
            &base_urls,
            token.as_deref(),
            Some(&guarded_store.inner),
            Some(&log_source_store),
            None,
            ForgePromoteGuardOptions {
                expected_state,
                is_builtin_override: proposal.is_builtin_override,
                is_repair: false,
                extra_fingerprints: proposal.candidate_fingerprints.clone(),
                parser_name_override: Some(proposal.parser_name.clone()),
            },
        )
        .await
        {
            Ok((status, Json(payload)))
                if status == StatusCode::OK
                    && (payload.get("promoted").and_then(Value::as_bool) == Some(true)
                        || payload.get("persisted").and_then(Value::as_bool) == Some(true)) =>
            {
                ParserRevertResult::Reverted
            }
            Ok((status, _)) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    status = %status,
                    "restoring prior_yaml during proposal rollback did not complete cleanly"
                );
                ParserRevertResult::Failed
            }
            Err(ApiError::Conflict(msg)) => ParserRevertResult::RevisionConflict(msg),
            Err(err) => {
                tracing::warn!(
                    proposal_id = %proposal.id,
                    parser_name = %proposal.parser_name,
                    error = %err,
                    "failed restoring prior_yaml during proposal rollback"
                );
                ParserRevertResult::Failed
            }
        }
    } else {
        ParserRevertResult::Failed
    }
}

/// Controls how item statuses and proposal final status are persisted during rollback.
#[derive(Debug, Clone)]
pub(crate) enum RollbackMode {
    /// Operator-initiated `POST /rollback` after atomically claiming into `rolling_back`.
    /// Only finalizes to `rolled_back` when BOTH parser revert AND every item rollback
    /// succeeded; otherwise transitions to retryable `rollback_failed` (`P1-3`).
    ExplicitRollback { prior_status: String },
    /// Fail-closed rollback triggered inside `POST /approve` or `pivt` auto-migrate when
    /// an item failed during forward apply. Resets cleanly-reverted items to `pending` so
    /// the proposal can be cleanly re-approved after conflict resolution, leaving status
    /// finalization to the caller (which transitions to `pending_review` or `rollback_failed`).
    FailClosedAbort { claimed_status: String },
}

/// Restore `original_query` / `original_meta_json` on applied impact items (with
/// post-promotion content CAS so analyst edits are NEVER clobbered, `P1-5`) and
/// revert the promoted parser revision under revision-drift CAS (`P1-6`).
pub async fn rollback_proposal_and_items(
    state: &AppState,
    auth: &AuthContext,
    proposal: &EtchChangeProposal,
    items: &[EtchImpactItem],
    reason: Option<&str>,
) -> Result<RollbackOutcome, ApiError> {
    let (prior_status, claimed) = repo::cas_claim_proposal_for_rollback(
        &state.pool,
        &proposal.tenant_id,
        proposal.id,
        repo::STALE_IN_FLIGHT_PROPOSAL_SECS,
    )
    .await?;

    // Re-read items from DB AFTER claiming rollback so any items applied right
    // before the claim are always included (`R2-P2`).
    let fresh_items = match repo::get_proposal_with_items(
        &state.pool,
        &proposal.tenant_id,
        claimed.id,
    )
    .await
    {
        Ok(Some((_, its))) => its,
        Ok(None) => items.to_vec(),
        Err(err) => {
            let restore_status = if prior_status == "rolling_back" {
                "rollback_failed"
            } else {
                prior_status.as_str()
            };
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &proposal.tenant_id,
                claimed.id,
                &["rolling_back"],
                restore_status,
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(err);
        }
    };

    rollback_claimed_proposal_and_items(
        state,
        auth,
        Some(auth),
        None,
        &claimed,
        &fresh_items,
        reason,
        RollbackMode::ExplicitRollback { prior_status },
    )
    .await
}

/// Execute rollback on a proposal already claimed into `rolling_back`, `promoting`,
/// or `auto_migrating` (`P1-3`, `P1-4`, `P1-5`, `P1-6`, `R2-P1-3`, `R2-P1-4`).
///
/// `auth` carries the actor identity for audit/parser-revert records, while
/// `rule_scope_auth` controls detection-rule tenant-scope enforcement:
/// user-driven HTTP routes pass `Some(&auth)`, whereas background system
/// auto-heal paths pass `None` (symmetric with `apply_validated_migrations`)
/// so system rollback can restore unpinned default-tenant rules cleanly.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn rollback_claimed_proposal_and_items(
    state: &AppState,
    auth: &AuthContext,
    rule_scope_auth: Option<&AuthContext>,
    client: Option<&ClientContext>,
    proposal: &EtchChangeProposal,
    items: &[EtchImpactItem],
    reason: Option<&str>,
    mode: RollbackMode,
) -> Result<RollbackOutcome, ApiError> {
    let actor_id = Some(auth.user_id());
    let restricted_editor = restricted_editor_from_auth(Some(auth));

    // Step 1: Revert parser revision FIRST under revision-drift CAS (unless already
    // reverted during an earlier partial rollback/abort attempt).
    let already_reverted = parser_already_reverted_to_prior(&state.pool, proposal)
        .await
        .unwrap_or(proposal.rolled_back_at.is_some());
    let parser_rolled_back = if already_reverted {
        true
    } else {
        match revert_parser_with_revision_cas(state, auth, proposal, reason).await {
            ParserRevertResult::Reverted => {
                // Stamp `rolled_back_at` immediately in BOTH explicit rollback
                // and fail-closed abort modes so a crash mid-item-restore still
                // knows the parser revision was already reverted.
                let stamp_status = match mode {
                    RollbackMode::ExplicitRollback { .. } => "rolling_back",
                    RollbackMode::FailClosedAbort { ref claimed_status } => claimed_status.as_str(),
                };
                if let Err(err) = repo::cas_update_proposal_status(
                    &state.pool,
                    &proposal.tenant_id,
                    proposal.id,
                    &[stamp_status, "promoting", "auto_migrating", "rolling_back"],
                    stamp_status,
                    None,
                    false,
                    Some(auth.user_id()),
                    None,
                    None,
                    false,
                    false,
                    true,
                )
                .await
                {
                    tracing::warn!(
                        proposal_id = %proposal.id,
                        error = %err,
                        "failed to stamp rolled_back_at immediately after parser revert (YAML hash fallback remains active)"
                    );
                }
                true
            }
            ParserRevertResult::RevisionConflict(msg) => {
                // Concurrent newer parser revision was promoted: abort cleanly WITHOUT
                // reverting downstream queries and restore the proposal's prior status
                // (mapping stale `rolling_back` -> `rollback_failed` so it never re-sticks).
                if let RollbackMode::ExplicitRollback { ref prior_status } = mode {
                    let restore_status = if prior_status == "rolling_back" {
                        "rollback_failed"
                    } else {
                        prior_status.as_str()
                    };
                    let _ = repo::cas_update_proposal_status(
                        &state.pool,
                        &proposal.tenant_id,
                        proposal.id,
                        &["rolling_back"],
                        restore_status,
                        None,
                        false,
                        None,
                        None,
                        None,
                        false,
                        false,
                        false,
                    )
                    .await;
                    return Err(ApiError::Conflict(msg));
                }
                false
            }
            ParserRevertResult::Failed => false,
        }
    };

    // Step 2: ONLY revert downstream items when the parser itself actually
    // reverted (`R2-P2`). Never revert rules/hunts/dashboards against a still-new
    // parser revision! When `parser_rolled_back == false`, skip Step 2 immediately
    // and transition the proposal to `rollback_failed` in Step 3.
    let mut rolled_back_items = 0usize;
    let mut failed_items = 0usize;
    let mut modified_since_items = 0usize;
    let mut next_items = Vec::with_capacity(items.len());
    let success_item_status = match mode {
        RollbackMode::ExplicitRollback { .. } => "rolled_back",
        RollbackMode::FailClosedAbort { .. } => "pending",
    };

    if !parser_rolled_back {
        tracing::warn!(
            proposal_id = %proposal.id,
            parser_name = %proposal.parser_name,
            "skipping downstream item rollback because parser revert failed; marking rollback_failed"
        );
        next_items.extend(items.iter().cloned());
    } else {
        for item in items {
            // R2-P1-3: Treat `applying` the SAME as `applied` so any item
            // interrupted or errored mid-apply gets rolled back cleanly.
            if !item_needs_rollback(&item.apply_status) {
                next_items.push(item.clone());
                continue;
            }
            // NAN-6318: leave the hunt to a caller who may change it. Counting
            // it as failed keeps the proposal open for their retry.
            if rule_scope_auth.is_some_and(|a| super::handlers::leaves_hunt_unchanged(a, item)) {
                failed_items += 1;
                next_items.push(
                    repo::cas_update_impact_item_apply_status(
                        &state.pool,
                        &proposal.tenant_id,
                        item.id,
                        &["applied", "applying", "rollback_failed"],
                        "rollback_failed",
                        Some(super::handlers::HUNT_ROLLBACK_NEEDS_FULL_SOURCE_ACCESS),
                        None,
                    )
                    .await
                    .unwrap_or_else(|_| item.clone()),
                );
                continue;
            }

            let rollback_meta = if item.object_type == "saved_search" {
                None
            } else {
                item.original_meta_json.as_ref()
            };
            let expected_proposed = item
                .proposed_query
                .as_deref()
                .unwrap_or(&item.original_query);
            let expectation = SurfaceExpectation::Rollback {
                expected_query: expected_proposed,
                expected_meta: item.proposed_meta_json.as_ref(),
                original_query: &item.original_query,
                original_meta: item.original_meta_json.as_ref(),
            };

            match apply_surface_query_mutation(
                state,
                item,
                &item.original_query,
                rollback_meta,
                expectation,
                rule_scope_auth,
                actor_id,
                restricted_editor,
                "etch_parser_migration_rollback",
            )
            .await
            {
                Ok(()) => {
                    match repo::cas_update_impact_item_apply_status(
                        &state.pool,
                        &proposal.tenant_id,
                        item.id,
                        &["applied", "applying", "rollback_failed"],
                        success_item_status,
                        None,
                        None,
                    )
                    .await
                    {
                        Ok(persisted) => {
                            rolled_back_items += 1;
                            let mut audit = AuditEvent::builder(
                                audit_source_for_surface(&item.object_type),
                                "etch_impact_migration_rolled_back",
                            )
                            .actor(actor_id, None)
                            .api_key(auth.api_key_id, auth.api_key_name.clone())
                            .resource(
                                &item.object_type,
                                Some(item.object_id),
                                Some(item.object_name.clone()),
                            )
                            .details(json!({
                                "proposal_id": proposal.id,
                                "parser_name": proposal.parser_name,
                                "sub_object_id": item.sub_object_id,
                                "affected_fields": item.affected_fields,
                                "restored_query_sha256": query_sha256_hex(&item.original_query),
                                "reason": reason,
                            }));
                            if let Some(c) = client {
                                audit = audit.client_context(c);
                            }
                            state.emit_audit(audit.build());
                            next_items.push(persisted);
                        }
                        Err(cas_err) => {
                            failed_items += 1;
                            tracing::error!(
                                proposal_id = %proposal.id,
                                item_id = %item.id,
                                error = %cas_err,
                                "failed persisting rolled-back item apply_status; continuing to Step 3 to avoid stranding rolling_back"
                            );
                            next_items.push(item.clone());
                        }
                    }
                }
                Err(err) if err.is_modified_since() => {
                    modified_since_items += 1;
                    tracing::warn!(
                        proposal_id = %proposal.id,
                        item_id = %item.id,
                        object_type = %item.object_type,
                        object_id = %item.object_id,
                        "skipped rolling back impact item because query was modified after promotion"
                    );
                    let msg = "query was modified after promotion; skipped rollback to avoid overwriting post-promotion edits";
                    match repo::cas_update_impact_item_apply_status(
                        &state.pool,
                        &proposal.tenant_id,
                        item.id,
                        &["applied", "applying", "rollback_failed"],
                        "modified_since",
                        Some(msg),
                        None,
                    )
                    .await
                    {
                        Ok(persisted) => next_items.push(persisted),
                        Err(cas_err) => {
                            failed_items += 1;
                            tracing::error!(
                                proposal_id = %proposal.id,
                                item_id = %item.id,
                                error = %cas_err,
                                "failed persisting modified_since status during rollback"
                            );
                            next_items.push(item.clone());
                        }
                    }
                }
                Err(err) => {
                    failed_items += 1;
                    tracing::warn!(
                        proposal_id = %proposal.id,
                        item_id = %item.id,
                        error = %err.raw_message(),
                        "failed rolling back applied etch migration item"
                    );
                    match repo::cas_update_impact_item_apply_status(
                        &state.pool,
                        &proposal.tenant_id,
                        item.id,
                        &["applied", "applying", "rollback_failed"],
                        "rollback_failed",
                        Some(err.sanitized_message()),
                        None,
                    )
                    .await
                    {
                        Ok(persisted) => next_items.push(persisted),
                        Err(cas_err) => {
                            tracing::error!(
                                proposal_id = %proposal.id,
                                item_id = %item.id,
                                error = %cas_err,
                                "failed persisting rollback_failed status on item"
                            );
                            next_items.push(item.clone());
                        }
                    }
                }
            }
        }

        // R2-P1-3: On clean `FailClosedAbort` (parser + all applied/applying items
        // reverted cleanly), reset any remaining `failed` items back to `pending`
        // so the next approve retry starts clean (preserving `modified_since` so
        // operators can inspect & resolve concurrent edits).
        if matches!(mode, RollbackMode::FailClosedAbort { .. }) && failed_items == 0 {
            for item in &mut next_items {
                if item.apply_status == "failed" {
                    match repo::cas_update_impact_item_apply_status(
                        &state.pool,
                        &proposal.tenant_id,
                        item.id,
                        &["failed"],
                        "pending",
                        None,
                        None,
                    )
                    .await
                    {
                        Ok(reset) => *item = reset,
                        Err(err) => {
                            tracing::warn!(
                                proposal_id = %proposal.id,
                                item_id = %item.id,
                                error = %err,
                                "failed resetting failed impact item back to pending after clean FailClosedAbort"
                            );
                        }
                    }
                }
            }
        }
    }

    // Step 3: Finalize proposal status cleanly according to rollback mode.
    let updated_proposal = match mode {
        RollbackMode::ExplicitRollback { .. } => {
            let fully_rolled_back = parser_rolled_back && failed_items == 0;
            let next_status = if fully_rolled_back {
                "rolled_back"
            } else {
                "rollback_failed"
            };
            let summary = if fully_rolled_back && modified_since_items > 0 {
                Some(format!(
                    "Rolled back parser and {rolled_back_items} migrated item(s); {modified_since_items} item(s) were modified after promotion and preserved without overwriting."
                ))
            } else if !fully_rolled_back {
                Some(format!(
                    "Rollback incomplete (parser_rolled_back={parser_rolled_back}, failed_items={failed_items}, modified_since={modified_since_items}); retry rollback to complete recovery."
                ))
            } else {
                None
            };
            repo::cas_update_proposal_status(
                &state.pool,
                &proposal.tenant_id,
                proposal.id,
                &["rolling_back"],
                next_status,
                None,
                false,
                Some(auth.user_id()),
                summary.as_deref(),
                reason.map(str::trim).filter(|s| !s.is_empty()),
                false,
                false,
                parser_rolled_back,
            )
            .await?
        }
        RollbackMode::FailClosedAbort { claimed_status } => {
            // Caller transitions `promoting` / `auto_migrating` -> `pending_review` or
            // `rollback_failed`; return the current proposal snapshot without mutating status here.
            let _ = claimed_status;
            proposal.clone()
        }
    };

    Ok(RollbackOutcome {
        proposal: updated_proposal,
        items: next_items,
        rolled_back_items,
        failed_items,
        modified_since_items,
        parser_rolled_back,
    })
}

#[cfg(test)]
mod rule_scope_tests {
    use super::*;
    use nanosiem_core::auth::permissions;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;

    fn test_auth(roles: &[&str], perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            permissions: perms.iter().map(|p| (*p).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    #[test]
    fn system_auto_heal_rollback_allows_untagged_rules_while_scoped_caller_rejects_them() {
        let untagged = vec!["mitre".to_string()];
        let acme_rule = vec!["tenant:acme".to_string()];
        let victim_rule = vec!["tenant:victim".to_string()];

        // Background system auto-heal rollback passes `rule_scope_auth = None`
        // (symmetric with `apply_validated_migrations`), so unpinned default-tenant
        // rules and tenant-pinned rules can both be restored cleanly.
        assert!(check_detection_rule_mutation_scope(None, &untagged).is_ok());
        assert!(check_detection_rule_mutation_scope(None, &acme_rule).is_ok());

        // User-driven HTTP rollback/apply passes `Some(&caller_auth)`: a tenant-scoped
        // caller (including `tenant:default` or `tenant:acme`) is still rejected on
        // untagged default-tenant rules and foreign-pinned rules.
        let acme_caller = test_auth(&["tenant:acme"], &[permissions::DETECTIONS_EDIT]);
        let default_scoped_caller = test_auth(&["tenant:default"], &[permissions::DETECTIONS_EDIT]);
        let unscoped_editor = test_auth(&["editor"], &[permissions::DETECTIONS_EDIT]);
        let platform_admin = test_auth(
            &["admin"],
            &[permissions::DETECTIONS_EDIT, permissions::SETTINGS_SYSTEM],
        );

        assert!(check_detection_rule_mutation_scope(Some(&acme_caller), &acme_rule).is_ok());
        assert!(check_detection_rule_mutation_scope(Some(&acme_caller), &untagged).is_err());
        assert!(check_detection_rule_mutation_scope(Some(&acme_caller), &victim_rule).is_err());
        assert!(
            check_detection_rule_mutation_scope(Some(&default_scoped_caller), &untagged).is_err()
        );
        assert!(check_detection_rule_mutation_scope(Some(&unscoped_editor), &untagged).is_ok());
        assert!(check_detection_rule_mutation_scope(Some(&unscoped_editor), &victim_rule).is_err());
        assert!(check_detection_rule_mutation_scope(Some(&platform_admin), &victim_rule).is_ok());
    }
}
