// SPDX-License-Identifier: AGPL-3.0-or-later

//! CRUD operations for detection rules

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, RULE_CREATED, RULE_DELETED, RULE_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::models::detection_rule::{RuleMode, Severity};
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_core::{DetectionRule, NewDetectionRule, UpdateDetectionRule};

use super::strip_comments;
use super::types::*;
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// List all detection rules
///
/// Supports filtering by:
/// - severity: Filter by severity level
/// - mode: Filter by rule mode (staging, live, alerting, paused)
/// - detection_mode: Filter by detection mode (real-time, scheduled)
///
/// Requirements: 5.5
#[utoipa::path(
    get,
    path = "/api/rules",
    tag = "detections",
    params(ListDetectionsQuery),
    responses(
        (status = 200, description = "List of detection rules", body = Vec<DetectionRule>),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_detections(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListDetectionsQuery>,
) -> Result<Json<Vec<RuleForCaller>>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let mut rules = if query.include_archived {
        let mut all = state.detection_service.list_all_rules().await?;
        if let Some(severity) = query.severity {
            all.retain(|r| r.severity == severity);
        }
        all
    } else if let Some(severity) = query.severity {
        state
            .detection_service
            .list_rules_by_severity(severity)
            .await?
    } else {
        state.detection_service.list_rules().await?
    };

    let read_scope = auth.rule_read_scope();
    rules.retain(|r| read_scope.allows(&r.tags));

    // Apply mode filter if provided
    if let Some(ref mode_str) = query.mode {
        use nanosiem_core::models::detection_rule::RuleMode;
        let filter_mode = match mode_str.to_lowercase().as_str() {
            "staging" => RuleMode::Staging,
            "live" => RuleMode::Live,
            "alerting" => RuleMode::Alerting,
            "paused" => RuleMode::Paused,
            _ => {
                return Err(ApiError::ValidationError(format!(
                    "Invalid mode: {}. Must be one of: staging, live, alerting, paused",
                    mode_str
                )));
            }
        };
        rules.retain(|r| r.mode == filter_mode);
    }

    // Apply detection_mode filter if provided
    if let Some(mode_str) = query.detection_mode {
        use nanosiem_core::models::detection_rule::DetectionMode;

        // Parse detection mode from string
        let filter_mode = match mode_str.to_lowercase().as_str() {
            "real-time" | "realtime" => DetectionMode::RealTime,
            "scheduled" => DetectionMode::Scheduled,
            _ => {
                return Err(ApiError::ValidationError(format!(
                    "Invalid detection_mode: {}. Must be one of: real-time, scheduled",
                    mode_str
                )));
            }
        };

        // Filter rules by detection mode
        rules.retain(|rule| rule.detection_mode == filter_mode);
    }

    // Demo isolation: hide rules created by other demo users
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let exclude = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if !exclude.is_empty() {
            rules.retain(|r| !exclude.contains(&r.id));
        }
    }

    Ok(Json(rules.into_iter().map(|rule| RuleForCaller::new(&auth, rule)).collect()))
}

/// Get a detection rule by ID
///
/// Returns the full detection rule including:
/// - detection_mode: Execution tier (real-time, scheduled)
/// - materialized_view_name: View name for real-time rules
///
/// A deleted (archived) rule is a 404 unless `include_archived=true`, the
/// same default as `GET /api/rules` (NAN-5672).
///
/// Requirements: 5.5
#[utoipa::path(
    get,
    path = "/api/rules/{id}",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID"),
        GetDetectionQuery
    ),
    responses(
        (status = 200, description = "Detection rule details. `match_count`, `live_match_count` and `last_match_at` are absent when the caller is denied a source", body = DetectionRule),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
        (status = 404, description = "Rule not found, or deleted (archived) and include_archived not set", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Query(query): Query<GetDetectionQuery>,
) -> Result<Json<RuleForCaller>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let rule = if query.include_archived {
        state.detection_service.get_rule(*id).await?
    } else {
        state.detection_service.get_active_rule(*id).await?
    };

    if !auth.rule_read_scope().allows(&rule.tags) {
        return Err(ApiError::NotFound("Detection rule not found".to_string()));
    }

    // Demo isolation: block access to rules created by other demo users
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let exclude = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if exclude.contains(&rule.id) {
            return Err(ApiError::NotFound("Detection rule not found".to_string()));
        }
    }

    Ok(Json(RuleForCaller::new(&auth, rule)))
}

/// Create a new detection rule
///
/// Accepts `detection_mode` field to specify execution tier:
/// - real-time: ClickHouse materialized views (10-30s latency)
/// - scheduled: Cron-based execution (continuous with */1 * * * * or custom cron;
///   without `schedule_cron` the rule gets the default */5 * * * *)
///
/// Auto-corrects real-time rules with piped commands to scheduled mode.
///
/// Requirements: 5.1, 5.5
#[utoipa::path(
    post,
    path = "/api/rules",
    tag = "detections",
    request_body = NewDetectionRule,
    responses(
        (status = 200, description = "Detection rule created successfully", body = DetectionResponse),
        (status = 400, description = "Validation error", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:create", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(mut request): Json<NewDetectionRule>,
) -> Result<Json<DetectionResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_CREATE)?;
    request.tags = reconcile_rule_tags_for_create_caller(&auth, request.tags)?;
    ensure_case_groups_in_reach(&state, &auth, &request.case_group_ids, request.case_assigned_group)
        .await?;

    // Production-activation fields require detections:promote, matching the gate
    // on update/lifecycle/bulk-update. Without it, a create-only key could mint
    // rules directly in alerting/paused/live mode, bypassing the
    // Staging -> Live -> Alerting promotion boundary (NAN-1375).
    if requires_promote_for_create(&request)
        && !auth.has_permission(permissions::DETECTIONS_PROMOTE)
    {
        return Err(ApiError::Forbidden(
            "Missing permission: detections:promote".to_string(),
        ));
    }

    // Tier enforcement: check detection rule limit
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await?;
    if tier_limits.is_enforced() {
        let rule_count = state
            .detection_service
            .list_rules()
            .await
            .map(|r| r.len() as u32)
            .unwrap_or(0);
        nanosiem_core::check_limit(
            "detection rules",
            rule_count,
            tier_limits.max_detection_rules,
            tier_limits.tier,
            "Detection rule capacity has been reached.",
        )?;
    }

    // Strip comments from the query (// and /* */ style)
    request.query = strip_comments(&request.query);

    // Auto-populate author from logged-in user if not provided
    // Note: User name is fetched from database since JWTs no longer contain PII
    if request.author.is_none() {
        if let Ok(user) = state.user_repo.get_user_by_id(auth.user_id()).await {
            request.author = Some(user.name);
        }
    }

    // Validate risk fields (Requirements: 7.2, 8.5)
    if let Err(e) = request.validate_risk_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Validate field constraints (case_visibility, lookback_minutes, folder)
    if let Err(e) = request.validate_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Validate auto-tuning fields (confidence bounds)
    if let Err(e) = request.validate_auto_tuning_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Auto-correct real-time rules whose query cannot stream in real time.
    use nanosiem_rules::detection::materialized_view::MaterializedViewGenerator;
    use nanosiem_core::models::detection_rule::DetectionMode;

    let mut warning = None;
    let nano_mode = state.nano_ocsf.is_some();

    let rule = if nano_mode {
        if request.detection_mode == Some(DetectionMode::RealTime) {
            if let Err(reason) = classify_realtime_for_nano(&request.query) {
                request.detection_mode = Some(DetectionMode::Scheduled);
                if request
                    .schedule_cron
                    .as_deref()
                    .is_none_or(|c| c.trim().is_empty())
                {
                    request.schedule_cron = Some("*/30 * * * * *".to_string());
                }
                warning = Some(format!(
                    "Detection mode automatically changed from 'real-time' to 'scheduled' ({reason}). The rule will run every 30 seconds for near-real-time detection."
                ));
                tracing::info!(
                    "Auto-corrected nanostore detection mode from real-time to scheduled for rule '{}': {}",
                    request.name,
                    reason
                );
            }
        }

        // Persist directly in PostgreSQL without ClickHouse materialized-view DDL,
        // then hot-swap the Tier-0 real-time rule registry in nanostore.
        let created = state.detection_service.create_rule(request).await?;
        state.detection_service.sync_next_run_at(&created).await;
        state.spawn_nano_tier0_rules_sync();
        created
    } else {
        tracing::info!(
            "Creating detection '{}' with detection_mode: {:?}, query has pipes: {}",
            request.name,
            request.detection_mode,
            MaterializedViewGenerator::has_piped_commands(&request.query)
        );

        if request.detection_mode == Some(DetectionMode::RealTime)
            && MaterializedViewGenerator::has_piped_commands(&request.query)
        {
            // Auto-switch to scheduled mode
            request.detection_mode = Some(DetectionMode::Scheduled);

            // Set a fast schedule if not already set (30 seconds)
            if request.schedule_cron.as_deref().is_none_or(|c| c.trim().is_empty()) {
                request.schedule_cron = Some("*/30 * * * * *".to_string());
            }

            warning = Some(
                "Detection mode automatically changed from 'real-time' to 'scheduled' because the query contains piped commands (prevalence, stats, where, etc.). Real-time detections only support simple filter queries. The rule will run every 30 seconds for near-real-time detection.".to_string()
            );

            tracing::info!(
                "Auto-corrected detection mode from real-time to scheduled for rule '{}' due to piped commands",
                request.name
            );
        }

        // NAN-1691 P1-C: an Alerting rule whose prevalence FILTER can't push into
        // ClickHouse would run the bounded-but-approximate in-memory fallback inside
        // the 1Gi jobs pod on every scheduled tick. Block it at author time; Staging/
        // Live are allowed through so authors can iterate (validation soft-warns via
        // /validate) — only Alerting runs on the jobs hot path and pages people.
        // ClickHouse-only restriction: nanostore evaluates all 8 `| prevalence` kinds
        // natively (matching `testing.rs`).
        if request.mode == Some(RuleMode::Alerting) && state.nano_ocsf.is_none() {
            let parsed = nanosiem_core::parse_query(&request.query)
                .map_err(|e| ApiError::ValidationError(format!("Invalid query: {e}")))?;
            if let Err(reason) =
                nanosiem_core::search::query_processing::check_prevalence_pushdown_eligible(&parsed)
            {
                return Err(ApiError::ValidationError(format!(
                    "This rule can't be saved in Alerting mode: {reason}"
                )));
            }
        }

        // Create rule with mode-based routing
        let created = state
            .detection_service
            .create_rule_with_mode(request, state.materialized_view_generator.as_ref())
            .await?;

        // Persist next_run_at for distributed scheduling
        state.detection_service.sync_next_run_at(&created).await;
        created
    };

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("detection_rule", Some(rule.id), Some(rule.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "severity": rule.severity,
                "detection_mode": rule.detection_mode,
                "mode": rule.mode,
            }))
            .build(),
    );

    // Track resource for demo session cleanup
    state.track_demo_resource(
        auth.user_id(),
        nanosiem_core::demo::DemoResourceType::Rule,
        rule.id,
    );

    append_canary_save_warnings(&mut warning, &rule.query, &rule.canary_events.0);

    tracing::info!(
        "Returning detection response for '{}' with warning: {:?}",
        rule.name,
        warning
    );

    Ok(Json(DetectionResponse { rule: RuleForCaller::new(&auth, rule), warning }))
}

/// Append non-blocking canary regression or OCSF 1.10 fixture notices to a rule save response (NAN-6444).
fn append_canary_save_warnings(
    warning: &mut Option<String>,
    query: &str,
    canaries: &[nanosiem_core::CanaryEventFixture],
) {
    if canaries.is_empty() {
        return;
    }
    let mut notices = Vec::new();
    let replay = nanosiem_core::evaluate_canary_events(query, canaries);
    if !replay.all_passed {
        notices.push(replay.safety_check_details());
    }
    notices.extend(nanosiem_core::canary_ocsf_warnings(canaries));
    if notices.is_empty() {
        return;
    }
    let joined = notices.join(" ");
    *warning = Some(match warning.take() {
        Some(existing) if !existing.is_empty() => format!("{existing} {joined}"),
        _ => joined,
    });
}

/// Update a detection rule
///
/// Handles detection mode transitions and updates the appropriate execution tier.
/// Auto-corrects real-time rules with piped commands to scheduled mode.
///
/// `{"archived": true}` deletes the rule exactly like `DELETE /api/rules/{id}`
/// and must be sent on its own. A deleted rule accepts only
/// `{"archived": false}`, which restores it to staging (recreating a
/// real-time rule's view). Any other update to it is a 404 (NAN-5672).
///
/// Requirements: 4.4, 5.5
#[utoipa::path(
    put,
    path = "/api/rules/{id}",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID")
    ),
    request_body = UpdateDetectionRule,
    responses(
        (status = 200, description = "Detection rule updated successfully", body = DetectionResponse),
        (status = 400, description = "Validation error", body = ErrorResponse),
        (status = 403, description = "Missing required detections edit or promote permission (archiving also needs detections:delete)", body = ErrorResponse),
        (status = 404, description = "Rule not found, or deleted (archived) and the update does not unarchive it", body = ErrorResponse),
        (status = 409, description = "Invalid state transition, or the unarchived rule's name is already taken by an active rule from the same repository", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(mut request): Json<UpdateDetectionRule>,
) -> Result<Json<DetectionResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_EDIT)?;

    // Fetch current rule state for audit diff and tenant-tag preservation checks.
    let old_rule = state.detection_service.get_rule(*id).await?;
    let raw_requested_tags = request.tags.clone();
    request.tags =
        reconcile_rule_tags_for_update_caller(&auth, &old_rule.tags, raw_requested_tags.clone())?;

    ensure_case_groups_in_reach(&state, &auth, &request.case_group_ids, request.case_assigned_group)
        .await?;

    // NAN-5672: archiving IS deleting (NAN-3816). `{"archived": true}` (the
    // console's Archive action) runs the delete teardown, so the rule is
    // stopped, its real-time view dropped and its repo import unlinked,
    // instead of flagging a still-running row.
    if request.archived == Some(true) && !old_rule.archived {
        ensure_permission(&auth, permissions::DETECTIONS_DELETE)?;
        ensure_archive_only(&request)?;
        if state.nano_ocsf.is_some() {
            archive_rule_for_nano(&state.pool, *id).await?;
            state.spawn_nano_tier0_rules_sync();
        } else {
            state
                .detection_service
                .delete_rule_with_mode(*id, state.materialized_view_generator.as_ref())
                .await?;
        }
        state.emit_audit(rule_deleted_audit_event(
            &auth,
            &client,
            *id,
            old_rule.name.clone(),
            Some(old_rule.mode),
        ));
        let rule = state.detection_service.get_rule(*id).await?;
        return Ok(Json(DetectionResponse {
            rule: RuleForCaller::new(&auth, rule),
            warning: None,
        }));
    }

    // Lifecycle / weakening fields require detections:promote, matching the
    // dedicated /pause, /resume, /promote, /demote, and /bulk-update endpoints.
    // Run before the detection_mode auto-correct so the gate sees the caller's
    // original intent, not the server-rewritten request.
    if requires_promote_for_update(&old_rule, &request)
        && !auth.has_permission(permissions::DETECTIONS_PROMOTE)
    {
        return Err(ApiError::Forbidden(
            "Missing permission: detections:promote".to_string(),
        ));
    }

    // Strip comments from the query if present (// and /* */ style)
    if let Some(ref query) = request.query {
        request.query = Some(strip_comments(query));
    }

    // Validate risk fields (Requirements: 7.2, 8.5)
    if let Err(e) = request.validate_risk_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Validate field constraints (case_visibility, lookback_minutes, folder)
    if let Err(e) = request.validate_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Validate auto-tuning fields (confidence bounds)
    if let Err(e) = request.validate_auto_tuning_fields() {
        return Err(ApiError::ValidationError(e.to_string()));
    }

    // Auto-correct real-time rules whose query cannot stream in real time.
    use nanosiem_rules::detection::materialized_view::MaterializedViewGenerator;
    use nanosiem_core::models::detection_rule::DetectionMode;

    let mut warning = None;
    let nano_mode = state.nano_ocsf.is_some();

    // NAN-5826: whether the caller named the cron (else the service default
    // applies when this update activates a schedule; see below).
    let cron_explicit = request
        .schedule_cron
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty());

    let (old_rule, rule) = if nano_mode {
        // Serialize read -> update -> version write per rule (matches `update_rule_with_mode`)
        // to eliminate concurrent TOCTOU races on baseline snapshotting and mode checks.
        let _runtime_lock = state
            .detection_service
            .acquire_rule_runtime_lock(*id)
            .await?;
        let locked_old_rule = state.detection_service.get_rule(*id).await?;
        request.tags = reconcile_rule_tags_for_update_caller(
            &auth,
            &locked_old_rule.tags,
            raw_requested_tags,
        )?;
        if requires_promote_for_update(&locked_old_rule, &request)
            && !auth.has_permission(permissions::DETECTIONS_PROMOTE)
        {
            return Err(ApiError::Forbidden(
                "Missing permission: detections:promote".to_string(),
            ));
        }

        let effective_dm = request
            .detection_mode
            .unwrap_or(locked_old_rule.detection_mode);
        let effective_query = request.query.as_deref().unwrap_or(&locked_old_rule.query);
        if effective_dm == DetectionMode::RealTime
            && (request.detection_mode == Some(DetectionMode::RealTime) || request.query.is_some())
        {
            if let Err(reason) = classify_realtime_for_nano(effective_query) {
                request.detection_mode = Some(DetectionMode::Scheduled);
                let existing_has_cron = locked_old_rule
                    .schedule_cron
                    .as_deref()
                    .is_some_and(|c| !c.trim().is_empty());
                if !cron_explicit && !existing_has_cron {
                    request.schedule_cron = Some("*/30 * * * * *".to_string());
                }
                warning = Some(format!(
                    "Detection mode automatically changed from 'real-time' to 'scheduled' ({reason}). The rule will run every 30 seconds for near-real-time detection."
                ));
                tracing::info!(
                    "Auto-corrected nanostore detection mode from real-time to scheduled for rule {}: {}",
                    id,
                    reason
                );
            }
        }

        let new_mode = request
            .detection_mode
            .unwrap_or(locked_old_rule.detection_mode);
        if new_mode == DetectionMode::RealTime {
            let effective_dataset = request
                .dataset
                .as_deref()
                .or(locked_old_rule.dataset.as_deref());
            if let Some(ds) = effective_dataset {
                let parsed_ds = nanosiem_core::query::Dataset::from_selector(ds)
                    .map_err(|e| ApiError::ValidationError(e.to_string()))?;
                if parsed_ds != nanosiem_core::query::Dataset::Logs {
                    return Err(ApiError::ValidationError(format!(
                        "dataset '{ds}' is scheduled-only (only logs rules can use real-time evaluation)"
                    )));
                }
            }
        }

        // Mirror `check_archive_transition`: unarchiving restores to staging.
        if locked_old_rule.archived && request.archived == Some(false) && request.mode.is_none() {
            request.mode = Some(RuleMode::Staging);
        }
        // Clear any legacy ClickHouse materialized_view_name when switching away from real-time.
        if locked_old_rule.detection_mode == DetectionMode::RealTime
            && new_mode == DetectionMode::Scheduled
        {
            request.materialized_view_name = Some(None);
        }

        let updated = state.detection_service.update_rule(*id, request).await?;
        let change_reason = match (locked_old_rule.detection_mode, updated.detection_mode) {
            (DetectionMode::Scheduled, DetectionMode::RealTime) => "mode_change_to_realtime",
            (DetectionMode::RealTime, DetectionMode::Scheduled) => "mode_change_to_scheduled",
            _ => "manual_edit",
        };
        record_nano_rule_version(
            &state.pool,
            Some(&locked_old_rule),
            &updated,
            Some(auth.user_id()),
            change_reason,
        )
        .await;
        state.detection_service.sync_next_run_at(&updated).await;
        state.spawn_nano_tier0_rules_sync();
        (locked_old_rule, updated)
    } else {
        // Check if query is being updated and contains piped commands
        if let Some(ref query) = request.query {
            if request.detection_mode == Some(DetectionMode::RealTime)
                && MaterializedViewGenerator::has_piped_commands(query)
            {
                // Auto-switch to scheduled mode
                request.detection_mode = Some(DetectionMode::Scheduled);

                // Set a fast schedule if not already set (30 seconds)
                if request.schedule_cron.as_deref().is_none_or(|c| c.trim().is_empty()) {
                    request.schedule_cron = Some("*/30 * * * * *".to_string());
                }

                warning = Some(
                    "Detection mode automatically changed from 'real-time' to 'scheduled' because the query contains piped commands (prevalence, stats, where, etc.). Real-time detections only support simple filter queries. The rule will run every 30 seconds for near-real-time detection.".to_string()
                );

                tracing::info!(
                    "Auto-corrected detection mode from real-time to scheduled for rule {} due to piped commands",
                    id
                );
            }
        }

        // NAN-1691 P1-C: block an update that would leave the rule in Alerting mode
        // with a non-pushable prevalence FILTER (see create handler). Uses the
        // EFFECTIVE mode/query after this update — so changing only the query of an
        // already-Alerting rule to an ineligible shape is also caught.
        // ClickHouse-only restriction: nanostore evaluates all 8 `| prevalence` kinds
        // natively (matching `testing.rs`).
        let effective_mode = request.mode.unwrap_or(old_rule.mode);
        if effective_mode == RuleMode::Alerting && state.nano_ocsf.is_none() {
            let effective_query = request.query.as_deref().unwrap_or(&old_rule.query);
            let parsed = nanosiem_core::parse_query(effective_query)
                .map_err(|e| ApiError::ValidationError(format!("Invalid query: {e}")))?;
            if let Err(reason) =
                nanosiem_core::search::query_processing::check_prevalence_pushdown_eligible(&parsed)
            {
                return Err(ApiError::ValidationError(format!(
                    "This rule can't be saved in Alerting mode: {reason}"
                )));
            }
        }

        // Update rule with mode-based routing
        let updated = state
            .detection_service
            .update_rule_with_mode(
                *id,
                request,
                state.materialized_view_generator.as_ref(),
                Some(auth.user_id()),
            )
            .await?;

        // Recompute next_run_at for distributed scheduling (sets or clears based on rule state)
        state.detection_service.sync_next_run_at(&updated).await;
        (old_rule, updated)
    };

    // Build audit diff: only include fields that actually changed
    let mut changes = serde_json::Map::new();
    if old_rule.name != rule.name {
        changes.insert(
            "name".into(),
            serde_json::json!({"from": old_rule.name, "to": rule.name}),
        );
    }
    if old_rule.query != rule.query {
        changes.insert(
            "query".into(),
            serde_json::json!({"from": old_rule.query, "to": rule.query}),
        );
    }
    if old_rule.severity != rule.severity {
        changes.insert(
            "severity".into(),
            serde_json::json!({"from": old_rule.severity, "to": rule.severity}),
        );
    }
    if old_rule.mode != rule.mode {
        changes.insert(
            "mode".into(),
            serde_json::json!({"from": old_rule.mode, "to": rule.mode}),
        );
    }
    if old_rule.detection_mode != rule.detection_mode {
        changes.insert(
            "detection_mode".into(),
            serde_json::json!({"from": old_rule.detection_mode, "to": rule.detection_mode}),
        );
    }
    if old_rule.schedule_cron != rule.schedule_cron {
        changes.insert(
            "schedule_cron".into(),
            serde_json::json!({"from": old_rule.schedule_cron, "to": rule.schedule_cron}),
        );
    }
    if schedule_activated(&old_rule, &rule) {
        // Audit the activation explicitly: the rule never ran before this.
        changes.insert(
            "schedule_activated".into(),
            serde_json::json!({
                "schedule_cron": rule.schedule_cron,
                "defaulted": !cron_explicit,
                "mode": rule.mode,
            }),
        );
        if !cron_explicit && warning.is_none() {
            warning = Some(format!(
                "This rule had no schedule and never ran. It now runs on the default schedule '{}' in {:?} mode; set schedule_cron to change it.",
                rule.schedule_cron.as_deref().unwrap_or_default(),
                rule.mode
            ));
        }
    }
    if old_rule.description != rule.description {
        changes.insert("description".into(), serde_json::json!("changed"));
    }
    if old_rule.mitre_tactics != rule.mitre_tactics {
        changes.insert(
            "mitre_tactics".into(),
            serde_json::json!({"from": old_rule.mitre_tactics, "to": rule.mitre_tactics}),
        );
    }
    if old_rule.mitre_techniques != rule.mitre_techniques {
        changes.insert(
            "mitre_techniques".into(),
            serde_json::json!({"from": old_rule.mitre_techniques, "to": rule.mitre_techniques}),
        );
    }
    if old_rule.risk_score != rule.risk_score {
        changes.insert(
            "risk_score".into(),
            serde_json::json!({"from": old_rule.risk_score, "to": rule.risk_score}),
        );
    }
    if old_rule.risk_entity_field != rule.risk_entity_field {
        changes.insert(
            "risk_entity_field".into(),
            serde_json::json!({"from": old_rule.risk_entity_field, "to": rule.risk_entity_field}),
        );
    }
    if old_rule.tags != rule.tags {
        changes.insert(
            "tags".into(),
            serde_json::json!({"from": old_rule.tags, "to": rule.tags}),
        );
    }
    if old_rule.folder != rule.folder {
        changes.insert(
            "folder".into(),
            serde_json::json!({"from": old_rule.folder, "to": rule.folder}),
        );
    }
    if old_rule.canary_events.0 != rule.canary_events.0 {
        changes.insert(
            "canary_events".into(),
            serde_json::json!({
                "from_count": old_rule.canary_events.0.len(),
                "to_count": rule.canary_events.0.len(),
            }),
        );
    }

    append_canary_save_warnings(&mut warning, &rule.query, &rule.canary_events.0);

    // Emit audit event with diff
    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULE_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("detection_rule", Some(rule.id), Some(rule.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "changes": changes,
            }))
            .build(),
    );

    Ok(Json(DetectionResponse { rule: RuleForCaller::new(&auth, rule), warning }))
}

// NAN-3816: delete archives instead of erasing, parity with hosted.
/// Delete (archive) a detection rule
///
/// Tears down the rule's execution tier, then archives it (same as hosted):
/// the rule never runs again and is hidden from default lists
/// (`GET /api/rules?include_archived=true` shows it), while its matches,
/// alerts and statistics keep their rule reference. Deleting an archived
/// rule returns 404 and changes nothing.
#[utoipa::path(
    delete,
    path = "/api/rules/{id}",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID")
    ),
    responses(
        (status = 200, description = "Detection rule archived; match and alert history kept", body = inline(Object)),
        (status = 403, description = "Missing permission: detections:delete", body = ErrorResponse),
        (status = 404, description = "Rule not found or already archived", body = ErrorResponse),
        (status = 409, description = "Rule is finishing an active execution; retry deletion", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_DELETE)?;

    // Fetch existing rule BEFORE deleting so we enforce tenant-scope ownership
    // and capture rule name + mode for audit.
    let existing_rule = state.detection_service.get_rule(*id).await?;
    ensure_caller_can_mutate_rule_scope(&auth, &existing_rule.tags)?;
    let (rule_name, rule_mode) = (existing_rule.name, Some(existing_rule.mode));

    // Tear down the execution tier, then archive (history is kept)
    if state.nano_ocsf.is_some() {
        archive_rule_for_nano(&state.pool, *id).await?;
        state.spawn_nano_tier0_rules_sync();
    } else {
        state
            .detection_service
            .delete_rule_with_mode(*id, state.materialized_view_generator.as_ref())
            .await?;
    }

    // Emit audit event
    state.emit_audit(rule_deleted_audit_event(
        &auth,
        &client,
        *id,
        rule_name,
        rule_mode,
    ));

    Ok(Json(serde_json::json!({"deleted": true, "archived": true})))
}

/// Classify whether a detection query is eligible for native `nanostore` Tier-0
/// real-time in-flight evaluation (`< 50 ms`, zero ClickHouse MV).
pub(crate) fn classify_realtime_for_nano(query: &str) -> Result<(), String> {
    use nanosiem_search::nano_ocsf::signals::{classify_npl_tier, DetectionTier};

    match classify_npl_tier(query, 1) {
        Ok(DetectionTier::Tier0Realtime) => Ok(()),
        Ok(DetectionTier::Tier1Scheduled) => Err(
            "query uses aggregations, joins, or stateful cross-event stages that run on the Tier-1 scheduled engine"
                .to_string(),
        ),
        Err(err) => Err(format!(
            "query cannot compile for Tier-0 real-time evaluation ({err})"
        )),
    }
}

/// Quiesce and archive a detection rule directly in PostgreSQL without ClickHouse
/// materialized-view DDL (used when `state.nano_ocsf.is_some()`).
async fn archive_rule_for_nano(pool: &sqlx::PgPool, id: uuid::Uuid) -> Result<(), ApiError> {
    use nanosiem_core::db::repository::DetectionRuleRepository;
    use nanosiem_core::DetectionError;

    let repo = DetectionRuleRepository::new(pool.clone());
    let rule = repo.find_by_id(id).await.map_err(DetectionError::from)?;
    if rule.archived {
        return Err(DetectionError::RuleNotFound(id).into());
    }
    if !repo
        .quiesce_for_delete(id)
        .await
        .map_err(DetectionError::from)?
    {
        return Err(DetectionError::RuleExecuting(id).into());
    }
    if !repo
        .archive_for_delete(id)
        .await
        .map_err(DetectionError::from)?
    {
        return Err(DetectionError::RuleNotFound(id).into());
    }
    Ok(())
}

/// Best-effort rule version history write after a `nano/spool`-mode PG update
/// (mirrors `DetectionService::create_version_entry_with_baseline`).
///
/// If the rule currently has zero version rows, atomically snapshots `baseline`
/// as inactive `v1` (`initial_creation`) first so the first edit lands as `v2`
/// and remains revertible.
pub(crate) async fn record_nano_rule_version(
    pool: &sqlx::PgPool,
    baseline: Option<&DetectionRule>,
    rule: &DetectionRule,
    created_by: Option<uuid::Uuid>,
    change_reason: &str,
) {
    use nanosiem_rules::tuning::types::RuleVersion;
    use nanosiem_rules::tuning::versions::RuleVersionManager;

    let baseline_version = baseline.map(RuleVersion::baseline_from_rule);
    let version = RuleVersion::from_rule(rule, created_by, change_reason, true, None);

    if let Err(e) = RuleVersionManager::new(pool.clone())
        .create_version_with_baseline(baseline_version, version)
        .await
    {
        tracing::warn!(
            rule_id = %rule.id,
            reason = change_reason,
            error = %e,
            "Failed to record rule version in nano/spool mode"
        );
    }
}

/// Enforce fail-closed tenant-scope ownership before any mutation of an existing
/// detection rule (DELETE, PUT, lifecycle pause/resume/promote/demote, circuit
/// breaker reset, bulk-update, version revert, retro-hunt update, manual trigger).
///
/// Delegates to the single canonical [`nanosiem_core::auth::check_caller_can_mutate_rule_scope`]:
/// - Malformed/conflicting caller tenant -> `403 Forbidden`.
/// - Tenant-scoped caller (`Some(caller_tid)`): allowed ONLY if the rule is pinned to
///   `caller_tid` (`Some(caller_tid)`). Rejects foreign-pinned, unpinned/default-tenant,
///   and malformed-sentinel rules with `403 Forbidden`.
/// - Unscoped caller without `settings:system`: allowed ONLY on unpinned rules (`None`).
/// - Unscoped `settings:system` admin: allowed.
pub(crate) fn ensure_caller_can_mutate_rule_scope(
    auth: &AuthContext,
    rule_tags: &[String],
) -> Result<(), ApiError> {
    let caller_tenant = auth.explicit_tenant_id();
    let is_unscoped_system_admin =
        auth.has_permission(permissions::SETTINGS_SYSTEM) && caller_tenant.is_none();
    nanosiem_core::auth::check_caller_can_mutate_rule_scope(
        rule_tags,
        caller_tenant.as_deref(),
        is_unscoped_system_admin,
    )
    .map_err(|e| ApiError::Forbidden(e.to_string()))
}

/// The groups a rule's cases are shared with or assigned to.
pub(super) async fn ensure_case_groups_in_reach(
    state: &AppState,
    auth: &AuthContext,
    shared_with: &Option<Vec<uuid::Uuid>>,
    assigned_to: Option<uuid::Uuid>,
) -> Result<(), ApiError> {
    let mut groups = shared_with.clone().unwrap_or_default();
    groups.extend(assigned_to);
    auth.ensure_groups_in_reach(&state.pool, &groups).await
}

/// 404 unless the caller may read rule `rule_id`: a tenant-scoped caller sees
/// only rules pinned to its own tenant (NAN-6308). A hidden rule and a missing
/// one give the same answer. No query for callers without a tenant claim.
pub(crate) async fn ensure_rule_visible(
    pool: &sqlx::PgPool,
    auth: &AuthContext,
    rule_id: uuid::Uuid,
) -> Result<(), ApiError> {
    if auth.rule_read_scope().allows_rule(pool, rule_id).await? {
        Ok(())
    } else {
        Err(ApiError::NotFound("Detection rule not found".to_string()))
    }
}

/// [`ensure_rule_visible`] for the rule behind a stored detection match.
pub(super) async fn ensure_match_visible(
    pool: &sqlx::PgPool,
    auth: &AuthContext,
    match_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let scope = auth.rule_read_scope();
    if scope.is_unrestricted() {
        return Ok(());
    }
    let rule_id: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT rule_id FROM detection_matches WHERE id = $1")
            .bind(match_id)
            .fetch_optional(pool)
            .await?;
    match rule_id {
        Some(rule_id) if scope.allows_rule(pool, rule_id).await? => Ok(()),
        _ => Err(ApiError::NotFound(format!("Match not found: {match_id}"))),
    }
}

/// Validate and canonicalize detection-rule tags on CREATE / IMPORT using the
/// single canonical parser in [`nanosiem_core::auth::reconcile_rule_tags_for_create`].
///
/// - Tenant-scoped callers (`auth.explicit_tenant_id() == Some(tid)`): reject any
///   foreign or malformed reserved `tenant:` / `tenant=` tag (including whitespace
///   variants like `"tenant :victim"`) and server-stamp canonical `tenant:<tid>` so
///   scoped authors' rules are always pinned to their own tenant.
/// - Unscoped callers without `settings:system`: reject any reserved tenant tag.
/// - Unscoped `settings:system` admins: allow valid non-conflicting tenant tags;
///   reject malformed/conflicting tags.
pub(crate) fn reconcile_rule_tags_for_create_caller(
    auth: &AuthContext,
    tags: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, ApiError> {
    let caller_tenant = auth.explicit_tenant_id();
    let is_unscoped_system_admin =
        auth.has_permission(permissions::SETTINGS_SYSTEM) && caller_tenant.is_none();
    nanosiem_core::auth::reconcile_rule_tags_for_create(
        tags,
        caller_tenant.as_deref(),
        is_unscoped_system_admin,
    )
    .map_err(|e| ApiError::Forbidden(e.to_string()))
}

/// Validate and reconcile detection-rule tags on UPDATE using the single canonical
/// parser in [`nanosiem_core::auth::reconcile_rule_tags_for_update`], ensuring no
/// non-platform caller can ever add, change, or strip a rule's `rule_tenant_scope`.
pub(super) fn reconcile_rule_tags_for_update_caller(
    auth: &AuthContext,
    existing_tags: &[String],
    requested_tags: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, ApiError> {
    let caller_tenant = auth.explicit_tenant_id();
    let is_unscoped_system_admin =
        auth.has_permission(permissions::SETTINGS_SYSTEM) && caller_tenant.is_none();
    nanosiem_core::auth::reconcile_rule_tags_for_update(
        existing_tags,
        requested_tags,
        caller_tenant.as_deref(),
        is_unscoped_system_admin,
    )
    .map_err(|e| ApiError::Forbidden(e.to_string()))
}

/// An archive request carries nothing else, because the archive runs the
/// delete teardown and an archived rule takes no further edits. `mode:
/// "staging"` is tolerated, since the archive parks the rule there anyway.
pub(super) fn ensure_archive_only(request: &UpdateDetectionRule) -> Result<(), ApiError> {
    let value = serde_json::to_value(request)
        .map_err(|e| ApiError::InternalError(format!("Failed to read update: {e}")))?;
    let extra: Vec<&str> = value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, v)| {
            !v.is_null()
                && key.as_str() != "archived"
                && !(key.as_str() == "mode" && v.as_str() == Some("staging"))
        })
        .map(|(key, _)| key.as_str())
        .collect();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(ApiError::ValidationError(format!(
            "Archiving a rule deletes it; send other changes separately (got: {})",
            extra.join(", ")
        )))
    }
}

/// The audit record for a rule delete (archive). Built separately so the
/// event shape is unit-tested without a full `AppState` (NAN-5672).
pub(super) fn rule_deleted_audit_event(
    auth: &AuthContext,
    client: &ClientContext,
    rule_id: uuid::Uuid,
    rule_name: String,
    rule_mode: Option<RuleMode>,
) -> AuditEvent {
    AuditEvent::builder(AuditSource::Detection, RULE_DELETED)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("detection_rule", Some(rule_id), Some(rule_name))
        .client_context(client)
        .details(serde_json::json!({"mode": rule_mode, "archived": true}))
        .build()
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Informational => 0,
    }
}

/// Returns true when a create request asks for anything beyond an inert
/// staging rule, which should be gated on `detections:promote` rather than
/// `detections:create` (NAN-1375). Mirrors `requires_promote_for_update`:
/// the promotion boundary is meaningless if it can be skipped at creation.
///
/// Authoring fields (schedule, severity, lookback, auto-tuning) are NOT gated
/// here — a staging rule never executes, and promoting it later still requires
/// `detections:promote`, at which point those fields are under review. On
/// update they stay gated because there they can weaken an already-live rule.
pub(super) fn requires_promote_for_create(req: &NewDetectionRule) -> bool {
    use nanosiem_core::models::detection_rule::DetectionMode;

    // Creating directly in live/alerting/paused skips the promotion boundary.
    if let Some(mode) = req.mode {
        if mode != RuleMode::Staging {
            return true;
        }
    }
    // Production activation: takes effect the moment the rule is promoted.
    if req.realtime_enabled == Some(true) {
        return true;
    }
    // Real-time mode provisions a ClickHouse materialized view at create time.
    if req.detection_mode == Some(DetectionMode::RealTime) {
        return true;
    }
    false
}

/// NAN-5826: the update started a rule executing on a schedule: it was a
/// scheduled rule with no cron (absent or blank), and it is now a scheduled,
/// Live or Alerting rule with one. Inert Staging/Paused rules and real-time
/// rules (already running through their view) are not activations.
/// Drives the `schedule_activated` audit entry and the default-cron warning.
pub(super) fn schedule_activated(old: &DetectionRule, new: &DetectionRule) -> bool {
    use nanosiem_core::models::detection_rule::DetectionMode;
    let has_cron = |r: &DetectionRule| r.schedule_cron.as_deref().is_some_and(|c| !c.trim().is_empty());
    old.detection_mode == DetectionMode::Scheduled
        && !has_cron(old)
        && !new.archived
        && new.detection_mode == DetectionMode::Scheduled
        && matches!(new.mode, RuleMode::Live | RuleMode::Alerting)
        && has_cron(new)
}

/// Returns true when the request mutates a field that should be gated on
/// `detections:promote` rather than `detections:edit`. The dedicated lifecycle
/// endpoints (pause/resume/promote/demote/bulk-update) already require promote;
/// this helper enforces the same boundary on the generic update path.
fn requires_promote_for_update(old: &DetectionRule, req: &UpdateDetectionRule) -> bool {
    if let Some(new_mode) = req.mode {
        if new_mode != old.mode {
            return true;
        }
    }
    if let Some(new_dm) = req.detection_mode {
        if new_dm != old.detection_mode {
            return true;
        }
    }
    if let Some(new_rt) = req.realtime_enabled {
        if new_rt != old.realtime_enabled {
            return true;
        }
    }
    // A blank cron keeps the stored one (NAN-5826), so it changes nothing.
    if let Some(new_cron) = req.schedule_cron.as_deref().filter(|c| !c.trim().is_empty()) {
        if Some(new_cron) != old.schedule_cron.as_deref() {
            return true;
        }
    }
    // NAN-5826: giving a cron-less Live/Alerting scheduled rule its first
    // schedule (the caller's or the default one the service fills in) starts
    // it running on the spot: a promotion, even on a metadata-only edit.
    if nanosiem_rules::detection::DetectionService::update_activation_needs_promote(old, req) {
        return true;
    }
    if let Some(new_sev) = req.severity {
        if severity_rank(new_sev) < severity_rank(old.severity) {
            return true;
        }
    }
    if let Some(new_archived) = req.archived {
        if new_archived != old.archived {
            return true;
        }
    }
    if let Some(new_lookback) = req.lookback_minutes {
        match old.lookback_minutes {
            Some(old_lookback) if new_lookback < old_lookback => return true,
            None => return true,
            _ => {}
        }
    }
    if matches!(req.auto_tuning_enabled, Some(false)) && old.auto_tuning_enabled {
        return true;
    }
    if matches!(req.auto_tuning_critical, Some(false)) && old.auto_tuning_critical {
        return true;
    }
    // The generic rule route has no atomically locked view of auto_apply_enabled.
    // Gate every threshold write here so an editor cannot race or bypass the
    // state-aware authorization in /api/tuning/settings/:rule_id.
    if req.auto_tuning_min_confidence.is_some() {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode};
    use uuid::Uuid;

    fn baseline_rule() -> DetectionRule {
        DetectionRule {
            id: Uuid::new_v4(),
            name: "test".into(),
            description: None,
            query: "*".into(),
            severity: Severity::High,
            mitre_tactics: vec![],
            mitre_techniques: vec![],
            schedule_cron: Some("*/1 * * * *".into()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec![],
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(vec![]),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(60),
            dataset: None,
            auto_tuning_enabled: true,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: true,
            auto_tuning_disabled_until: None,
            case_visibility: "public".into(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".into(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".into(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        }
    }

    #[test]
    fn benign_edits_do_not_require_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            name: Some("renamed".into()),
            description: Some("new desc".into()),
            query: Some("error".into()),
            mitre_tactics: Some(vec!["TA0001".into()]),
            tags: Some(vec!["new-tag".into()]),
            risk_score: Some(75),
            folder: Some("network".into()),
            alert_mode: Some(AlertMode::PerEvent),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn severity_upgrade_does_not_require_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            severity: Some(Severity::Critical),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn severity_downgrade_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            severity: Some(Severity::Informational),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn mode_change_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            mode: Some(RuleMode::Live),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn mode_unchanged_does_not_require_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            mode: Some(RuleMode::Alerting),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn schedule_cron_change_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            schedule_cron: Some("0 0 1 1 *".into()),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    /// NAN-5826 (review P1): a metadata-only edit of a cron-less Live or
    /// Alerting scheduled rule activates its schedule (the service fills in
    /// the default), so it starts running: a promotion.
    #[test]
    fn activating_a_cronless_live_or_alerting_rule_requires_promote() {
        for mode in [RuleMode::Live, RuleMode::Alerting] {
            let old = DetectionRule {
                schedule_cron: None,
                mode,
                ..baseline_rule()
            };
            let typo_fix = UpdateDetectionRule {
                description: Some("typo fix".into()),
                ..Default::default()
            };
            assert!(requires_promote_for_update(&old, &typo_fix), "{mode:?} metadata edit");
            let blank = UpdateDetectionRule {
                schedule_cron: Some("  ".into()),
                ..Default::default()
            };
            assert!(requires_promote_for_update(&old, &blank), "{mode:?} blank cron");
        }
    }

    #[test]
    fn a_cronless_staging_or_paused_rule_edit_needs_no_promote() {
        for mode in [RuleMode::Staging, RuleMode::Paused] {
            let old = DetectionRule {
                schedule_cron: None,
                mode,
                ..baseline_rule()
            };
            let req = UpdateDetectionRule {
                description: Some("typo fix".into()),
                ..Default::default()
            };
            assert!(!requires_promote_for_update(&old, &req), "{mode:?}");
        }
    }

    #[test]
    fn a_cronless_realtime_rule_edit_needs_no_promote() {
        let old = DetectionRule {
            schedule_cron: None,
            detection_mode: DetectionMode::RealTime,
            ..baseline_rule()
        };
        let req = UpdateDetectionRule {
            description: Some("typo fix".into()),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    fn rule_with(mode: RuleMode, dm: DetectionMode, cron: Option<&str>) -> DetectionRule {
        DetectionRule {
            mode,
            detection_mode: dm,
            schedule_cron: cron.map(str::to_string),
            ..baseline_rule()
        }
    }

    /// NAN-5826 (review round 2): the audit entry and warning fire exactly
    /// when a rule that will execute goes from no cron to a cron.
    #[test]
    fn schedule_activated_fires_only_for_executing_rules() {
        use DetectionMode::{RealTime, Scheduled};
        let cron = Some("*/5 * * * *");
        // Live/Alerting, from absent or blank cron: fires.
        for mode in [RuleMode::Live, RuleMode::Alerting] {
            for before in [None, Some(""), Some("   ")] {
                assert!(
                    schedule_activated(&rule_with(mode, Scheduled, before), &rule_with(mode, Scheduled, cron)),
                    "{mode:?} from {before:?}"
                );
            }
        }
        // A cron-less staging rule promoted in the same edit: fires.
        assert!(schedule_activated(
            &rule_with(RuleMode::Staging, Scheduled, None),
            &rule_with(RuleMode::Alerting, Scheduled, cron)
        ));
        // Inert modes: no.
        for mode in [RuleMode::Staging, RuleMode::Paused] {
            assert!(!schedule_activated(&rule_with(mode, Scheduled, None), &rule_with(mode, Scheduled, cron)), "{mode:?}");
        }
        // Real-time -> scheduled: the rule was already running; no.
        assert!(!schedule_activated(
            &rule_with(RuleMode::Live, RealTime, None),
            &rule_with(RuleMode::Live, Scheduled, cron)
        ));
        // Had a cron already, or still none, or ended real-time / deleted: no.
        assert!(!schedule_activated(
            &rule_with(RuleMode::Live, Scheduled, Some("0 * * * *")),
            &rule_with(RuleMode::Live, Scheduled, cron)
        ));
        assert!(!schedule_activated(
            &rule_with(RuleMode::Live, Scheduled, None),
            &rule_with(RuleMode::Live, Scheduled, Some(" "))
        ));
        assert!(!schedule_activated(
            &rule_with(RuleMode::Live, Scheduled, None),
            &rule_with(RuleMode::Live, RealTime, cron)
        ));
        let deleted = DetectionRule { archived: true, ..rule_with(RuleMode::Live, Scheduled, cron) };
        assert!(!schedule_activated(&rule_with(RuleMode::Live, Scheduled, None), &deleted));
    }

    /// A blank cron keeps the stored one, so it is not a schedule change.
    #[test]
    fn a_blank_cron_on_a_scheduled_rule_is_not_a_change() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            schedule_cron: Some(String::new()),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn detection_mode_change_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            detection_mode: Some(DetectionMode::RealTime),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn realtime_toggle_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            realtime_enabled: Some(true),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn archive_change_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            archived: Some(true),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn lookback_reduction_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            lookback_minutes: Some(15),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn lookback_increase_does_not_require_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            lookback_minutes: Some(120),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn disable_auto_tuning_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            auto_tuning_enabled: Some(false),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn enable_auto_tuning_does_not_require_promote() {
        let mut old = baseline_rule();
        old.auto_tuning_enabled = false;
        let req = UpdateDetectionRule {
            auto_tuning_enabled: Some(true),
            ..Default::default()
        };
        assert!(!requires_promote_for_update(&old, &req));
    }

    #[test]
    fn clear_critical_flag_requires_promote() {
        let old = baseline_rule();
        let req = UpdateDetectionRule {
            auto_tuning_critical: Some(false),
            ..Default::default()
        };
        assert!(requires_promote_for_update(&old, &req));
    }

    #[test]
    fn generic_confidence_update_always_requires_promote() {
        let old = baseline_rule();
        for confidence in [0.1, old.auto_tuning_min_confidence, 0.95] {
            let req = UpdateDetectionRule {
                auto_tuning_min_confidence: Some(confidence),
                ..Default::default()
            };
            assert!(requires_promote_for_update(&old, &req));
        }
    }

    fn baseline_new_rule() -> NewDetectionRule {
        NewDetectionRule {
            name: "test".into(),
            description: None,
            query: "*".into(),
            severity: Severity::High,
            mitre_tactics: None,
            mitre_techniques: None,
            schedule_cron: Some("*/1 * * * *".into()),
            mode: None,
            narrative: None,
            reference_url: None,
            author: None,
            tags: None,
            ai_generated: None,
            realtime_enabled: None,
            detection_mode: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: None,
            lookback_minutes: Some(60),
            dataset: None,
            auto_tuning_enabled: None,
            auto_tuning_min_confidence: None,
            auto_tuning_critical: None,
            ai_triage_hints: None,
            folder: None,
            case_visibility: None,
            case_group_ids: None,
            case_assigned_group: None,
            alert_mode: None,
            playbook_selector_mode: None,
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            alert_cooldown_minutes: None,
            baseline_version: None,
            canary_events: None,
        }
    }

    #[test]
    fn create_without_mode_does_not_require_promote() {
        assert!(!requires_promote_for_create(&baseline_new_rule()));
    }

    #[test]
    fn create_explicit_staging_does_not_require_promote() {
        let mut req = baseline_new_rule();
        req.mode = Some(RuleMode::Staging);
        assert!(!requires_promote_for_create(&req));
    }

    #[test]
    fn create_in_alerting_requires_promote() {
        let mut req = baseline_new_rule();
        req.mode = Some(RuleMode::Alerting);
        assert!(requires_promote_for_create(&req));
    }

    #[test]
    fn create_in_paused_requires_promote() {
        let mut req = baseline_new_rule();
        req.mode = Some(RuleMode::Paused);
        assert!(requires_promote_for_create(&req));
    }

    #[test]
    fn create_in_live_requires_promote() {
        let mut req = baseline_new_rule();
        req.mode = Some(RuleMode::Live);
        assert!(requires_promote_for_create(&req));
    }

    #[test]
    fn create_with_realtime_enabled_requires_promote() {
        let mut req = baseline_new_rule();
        req.realtime_enabled = Some(true);
        assert!(requires_promote_for_create(&req));
    }

    #[test]
    fn create_with_realtime_disabled_does_not_require_promote() {
        let mut req = baseline_new_rule();
        req.realtime_enabled = Some(false);
        assert!(!requires_promote_for_create(&req));
    }

    #[test]
    fn create_with_realtime_detection_mode_requires_promote() {
        let mut req = baseline_new_rule();
        req.detection_mode = Some(DetectionMode::RealTime);
        assert!(requires_promote_for_create(&req));
    }

    #[test]
    fn create_with_scheduled_detection_mode_does_not_require_promote() {
        let mut req = baseline_new_rule();
        req.detection_mode = Some(DetectionMode::Scheduled);
        assert!(!requires_promote_for_create(&req));
    }

    #[test]
    fn create_authoring_fields_do_not_require_promote() {
        // Schedule / severity / lookback / auto-tuning are reviewed at
        // promotion time; a staging rule never executes.
        let mut req = baseline_new_rule();
        req.schedule_cron = Some("*/30 * * * * *".into());
        req.severity = Severity::Informational;
        req.lookback_minutes = Some(5);
        req.auto_tuning_enabled = Some(false);
        req.auto_tuning_critical = Some(false);
        assert!(!requires_promote_for_create(&req));
    }

    #[test]
    fn nano_realtime_classifier_accepts_stateless_ocsf_filters_and_rejects_pipes() {
        assert!(classify_realtime_for_nano(
            r#"class_uid = 1007 AND process.name = "powershell.exe""#
        )
        .is_ok());
        assert!(classify_realtime_for_nano(
            r#"class_uid = 3002 AND status_id = 2 | stats count by actor.user.name | where count > 5"#
        )
        .is_err());
        assert!(classify_realtime_for_nano(
            r#"class_uid = 4001 | prevalence field=src_endpoint.ip"#
        )
        .is_err());
    }

    fn test_auth(roles: &[&str], perms: &[&str]) -> AuthContext {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;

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
    fn tenant_tags_enforced_across_create_update_and_whitespace_variants() {
        use nanosiem_core::auth::{is_reserved_tenant_tag, rule_tenant_scope_from_tags};

        let spoofed_foreign_tags = [
            "tenant:victim",
            "tenant=victim",
            "tenant :victim",
            "tenant  =victim",
            "TENANT\t:victim",
            "  TeNaNt = victim  ",
            "tenant:",
            "tenant :",
            "tenant=",
            "tenant=..",
        ];

        // Every variant above MUST be recognized by the shared canonical predicate
        // (zero parser differential with `nanosiem_search::nano_ocsf::signals::rule_tenant_scope`).
        for tag in spoofed_foreign_tags {
            assert!(
                is_reserved_tenant_tag(tag),
                "shared parser must recognize reserved tag {tag:?}"
            );
        }

        // 1. Normal unscoped detections:create / detections:edit caller without settings:system.
        let normal_editor = test_auth(
            &["editor"],
            &[permissions::DETECTIONS_CREATE, permissions::DETECTIONS_EDIT],
        );
        for tag in spoofed_foreign_tags {
            let tags = vec!["mitre".to_string(), tag.to_string()];
            assert!(
                matches!(
                    reconcile_rule_tags_for_create_caller(&normal_editor, Some(tags.clone())),
                    Err(ApiError::Forbidden(_))
                ),
                "normal editor must not attach reserved tag {tag:?} on create"
            );
            assert!(
                matches!(
                    reconcile_rule_tags_for_update_caller(&normal_editor, &["mitre".into()], Some(tags)),
                    Err(ApiError::Forbidden(_))
                ),
                "normal editor must not attach reserved tag {tag:?} on update"
            );
        }

        // 2. Tenant-scoped (`acme`) author (even if granted settings:system!):
        //    - Creating an untagged rule server-stamps `tenant:acme` (`rule_tenant_scope == Some("acme")`).
        //    - Creating with own `tenant :acme` canonicalizes cleanly to `tenant:acme`.
        //    - Creating with foreign or malformed reserved tenant tags returns 403 Forbidden.
        let tenant_caller = test_auth(
            &["tenant:acme", "admin"],
            &[
                permissions::DETECTIONS_CREATE,
                permissions::DETECTIONS_EDIT,
                permissions::SETTINGS_SYSTEM,
            ],
        );
        let created_from_none = reconcile_rule_tags_for_create_caller(&tenant_caller, None)
            .expect("acme-scoped author creating untagged rule must succeed")
            .expect("server must stamp tenant:acme");
        assert_eq!(
            rule_tenant_scope_from_tags(&created_from_none).as_deref(),
            Some("acme")
        );
        assert_eq!(created_from_none, vec!["tenant:acme".to_string()]);

        let created_with_benign = reconcile_rule_tags_for_create_caller(
            &tenant_caller,
            Some(vec!["mitre:T1059".into(), "TENANT = acme".into()]),
        )
        .expect("acme-scoped author supplying own tenant tag must succeed")
        .unwrap();
        assert_eq!(
            rule_tenant_scope_from_tags(&created_with_benign).as_deref(),
            Some("acme")
        );
        assert_eq!(
            created_with_benign,
            vec!["mitre:T1059".to_string(), "tenant:acme".to_string()]
        );

        for tag in spoofed_foreign_tags {
            assert!(
                matches!(
                    reconcile_rule_tags_for_create_caller(&tenant_caller, Some(vec![tag.to_string()])),
                    Err(ApiError::Forbidden(_))
                ),
                "acme-scoped caller must not attach foreign/malformed tag {tag:?}"
            );
        }

        // 3. Tenant-tag stripping prevention on PUT (`update_detection`):
        //    - Scoped `acme` editor sending `tags: ["foo"]` on an `acme`-pinned rule preserves `tenant:acme`.
        //    - Unscoped non-platform editor sending `tags: ["foo"]` on an `acme`-pinned rule is rejected 403!
        //    - Scoped `acme` editor cannot touch a `victim`-pinned rule (even with `tags: None`).
        let existing_acme = vec!["old".to_string(), "tenant:acme".to_string()];
        let updated_by_acme = reconcile_rule_tags_for_update_caller(
            &tenant_caller,
            &existing_acme,
            Some(vec!["foo".to_string()]),
        )
        .expect("acme editor updating own pinned rule must preserve tenant:acme")
        .unwrap();
        assert_eq!(
            rule_tenant_scope_from_tags(&updated_by_acme).as_deref(),
            Some("acme")
        );
        assert!(updated_by_acme.iter().any(|t| t == "foo"));

        assert!(
            matches!(
                reconcile_rule_tags_for_update_caller(
                    &normal_editor,
                    &existing_acme,
                    Some(vec!["foo".to_string()]),
                ),
                Err(ApiError::Forbidden(_))
            ),
            "unscoped non-platform editor must NOT be able to drop tenant:acme on PUT"
        );
        assert!(
            matches!(
                reconcile_rule_tags_for_update_caller(
                    &normal_editor,
                    &existing_acme,
                    Some(vec!["foo".to_string(), "tenant:victim".to_string()]),
                ),
                Err(ApiError::Forbidden(_))
            ),
            "unscoped non-platform editor must NOT be able to re-pin tenant:acme to tenant:victim"
        );
        assert!(
            matches!(
                reconcile_rule_tags_for_update_caller(
                    &tenant_caller,
                    &["tenant:victim".to_string()],
                    None,
                ),
                Err(ApiError::Forbidden(_))
            ),
            "acme-scoped caller must NOT update a victim-pinned rule"
        );

        // 4. Caller with malformed/conflicting tenant role + settings:system fails closed.
        let malformed_tenant_admin = test_auth(
            &["tenant:../bad"],
            &[permissions::SETTINGS_SYSTEM],
        );
        assert!(matches!(
            reconcile_rule_tags_for_create_caller(
                &malformed_tenant_admin,
                Some(vec!["tenant:victim".into()])
            ),
            Err(ApiError::Forbidden(_))
        ));

        // 5. Unscoped settings:system admin IS allowed valid tenant tags, but rejected on
        //    malformed or conflicting tenant tags.
        let platform_admin = test_auth(&["admin"], &[permissions::SETTINGS_SYSTEM]);
        for valid in ["tenant:victim", "tenant=victim", "tenant :victim", "TENANT\t=victim"] {
            assert!(
                reconcile_rule_tags_for_create_caller(&platform_admin, Some(vec![valid.into()]))
                    .is_ok(),
                "unscoped settings:system admin should be permitted valid tag {valid:?}"
            );
        }
        for bad in [
            vec!["tenant:".to_string()],
            vec!["tenant :".to_string()],
            vec!["tenant=..".to_string()],
            vec!["tenant:acme".to_string(), "tenant:globex".to_string()],
        ] {
            assert!(
                matches!(
                    reconcile_rule_tags_for_create_caller(&platform_admin, Some(bad.clone())),
                    Err(ApiError::Forbidden(_))
                ),
                "platform admin must still be rejected on malformed/conflicting tags {bad:?}"
            );
        }

        // 6. Benign tags and omitted tags (`None`) are permitted for unscoped non-platform callers.
        let benign = vec![
            "lateral-movement".to_string(),
            "mitre:T1059".to_string(),
            "my_tenant".to_string(),
            "tenants:list".to_string(),
        ];
        assert!(reconcile_rule_tags_for_create_caller(&normal_editor, Some(benign.clone())).is_ok());
        assert!(reconcile_rule_tags_for_create_caller(&normal_editor, None).is_ok());
        assert!(reconcile_rule_tags_for_update_caller(&normal_editor, &benign, Some(benign.clone())).is_ok());
    }

    #[test]
    fn rule_mutation_scope_gate_enforces_tenant_isolation_across_all_mutation_handlers() {
        let acme_caller = test_auth(
            &["tenant:acme"],
            &[
                permissions::DETECTIONS_EDIT,
                permissions::DETECTIONS_DELETE,
                permissions::DETECTIONS_PROMOTE,
            ],
        );
        // Even a tenant-scoped caller holding `settings:system` stays tenant-isolated!
        let acme_with_sys = test_auth(
            &["tenant:acme"],
            &[permissions::SETTINGS_SYSTEM, permissions::DETECTIONS_DELETE],
        );
        let unscoped_editor = test_auth(
            &["editor"],
            &[
                permissions::DETECTIONS_EDIT,
                permissions::DETECTIONS_DELETE,
                permissions::DETECTIONS_PROMOTE,
            ],
        );
        let platform_admin = test_auth(
            &["admin"],
            &[
                permissions::SETTINGS_SYSTEM,
                permissions::DETECTIONS_EDIT,
                permissions::DETECTIONS_DELETE,
                permissions::DETECTIONS_PROMOTE,
            ],
        );
        let bad_caller = test_auth(
            &["tenant:acme", "tenant:globex"],
            &[permissions::SETTINGS_SYSTEM, permissions::DETECTIONS_DELETE],
        );

        let acme_rule = vec!["mitre".to_string(), "tenant:acme".to_string()];
        let acme_variant_rule = vec!["TENANT = acme".to_string()];
        let victim_rule = vec!["mitre".to_string(), "tenant:victim".to_string()];
        let unpinned_rule = vec!["mitre".to_string()];
        let empty_tags_rule: Vec<String> = Vec::new();
        let sentinel_rule = vec!["tenant:acme".to_string(), "tenant:victim".to_string()];
        let malformed_rule = vec!["tenant:".to_string()];

        // 1. `acme`-scoped caller (with or without `settings:system`):
        //    - Allowed on `acme`-pinned rules.
        //    - 403 Forbidden on `victim`-pinned, unpinned/default-tenant, AND malformed/sentinel rules!
        for caller in [&acme_caller, &acme_with_sys] {
            assert!(ensure_caller_can_mutate_rule_scope(caller, &acme_rule).is_ok());
            assert!(ensure_caller_can_mutate_rule_scope(caller, &acme_variant_rule).is_ok());

            for forbidden in [
                &victim_rule,
                &unpinned_rule,
                &empty_tags_rule,
                &sentinel_rule,
                &malformed_rule,
            ] {
                assert!(
                    matches!(
                        ensure_caller_can_mutate_rule_scope(caller, forbidden),
                        Err(ApiError::Forbidden(_))
                    ),
                    "acme-scoped caller must get 403 mutating rule with tags {forbidden:?}"
                );
                assert!(
                    matches!(
                        reconcile_rule_tags_for_update_caller(caller, forbidden, None),
                        Err(ApiError::Forbidden(_))
                    ),
                    "acme-scoped caller must get 403 on PUT for rule with tags {forbidden:?}"
                );
            }
        }

        // 2. Unscoped non-`settings:system` caller:
        //    - Allowed on unpinned/default-tenant rules.
        //    - 403 Forbidden on any tenant-pinned or malformed/sentinel rule!
        assert!(ensure_caller_can_mutate_rule_scope(&unscoped_editor, &unpinned_rule).is_ok());
        assert!(ensure_caller_can_mutate_rule_scope(&unscoped_editor, &empty_tags_rule).is_ok());
        for forbidden in [&acme_rule, &victim_rule, &sentinel_rule, &malformed_rule] {
            assert!(
                matches!(
                    ensure_caller_can_mutate_rule_scope(&unscoped_editor, forbidden),
                    Err(ApiError::Forbidden(_))
                ),
                "unscoped non-platform editor must get 403 mutating pinned/sentinel rule {forbidden:?}"
            );
            assert!(
                matches!(
                    reconcile_rule_tags_for_update_caller(&unscoped_editor, forbidden, None),
                    Err(ApiError::Forbidden(_))
                ),
                "unscoped non-platform editor must get 403 on PUT for pinned/sentinel rule {forbidden:?}"
            );
        }

        // 3. Unscoped `settings:system` admin: allowed on all rules.
        for tags in [
            &acme_rule,
            &victim_rule,
            &unpinned_rule,
            &empty_tags_rule,
            &sentinel_rule,
            &malformed_rule,
        ] {
            assert!(
                ensure_caller_can_mutate_rule_scope(&platform_admin, tags).is_ok(),
                "unscoped platform admin should be permitted to mutate rule {tags:?}"
            );
        }

        // 4. Conflicting/malformed caller tenant fails closed on ALL rules (even with settings:system).
        for tags in [&acme_rule, &unpinned_rule] {
            assert!(matches!(
                ensure_caller_can_mutate_rule_scope(&bad_caller, tags),
                Err(ApiError::Forbidden(_))
            ));
        }
    }
}
