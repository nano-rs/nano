// SPDX-License-Identifier: AGPL-3.0-or-later

//! Auto retro-hunt rule endpoints (NAN-1791).
//!
//! A retro-hunt rule is a `detection_rules` row (`kind = 'retro_hunt'`) that,
//! on its schedule, hunts newly-landed threat-intel indicators over historical
//! logs and emits hits through the standard signal processor. These endpoints
//! create/configure such rules and expose their run history; the rules
//! themselves list / open / promote / view-matches through the SAME
//! `/api/rules/*` surface as standard rules.

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, RULE_CREATED, RULE_UPDATED};
use nanosiem_core::auth::permissions;
use nanosiem_core::models::retro_hunt::{
    CreateRetroHuntRequest, RetroHuntConfig, RetroHuntRuleView, RetroHuntRun,
    UpdateRetroHuntConfigRequest,
};
use nanosiem_core::models::RuleMode;
use nanosiem_core::typeid::TypeIdParam;

use super::types::{DetectionResponse, RuleForCaller};
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// List the IOC feed names available to a retro-hunt rule's feed picker.
#[utoipa::path(
    get,
    path = "/api/rules/retro-hunt/feeds",
    tag = "detections",
    responses(
        (status = 200, description = "Available IOC feed names", body = Vec<String>),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_retro_hunt_feeds(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<String>>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    let feeds = if state.nano_ocsf.is_some() {
        list_nano_retro_hunt_feeds(
            &state,
            &auth.effective_viewer_scope(),
            auth.explicit_tenant_id().as_deref(),
        )
        .await?
    } else {
        state.detection_service.list_retro_hunt_feeds().await?
    };
    Ok(Json(feeds))
}

/// Create an auto retro-hunt rule.
///
/// Creates a `detection_rules` row (`kind = 'retro_hunt'`) plus its retro-hunt
/// config and schedules the first run. The rule then behaves like any scheduled
/// rule for listing / promotion / matches.
#[utoipa::path(
    post,
    path = "/api/rules/retro-hunt",
    tag = "detections",
    request_body = CreateRetroHuntRequest,
    responses(
        (status = 200, description = "Created retro-hunt rule", body = DetectionResponse),
        (status = 400, description = "Invalid config", body = ErrorResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_retro_hunt(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(mut request): Json<CreateRetroHuntRequest>,
) -> Result<Json<DetectionResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_CREATE)?;
    request.tags = super::crud::reconcile_rule_tags_for_create_caller(&auth, request.tags)?;

    // A retro-hunt rule is an active scheduled rule (default Live, or Alerting),
    // so creating it crosses the promotion boundary — gate on detections:promote
    // exactly like create_detection does for non-staging rules (NAN-1375).
    let is_active = request.mode.map(|m| m != RuleMode::Staging).unwrap_or(true);
    if is_active && !auth.has_permission(permissions::DETECTIONS_PROMOTE) {
        return Err(ApiError::Forbidden(
            "Missing permission: detections:promote".to_string(),
        ));
    }

    // Tier enforcement: retro-hunt rules count toward the detection-rule limit.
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

    let (rule, _config) = if state.nano_ocsf.is_some() {
        create_nano_retro_hunt_rule(
            &state,
            &request,
            &auth.effective_viewer_scope(),
            auth.explicit_tenant_id().as_deref(),
        )
        .await?
    } else {
        state
            .detection_service
            .create_retro_hunt_rule(&request)
            .await?
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("detection_rule", Some(rule.id), Some(rule.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "kind": "retro_hunt",
                "severity": rule.severity,
                "mode": rule.mode,
            }))
            .build(),
    );

    Ok(Json(DetectionResponse {
        rule: RuleForCaller::new(&auth, rule),
        warning: None,
    }))
}

/// Get a rule's retro-hunt config + current delta state.
#[utoipa::path(
    get,
    path = "/api/rules/{id}/retro-hunt",
    tag = "detections",
    params(("id" = String, Path, description = "Rule ID")),
    responses(
        (status = 200, description = "Retro-hunt config + state", body = RetroHuntRuleView),
        (status = 404, description = "Not a retro-hunt rule", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_retro_hunt(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<RetroHuntRuleView>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    super::crud::ensure_rule_visible(&state.pool, &auth, *id).await?;
    let view = state
        .detection_service
        .get_retro_hunt_view(*id)
        .await?
        .ok_or_else(|| ApiError::NotFound("Retro-hunt config not found for rule".to_string()))?;
    Ok(Json(view))
}

/// Update a rule's retro-hunt config (feeds / artifact types / lookback / cap).
#[utoipa::path(
    put,
    path = "/api/rules/{id}/retro-hunt",
    tag = "detections",
    params(("id" = String, Path, description = "Rule ID")),
    request_body = UpdateRetroHuntConfigRequest,
    responses(
        (status = 200, description = "Updated retro-hunt config", body = RetroHuntConfig),
        (status = 400, description = "Invalid config", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:edit", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_retro_hunt(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateRetroHuntConfigRequest>,
) -> Result<Json<RetroHuntConfig>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_EDIT)?;
    let existing_rule = state.detection_service.get_rule(*id).await?;
    super::crud::ensure_caller_can_mutate_rule_scope(&auth, &existing_rule.tags)?;
    let config = if state.nano_ocsf.is_some() {
        update_nano_retro_hunt_config(
            &state,
            *id,
            &request,
            &auth.effective_viewer_scope(),
            auth.explicit_tenant_id().as_deref(),
        )
        .await?
    } else {
        state
            .detection_service
            .update_retro_hunt_config(*id, &request)
            .await?
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULE_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("detection_rule", Some(*id), None)
            .client_context(&client)
            .details(serde_json::json!({ "kind": "retro_hunt", "config_updated": true }))
            .build(),
    );

    Ok(Json(config))
}

/// List a retro-hunt rule's recent run history (indicators processed, hits,
/// truncation).
#[utoipa::path(
    get,
    path = "/api/rules/{id}/retro-hunt/runs",
    tag = "detections",
    params(("id" = String, Path, description = "Rule ID")),
    responses(
        (status = 200, description = "Recent retro-hunt runs", body = Vec<RetroHuntRun>),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_retro_hunt_runs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<Vec<RetroHuntRun>>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    super::crud::ensure_rule_visible(&state.pool, &auth, *id).await?;
    let runs = state
        .detection_service
        .list_retro_hunt_runs(*id, 50)
        .await?;
    Ok(Json(runs))
}

/// Combine enabled PostgreSQL `custom_enrichments` (`enrichment_type = 'data'`) and
/// `nanostore`-observed IOC feed names (under fail-closed `ScopeSet` RBAC), zero ClickHouse.
async fn list_nano_retro_hunt_feeds(
    state: &AppState,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> Result<Vec<String>, ApiError> {
    let mut feeds: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    #[cfg(feature = "enterprise")]
    match sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT name FROM custom_enrichments \
         WHERE enrichment_type = 'data' AND enabled = true ORDER BY name ASC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(pg_feeds) => {
            for f in pg_feeds {
                let trimmed = f.trim();
                if !trimmed.is_empty() {
                    feeds.insert(trimmed.to_string());
                }
            }
        }
        Err(err)
            if matches!(
                err.as_database_error().and_then(|d| d.code()).as_deref(),
                Some("42P01") | Some("42703")
            ) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed to query custom_enrichments for retro-hunt feeds");
        }
    }

    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(tenant_id.map(str::to_string));
        match nanosiem_search::nano_ocsf::signals::list_nano_ioc_feed_names(&scoped_nano, scope)
            .await
        {
            Ok(nano_feeds) => {
                for f in nano_feeds {
                    feeds.insert(f);
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to scan nanostore IOC feed names");
            }
        }
    }

    Ok(feeds.into_iter().collect())
}

/// Create a retro-hunt rule directly in PostgreSQL when running in `nanostore` mode
/// (validating requested feeds against PostgreSQL + `nanostore`, zero ClickHouse calls).
async fn create_nano_retro_hunt_rule(
    state: &AppState,
    req: &CreateRetroHuntRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> Result<(nanosiem_core::DetectionRule, RetroHuntConfig), ApiError> {
    use nanosiem_core::db::repository::retro_hunt::RetroHuntRepository;
    use nanosiem_core::db::repository::DetectionRuleRepository;
    use nanosiem_core::models::retro_hunt::{
        validate_feed_names, DEFAULT_RETRO_HUNT_CRON, DEFAULT_RETRO_HUNT_LOOKBACK_DAYS,
        DEFAULT_RETRO_HUNT_MAX_INDICATORS,
    };
    use nanosiem_core::models::{AlertMode, DetectionMode, NewDetectionRule, Severity};
    use std::str::FromStr;

    req.validate()
        .map_err(|e| ApiError::ValidationError(e.to_string()))?;

    if !req.feeds.is_empty() {
        let authorized = list_nano_retro_hunt_feeds(state, scope, tenant_id)
            .await
            .unwrap_or_default();
        validate_feed_names(&req.feeds, &authorized)
            .map_err(|e| ApiError::ValidationError(e.to_string()))?;
    }

    let cron = req
        .schedule_cron
        .clone()
        .unwrap_or_else(|| DEFAULT_RETRO_HUNT_CRON.to_string());
    let normalized_cron = if cron.split_whitespace().count() == 5 {
        format!("0 {}", cron.trim())
    } else {
        cron.trim().to_string()
    };
    cron::Schedule::from_str(&normalized_cron)
        .map_err(|e| ApiError::ValidationError(format!("Invalid cron expression '{cron}': {e}")))?;

    let lookback_days = req.lookback_days.unwrap_or(DEFAULT_RETRO_HUNT_LOOKBACK_DAYS);
    let max_indicators = req
        .max_indicators_per_run
        .unwrap_or(DEFAULT_RETRO_HUNT_MAX_INDICATORS);

    let feeds_label = if req.feeds.is_empty() {
        "all feeds".to_string()
    } else {
        req.feeds.join(", ")
    };
    let display_query =
        format!("retro-hunt: new IOCs from {feeds_label} over last {lookback_days}d");

    let new_rule = NewDetectionRule {
        name: req.name.clone(),
        description: req.description.clone(),
        query: display_query,
        severity: req.severity.unwrap_or(Severity::High),
        mitre_tactics: None,
        mitre_techniques: None,
        schedule_cron: Some(cron.clone()),
        mode: Some(req.mode.unwrap_or(RuleMode::Live)),
        narrative: None,
        reference_url: None,
        author: None,
        tags: req.tags.clone(),
        ai_generated: Some(false),
        realtime_enabled: Some(false),
        detection_mode: Some(DetectionMode::Scheduled),
        risk_score: req.risk_score,
        risk_entity_field: Some("indicator".to_string()),
        risk_modifiers: None,
        lookback_minutes: None,
        dataset: None,
        auto_tuning_enabled: Some(false),
        auto_tuning_min_confidence: None,
        auto_tuning_critical: None,
        ai_triage_hints: None,
        folder: req.folder.clone(),
        case_visibility: None,
        case_group_ids: None,
        case_assigned_group: None,
        alert_mode: Some(AlertMode::Grouped),
        playbook_selector_mode: None,
        playbook_id: None,
        source_path: None,
        source_repo_url: None,
        alert_cooldown_minutes: None,
        baseline_version: None,
        canary_events: None,
    };

    let rule_repo = DetectionRuleRepository::new(state.pool.clone());
    let retro_repo = RetroHuntRepository::new(state.pool.clone());
    let rule = rule_repo
        .create(&new_rule)
        .await
        .map_err(nanosiem_core::DetectionError::from)?;

    let finish = async {
        sqlx::query("UPDATE detection_rules SET kind = 'retro_hunt' WHERE id = $1")
            .bind(rule.id)
            .execute(&state.pool)
            .await
            .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

        retro_repo
            .upsert_config(
                rule.id,
                &req.feeds,
                &req.artifact_types,
                lookback_days,
                max_indicators,
            )
            .await
            .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

        let next_run = nanosiem_rules::detection::scheduler::calculate_next_run_phased(
            &cron,
            chrono::Utc::now(),
            rule.id,
            nanosiem_rules::detection::scheduler::configured_phase_cap_secs(),
        );
        rule_repo
            .update_next_run_at(rule.id, Some(next_run))
            .await
            .map_err(nanosiem_core::DetectionError::from)?;
        Ok::<(), ApiError>(())
    }
    .await;

    if let Err(err) = finish {
        let _ = rule_repo.delete(rule.id).await;
        return Err(err);
    }

    let config = retro_repo
        .get_config(rule.id)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?
        .ok_or_else(|| {
            ApiError::InternalError("retro-hunt config vanished after create".to_string())
        })?;
    let reloaded = rule_repo
        .find_by_id(rule.id)
        .await
        .map_err(nanosiem_core::DetectionError::from)?;
    Ok((reloaded, config))
}

/// Update a retro-hunt config directly in PostgreSQL when running in `nanostore` mode
/// (validating requested feeds against PostgreSQL + `nanostore`, zero ClickHouse calls).
async fn update_nano_retro_hunt_config(
    state: &AppState,
    rule_id: uuid::Uuid,
    update: &UpdateRetroHuntConfigRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> Result<RetroHuntConfig, ApiError> {
    use nanosiem_core::db::repository::retro_hunt::RetroHuntRepository;
    use nanosiem_core::models::retro_hunt::validate_feed_names;

    update
        .validate()
        .map_err(|e| ApiError::ValidationError(e.to_string()))?;
    if let Some(feeds) = update.feeds.as_deref() {
        if !feeds.is_empty() {
            let authorized = list_nano_retro_hunt_feeds(state, scope, tenant_id)
                .await
                .unwrap_or_default();
            validate_feed_names(feeds, &authorized)
                .map_err(|e| ApiError::ValidationError(e.to_string()))?;
        }
    }
    state.detection_service.get_active_rule(rule_id).await?;
    RetroHuntRepository::new(state.pool.clone())
        .update_config(rule_id, update)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))
}

// =============================================================================
// Native `nanostore` Retro-Hunt Execution Engine (P1-10, zero ClickHouse)
// =============================================================================

#[derive(Debug, Clone)]
pub(crate) struct NanoRetroCandidate {
    pub value: String,
    pub artifact_type: String,
    pub feed: String,
    pub observed_ms: i64,
    /// The indicator was read from a stored log row, not from a configured feed file. A log
    /// sender chose its value, type, feed name and time, so it never moves the feed cursor,
    /// never takes a feed's place in the run, and is never remembered as "hunted" for the feed.
    pub from_logs: bool,
}

/// Key prefix under which a log-reported indicator is remembered as hunted. The plain value
/// stays free, so a feed that publishes the same indicator later still gets its own hunt.
const RETRO_LOG_REPORTED_PREFIX: &str = "log-reported:";

impl NanoRetroCandidate {
    /// The value stored in `retro_hunt_hunted_indicators` for this candidate.
    fn hunted_key(&self) -> String {
        if self.from_logs {
            format!("{RETRO_LOG_REPORTED_PREFIX}{}", self.value)
        } else {
            self.value.clone()
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NanoRetroHit {
    pub indicator: String,
    pub artifact_type: String,
    pub feed: String,
    pub hits: u64,
    pub hosts: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub matched_field: String,
    pub origin_source_types: Vec<String>,
    /// See [`NanoRetroCandidate::from_logs`].
    pub from_logs: bool,
}

/// OCSF observable columns a retro-hunt matches indicators against. Every entry is a real
/// promoted OCSF path (`nanosiem-core/docs/ocsf/events/promoted.json`) or a legacy shape some
/// parsers still write (`*.hashes.sha256`). OCSF `hashes` is an array of fingerprints, so the
/// hash value lives at `*.hashes.value` (an array leaf: rows may carry a JSON array).
const RETRO_OBS_COLS: &[&str] = &[
    "src_endpoint.ip",
    "dst_endpoint.ip",
    "device.ip",
    "query.hostname",
    "http_request.url.hostname",
    "http_request.url.url_string",
    "file.hashes.value",
    "process.file.hashes.value",
    "file.hashes.sha256",
    "process.file.hashes.sha256",
    "actor.user.name",
    "user.name",
    "actor.user.uid",
    "user.uid",
    "actor.user.email_addr",
    "user.email_addr",
];

/// Columns carrying an IOC indicator value on enriched log rows.
const RETRO_IOC_VALUE_COLS: &[&str] = &[
    "enrichments.ioc_value",
    "enrichments.ioc_indicator",
    "unmapped.ioc_value",
    "unmapped.ioc_indicator",
];

/// Discover IOC indicator candidates from `nanostore` OCSF segments (`enrichments.ioc_*` /
/// `unmapped.ioc_*`) AND from the configured threat-intel feed files (`ioc.json`,
/// `platform_ioc.json`, `ioc_lists.json`, `custom_*.json`), filtered by `feeds`,
/// `artifact_types`, and optional keyset cursor, then hunt the selected indicators across
/// historical `[now - lookback_days, now]` non-`2004` OCSF data on BOTH the hot tier and the
/// cold Parquet tier (zero ClickHouse).
#[cfg(test)]
pub(crate) fn scan_nano_retro_hunt_candidates_and_hits(
    nano: &nanosiem_search::NanoOcsfBackend,
    feeds: &[String],
    artifact_types: &[String],
    cursor_before: Option<(i64, &str)>,
    already_hunted: &std::collections::HashSet<String>,
    lookback_days: i32,
    max_indicators: usize,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<NanoRetroScan> {
    scan_nano_retro_hunt_with_antijoin(
        nano,
        feeds,
        artifact_types,
        cursor_before,
        |values| Ok(values.iter().filter(|v| already_hunted.contains(*v)).cloned().collect()),
        lookback_days,
        max_indicators,
        now,
    )
}

/// `(to_hunt, hits, truncated, cursor_after)` of one retro-hunt scan.
pub(crate) type NanoRetroScan =
    (Vec<NanoRetroCandidate>, Vec<NanoRetroHit>, bool, Option<(i64, String)>);

/// Minimum candidate batch handed to the already-hunted lookup at once.
const RETRO_ANTIJOIN_MIN_CHUNK: usize = 256;

/// Truncate `ordered` (sorted ascending by `(observed_ms, value)`) at the bounded feed
/// collector's largest kept key when `feed_evicted` is true so `select_retro_candidates`
/// never advances the keyset cursor past evicted feed IOCs (Fable rc17 P1 #9).
pub(crate) fn truncate_ordered_for_feed_eviction(
    ordered: &mut Vec<NanoRetroCandidate>,
    feed_eviction_ceiling: Option<&(i64, String)>,
) {
    if let Some((ceil_ms, ceil_val)) = feed_eviction_ceiling {
        ordered.retain(|c| (c.observed_ms, c.value.as_str()) <= (*ceil_ms, ceil_val.as_str()));
    }
}

/// Walk `ordered` (oldest first) and pick up to `cap` candidates not yet
/// hunted, advancing the keyset cursor over every candidate consumed.
/// `already_hunted` answers, per batch of candidate values, which were hunted
/// before (the PG `retro_hunt_hunted_indicators` anti-join). Batched so a
/// backlog of hunted indicators is skipped without one query per value, and
/// without loading the whole backlog at once.
pub(crate) fn select_retro_candidates<F>(
    ordered: Vec<NanoRetroCandidate>,
    cursor_before: Option<(i64, &str)>,
    cap: usize,
    mut already_hunted: F,
) -> anyhow::Result<(Vec<NanoRetroCandidate>, bool, Option<(i64, String)>)>
where
    F: FnMut(&[String]) -> anyhow::Result<std::collections::HashSet<String>>,
{
    let cap = cap.max(1);
    let chunk = cap.max(RETRO_ANTIJOIN_MIN_CHUNK);
    let mut to_hunt: Vec<NanoRetroCandidate> = Vec::new();
    let mut cursor_after: Option<(i64, String)> = cursor_before.map(|(ms, v)| (ms, v.to_string()));
    let mut truncated = false;
    let mut remaining = ordered.into_iter().peekable();
    'batches: while remaining.peek().is_some() {
        if to_hunt.len() >= cap {
            truncated = true;
            break;
        }
        let batch: Vec<NanoRetroCandidate> = remaining.by_ref().take(chunk).collect();
        let values: Vec<String> = batch.iter().map(|c| c.value.clone()).collect();
        let hunted = already_hunted(&values)?;
        for cand in batch {
            if to_hunt.len() >= cap {
                truncated = true;
                break 'batches;
            }
            cursor_after = Some((cand.observed_ms, cand.value.clone()));
            if !hunted.contains(&cand.value) {
                to_hunt.push(cand);
            }
        }
    }
    Ok((to_hunt, truncated, cursor_after))
}

/// Choose this run's indicators from the feed candidates first and, with the budget that is
/// left, from the log-reported ones.
///
/// Only feed candidates move the keyset cursor, and log rows are then not paged by it: a value
/// that found no room in this run is offered again in the next one. A deployment without any
/// feed file has nothing else to page by, so there the log rows move it; their time is capped at
/// `now_ms`, which keeps every feed fetched later in reach.
fn select_feed_then_log_candidates<F>(
    feed: Vec<NanoRetroCandidate>,
    logs: Vec<NanoRetroCandidate>,
    any_feed_file: bool,
    cursor_before: Option<(i64, &str)>,
    cap: usize,
    now_ms: i64,
    mut already_hunted: F,
) -> anyhow::Result<(Vec<NanoRetroCandidate>, bool, Option<(i64, String)>)>
where
    F: FnMut(&[String]) -> anyhow::Result<std::collections::HashSet<String>>,
{
    let cap = cap.max(1);
    let (mut to_hunt, mut truncated, mut cursor_after) =
        select_retro_candidates(feed, cursor_before, cap, &mut already_hunted)?;
    if logs.is_empty() {
        return Ok((to_hunt, truncated, cursor_after));
    }
    let left = cap.saturating_sub(to_hunt.len());
    if left == 0 {
        return Ok((to_hunt, true, cursor_after));
    }
    let (log_hunt, log_truncated, log_cursor) =
        select_retro_candidates(logs, cursor_before, left, |values| {
            // Hunted under the log key, or under the plain value (by a feed, or by a release
            // that stored both kinds the same way).
            let keyed: Vec<String> = values
                .iter()
                .map(|v| format!("{RETRO_LOG_REPORTED_PREFIX}{v}"))
                .chain(values.iter().cloned())
                .collect();
            let hunted = already_hunted(&keyed)?;
            Ok(hunted
                .into_iter()
                .map(|k| match k.strip_prefix(RETRO_LOG_REPORTED_PREFIX) {
                    Some(v) => v.to_string(),
                    None => k,
                })
                .collect())
        })?;
    to_hunt.extend(log_hunt);
    truncated |= log_truncated;
    if !any_feed_file {
        cursor_after = log_cursor.map(|(ms, v)| (ms.min(now_ms), v));
    }
    Ok((to_hunt, truncated, cursor_after))
}

/// Hard safety bounds on dynamically scaled `nano/spool` retro-hunt caps (`nano/spool` Wave 2 #17)
/// so large RAM hosts unlock deeper scans without risking OOM.
pub(crate) const MIN_NANO_RETRO_CANDIDATE_HEAD_CAP: usize = 50_000;
pub(crate) const MAX_NANO_RETRO_CANDIDATE_HEAD_CAP: usize = 400_000;
pub(crate) const MIN_NANO_RETRO_HIT_HEAD_CAP: usize = 25_000;
pub(crate) const MAX_NANO_RETRO_HIT_HEAD_CAP: usize = 200_000;
pub(crate) const MAX_NANO_RETRO_SCALED_INDICATORS: usize = 4_000;
pub(crate) const MAX_NANO_RETRO_FEED_CANDIDATE_CAP: usize = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NanoRetroHuntCaps {
    pub candidate_head_cap: usize,
    pub hit_head_cap: usize,
    pub max_indicators: usize,
    pub feed_candidate_cap: usize,
}

/// Resolve `nano/spool` retro-hunt scan & indicator caps dynamically from `post_pipeline_scan_cap`
/// (`50k / 100k / 200k / 400k` across cgroup RAM tiers, or explicit `NANO_OCSF_POST_PIPELINE_SCAN_CAP`),
/// preserving explicit smaller per-rule overrides (`< 500`) and keeping ClickHouse retro-hunt
/// defaults untouched.
pub(crate) fn resolve_nano_retro_hunt_caps(
    post_pipeline_scan_cap: usize,
    configured_max_indicators: i32,
) -> NanoRetroHuntCaps {
    let scan_cap = post_pipeline_scan_cap.clamp(
        MIN_NANO_RETRO_CANDIDATE_HEAD_CAP,
        MAX_NANO_RETRO_CANDIDATE_HEAD_CAP,
    );
    let scale = (scan_cap / MIN_NANO_RETRO_CANDIDATE_HEAD_CAP).clamp(1, 8);
    let candidate_head_cap = scan_cap;
    let hit_head_cap = (scan_cap / 2).clamp(
        MIN_NANO_RETRO_HIT_HEAD_CAP,
        MAX_NANO_RETRO_HIT_HEAD_CAP,
    );
    let configured = configured_max_indicators.max(1) as usize;
    let legacy_default =
        nanosiem_core::models::retro_hunt::DEFAULT_RETRO_HUNT_MAX_INDICATORS as usize;
    let max_indicators = if configured < legacy_default {
        configured
    } else {
        configured
            .saturating_mul(scale)
            .min(MAX_NANO_RETRO_SCALED_INDICATORS)
    };
    let feed_ceiling = (32_768usize)
        .saturating_mul(scale)
        .min(MAX_NANO_RETRO_FEED_CANDIDATE_CAP);
    let feed_candidate_cap = max_indicators.saturating_mul(8).clamp(4_096, feed_ceiling);
    NanoRetroHuntCaps {
        candidate_head_cap,
        hit_head_cap,
        max_indicators,
        feed_candidate_cap,
    }
}

/// [`scan_nano_retro_hunt_candidates_and_hits`] with the already-hunted
/// anti-join supplied as a lookup, so ONE call discovers candidates, filters
/// them, and hunts the survivors: one candidate pass plus one hunt pass over
/// hot + cold storage (Fable rc15 P2-2: the run used to scan everything twice).
#[cfg(test)]
pub(crate) fn scan_nano_retro_hunt_with_antijoin<F>(
    nano: &nanosiem_search::NanoOcsfBackend,
    feeds: &[String],
    artifact_types: &[String],
    cursor_before: Option<(i64, &str)>,
    already_hunted: F,
    lookback_days: i32,
    max_indicators: usize,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<NanoRetroScan>
where
    F: FnMut(&[String]) -> anyhow::Result<std::collections::HashSet<String>>,
{
    let post_pipeline_scan_cap =
        nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig::from_env()
            .post_pipeline_scan_cap;
    let exact_max_indicators = max_indicators.max(1);
    let mut caps = resolve_nano_retro_hunt_caps(
        post_pipeline_scan_cap,
        i32::try_from(exact_max_indicators).unwrap_or(i32::MAX),
    );
    // Direct callers/tests specify an exact indicator budget; preserve it verbatim while
    // dynamically scaling raw-event scan caps and sizing `feed_candidate_cap` to match.
    caps.max_indicators = exact_max_indicators;
    let scale = (caps.candidate_head_cap / MIN_NANO_RETRO_CANDIDATE_HEAD_CAP).clamp(1, 8);
    let feed_ceiling = (32_768usize)
        .saturating_mul(scale)
        .min(MAX_NANO_RETRO_FEED_CANDIDATE_CAP);
    caps.feed_candidate_cap = exact_max_indicators
        .saturating_mul(8)
        .clamp(4_096, feed_ceiling);
    scan_nano_retro_hunt_with_antijoin_and_caps(
        nano,
        feeds,
        artifact_types,
        cursor_before,
        already_hunted,
        lookback_days,
        caps,
        now,
    )
}

pub(crate) fn scan_nano_retro_hunt_with_antijoin_and_caps<F>(
    nano: &nanosiem_search::NanoOcsfBackend,
    feeds: &[String],
    artifact_types: &[String],
    cursor_before: Option<(i64, &str)>,
    already_hunted: F,
    lookback_days: i32,
    caps: NanoRetroHuntCaps,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<NanoRetroScan>
where
    F: FnMut(&[String]) -> anyhow::Result<std::collections::HashSet<String>>,
{
    let max_indicators = caps.max_indicators.max(1);
    use nano_spool::query::npl::CiCompiledFilter;
    use nano_spool::query::{filter_may_match_live_segment, optimize_plan, NplPlan, PipeStage, SortKey};
    use nano_spool::types::{CmpOp, FilterExpr, RbacScope};
    use std::collections::{BTreeMap, BTreeSet};

    // NAN-6140: the hydrated snapshot carries the cold Parquet refs (and refreshes the live
    // store), so the hunt covers the whole lookback window instead of only what is still on the hot tier.
    let snap = nano.current_live_snapshot();
    if snap.segments.is_empty() && snap.cold_segments.is_empty() {
        return Ok((Vec::new(), Vec::new(), false, None));
    }

    let lookback_ms = i64::from(lookback_days.clamp(1, 365)) * 86_400_000;
    let now_ms = now.timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(lookback_ms);
    // A cursor in the future can only come from an event time a log sender made up (earlier
    // releases let log rows move it). Start over; the already-hunted lookup prevents repeats.
    let cursor_before = cursor_before.filter(|(ms, _)| *ms <= now_ms);
    let mut rbac = RbacScope::unrestricted();
    // Carbon-15 P0-2: honor backend tenant isolation on retro-hunt scans.
    rbac.tenant_id = nano.tenant_filter().map(str::to_string);

    let segment_in_window = |m: &nano_spool::types::SegmentMeta| {
        let tenant_ok = rbac
            .tenant_id
            .as_deref()
            .is_none_or(|t| !m.tenant_id.is_empty() && m.tenant_id.eq_ignore_ascii_case(t));
        tenant_ok
            && m.class_uid != 2004
            && m.max_event_time_ms >= cutoff_ms
            && m.min_event_time_ms <= now_ms
    };
    let has_any_hot_in_window = snap.segments.iter().any(|s| segment_in_window(s.meta()));
    if !has_any_hot_in_window && snap.cold_segments.is_empty() {
        return Ok((Vec::new(), Vec::new(), false, None));
    }
    // Detection findings (class 2004) never count as hunt evidence; the hot leg prunes them
    // by segment metadata, and this keeps them out of the cold leg too.
    let not_findings = FilterExpr::Compare {
        field: "class_uid".to_string(),
        op: CmpOp::Neq,
        value: "2004".to_string(),
    };

    // 1. Discover enriched IOC candidates from segments.
    let feed_filter: BTreeSet<String> = feeds
        .iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty())
        .collect();
    let type_filter: BTreeSet<String> = artifact_types
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    // Only rows that actually carry an indicator value: with the cold tier in range the oldest
    // 50k rows of the window would otherwise be mostly un-enriched cold rows.
    let has_ioc_value = FilterExpr::Or(
        RETRO_IOC_VALUE_COLS
            .iter()
            .map(|c| FilterExpr::Compare {
                field: (*c).to_string(),
                op: CmpOp::Regex,
                value: ".+".to_string(),
            })
            .collect(),
    );
    let cand_plan = optimize_plan(NplPlan {
        search: FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: cutoff_ms.to_string(),
            },
            not_findings.clone(),
            has_ioc_value,
        ]),
        stages: vec![
            PipeStage::Sort(vec![SortKey {
                field: "event_time_ms".to_string(),
                descending: false,
            }]),
            PipeStage::Head(caps.candidate_head_cap),
            PipeStage::Table(vec![
                "event_time_ms".to_string(),
                "enrichments.ioc_value".to_string(),
                "enrichments.ioc_indicator".to_string(),
                "enrichments.ioc_type".to_string(),
                "enrichments.ioc_feed".to_string(),
                "enrichments.ioc_source".to_string(),
                "enrichments.provider".to_string(),
                "unmapped.ioc_value".to_string(),
                "unmapped.ioc_indicator".to_string(),
                "unmapped.ioc_type".to_string(),
                "unmapped.ioc_feed".to_string(),
                "unmapped.enrichment_name".to_string(),
            ]),
        ],
    });
    // WS6 Fix 2a: Pre-open interned schema pruning BEFORE opening any `.seg` file!
    // Most historical segments carry no IOC enrichment columns and are skipped with 0 opens.
    let cand_filter = CiCompiledFilter::compile(&cand_plan.scan_filter).ok();
    let cand_segs = nano_spool::storage::open_matching_live_segments_pred(&snap.segments, |seg| {
        segment_in_window(seg.meta())
            && cand_filter
                .as_ref()
                .is_none_or(|f| filter_may_match_live_segment(seg, f))
    })
    .readers;
    let cand_rows = if cand_segs.is_empty() && snap.cold_segments.is_empty() {
        Vec::new()
    } else {
        nano.execute_optimized_plan_hot_and_cold(&cand_plan, &cand_segs, &snap, &rbac)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .rows
    };
    drop(cand_segs);

    // Deduplicate candidates by indicator value, retaining earliest observed timestamp in window.
    let mut log_cands: BTreeMap<String, NanoRetroCandidate> = BTreeMap::new();
    for row in &cand_rows {
        let Some(value) = first_non_empty_row_str(row, RETRO_IOC_VALUE_COLS) else {
            continue;
        };
        let norm_val = value.trim().to_ascii_lowercase();
        if norm_val.is_empty() {
            continue;
        }
        let feed = first_non_empty_row_str(
            row,
            &[
                "enrichments.ioc_feed",
                "enrichments.ioc_source",
                "enrichments.provider",
                "unmapped.ioc_feed",
                "unmapped.enrichment_name",
            ],
        )
        .unwrap_or("nanostore_ioc")
        .trim()
        .to_string();
        if !feed_filter.is_empty() && !feed_filter.contains(&feed.to_ascii_lowercase()) {
            continue;
        }
        let artifact_type = first_non_empty_row_str(
            row,
            &["enrichments.ioc_type", "unmapped.ioc_type"],
        )
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| infer_indicator_type(&norm_val).to_string());
        if !retro_type_allowed(&type_filter, &artifact_type) {
            continue;
        }
        let observed_ms = row
            .get("event_time_ms")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok())))
            .unwrap_or(now_ms)
            .min(now_ms);
        log_cands
            .entry(norm_val.clone())
            .and_modify(|e| {
                if observed_ms < e.observed_ms {
                    e.observed_ms = observed_ms;
                }
            })
            .or_insert(NanoRetroCandidate {
                value: norm_val,
                artifact_type,
                feed,
                observed_ms,
                from_logs: true,
            });
    }

    // Configured threat-intel feeds: indicators that have not (yet) been seen on an enriched
    // log row still get hunted over history, like the ClickHouse path's
    // `custom_enrichment_results` candidates.
    // Carbon #480 #6: stream-parse IOC feed JSON via `BufReader` into a bounded top-K
    // collector instead of loading 128 MiB raw bytes + full `FeedFile` + full `unique_cands`.
    let feed_candidate_cap = caps.feed_candidate_cap.max(4_096);
    let mut feed_evicted = false;
    let mut feed_eviction_ceiling: Option<(i64, String)> = None;
    let mut unique_cands: BTreeMap<String, NanoRetroCandidate> = BTreeMap::new();
    let mut feed_file_providers = std::collections::HashSet::new();
    if let Some(feeds_dir) = nanosiem_core::enrichment::nano_feeds::resolve_enrichment_feeds_dir(
        Some(nano.store().data_dir()),
    )
    .filter(|d| d.is_dir())
    {
        let (feed_cands, evicted, providers) = load_feed_file_retro_candidates_with_providers(
            &feeds_dir,
            &feed_filter,
            &type_filter,
            now,
            cursor_before,
            feed_candidate_cap,
        );
        feed_evicted = evicted;
        feed_file_providers = providers;
        if evicted {
            feed_eviction_ceiling = feed_cands
                .last()
                .map(|c| (c.observed_ms, c.value.clone()));
        }
        for cand in feed_cands {
            if let Some((cur_ms, cur_val)) = cursor_before {
                if (cand.observed_ms, cand.value.as_str()) <= (cur_ms, cur_val) {
                    continue;
                }
            }
            unique_cands
                .entry(cand.value.clone())
                .and_modify(|e| {
                    if cand.observed_ms < e.observed_ms {
                        e.observed_ms = cand.observed_ms;
                    }
                })
                .or_insert(cand);
        }
    }

    let feed_values: std::collections::HashSet<String> = unique_cands.keys().cloned().collect();
    let mut ordered: Vec<NanoRetroCandidate> = unique_cands.into_values().collect();
    ordered.sort_by(|a, b| {
        a.observed_ms
            .cmp(&b.observed_ms)
            .then_with(|| a.value.cmp(&b.value))
    });
    // Fable rc17 P1 #9: when the bounded feed collector evicted later feed entries, truncate
    // `ordered` at the collector's largest kept key BEFORE `select_retro_candidates` advances the
    // cursor so evicted feed IOCs can never be permanently skipped behind newer log IOCs.
    truncate_ordered_for_feed_eviction(&mut ordered, feed_eviction_ceiling.as_ref());

    // A feed file is the authority on its own feed: a log row cannot add indicators to it by
    // naming it. Feeds that only exist in the logs keep working.
    // The cursor pages the feeds when there are any, so it says nothing about which log rows
    // were looked at; those are then sorted out by the already-hunted lookup alone.
    let log_cursor = cursor_before.filter(|_| feed_file_providers.is_empty());
    let mut log_ordered: Vec<NanoRetroCandidate> = log_cands
        .into_values()
        .filter(|c| log_cursor.is_none_or(|cur| (c.observed_ms, c.value.as_str()) > cur))
        .filter(|c| !feed_file_providers.contains(&c.feed.to_ascii_lowercase()))
        .filter(|c| !feed_values.contains(&c.value))
        .collect();
    log_ordered.sort_by(|a, b| {
        a.observed_ms
            .cmp(&b.observed_ms)
            .then_with(|| a.value.cmp(&b.value))
    });

    let (to_hunt, mut truncated, cursor_after) = select_feed_then_log_candidates(
        ordered,
        log_ordered,
        !feed_file_providers.is_empty(),
        cursor_before,
        max_indicators,
        now_ms,
        already_hunted,
    )?;
    truncated |= feed_evicted;

    if to_hunt.is_empty() {
        return Ok((to_hunt, Vec::new(), truncated, cursor_after));
    }

    // 2. Hunt selected indicators across canonical OCSF observable columns over `[cutoff_ms, now_ms]`.
    let hunt_values: std::sync::Arc<Vec<String>> =
        std::sync::Arc::new(to_hunt.iter().map(|c| c.value.clone()).collect());
    let obs_filter = FilterExpr::Or(
        RETRO_OBS_COLS
            .iter()
            .map(|col| FilterExpr::InSet {
                field: (*col).to_string(),
                values: std::sync::Arc::clone(&hunt_values),
            })
            .collect(),
    );
    let hunt_search = FilterExpr::And(vec![
        FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: cutoff_ms.to_string(),
        },
        FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: now_ms.to_string(),
        },
        not_findings,
        obs_filter,
    ]);
    let hunt_plan = optimize_plan(NplPlan {
        search: hunt_search,
        stages: vec![
            PipeStage::Sort(vec![SortKey {
                field: "event_time_ms".to_string(),
                descending: true,
            }]),
            PipeStage::Head(caps.hit_head_cap),
            PipeStage::Table(
                ["event_time_ms", "source_type", "device.hostname", "src_endpoint.hostname"]
                    .iter()
                    .chain(RETRO_OBS_COLS.iter())
                    .map(|c| (*c).to_string())
                    .collect(),
            ),
        ],
    });
    let hunt_filter = CiCompiledFilter::compile(&hunt_plan.scan_filter).ok();
    let hunt_segs = nano_spool::storage::open_matching_live_segments_pred(&snap.segments, |seg| {
        segment_in_window(seg.meta())
            && hunt_filter
                .as_ref()
                .is_none_or(|f| filter_may_match_live_segment(seg, f))
    })
    .readers;
    let hunt_rows = if hunt_segs.is_empty() && snap.cold_segments.is_empty() {
        Vec::new()
    } else {
        nano.execute_optimized_plan_hot_and_cold(&hunt_plan, &hunt_segs, &snap, &rbac)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .rows
    };
    drop(hunt_segs);

    let by_val: std::collections::HashMap<&str, &NanoRetroCandidate> =
        to_hunt.iter().map(|c| (c.value.as_str(), c)).collect();

    struct HitAcc {
        hits: u64,
        hosts: BTreeSet<String>,
        first_seen_ms: i64,
        last_seen_ms: i64,
        matched_field: String,
        origins: BTreeSet<String>,
    }
    let mut accs: BTreeMap<String, HitAcc> = BTreeMap::new();

    for row in &hunt_rows {
        let ts_ms = row
            .get("event_time_ms")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok())))
            .unwrap_or(now_ms);
        let host = first_non_empty_row_str(row, &["device.hostname", "src_endpoint.hostname"])
            .unwrap_or("")
            .to_string();
        let st = first_non_empty_row_str(row, &["source_type"])
            .unwrap_or("")
            .to_ascii_lowercase();

        for &col in RETRO_OBS_COLS {
            let Some(cell) = row.get(col) else {
                continue;
            };
            // Array leaves (`*.hashes.value`) come back as JSON arrays.
            let Some(norm) = row_cell_strings(cell)
                .map(|v| v.trim().to_ascii_lowercase())
                .find(|v| by_val.contains_key(v.as_str()))
            else {
                continue;
            };
            let entry = accs.entry(norm).or_insert_with(|| HitAcc {
                hits: 0,
                hosts: BTreeSet::new(),
                first_seen_ms: ts_ms,
                last_seen_ms: ts_ms,
                matched_field: col.to_string(),
                origins: BTreeSet::new(),
            });
            entry.hits += 1;
            if !host.is_empty() {
                entry.hosts.insert(host.clone());
            }
            if !st.is_empty() {
                entry.origins.insert(st.clone());
            }
            if ts_ms < entry.first_seen_ms {
                entry.first_seen_ms = ts_ms;
            }
            if ts_ms > entry.last_seen_ms {
                entry.last_seen_ms = ts_ms;
            }
        }
    }

    let hits: Vec<NanoRetroHit> = accs
        .into_iter()
        .filter_map(|(indicator, acc)| {
            let cand = by_val.get(indicator.as_str())?;
            Some(NanoRetroHit {
                indicator,
                artifact_type: cand.artifact_type.clone(),
                feed: cand.feed.clone(),
                from_logs: cand.from_logs,
                hits: acc.hits,
                hosts: acc.hosts.len() as u64,
                first_seen_ms: acc.first_seen_ms,
                last_seen_ms: acc.last_seen_ms,
                matched_field: acc.matched_field,
                origin_source_types: acc.origins.into_iter().collect(),
            })
        })
        .collect();

    Ok((to_hunt, hits, truncated, cursor_after))
}

/// String values of a row cell: a scalar string, or the string elements of a JSON array.
fn row_cell_strings(cell: &serde_json::Value) -> impl Iterator<Item = &str> {
    let (scalar, items): (Option<&str>, &[serde_json::Value]) = match cell {
        serde_json::Value::String(s) => (Some(s.as_str()), &[]),
        serde_json::Value::Array(a) => (None, a.as_slice()),
        _ => (None, &[]),
    };
    scalar
        .into_iter()
        .chain(items.iter().filter_map(serde_json::Value::as_str))
}

/// Hash IOC types are recorded as `hash` by log enrichments but as the concrete algorithm
/// (`md5` / `sha1` / `sha256`) in feed files; either spelling selects both.
fn retro_type_allowed(
    type_filter: &std::collections::BTreeSet<String>,
    ioc_type: &str,
) -> bool {
    if type_filter.is_empty() || type_filter.contains(ioc_type) {
        return true;
    }
    let is_hash = |t: &str| matches!(t, "hash" | "md5" | "sha1" | "sha256" | "sha512");
    is_hash(ioc_type) && type_filter.iter().any(|t| is_hash(t))
}

/// Max bytes read from one feed file (mirrors the nanostore feed loader's cap).
const MAX_RETRO_FEED_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Default bounded top-K candidate cap used by test wrapper `load_feed_file_retro_candidates`.
#[cfg(test)]
const DEFAULT_RETRO_FEED_CANDIDATE_CAP: usize = 32_768;

/// Bounded top-K deduplicating collector retaining at most `cap` earliest `(observed_ms, value)`
/// retro-hunt candidates in RAM while streaming arbitrarily large IOC feed files (`#480 #6`).
struct BoundedRetroCandidateCollector<'a> {
    cap: usize,
    cursor_before: Option<(i64, &'a str)>,
    ordered: std::collections::BTreeMap<(i64, String), NanoRetroCandidate>,
    best_ms_by_value: std::collections::HashMap<String, i64>,
    evicted_any: bool,
    /// Lowercased names of every feed seen in the file, whatever the filters or the cap keep.
    providers: std::collections::HashSet<String>,
}

impl<'a> BoundedRetroCandidateCollector<'a> {
    fn new(cap: usize, cursor_before: Option<(i64, &'a str)>) -> Self {
        Self {
            cap: cap.max(1),
            cursor_before,
            ordered: std::collections::BTreeMap::new(),
            best_ms_by_value: std::collections::HashMap::new(),
            evicted_any: false,
            providers: std::collections::HashSet::new(),
        }
    }

    fn note_provider(&mut self, provider: &str) {
        let name = provider.to_ascii_lowercase();
        if !self.providers.contains(&name) {
            self.providers.insert(name);
        }
    }

    fn push(&mut self, cand: NanoRetroCandidate) {
        if let Some((cur_ms, cur_val)) = self.cursor_before {
            if (cand.observed_ms, cand.value.as_str()) <= (cur_ms, cur_val) {
                return;
            }
        }
        if let Some(&prev_ms) = self.best_ms_by_value.get(&cand.value) {
            if cand.observed_ms >= prev_ms {
                return;
            }
            self.ordered.remove(&(prev_ms, cand.value.clone()));
            self.best_ms_by_value
                .insert(cand.value.clone(), cand.observed_ms);
            self.ordered
                .insert((cand.observed_ms, cand.value.clone()), cand);
            return;
        }
        if self.ordered.len() < self.cap {
            self.best_ms_by_value
                .insert(cand.value.clone(), cand.observed_ms);
            self.ordered
                .insert((cand.observed_ms, cand.value.clone()), cand);
            return;
        }
        let better_than_worst = self
            .ordered
            .last_key_value()
            .is_some_and(|((w_ms, w_val), _)| {
                (cand.observed_ms, cand.value.as_str()) < (*w_ms, w_val.as_str())
            });
        self.evicted_any = true;
        if better_than_worst {
            if let Some(((_, popped_val), _)) = self.ordered.pop_last() {
                self.best_ms_by_value.remove(&popped_val);
            }
            self.best_ms_by_value
                .insert(cand.value.clone(), cand.observed_ms);
            self.ordered
                .insert((cand.observed_ms, cand.value.clone()), cand);
        }
    }

    fn into_sorted(self) -> (Vec<NanoRetroCandidate>, bool) {
        (self.ordered.into_values().collect(), self.evicted_any)
    }
}

/// Hard-capped `Read` adapter that rejects streams exceeding `max_bytes` without buffering the file.
struct ByteLimitedReader<R> {
    inner: R,
    read: u64,
    max_bytes: u64,
}

impl<R: std::io::Read> std::io::Read for ByteLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        if self.read > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IOC feed file exceeded safety byte cap during streaming parse",
            ));
        }
        Ok(n)
    }
}

/// Minimal deserialization view of [`nanosiem_core::enrichment::nano_feeds::NanoIocEntry`]:
/// unknown fields (`data`, `tags`, `malware`, `threat_type`, etc.) are skipped zero-copy via
/// `serde::de::IgnoredAny` without constructing `serde_json::Value` DOMs.
#[derive(serde::Deserialize)]
struct SlimRetroIocEntry {
    #[serde(alias = "key", alias = "value")]
    indicator: String,
    #[serde(default, alias = "key_type")]
    ioc_type: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Default)]
struct StreamDocMeta {
    provider: String,
    is_ioc: Option<bool>,
    key_type: Option<String>,
    fetched_at: Option<String>,
    expires_at: Option<String>,
}

fn retro_timestamp_expired(raw: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> bool {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&chrono::Utc) <= now)
        .unwrap_or(true)
}

fn retro_parse_rfc3339_ms(raw: Option<&str>) -> Option<i64> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn push_slim_entry_into_collector(
    entry: SlimRetroIocEntry,
    doc_provider: &str,
    doc_type: Option<&str>,
    observed_ms: i64,
    now: chrono::DateTime<chrono::Utc>,
    feed_filter: &std::collections::BTreeSet<String>,
    type_filter: &std::collections::BTreeSet<String>,
    collector: &mut BoundedRetroCandidateCollector<'_>,
) {
    use nanosiem_core::enrichment::nano_feeds::infer_ioc_type;

    let provider = [entry.provider.trim(), doc_provider]
        .into_iter()
        .find(|p| !p.is_empty() && !matches!(*p, "platform_feeds" | "nanostore_ioc"))
        .unwrap_or("nanostore_ioc")
        .to_string();
    collector.note_provider(&provider);
    if retro_timestamp_expired(entry.expires_at.as_deref(), now) {
        return;
    }
    let value = entry.indicator.trim().to_ascii_lowercase();
    if value.is_empty() {
        return;
    }
    if !feed_filter.is_empty() && !feed_filter.contains(&provider.to_ascii_lowercase()) {
        return;
    }
    let ioc_type = [Some(entry.ioc_type.trim()), doc_type.map(str::trim)]
        .into_iter()
        .flatten()
        .find(|t| !t.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| infer_ioc_type(&value).to_string());
    if !retro_type_allowed(type_filter, &ioc_type) {
        return;
    }
    collector.push(NanoRetroCandidate {
        value,
        artifact_type: ioc_type,
        feed: provider,
        observed_ms,
        from_logs: false,
    });
}

struct StreamFeedPassResult {
    doc_meta: StreamDocMeta,
    meta_changed_after_entries: bool,
    discard_file: bool,
}

fn stream_parse_feed_file_once(
    path: &std::path::Path,
    mtime_ms: Option<i64>,
    now: chrono::DateTime<chrono::Utc>,
    feed_filter: &std::collections::BTreeSet<String>,
    type_filter: &std::collections::BTreeSet<String>,
    preset_meta: Option<&StreamDocMeta>,
    collector: &mut BoundedRetroCandidateCollector<'_>,
) -> Result<StreamFeedPassResult, String> {
    use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let reader = std::io::BufReader::with_capacity(
        64 * 1024,
        ByteLimitedReader {
            inner: file,
            read: 0,
            max_bytes: MAX_RETRO_FEED_FILE_BYTES,
        },
    );
    let mut de = serde_json::Deserializer::from_reader(reader);

    struct EntrySeqSeed<'a, 'c> {
        doc_provider: &'a str,
        doc_type: Option<&'a str>,
        observed_ms: i64,
        now: chrono::DateTime<chrono::Utc>,
        feed_filter: &'a std::collections::BTreeSet<String>,
        type_filter: &'a std::collections::BTreeSet<String>,
        collector: &'a mut BoundedRetroCandidateCollector<'c>,
    }

    impl<'de> DeserializeSeed<'de> for EntrySeqSeed<'_, '_> {
        type Value = ();
        fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct SeqVis<'a, 'c>(EntrySeqSeed<'a, 'c>);
            impl<'de> Visitor<'de> for SeqVis<'_, '_> {
                type Value = ();
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON array of IOC entries")
                }
                fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    let seed = self.0;
                    while let Some(entry) = seq.next_element::<SlimRetroIocEntry>()? {
                        push_slim_entry_into_collector(
                            entry,
                            seed.doc_provider,
                            seed.doc_type,
                            seed.observed_ms,
                            seed.now,
                            seed.feed_filter,
                            seed.type_filter,
                            seed.collector,
                        );
                    }
                    Ok(())
                }
            }
            deserializer.deserialize_seq(SeqVis(self))
        }
    }

    struct RootSeed<'a, 'c> {
        mtime_ms: Option<i64>,
        now: chrono::DateTime<chrono::Utc>,
        feed_filter: &'a std::collections::BTreeSet<String>,
        type_filter: &'a std::collections::BTreeSet<String>,
        preset_meta: Option<&'a StreamDocMeta>,
        collector: &'a mut BoundedRetroCandidateCollector<'c>,
    }

    impl<'de> DeserializeSeed<'de> for RootSeed<'_, '_> {
        type Value = StreamFeedPassResult;
        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct RootVis<'a, 'c>(RootSeed<'a, 'c>);
            impl<'de> Visitor<'de> for RootVis<'_, '_> {
                type Value = StreamFeedPassResult;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an IOC feed JSON object or array")
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    let seed = self.0;
                    let observed_ms = seed.mtime_ms.unwrap_or_else(|| seed.now.timestamp_millis());
                    while let Some(entry) = seq.next_element::<SlimRetroIocEntry>()? {
                        push_slim_entry_into_collector(
                            entry,
                            "",
                            None,
                            observed_ms,
                            seed.now,
                            seed.feed_filter,
                            seed.type_filter,
                            seed.collector,
                        );
                    }
                    Ok(StreamFeedPassResult {
                        doc_meta: StreamDocMeta::default(),
                        meta_changed_after_entries: false,
                        discard_file: false,
                    })
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let seed = self.0;
                    let mut meta = match seed.preset_meta {
                        Some(p) => StreamDocMeta {
                            provider: p.provider.clone(),
                            is_ioc: p.is_ioc,
                            key_type: p.key_type.clone(),
                            fetched_at: p.fetched_at.clone(),
                            expires_at: p.expires_at.clone(),
                        },
                        None => StreamDocMeta::default(),
                    };
                    let mut seen_entries = false;
                    let mut meta_changed_after_entries = false;
                    let now_ms = seed.now.timestamp_millis();

                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "provider" | "feed_id" | "enrichment_name" => {
                                let v: Option<String> = map.next_value()?;
                                if let Some(s) = v {
                                    let trimmed = s.trim().to_string();
                                    if !trimmed.is_empty() {
                                        if seen_entries && trimmed != meta.provider {
                                            meta_changed_after_entries = true;
                                        }
                                        meta.provider = trimmed;
                                    }
                                }
                            }
                            "is_ioc" => {
                                let v: Option<bool> = map.next_value()?;
                                if seen_entries && v != meta.is_ioc {
                                    meta_changed_after_entries = true;
                                }
                                meta.is_ioc = v;
                            }
                            "key_type" => {
                                let v: Option<String> = map.next_value()?;
                                if seen_entries && v != meta.key_type {
                                    meta_changed_after_entries = true;
                                }
                                meta.key_type = v;
                            }
                            "fetched_at" => {
                                let v: Option<String> = map.next_value()?;
                                if seen_entries && v != meta.fetched_at {
                                    meta_changed_after_entries = true;
                                }
                                meta.fetched_at = v;
                            }
                            "expires_at" => {
                                let v: Option<String> = map.next_value()?;
                                if seen_entries && v != meta.expires_at {
                                    meta_changed_after_entries = true;
                                }
                                meta.expires_at = v;
                            }
                            "entries" | "indicators" | "iocs" | "records" => {
                                seen_entries = true;
                                if meta.is_ioc == Some(false)
                                    || retro_timestamp_expired(meta.expires_at.as_deref(), seed.now)
                                {
                                    let _: IgnoredAny = map.next_value()?;
                                } else {
                                    let observed_ms =
                                        retro_parse_rfc3339_ms(meta.fetched_at.as_deref())
                                            .or(seed.mtime_ms)
                                            .unwrap_or(now_ms);
                                    map.next_value_seed(EntrySeqSeed {
                                        doc_provider: meta.provider.as_str(),
                                        doc_type: meta.key_type.as_deref(),
                                        observed_ms,
                                        now: seed.now,
                                        feed_filter: seed.feed_filter,
                                        type_filter: seed.type_filter,
                                        collector: seed.collector,
                                    })?;
                                }
                            }
                            _ => {
                                let _: IgnoredAny = map.next_value()?;
                            }
                        }
                    }

                    let discard_file = meta.is_ioc == Some(false)
                        || retro_timestamp_expired(meta.expires_at.as_deref(), seed.now);
                    Ok(StreamFeedPassResult {
                        doc_meta: meta,
                        meta_changed_after_entries,
                        discard_file,
                    })
                }
            }
            deserializer.deserialize_any(RootVis(self))
        }
    }

    RootSeed {
        mtime_ms,
        now,
        feed_filter,
        type_filter,
        preset_meta,
        collector,
    }
    .deserialize(&mut de)
    .map_err(|e| e.to_string())
}

/// Load hunt candidates from the configured IOC feed files in `feeds_dir`. The rich source
/// files (`platform_ioc.json`, `ioc_lists.json`, `custom_*.json`) are preferred; the merged
/// `ioc.json` is read only when none exist. Expired entries are skipped (a malformed expiry
/// fails closed). `observed_ms` is when the feed was fetched (file `fetched_at`, else file
/// mtime), the feed analogue of ClickHouse's `learned_at` keyset cursor.
#[cfg(test)]
fn load_feed_file_retro_candidates(
    feeds_dir: &std::path::Path,
    feed_filter: &std::collections::BTreeSet<String>,
    type_filter: &std::collections::BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<NanoRetroCandidate> {
    load_feed_file_retro_candidates_bounded(
        feeds_dir,
        feed_filter,
        type_filter,
        now,
        None,
        DEFAULT_RETRO_FEED_CANDIDATE_CAP,
    )
    .0
}

/// Streaming bounded variant of [`load_feed_file_retro_candidates`] (`#480 #6`): reads each feed
/// file via a 64 KiB `BufReader` and retains only the earliest `max_candidates` deduplicated
/// `(observed_ms, value)` entries in RAM, returning `(sorted_candidates, evicted_any)`.
#[cfg(test)]
fn load_feed_file_retro_candidates_bounded(
    feeds_dir: &std::path::Path,
    feed_filter: &std::collections::BTreeSet<String>,
    type_filter: &std::collections::BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
    cursor_before: Option<(i64, &str)>,
    max_candidates: usize,
) -> (Vec<NanoRetroCandidate>, bool) {
    let (candidates, evicted, _) = load_feed_file_retro_candidates_with_providers(
        feeds_dir,
        feed_filter,
        type_filter,
        now,
        cursor_before,
        max_candidates,
    );
    (candidates, evicted)
}

/// [`load_feed_file_retro_candidates_bounded`] plus the lowercased names of all feeds the files
/// provide.
fn load_feed_file_retro_candidates_with_providers(
    feeds_dir: &std::path::Path,
    feed_filter: &std::collections::BTreeSet<String>,
    type_filter: &std::collections::BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
    cursor_before: Option<(i64, &str)>,
    max_candidates: usize,
) -> (Vec<NanoRetroCandidate>, bool, std::collections::HashSet<String>) {
    let mut files: Vec<std::path::PathBuf> = ["platform_ioc.json", "ioc_lists.json"]
        .iter()
        .map(|n| feeds_dir.join(n))
        .filter(|p| p.is_file())
        .collect();
    if let Ok(read_dir) = std::fs::read_dir(feeds_dir) {
        let mut custom: Vec<std::path::PathBuf> = read_dir
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("custom_") && n.ends_with(".json"))
            })
            .collect();
        custom.sort();
        files.extend(custom);
    }
    if files.is_empty() {
        let merged = feeds_dir.join("ioc.json");
        if merged.is_file() {
            files.push(merged);
        }
    }

    let mut global_collector = BoundedRetroCandidateCollector::new(max_candidates, cursor_before);
    for path in files {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_RETRO_FEED_FILE_BYTES {
            tracing::warn!(path = %path.display(), "Retro-hunt skipped oversized IOC feed file");
            continue;
        }
        let mtime_ms = meta
            .modified()
            .ok()
            .map(|t| chrono::DateTime::<chrono::Utc>::from(t).timestamp_millis());
        // Parse into a per-file bounded collector first so if `is_ioc: false` or an expired
        // `expires_at` appears *after* `entries`, the file can be cleanly discarded without
        // polluting `global_collector`.
        let mut file_collector = BoundedRetroCandidateCollector::new(max_candidates, cursor_before);
        let pass1 = match stream_parse_feed_file_once(
            &path,
            mtime_ms,
            now,
            feed_filter,
            type_filter,
            None,
            &mut file_collector,
        ) {
            Ok(res) => res,
            Err(e) => {
                tracing::debug!(path = %path.display(), error = %e, "Retro-hunt could not parse IOC feed file");
                continue;
            }
        };
        if pass1.discard_file {
            // An expired feed still owns its name.
            if pass1.doc_meta.is_ioc != Some(false) && !pass1.doc_meta.provider.is_empty() {
                global_collector.note_provider(&pass1.doc_meta.provider);
            }
            continue;
        }
        if pass1.meta_changed_after_entries {
            let mut pass2_collector =
                BoundedRetroCandidateCollector::new(max_candidates, cursor_before);
            match stream_parse_feed_file_once(
                &path,
                mtime_ms,
                now,
                feed_filter,
                type_filter,
                Some(&pass1.doc_meta),
                &mut pass2_collector,
            ) {
                Ok(res) if !res.discard_file => {
                    file_collector = pass2_collector;
                }
                Ok(_) => continue,
                Err(e) => {
                    tracing::debug!(path = %path.display(), error = %e, "Retro-hunt could not parse IOC feed file on metadata pass");
                    continue;
                }
            }
        }
        global_collector
            .providers
            .extend(std::mem::take(&mut file_collector.providers));
        let (file_cands, file_evicted) = file_collector.into_sorted();
        global_collector.evicted_any |= file_evicted;
        for cand in file_cands {
            global_collector.push(cand);
        }
    }
    let providers = std::mem::take(&mut global_collector.providers);
    let (candidates, evicted) = global_collector.into_sorted();
    (candidates, evicted, providers)
}

fn first_non_empty_row_str<'a>(
    row: &'a std::collections::BTreeMap<String, serde_json::Value>,
    keys: &[&str],
) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = row.get(k).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn infer_indicator_type(val: &str) -> &'static str {
    if val.parse::<std::net::IpAddr>().is_ok() {
        "ip"
    } else if val.starts_with("http://") || val.starts_with("https://") {
        "url"
    } else if val.len() >= 32 && val.chars().all(|c| c.is_ascii_hexdigit()) {
        "hash"
    } else if val.contains('.') {
        "domain"
    } else {
        "indicator"
    }
}

/// Resolve the single authoritative tenant scope for a `nano/spool` retro-hunt run.
///
/// - If the caller already pinned a tenant filter on `nano` (e.g. interactive manual trigger),
///   keep that exact pinned tenant and never allow editable `rule.tags` to escape it.
/// - Otherwise (scheduled background run), honor an explicit `tenant:<id>` / `tenant=<id>` rule
///   tag and fail closed to the deployment's default tenant (`rule_tenant_scope`), NEVER `None`
///   (which would scan across all tenants' segments).
pub(crate) fn resolve_nano_retro_hunt_tenant(
    pinned_tenant: Option<&str>,
    rule: &nanosiem_core::DetectionRule,
) -> String {
    if let Some(pinned) = pinned_tenant.map(str::trim).filter(|t| !t.is_empty()) {
        nano_spool::storage::otel_store::normalize_otel_tenant(pinned)
    } else {
        nanosiem_search::nano_ocsf::signals::rule_tenant_scope(rule)
    }
}

/// Execute one auto retro-hunt rule run directly against PostgreSQL + `NanoOcsfBackend`
/// (zero ClickHouse), recording `retro_hunt_runs`, `retro_hunt_hunted_indicators`,
/// `retro_hunt_rule_state`, and emitting hits through `NanoSignalProcessor`.
pub(crate) async fn execute_nano_retro_hunt_rule(
    pool: &sqlx::PgPool,
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    signal_processor: &nanosiem_search::nano_ocsf::signals::NanoSignalProcessor,
    rule: &nanosiem_core::DetectionRule,
) -> Result<(), ApiError> {
    use nanosiem_core::db::repository::retro_hunt::RetroHuntRepository;
    use nanosiem_core::models::detection_rule::Severity;
    use nanosiem_search::nano_ocsf::detections::{bucket_floor_ms, compute_alert_dedup_hash};
    use nanosiem_search::nano_ocsf::NanoDetectionAlert;

    if rule.mode == RuleMode::Paused {
        return Err(nanosiem_core::DetectionError::RulePaused(rule.id).into());
    }
    if rule.mode == RuleMode::Staging {
        return Ok(());
    }

    let repo = RetroHuntRepository::new(pool.clone());
    let Some(config) = repo
        .get_config(rule.id)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?
    else {
        tracing::warn!(rule_id = %rule.id, "Retro-hunt rule has no config row; skipping nanostore run");
        return Ok(());
    };

    let state = repo
        .get_state(rule.id)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;
    let watermark_before = state.as_ref().and_then(|s| s.watermark);
    let cursor_before: Option<(i64, String)> = state.as_ref().and_then(|s| {
        match (s.watermark, s.watermark_value.as_ref()) {
            (Some(ts), Some(v)) => Some((ts.timestamp_millis(), v.clone())),
            _ => None,
        }
    });

    let run_id = repo
        .start_run(rule.id, watermark_before)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let now = chrono::Utc::now();
    let post_pipeline_scan_cap =
        nanosiem_search::nano_ocsf::detections::LateArrivalBackcheckConfig::from_env()
            .post_pipeline_scan_cap;
    let retro_caps =
        resolve_nano_retro_hunt_caps(post_pipeline_scan_cap, config.max_indicators_per_run);
    // Carbon-33 P0-1 + Wave 2 P1 #11: if caller already pinned a tenant filter on `nano`
    // (manual trigger), never let editable `rule.tags` override it; otherwise fail closed to
    // `rule_tenant_scope(rule)` (explicit `tenant:`/`tenant=` tag or deployment default tenant),
    // NEVER scanning across all tenants (`None`)!
    let effective_tenant = resolve_nano_retro_hunt_tenant(nano.tenant_filter(), rule);
    let scoped_nano = if nano.tenant_filter().is_some() {
        std::sync::Arc::clone(nano)
    } else {
        nano.for_tenant(Some(effective_tenant.clone()))
    };
    let nano_clone = std::sync::Arc::clone(&scoped_nano);
    let feeds = config.feeds.clone();
    let artifact_types = config.artifact_types.clone();
    let lookback_days = config.lookback_days;
    let antijoin_repo = RetroHuntRepository::new(pool.clone());
    let rule_id = rule.id;
    let runtime = tokio::runtime::Handle::current();
    // Candidates the anti-join considered (the run's `candidates_considered`).
    let considered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let considered_in_scan = std::sync::Arc::clone(&considered);

    // Fable rc15 P2-2: ONE scan. The anti-join against PG
    // `retro_hunt_hunted_indicators` runs inside the scan between candidate
    // discovery and the hunt (blocking on the runtime from this blocking
    // worker), so the hot + cold window is read once for candidates and once
    // for hits, instead of a full discovery+hunt pre-scan whose hits were
    // thrown away followed by a second full discovery+hunt.
    let scan_res = tokio::task::spawn_blocking(move || {
        scan_nano_retro_hunt_with_antijoin_and_caps(
            &nano_clone,
            &feeds,
            &artifact_types,
            cursor_before.as_ref().map(|(ms, v)| (*ms, v.as_str())),
            |values| {
                // A log-reported indicator is looked up under two keys but is one candidate.
                let candidates = values
                    .iter()
                    .filter(|v| !v.starts_with(RETRO_LOG_REPORTED_PREFIX))
                    .count();
                considered_in_scan.fetch_add(candidates, std::sync::atomic::Ordering::Relaxed);
                runtime
                    .block_on(antijoin_repo.already_hunted(rule_id, values))
                    .map_err(|e| anyhow::anyhow!("retro-hunt already-hunted lookup failed: {e}"))
            },
            lookback_days,
            retro_caps,
            now,
        )
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("retro-hunt worker failed: {e}")));

    let (to_hunt, hits, truncated, cursor_after) = match scan_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            let msg = err.to_string();
            let _ = repo
                .finish_run(run_id, "error", 0, 0, 0, false, 0, watermark_before, Some(&msg))
                .await;
            return Err(ApiError::InternalError(msg));
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = repo
                .finish_run(run_id, "error", 0, 0, 0, false, 0, watermark_before, Some(&msg))
                .await;
            return Err(err);
        }
    };

    let tenant_id = effective_tenant;
    let severity_str = match rule.severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Informational => "informational",
    };

    if !hits.is_empty() {
        let now_ms = now.timestamp_millis();
        let lookback_ms = i64::from(lookback_days.max(1)) * 86_400_000;
        let window_start_ms = now_ms.saturating_sub(lookback_ms);
        let bucket_ms = bucket_floor_ms(now_ms, 86_400_000);
        let mut alerts = Vec::with_capacity(hits.len());

        for hit in &hits {
            let first_seen = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(hit.first_seen_ms)
                .unwrap_or(now)
                .to_rfc3339();
            let last_seen = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(hit.last_seen_ms)
                .unwrap_or(now)
                .to_rfc3339();
            let verdict = if hit.hosts <= 2 {
                "rare"
            } else if hit.hosts <= 10 {
                "uncommon"
            } else {
                "common"
            };
            // Say so when the indicator was named by a log source and not by a configured feed.
            let origin = if hit.from_logs {
                "indicator reported by a log source"
            } else {
                "threat-intel indicator"
            };
            let message = format!(
                "Retro-hunt: {origin} {} ({}, feed {}) was seen in your logs {} time(s) across {} host(s) — first {}, last {} [{}]",
                hit.indicator, hit.artifact_type, hit.feed, hit.hits, hit.hosts, first_seen, last_seen, verdict
            );
            // Separate keys, so an alert on a log-reported indicator cannot swallow the later
            // alert of a real feed on the same value.
            let retro_rule_key = if hit.from_logs {
                format!("retro-hunt-log-reported:{}", rule.id)
            } else {
                format!("retro-hunt:{}", rule.id)
            };
            let dedup_hash = compute_alert_dedup_hash(
                &retro_rule_key,
                Some(&tenant_id),
                &hit.indicator,
                hit.last_seen_ms,
            );

            let row = serde_json::json!({
                "id": format!("retro_{dedup_hash}"),
                "indicator": hit.indicator,
                "indicator_type": hit.artifact_type,
                "message": message,
                "timestamp": last_seen,
                "_first_seen": first_seen,
                "_last_seen": last_seen,
                "retro": true,
                "retro_ioc": true,
                "retro_feed": hit.feed,
                "retro_source": hit.feed,
                "retro_reported_by_logs": hit.from_logs,
                "retro_verdict": verdict,
                "retro_hits": hit.hits,
                "retro_hosts": hit.hosts,
                "retro_field": hit.matched_field,
                "retro_first_seen": first_seen,
                "retro_last_seen": last_seen,
                "_nano_source_types": hit.origin_source_types,
            });
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.clone(),
                tenant_id: Some(tenant_id.clone()),
                severity: severity_str.to_string(),
                entity_key: format!("indicator={}", hit.indicator),
                match_count: hit.hits.max(1),
                window_start_ms,
                window_end_ms: now_ms,
                window_bucket_start_ms: bucket_ms,
                dedup_hash,
                is_late_arrival_backcheck: false,
                matched_rows: vec![row],
                scan_truncated: false,
            });
        }

        let mut rules_by_id = std::collections::HashMap::with_capacity(1);
        rules_by_id.insert(rule.id.to_string(), rule);
        signal_processor
            .process_tier1_alerts(&rules_by_id, &alerts)
            .await;
    }

    if !to_hunt.is_empty() {
        let pairs: Vec<(String, String)> = to_hunt
            .iter()
            .map(|c| (c.hunted_key(), c.artifact_type.clone()))
            .collect();
        if let Err(e) = repo.record_hunted(rule.id, &pairs).await {
            tracing::warn!(rule_id = %rule.id, error = %e, "Failed to record nanostore hunted indicators");
        }
    }

    let watermark_after = cursor_after
        .as_ref()
        .and_then(|(ms, _)| chrono::DateTime::from_timestamp_millis(*ms));
    if let Err(e) = repo
        .upsert_state(
            rule.id,
            watermark_after,
            cursor_after.as_ref().map(|(_, v)| v.as_str()),
            now,
        )
        .await
    {
        tracing::warn!(rule_id = %rule.id, error = %e, "Failed to persist nanostore retro-hunt cursor");
    }

    let _ = repo
        .finish_run(
            run_id,
            "ok",
            i32::try_from(considered.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(i32::MAX),
            to_hunt.len() as i32,
            hits.len() as i32,
            truncated,
            0,
            watermark_after,
            None,
        )
        .await;

    Ok(())
}

#[cfg(test)]
mod nano_retro_hunt_tests {
    use super::*;
    use chrono::Duration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use serde_json::json;
    use std::collections::HashSet;

    fn cand(ms: i64, v: &str) -> NanoRetroCandidate {
        NanoRetroCandidate {
            value: v.to_string(),
            artifact_type: "ip".to_string(),
            feed: "f".to_string(),
            observed_ms: ms,
            from_logs: false,
        }
    }

    /// Fable rc15 P2-2: the anti-join is applied inside the single scan,
    /// skipping hunted values without counting them against the cap, and the
    /// cursor advances over everything consumed.
    #[test]
    fn select_retro_candidates_skips_hunted_and_caps_after_antijoin() {
        let ordered: Vec<_> = (0..10).map(|i| cand(i, &format!("10.0.0.{i}"))).collect();
        let hunted: HashSet<String> =
            ["10.0.0.0", "10.0.0.1", "10.0.0.3"].iter().map(|s| s.to_string()).collect();
        let mut lookups = 0;
        let (to_hunt, truncated, cursor) = select_retro_candidates(ordered, None, 3, |vals| {
            lookups += 1;
            Ok(vals.iter().filter(|v| hunted.contains(*v)).cloned().collect())
        })
        .unwrap();
        let picked: Vec<_> = to_hunt.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(picked, ["10.0.0.2", "10.0.0.4", "10.0.0.5"]);
        assert!(truncated, "candidates remain after the cap");
        assert_eq!(cursor, Some((5, "10.0.0.5".to_string())));
        assert_eq!(lookups, 1, "one batched anti-join lookup, not one per value");
    }

    #[test]
    fn select_retro_candidates_batches_a_large_hunted_backlog() {
        let n = RETRO_ANTIJOIN_MIN_CHUNK * 3;
        let ordered: Vec<_> = (0..n as i64).map(|i| cand(i, &format!("v{i:05}"))).collect();
        let last = format!("v{:05}", n - 1);
        let mut lookups = 0;
        let (to_hunt, truncated, cursor) = select_retro_candidates(ordered, None, 1, |vals| {
            lookups += 1;
            // Everything but the very last value was hunted already.
            Ok(vals.iter().filter(|v| **v != last).cloned().collect())
        })
        .unwrap();
        assert_eq!(to_hunt.len(), 1);
        assert_eq!(to_hunt[0].value, last);
        assert!(!truncated);
        assert_eq!(cursor, Some(((n - 1) as i64, last.clone())));
        assert_eq!(lookups, 3, "bounded batches of RETRO_ANTIJOIN_MIN_CHUNK");
    }

    #[test]
    fn select_retro_candidates_propagates_lookup_errors() {
        let err = select_retro_candidates(vec![cand(1, "a")], None, 5, |_| {
            Err(anyhow::anyhow!("pg down"))
        })
        .unwrap_err();
        assert!(err.to_string().contains("pg down"));
    }

        #[test]
    fn feed_file_candidates_respect_filters_expiry_and_hash_aliases() {
        let dir = std::env::temp_dir().join(format!("nan6140_retro_feeds_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = chrono::Utc::now();
        let future = (now + Duration::days(1)).to_rfc3339();
        let past = (now - Duration::days(1)).to_rfc3339();
        let fetched = (now - Duration::hours(2)).to_rfc3339();
        std::fs::write(
            dir.join("custom_tf.json"),
            json!({
                "provider": "threatfox",
                "fetched_at": fetched,
                "entries": [
                    { "indicator": "198.51.100.9", "ioc_type": "ip", "expires_at": future },
                    { "indicator": "203.0.113.1", "ioc_type": "ip", "expires_at": past },
                    { "indicator": "203.0.113.2", "ioc_type": "ip", "expires_at": "not-a-date" },
                    { "indicator": "EVIL.Example", "ioc_type": "domain" },
                    { "indicator": "44D88612FEA8A8F36DE82E1278ABB02F", "ioc_type": "md5" }
                ]
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.join("custom_other.json"),
            json!({ "provider": "otherfeed", "entries": [{ "indicator": "192.0.2.7", "ioc_type": "ip" }] })
                .to_string(),
        )
        .unwrap();
        // The merged copy is ignored while rich source files exist.
        std::fs::write(
            dir.join("ioc.json"),
            json!({ "provider": "nanostore_ioc", "entries": [{ "indicator": "192.0.2.99", "provider": "threatfox", "ioc_type": "ip" }] })
                .to_string(),
        )
        .unwrap();

        let feeds: std::collections::BTreeSet<String> = ["threatfox".to_string()].into_iter().collect();
        let none = std::collections::BTreeSet::new();
        let got = load_feed_file_retro_candidates(&dir, &feeds, &none, now);
        let vals: Vec<&str> = got.iter().map(|c| c.value.as_str()).collect();
        // Streaming bounded loader returns deduplicated candidates in canonical `(observed_ms, value)` keyset order.
        assert_eq!(vals, vec!["198.51.100.9", "44d88612fea8a8f36de82e1278abb02f", "evil.example"]);
        assert!(got.iter().all(|c| c.feed == "threatfox"));
        let fetched_ms = chrono::DateTime::parse_from_rfc3339(&fetched).unwrap().timestamp_millis();
        assert!(got.iter().all(|c| c.observed_ms == fetched_ms));

        // `hash` selects concrete hash algorithms from feeds.
        let hash: std::collections::BTreeSet<String> = ["hash".to_string()].into_iter().collect();
        let got = load_feed_file_retro_candidates(&dir, &feeds, &hash, now);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].artifact_type, "md5");

        // No rich files: the merged ioc.json is used.
        std::fs::remove_file(dir.join("custom_tf.json")).unwrap();
        std::fs::remove_file(dir.join("custom_other.json")).unwrap();
        let got = load_feed_file_retro_candidates(&dir, &feeds, &none, now);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].value, "192.0.2.99");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn row_cell_strings_reads_scalars_and_array_leaves() {
        let arr = json!(["md5_x", 7, "sha256_y"]);
        assert_eq!(row_cell_strings(&arr).collect::<Vec<_>>(), vec!["md5_x", "sha256_y"]);
        assert_eq!(row_cell_strings(&json!("one")).collect::<Vec<_>>(), vec!["one"]);
        assert_eq!(row_cell_strings(&json!(3)).count(), 0);
    }

    #[test]
    fn nano_retro_hunt_discovers_ioc_candidates_and_hunts_historical_ocsf_logs() {
        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_retro_hunt_test_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = chrono::Utc::now();
        let hist_ms = (now - Duration::hours(12)).timestamp_millis();
        let ioc_ms = (now - Duration::minutes(10)).timestamp_millis();
        let fw_stid = deterministic_source_type_id("acme_firewall");

        let hist_payload = json!({
            "class_uid": 4001,
            "device": { "hostname": "edge-gw-01" },
            "dst_endpoint": { "ip": "198.51.100.77" },
            "source_type": "acme_firewall"
        });
        let ioc_payload = json!({
            "class_uid": 4001,
            "device": { "hostname": "edge-gw-02" },
            "dst_endpoint": { "ip": "198.51.100.77" },
            "source_type": "acme_firewall",
            "enrichments": {
                "ioc_value": "198.51.100.77",
                "ioc_type": "ip",
                "ioc_feed": "threatfox"
            }
        });
        let recs = vec![
            OcsfRecord {
                id: mint_uuidv8(hist_ms, 4001, 1, 1),
                event_time_ms: hist_ms,
                ingest_time_ms: hist_ms + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: fw_stid,
                source_type: "acme_firewall".to_string(),
                wire_bytes: serde_json::to_vec(&hist_payload).unwrap().len(),
                payload: hist_payload,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(ioc_ms, 4001, 1, 2),
                event_time_ms: ioc_ms,
                ingest_time_ms: ioc_ms + 5,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: fw_stid,
                source_type: "acme_firewall".to_string(),
                wire_bytes: serde_json::to_vec(&ioc_payload).unwrap().len(),
                payload: ioc_payload,
                matched_rule_ids: Vec::new(),
            },
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("retro_seg.seg"),
            recs,
            WriterConfig {
                segment_id: "retro_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "retro_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = nanosiem_search::NanoOcsfBackend::open(&dir).unwrap();
        let (to_hunt, hits, truncated, cursor) = scan_nano_retro_hunt_candidates_and_hits(
            &nano,
            &["threatfox".to_string()],
            &["ip".to_string()],
            None,
            &HashSet::new(),
            7,
            100,
            now,
        )
        .expect("nanostore retro hunt scan");

        assert!(!truncated);
        assert!(cursor.is_some());
        assert_eq!(to_hunt.len(), 1);
        assert_eq!(to_hunt[0].value, "198.51.100.77");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].indicator, "198.51.100.77");
        assert_eq!(hits[0].hits, 2);
        assert_eq!(hits[0].hosts, 2);
        assert_eq!(hits[0].feed, "threatfox");

        // Anti-join prevents re-hunting already-hunted indicators.
        let hunted: HashSet<String> = ["198.51.100.77".to_string()].into_iter().collect();
        let (to_hunt2, hits2, _, _) = scan_nano_retro_hunt_candidates_and_hits(
            &nano,
            &["threatfox".to_string()],
            &["ip".to_string()],
            None,
            &hunted,
            7,
            100,
            now,
        )
        .expect("second scan with hunted set");
        assert!(to_hunt2.is_empty());
        assert!(hits2.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One hot segment of `(event time, source, payload)` rows in a fresh data directory.
    fn retro_backend(
        rows: Vec<(i64, &str, serde_json::Value)>,
    ) -> (tempfile::TempDir, nanosiem_search::NanoOcsfBackend) {
        let dir = tempfile::tempdir().unwrap();
        let recs = rows
            .into_iter()
            .enumerate()
            .map(|(i, (ms, source, payload))| OcsfRecord {
                id: mint_uuidv8(ms, 4001, 1, i as u64 + 1),
                event_time_ms: ms,
                ingest_time_ms: ms,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id(source),
                source_type: source.to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("retro_seg.seg"),
            recs,
            WriterConfig { segment_id: "retro_seg".to_string(), ..Default::default() },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "retro_seg.seg".to_string(), "l0"), None)
            .unwrap();
        let nano = nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap();
        (dir, nano)
    }

    fn write_feed(dir: &std::path::Path, provider: &str, fetched: chrono::DateTime<chrono::Utc>, values: &[&str]) {
        let feeds = dir.join("enrichment_feeds");
        std::fs::create_dir_all(&feeds).unwrap();
        let entries: Vec<_> = values.iter().map(|v| json!({"indicator": v, "ioc_type": "ip"})).collect();
        std::fs::write(
            feeds.join(format!("custom_{provider}.json")),
            json!({"provider": provider, "fetched_at": fetched.to_rfc3339(), "entries": entries}).to_string(),
        )
        .unwrap();
    }

    fn reported(feed: &str, value: &str) -> serde_json::Value {
        json!({
            "class_uid": 4001,
            "source_type": "vendor_edr",
            "unmapped": {"ioc_value": value, "ioc_type": "ip", "ioc_feed": feed}
        })
    }

    /// f035: a log sender writes rows that look like indicators. They must not enter a feed that
    /// a feed file provides, move the cursor past it, or count as its hunt.
    #[test]
    fn a_log_sender_cannot_inject_into_or_suppress_a_configured_feed() {
        let now = chrono::Utc::now();
        let ago = |h: i64| (now - Duration::hours(h)).timestamp_millis();
        let traffic = |ip: &str| json!({"class_uid": 4001, "source_type": "acme_firewall", "dst_endpoint": {"ip": ip}});
        let (dir, nano) = retro_backend(vec![
            (ago(20), "acme_firewall", traffic("198.51.100.7")),
            (ago(19), "acme_firewall", traffic("203.0.113.9")),
            // Names the configured feed; names a feed of its own, dated in the future.
            (ago(2), "vendor_edr", reported("threatfox", "203.0.113.9")),
            ((now + Duration::days(300)).timestamp_millis(), "vendor_edr", reported("own_feed", "198.51.100.7")),
        ]);
        write_feed(dir.path(), "threatfox", now - Duration::hours(1), &["198.51.100.7"]);
        let scan = |feeds: &[String], cursor: Option<(i64, &str)>, hunted: &HashSet<String>| {
            scan_nano_retro_hunt_candidates_and_hits(&nano, feeds, &[], cursor, hunted, 7, 100, now).unwrap()
        };

        for feeds in [vec!["threatfox".to_string()], vec![]] {
            let (to_hunt, hits, _, cursor) = scan(&feeds, None, &HashSet::new());
            let values: Vec<_> = to_hunt.iter().map(|c| (c.value.as_str(), c.from_logs)).collect();
            assert_eq!(values, [("198.51.100.7", false)], "{feeds:?}");
            assert_eq!(hits.len(), 1, "{feeds:?}");
            assert_eq!(hits[0].feed, "threatfox");
            assert!(cursor.unwrap().0 <= now.timestamp_millis(), "{feeds:?}");
        }

        // The value was hunted because a log named it: the feed still gets its own hunt.
        let by_log: HashSet<String> = [format!("{RETRO_LOG_REPORTED_PREFIX}198.51.100.7")].into();
        assert_eq!(scan(&[], None, &by_log).0.len(), 1);
        // A cursor an earlier release let a sender push into the future does not hide the feed.
        let poisoned = (now + Duration::days(300)).timestamp_millis();
        assert_eq!(scan(&[], Some((poisoned, "x")), &HashSet::new()).0.len(), 1);
        // Hunted by the feed, as stored by v2.7.6 too: not again.
        let by_feed: HashSet<String> = ["198.51.100.7".to_string()].into();
        assert!(scan(&[], None, &by_feed).0.is_empty());
    }

    /// Legitimate path: a vendor that reports its own indicators in its events, next to a
    /// configured feed, is still hunted, and is marked as reported by a log.
    #[test]
    fn indicators_a_vendor_reports_in_its_logs_are_still_hunted_beside_a_feed() {
        let now = chrono::Utc::now();
        let ago = |h: i64| (now - Duration::hours(h)).timestamp_millis();
        let (dir, nano) = retro_backend(vec![
            (ago(20), "acme_firewall", json!({"class_uid": 4001, "source_type": "acme_firewall", "dst_endpoint": {"ip": "203.0.113.9"}})),
            (ago(10), "vendor_edr", reported("vendor_intel", "203.0.113.9")),
        ]);
        write_feed(dir.path(), "threatfox", now - Duration::hours(1), &["198.51.100.7"]);
        // The cursor is already past the vendor's row: it pages the feed, not the logs.
        let cursor = (ago(5), "");
        let (to_hunt, hits, _, _) =
            scan_nano_retro_hunt_candidates_and_hits(&nano, &[], &[], Some(cursor), &HashSet::new(), 7, 100, now)
                .unwrap();
        assert_eq!(to_hunt.len(), 2);
        assert!(!to_hunt[0].from_logs, "feeds first");
        let hit = hits.iter().find(|h| h.indicator == "203.0.113.9").expect("vendor indicator hunted");
        assert!(hit.from_logs);
        assert_eq!(hit.feed, "vendor_intel");
        // v2.7.6 stored both kinds under the plain value.
        let old: HashSet<String> = ["203.0.113.9".to_string(), "198.51.100.7".to_string()].into();
        let again = scan_nano_retro_hunt_candidates_and_hits(&nano, &[], &[], None, &old, 7, 100, now).unwrap();
        assert!(again.0.is_empty());
    }

    #[test]
    fn log_reported_indicators_only_get_the_budget_the_feeds_leave() {
        let log = |ms, v: &str| NanoRetroCandidate { from_logs: true, ..cand(ms, v) };
        let none = |_: &[String]| Ok(HashSet::new());
        let logs: Vec<_> = (0..50).map(|i| log(i, &format!("log{i:02}"))).collect();
        let feed = vec![cand(100, "a"), cand(101, "b")];
        let (picked, truncated, cursor) =
            select_feed_then_log_candidates(feed.clone(), logs.clone(), true, None, 2, 1_000, none).unwrap();
        assert_eq!(picked.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        assert!(truncated);
        assert_eq!(cursor, Some((101, "b".to_string())));
        let (picked, _, cursor) =
            select_feed_then_log_candidates(feed, logs, true, None, 10, 1_000, none).unwrap();
        assert_eq!(picked.iter().filter(|c| c.from_logs).count(), 8);
        assert_eq!(cursor, Some((101, "b".to_string())), "log rows never move the feeds' cursor");
        // Without any feed file the log rows page themselves, never past now.
        let (_, _, cursor) =
            select_feed_then_log_candidates(vec![], vec![log(5_000, "x")], false, None, 10, 1_000, none).unwrap();
        assert_eq!(cursor, Some((1_000, "x".to_string())));
    }

    #[test]
    fn wave2_p1_11_resolve_nano_retro_hunt_tenant_fails_closed_and_honors_pin() {
        use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, RuleMode, Severity};
        use nanosiem_core::DetectionRule;

        let now = chrono::Utc::now();
        let make_rule = |tags: Vec<String>| DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Retro Hunt Rule".to_string(),
            description: None,
            query: "*".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("0 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags,
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: now,
            updated_at: now,
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(60),
            dataset: None,
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "retro_hunt".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        // 1. Untagged scheduled rule MUST fail closed to deployment tenant (never empty / cross-tenant).
        let untagged = make_rule(vec![]);
        let resolved_untagged = resolve_nano_retro_hunt_tenant(None, &untagged);
        assert_eq!(
            resolved_untagged,
            nanosiem_search::nano_ocsf::signals::rule_tenant_scope(&untagged)
        );
        assert!(!resolved_untagged.is_empty());

        // 2. Tagged scheduled rule honors both `tenant:<id>` and `tenant=<id>` (normalized lowercase).
        let tagged_colon = make_rule(vec!["tenant:acme".to_string()]);
        assert_eq!(resolve_nano_retro_hunt_tenant(None, &tagged_colon), "acme");
        let tagged_eq = make_rule(vec!["TENANT=Beta-Corp".to_string()]);
        assert_eq!(resolve_nano_retro_hunt_tenant(None, &tagged_eq), "beta-corp");

        // 3. Manual caller-pinned tenant CANNOT be escaped by editable `rule.tags`.
        let forged_tag = make_rule(vec!["tenant:victim-tenant".to_string()]);
        assert_eq!(
            resolve_nano_retro_hunt_tenant(Some("caller-tenant"), &forged_tag),
            "caller-tenant"
        );
    }

    #[test]
    fn cf4_streaming_retro_feed_parse_enforces_top_k_cursor_dedup_and_late_meta() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::Utc::now();
        let t1 = (now - chrono::Duration::hours(3)).to_rfc3339();
        let t2 = (now - chrono::Duration::hours(2)).to_rfc3339();
        let t3 = (now - chrono::Duration::hours(1)).to_rfc3339();
        let expired = (now - chrono::Duration::minutes(5)).to_rfc3339();

        // File 1: standard envelope with 20 indicators + extra `data` payloads (ignored zero-DOM).
        let entries1: Vec<serde_json::Value> = (0..20)
            .map(|i| {
                serde_json::json!({
                    "indicator": format!("198.51.100.{i}"),
                    "ioc_type": "ip",
                    "provider": "feed_a",
                    "data": { "blob": "ignored-metadata-not-retained" }
                })
            })
            .collect();
        std::fs::write(
            dir.path().join("platform_ioc.json"),
            serde_json::to_vec(&serde_json::json!({
                "provider": "feed_a",
                "fetched_at": t2,
                "entries": entries1,
            }))
            .unwrap(),
        )
        .unwrap();

        // File 2: hand-crafted envelope where `entries` appears BEFORE `fetched_at` and `provider`,
        // containing an earlier timestamp for an overlapping indicator (`198.51.100.19`) + an expired one.
        let raw_late_meta = format!(
            r#"{{"entries":[{{"indicator":"198.51.100.19"}},{{"indicator":"198.51.100.99","expires_at":"{expired}"}}],"fetched_at":"{t1}","provider":"feed_b","key_type":"ip"}}"#
        );
        std::fs::write(dir.path().join("custom_late.json"), raw_late_meta).unwrap();

        // File 3: `is_ioc: false` appearing AFTER `entries` MUST be discarded cleanly!
        let raw_non_ioc = format!(
            r#"{{"entries":[{{"indicator":"203.0.113.250"}}],"fetched_at":"{t3}","is_ioc":false}}"#
        );
        std::fs::write(dir.path().join("custom_non_ioc.json"), raw_non_ioc).unwrap();

        let empty_filter = std::collections::BTreeSet::new();
        let (cands, evicted) = load_feed_file_retro_candidates_bounded(
            dir.path(),
            &empty_filter,
            &empty_filter,
            now,
            None,
            5,
        );
        assert!(evicted, "20+ indicators into cap=5 must mark evicted_any=true");
        assert_eq!(cands.len(), 5, "bounded collector must retain at most cap=5 indicators");
        // Earliest timestamp (`t1`) indicator `198.51.100.19` from late-meta file MUST win slot 0!
        assert_eq!(cands[0].value, "198.51.100.19");
        assert_eq!(cands[0].feed, "feed_b");
        assert!(
            !cands.iter().any(|c| c.value == "198.51.100.99" || c.value == "203.0.113.250"),
            "expired and is_ioc=false indicators must never appear: {cands:?}"
        );
        // Lexicographically earliest 4 from `t2` fill slots 1..5 (`198.51.100.0`, `.1`, `.10`, `.11`).
        assert_eq!(cands[1].value, "198.51.100.0");
        assert_eq!(cands[2].value, "198.51.100.1");
        assert_eq!(cands[3].value, "198.51.100.10");
        assert_eq!(cands[4].value, "198.51.100.11");
    }

    #[test]
    fn fable_p1_9_feed_eviction_truncates_ordered_before_cursor_advance_preventing_skips() {
        let dir = tempfile::tempdir().unwrap();
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-06T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let feed_ts = "2026-12-05T00:00:00Z";
        let feed_ms = chrono::DateTime::parse_from_rfc3339(feed_ts)
            .unwrap()
            .timestamp_millis();
        let newer_log_ms = feed_ms + 3_600_000;

        // 12 feed IOCs at `feed_ms`, loaded with bounded cap = 4 so 8 are evicted on pass 1.
        let entries: Vec<serde_json::Value> = (0..12)
            .map(|i| {
                serde_json::json!({
                    "indicator": format!("198.51.100.{i:02}"),
                    "ioc_type": "ip",
                    "provider": "feed_a"
                })
            })
            .collect();
        std::fs::write(
            dir.path().join("platform_ioc.json"),
            serde_json::to_vec(&serde_json::json!({
                "provider": "feed_a",
                "fetched_at": feed_ts,
                "entries": entries,
            }))
            .unwrap(),
        )
        .unwrap();

        let empty_filter = std::collections::BTreeSet::new();
        // Pre-mark the first 4 feed IOCs as already hunted so pass 1 has 0 huntable feed IOCs
        // below the eviction ceiling, while newer enriched log IOCs sit above the ceiling.
        let mut already_hunted: std::collections::HashSet<String> = (0..4)
            .map(|i| format!("198.51.100.{i:02}"))
            .collect();
        let mut hunted_order: Vec<String> = Vec::new();
        let mut cursor: Option<(i64, String)> = None;

        for pass in 0..6 {
            let cursor_ref = cursor.as_ref().map(|(ms, v)| (*ms, v.as_str()));
            let (feed_cands, feed_evicted) = load_feed_file_retro_candidates_bounded(
                dir.path(),
                &empty_filter,
                &empty_filter,
                now,
                cursor_ref,
                4,
            );
            let ceiling = if feed_evicted {
                feed_cands
                    .last()
                    .map(|c| (c.observed_ms, c.value.clone()))
            } else {
                None
            };

            let mut unique: std::collections::BTreeMap<String, NanoRetroCandidate> =
                std::collections::BTreeMap::new();
            // Newer log IOCs at `newer_log_ms` (after `feed_ms`) always present in the scan window.
            for j in 0..2 {
                let val = format!("203.0.113.{j:02}");
                if cursor_ref.is_some_and(|(cm, cv)| (newer_log_ms, val.as_str()) <= (cm, cv)) {
                    continue;
                }
                unique.insert(
                    val.clone(),
                    NanoRetroCandidate {
                        value: val,
                        artifact_type: "ip".to_string(),
                        feed: "nanostore_ioc".to_string(),
                        observed_ms: newer_log_ms,
                        from_logs: true,
                    },
                );
            }
            for c in feed_cands {
                unique.entry(c.value.clone()).or_insert(c);
            }

            let mut ordered: Vec<NanoRetroCandidate> = unique.into_values().collect();
            ordered.sort_by(|a, b| {
                a.observed_ms
                    .cmp(&b.observed_ms)
                    .then_with(|| a.value.cmp(&b.value))
            });
            truncate_ordered_for_feed_eviction(&mut ordered, ceiling.as_ref());

            let (to_hunt, sel_truncated, next_cursor) =
                select_retro_candidates(ordered, cursor_ref, 4, |vals| {
                    Ok(vals
                        .iter()
                        .filter(|v| already_hunted.contains(*v))
                        .cloned()
                        .collect())
                })
                .unwrap();

            if pass == 0 {
                // Pass 0 had all 4 kept feed IOCs already hunted: cursor MUST stop at the feed
                // eviction ceiling (`198.51.100.03`), NOT jump ahead to `203.0.113.00`!
                assert!(feed_evicted);
                assert!(to_hunt.is_empty());
                assert_eq!(next_cursor, Some((feed_ms, "198.51.100.03".to_string())));
                assert!(sel_truncated || feed_evicted);
            }

            for c in to_hunt {
                already_hunted.insert(c.value.clone());
                hunted_order.push(c.value);
            }
            cursor = next_cursor;
            if !(sel_truncated || feed_evicted) {
                break;
            }
        }

        // All 8 previously evicted feed IOCs (`04..=11`) AND both newer log IOCs MUST be hunted!
        let expected: Vec<String> = (4..12)
            .map(|i| format!("198.51.100.{i:02}"))
            .chain((0..2).map(|j| format!("203.0.113.{j:02}")))
            .collect();
        assert_eq!(
            hunted_order, expected,
            "every evicted feed IOC and newer log IOC must be hunted with zero permanent skips"
        );
    }

    #[test]
    fn wave2_nano_retro_hunt_caps_scale_with_scan_cap_and_honor_smaller_override() {
        // ClickHouse default stays untouched at 500.
        assert_eq!(
            nanosiem_core::models::retro_hunt::DEFAULT_RETRO_HUNT_MAX_INDICATORS,
            500
        );

        // Baseline 50k scan cap preserves legacy 50k / 25k / 500 caps.
        assert_eq!(
            resolve_nano_retro_hunt_caps(50_000, 500),
            NanoRetroHuntCaps {
                candidate_head_cap: 50_000,
                hit_head_cap: 25_000,
                max_indicators: 500,
                feed_candidate_cap: 4_096,
            }
        );

        // 100k -> 2x, 200k -> 4x, 400k -> 8x with safe upper bounds.
        assert_eq!(
            resolve_nano_retro_hunt_caps(100_000, 500),
            NanoRetroHuntCaps {
                candidate_head_cap: 100_000,
                hit_head_cap: 50_000,
                max_indicators: 1_000,
                feed_candidate_cap: 8_000,
            }
        );
        assert_eq!(
            resolve_nano_retro_hunt_caps(200_000, 500),
            NanoRetroHuntCaps {
                candidate_head_cap: 200_000,
                hit_head_cap: 100_000,
                max_indicators: 2_000,
                feed_candidate_cap: 16_000,
            }
        );
        assert_eq!(
            resolve_nano_retro_hunt_caps(400_000, 500),
            NanoRetroHuntCaps {
                candidate_head_cap: 400_000,
                hit_head_cap: 200_000,
                max_indicators: 4_000,
                feed_candidate_cap: 32_000,
            }
        );

        // Enormous scan cap is clamped cleanly so OOM is impossible.
        assert_eq!(
            resolve_nano_retro_hunt_caps(10_000_000, 500),
            NanoRetroHuntCaps {
                candidate_head_cap: MAX_NANO_RETRO_CANDIDATE_HEAD_CAP,
                hit_head_cap: MAX_NANO_RETRO_HIT_HEAD_CAP,
                max_indicators: MAX_NANO_RETRO_SCALED_INDICATORS,
                feed_candidate_cap: 32_000,
            }
        );

        // Explicit smaller per-rule indicator override (< 500) is honored verbatim even on large RAM.
        let narrowed = resolve_nano_retro_hunt_caps(400_000, 120);
        assert_eq!(narrowed.max_indicators, 120);
        assert_eq!(narrowed.candidate_head_cap, 400_000);
        assert_eq!(narrowed.hit_head_cap, 200_000);
        assert_eq!(narrowed.feed_candidate_cap, 4_096);

        // Wave 2 P1 #8: high configured_max_indicators (> 4_000) MUST clamp safely, NEVER panic!
        let high_cfg = resolve_nano_retro_hunt_caps(400_000, 10_000);
        assert_eq!(high_cfg.max_indicators, MAX_NANO_RETRO_SCALED_INDICATORS);
        assert_eq!(high_cfg.candidate_head_cap, 400_000);
        assert_eq!(high_cfg.hit_head_cap, 200_000);
        assert_eq!(high_cfg.feed_candidate_cap, 32_000);

        let high_cfg_small_ram = resolve_nano_retro_hunt_caps(50_000, 10_000);
        assert_eq!(
            high_cfg_small_ram.max_indicators,
            MAX_NANO_RETRO_SCALED_INDICATORS
        );
        assert_eq!(high_cfg_small_ram.candidate_head_cap, 50_000);
    }
}
