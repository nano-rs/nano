// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection rule testing, formatting, and validation

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::{Duration, Utc};
use nanosiem_core::auth::permissions;
use nanosiem_core::search::TimeRangeInput;
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_rules::{DetectionService, HistoricalAnalysisResult};

use super::strip_comments;
use super::types::*;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// Default test range when the client doesn't pass one. Matches Chronicle's
/// "Run rule against historical data" default. Short on purpose so the
/// drawer opens cheaply — explicit longer ranges are an opt-in click.
const DEFAULT_TEST_RANGE_HOURS: i64 = 1;

/// NAN-2047: compose the caller's EFFECTIVE per-source deny scope for the rule
/// tester — the per-source RBAC deny set (NAN-1799) unioned with the `audit`
/// source unless the caller holds `audit:view`. Identical composition to the
/// canonical search / alert / dashboard surfaces (`effective_viewer_scope` in
/// handlers/alerts.rs), so the tester cannot become an unrestricted alternate
/// search surface. An unrestricted caller with `audit:view` yields an empty
/// deny set → byte-identical SQL to before.
///
/// NAN-2055: the composition now lives on `AuthContext`; this stays as a local
/// alias for the call sites below.
fn effective_viewer_scope(auth: &AuthContext) -> nanosiem_core::auth::ScopeSet {
    auth.effective_viewer_scope()
}

/// Validation message for an unknown `dataset` selector. Lists every dataset a
/// rule can be saved with (including `risk`), so the copy never drifts from
/// `VALID_DATASETS`.
fn invalid_dataset_message(ds: &str) -> String {
    format!(
        "invalid dataset '{ds}' (expected one of: {})",
        nanosiem_core::models::detection_rule::VALID_DATASETS.join(", ")
    )
}

/// Resolve the test time window from the request. Falls back to the legacy
/// `days` field for back-compat with older clients, then to a 1-hour default.
fn resolve_test_range(request: &TestRuleRequest) -> TimeRangeInput {
    if let Some(tr) = &request.time_range {
        return TimeRangeInput::new(tr.start, tr.end);
    }
    let end = Utc::now();
    // Carbon-16 P1-6: clamp days and use `try_days` so adversarial `days: i64::MAX` never panics.
    let start = if request.days > 0 {
        let clamped_days = request.days.min(365);
        Duration::try_days(clamped_days)
            .map(|d| end - d)
            .unwrap_or_else(|| end - Duration::hours(DEFAULT_TEST_RANGE_HOURS))
    } else {
        end - Duration::hours(DEFAULT_TEST_RANGE_HOURS)
    };
    TimeRangeInput::new(start, end)
}

/// Test a detection rule against historical data using the same per-window
/// evaluation the production scheduler would perform (NAN-741).
///
/// For a rule with `schedule: */5 * * * *` and `lookback: 15m`, a 1-hour test
/// runs the query 12 times — once per cron tick within the user-selected
/// range, against `[tick - 15m, tick]` — and aggregates per-window match
/// counts. Hard-capped at 14 days. Per-user concurrency capped at one
/// in-flight test (returns 429 otherwise) so click-spam can't amplify the
/// fanout against ClickHouse.
/// NAN-5470: the rule tester runs the caller's (possibly edited) query, so it
/// runs as the interactive search identity, like POST /api/search.
fn user_detection_service(state: &AppState) -> DetectionService {
    if state.dual_pool.has_clickhouse_search() {
        state.detection_service.with_search_client(state.dual_pool.clickhouse_search().clone())
    } else {
        state.detection_service.clone()
    }
}

#[utoipa::path(
    post,
    path = "/api/rules/{id}/test",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID")
    ),
    request_body = TestRuleRequest,
    responses(
        (status = 200, description = "Historical analysis results", body = HistoricalAnalysisResult),
        (status = 400, description = "Invalid request (e.g. range exceeds 14 days)", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:view + search:execute", body = ErrorResponse),
        (status = 404, description = "Rule not found", body = ErrorResponse),
        (status = 429, description = "Another rule test is already in flight for this user", body = ErrorResponse),
        (status = 503, description = "Distributed rule-test admission is unavailable", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn test_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<TestRuleRequest>,
) -> Result<Json<HistoricalAnalysisResult>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    // NAN-2047: this executes stepped ClickHouse searches over logs and returns
    // raw `sample_events` — the same data surface as POST /api/search, which
    // requires search:execute (NAN-2028). Require it here too; detections:view
    // alone let a principal denied canonical search read sampled log rows. (When
    // the drawer supplies a query override below, that's an even stronger reason.)
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

    let _guard = state
        .rule_test_admission
        .acquire(auth.user_id())
        .await
        .map_err(|error| ApiError::ServiceUnavailable(error.to_string()))?
        .ok_or_else(|| {
            ApiError::TooManyRequests(
                "A rule test is already running. Wait for it to finish before starting another."
                    .to_string(),
            )
        })?;

    let time_range = resolve_test_range(&request);
    let clean_query = strip_comments(&request.query);

    // Look up the saved rule so we can step at its actual schedule + lookback.
    // A deleted (archived) rule is a 404 (NAN-5672).
    let rule = state.detection_service.get_active_rule(*id).await?;

    // NAN-2047: run the tester's searches under the caller's effective scope so
    // a source-restricted principal can't read denied sources through it.
    let scope = effective_viewer_scope(&auth);
    if let Some(nano) = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.for_tenant(auth.explicit_tenant_id()))
    {
        let effective_query = if clean_query.is_empty() {
            rule.query.as_str()
        } else {
            clean_query.as_str()
        };
        let result = live_test_nano_ocsf(
            &nano,
            rule.id,
            rule.name.clone(),
            effective_query,
            &time_range,
            rule.schedule_cron.as_deref(),
            rule.lookback_minutes.map(|m| m as i64),
            rule.dataset.as_deref(),
            &scope,
        )
        .await?;
        return Ok(Json(result));
    }

    let tester = user_detection_service(&state);
    let result = if clean_query.is_empty() {
        // Standard case: testing the saved rule as-is.
        tester
            .analyze_rule_stepped(&rule, time_range, &scope)
            .await?
    } else {
        // The drawer lets users edit the query before testing without saving.
        // Step at the saved rule's schedule + lookback against the new query.
        tester
            .analyze_query_stepped(
                &clean_query,
                time_range,
                rule.schedule_cron.as_deref(),
                rule.lookback_minutes.map(|m| m as i64),
                rule.dataset.clone(),
                &scope,
            )
            .await?
    };
    Ok(Json(result))
}

/// Test a query without creating a rule (NAN-741).
///
/// Uses the same stepped per-window evaluator as `test_detection`. The
/// caller can pass `schedule_cron` and `lookback_minutes` in the request to
/// match a specific rule shape; otherwise defaults to a 5-min schedule and
/// 15-min lookback so the histogram reflects something close to what a
/// typical scheduled rule would produce.
#[utoipa::path(
    post,
    path = "/api/rules/test",
    tag = "detections",
    request_body = TestRuleRequest,
    responses(
        (status = 200, description = "Historical analysis results", body = HistoricalAnalysisResult),
        (status = 400, description = "Invalid request (e.g. range exceeds 14 days)", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:create + search:execute", body = ErrorResponse),
        (status = 429, description = "Another rule test is already in flight for this user", body = ErrorResponse),
        (status = 503, description = "Distributed rule-test admission is unavailable", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn test_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<TestRuleRequest>,
) -> Result<Json<HistoricalAnalysisResult>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_CREATE)?;
    // NAN-2047: executes an arbitrary caller-supplied query as stepped ClickHouse
    // searches and returns raw `sample_events` — require search:execute, matching
    // POST /api/search. detections:create alone was an alternate raw-log surface.
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

    let _guard = state
        .rule_test_admission
        .acquire(auth.user_id())
        .await
        .map_err(|error| ApiError::ServiceUnavailable(error.to_string()))?
        .ok_or_else(|| {
            ApiError::TooManyRequests(
                "A rule test is already running. Wait for it to finish before starting another."
                    .to_string(),
            )
        })?;

    let time_range = resolve_test_range(&request);
    let clean_query = strip_comments(&request.query);

    // NAN-1561: validate the dataset selector up front. `Dataset::from_selector`
    // maps any unknown string to `Logs`, so a typo (`sapns`) would otherwise
    // silently preview the rule against logs and report wrong/zero matches —
    // diverging from rule create/update, which DO validate. Reject here so the
    // ad-hoc test and the saved rule agree.
    if let Some(ref ds) = request.dataset {
        if !nanosiem_core::models::detection_rule::VALID_DATASETS.contains(&ds.as_str()) {
            return Err(ApiError::ValidationError(invalid_dataset_message(ds)));
        }
    }

    // NAN-2047: run under the caller's effective scope (see effective_viewer_scope).
    let scope = effective_viewer_scope(&auth);
    if let Some(nano) = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.for_tenant(auth.explicit_tenant_id()))
    {
        let result = live_test_nano_ocsf(
            &nano,
            uuid::Uuid::nil(),
            "Ad-hoc Query".to_string(),
            &clean_query,
            &time_range,
            request.schedule_cron.as_deref(),
            request.lookback_minutes,
            request.dataset.as_deref(),
            &scope,
        )
        .await?;
        return Ok(Json(result));
    }

    let result = user_detection_service(&state)
        .analyze_query_stepped(
            &clean_query,
            time_range,
            request.schedule_cron.as_deref(),
            request.lookback_minutes,
            request.dataset.clone(),
            &scope,
        )
        .await?;
    Ok(Json(result))
}

/// Format a query using the pretty printer
///
/// Takes a query string and returns it formatted with proper indentation
/// and newlines for piped commands.
#[utoipa::path(
    post,
    path = "/api/rules/format",
    tag = "detections",
    request_body = FormatQueryRequest,
    responses(
        (status = 200, description = "Formatted query", body = FormatQueryResponse),
        (status = 400, description = "Failed to parse query", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn format_query(
    State(_state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<FormatQueryRequest>,
) -> Result<Json<FormatQueryResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    use nanosiem_core::{parse_query, PrettyPrint};

    // Parse the query
    let parsed = parse_query(&request.query)
        .map_err(|e| ApiError::ValidationError(format!("Failed to parse query: {}", e)))?;

    // Format it using pretty_print
    let formatted = parsed.pretty_print();

    // Add newlines before pipes for better readability
    let formatted_with_newlines = formatted.split(" | ").collect::<Vec<_>>().join("\n  | ");

    Ok(Json(FormatQueryResponse {
        formatted_query: formatted_with_newlines,
    }))
}

/// NAN-4372: the MITRE verdict a rule write would return, or `None` when the
/// request carries no mapping (validate stays database-free for the common
/// query-only call) or leaves the edited rule's stored mapping unchanged (the
/// write trigger skips that UPDATE too).
async fn mitre_mapping_error(
    pool: &sqlx::PgPool,
    rule_id: Option<uuid::Uuid>,
    tactics: Option<&[String]>,
    techniques: Option<&[String]>,
) -> Result<Option<String>, ApiError> {
    if tactics.is_none() && techniques.is_none() {
        return Ok(None);
    }
    let mut stored: Option<(Option<Vec<String>>, Option<Vec<String>>)> = None;
    if let Some(rule_id) = rule_id {
        stored = sqlx::query_as(
            "SELECT mitre_tactics, mitre_techniques FROM detection_rules WHERE id = $1",
        )
        .bind(rule_id)
        .fetch_optional(pool)
        .await
        .map_err(ApiError::from)?;
        if nanosiem_core::mitre::mitre_mapping_unchanged(stored.as_ref(), tactics, techniques) {
            return Ok(None);
        }
    }
    // A list the request omits keeps the stored value on UPDATE, so validate
    // the merged mapping, not `[]` for the omitted half (NAN-4902 review).
    let (tactics, techniques) =
        nanosiem_core::mitre::effective_mitre_mapping(stored.as_ref(), tactics, techniques);
    nanosiem_core::mitre::validate_mitre_mapping_for_write(pool, tactics, techniques)
        .await
        .map_err(ApiError::from)
}

/// Validate a detection rule configuration before creation
///
/// Returns information about:
/// - What detection mode will be used (and why)
/// - Whether a materialized view will be created
/// - Any query syntax errors
/// - Fields referenced in the query
///
/// POST /api/rules/validate
#[utoipa::path(
    post,
    path = "/api/rules/validate",
    tag = "detections",
    request_body = ValidateDetectionRequest,
    responses(
        (status = 200, description = "Validation results", body = ValidateDetectionResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn validate_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ValidateDetectionRequest>,
) -> Result<Json<ValidateDetectionResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    use nanosiem_core::parse_query;

    let mut errors = Vec::new();
    let mut warning = None;
    let referenced_fields: Vec<String>;

    // Strip comments from the query before parsing
    let clean_query = strip_comments(&request.query);

    // Debug: log the query being parsed
    tracing::debug!("Validating query (raw): {:?}", request.query);
    tracing::debug!("Validating query (clean): {:?}", clean_query);

    // Parse the query to validate syntax
    let parse_result = parse_query(&clean_query);
    let valid = parse_result.is_ok();

    // Collect field names created by pipeline commands (stats aliases, eval assignments, etc.)
    // so we don't report false "Unknown field" errors for derived fields.
    let mut derived_fields = if let Ok(ref q) = parse_result {
        nanosiem_core::collect_derived_fields(q)
    } else {
        std::collections::HashSet::new()
    };

    // Regex fallback: extract eval-assigned and stats-aliased field names directly from the
    // raw text. This prevents false "Unknown field" errors when the parser fails on complex
    // expressions (e.g., multi-line case() with OR conditions inside eval).
    use std::sync::OnceLock;
    static EVAL_ASSIGN_RE: OnceLock<regex::Regex> = OnceLock::new();
    static AS_ALIAS_RE: OnceLock<regex::Regex> = OnceLock::new();
    let eval_assign_regex = EVAL_ASSIGN_RE
        .get_or_init(|| regex::Regex::new(r#"(?i)\beval\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*="#).unwrap());
    let as_alias_regex = AS_ALIAS_RE.get_or_init(|| {
        // Require ) or , before AS to match stats/aggregation aliases, not mid-string words
        regex::Regex::new(r#"(?i)[),]\s*as\s+([a-zA-Z_][a-zA-Z0-9_]*)"#).unwrap()
    });
    for cap in eval_assign_regex.captures_iter(&clean_query) {
        if let Some(field) = cap.get(1) {
            derived_fields.insert(field.as_str().to_lowercase());
        }
    }
    for cap in as_alias_regex.captures_iter(&clean_query) {
        if let Some(field) = cap.get(1) {
            derived_fields.insert(field.as_str().to_lowercase());
        }
    }

    if let Err(ref e) = parse_result {
        tracing::warn!("Query parse failed: {:?}", e);
        errors.push(format!("Query syntax error: {}", e));
    }

    // Field-name check (NAN-5275): schema- and dataset-aware. A rule on
    // `dataset=risk` validates against the risk grain's columns (`score_24h`,
    // `entity`, …); a logs rule on an OCSF tenant validates against the OCSF
    // columns plus the alias layer, and suggestions come from the same set.
    referenced_fields = super::field_check::referenced_fields(&clean_query);
    let profile = state.config.schema_profile();
    // Unmapped UDM names on OCSF come back as warnings, not errors, so an
    // existing rule that uses one is never blocked from being saved.
    let mut field_warnings: Vec<String> = Vec::new();
    match super::field_check::parse_dataset(request.dataset.as_deref()) {
        Ok(dataset) => {
            let check = super::field_check::check_fields(
                &referenced_fields,
                &derived_fields,
                dataset,
                &profile,
            );
            errors.extend(check.errors);
            field_warnings = check.warnings;
        }
        Err(e) => errors.push(e),
    }

    // Determine detection mode
    let requested_mode = request
        .detection_mode
        .as_ref()
        .map(|m| m.to_lowercase())
        .unwrap_or_else(|| "scheduled".to_string());

    let nano_mode = state.nano_ocsf.is_some();

    // NAN-1688 / NAN-6027: query-shape real-time eligibility.
    // - In nanostore mode: uses `classify_npl_tier` (in-flight Tier-0 `< 50 ms`, zero ClickHouse MV).
    // - In ClickHouse mode: uses `MaterializedViewGenerator::check_query_realtime_eligible`.
    let realtime_shape = classify_validation_realtime_shape(&clean_query, &parse_result, nano_mode);

    let (realtime_eligible, realtime_eligible_reason) = match &realtime_shape {
        Ok(()) if nano_mode => (
            true,
            Some(
                "Simple filter query — can evaluate in-flight via native nanostore Tier-0 \
                 real-time engine (< 50 ms latency) instead of running on a cron schedule"
                    .to_string(),
            ),
        ),
        Ok(()) => (
            true,
            Some(
                "Simple filter query — can stream via a materialized view (10–30s latency) \
                 instead of running on a cron schedule"
                    .to_string(),
            ),
        ),
        Err(reason) => (false, Some(reason.clone())),
    };

    // NAN-1691 (P1-C): prevalence-pushdown safety (ClickHouse-only restriction;
    // nanostore evaluates Gear-1 `| prevalence` natively).
    let prevalence_shape: Result<(), String> = if nano_mode {
        Ok(())
    } else {
        match parse_result.as_ref() {
            Ok(parsed) => {
                nanosiem_core::search::query_processing::check_prevalence_pushdown_eligible(parsed)
            }
            Err(_) => Ok(()), // parse errors already surfaced via `valid`
        }
    };
    let (prevalence_pushdown_safe, prevalence_pushdown_reason) = match &prevalence_shape {
        Ok(()) => (true, None),
        Err(reason) => {
            // Fold into the existing `warning` so current UIs that only read
            // `warning` still surface the eligibility feedback.
            if warning.is_none() {
                warning = Some(reason.clone());
            }
            (false, Some(reason.clone()))
        }
    };

    // Determine effective mode and whether a ClickHouse MV will be created.
    let (effective_mode, creates_mv, mode_reason) = if requested_mode == "real-time"
        || requested_mode == "realtime"
    {
        match &realtime_shape {
            Ok(()) if nano_mode => (
                "real-time".to_string(),
                false,
                "Real-time mode: simple filter query will evaluate in-flight via native nanostore Tier-0 real-time engine (< 50 ms latency)"
                    .to_string(),
            ),
            Ok(()) => (
                "real-time".to_string(),
                true,
                "Real-time mode: simple filter query will create a ClickHouse materialized view"
                    .to_string(),
            ),
            // Requested real-time but the query didn't parse — surface the errors
            // rather than an auto-conversion warning.
            Err(_) if parse_result.is_err() => (
                "real-time".to_string(),
                false, // Won't create MV if query is invalid
                "Real-time mode requested but query has errors".to_string(),
            ),
            // Parsed, but the shape isn't real-time eligible. Auto-convert to scheduled,
            // mirroring the create/update path in `crud.rs`.
            Err(reason) => {
                warning = Some(format!(
                    "{reason}. The rule will be automatically converted to scheduled mode \
                     with a 30-second interval."
                ));
                (
                    "scheduled".to_string(),
                    false,
                    format!("Auto-converted to scheduled: {reason}"),
                )
            }
        }
    } else {
        (
            "scheduled".to_string(),
            false,
            "Scheduled mode: will run on a cron schedule".to_string(),
        )
    };

    // NAN-4372: the MITRE mapping a create/update would reject (shape,
    // catalog, tactic/technique pairing) is reported here instead of first
    // surfacing at create.
    if let Some(error) = mitre_mapping_error(
        &state.pool,
        request.rule_id,
        request.mitre_tactics.as_deref(),
        request.mitre_techniques.as_deref(),
    )
    .await?
    {
        errors.push(error);
    }

    // valid is false if parsing failed OR if we found invalid fields
    let valid = valid && errors.is_empty();

    // Field warnings go after the mode / prevalence notes, which set `warning`
    // above (`warning` is a single string on the wire).
    if !field_warnings.is_empty() {
        let fields = field_warnings.join(" ");
        warning = Some(match warning {
            Some(existing) => format!("{existing} {fields}"),
            None => fields,
        });
    }

    Ok(Json(ValidateDetectionResponse {
        valid,
        effective_mode,
        creates_materialized_view: creates_mv && valid,
        mode_reason,
        realtime_eligible: realtime_eligible && valid,
        realtime_eligible_reason: if realtime_eligible && valid {
            realtime_eligible_reason
        } else {
            None
        },
        prevalence_pushdown_safe,
        prevalence_pushdown_reason,
        warning,
        errors,
        // NAN-5326: the returned list drops command params (`| risk score=…`)
        // and adds group-by fields; the check above used the raw list.
        referenced_fields: super::field_check::display_referenced_fields(
            &clean_query,
            &derived_fields,
        ),
    }))
}

/// Single-source real-time eligibility check used by `POST /api/rules/validate`.
///
/// - In `nanostore` mode: classifies against the native Tier-0 in-flight engine
///   (`classify_npl_tier`, `< 50 ms`, zero ClickHouse MV).
/// - In ClickHouse mode: classifies against `MaterializedViewGenerator::check_query_realtime_eligible`.
fn classify_validation_realtime_shape<E>(
    clean_query: &str,
    parse_result: &Result<nanosiem_core::Query, E>,
    nano_mode: bool,
) -> Result<(), String> {
    use nanosiem_rules::detection::materialized_view::{
        MaterializedViewError, MaterializedViewGenerator,
    };
    use nanosiem_search::nano_ocsf::signals::{classify_npl_tier, DetectionTier};

    let Ok(parsed) = parse_result.as_ref() else {
        return Err("query has parse errors".to_string());
    };
    if nano_mode {
        match classify_npl_tier(clean_query, 1) {
            Ok(DetectionTier::Tier0Realtime) => Ok(()),
            Ok(DetectionTier::Tier1Scheduled) => Err(
                "Query uses aggregations, joins, or stateful cross-event stages that run on the Tier-1 scheduled engine"
                    .to_string(),
            ),
            Err(err) => Err(format!(
                "Query cannot compile for Tier-0 real-time evaluation: {err}"
            )),
        }
    } else {
        MaterializedViewGenerator::check_query_realtime_eligible(parsed).map_err(|e| match e {
            MaterializedViewError::InvalidRule(msg) => msg,
            other => other.to_string(),
        })
    }
}

const MAX_TEST_RANGE_DAYS: i64 = 14;
const DEFAULT_STEPPED_CRON: &str = "*/5 * * * *";
const DEFAULT_STEPPED_LOOKBACK_MINUTES: i64 = 15;
const MAX_STEPPED_WINDOWS: usize = 5_000;
const MAX_TEST_SAMPLE_EVENTS: usize = 100;

fn normalize_cron_5_or_6(expr: &str) -> String {
    let trimmed = expr.trim();
    if trimmed.split_whitespace().count() == 5 {
        format!("0 {trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn enumerate_nano_test_windows(
    range: &TimeRangeInput,
    schedule_cron: &str,
    lookback: Duration,
) -> Result<(Vec<TimeRangeInput>, u32), ApiError> {
    use std::str::FromStr;

    if range.end <= range.start {
        return Err(ApiError::ValidationError(
            "Test time range must have end > start".to_string(),
        ));
    }
    let span = range.end - range.start;
    if span > Duration::days(MAX_TEST_RANGE_DAYS) {
        return Err(ApiError::ValidationError(format!(
            "Test range cannot exceed {} days (got {:.1} days)",
            MAX_TEST_RANGE_DAYS,
            span.num_seconds() as f64 / 86_400.0
        )));
    }

    let normalized = normalize_cron_5_or_6(schedule_cron);
    let schedule = cron::Schedule::from_str(&normalized).map_err(|e| {
        ApiError::ValidationError(format!("Invalid cron expression '{}': {}", schedule_cron, e))
    })?;

    let probe = range
        .start
        .checked_sub_signed(Duration::seconds(1))
        .unwrap_or(range.start);
    let mut windows = Vec::new();
    for tick in schedule.after(&probe) {
        if tick < range.start {
            continue;
        }
        if tick > range.end {
            break;
        }
        windows.push(TimeRangeInput::new(tick - lookback, tick));
        // Carbon-16 P1-6: abort early as soon as cap is exceeded (prevents 1.2M-tick DoS on `* * * * * *`).
        if windows.len() > MAX_STEPPED_WINDOWS {
            return Err(ApiError::ValidationError(format!(
                "Selected range produces more than {} evaluation windows for this rule's cadence. \
                 Pick a shorter range or use a coarser schedule.",
                MAX_STEPPED_WINDOWS
            )));
        }
    }
    let needs_tail = match windows.last() {
        Some(last) => last.end < range.end,
        None => range.end > range.start,
    };
    if needs_tail {
        windows.push(TimeRangeInput::new(range.end - lookback, range.end));
    }
    if windows.len() > MAX_STEPPED_WINDOWS {
        return Err(ApiError::ValidationError(format!(
            "Selected range produces {} evaluation windows for this rule's cadence, \
             which exceeds the {}-window cap. Pick a shorter range or use a coarser schedule.",
            windows.len(),
            MAX_STEPPED_WINDOWS
        )));
    }

    let mut upcoming = schedule.upcoming(Utc).take(2);
    let step_secs = match (upcoming.next(), upcoming.next()) {
        (Some(a), Some(b)) => (b - a).num_seconds().max(0) as u32,
        _ => 0,
    };
    Ok((windows, step_secs))
}

/// Live-test a detection rule or ad-hoc nPL query directly against `NanoOcsfBackend`
/// (zero ClickHouse), honoring dataset access checks and fail-closed `ScopeSet` RBAC.
#[allow(clippy::too_many_arguments)]
async fn live_test_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule_id: uuid::Uuid,
    rule_name: String,
    query: &str,
    time_range: &TimeRangeInput,
    schedule_cron: Option<&str>,
    lookback_minutes: Option<i64>,
    dataset: Option<&str>,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<HistoricalAnalysisResult, ApiError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(ApiError::ValidationError(
            "Detection query cannot be empty".to_string(),
        ));
    }
    let (resolved_query, resolved_dataset) =
        nanosiem_core::search::query_processing::resolve_dataset_selector(trimmed, dataset)?;
    nanosiem_core::search::service::check_dataset_access(
        scope,
        resolved_dataset.as_deref(),
        &resolved_query,
    )?;

    let cron_expr = schedule_cron.unwrap_or(DEFAULT_STEPPED_CRON);
    // Carbon-16 P1-6: clamp lookback_minutes to 14 days max and use `try_minutes` to prevent overflow panic.
    const MAX_TEST_LOOKBACK_MINUTES: i64 = 14 * 24 * 60;
    let clamped_lookback_mins = lookback_minutes
        .unwrap_or(DEFAULT_STEPPED_LOOKBACK_MINUTES)
        .clamp(1, MAX_TEST_LOOKBACK_MINUTES);
    let lookback = Duration::try_minutes(clamped_lookback_mins)
        .unwrap_or_else(|| Duration::minutes(DEFAULT_STEPPED_LOOKBACK_MINUTES));
    let (windows, bucket_size_seconds) =
        enumerate_nano_test_windows(time_range, cron_expr, lookback)?;

    // P1-10: preserve explicit or inline `dataset` selectors (`risk`, `spans`, `metrics`) instead
    // of dropping `resolved_dataset` before calling `NanoOcsfBackend`.
    let non_logs_dataset = resolved_dataset
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case("logs"));
    if let Some(ds) = non_logs_dataset {
        return live_test_nano_dataset(
            nano,
            rule_id,
            rule_name,
            &resolved_query,
            ds,
            time_range,
            windows,
            bucket_size_seconds,
            MAX_TEST_SAMPLE_EVENTS,
            scope,
        )
        .await;
    }

    nano.live_test_detection_query(
        rule_id,
        rule_name,
        &resolved_query,
        time_range,
        windows,
        bucket_size_seconds,
        MAX_TEST_SAMPLE_EVENTS,
        scope,
    )
    .await
    .map_err(map_nano_search_err)
}

fn map_nano_search_err(err: nanosiem_search::SearchError) -> ApiError {
    match err {
        nanosiem_search::SearchError::ParseError(msg)
        | nanosiem_search::SearchError::BadRequest(msg) => ApiError::ValidationError(msg),
        nanosiem_search::SearchError::StructuredParseError { formatted, .. } => {
            ApiError::ValidationError(formatted)
        }
        nanosiem_search::SearchError::Forbidden(msg) => ApiError::Forbidden(msg),
        other => ApiError::InternalError(other.to_string()),
    }
}

/// Stepped historical evaluator for non-logs datasets (`dataset=risk`, `spans`, `metrics`)
/// directly against `NanoOcsfBackend` (zero ClickHouse), honoring fail-closed `ScopeSet` RBAC.
#[allow(clippy::too_many_arguments)]
async fn live_test_nano_dataset(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule_id: uuid::Uuid,
    rule_name: String,
    query: &str,
    dataset: &str,
    time_range: &TimeRangeInput,
    windows: Vec<TimeRangeInput>,
    bucket_size_seconds: u32,
    max_samples: usize,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<HistoricalAnalysisResult, ApiError> {
    use nanosiem_rules::detection::{DailyMatchCount, TimeBucket};
    use std::collections::{BTreeMap, HashMap};
    use std::hash::{Hash, Hasher};

    let started = std::time::Instant::now();
    let mut first_seen: HashMap<u64, chrono::DateTime<Utc>> = HashMap::new();
    let mut samples: HashMap<u64, serde_json::Value> = HashMap::new();
    let mut ticks: Vec<chrono::DateTime<Utc>> = Vec::with_capacity(windows.len());
    let mut failed_windows: u32 = 0;
    let mut error_sample: Option<String> = None;

    for window in &windows {
        ticks.push(window.end);
        let req = nanosiem_core::SearchRequest {
            query: query.to_string(),
            time_range: window.clone(),
            limit: Some(1_000),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some(dataset.to_string()),
        };
        match nano.execute_search(&req, scope).await {
            Ok(resp) => {
                for row in resp.results {
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    if let Some(id) = row
                        .get("entity")
                        .or_else(|| row.get("_id"))
                        .or_else(|| row.get("id"))
                        .and_then(|v| v.as_str())
                    {
                        id.hash(&mut hasher);
                    } else {
                        row.to_string().hash(&mut hasher);
                    }
                    let digest = hasher.finish();
                    let entry = first_seen.entry(digest).or_insert(window.end);
                    if window.end < *entry {
                        *entry = window.end;
                    }
                    if samples.len() < max_samples {
                        samples.entry(digest).or_insert(row);
                    }
                }
            }
            Err(err @ nanosiem_search::SearchError::ParseError(_))
            | Err(err @ nanosiem_search::SearchError::BadRequest(_))
            | Err(err @ nanosiem_search::SearchError::StructuredParseError { .. })
            | Err(err @ nanosiem_search::SearchError::Forbidden(_)) => {
                return Err(map_nano_search_err(err));
            }
            Err(err) => {
                failed_windows += 1;
                if error_sample.is_none() {
                    error_sample = Some(err.to_string());
                }
            }
        }
    }

    let mut per_tick: BTreeMap<chrono::DateTime<Utc>, u64> = BTreeMap::new();
    for tick in &ticks {
        per_tick.entry(*tick).or_insert(0);
    }
    for tick in first_seen.values() {
        *per_tick.entry(*tick).or_insert(0) += 1;
    }
    let matches_by_bucket: Vec<TimeBucket> = per_tick
        .into_iter()
        .map(|(bucket_start, count)| TimeBucket {
            bucket_start,
            count,
        })
        .collect();

    let mut by_day: BTreeMap<String, u64> = BTreeMap::new();
    for b in &matches_by_bucket {
        let day = b.bucket_start.format("%Y-%m-%d").to_string();
        *by_day.entry(day).or_insert(0) += b.count;
    }
    let matches_by_day: Vec<DailyMatchCount> = by_day
        .into_iter()
        .map(|(date, count)| DailyMatchCount { date, count })
        .collect();

    let mut ordered_samples: Vec<(chrono::DateTime<Utc>, u64, serde_json::Value)> = samples
        .into_iter()
        .map(|(digest, row)| {
            let tick = first_seen.get(&digest).copied().unwrap_or(time_range.end);
            (tick, digest, row)
        })
        .collect();
    ordered_samples.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut sample_events: Vec<serde_json::Value> =
        ordered_samples.into_iter().map(|(_, _, row)| row).collect();
    nanosiem_core::detection::normalize_match_events_for_query(&mut sample_events, query);

    Ok(HistoricalAnalysisResult {
        rule_id,
        rule_name,
        time_range: time_range.clone(),
        total_matches: first_seen.len() as u64,
        sample_events,
        matches_by_day,
        matches_by_bucket,
        bucket_size_seconds,
        execution_time_ms: started.elapsed().as_millis() as u64,
        failed_windows,
        error_sample,
    })
}

#[cfg(test)]
mod nano_ocsf_live_test_tests {
    use super::*;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn live_test_rule_against_nano_ocsf_enforces_rbac_and_bounds() {
        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_det_test_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(20)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let secret_stid = deterministic_source_type_id("hr_payroll");

        let make_rec = |offset_ms: i64, st: &str, stid: u16, proc_name: &str, rand: u64| {
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": "wkstn-det-01" },
                "process": { "name": proc_name, "cmd_line": format!("{proc_name} -enc AAAA") },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, 1007, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let recs = vec![
            make_rec(60_000, "windows_sysmon", sysmon_stid, "powershell.exe", 1),
            make_rec(180_000, "windows_sysmon", sysmon_stid, "powershell.exe", 2),
            make_rec(240_000, "hr_payroll", secret_stid, "powershell.exe", 3),
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("det_seg.seg"),
            recs,
            WriterConfig {
                segment_id: "det_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "det_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let tr = TimeRangeInput::new(now - Duration::minutes(30), now);

        // 1. Live rule test with restricted scope sees 2 sysmon matches (not hr_payroll!)
        let res = live_test_nano_ocsf(
            &nano,
            uuid::Uuid::nil(),
            "Encoded PowerShell".to_string(),
            r#"process.name="powershell.exe""#,
            &tr,
            Some("*/5 * * * *"),
            Some(15),
            None,
            &restricted,
        )
        .await
        .unwrap();
        assert_eq!(res.failed_windows, 0);
        assert_eq!(res.total_matches, 2);
        assert_eq!(res.sample_events.len(), 2);
        assert_eq!(res.bucket_size_seconds, 300);

        // 2. Unrestricted scope sees all 3 matches
        let res_admin = live_test_nano_ocsf(
            &nano,
            uuid::Uuid::nil(),
            "Encoded PowerShell".to_string(),
            r#"process.name="powershell.exe""#,
            &tr,
            Some("*/5 * * * *"),
            Some(15),
            None,
            &ScopeSet::unrestricted(),
        )
        .await
        .unwrap();
        assert_eq!(res_admin.total_matches, 3);

        // 3. Over-14-day range is rejected cleanly
        let too_wide = TimeRangeInput::new(now - Duration::days(20), now);
        assert!(live_test_nano_ocsf(
            &nano,
            uuid::Uuid::nil(),
            "Wide".to_string(),
            r#"process.name="powershell.exe""#,
            &too_wide,
            None,
            None,
            None,
            &restricted,
        )
        .await
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_realtime_classifier_uses_tier0_in_nanostore_mode() {
        let simple = r#"class_uid = 1007 AND process.name = "powershell.exe""#;
        let parsed_simple = nanosiem_core::parse_query(simple);
        assert!(classify_validation_realtime_shape(simple, &parsed_simple, true).is_ok());

        // Stateless piped RBA rule (`| where | eval | risk | table`) compiles to Tier-0 real-time in nanostore mode (NAN-6073).
        let cs_piped = r#"class_uid=1007
| where metadata.log_source="windows_sysmon" OR metadata.log_source="endpoint_edr"
| where process.cmd_line CONTAINS "\\MSSE-" OR process.cmd_line CONTAINS "\\postex_" OR process.cmd_line CONTAINS "\\status_" OR process.cmd_line CONTAINS "\\msagent_" OR process.cmd_line CONTAINS "\\postex_ssh_"
| eval esc_default_cs_named_pipe=(lower(process.cmd_line) CONTAINS "\\msse-" AND lower(process.cmd_line) CONTAINS "\\pipe\\")
| risk score=min(100, 90 + if(esc_default_cs_named_pipe, 5, 0)) entity=device.hostname factor=concat("Cobalt Strike indicators", if(esc_default_cs_named_pipe, "; Default CS named pipe", ""))
| table time, device.hostname, actor.user.name, process.name, process.cmd_line, risk_score, risk_factors"#;
        let parsed_cs = nanosiem_core::parse_query(cs_piped);
        assert!(
            classify_validation_realtime_shape(cs_piped, &parsed_cs, true).is_ok(),
            "stateless piped RBA rule must qualify for nanostore Tier-0 real-time"
        );

        let piped = r#"class_uid = 1007 | stats count by device.hostname | where count > 3"#;
        let parsed_piped = nanosiem_core::parse_query(piped);
        assert!(classify_validation_realtime_shape(piped, &parsed_piped, true).is_err());
        assert!(classify_validation_realtime_shape(piped, &parsed_piped, false).is_err());

        let bad_syntax = "class_uid = ";
        let parsed_bad = nanosiem_core::parse_query(bad_syntax);
        assert!(classify_validation_realtime_shape(bad_syntax, &parsed_bad, true).is_err());
    }

    #[tokio::test]
    async fn live_test_nano_ocsf_threads_dataset_risk_and_matches_2004_findings() {
        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_risk_live_test_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let finding_ms = (now - Duration::minutes(5)).timestamp_millis();
        let finding_stid = deterministic_source_type_id("detection_finding");

        let mut payload = nanosiem_search::nano_ocsf::risk_audit::build_ocsf_detection_finding_2004(
            &nanosiem_search::nano_ocsf::risk_audit::DetectionFinding2004Input {
                finding_uid: "find-risk-1",
                rule_id: "rule-a",
                rule_name: "High Risk Activity",
                severity: "high",
                risk_score: 85,
                risk_entity: "alice@corp.local",
                risk_entity_type: "email",
                risk_entity_field: Some("actor.user.email_addr"),
                detection_path: "nanostore_scheduled",
                signal_type: "alert",
                rule_mode: "alerting",
                is_late_arrival_backcheck: false,
                dedup_hash: "dedup-risk-live-1",
                match_count: 1,
                event_time_ms: finding_ms,
                matched_rows: &[json!({"source_type": "windows_sysmon"})],
                origin_source_types: &["windows_sysmon".to_string()],
                mitre_tactics: &[],
                mitre_techniques: &[],
                tenant_id: Some("default"),
            },
        );
        payload["actor"] = json!({ "user": { "name": "alice@corp.local" } });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: mint_uuidv8(finding_ms, 2004, 1, 7),
            event_time_ms: finding_ms,
            ingest_time_ms: finding_ms + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: finding_stid,
            source_type: "detection_finding".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("risk_seg.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "risk_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "risk_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::minutes(15), now);

        let res = live_test_nano_ocsf(
            &nano,
            uuid::Uuid::nil(),
            "Risk Threshold Rule".to_string(),
            "score_24h >= 50",
            &tr,
            Some("*/5 * * * *"),
            Some(15),
            Some("risk"),
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("dataset=risk live test must succeed");
        assert_eq!(res.failed_windows, 0);
        assert_eq!(res.total_matches, 1);
        assert_eq!(res.sample_events[0]["entity"], "alice@corp.local");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod dataset_validation_tests {
    use super::invalid_dataset_message;

    #[test]
    fn invalid_dataset_message_lists_every_valid_dataset_including_risk() {
        let msg = invalid_dataset_message("sapns");
        assert!(msg.contains("'sapns'"), "{msg}");
        for ds in nanosiem_core::models::detection_rule::VALID_DATASETS {
            assert!(msg.contains(ds), "{msg} missing {ds}");
        }
        assert!(msg.contains("risk"), "{msg}");
    }
}
