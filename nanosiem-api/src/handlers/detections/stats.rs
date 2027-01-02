// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection statistics, trigger, and matches

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, RULE_TRIGGERED};
use nanosiem_core::auth::permissions;
use nanosiem_rules::detection::match_scope::{DetectionMatchRepository, MatchScope};
use nanosiem_core::typeid::TypeIdParam;
use uuid::Uuid;

use super::types::*;
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// NAN-1808 / NAN-2071: the caller's EFFECTIVE per-source deny scope for the
/// `detection_matches` surface — the per-source RBAC deny set (NAN-1799)
/// unioned with the `audit` source unless the caller holds `audit:view`.
///
/// NAN-2071 replaced the hand-rolled composition that used to live here with
/// the canonical `AuthContext::effective_source_deny_set()` so the implicit
/// audit gate cannot drift, and moved the SQL predicate into
/// `nanosiem_rules::detection::match_scope` so the sibling count and MUTATION
/// paths enforce the identical rule.
pub(super) fn effective_match_scope(auth: &AuthContext) -> MatchScope {
    MatchScope::from_denied(&auth.effective_source_deny_set())
}

/// Manually trigger a detection rule to run now
#[utoipa::path(
    post,
    path = "/api/rules/{id}/trigger",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID")
    ),
    responses(
        (status = 200, description = "Rule ran now: `{triggered, rule_id (TypeID), window_start, window_end}`. A manual run does not change `last_run_at` (the scheduler's coverage mark)", body = inline(Object)),
        (status = 403, description = "Missing permission: detections:promote", body = ErrorResponse),
        (status = 404, description = "Rule not found or deleted (archived)", body = ErrorResponse),
        (status = 500, description = "Scheduler not running or failed to trigger", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn trigger_detection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_PROMOTE)?;

    // A deleted (archived) rule never runs again, not even by hand (NAN-5672).
    let rule = state.detection_service.get_active_rule(*id).await?;
    super::crud::ensure_caller_can_mutate_rule_scope(&auth, &rule.tags)?;

    // Calculate lookback window
    let end = chrono::Utc::now();
    let lookback_minutes = rule.lookback_minutes.map(|m| m as i64).unwrap_or(15);
    let start = end - chrono::Duration::minutes(lookback_minutes);

    if let Some(ref nano) = state.nano_ocsf {
        trigger_detection_nano_ocsf(&state, nano, &rule, start, end, &auth).await?;
    } else {
        let time_range = nanosiem_core::search::TimeRangeInput::new(start, end);
        state
            .detection_service
            .execute_rule(&rule, Some(time_range))
            .await
            .map_err(|e| ApiError::InternalError(format!("Failed to trigger rule: {}", e)))?;
    }

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULE_TRIGGERED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("detection_rule", Some(*id), Some(rule.name.clone()))
            .client_context(&client)
            .build(),
    );

    // NAN-5269: the rule's TypeID (`rule_...`), as every other rule API
    // returns it, and the window this run scanned. A manual run does not
    // move `last_run_at`: that is the scheduler's coverage high-water mark,
    // and advancing it from an ad-hoc window could skip unscanned minutes.
    Ok(Json(serde_json::json!({
        "triggered": true,
        "rule_id": nanosiem_core::typeid::encode("rule", &*id),
        "window_start": start.to_rfc3339(),
        "window_end": end.to_rfc3339(),
    })))
}

/// Get daily stats for all detection rules (for sparkline charts)
#[utoipa::path(
    get,
    path = "/api/rules/stats",
    tag = "detections",
    params(StatsQuery),
    responses(
        (status = 200, description = "Daily stats for all rules", body = inline(Object)),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_detection_stats(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<StatsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let days = params.days.unwrap_or(28);
    // Mythos f028: the `detection_daily_stats` rollup has no source dimension,
    // so it would hand a source-restricted caller the firing volume of rules
    // over sources it cannot read. A restricted caller's sparklines are
    // recomputed from the source-stamped rows instead; unrestricted callers
    // keep the rollup path unchanged.
    let scope = effective_match_scope(&auth);
    let stats = if scope.is_unrestricted() {
        state.detection_service.get_all_daily_stats(days).await?
    } else {
        scoped_daily_stats(&state.pool, days, &scope).await?
    };

    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;

    // Convert to JSON-friendly format
    let result: std::collections::HashMap<String, Vec<serde_json::Value>> = stats
        .into_iter()
        .filter(|(rule_id, _)| visible.as_ref().is_none_or(|v| v.contains(rule_id)))
        .map(|(rule_id, daily_stats)| {
            let stats_json: Vec<serde_json::Value> = daily_stats
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "date": s.date.to_string(),
                        "match_count": s.match_count,
                        "alert_count": s.alert_count,
                    })
                })
                .collect();
            (nanosiem_core::typeid::encode("rule", &rule_id), stats_json)
        })
        .collect();

    Ok(Json(serde_json::json!(result)))
}

/// Mythos f028: per-rule daily (match, alert) counts restricted to rows the
/// caller's source scope may see — `detection_matches.source_types` for
/// matches, `alerts.source_types` for alerts, the same visibility rule
/// `/api/rules/{id}/matches` and `/api/rules/today-counts` apply.
fn scoped_daily_stats_sql() -> String {
    let pred = MatchScope::sql_predicate("source_types", 2);
    format!(
        r#"
        SELECT
            COALESCE(m.rule_id, a.rule_id) AS rule_id,
            COALESCE(m.date, a.date) AS date,
            COALESCE(m.match_count, 0)::bigint AS match_count,
            COALESCE(a.alert_count, 0)::bigint AS alert_count
        FROM (
            SELECT rule_id,
                   (detected_at AT TIME ZONE 'UTC')::date AS date,
                   COUNT(*)::bigint AS match_count
              FROM detection_matches
             WHERE detected_at >= (((now() AT TIME ZONE 'UTC')::date - $1::integer)::timestamp AT TIME ZONE 'UTC')
                   {pred}
             GROUP BY rule_id, (detected_at AT TIME ZONE 'UTC')::date
        ) m
        FULL OUTER JOIN (
            SELECT rule_id,
                   (created_at AT TIME ZONE 'UTC')::date AS date,
                   COUNT(*)::bigint AS alert_count
              FROM alerts
             WHERE rule_id IS NOT NULL
               AND created_at >= (((now() AT TIME ZONE 'UTC')::date - $1::integer)::timestamp AT TIME ZONE 'UTC')
                   {pred}
             GROUP BY rule_id, (created_at AT TIME ZONE 'UTC')::date
        ) a ON m.rule_id = a.rule_id AND m.date = a.date
        ORDER BY 1, 2 ASC
        "#
    )
}

async fn scoped_daily_stats(
    pool: &sqlx::PgPool,
    days: i32,
    scope: &MatchScope,
) -> Result<
    std::collections::HashMap<Uuid, Vec<nanosiem_core::db::repository::detection_rules::DailyStat>>,
    ApiError,
> {
    // The SQL is assembled only from compile-time literals (the predicate's
    // column name and placeholder index); every value is bound.
    let sql = scoped_daily_stats_sql();
    let rows: Vec<(Uuid, chrono::NaiveDate, i64, i64)> =
        sqlx::query_as(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(days)
            .bind(scope.deny_bind_values())
            .fetch_all(pool)
            .await
            .map_err(|e| ApiError::DatabaseError(e.to_string()))?;
    let mut grouped: std::collections::HashMap<
        Uuid,
        Vec<nanosiem_core::db::repository::detection_rules::DailyStat>,
    > = std::collections::HashMap::new();
    for (rule_id, date, match_count, alert_count) in rows {
        grouped
            .entry(rule_id)
            .or_default()
            .push(nanosiem_core::db::repository::detection_rules::DailyStat {
                date,
                match_count,
                alert_count,
            });
    }
    Ok(grouped)
}

/// Get today's detection firing counts per rule
///
/// Returns the number of detection_matches rows recorded today (UTC) for each rule.
/// One row per Grouped-mode firing, one row per event for PerEvent rules — this
/// matches what the rule-detail "Today · hour by hour" strip shows, rather than
/// the summed underlying event count tracked in detection_daily_stats (NAN-812).
#[utoipa::path(
    get,
    path = "/api/rules/today-counts",
    tag = "detections",
    responses(
        (status = 200, description = "Today's firing counts per rule", body = inline(HashMap<String, i64>)),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_today_counts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<std::collections::HashMap<String, i64>>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    use chrono::{NaiveTime, Utc};

    let today_start = Utc::now()
        .date_naive()
        .and_time(NaiveTime::MIN)
        .and_utc();

    // NAN-2071: this counts `detection_matches` rows, the same table
    // `/api/rules/{id}/matches` scopes. Counting denied-source rows here would
    // re-expose the activity the row-level read path hides — a rule's firing
    // volume and timing is exactly what the per-source restriction protects.
    let rows = DetectionMatchRepository::new(state.pool.clone())
        .firing_counts_since(today_start, &effective_match_scope(&auth))
        .await?;

    let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();

    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;
    for (rule_id, firings) in rows {
        if visible.as_ref().is_some_and(|v| !v.contains(&rule_id)) {
            continue;
        }
        counts.insert(nanosiem_core::typeid::encode("rule", &rule_id), firings);
    }

    Ok(Json(counts))
}

/// Get actual detection matches for a rule
///
/// Returns matches that were stored when the rule was actively running,
/// NOT results from re-running the query against historical data.
///
/// This shows what ACTUALLY matched when the rule was live/alerting.
/// Works for all rule modes (live, alerting) since matches are stored separately.
#[utoipa::path(
    get,
    path = "/api/rules/{id}/matches",
    tag = "detections",
    params(
        ("id" = String, Path, description = "Detection rule ID"),
        DetectionMatchesQuery
    ),
    responses(
        (status = 200, description = "Detection matches with pagination", body = DetectionMatchesResponse),
        (status = 403, description = "Missing permission: detections:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_detection_matches(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Query(query): Query<DetectionMatchesQuery>,
) -> Result<Json<DetectionMatchesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    super::crud::ensure_rule_visible(&state.pool, &auth, *id).await?;

    // NAN-1808: per-source RBAC — detection_matches stores the full matched
    // events, a sibling surface to alerts NOT covered by alerts.source_types.
    // A restricted viewer must not read matches derived from a denied source.
    // A row is visible iff NONE of its stamped source_types is denied; rows
    // stamped '{}' (pre-feature / non-source-derived) never overlap and stay
    // visible. `None` (unrestricted) keeps the SQL byte-identical.
    let scope = effective_match_scope(&auth);

    let limit = clamp_matches_limit(query.limit);
    let offset = clamp_matches_offset(query.offset);
    // `alert_id` / `alerts_total` reveal alert existence: only for callers
    // who may read alerts, and always under the same source scope.
    let include_alerts = can_see_alert_links(&auth);

    let page_sql = matches_page_sql(
        query.start_time.is_some(),
        query.end_time.is_some(),
        !scope.is_unrestricted(),
        include_alerts,
    );

    // Build the query
    let mut query_builder = sqlx::query_as::<
        _,
        (
            Uuid,
            chrono::DateTime<chrono::Utc>,
            String,
            String,
            serde_json::Value,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<i32>,
            Option<String>,
            Option<Uuid>,
        ),
    >(sqlx::AssertSqlSafe(page_sql.as_str()))
    .bind(*id);

    if let Some(start) = query.start_time {
        query_builder = query_builder.bind(start);
    }

    if let Some(end) = query.end_time {
        query_builder = query_builder.bind(end);
    }

    if !scope.is_unrestricted() {
        query_builder = query_builder.bind(scope.deny_bind_values());
    }

    query_builder = query_builder.bind(limit).bind(offset);

    // Execute the query
    let rows = query_builder.fetch_all(&state.pool).await?;

    // Get total count
    let mut count_sql = String::from("SELECT COUNT(*) FROM detection_matches WHERE rule_id = $1");

    let mut count_param = 1;
    if query.start_time.is_some() {
        count_param += 1;
        count_sql.push_str(&format!(" AND detected_at >= ${}", count_param));
    }

    if query.end_time.is_some() {
        count_param += 1;
        count_sql.push_str(&format!(" AND detected_at <= ${}", count_param));
    }

    // NAN-1808: total must count the same scope-filtered rows the page shows —
    // an unfiltered count would leak the existence of denied-source matches.
    if !scope.is_unrestricted() {
        count_param += 1;
        count_sql.push_str(&MatchScope::sql_predicate("source_types", count_param));
    }

    let mut count_query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str())).bind(*id);

    if let Some(start) = query.start_time {
        count_query = count_query.bind(start);
    }

    if let Some(end) = query.end_time {
        count_query = count_query.bind(end);
    }

    if !scope.is_unrestricted() {
        count_query = count_query.bind(scope.deny_bind_values());
    }

    let total = count_query.fetch_one(&state.pool).await?;

    // Whole-history alert count for the hero (not capped at the page size).
    let alerts_total = if include_alerts {
        let sql = alerts_total_sql(!scope.is_unrestricted());
        let mut q = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.as_str())).bind(*id);
        if !scope.is_unrestricted() {
            q = q.bind(scope.deny_bind_values());
        }
        Some(q.fetch_one(&state.pool).await?)
    } else {
        None
    };

    // Today's hourly histogram, one cheap GROUP BY instead of the hero
    // fetching thousands of match rows to bucket client-side.
    let hourly_today = if wants_hourly_today(&query) {
        let sql = hourly_today_sql(!scope.is_unrestricted());
        let mut q = sqlx::query_as::<_, (i32, i64)>(sqlx::AssertSqlSafe(sql.as_str())).bind(*id);
        if !scope.is_unrestricted() {
            q = q.bind(scope.deny_bind_values());
        }
        Some(hourly_buckets(q.fetch_all(&state.pool).await?))
    } else {
        None
    };

    // `| risk entity=<field>` declares the subject the envelope should carry;
    // the per-row heuristic alone loses it once a final `table` drops
    // `risk_entity`. One lookup per page.
    let rule_query: Option<String> =
        sqlx::query_scalar("SELECT query FROM detection_rules WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.pool)
            .await?;

    // Convert rows to response format
    let matches: Vec<DetectionMatch> = rows
        .into_iter()
        .map(
            |(
                match_id,
                detected_at,
                severity,
                status,
                matched_events,
                reviewed_at,
                stored_count,
                disposition,
                alert_id,
            )| {
                let mut events = if let serde_json::Value::Array(arr) = matched_events {
                    arr
                } else {
                    vec![]
                };

                // NAN-830: inject the canonical `_match_*` envelope on each
                // event so the frontend doesn't have to guess at user-defined
                // rule output shapes. Stored data stays untouched —
                // normalization runs on every serialize, so heuristic
                // improvements are immediate without a migration.
                // NAN-831: normalizer lives in nanosiem-core so the
                // test-rule analysis path can call it too.
                // NAN-5736: the stored array is bounded; `event_count` is
                // the true number of matched events.
                let stored = events.len() as i32;
                let event_count = stored_count.unwrap_or(stored).max(stored);
                let events_truncated = event_count > stored
                    || events.iter().any(|e| {
                        e.get(nanosiem_rules::detection::match_payload::TRUNCATED_MARKER).is_some()
                    });
                normalize_page_events(&mut events, rule_query.as_deref());

                DetectionMatch {
                    id: match_id,
                    detected_at,
                    severity,
                    status,
                    event_count,
                    events_truncated,
                    events,
                    reviewed: Some(reviewed_at.is_some()),
                    reviewed_at,
                    disposition,
                    alert_id: if include_alerts { alert_id } else { None },
                }
            },
        )
        .collect();

    Ok(Json(DetectionMatchesResponse {
        total,
        matches,
        alerts_total,
        hourly_today,
    }))
}

/// Whether the matches page may reveal alert existence (`alert_id`,
/// `alerts_total`): the caller must hold `alerts:view`.
pub(super) fn can_see_alert_links(auth: &AuthContext) -> bool {
    auth.has_permission(permissions::ALERTS_VIEW)
}

/// Largest page `GET /api/rules/{id}/matches` serves; rows carry full event
/// payloads, so this is tighter than the alerts list's 1000.
const MAX_MATCHES_PAGE: i64 = 500;

/// Clamp a matches page size into `[1, MAX_MATCHES_PAGE]`.
fn clamp_matches_limit(limit: i64) -> i64 {
    limit.clamp(1, MAX_MATCHES_PAGE)
}

/// A negative `OFFSET` is a Postgres error (500); clamp to 0.
fn clamp_matches_offset(offset: i64) -> i64 {
    offset.max(0)
}

/// Envelope normalization for a page: query-aware when the rule row is
/// found (keeps a `| risk entity=…` subject), per-row otherwise.
fn normalize_page_events(events: &mut [serde_json::Value], rule_query: Option<&str>) {
    match rule_query {
        Some(q) => nanosiem_core::detection::normalize_match_events_for_query(events, q),
        None => events
            .iter_mut()
            .for_each(nanosiem_core::detection::normalize_match_event),
    }
}

/// SQL for one page of matches. Binds, in order: `$1` rule id, then the
/// optional start / end time, then (when `scoped`) the deny array, then
/// LIMIT and OFFSET.
///
/// The alert lookup is a LATERAL `LIMIT 1` because `alerts (rule_id,
/// event_hash)` is not unique; it carries the SAME deny predicate as the
/// match rows, on `a.source_types`, so an alert from a denied source never
/// surfaces even under a visible match. Without `alerts:view` the lookup
/// is omitted entirely (`NULL::uuid`).
fn matches_page_sql(has_start: bool, has_end: bool, scoped: bool, include_alerts: bool) -> String {
    let mut param = 1;
    let start_param = has_start.then(|| {
        param += 1;
        param
    });
    let end_param = has_end.then(|| {
        param += 1;
        param
    });
    let scope_param = scoped.then(|| {
        param += 1;
        param
    });
    let limit_param = param + 1;
    let offset_param = param + 2;

    let (alert_col, alert_join) = if include_alerts {
        let alert_scope = scope_param
            .map(|p| MatchScope::sql_predicate("a.source_types", p))
            .unwrap_or_default();
        (
            "al.id",
            format!(
                r#"
        LEFT JOIN LATERAL (
            SELECT a.id FROM alerts a
            WHERE a.rule_id = dm.rule_id AND a.event_hash = dm.event_hash{alert_scope}
            ORDER BY a.created_at DESC
            LIMIT 1
        ) al ON TRUE"#
            ),
        )
    } else {
        ("NULL::uuid", String::new())
    };

    // LEFT JOIN match_reviews so the UI can show a "reviewed" chip without
    // an extra round-trip per row (NAN-494).
    let mut sql = format!(
        r#"
        SELECT
            dm.id,
            dm.detected_at,
            dm.severity,
            'open' as status,
            dm.matched_events,
            mr.reviewed_at,
            dm.event_count,
            dm.disposition,
            {alert_col} AS alert_id
        FROM detection_matches dm
        LEFT JOIN match_reviews mr ON mr.match_id = dm.id{alert_join}
        WHERE dm.rule_id = $1
        "#
    );
    if let Some(p) = start_param {
        sql.push_str(&format!(" AND dm.detected_at >= ${p}"));
    }
    if let Some(p) = end_param {
        sql.push_str(&format!(" AND dm.detected_at <= ${p}"));
    }
    // NAN-1808: hide matches derived from a denied source.
    if let Some(p) = scope_param {
        sql.push_str(&MatchScope::sql_predicate("dm.source_types", p));
    }
    sql.push_str(&format!(
        " ORDER BY dm.detected_at DESC LIMIT ${limit_param} OFFSET ${offset_param}"
    ));
    sql
}

/// Whole-history alert count for a rule. Binds `$1` rule id and, when
/// `scoped`, `$2` the deny array.
fn alerts_total_sql(scoped: bool) -> String {
    let mut sql = String::from("SELECT COUNT(*) FROM alerts WHERE rule_id = $1");
    if scoped {
        sql.push_str(&MatchScope::sql_predicate("source_types", 2));
    }
    sql
}

/// The hourly histogram only describes "today", so it is computed for the
/// first page of an unbounded request (what the hero loads) and skipped for
/// later pages and explicit time windows.
fn wants_hourly_today(query: &DetectionMatchesQuery) -> bool {
    query.offset <= 0 && query.start_time.is_none() && query.end_time.is_none()
}

/// Matches per UTC hour since UTC midnight. Binds `$1` rule id and, when
/// `scoped`, `$2` the deny array.
fn hourly_today_sql(scoped: bool) -> String {
    let mut sql = String::from(
        "SELECT EXTRACT(HOUR FROM detected_at AT TIME ZONE 'UTC')::int AS h, COUNT(*) \
         FROM detection_matches \
         WHERE rule_id = $1 \
         AND detected_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
    );
    if scoped {
        sql.push_str(&MatchScope::sql_predicate("source_types", 2));
    }
    sql.push_str(" GROUP BY 1");
    sql
}

/// 24 buckets indexed by UTC hour; out-of-range hours are ignored.
fn hourly_buckets(rows: Vec<(i32, i64)>) -> Vec<i64> {
    let mut buckets = vec![0_i64; 24];
    for (hour, count) in rows {
        if let Some(slot) = usize::try_from(hour).ok().and_then(|h| buckets.get_mut(h)) {
            *slot += count;
        }
    }
    buckets
}

/// Default lookback in minutes used by dataset rule evaluators when `rule.lookback_minutes` is
/// unset or zero (matches `schedulers.rs` / manual trigger default, `NAN-6223` Fable P1-1).
const DEFAULT_DATASET_RULE_LOOKBACK_MINUTES: i64 = 15;

/// Internal count column emitted when rewriting `| top` / `| rare` with `showcount=false` so
/// sorting, `percent`, and rule `threshold` evaluation remain exact while `"count"` is omitted
/// from output rows (`NAN-6223` Fable R2 P2-1).
const INTERNAL_TOP_COUNT_COL: &str = "__nano_top_count";

/// Split an nPL query on top-level `|` operators outside single/double quotes, parentheses, and
/// `[...]` subsearches (`NAN-6223`).
fn split_top_level_pipes(query: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = query.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'|' if paren_depth == 0 && bracket_depth == 0 => {
                    parts.push(&query[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&query[start..]);
    parts
}

/// Find the byte index of the top-level `by` keyword (case-insensitive word boundary, outside
/// quotes/parentheses) in a `stats` / `chart` pipe stage.
fn find_top_level_by_keyword(stage: &str) -> Option<usize> {
    let bytes = stage.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth: usize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            _ if paren_depth == 0 && i + 2 <= bytes.len() => {
                // Compare bytes: `i` can be inside a multi-byte character of an alias.
                if bytes[i..i + 2].eq_ignore_ascii_case(b"by") {
                    let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                    let next_ok =
                        i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace();
                    if prev_ok && next_ok {
                        return Some(i);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Inject `max(event_time_ms) as __nano_max_event_time_ms` into aggregated non-risk dataset
/// queries (`| stats`, `| chart`, `| top`, `| rare`, including downstream `| table ...`) so
/// overlapping scheduled runs and 72h back-checks anchor onto the exact same event-time bucket
/// (`NAN-6223`, Fable P1-1). Returns the original query unchanged if parsing fails or no
/// aggregation command is present.
pub(crate) fn inject_internal_max_ts_into_dataset_query(query: &str) -> String {
    use nanosiem_core::query::{parse_query, Command, Query};
    use nanosiem_search::nano_ocsf::detections::INTERNAL_MAX_TS_COL;

    if query.contains(INTERNAL_MAX_TS_COL) {
        return query.to_string();
    }
    let Ok(parsed) = parse_query(query) else {
        return query.to_string();
    };
    let mut has_injectable_agg = false;
    let mut cur = &parsed;
    while let Query::Piped { source, command } = cur {
        if matches!(
            command,
            Command::Stats { .. }
                | Command::Chart { .. }
                | Command::Top { .. }
                | Command::Rare { .. }
        ) {
            has_injectable_agg = true;
            break;
        }
        cur = source;
    }
    if !has_injectable_agg {
        return query.to_string();
    }

    let raw_parts = split_top_level_pipes(query);
    if raw_parts.len() < 2 {
        return query.to_string();
    }
    let mut out_parts: Vec<String> = Vec::with_capacity(raw_parts.len() + 5);
    out_parts.push(raw_parts[0].to_string());
    let mut injected = false;
    let mut injected_hidden_count = false;
    let mut has_raw_ts = true;

    for part in raw_parts.into_iter().skip(1) {
        let trimmed = part.trim();
        let lower_kw = trimmed
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !injected && has_raw_ts && (lower_kw == "stats" || lower_kw == "chart") {
            let rewritten = if let Some(by_idx) = find_top_level_by_keyword(trimmed) {
                let before_by = trimmed[..by_idx].trim_end();
                let from_by = &trimmed[by_idx..];
                format!("{before_by}, max(event_time_ms) as {INTERNAL_MAX_TS_COL} {from_by}")
            } else {
                format!("{trimmed}, max(event_time_ms) as {INTERNAL_MAX_TS_COL}")
            };
            out_parts.push(format!(" {rewritten} "));
            injected = true;
            has_raw_ts = false;
        } else if !injected && has_raw_ts && (lower_kw == "top" || lower_kw == "rare") {
            // Rewrite `top`/`rare` into `where isnotnull(primary) AND trim(tostring(primary)) != ""`
            // + `stats count, max(event_time_ms) as __nano_max_event_time_ms` + optional `percent`
            // + `sort` + `head` so every group preserves NULL/empty filtering, `showcount=false`,
            // and exact event-time bucket anchoring (`NAN-6223`, Fable R2 P2-1).
            let mut limit = 10usize;
            let mut show_count = true;
            let mut show_percent = true;
            let mut fields: Vec<&str> = Vec::new();
            let mut by_fields: Vec<&str> = Vec::new();
            let mut in_by = false;
            for tok in trimmed.split_whitespace().skip(1) {
                if tok.eq_ignore_ascii_case("by") {
                    in_by = true;
                    continue;
                }
                if let Some((k, v)) = tok.split_once('=') {
                    if k.eq_ignore_ascii_case("limit") {
                        if let Ok(n) = v.parse::<usize>() {
                            limit = n.max(1);
                        }
                        continue;
                    }
                    if k.eq_ignore_ascii_case("showcount") {
                        show_count =
                            !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "f");
                        continue;
                    }
                    if k.eq_ignore_ascii_case("showperc") {
                        show_percent =
                            !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "f");
                        continue;
                    }
                    continue;
                }
                if !in_by && fields.is_empty() {
                    if let Ok(n) = tok.parse::<usize>() {
                        limit = n.max(1);
                        continue;
                    }
                }
                for sub in tok.split(',') {
                    let cleaned = sub.trim();
                    if !cleaned.is_empty() {
                        if in_by {
                            by_fields.push(cleaned);
                        } else {
                            fields.push(cleaned);
                        }
                    }
                }
            }
            let primary_field = fields.first().copied();
            let mut all_group_fields = fields;
            all_group_fields.extend(by_fields);
            if let Some(primary) = primary_field {
                let count_col = if show_count {
                    "count"
                } else {
                    injected_hidden_count = true;
                    INTERNAL_TOP_COUNT_COL
                };
                // Fable R2 P2-1: Match `apply_top_rare_stage`'s non-empty primary-key filter so
                // NULL / empty / whitespace-only values are excluded on `spans`/`metrics`/`deviations`
                // while numeric fields (e.g. `http_status_code`) work without DuckDB cast errors.
                out_parts.push(format!(
                    " eval __nano_top_nonempty = trim(tostring({primary})) "
                ));
                out_parts.push(format!(
                    " where isnotnull({primary}) AND __nano_top_nonempty != \"\" "
                ));
                let by_clause = all_group_fields.join(", ");
                out_parts.push(format!(
                    " stats count as {count_col}, max(event_time_ms) as {INTERNAL_MAX_TS_COL} by {by_clause} "
                ));
                if show_percent {
                    out_parts.push(format!(" eventstats sum({count_col}) as __nano_top_total "));
                    out_parts.push(format!(
                        " eval percent = {count_col} * 100.0 / __nano_top_total "
                    ));
                    out_parts.push(" fields - __nano_top_total ".to_string());
                }
                let sort_dir = if lower_kw == "top" {
                    format!("-{count_col}")
                } else {
                    count_col.to_string()
                };
                out_parts.push(format!(" sort {sort_dir} "));
                out_parts.push(format!(" head {limit} "));
                injected = true;
                has_raw_ts = false;
            } else {
                out_parts.push(part.to_string());
            }
        } else if injected
            && (lower_kw == "table"
                || (lower_kw == "fields"
                    && !trimmed["fields".len()..].trim_start().starts_with('-')))
        {
            if injected_hidden_count {
                out_parts.push(format!(
                    " {trimmed}, {INTERNAL_MAX_TS_COL}, {INTERNAL_TOP_COUNT_COL} "
                ));
            } else {
                out_parts.push(format!(" {trimmed}, {INTERNAL_MAX_TS_COL} "));
            }
        } else {
            if !injected
                && (lower_kw == "table"
                    || (lower_kw == "fields"
                        && !trimmed["fields".len()..].trim_start().starts_with('-')))
            {
                let rest = trimmed[lower_kw.len()..].trim();
                let keeps_ts = rest
                    .split([',', ' ', '\t'])
                    .any(|t| matches!(t.trim(), "*" | "event_time_ms"));
                if !keeps_ts {
                    has_raw_ts = false;
                }
            }
            out_parts.push(part.to_string());
        }
    }

    if !injected {
        return query.to_string();
    }
    let candidate = out_parts.join("|");
    if parse_query(&candidate).is_ok() {
        candidate
    } else {
        query.to_string()
    }
}

/// Extract a strictly positive event timestamp in epoch milliseconds from a dataset result row
/// (`NAN-6223`, Fable P1-1). Rejects `<= 0` and non-finite floats so `"time": 0` never collapses
/// alerts permanently onto epoch 0.
fn extract_positive_row_ts_ms(
    row: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Option<i64> {
    use nanosiem_search::nano_ocsf::detections::INTERNAL_MAX_TS_COL;

    for key in [
        INTERNAL_MAX_TS_COL,
        "event_time_ms",
        "last_finding_at",
        "last_seen",
        "time",
        "timestamp",
        "@timestamp",
        "_time",
    ] {
        let Some(val) = row.get(key) else { continue };
        match val {
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if i > 0 {
                        return Some(if i < 100_000_000_000 {
                            i.saturating_mul(1_000)
                        } else {
                            i
                        });
                    }
                } else if let Some(f) = n.as_f64() {
                    if f.is_finite() && f > 0.0 {
                        let i = f as i64;
                        if i > 0 {
                            return Some(if i < 100_000_000_000 {
                                i.saturating_mul(1_000)
                            } else {
                                i
                            });
                        }
                    }
                }
            }
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
                    let ms = dt.timestamp_millis();
                    if ms > 0 {
                        return Some(ms);
                    }
                }
                if let Ok(i) = trimmed.parse::<i64>() {
                    if i > 0 {
                        return Some(if i < 100_000_000_000 {
                            i.saturating_mul(1_000)
                        } else {
                            i
                        });
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Evaluate a scheduled non-logs dataset rule (`dataset=risk`, `dataset=spans`, `dataset=metrics`,
/// `dataset=deviations`) over `[start, end]` against `NanoOcsfBackend` on the reserved `Priority0`
/// lane under `scope`, producing [`NanoDetectionAlert`]s suitable for
/// [`nanosiem_search::nano_ocsf::signals::NanoSignalProcessor::process_tier1_alerts`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_nano_dataset_rule(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    resolved_dataset: Option<&str>,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: &str,
) -> Result<Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, ApiError> {
    evaluate_nano_dataset_rule_with_default_lookback(
        nano,
        rule,
        resolved_query,
        resolved_dataset,
        start,
        end,
        scope,
        tenant_id,
        DEFAULT_DATASET_RULE_LOOKBACK_MINUTES,
    )
    .await
}

/// Like [`evaluate_nano_dataset_rule`] with an explicit scheduler `default_lookback_minutes` so
/// rules with `lookback_minutes: None` align onto the exact same dedup bucket width as
/// `plan_nano_rule_window` and the 72h back-check (`NAN-6223`, Fable P1-1).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_nano_dataset_rule_with_default_lookback(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    resolved_dataset: Option<&str>,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: &str,
    default_lookback_minutes: i64,
) -> Result<Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, ApiError> {
    evaluate_nano_dataset_rule_with_threshold_and_lane(
        nano,
        rule,
        resolved_query,
        resolved_dataset,
        start,
        end,
        scope,
        tenant_id,
        1,
        default_lookback_minutes,
        nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane::Priority0,
    )
    .await
}

/// Like [`evaluate_nano_dataset_rule`] with an explicit [`SearchLane`] so scheduled Tier-1
/// evaluations run in `Priority0` while manual UI triggers stay on `Interactive`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_nano_dataset_rule_with_lane(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    resolved_dataset: Option<&str>,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: &str,
    lane: nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane,
) -> Result<Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, ApiError> {
    evaluate_nano_dataset_rule_with_threshold_and_lane(
        nano,
        rule,
        resolved_query,
        resolved_dataset,
        start,
        end,
        scope,
        tenant_id,
        1,
        DEFAULT_DATASET_RULE_LOOKBACK_MINUTES,
        lane,
    )
    .await
}

/// Evaluate a non-log dataset rule (`risk`, `spans`, `metrics`, `deviations`) with an explicit
/// `threshold`, `default_lookback_minutes`, and [`SearchLane`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_nano_dataset_rule_with_threshold_and_lane(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    resolved_dataset: Option<&str>,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: &str,
    threshold: u64,
    default_lookback_minutes: i64,
    lane: nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane,
) -> Result<Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, ApiError> {
    use nanosiem_core::models::detection_rule::Severity;
    use nanosiem_search::nano_ocsf::detections::{bucket_floor_ms, compute_alert_dedup_hash};
    use nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane;
    use nanosiem_search::nano_ocsf::lanes::PRIORITY_DETECTION_VALUE;
    use nanosiem_search::nano_ocsf::NanoDetectionAlert;

    let is_risk_dataset = resolved_dataset
        .is_some_and(|d| d.eq_ignore_ascii_case("risk"));
    // NAN-6320 f059: `earliest=` / `latest=` in the rule are resolved once, here. The search and
    // the lookup of its log sources then read exactly the same time range.
    let (untimed_query, read_range) = nanosiem_core::engine_support::apply_query_time_bounds_at(
        resolved_query,
        &nanosiem_core::TimeRangeInput::new(start, end),
        chrono::Utc::now(),
    )
    .map_err(|e| ApiError::InternalError(format!("Failed to evaluate dataset rule: {e}")))?;
    let exec_query = if is_risk_dataset {
        untimed_query.clone()
    } else {
        inject_internal_max_ts_into_dataset_query(&untimed_query)
    };
    let priority = (lane == SearchLane::Priority0).then(|| PRIORITY_DETECTION_VALUE.to_string());
    let req = nanosiem_core::SearchRequest {
        query: exec_query,
        time_range: read_range.clone(),
        limit: Some(DATASET_RULE_EVAL_LIMIT),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority,
        dataset: resolved_dataset.map(str::to_owned),
        deep_scan: None,
    };
    // Carbon-33 P0-1: scope nano/spool dataset evaluation to the caller's tenant.
    let resp = nano
        .for_tenant(Some(tenant_id.to_string()))
        .execute_search_with_cancel_and_tenant_and_lane(&req, scope, None, None, lane)
        .await
        .map_err(|e| ApiError::InternalError(format!("Failed to evaluate dataset rule: {e}")))?;

    // P1-1: a dataset rule (notably `dataset=risk` `accumulated_risk_threshold_exceeded`) can
    // silently miss candidates when the backend's scan / result cap truncates. Detect it from the
    // response's `*_TRUNCATED` warnings or `total_count > results.len()` and say so LOUDLY, even
    // when nothing came back (a truncated scan that returned zero rows is still not "no matches").
    let truncation_reasons = dataset_rule_truncation_reasons(
        resp.warnings.as_deref(),
        resp.total_count,
        resp.results.len(),
        DATASET_RULE_EVAL_LIMIT,
    );
    let scan_truncated = !truncation_reasons.is_empty();
    if scan_truncated {
        metrics::counter!("nanosiem_detection_scan_cap_truncated_total").increment(1);
        tracing::warn!(
            engine = "nanostore",
            rule_id = %rule.id,
            rule_name = %rule.name,
            dataset = resolved_dataset.unwrap_or("logs"),
            returned = resp.results.len(),
            total_count = resp.total_count,
            reasons = ?truncation_reasons,
            "Nano dataset rule evaluation was truncated by a scan/result cap; alerts may be incomplete"
        );
    }

    if resp.results.is_empty() {
        return Ok(Vec::new());
    }

    let severity_str = match rule.severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Informational => "informational",
    };
    let start_ms = start.timestamp_millis();
    let end_ms = end.timestamp_millis();
    // NAN-6223 (Fable P1-1): Anchor bucket width strictly to `rule.lookback_minutes` (falling back
    // to `default_lookback_minutes`, NEVER `(end_ms - start_ms)`) so overlapping catch-up /
    // deviation windows (`30s` / `90s` overlap) align onto the exact same deterministic dedup
    // buckets as normal runs and 72h back-checks even when `lookback_minutes` is `None`.
    let effective_lookback_mins = rule
        .lookback_minutes
        .map(i64::from)
        .filter(|&m| m > 0)
        .unwrap_or_else(|| default_lookback_minutes.max(1));
    let lookback_ms = effective_lookback_mins.saturating_mul(60_000);
    let bucket_ms = bucket_floor_ms(end_ms, lookback_ms);

    let mut alerts = Vec::new();
    if is_risk_dataset {
        // Each row in `dataset=risk` represents one entity meeting the rule's threshold/filter.
        // Anchor the bucket on the entity's latest contributing finding timestamp (`last_finding_at`
        // / `last_seen`) rather than `end_ms` so 30s overlapping runs never double-alert unchanged
        // entities (`NAN-6223`, Fable P1-1).
        for row in resp.results {
            let row_map: std::collections::BTreeMap<String, serde_json::Value> = row
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            let entity_key = row
                .get("entity")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|e| format!("entity={e}"))
                .unwrap_or_else(|| "__global__".to_string());
            let row_bucket_ms = extract_positive_row_ts_ms(&row_map)
                .map(|ts| bucket_floor_ms(ts, lookback_ms))
                .unwrap_or(bucket_ms);
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id.to_string(),
                Some(tenant_id),
                &entity_key,
                row_bucket_ms,
            );
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.clone(),
                tenant_id: Some(tenant_id.to_string()),
                severity: severity_str.to_string(),
                entity_key,
                match_count: 1,
                window_start_ms: start_ms,
                window_end_ms: end_ms,
                window_bucket_start_ms: row_bucket_ms,
                dedup_hash,
                is_late_arrival_backcheck: false,
                matched_rows: vec![row],
                scan_truncated,
            });
        }
    } else {
        alerts = build_non_risk_dataset_alerts_with_lookback(
            rule,
            resolved_query,
            resp.results,
            start_ms,
            end_ms,
            bucket_ms,
            lookback_ms,
            tenant_id,
            severity_str,
            threshold,
            scan_truncated,
        );
    }

    super::nano_dataset_origins::stamp_dataset_alert_origins(
        nano,
        &untimed_query,
        resolved_dataset,
        &read_range,
        tenant_id,
        lane,
        &mut alerts,
    )
    .await;

    Ok(alerts)
}

/// Build deduplicated alerts for non-`risk` dataset rules (`spans`, `metrics`, `deviations`),
/// enforcing `threshold` (preventing zero-count aggregate false positives and custom-alias
/// threshold bypasses), preserving per-group/per-entity keys, and honoring `AlertMode::PerEvent`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_non_risk_dataset_alerts(
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    results: Vec<serde_json::Value>,
    start_ms: i64,
    end_ms: i64,
    bucket_ms: i64,
    tenant_id: &str,
    severity_str: &str,
    threshold: u64,
    scan_truncated: bool,
) -> Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert> {
    let lookback_ms = rule
        .lookback_minutes
        .map(i64::from)
        .filter(|&m| m > 0)
        .unwrap_or(DEFAULT_DATASET_RULE_LOOKBACK_MINUTES)
        .saturating_mul(60_000);
    build_non_risk_dataset_alerts_with_lookback(
        rule,
        resolved_query,
        results,
        start_ms,
        end_ms,
        bucket_ms,
        lookback_ms,
        tenant_id,
        severity_str,
        threshold,
        scan_truncated,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_non_risk_dataset_alerts_with_lookback(
    rule: &nanosiem_core::DetectionRule,
    resolved_query: &str,
    results: Vec<serde_json::Value>,
    start_ms: i64,
    end_ms: i64,
    bucket_ms: i64,
    rule_lookback_ms: i64,
    tenant_id: &str,
    severity_str: &str,
    threshold: u64,
    scan_truncated: bool,
) -> Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert> {
    use nanosiem_core::models::detection_rule::AlertMode;
    use nanosiem_core::query::{parse_query, Command, Query};
    use nanosiem_search::nano_ocsf::detections::{
        bucket_floor_ms, compute_alert_dedup_hash, compute_per_event_alert_dedup_hash,
        extract_row_match_count_for_rule, infer_query_count_aliases, infer_row_entity_key,
        INTERNAL_MAX_TS_COL,
    };
    use nanosiem_search::nano_ocsf::NanoDetectionAlert;
    use std::collections::BTreeMap;

    if results.is_empty() {
        return Vec::new();
    }

    let eff_lookback_ms = rule_lookback_ms.max(60_000);

    let min_threshold = threshold.max(1);
    let mut is_aggregated = false;
    let mut group_keys: Vec<String> = Vec::new();
    let mut count_aliases: Vec<String> = Vec::new();
    if let Ok(parsed) = parse_query(resolved_query) {
        count_aliases = infer_query_count_aliases(&parsed);
        let mut cur = &parsed;
        while let Query::Piped { source, command } = cur {
            match command {
                Command::Stats { group_by, .. } | Command::Chart { group_by, .. } => {
                    is_aggregated = true;
                    if group_keys.is_empty() {
                        if let Some(gb) = group_by {
                            group_keys = gb.clone();
                        }
                    }
                }
                Command::Timechart { split_by, .. } => {
                    is_aggregated = true;
                    if group_keys.is_empty() && !split_by.is_empty() {
                        group_keys = split_by.clone();
                    }
                }
                Command::Top {
                    field, by_fields, ..
                }
                | Command::Rare {
                    field, by_fields, ..
                } => {
                    is_aggregated = true;
                    if group_keys.is_empty() {
                        let mut keys = vec![field.clone()];
                        keys.extend(by_fields.iter().cloned());
                        group_keys = keys;
                    }
                }
                _ => {}
            }
            cur = source;
        }
    }

    let row_to_map = |val: &serde_json::Value| -> BTreeMap<String, serde_json::Value> {
        val.as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    };
    let strip_internal_cols = |val: &mut serde_json::Value| {
        if let Some(obj) = val.as_object_mut() {
            obj.remove(INTERNAL_MAX_TS_COL);
            obj.remove(INTERNAL_TOP_COUNT_COL);
        }
    };
    let dataset_entity_key = |row: &BTreeMap<String, serde_json::Value>| -> String {
        if !group_keys.is_empty() {
            let parts: Vec<String> = group_keys
                .iter()
                .map(|field| {
                    let val = row
                        .get(field)
                        .and_then(|v| match v {
                            serde_json::Value::String(s) => Some(s.clone()),
                            serde_json::Value::Number(n) => Some(n.to_string()),
                            serde_json::Value::Bool(b) => Some(b.to_string()),
                            _ => None,
                        })
                        .unwrap_or_default();
                    format!("{field}={val}")
                })
                .collect();
            return parts.join("|");
        }
        let inferred = infer_row_entity_key(row, rule.risk_entity_field.as_deref(), None);
        if inferred != "__global__" {
            return inferred;
        }
        for key in ["service_name", "service.name", "resource.service.name", "host.name", "metric_name"] {
            if let Some(val) = row
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return format!("{key}={val}");
            }
        }
        "__global__".to_string()
    };

    let mut alerts = Vec::new();
    if is_aggregated {
        for mut row_val in results {
            let mut map = row_to_map(&row_val);
            let row_ts_ms = extract_positive_row_ts_ms(&map);
            let hidden_top_count = map.remove(INTERNAL_TOP_COUNT_COL).and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_i64().filter(|&n| n >= 0).map(|n| n as u64))
            });
            map.remove(INTERNAL_MAX_TS_COL);
            strip_internal_cols(&mut row_val);
            let count = hidden_top_count
                .or_else(|| extract_row_match_count_for_rule(&map, &count_aliases, &group_keys))
                .unwrap_or(1);
            if count < min_threshold {
                continue;
            }
            let entity_key = dataset_entity_key(&map);
            let row_bucket_ms = row_ts_ms
                .map(|ts| bucket_floor_ms(ts, eff_lookback_ms))
                .unwrap_or(bucket_ms);
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id.to_string(),
                Some(tenant_id),
                &entity_key,
                row_bucket_ms,
            );
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.clone(),
                tenant_id: Some(tenant_id.to_string()),
                severity: severity_str.to_string(),
                entity_key,
                match_count: count,
                window_start_ms: start_ms,
                window_end_ms: end_ms,
                window_bucket_start_ms: row_bucket_ms,
                dedup_hash,
                is_late_arrival_backcheck: false,
                matched_rows: vec![row_val],
                scan_truncated,
            });
        }
    } else if rule.alert_mode == AlertMode::PerEvent {
        for mut row_val in results {
            let mut map = row_to_map(&row_val);
            let row_ts_ms = extract_positive_row_ts_ms(&map);
            map.remove(INTERNAL_MAX_TS_COL);
            map.remove(INTERNAL_TOP_COUNT_COL);
            strip_internal_cols(&mut row_val);
            let entity_key = dataset_entity_key(&map);
            let event_id = ["_id", "id", "span_id", "trace_id"]
                .iter()
                .find_map(|k| {
                    map.get(*k)
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                });
            let row_bucket_ms = row_ts_ms
                .map(|ts| bucket_floor_ms(ts, eff_lookback_ms))
                .unwrap_or(bucket_ms);
            let dedup_hash = compute_per_event_alert_dedup_hash(
                &rule.id.to_string(),
                Some(tenant_id),
                event_id.as_deref(),
                &map,
            );
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.clone(),
                tenant_id: Some(tenant_id.to_string()),
                severity: severity_str.to_string(),
                entity_key,
                match_count: 1,
                window_start_ms: start_ms,
                window_end_ms: end_ms,
                window_bucket_start_ms: row_bucket_ms,
                dedup_hash,
                is_late_arrival_backcheck: false,
                matched_rows: vec![row_val],
                scan_truncated,
            });
        }
    } else {
        // NAN-6223 (Fable P1-1): Key Grouped accumulation by `(entity_key, row_bucket_ms)` so
        // rows from an overlap bucket (`B0`) NEVER merge into the current bucket (`B1`) and
        // inflate `B1`'s `match_count` or threshold across a 150s span!
        let mut grouped: BTreeMap<(String, i64), (u64, Vec<serde_json::Value>)> = BTreeMap::new();
        for mut row_val in results {
            let mut map = row_to_map(&row_val);
            let row_ts_ms = extract_positive_row_ts_ms(&map);
            map.remove(INTERNAL_MAX_TS_COL);
            map.remove(INTERNAL_TOP_COUNT_COL);
            strip_internal_cols(&mut row_val);
            let entity_key = dataset_entity_key(&map);
            let row_bucket_ms = row_ts_ms
                .map(|ts| bucket_floor_ms(ts, eff_lookback_ms))
                .unwrap_or(bucket_ms);
            let entry = grouped
                .entry((entity_key, row_bucket_ms))
                .or_insert_with(|| (0, Vec::new()));
            entry.0 = entry.0.saturating_add(1);
            if entry.1.len() < 100 {
                entry.1.push(row_val);
            }
        }
        for ((entity_key, group_bucket_ms), (count, matched_rows)) in grouped {
            if count < min_threshold {
                continue;
            }
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id.to_string(),
                Some(tenant_id),
                &entity_key,
                group_bucket_ms,
            );
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.clone(),
                tenant_id: Some(tenant_id.to_string()),
                severity: severity_str.to_string(),
                entity_key,
                match_count: count,
                window_start_ms: start_ms,
                window_end_ms: end_ms,
                window_bucket_start_ms: group_bucket_ms,
                dedup_hash,
                is_late_arrival_backcheck: false,
                matched_rows,
                scan_truncated,
            });
        }
    }

    alerts
}

/// Page size for a nano dataset-rule evaluation (`evaluate_nano_dataset_rule_with_lane`).
const DATASET_RULE_EVAL_LIMIT: usize = 1_000;

/// Reasons a nano dataset-rule evaluation was truncated (empty = complete).
///
/// Truncated when the backend attached any `*_TRUNCATED` warning (`RISK_SCAN_TRUNCATED`,
/// `SIGNALS_SCAN_TRUNCATED`, `POST_PIPELINE_SCAN_TRUNCATED`, `RESULT_LIMIT_TRUNCATED`, ...; the
/// same suffix convention the storage-migration drainer and nano job runner use) or when the
/// request's `limit` cut the candidate set (a full page came back AND `total_count` is larger;
/// requiring the full page keeps view responses whose `total_count` counts something other than
/// rows from false-positiving, matching the nano job runner's check).
pub(super) fn dataset_rule_truncation_reasons(
    warnings: Option<&[nanosiem_core::search::QueryWarningOutput]>,
    total_count: u64,
    returned: usize,
    limit: usize,
) -> Vec<String> {
    let mut reasons: Vec<String> = warnings
        .unwrap_or_default()
        .iter()
        .filter(|w| w.code.ends_with("_TRUNCATED"))
        .map(|w| w.code.clone())
        .collect();
    reasons.sort();
    reasons.dedup();
    if returned >= limit && total_count > returned as u64 {
        reasons.push(format!("total_count {total_count} > returned {returned}"));
    }
    reasons
}

/// Manually evaluate a single detection rule over `[start, end]` against `NanoOcsfBackend`
/// (zero ClickHouse), honoring dataset routing, fail-closed `ScopeSet` RBAC, and caller tenant
/// propagation through `NanoSignalProcessor` (emitting both OCSF `1.10.0` `class_uid = 2004`
/// findings and PostgreSQL `alerts` / `detection_matches` without advancing `last_run_at`).
async fn trigger_detection_nano_ocsf(
    state: &AppState,
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule: &nanosiem_core::DetectionRule,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    use nanosiem_core::models::detection_rule::{RuleMode, Severity};
    use nanosiem_core::query::{contains_risk_command, parse_query, Dataset};
    use nanosiem_search::nano_ocsf::NanoOcsfRuleSpec;

    if rule.mode == RuleMode::Paused {
        return Err(nanosiem_core::DetectionError::RulePaused(rule.id).into());
    }
    if rule.mode == RuleMode::Staging {
        return Ok(());
    }
    if rule.is_retro_hunt() {
        let processor = state.shared_nano_signal_processor();
        // Carbon-33 P0-1 + Wave 2 P1 #11: pin manual retro-hunt triggers fail-closed to the
        // caller's tenant scope (never `None` / cross-tenant).
        let caller_tenant = crate::handlers::parsers_forge::try_derive_tenant_id(auth)?;
        let scoped_nano = nano.for_tenant(Some(caller_tenant));
        super::retro_hunt::execute_nano_retro_hunt_rule(&state.pool, &scoped_nano, &processor, rule)
            .await?;
        return Ok(());
    }
    if nanosiem_core::search::touches_signals_dataset(rule.dataset.as_deref(), &rule.query) {
        return Err(ApiError::ValidationError(
            "Detection rules cannot read dataset=signals (signal-on-signal loop).".to_string(),
        ));
    }

    let (resolved_query, resolved_dataset) =
        nanosiem_core::search::query_processing::resolve_dataset_selector(
            rule.query.trim(),
            rule.dataset.as_deref(),
        )?;
    let scope = auth.effective_viewer_scope();
    nanosiem_core::search::service::check_dataset_access(
        &scope,
        resolved_dataset.as_deref(),
        &resolved_query,
    )?;

    let scope = nanosiem_core::search::tenant_findings::rule_test_scope(
        &scope,
        resolved_dataset.as_deref(),
        &resolved_query,
    )?;

    let effective_dataset = Dataset::parse_optional(resolved_dataset.as_deref())
        .map_err(|e| ApiError::ValidationError(e.to_string()))?;
    if effective_dataset == Dataset::Risk {
        if let Ok(parsed) = parse_query(&resolved_query) {
            if contains_risk_command(&parsed) {
                return Err(ApiError::ValidationError(
                    "`| risk` is not allowed in dataset=risk rules (feedback loop).".to_string(),
                ));
            }
        }
    }

    let tenant_id = crate::handlers::parsers_forge::try_derive_tenant_id(auth)?;
    let alerts = if effective_dataset != Dataset::Logs {
        evaluate_nano_dataset_rule_with_lane(
            nano,
            rule,
            &resolved_query,
            resolved_dataset.as_deref(),
            start,
            end,
            &scope,
            &tenant_id,
            nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane::Interactive,
        )
        .await?
    } else {
        let lookback_secs = rule
            .lookback_minutes
            .map(|m| m.max(1) as u64)
            .unwrap_or(15)
            .saturating_mul(60);
        let severity_str = match rule.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Informational => "informational",
        };
        let spec = NanoOcsfRuleSpec {
            id: rule.id.to_string(),
            name: rule.name.clone(),
            tenant_id: Some(tenant_id),
            npl_query: resolved_query,
            class_uid_hint: None,
            lookback_secs,
            threshold: 1,
            severity: severity_str.to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            alert_mode: rule.alert_mode,
            risk_entity_field: rule.risk_entity_field.clone(),
            dedup_bucket_secs: None,
            last_run_at_ms: None,
            claimed_in_flight: false,
            last_run_partial: false,
            next_run_at_ms: None,
            findings_denied: scope.signals_denied(),
        };

        evaluate_nano_trigger_window(
            std::sync::Arc::clone(nano),
            spec,
            start.timestamp_millis(),
            end.timestamp_millis(),
            scope,
        )
        .await?
    };

    if !alerts.is_empty() {
        let mut rules_by_id = std::collections::HashMap::with_capacity(1);
        rules_by_id.insert(rule.id.to_string(), rule);
        let processor = state.shared_nano_signal_processor();
        processor.process_tier1_alerts(&rules_by_id, &alerts).await;
    }

    Ok(())
}

/// Evaluate a single rule window against `NanoOcsfBackend` under `scope` on a blocking thread.
pub(super) async fn evaluate_nano_trigger_window(
    nano: std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    spec: nanosiem_search::nano_ocsf::NanoOcsfRuleSpec,
    window_start_ms: i64,
    window_end_ms: i64,
    scope: nanosiem_core::auth::ScopeSet,
) -> Result<Vec<nanosiem_search::nano_ocsf::NanoDetectionAlert>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let runner = nanosiem_search::nano_ocsf::NanoOcsfDetectionRunner::new(nano)
            .with_lane(nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane::Interactive);
        runner.evaluate_single_rule_range(&spec, window_start_ms, window_end_ms, &scope)
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("Failed to join rule trigger worker: {e}")))?
    .map_err(|e| ApiError::InternalError(format!("Failed to trigger rule: {e}")))
}

#[cfg(test)]
#[path = "scope_tests.rs"]
mod scope_tests;

#[cfg(test)]
mod f028_stats_scope_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn f028_scoped_stats_filter_both_matches_and_alerts_by_source() {
        let sql = scoped_daily_stats_sql();
        let pred = MatchScope::sql_predicate("source_types", 2);
        assert_eq!(
            sql.matches(pred.trim()).count(),
            2,
            "the deny predicate must gate BOTH the match and the alert counts"
        );
        assert!(!sql.contains("detection_daily_stats"), "the unscoped rollup must not be read");
    }

    #[test]
    fn f028_restricted_caller_takes_the_scoped_path() {
        let denied: BTreeSet<String> = ["hr_payroll".to_string()].into_iter().collect();
        let scope = MatchScope::from_denied(&denied);
        assert!(!scope.is_unrestricted());
        assert!(scope.deny_bind_values().iter().any(|v| v == "hr_payroll"));
        // Unrestricted callers keep the rollup (byte-identical legacy path).
        assert!(MatchScope::from_denied(&BTreeSet::new()).is_unrestricted());
    }
}

#[cfg(test)]
mod dataset_rule_truncation_tests {
    use super::dataset_rule_truncation_reasons;
    use nanosiem_core::search::QueryWarningOutput;

    fn warning(code: &str) -> QueryWarningOutput {
        QueryWarningOutput {
            severity: "warning".to_string(),
            code: code.to_string(),
            message: String::new(),
            suggestion: None,
            impact: None,
        }
    }

    #[test]
    fn complete_response_is_not_truncated() {
        let ws = vec![warning("SLOW_QUERY")];
        assert!(dataset_rule_truncation_reasons(Some(&ws), 3, 3, 1_000).is_empty());
        assert!(dataset_rule_truncation_reasons(None, 0, 0, 1_000).is_empty());
        // Partial page: `total_count` is not a row count here, so no page truncation.
        assert!(dataset_rule_truncation_reasons(None, 50, 3, 1_000).is_empty());
    }

    #[test]
    fn truncation_warning_codes_mark_truncated_even_with_zero_rows() {
        for code in [
            "RISK_SCAN_TRUNCATED",
            "SIGNALS_SCAN_TRUNCATED",
            "POST_PIPELINE_SCAN_TRUNCATED",
            "RESULT_LIMIT_TRUNCATED",
        ] {
            let ws = vec![warning("SLOW_QUERY"), warning(code)];
            let reasons = dataset_rule_truncation_reasons(Some(&ws), 0, 0, 1_000);
            assert_eq!(reasons, vec![code.to_string()], "{code} must mark truncation");
        }
    }

    #[test]
    fn total_count_above_returned_rows_marks_truncated() {
        let reasons = dataset_rule_truncation_reasons(None, 5_000, 1_000, 1_000);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("5000"), "{reasons:?}");
    }
}

#[cfg(test)]
mod nano_trigger_tests {
    use super::*;
    use chrono::Duration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_search::nano_ocsf::NanoOcsfRuleSpec;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn manual_trigger_evaluates_window_and_enforces_fail_closed_rbac() {
        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_trigger_test_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = chrono::Utc::now();
        let base_ms = (now - Duration::minutes(10)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let secret_stid = deterministic_source_type_id("hr_payroll");

        let make_rec = |offset_ms: i64, st: &str, stid: u16, host: &str, rand: u64| {
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": host },
                "process": { "name": "powershell.exe" },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, 1007, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let recs = vec![
            make_rec(60_000, "windows_sysmon", sysmon_stid, "wkstn-public", 1),
            make_rec(120_000, "hr_payroll", secret_stid, "wkstn-secret", 2),
        ];
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("trig_seg.seg"),
            recs,
            WriterConfig {
                segment_id: "trig_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "trig_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let spec = NanoOcsfRuleSpec {
            id: uuid::Uuid::now_v7().to_string(),
            name: "Trigger PowerShell".to_string(),
            tenant_id: None,
            npl_query: r#"process.name = "powershell.exe""#.to_string(),
            class_uid_hint: Some(1007),
            lookback_secs: 900,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        // Unrestricted caller sees both matches (P1 #5: distinct entities produce separate alerts
        // rather than collapsing `wkstn-public` and `wkstn-secret` into `"__global__"`).
        let full = evaluate_nano_trigger_window(
            Arc::clone(&nano),
            spec.clone(),
            base_ms,
            now.timestamp_millis(),
            ScopeSet::unrestricted(),
        )
        .await
        .unwrap();
        assert_eq!(full.len(), 2, "unrestricted trigger must fire per distinct entity");
        assert_eq!(full.iter().map(|a| a.match_count).sum::<u64>(), 2);

        // Restricted caller denying hr_payroll sees only windows_sysmon.
        let denied_hr = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let scoped = evaluate_nano_trigger_window(
            Arc::clone(&nano),
            spec.clone(),
            base_ms,
            now.timestamp_millis(),
            denied_hr,
        )
        .await
        .unwrap();
        assert_eq!(scoped.len(), 1, "scoped trigger must still match allowed source");
        assert_eq!(scoped[0].match_count, 1);
        assert!(scoped[0].entity_key.contains("wkstn-public"));

        // Restricted caller denying BOTH sources sees nothing (fail-closed).
        let denied_all = ScopeSet::from_denied(
            ["hr_payroll".to_string(), "windows_sysmon".to_string()]
                .into_iter()
                .collect(),
        );
        let hidden = evaluate_nano_trigger_window(
            Arc::clone(&nano),
            spec,
            base_ms,
            now.timestamp_millis(),
            denied_all,
        )
        .await
        .unwrap();
        assert!(hidden.is_empty(), "all-denied viewer must observe zero hits");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn scheduled_dataset_rule_uses_priority0_while_manual_trigger_stays_interactive() {
        use chrono::Utc;
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::models::detection_rule::{
            AlertMode, DetectionMode, DetectionRule, RuleMode, Severity,
        };
        use nanosiem_search::{QueryLane, QueryLaneConfig};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let nano = Arc::new(
            nanosiem_search::NanoOcsfBackend::open(dir.path())
                .expect("open nano/spool")
                .with_lane_config(QueryLaneConfig {
                    priority0_max_concurrent: 2,
                    interactive_max_concurrent: 1,
                    background_max_concurrent: 1,
                    wait_timeout: std::time::Duration::from_millis(80),
                }),
        );

        // Saturate 100% of Interactive lane.
        let _sat = nano
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();

        let now = Utc::now();
        let start = now - chrono::Duration::minutes(10);
        let rule = DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Scheduled Risk Rule".to_string(),
            description: None,
            query: "entity=alice".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: Some("entity".to_string()),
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
            lookback_minutes: Some(10),
            dataset: Some("risk".to_string()),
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
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        // 1. Scheduled dataset rule evaluation MUST admit immediately on Priority 0!
        let alerts = evaluate_nano_dataset_rule(
            &nano,
            &rule,
            "entity=alice",
            Some("risk"),
            start,
            now,
            &ScopeSet::unrestricted(),
            "default",
        )
        .await
        .expect("scheduled dataset rule must admit on Priority 0 despite Interactive saturation");
        assert!(alerts.is_empty());
        let snap_after_p0 = nano.lane_headroom_snapshot();
        assert_eq!(snap_after_p0.priority0.admitted_total, 1);
        assert_eq!(snap_after_p0.priority0.rejected_total, 0);

        // 2. Manual trigger stays on Interactive and MUST NOT steal a Priority 0 permit!
        let manual_err = evaluate_nano_dataset_rule_with_lane(
            &nano,
            &rule,
            "entity=alice",
            Some("risk"),
            start,
            now,
            &ScopeSet::unrestricted(),
            "default",
            nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane::Interactive,
        )
        .await
        .expect_err("manual interactive trigger must be blocked when Interactive lane is saturated");
        assert!(
            manual_err.to_string().contains("saturated"),
            "unexpected error: {manual_err}"
        );
        assert_eq!(nano.lane_headroom_snapshot().interactive.rejected_total, 1);
    }

    #[test]
    fn wave2_p1_6_non_risk_dataset_alerts_enforce_threshold_custom_alias_and_per_event() {
        use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, RuleMode, Severity};
        use nanosiem_core::DetectionRule;
        use serde_json::json;

        let now = chrono::Utc::now();
        let make_rule = |alert_mode: AlertMode, query: &str| DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Non-Risk Spans Rule".to_string(),
            description: None,
            query: query.to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("*/5 * * * *".to_string()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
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
            lookback_minutes: Some(10),
            dataset: Some("spans".to_string()),
            auto_tuning_enabled: false,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".to_string(),
            case_assigned_group: None,
            alert_mode,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".to_string(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let start_ms = (now - chrono::Duration::minutes(10)).timestamp_millis();
        let end_ms = now.timestamp_millis();
        let bucket_ms = (end_ms / 600_000) * 600_000;

        // 1. Aggregate query with `[{"count": 0}]` MUST NOT fire false-positive alerts!
        let agg_q = "status=error | stats count as hits by service_name";
        let agg_rule = make_rule(AlertMode::Grouped, agg_q);
        let zero_alerts = build_non_risk_dataset_alerts(
            &agg_rule,
            agg_q,
            vec![json!({"service_name": "checkout", "hits": 0})],
            start_ms,
            end_ms,
            bucket_ms,
            "acme",
            "high",
            1,
            false,
        );
        assert!(zero_alerts.is_empty(), "zero-count aggregate row must never fire");

        // 2. Custom alias `count as hits` enforces `threshold = 5`: checkout (7) fires, auth (2) dropped!
        let agg_alerts = build_non_risk_dataset_alerts(
            &agg_rule,
            agg_q,
            vec![
                json!({"service_name": "checkout", "hits": 7}),
                json!({"service_name": "auth", "hits": 2}),
            ],
            start_ms,
            end_ms,
            bucket_ms,
            "acme",
            "high",
            5,
            false,
        );
        assert_eq!(agg_alerts.len(), 1);
        assert_eq!(agg_alerts[0].match_count, 7);
        assert_eq!(agg_alerts[0].entity_key, "service_name=checkout");

        // 3. Non-aggregated Grouped mode preserves per-entity grouping AND enforces threshold!
        let raw_q = "status=error";
        let grouped_rule = make_rule(AlertMode::Grouped, raw_q);
        let grouped_alerts = build_non_risk_dataset_alerts(
            &grouped_rule,
            raw_q,
            vec![
                json!({"_id": "s1", "device.hostname": "web-01"}),
                json!({"_id": "s2", "device.hostname": "web-01"}),
                json!({"_id": "s3", "device.hostname": "web-02"}),
            ],
            start_ms,
            end_ms,
            bucket_ms,
            "acme",
            "high",
            2,
            false,
        );
        assert_eq!(
            grouped_alerts.len(),
            1,
            "web-01 (2 rows >= threshold 2) fires; web-02 (1 row < threshold 2) dropped"
        );
        assert_eq!(grouped_alerts[0].match_count, 2);
        assert!(grouped_alerts[0].entity_key.contains("web-01"));

        // 4. Non-aggregated PerEvent mode emits 1 alert per event with unique dedup hashes!
        let pe_rule = make_rule(AlertMode::PerEvent, raw_q);
        let pe_alerts = build_non_risk_dataset_alerts(
            &pe_rule,
            raw_q,
            vec![
                json!({"_id": "s1", "device.hostname": "web-01"}),
                json!({"_id": "s2", "device.hostname": "web-01"}),
            ],
            start_ms,
            end_ms,
            bucket_ms,
            "acme",
            "high",
            1,
            false,
        );
        assert_eq!(pe_alerts.len(), 2);
        assert_ne!(pe_alerts[0].dedup_hash, pe_alerts[1].dedup_hash);
    }
}

#[cfg(test)]
mod matches_page_tests {
    use super::*;
    use serde_json::json;

    fn query(offset: i64, start: bool, end: bool) -> DetectionMatchesQuery {
        DetectionMatchesQuery {
            limit: 100,
            offset,
            start_time: start.then(chrono::Utc::now),
            end_time: end.then(chrono::Utc::now),
        }
    }

    #[test]
    fn pagination_is_clamped() {
        assert_eq!(clamp_matches_limit(0), 1);
        assert_eq!(clamp_matches_limit(-5), 1);
        assert_eq!(clamp_matches_limit(100), 100);
        assert_eq!(clamp_matches_limit(500), 500);
        assert_eq!(clamp_matches_limit(10_000), 500);
        assert_eq!(clamp_matches_limit(i64::MAX), 500);
        assert_eq!(clamp_matches_offset(-1), 0);
        assert_eq!(clamp_matches_offset(i64::MIN), 0);
        assert_eq!(clamp_matches_offset(40), 40);
    }

    #[test]
    fn unrestricted_page_without_alerts_view_has_no_alert_lookup() {
        let sql = matches_page_sql(false, false, false, false);
        assert!(!sql.contains("alerts"), "{sql}");
        assert!(sql.contains("NULL::uuid AS alert_id"), "{sql}");
        assert!(sql.contains("dm.disposition"), "{sql}");
        assert!(!sql.contains("&&"), "unrestricted SQL carries no scope: {sql}");
        assert!(sql.contains("LIMIT $2 OFFSET $3"), "{sql}");
    }

    #[test]
    fn scoped_page_applies_the_deny_set_to_matches_and_alerts() {
        let sql = matches_page_sql(true, true, true, true);
        // $1 rule, $2 start, $3 end, $4 deny, $5 limit, $6 offset.
        assert!(sql.contains("dm.detected_at >= $2"), "{sql}");
        assert!(sql.contains("dm.detected_at <= $3"), "{sql}");
        assert!(sql.contains("NOT (dm.source_types && $4::text[])"), "{sql}");
        assert!(sql.contains("NOT (a.source_types && $4::text[])"), "{sql}");
        assert!(sql.contains("LIMIT $5 OFFSET $6"), "{sql}");
        assert!(sql.contains("a.rule_id = dm.rule_id AND a.event_hash = dm.event_hash"));
        // One alert per match even though (rule_id, event_hash) is not unique.
        assert!(sql.contains("LEFT JOIN LATERAL"), "{sql}");
        assert!(sql.contains("LIMIT 1"), "{sql}");
    }

    #[test]
    fn scoped_page_without_alerts_view_never_touches_alerts() {
        let sql = matches_page_sql(false, false, true, false);
        assert!(!sql.contains("alerts"), "{sql}");
        assert!(sql.contains("NOT (dm.source_types && $2::text[])"), "{sql}");
        assert!(sql.contains("LIMIT $3 OFFSET $4"), "{sql}");
    }

    #[test]
    fn unrestricted_page_with_alerts_view_joins_without_scope() {
        let sql = matches_page_sql(true, false, false, true);
        assert!(sql.contains("al.id AS alert_id"), "{sql}");
        assert!(!sql.contains("&&"), "{sql}");
        assert!(sql.contains("LIMIT $3 OFFSET $4"), "{sql}");
    }

    #[test]
    fn alerts_total_is_scoped_like_the_page() {
        assert_eq!(
            alerts_total_sql(false),
            "SELECT COUNT(*) FROM alerts WHERE rule_id = $1"
        );
        let scoped = alerts_total_sql(true);
        assert!(scoped.contains("NOT (source_types && $2::text[])"), "{scoped}");
        // Whole history, never page-capped.
        assert!(!scoped.contains("LIMIT"), "{scoped}");
    }

    #[test]
    fn hourly_today_is_scoped_and_utc() {
        let sql = hourly_today_sql(false);
        assert!(!sql.contains("&&"), "{sql}");
        assert!(sql.contains("AT TIME ZONE 'UTC'"), "{sql}");
        assert!(sql.trim_end().ends_with("GROUP BY 1"), "{sql}");
        let scoped = hourly_today_sql(true);
        assert!(scoped.contains("NOT (source_types && $2::text[])"), "{scoped}");
        assert!(scoped.trim_end().ends_with("GROUP BY 1"), "{scoped}");
    }

    #[test]
    fn hourly_today_only_on_the_unbounded_first_page() {
        assert!(wants_hourly_today(&query(0, false, false)));
        assert!(wants_hourly_today(&query(-3, false, false)));
        assert!(!wants_hourly_today(&query(100, false, false)));
        assert!(!wants_hourly_today(&query(0, true, false)));
        assert!(!wants_hourly_today(&query(0, false, true)));
    }

    #[test]
    fn hourly_buckets_fill_24_slots() {
        let b = hourly_buckets(vec![(0, 3), (13, 7), (23, 1), (24, 99), (-1, 99)]);
        assert_eq!(b.len(), 24);
        assert_eq!(b[0], 3);
        assert_eq!(b[13], 7);
        assert_eq!(b[23], 1);
        assert_eq!(b.iter().sum::<i64>(), 11);
        assert_eq!(hourly_buckets(vec![]), vec![0; 24]);
    }

    /// f036: a multi-byte alias must not panic the detection scheduler.
    #[test]
    fn non_ascii_aliases_do_not_panic_the_max_ts_rewrite() {
        for alias in ["é", "日本", "x\u{1F600}y", "\u{212A}by", "bу", "ü by"] {
            for query in [
                format!("severity_id>=4 | stats count as \"{alias}\" by actor.user.name"),
                format!("severity_id>=4 | stats count as {alias} by actor.user.name"),
                format!("severity_id>=4 | stats count by {alias}"),
                format!("severity_id>=4 | chart count as {alias}"),
                format!("severity_id>=4 | top 5 {alias}"),
            ] {
                let _ = inject_internal_max_ts_into_dataset_query(&query);
            }
            for stage in [
                format!("stats count as {alias} by host"),
                format!("stats count as {alias}"),
            ] {
                let by = find_top_level_by_keyword(&stage);
                assert!(by.is_none_or(|i| stage.is_char_boundary(i)), "{stage}");
            }
        }
        assert_eq!(find_top_level_by_keyword("stats count as é by host"), Some(18));
        assert_eq!(find_top_level_by_keyword("stats count as 日本"), None);
    }

    #[test]
    fn page_normalization_keeps_the_declared_risk_subject() {
        let row = json!({
            "actor.user.name": "svc-build",
            "src_endpoint.ip": "203.0.113.9",
            "count": 12,
        });
        let rule = "class_uid=4001 | stats count by actor.user.name, src_endpoint.ip \
                    | risk score=40 entity=src_endpoint.ip | table actor.user.name, src_endpoint.ip, count";

        let mut events = vec![row.clone()];
        normalize_page_events(&mut events, Some(rule));
        assert_eq!(events[0]["_match_entity"], json!("203.0.113.9"));
        assert_eq!(events[0]["_match_entity_type"], json!("ip"));

        // Rule row not found: plain per-row heuristic (identity first).
        let mut events = vec![row];
        normalize_page_events(&mut events, None);
        assert_eq!(events[0]["_match_entity"], json!("svc-build"));
        assert!(events[0].get("_match_kind").is_some());
    }

    #[tokio::test]
    async fn nan_6223_fable_r1_dataset_agg_default_lookback_zero_ts_and_multibucket_grouped() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::models::{AlertMode, DetectionMode, RuleMode, Severity};
        use nanosiem_search::nano_ocsf::detections::{bucket_floor_ms, INTERNAL_MAX_TS_COL};
        use serde_json::json;
        use std::sync::Arc;

        // 1. Query rewriting injects max(event_time_ms) for stats, stats|table, and top.
        let rw_stats = inject_internal_max_ts_into_dataset_query(
            "severity_id>=4 | stats count as hits by actor.user.name",
        );
        assert!(rw_stats.contains(INTERNAL_MAX_TS_COL), "{rw_stats}");
        let rw_table = inject_internal_max_ts_into_dataset_query(
            "severity_id>=4 | stats count as hits by actor.user.name | table actor.user.name, hits",
        );
        assert!(
            rw_table.matches(INTERNAL_MAX_TS_COL).count() == 2,
            "table stage must also carry internal max ts column: {rw_table}"
        );
        let rw_top = inject_internal_max_ts_into_dataset_query("severity_id>=4 | top 5 actor.user.name");
        assert!(rw_top.contains(INTERNAL_MAX_TS_COL), "{rw_top}");

        // 2. End-to-end aggregated `dataset=deviations` with `lookback_minutes: None` (default 1m):
        //    Run 1 [T-60s..T] and 90s overlapping Run 2 [T-90s..T+60s] MUST emit byte-identical
        //    dedup_hash and strip `__nano_max_event_time_ms` from matched_rows!
        let dir = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let t_ms: i64 = 1_767_600_000_000 - (1_767_600_000_000 % 60_000);
        let t_dt = chrono::DateTime::<Utc>::from_timestamp_millis(t_ms).unwrap();
        let ev_b0_ms = t_ms - 40_000; // bucket B0 = [T - 60s .. T)
        let ev_b1_ms = t_ms + 15_000; // bucket B1 = [T .. T + 60s)
        let st_dev = deterministic_source_type_id("nano_behavior");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("dev_agg.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(ev_b0_ms, 2099, st_dev, 11),
                event_time_ms: ev_b0_ms,
                ingest_time_ms: ev_b0_ms + 50,
                class_uid: 2099,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_dev,
                source_type: "nano_behavior".to_string(),
                wire_bytes: 160,
                payload: json!({
                    "class_uid": 2099,
                    "severity_id": 4,
                    "time": ev_b0_ms,
                    "actor": { "user": { "name": "alice_dev_agg" } }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "dev_agg".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "dev_agg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());

        let mut rule = nanosiem_core::models::DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Dev Agg 1m None Lookback".to_string(),
            description: None,
            query: "severity_id>=4 | stats count as hits by actor.user.name | table actor.user.name, hits".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("* * * * *".to_string()),
            mode: RuleMode::Live,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: t_dt,
            updated_at: t_dt,
            last_run_at: Some(t_dt),
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: None, // Explicitly None -> MUST use default_lookback_minutes (1), NOT end - start!
            dataset: Some("deviations".to_string()),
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
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let r1 = evaluate_nano_dataset_rule_with_default_lookback(
            &nano,
            &rule,
            &rule.query,
            Some("deviations"),
            t_dt - Duration::minutes(1),
            t_dt,
            &ScopeSet::unrestricted(),
            "default",
            1,
        )
        .await
        .unwrap();
        let r2 = evaluate_nano_dataset_rule_with_default_lookback(
            &nano,
            &rule,
            &rule.query,
            Some("deviations"),
            t_dt - Duration::seconds(90),
            t_dt + Duration::minutes(1),
            &ScopeSet::unrestricted(),
            "default",
            1,
        )
        .await
        .unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r2.len(), 1);
        assert_eq!(
            r1[0].dedup_hash, r2[0].dedup_hash,
            "aggregated dataset=deviations with lookback_minutes=None must emit identical dedup_hash across 90s overlap"
        );
        assert_eq!(r1[0].window_bucket_start_ms, bucket_floor_ms(ev_b0_ms, 60_000));
        assert!(
            r1[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none(),
            "__nano_max_event_time_ms must be stripped from matched_rows"
        );

        // 3. `"time": 0` MUST NOT collapse to epoch 0; falls back cleanly to bucket_ms.
        rule.lookback_minutes = Some(1);
        let fallback_bkt = bucket_floor_ms(t_ms, 60_000);
        let zero_ts_alerts = build_non_risk_dataset_alerts_with_lookback(
            &rule,
            "severity_id>=4",
            vec![json!({
                "time": 0,
                "actor.user.name": "zero_ts_user"
            })],
            t_ms - 60_000,
            t_ms,
            fallback_bkt,
            60_000,
            "default",
            "high",
            1,
            false,
        );
        assert_eq!(zero_ts_alerts.len(), 1);
        assert_eq!(
            zero_ts_alerts[0].window_bucket_start_ms, fallback_bkt,
            "time=0 must fall back to bucket_ms, never collapse to epoch 0"
        );

        // 4. Multi-bucket `Grouped` isolation: 1 row in B0 + 1 row in B1 across an overlapping
        //    window MUST NOT merge into count=2 and falsely cross threshold=2!
        let cross_bucket_rows = vec![
            json!({ "event_time_ms": ev_b0_ms, "actor.user.name": "bob_overlap" }),
            json!({ "event_time_ms": ev_b1_ms, "actor.user.name": "bob_overlap" }),
        ];
        let thresh2_alerts = build_non_risk_dataset_alerts_with_lookback(
            &rule,
            "severity_id>=4",
            cross_bucket_rows.clone(),
            t_ms - 90_000,
            t_ms + 60_000,
            bucket_floor_ms(t_ms + 60_000, 60_000),
            60_000,
            "default",
            "high",
            2,
            false,
        );
        assert!(
            thresh2_alerts.is_empty(),
            "1 row in overlap bucket B0 + 1 row in current bucket B1 must NOT merge to cross threshold=2"
        );
        let thresh1_alerts = build_non_risk_dataset_alerts_with_lookback(
            &rule,
            "severity_id>=4",
            cross_bucket_rows,
            t_ms - 90_000,
            t_ms + 60_000,
            bucket_floor_ms(t_ms + 60_000, 60_000),
            60_000,
            "default",
            "high",
            1,
            false,
        );
        assert_eq!(thresh1_alerts.len(), 2, "distinct buckets B0 and B1 must stay isolated");
        assert!(thresh1_alerts.iter().all(|a| a.match_count == 1));
    }

    #[tokio::test]
    async fn nan_6223_fable_r2_p2_1_dataset_top_rare_null_empty_filter_and_showcount_false() {
        use chrono::{Duration, Utc};
        use nano_spool::storage::otel_store::{OtelSpanRecord, OtelStore};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, RuleMode, Severity};
        use nanosiem_search::nano_ocsf::detections::{bucket_floor_ms, INTERNAL_MAX_TS_COL};
        use nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane;
        use std::sync::Arc;

        // 1. Direct query rewrite check: non-empty filter + showcount=false + showperc=false.
        let rewritten = inject_internal_max_ts_into_dataset_query(
            "* | top 5 service_name showcount=false showperc=false",
        );
        assert!(
            rewritten.contains("isnotnull(service_name)"),
            "top rewrite must filter null/empty primary key: {rewritten}"
        );
        assert!(
            rewritten.contains(INTERNAL_TOP_COUNT_COL) && !rewritten.contains(" as count"),
            "showcount=false must route count through internal hidden column: {rewritten}"
        );
        assert!(
            !rewritten.contains("eval percent"),
            "showperc=false must omit percent calculation: {rewritten}"
        );

        // 2. End-to-end `dataset=spans` evaluation with empty/whitespace/valid service_name rows,
        //    `showcount=false`, `threshold=2`, and 30s overlap dedup!
        let dir = tempfile::tempdir().unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let t_ms = now_ms - (now_ms % 60_000);
        let t_dt = chrono::DateTime::from_timestamp_millis(t_ms).unwrap();
        let ev_b0_ms = t_ms - 12_000;
        let ev_b0_ns = ev_b0_ms * 1_000_000;

        let mk_span = |id: &str, svc: &str, offset_ms: i64| OtelSpanRecord {
            trace_id: format!("00112233445566778899aabbccdd{id}"),
            span_id: format!("112233445566{id}"),
            parent_span_id: String::new(),
            service_name: svc.to_string(),
            span_name: "GET /op".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: ev_b0_ns + offset_ms * 1_000_000,
            end_time_ns: ev_b0_ns + (offset_ms + 25) * 1_000_000,
            duration_ns: 25_000_000,
            status_code: "ERROR".to_string(),
            status_message: String::new(),
            http_method: Some("GET".to_string()),
            http_status_code: Some(500),
            http_route: Some("/op".to_string()),
            host_name: Some("node-1".to_string()),
            peer_ip: Some("10.0.0.1".to_string()),
            attributes: serde_json::Map::new(),
            resource_attributes: serde_json::Map::new(),
            events: Vec::new(),
            tenant_id: "default".to_string(),
        };

        let otel = OtelStore::open_under_data_dir(dir.path()).unwrap();
        otel.append_spans(vec![
            // Empty & whitespace primary keys — MUST be filtered out just like apply_top_rare_stage!
            mk_span("0001", "", 0),
            mk_span("0002", "", 10),
            mk_span("0003", "   ", 20),
            mk_span("0004", "   ", 30),
            // Real services: `checkout` (count=2, crosses threshold=2) & `auth` (count=1, below threshold=2).
            mk_span("0005", "checkout", 40),
            mk_span("0006", "checkout", 50),
            mk_span("0007", "auth", 60),
        ])
        .unwrap();
        drop(otel);

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(dir.path()).unwrap());
        let rule = nanosiem_core::models::DetectionRule {
            id: uuid::Uuid::now_v7(),
            name: "Spans Top Showcount False".to_string(),
            description: None,
            query: "* | top 5 service_name showcount=false".to_string(),
            severity: Severity::High,
            mitre_tactics: Vec::new(),
            mitre_techniques: Vec::new(),
            schedule_cron: Some("* * * * *".to_string()),
            mode: RuleMode::Live,
            narrative: None,
            reference_url: None,
            author: None,
            tags: Vec::new(),
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(Vec::new()),
            created_at: t_dt,
            updated_at: t_dt,
            last_run_at: Some(t_dt),
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(1),
            dataset: Some("spans".to_string()),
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
            kind: "standard".to_string(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        };

        let r1 = evaluate_nano_dataset_rule_with_threshold_and_lane(
            &nano,
            &rule,
            &rule.query,
            Some("spans"),
            t_dt - Duration::minutes(1),
            t_dt,
            &ScopeSet::unrestricted(),
            "default",
            2,
            1,
            SearchLane::Priority0,
        )
        .await
        .unwrap();
        let r2 = evaluate_nano_dataset_rule_with_threshold_and_lane(
            &nano,
            &rule,
            &rule.query,
            Some("spans"),
            t_dt - Duration::seconds(30),
            t_dt + Duration::minutes(1),
            &ScopeSet::unrestricted(),
            "default",
            2,
            1,
            SearchLane::Priority0,
        )
        .await
        .unwrap();

        // Only `checkout` (count=2) survives: empty/whitespace spans filtered out AND `auth` (1) < threshold 2!
        assert_eq!(r1.len(), 1, "only non-empty checkout>=2 must alert: {r1:?}");
        assert_eq!(r2.len(), 1);
        assert_eq!(r1[0].entity_key, "service_name=checkout");
        assert_eq!(r1[0].match_count, 2);
        assert_eq!(r1[0].window_bucket_start_ms, bucket_floor_ms(ev_b0_ms, 60_000));
        assert_eq!(
            r1[0].dedup_hash, r2[0].dedup_hash,
            "rewritten spans top rule must deduplicate identically across 30s overlap"
        );
        let matched = &r1[0].matched_rows[0];
        assert!(
            matched.get("count").is_none(),
            "showcount=false must NOT emit `count` in matched_rows: {matched}"
        );
        assert!(
            matched.get(INTERNAL_TOP_COUNT_COL).is_none(),
            "internal hidden count column must be stripped from matched_rows: {matched}"
        );
        assert!(
            matched.get(INTERNAL_MAX_TS_COL).is_none(),
            "internal max_ts column must be stripped from matched_rows: {matched}"
        );
        assert!(
            matched.get("percent").is_some(),
            "default showperc=true must still emit `percent`: {matched}"
        );
    }
}
