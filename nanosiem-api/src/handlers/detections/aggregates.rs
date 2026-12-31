// SPDX-License-Identifier: AGPL-3.0-or-later

//! Home-page aggregate endpoints (NAN-370).
//!
//! Small, bounded aggregate queries over existing detection + tuning tables. No
//! schema changes; all aggregates run over `detection_rules`,
//! `detection_daily_stats`, and `tuning_notifications`.

use axum::{
    extract::{Query, State},
    Extension, Json,
};
use nanosiem_core::auth::permissions;
use nanosiem_rules::detection::match_scope::MatchScope;
use sqlx::PgPool;
use uuid::Uuid;

use super::stats::effective_match_scope;
use super::types::*;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

// Thresholds — tuned once we have real usage; kept as consts so a future knob/setting
// can replace them without chasing magic numbers.
const NOISY_WEEKLY_THRESHOLD: i64 = 500;
const TREND_UP_RATIO: f64 = 1.2;
const TREND_DOWN_RATIO: f64 = 0.8;
const DEFAULT_NOISY_LIMIT: i32 = 5;
const MAX_NOISY_LIMIT: i32 = 20;

// Fleet-health thresholds (NAN-612). Held as consts so a future settings UI can
// replace them without chasing magic numbers.
//
// `SLOW_DURATION_MS`: a rule whose most-recent recorded execution time is at
// or above this value is classified Slow. 5s comfortably exceeds the typical
// few-hundred ms a small ClickHouse aggregate takes; rules pushing past it
// are usually ones with no PREWHERE filter or a broad time window.
//
// `STUCK_THRESHOLD_SECS`: how far past `next_run_at` a rule must fall before
// we count it as Errors. Default scheduler poll is 30s and execution timeout
// is 60s, so 300s (5 min) means a rule has missed at least ~3 expected
// poll cycles — consistent with a stuck claim or repeated timeouts.
//
// `RECENT_METRICS_WINDOW_HOURS`: how far back to look in
// `detection_rule_metrics` for the most-recent execution time per rule. 24h
// matches the rest of the rules-overview cells (24h alerts, 24h velocity).
const SLOW_DURATION_MS: i64 = 5_000;
const STUCK_THRESHOLD_SECS: i64 = 300;
const RECENT_METRICS_WINDOW_HOURS: i32 = 24;

/// Detection health summary for the Home page "Detection health" pulse card.
///
/// Three aggregate counts over existing tables:
/// - `needs_tuning`: unread `tuning_notifications` rows (`read_at IS NULL`); for a
///   tenant-scoped caller, its own rules' tuning proposals with an unread notice.
///   Absent when the caller is denied a source
/// - `noisy_count`: Live/Alerting, non-archived rules whose 7-day `match_count` sum
///   exceeds [`NOISY_WEEKLY_THRESHOLD`] (NAN-5772: a deleted rule drops out at once)
/// - `silent_count`: rules in Live/Alerting mode with no matches in the last 7 days
#[utoipa::path(
    get,
    path = "/api/rules/health-summary",
    tag = "detections",
    responses(
        (status = 200, description = "Detection engine health summary", body = DetectionHealthSummary),
        (status = 403, description = "Missing permission: detections:view", body = crate::error::ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_detection_health_summary(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<DetectionHealthSummary>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;
    let source_limit = source_limit(&auth);

    // These notifications carry no sources, so a caller denied one gets no count.
    #[cfg(feature = "enterprise")]
    let needs_tuning: Option<i64> = if source_limit.is_some() {
        None
    } else if visible.is_none() {
        sqlx::query_scalar(
            r#"SELECT COUNT(*)::bigint FROM tuning_notifications WHERE read_at IS NULL"#,
        )
        .fetch_one(&state.pool)
        .await
        .map(Some)?
    } else {
        own_rules_needing_tuning(&state.pool, visible.as_deref()).await.map(Some)?
    };
    #[cfg(not(feature = "enterprise"))]
    let needs_tuning: Option<i64> = Some(0);

    let (noisy_count, silent_count) =
        noisy_and_silent_counts(&state.pool, visible.as_deref(), source_limit.as_ref()).await?;

    // NAN-5424: failing rules — the same predicate the fleet-health errors
    // bucket, `/health/detailed` and SIEM Health use.
    let failing_count: i64 = nanosiem_core::detection::health::count_failing_rules(
        &state.pool,
        visible.as_deref(),
    )
    .await?;

    Ok(Json(DetectionHealthSummary {
        needs_tuning,
        noisy_count,
        silent_count,
        failing_count,
    }))
}

/// NAN-6308: how many tuning proposals for `rules` still have an unread notice.
/// Each notice goes to several people, so count proposals.
#[cfg(feature = "enterprise")]
async fn own_rules_needing_tuning(
    pool: &PgPool,
    rules: Option<&[Uuid]>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM tuning_proposals p WHERE p.rule_id = ANY($1) AND EXISTS ( \
             SELECT 1 FROM notifications n \
              WHERE n.link = '/rules/tuning/' || p.id::text AND n.read_at IS NULL \
                AND n.notification_type LIKE 'tuning\\_%')",
    )
    .bind(rules)
    .fetch_one(pool)
    .await
}

/// Top-N noisiest detection rules, ranked by 7-day match count.
///
/// Computed in a single query with three CTEs so trend is consistent with the
/// totals returned. The `fp_rate` field is currently `alert_count / match_count`
/// as a stand-in for a real analyst-feedback-driven FP metric; the frontend
/// treats it as informational, not ranking.
#[utoipa::path(
    get,
    path = "/api/rules/noisy",
    tag = "detections",
    params(NoisyRulesQuery),
    responses(
        (status = 200, description = "Top noisy rules", body = NoisyRulesResponse),
        (status = 403, description = "Missing permission: detections:view", body = crate::error::ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_noisy_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<NoisyRulesQuery>,
) -> Result<Json<NoisyRulesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let limit = params
        .limit
        .unwrap_or(DEFAULT_NOISY_LIMIT)
        .clamp(1, MAX_NOISY_LIMIT);

    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;
    let rows =
        noisy_rows(&state.pool, limit, visible.as_deref(), source_limit(&auth).as_ref()).await?;

    let rules = rows
        .into_iter()
        .map(|(id, name, matches, alerts, cur_24h, prior_24h)| {
            let fp_rate = if matches > 0 {
                (alerts as f64) / (matches as f64)
            } else {
                0.0
            };
            let trend = classify_trend(cur_24h.unwrap_or(0), prior_24h.unwrap_or(0));
            NoisyRule {
                rule_id: nanosiem_core::typeid::encode("rule", &id),
                rule_name: name,
                match_count: matches,
                alert_count: alerts,
                fp_rate,
                trend,
            }
        })
        .collect();

    Ok(Json(NoisyRulesResponse { rules }))
}

/// Fleet-health rollup for the `/rules` overview strip "Fleet health" cell.
///
/// Operates over the **schedulable** fleet only — Live/Alerting, scheduled
/// detection_mode, with a `schedule_cron`. Real-time materialized-view rules
/// are excluded because they do not flow through the scheduler claim/release
/// path that produces these signals.
///
/// Buckets:
/// - `errors`: `next_run_at` more than `STUCK_THRESHOLD_SECS` past due (the
///   scheduler can't advance the rule — node crashed mid-claim), or the
///   rule's executions are currently failing (NAN-5424: the scheduler keeps
///   retrying, then records coverage gaps). A failing rule is never counted
///   healthy or slow.
/// - `slow`: not stuck, and the most-recent `detection_rule_metrics` row in
///   the last `RECENT_METRICS_WINDOW_HOURS` reports `execution_time_ms >=
///   SLOW_DURATION_MS`.
/// - `healthy`: not stuck, has run at least once (`last_run_at IS NOT NULL`),
///   and either has no recent metrics row (treated as fast — metrics collector
///   only populates after the rule is actively producing alerts) or the most
///   recent row is fast.
///
/// Note on accuracy: `detection_rule_metrics.execution_time_ms` is recorded
/// per metrics-collection pass by `tuning::metrics::collect_all_metrics`,
/// which only runs for rules with alerting activity. Rules that ran but never
/// matched will appear as Healthy regardless of duration. This is acceptable
/// for the at-a-glance card; true per-run duration tracking is a punted
/// follow-up requiring `detection_rules.last_run_duration_ms`.
#[utoipa::path(
    get,
    path = "/api/rules/fleet-health",
    tag = "detections",
    responses(
        (status = 200, description = "Fleet health rollup over the schedulable rule fleet", body = FleetHealthSummary),
        (status = 403, description = "Missing permission: detections:view", body = crate::error::ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_fleet_health(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<FleetHealthSummary>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;

    // Single round-trip. The CTE pulls the latest in-window metrics row per
    // rule (DISTINCT ON), then a CASE expression buckets each rule. Rules
    // without `last_run_at` (haven't run their first cycle yet) are counted in
    // `total` but no bucket — the frontend shows the remainder implicitly.
    let row: (i64, i64, i64, i64) = sqlx::query_as(
        r#"
        WITH fleet AS (
            SELECT id, last_run_at, next_run_at,
                   (consecutive_failures > 0 OR catchup_size_failures > 0 OR crash_streak > 0) AS failing
            FROM detection_rules
            WHERE archived = false
              AND mode IN ('live', 'alerting')
              AND detection_mode = 'scheduled'
              AND schedule_cron IS NOT NULL
              AND ($4::uuid[] IS NULL OR id = ANY($4))
        ),
        latest_metrics AS (
            SELECT DISTINCT ON (rule_id)
                rule_id, execution_time_ms
            FROM detection_rule_metrics
            WHERE timestamp >= NOW() - make_interval(hours => $3)
            ORDER BY rule_id, timestamp DESC
        )
        SELECT
            COUNT(*)::bigint AS total,
            COUNT(*) FILTER (
                WHERE f.last_run_at IS NOT NULL
                  AND NOT f.failing
                  AND (f.next_run_at IS NULL OR f.next_run_at >= NOW() - make_interval(secs => $1))
                  AND COALESCE(m.execution_time_ms, 0) < $2
            )::bigint AS healthy,
            COUNT(*) FILTER (
                WHERE f.last_run_at IS NOT NULL
                  AND NOT f.failing
                  AND (f.next_run_at IS NULL OR f.next_run_at >= NOW() - make_interval(secs => $1))
                  AND m.execution_time_ms >= $2
            )::bigint AS slow,
            COUNT(*) FILTER (
                WHERE f.failing
                   OR (f.next_run_at IS NOT NULL
                       AND f.next_run_at < NOW() - make_interval(secs => $1))
            )::bigint AS errors
        FROM fleet f
        LEFT JOIN latest_metrics m ON m.rule_id = f.id
        "#,
    )
    // NAN-616: bind as integers, not f64. PostgreSQL's `make_interval` is
    // overloaded only on integer parameters — passing double precision yields
    // `function make_interval(hours => double precision) does not exist` and
    // 500s the whole endpoint. The constants are already i64/i32.
    .bind(STUCK_THRESHOLD_SECS)
    .bind(SLOW_DURATION_MS)
    .bind(RECENT_METRICS_WINDOW_HOURS)
    .bind(&visible)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(FleetHealthSummary {
        total: row.0,
        healthy: row.1,
        slow: row.2,
        errors: row.3,
    }))
}

/// Detection scheduling lag (NAN-3064) over the schedulable fleet: rules
/// behind schedule, max / p95 lag (`now - next_run_at` once due), and
/// `degraded` when any rule lags more than twice its own interval.
#[utoipa::path(
    get,
    path = "/api/rules/scheduling-lag",
    tag = "detections",
    responses(
        (status = 200, description = "Detection scheduling lag", body = nanosiem_rules::detection::schedule_lag::ScheduleLagSummary),
        (status = 403, description = "Missing permission: detections:view", body = crate::error::ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_scheduling_lag(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<nanosiem_rules::detection::schedule_lag::ScheduleLagSummary>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;
    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;
    Ok(Json(
        nanosiem_rules::detection::schedule_lag::read_dedicated_schedule_lag(
            &state.pool,
            visible.as_deref(),
        )
        .await?,
    ))
}

/// Rule id, name, 7-day matches, 7-day alerts, and matches in the current and
/// prior day.
type NoisyRow = (Uuid, String, i64, i64, Option<i64>, Option<i64>);

/// The caller's per-source limit, when it really is denied a source (f013).
///
/// `effective_match_scope` also denies `audit` to everyone without
/// `audit:view`. That default alone must not count here: it would move every
/// ordinary analyst off the rollup and onto different numbers.
fn source_limit(auth: &AuthContext) -> Option<MatchScope> {
    auth.denied_sources.is_restricted().then(|| effective_match_scope(auth))
}

/// (noisy, silent) rule counts. Silent = a rule that is *supposed* to be running
/// (Live or Alerting mode) but hasn't produced any matches in the last 7 days;
/// a rule that never matched counts too.
async fn noisy_and_silent_counts(
    pool: &PgPool,
    visible: Option<&[Uuid]>,
    source_limit: Option<&MatchScope>,
) -> Result<(i64, i64), ApiError> {
    if let Some(scope) = source_limit {
        let rules = source_scoped_firings(pool, visible, scope).await?;
        let noisy = rules.iter().filter(|r| r.matches_7d > NOISY_WEEKLY_THRESHOLD).count();
        let silent = rules.iter().filter(|r| !r.matched_in_7_days).count();
        return Ok((noisy as i64, silent as i64));
    }
    // NAN-5772: only rules that still exist (not archived) and are running.
    let noisy = nanosiem_core::detection::health::count_noisy_rules(
        pool,
        NOISY_WEEKLY_THRESHOLD,
        visible,
    )
    .await?;
    let silent = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::bigint FROM detection_rules
        WHERE mode IN ('live', 'alerting') AND archived = FALSE
          AND ($1::uuid[] IS NULL OR id = ANY($1))
          AND (last_match_at IS NULL OR last_match_at < NOW() - INTERVAL '7 days')
        "#,
    )
    .bind(visible)
    .fetch_one(pool)
    .await?;
    Ok((noisy, silent))
}

async fn noisy_rows(
    pool: &PgPool,
    limit: i32,
    visible: Option<&[Uuid]>,
    source_limit: Option<&MatchScope>,
) -> Result<Vec<NoisyRow>, ApiError> {
    if let Some(scope) = source_limit {
        let mut rules = source_scoped_firings(pool, visible, scope).await?;
        rules.retain(|r| r.matches_7d > 0);
        rules.sort_by(|a, b| b.matches_7d.cmp(&a.matches_7d).then_with(|| a.id.cmp(&b.id)));
        rules.truncate(limit as usize);
        return Ok(rules
            .into_iter()
            .map(|r| {
                (r.id, r.name, r.matches_7d, r.alerts_7d, Some(r.matches_24h), Some(r.matches_prior_24h))
            })
            .collect());
    }
    Ok(sqlx::query_as(
        r#"
        WITH last_7d AS (
            SELECT rule_id,
                   SUM(match_count)::bigint AS total_matches,
                   SUM(alert_count)::bigint AS total_alerts
            FROM detection_daily_stats
            WHERE date >= CURRENT_DATE - 7
            GROUP BY rule_id
        ),
        current_24h AS (
            SELECT rule_id, SUM(match_count)::bigint AS cur_count
            FROM detection_daily_stats
            WHERE date >= CURRENT_DATE - 1
            GROUP BY rule_id
        ),
        prior_24h AS (
            SELECT rule_id, SUM(match_count)::bigint AS prior_count
            FROM detection_daily_stats
            WHERE date >= CURRENT_DATE - 2 AND date < CURRENT_DATE - 1
            GROUP BY rule_id
        )
        SELECT
            dr.id,
            dr.name,
            l.total_matches,
            l.total_alerts,
            c.cur_count,
            p.prior_count
        FROM detection_rules dr
        INNER JOIN last_7d l ON dr.id = l.rule_id
        LEFT JOIN current_24h c ON dr.id = c.rule_id
        LEFT JOIN prior_24h p ON dr.id = p.rule_id
        WHERE dr.mode IN ('live', 'alerting') AND dr.archived = FALSE
          AND l.total_matches > 0
          AND ($2::uuid[] IS NULL OR dr.id = ANY($2))
        ORDER BY l.total_matches DESC
        LIMIT $1
        "#,
    )
    .bind(limit as i64)
    .bind(visible)
    .fetch_all(pool)
    .await?)
}

/// One running rule's firings over the sources the caller may read.
#[derive(Debug, sqlx::FromRow)]
struct ScopedFirings {
    id: Uuid,
    name: String,
    matches_7d: i64,
    alerts_7d: i64,
    matches_24h: i64,
    matches_prior_24h: i64,
    matched_in_7_days: bool,
}

/// f013: `detection_daily_stats` and `detection_rules.last_match_at` have no
/// source dimension, so for a caller denied a source the same figures come from
/// the source-stamped rows: matched EVENTS (not rows), over the same days.
async fn source_scoped_firings(
    pool: &PgPool,
    visible: Option<&[Uuid]>,
    scope: &MatchScope,
) -> Result<Vec<ScopedFirings>, ApiError> {
    let pred = MatchScope::sql_predicate("source_types", 2);
    // Assembled only from literals; every value is bound.
    let sql = format!(
        r#"
        WITH matches AS (
            SELECT rule_id,
                   SUM(events) FILTER (WHERE day >= (NOW() AT TIME ZONE 'UTC')::date - 7) AS week,
                   SUM(events) FILTER (WHERE day >= (NOW() AT TIME ZONE 'UTC')::date - 1) AS cur,
                   SUM(events) FILTER (WHERE day = (NOW() AT TIME ZONE 'UTC')::date - 2) AS prior,
                   MAX(detected_at) >= NOW() - INTERVAL '7 days' AS recent
            FROM (
                SELECT rule_id, detected_at, event_count::bigint AS events,
                       (detected_at AT TIME ZONE 'UTC')::date AS day
                FROM detection_matches
                WHERE detected_at >= NOW() - INTERVAL '9 days' {pred}
            ) m
            GROUP BY rule_id
        ),
        alerted AS (
            SELECT rule_id, COUNT(*) AS week
            FROM alerts
            WHERE rule_id IS NOT NULL
              AND created_at >= NOW() - INTERVAL '9 days'
              AND (created_at AT TIME ZONE 'UTC')::date >= (NOW() AT TIME ZONE 'UTC')::date - 7 {pred}
            GROUP BY rule_id
        )
        SELECT r.id, r.name,
               COALESCE(m.week, 0)::bigint AS matches_7d,
               COALESCE(a.week, 0)::bigint AS alerts_7d,
               COALESCE(m.cur, 0)::bigint AS matches_24h,
               COALESCE(m.prior, 0)::bigint AS matches_prior_24h,
               COALESCE(m.recent, FALSE) AS matched_in_7_days
        FROM detection_rules r
        LEFT JOIN matches m ON m.rule_id = r.id
        LEFT JOIN alerted a ON a.rule_id = r.id
        WHERE r.mode IN ('live', 'alerting') AND r.archived = FALSE
          AND ($1::uuid[] IS NULL OR r.id = ANY($1))
        "#
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(visible)
        .bind(scope.deny_bind_values())
        .fetch_all(pool)
        .await?)
}

fn classify_trend(current: i64, prior: i64) -> String {
    // If there's no prior data, growing from zero is "up" by definition.
    if prior == 0 {
        return if current > 0 { "up" } else { "flat" }.to_string();
    }
    let ratio = current as f64 / prior as f64;
    if ratio >= TREND_UP_RATIO {
        "up".to_string()
    } else if ratio <= TREND_DOWN_RATIO {
        "down".to_string()
    } else {
        "flat".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::test_callers::caller;

    /// f013: without a really denied source, a caller with and without
    /// `audit:view` reads the rollup. A denied source gives the same units and
    /// days from the source-stamped rows.
    #[tokio::test]
    #[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
    async fn only_a_denied_source_changes_the_rule_figures() {
        let pool = nanosiem_test_db::require_pg_pool(4).await;
        nanosiem_core::db::run_postgres_migrations(&pool).await.unwrap();

        let rule = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO detection_rules (id, name, query, severity, mode, last_match_at) \
             VALUES ($1, $2, 'error', 'high', 'alerting', NOW())",
        )
        .bind(rule)
        .bind(format!("figures-{rule}"))
        .execute(&pool)
        .await
        .unwrap();
        // One firing of 600 events over `okta`, and one of 40 over `dns`.
        for (source, events) in [("okta", 600), ("dns", 40)] {
            sqlx::query(
                "INSERT INTO detection_matches \
                 (rule_id, rule_name, severity, matched_events, event_count, event_hash, source_types) \
                 VALUES ($1, 'r', 'high', '[]', $2, $3, ARRAY[$3])",
            )
            .bind(rule)
            .bind(events)
            .bind(source)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO detection_daily_stats (rule_id, date, match_count, alert_count) \
             VALUES ($1, (NOW() AT TIME ZONE 'UTC')::date, 640, 0)",
        )
        .bind(rule)
        .execute(&pool)
        .await
        .unwrap();

        let view = [permissions::DETECTIONS_VIEW];
        let audit = [permissions::DETECTIONS_VIEW, permissions::AUDIT_VIEW];
        let only = [rule];
        let figures = async |auth: &AuthContext| {
            let limit = source_limit(auth);
            let counts =
                noisy_and_silent_counts(&pool, Some(&only), limit.as_ref()).await.unwrap();
            let rows = noisy_rows(&pool, 5, Some(&only), limit.as_ref()).await.unwrap();
            (counts, rows.first().map(|r| (r.2, r.4)))
        };

        let admin = figures(&caller(&[], &audit, &[])).await;
        assert_eq!(admin, ((1, 0), Some((640, Some(640)))));
        assert_eq!(figures(&caller(&[], &view, &[])).await, admin, "an ordinary analyst");
        assert_eq!(figures(&caller(&[], &view, &["unused"])).await, admin, "same units when scoped");
        assert_eq!(figures(&caller(&[], &view, &["okta"])).await, ((0, 0), Some((40, Some(40)))));
        assert_eq!(figures(&caller(&[], &view, &["okta", "dns"])).await, ((0, 1), None));

        sqlx::query("DELETE FROM detection_rules WHERE id = $1").bind(rule).execute(&pool).await.unwrap();
    }

    /// Review round 2, P2 10: a tenant caller's count covers its own rules, and a
    /// proposal announced to several people counts once.
    #[cfg(feature = "enterprise")]
    #[tokio::test]
    #[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
    async fn needs_tuning_counts_the_callers_own_proposals() {
        let pool = nanosiem_test_db::require_pg_pool(4).await;
        nanosiem_core::db::run_postgres_migrations(&pool).await.unwrap();
        let mut rules = Vec::new();
        for unread in [true, true, false] {
            let (rule, proposal) = (Uuid::now_v7(), Uuid::now_v7());
            sqlx::query(
                "INSERT INTO detection_rules (id, name, query, severity, mode) \
                 VALUES ($1, $2, 'error', 'low', 'staging')",
            )
            .bind(rule)
            .bind(format!("needs-tuning-{rule}"))
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO tuning_proposals \
                 (id, rule_id, original_query, proposed_query, rationale, confidence_score) \
                 VALUES ($1, $2, 'error', 'error', 't', 0.9)",
            )
            .bind(proposal)
            .bind(rule)
            .execute(&pool)
            .await
            .unwrap();
            for _ in 0..2 {
                let reader = Uuid::now_v7();
                sqlx::query("INSERT INTO users (id, email, name, status) VALUES ($1, $2, 't', 'active')")
                    .bind(reader)
                    .bind(format!("{reader}@example.invalid"))
                    .execute(&pool)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO notifications (user_id, notification_type, title, link, read_at) \
                     VALUES ($1, 'tuning_triggered', 't', $2, CASE WHEN $3 THEN NULL ELSE NOW() END)",
                )
                .bind(reader)
                .bind(format!("/rules/tuning/{proposal}"))
                .bind(unread)
                .execute(&pool)
                .await
                .unwrap();
            }
            rules.push(rule);
        }
        let count = async |own: &[Uuid]| own_rules_needing_tuning(&pool, Some(own)).await.unwrap();
        assert_eq!(count(&rules[..1]).await, 1);
        assert_eq!(count(&rules).await, 2, "a read notice does not count");
        assert_eq!(count(&[]).await, 0);
    }

    #[test]
    fn trend_flat_when_prior_zero_and_no_current() {
        assert_eq!(classify_trend(0, 0), "flat");
    }

    #[test]
    fn trend_up_when_growing_from_zero() {
        assert_eq!(classify_trend(5, 0), "up");
    }

    #[test]
    fn trend_up_over_120_percent() {
        // 150 vs 100 = 1.5x → up
        assert_eq!(classify_trend(150, 100), "up");
    }

    #[test]
    fn trend_down_under_80_percent() {
        // 70 vs 100 = 0.7x → down
        assert_eq!(classify_trend(70, 100), "down");
    }

    #[test]
    fn trend_flat_within_band() {
        // 100 vs 100 = 1.0x → flat
        assert_eq!(classify_trend(100, 100), "flat");
        // 110 vs 100 = 1.1x → flat (below 1.2 threshold)
        assert_eq!(classify_trend(110, 100), "flat");
        // 90 vs 100 = 0.9x → flat (above 0.8 threshold)
        assert_eq!(classify_trend(90, 100), "flat");
    }
}
