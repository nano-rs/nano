// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 — the alerts list and the SOAR stream return exactly the rows, in
//! exactly the order, of the reference queries below, for unrestricted and
//! source-restricted viewers. The reference is the SQL shipped in v2.7.4
//! (newest completed verdict per alert through `DISTINCT ON`), frozen here so
//! a faster query has something fixed to agree with.
//!
//! `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-core --lib -- alerts_nan6182 --ignored`

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use nanosiem_test_db::PgSchema;
use sqlx::PgPool;
use uuid::Uuid;

use super::*;

const TRIAGE_REFERENCE: &str = "
    LEFT JOIN (
        SELECT DISTINCT ON (alert_id) alert_id, verdict_type, confidence, verdict
        FROM alert_triage_results
        WHERE status = 'completed'
        ORDER BY alert_id, created_at DESC
    ) t ON t.alert_id = a.id";

const COLUMNS: &str = "
    a.*, r.name as rule_name, r.query as rule_query,
    COALESCE(a.matched_event_count, jsonb_array_length(a.matched_events)) as matched_event_count,
    t.verdict_type as triage_verdict, t.confidence as triage_confidence, t.verdict as triage_verdict_details";

async fn reference_list(
    pool: &PgPool,
    f: &AlertListFilter<'_>,
    limit: i64,
    offset: i64,
    deny: &BTreeSet<String>,
) -> Vec<Alert> {
    let (scope_sql, scope_bind) = scope_clause(deny, "a.source_types", 12);
    let (q_pattern, q_id) = search_terms(f.q);
    let sql = format!(
        r#"SELECT {COLUMNS}
        FROM alerts a
        LEFT JOIN detection_rules r ON a.rule_id = r.id
        {TRIAGE_REFERENCE}
        WHERE ($1::text IS NULL OR a.status = $1)
          AND ($2::text IS NULL OR a.severity = $2)
          AND ($5::uuid IS NULL OR a.rule_id = $5)
          AND (a.rule_id IS NULL OR NOT (a.rule_id = ANY($7::uuid[])))
          AND ($8::timestamptz IS NULL OR a.created_at >= $8)
          AND ($9::timestamptz IS NULL OR a.created_at < $9)
          AND ($10::text IS NULL
               OR r.name ILIKE $10 ESCAPE '\'
               OR a.source_id ILIKE $10 ESCAPE '\'
               OR a.matched_events::text ILIKE $10 ESCAPE '\'
               OR a.id = $11::uuid)
          AND (($6::text[] IS NULL AND a.kind <> 'hunt_finding') OR a.kind = ANY($6)){scope_sql}
        ORDER BY {}
        LIMIT $3 OFFSET $4"#,
        f.sort.order_by_sql()
    );
    let mut query = sqlx::query_as::<_, Alert>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(f.status.map(|s| format!("{s:?}").to_lowercase()))
        .bind(f.severity.map(|s| format!("{s:?}").to_lowercase()))
        .bind(limit)
        .bind(offset)
        .bind(f.rule_id)
        .bind(normalize_kinds(f.kinds))
        .bind(f.exclude_rule_ids)
        .bind(f.created_after)
        .bind(f.created_before)
        .bind(q_pattern)
        .bind(q_id);
    if let Some(denied) = &scope_bind {
        query = query.bind(denied);
    }
    query.fetch_all(pool).await.unwrap()
}

async fn reference_stream(
    pool: &PgPool,
    after: (DateTime<Utc>, Uuid),
    limit: i64,
    deny: &BTreeSet<String>,
    include_hunt_findings: bool,
    exclude: &[Uuid],
) -> Vec<Alert> {
    let (scope_sql, scope_bind) = scope_clause(deny, "a.source_types", 6);
    let kind_sql = if include_hunt_findings { "" } else { " AND a.kind <> 'hunt_finding'" };
    let sql = format!(
        "SELECT {COLUMNS}
        FROM alerts a
        LEFT JOIN detection_rules r ON a.rule_id = r.id
        {TRIAGE_REFERENCE}
        WHERE ((a.created_at > $1) OR (a.created_at = $1 AND a.id > $2))
          AND a.created_at <= $4
          AND (a.rule_id IS NULL OR NOT (a.rule_id = ANY($5::uuid[]))){kind_sql}{scope_sql}
        ORDER BY a.created_at ASC, a.id ASC
        LIMIT $3"
    );
    let mut query = sqlx::query_as::<_, Alert>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(after.0)
        .bind(after.1)
        .bind(limit)
        .bind(apply_safety_lag(Utc::now(), stream_safety_lag_secs()))
        .bind(exclude);
    if let Some(denied) = &scope_bind {
        query = query.bind(denied);
    }
    query.fetch_all(pool).await.unwrap()
}

/// Every field the API can serialize, so a dropped or reordered column shows.
fn wire(alerts: &[Alert]) -> Vec<serde_json::Value> {
    alerts.iter().map(|a| serde_json::to_value(a).unwrap()).collect()
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|s| s.to_string()).collect()
}

fn viewers() -> Vec<BTreeSet<String>> {
    vec![
        set(&[]),
        // What every caller without `audit:view` carries.
        set(&["audit"]),
        set(&["okta"]),
        set(&["windows", "audit"]),
        set(&["windows", "okta", "aws", "audit"]),
    ]
}

/// `n` alerts over three rules. Runs of three share one `created_at`, so the
/// `id` tiebreak matters. Verdicts cover: none, one, several completed, a
/// newer unfinished one, and only unfinished ones.
async fn seed(schema: &PgSchema, n: i32) -> [Uuid; 3] {
    schema.clone_public_tables(&["alerts", "alert_triage_results", "detection_rules"]).await;
    let rules = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for (i, id) in rules.iter().enumerate() {
        sqlx::query(
            "INSERT INTO detection_rules (id, name, description, query, severity, mode)
             VALUES ($1, $2, 'd', 'class_uid=3002 | stats count by user.name', 'high', 'alerting')",
        )
        .bind(id)
        .bind(format!("nan6182_rule_{i}"))
        .execute(&schema.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO alerts (id, rule_id, severity, status, matched_events, created_at, event_hash,
                             matched_event_count, kind, source_id, source_types)
         SELECT md5('a' || g)::uuid,
                CASE WHEN g % 7 IN (5, 6) THEN NULL ELSE ($1::uuid[])[1 + g % 3] END,
                (ARRAY['critical','high','medium','low','informational'])[1 + g % 5],
                (ARRAY['new','acknowledged','closed'])[1 + (g / 5) % 3],
                jsonb_build_array(jsonb_build_object('user.name', 'user-' || g, 'message', '100%_done ' || g % 11)),
                date_trunc('second', now()) - interval '1 hour' - (g / 3) * interval '1 minute',
                md5('h' || g),
                CASE WHEN g % 4 = 0 THEN NULL ELSE g END,
                CASE g % 7 WHEN 5 THEN 'metric_monitor' WHEN 6 THEN 'hunt_finding' ELSE 'detection' END,
                'src-' || g,
                CASE g % 6 WHEN 0 THEN '{}'::text[] WHEN 1 THEN ARRAY['okta'] WHEN 2 THEN ARRAY['windows','okta']
                           WHEN 3 THEN ARRAY['audit'] WHEN 4 THEN ARRAY['__nano:unresolved_source__'] ELSE ARRAY['aws'] END
           FROM generate_series(1, $2) g",
    )
    .bind(rules.to_vec())
    .bind(n)
    .execute(&schema.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO alert_triage_results (alert_id, session_id, started_at, status, verdict, verdict_type, confidence, created_at)
         SELECT md5('a' || g)::uuid, 's' || g || '-' || v, now(),
                CASE WHEN g % 5 = 4 OR (g % 5 = 3 AND v = 2) THEN (ARRAY['running','failed'])[1 + g % 2] ELSE 'completed' END,
                jsonb_build_object('summary', 'verdict ' || v), (ARRAY['benign','true_positive','suspicious'])[1 + (g + v) % 3],
                0.1 * v, now() - interval '1 day' + v * interval '1 minute'
           FROM generate_series(1, $1) g, generate_series(1, 3) v
          WHERE (g % 5 = 1 AND v = 1) OR g % 5 = 2 OR (g % 5 = 3 AND v <= 2) OR g % 5 = 4",
    )
    .bind(n)
    .execute(&schema.pool)
    .await
    .unwrap();
    sqlx::raw_sql("ANALYZE alerts; ANALYZE alert_triage_results; ANALYZE detection_rules")
        .execute(&schema.pool)
        .await
        .unwrap();
    rules
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn alerts_list_matches_the_reference_for_every_filter_and_viewer() {
    let schema = PgSchema::create("nan6182_list", 2).await.unwrap();
    let rules = seed(&schema, 420).await;
    let repo = AlertRepository::new(schema.pool.clone());

    let detection = vec!["detection".to_string()];
    let mixed = vec!["hunt_finding".to_string(), "metric_monitor".to_string()];
    let excluded = [rules[0]];
    let (from, to) = (Utc::now() - Duration::minutes(150), Utc::now() - Duration::minutes(90));
    let exact_id: Uuid = sqlx::query_scalar("SELECT md5('a42')::uuid").fetch_one(&schema.pool).await.unwrap();
    let exact_id = exact_id.to_string();
    let base = AlertListFilter::default;
    let filters: Vec<(&str, AlertListFilter<'_>)> = vec![
        ("none", base()),
        ("status", AlertListFilter { status: Some(AlertStatus::New), ..base() }),
        ("severity", AlertListFilter { severity: Some(Severity::Critical), ..base() }),
        ("rule", AlertListFilter { rule_id: Some(rules[1]), ..base() }),
        ("kinds", AlertListFilter { kinds: Some(&detection), ..base() }),
        ("hunt findings by name", AlertListFilter { kinds: Some(&mixed), ..base() }),
        ("demo exclusion", AlertListFilter { exclude_rule_ids: &excluded, ..base() }),
        ("time range", AlertListFilter { created_after: Some(from), created_before: Some(to), ..base() }),
        ("search rule name", AlertListFilter { q: Some("NAN6182_rule_2"), ..base() }),
        ("search event text", AlertListFilter { q: Some("100%_done 4"), ..base() }),
        ("search producer id", AlertListFilter { q: Some("src-41"), ..base() }),
        ("search exact id", AlertListFilter { q: Some(&exact_id), ..base() }),
        ("search blank", AlertListFilter { q: Some("  "), ..base() }),
        (
            "all together",
            AlertListFilter {
                status: Some(AlertStatus::New),
                severity: Some(Severity::High),
                rule_id: Some(rules[2]),
                kinds: Some(&detection),
                exclude_rule_ids: &excluded,
                created_after: Some(Utc::now() - Duration::days(2)),
                created_before: Some(Utc::now()),
                q: Some("user-"),
                ..base()
            },
        ),
    ];
    let mut compared = 0;
    for deny in viewers() {
        for (name, filter) in &filters {
            for sort in [AlertSort::Newest, AlertSort::Severity] {
                let filter = AlertListFilter { sort, ..filter.clone() };
                for (limit, offset) in [(1000, 0), (7, 0), (7, 7), (50, 100), (5, 10_000)] {
                    let got = repo.list_with(&filter, limit, offset, &deny).await.unwrap();
                    let want = reference_list(&schema.pool, &filter, limit, offset, &deny).await;
                    assert_eq!(wire(&got), wire(&want), "{name} {sort:?} limit={limit} offset={offset} deny={deny:?}");
                    compared += got.len();
                }
            }
        }
    }
    assert!(compared > 5_000, "the matrix must compare real rows, got {compared}");
    // The scope is not vacuous: each deny set hides something.
    let all = repo.list_with(&base(), 1000, 0, &set(&[])).await.unwrap().len();
    for deny in viewers().into_iter().skip(1) {
        let seen = repo.list_with(&base(), 1000, 0, &deny).await.unwrap();
        assert!(!seen.is_empty() && seen.len() < all, "{deny:?}");
    }
    schema.drop().await;
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn alert_stream_matches_the_reference_page_by_page() {
    let schema = PgSchema::create("nan6182_stream", 2).await.unwrap();
    let rules = seed(&schema, 300).await;
    let repo = AlertRepository::new(schema.pool.clone());
    let excluded = [rules[0]];
    for deny in viewers() {
        for include_hunt in [false, true] {
            for exclude in [&[][..], &excluded[..]] {
                // 7 does not divide the runs of 3 equal timestamps, so cursors
                // land inside a tie as well as on its edge.
                for limit in [7, 1000] {
                    let mut cursor = (DateTime::UNIX_EPOCH, Uuid::nil());
                    let mut seen = Vec::new();
                    loop {
                        let got = repo.list_after(cursor.0, cursor.1, limit, &deny, include_hunt, exclude).await.unwrap();
                        let want = reference_stream(&schema.pool, cursor, limit, &deny, include_hunt, exclude).await;
                        assert_eq!(wire(&got), wire(&want), "after {cursor:?} deny={deny:?}");
                        let Some(last) = got.last() else { break };
                        cursor = (last.created_at, last.id);
                        seen.extend(got.iter().map(|a| a.id));
                    }
                    let whole =
                        reference_stream(&schema.pool, (DateTime::UNIX_EPOCH, Uuid::nil()), 10_000, &deny, include_hunt, exclude).await;
                    assert_eq!(seen, whole.iter().map(|a| a.id).collect::<Vec<_>>(), "no row lost or repeated");
                }
            }
        }
    }
    schema.drop().await;
}

/// Plan shape, measured through the repository: a page reads the verdicts of
/// the alerts on it, not the whole triage table (v2.7.4 read every completed
/// row for every page). Also under the generic plan PostgreSQL switches to
/// after a statement has run five times on a connection.
#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn one_page_reads_only_the_verdicts_of_its_own_alerts() {
    const PAGE: i64 = 10;
    let schema = PgSchema::create("nan6182_shape", 1).await.unwrap();
    let rules = seed(&schema, 6000).await;
    let repo = AlertRepository::new(schema.pool.clone());
    let kinds = vec!["detection".to_string()];
    let base = AlertListFilter::default;
    let filters = [
        base(),
        AlertListFilter { sort: AlertSort::Severity, ..base() },
        AlertListFilter { kinds: Some(&kinds), ..base() },
        AlertListFilter { severity: Some(Severity::Critical), kinds: Some(&kinds), ..base() },
        AlertListFilter { rule_id: Some(rules[0]), ..base() },
        AlertListFilter { created_after: Some(Utc::now() - Duration::days(1)), ..base() },
    ];
    // Three verdicts per alert at most, plus the few alerts a plan looks at
    // beyond the page. The table holds about 9,600 rows.
    let bound = 3 * PAGE + 30;
    for mode in ["force_custom_plan", "force_generic_plan"] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET plan_cache_mode = {mode}"))).execute(&schema.pool).await.unwrap();
        for deny in [set(&[]), set(&["audit"])] {
            for filter in &filters {
                let before = schema.table_reads("alert_triage_results").await;
                assert_eq!(repo.list_with(filter, PAGE, 0, &deny).await.unwrap().len() as i64, PAGE);
                let read = schema.table_reads("alert_triage_results").await - before;
                assert!(read.rows <= bound, "{mode} {filter:?} deny={deny:?}: {read:?}");
            }
            let after = Utc::now() - Duration::hours(3);
            let before = schema.table_reads("alert_triage_results").await;
            assert_eq!(repo.list_after(after, Uuid::nil(), PAGE, &deny, false, &[]).await.unwrap().len() as i64, PAGE);
            let read = schema.table_reads("alert_triage_results").await - before;
            assert!(read.rows <= bound, "{mode} stream deny={deny:?}: {read:?}");
        }
    }
    schema.drop().await;
}

/// Two completed verdicts written at the same instant: v2.7.4 returned either.
/// The larger id wins now, in the list and in the stream.
#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn verdicts_written_at_the_same_instant_resolve_to_the_larger_id() {
    let schema = PgSchema::create("nan6182_tie", 2).await.unwrap();
    seed(&schema, 30).await;
    let repo = AlertRepository::new(schema.pool.clone());
    let alert: Uuid = sqlx::query_scalar("SELECT md5('a7')::uuid").fetch_one(&schema.pool).await.unwrap();
    sqlx::query("DELETE FROM alert_triage_results WHERE alert_id = $1").bind(alert).execute(&schema.pool).await.unwrap();
    for (id, verdict) in [(2_u128, "loses"), (9, "wins"), (5, "also loses")] {
        sqlx::query(
            "INSERT INTO alert_triage_results (id, alert_id, session_id, started_at, status, verdict_type, created_at)
             VALUES ($1, $2, $3, now(), 'completed', $3, '2026-01-01T00:00:00Z')",
        )
        .bind(Uuid::from_u128(id))
        .bind(alert)
        .bind(verdict)
        .execute(&schema.pool)
        .await
        .unwrap();
    }
    let listed = repo.list_with(&AlertListFilter::default(), 1000, 0, &set(&[])).await.unwrap();
    let streamed = repo.list_after(DateTime::UNIX_EPOCH, Uuid::nil(), 1000, &set(&[]), true, &[]).await.unwrap();
    for rows in [listed, streamed] {
        let row = rows.iter().find(|a| a.id == alert).expect("alert is listed once");
        assert_eq!(row.triage_verdict.as_deref(), Some("wins"));
        assert_eq!(rows.iter().filter(|a| a.id == alert).count(), 1);
    }
    schema.drop().await;
}
