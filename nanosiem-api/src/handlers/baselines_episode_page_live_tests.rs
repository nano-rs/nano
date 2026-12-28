// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6182 — one page of `GET /api/baselines/episodes` is exactly the slice a
//! reader computes from the whole visible, ranked set, for unrestricted and
//! source-restricted callers. The expected set is worked out in Rust from the
//! seeded rows (never from the SQL under test).
//!
//! `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- episode_page_live --ignored`

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use nanosiem_test_db::PgSchema;
use uuid::Uuid;

use super::*;

/// The fields the filters and the ranking read.
#[derive(Clone, sqlx::FromRow)]
struct Seeded {
    id: Uuid,
    tenant_id: String,
    primary_subject: String,
    families: Vec<String>,
    status: String,
    triage_verdict: Option<String>,
    shadow: bool,
    origin_source_types: Vec<String>,
    priority_score: f64,
    last_seen: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Ask<'a> {
    status: Option<&'a str>,
    family: Option<&'a str>,
    subject: Option<&'a str>,
    exact: bool,
    include_shadow: bool,
}

fn expected(rows: &[Seeded], ask: Ask<'_>, cutoff: DateTime<Utc>, denied: &BTreeSet<String>, shadow_only: bool) -> Vec<Uuid> {
    let mut hits: Vec<&Seeded> = rows
        .iter()
        .filter(|r| r.tenant_id == "default" && r.last_seen >= cutoff)
        .filter(|r| match ask.status {
            None => true,
            Some("auto_suppressed") => r.triage_verdict.as_deref() == Some("auto_suppressed"),
            Some(s) => r.status == s,
        })
        .filter(|r| ask.family.is_none_or(|f| r.families.iter().any(|x| x == f)))
        .filter(|r| subject_matches_filter(&r.primary_subject, ask.subject, ask.exact))
        .filter(|r| if shadow_only { r.shadow } else { ask.include_shadow || !r.shadow })
        .filter(|r| episode_visible_to_scope(&r.origin_source_types, denied))
        .collect();
    hits.sort_by(|a, b| {
        b.priority_score
            .total_cmp(&a.priority_score)
            .then(b.last_seen.cmp(&a.last_seen))
            .then(a.id.cmp(&b.id))
    });
    hits.iter().map(|r| r.id).collect()
}

/// Rows with distinct `(priority_score, last_seen)`, so the order is total
/// without a tiebreak.
async fn seed(schema: &PgSchema, n: i32) -> Vec<Seeded> {
    schema.clone_public_tables(&["baseline_episodes"]).await;
    sqlx::query(
        "INSERT INTO baseline_episodes (id, tenant_id, fingerprint, title, primary_subject, primary_subject_kind, families,
                                        priority_score, shadow, status, triage_verdict, origin_source_types, first_seen, last_seen)
         SELECT md5('e' || g)::uuid, CASE WHEN g % 19 = 0 THEN 'other-tenant' ELSE 'default' END, 'fp' || g, 'Episode ' || g,
                (ARRAY['Web-1','web-10','jdoe','DB-2','José'])[1 + g % 5], 'host',
                CASE WHEN g % 3 = 0 THEN ARRAY['auth','network'] ELSE ARRAY['process'] END,
                (g * 37 % 50)::float8, g % 5 = 0, (ARRAY['open','annotated','escalated'])[1 + g % 3],
                CASE WHEN g % 13 = 0 THEN 'auto_suppressed' END,
                CASE g % 7 WHEN 0 THEN '{}'::text[] WHEN 1 THEN ARRAY['okta'] WHEN 2 THEN ARRAY['windows','okta']
                           WHEN 3 THEN ARRAY['unknown'] WHEN 4 THEN ARRAY[' OKTA '] ELSE ARRAY['windows'] END,
                now() - interval '40 days', now() - g * interval '25 minutes'
           FROM generate_series(1, $1) g",
    )
    .bind(n)
    .execute(&schema.pool)
    .await
    .unwrap();
    sqlx::raw_sql("ANALYZE baseline_episodes").execute(&schema.pool).await.unwrap();
    sqlx::query_as(
        "SELECT id, tenant_id, primary_subject, families, status, triage_verdict, shadow, origin_source_types,
                priority_score, last_seen FROM baseline_episodes",
    )
    .fetch_all(&schema.pool)
    .await
    .unwrap()
}

struct Page {
    ids: Vec<Uuid>,
    total: usize,
    shadow_count: usize,
}

/// One page through the loader the handler uses.
async fn page(pool: &sqlx::PgPool, ask: Ask<'_>, cutoff: DateTime<Utc>, denied: &BTreeSet<String>, limit: usize, offset: usize) -> Page {
    let filter = EpisodeFilter {
        tenant: "default",
        cutoff,
        status: ask.status,
        family: ask.family,
        subject: ask.subject,
        subject_exact: ask.exact,
        include_shadow: ask.include_shadow,
    };
    let page = load_episode_page(pool, &filter, denied, limit, offset).await.unwrap();
    Page {
        ids: page.rows.iter().map(|r| r.id).collect(),
        total: page.total,
        shadow_count: page.shadow_count,
    }
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn a_page_is_the_slice_of_the_whole_visible_ranked_set() {
    let schema = PgSchema::create("nan6182_episodes", 2).await.unwrap();
    let rows = seed(&schema, 900).await;
    let asks = [
        Ask::default(),
        Ask { include_shadow: true, ..Ask::default() },
        Ask { status: Some("open"), ..Ask::default() },
        Ask { status: Some("auto_suppressed"), include_shadow: true, ..Ask::default() },
        Ask { family: Some("auth"), ..Ask::default() },
        Ask { subject: Some("WEB-1"), ..Ask::default() },
        Ask { subject: Some("WEB-1"), exact: true, ..Ask::default() },
        Ask { subject: Some("jos\u{c9}"), ..Ask::default() },
        Ask { status: Some("escalated"), family: Some("network"), subject: Some("db"), include_shadow: true, exact: false },
    ];
    let scopes: [&[&str]; 4] = [&[], &["audit"], &["okta"], &["okta", "windows"]];
    let mut totals = BTreeSet::new();
    for days in [7, 90] {
        let cutoff = Utc::now() - Duration::days(days);
        for scope in scopes {
            let denied: BTreeSet<String> = scope.iter().map(|s| s.to_string()).collect();
            for ask in asks {
                let want = expected(&rows, ask, cutoff, &denied, false);
                let want_shadow = expected(&rows, ask, cutoff, &denied, true).len();
                for (limit, offset) in [(50, 0), (50, 50), (200, 200), (7, 3), (50, 5_000)] {
                    let got = page(&schema.pool, ask, cutoff, &denied, limit, offset).await;
                    let slice: Vec<Uuid> = want.iter().copied().skip(offset).take(limit).collect();
                    assert_eq!(got.ids, slice, "{ask:?} deny={scope:?} days={days} limit={limit} offset={offset}");
                    assert_eq!(got.total, want.len(), "{ask:?} deny={scope:?} days={days} offset={offset}");
                    assert_eq!(got.shadow_count, want_shadow, "{ask:?} deny={scope:?} days={days}");
                }
                totals.insert(want.len());
            }
        }
    }
    assert!(totals.len() > 15, "the matrix must select different sets: {totals:?}");
    schema.drop().await;
}

/// v2.7.4 stopped at 2,000 rows: a longer list reported `total: 2000` and its
/// tail could not be paged to. Rows of equal rank could also swap between two
/// reads, so a page could repeat or lose one.
#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn pages_of_equal_rank_stitch_into_the_whole_list_past_2000_rows() {
    let schema = PgSchema::create("nan6182_epties", 2).await.unwrap();
    seed(&schema, 2_600).await;
    sqlx::raw_sql(
        "UPDATE baseline_episodes SET tenant_id = 'default', shadow = FALSE, priority_score = 1,
                last_seen = date_trunc('hour', now()) - interval '1 hour'",
    )
    .execute(&schema.pool)
    .await
    .unwrap();
    let cutoff = Utc::now() - Duration::days(7);
    let mut seen = Vec::new();
    for offset in (0..2_600).step_by(200) {
        let got = page(&schema.pool, Ask::default(), cutoff, &BTreeSet::new(), 200, offset).await;
        assert_eq!(got.total, 2_600);
        seen.extend(got.ids);
    }
    let mut sorted = seen.clone();
    sorted.sort();
    assert_eq!(seen, sorted, "ties are ordered by id");
    sorted.dedup();
    assert_eq!(sorted.len(), 2_600, "no row lost or repeated");
    schema.drop().await;
}

/// During a rolling upgrade the new API can meet a table without the newest
/// columns. Both older shapes still page.
#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn older_table_shapes_page_through_the_fallback_queries() {
    let schema = PgSchema::create("nan6182_epold", 1).await.unwrap();
    seed(&schema, 300).await;
    let cutoff = Utc::now() - Duration::days(7);
    let denied: BTreeSet<String> = ["okta".to_string()].into();
    let current = page(&schema.pool, Ask::default(), cutoff, &denied, 20, 10).await;
    assert_eq!(current.ids.len(), 20);
    for older in [
        "ALTER TABLE baseline_episodes DROP COLUMN cross_source_evidence_json",
        "ALTER TABLE baseline_episodes DROP COLUMN fused_signals_json, DROP COLUMN asset_tier, DROP COLUMN entity_cohort",
    ] {
        // Dropping a clone's column; the migrated public table is untouched.
        sqlx::raw_sql(older).execute(&schema.pool).await.unwrap();
        let got = page(&schema.pool, Ask::default(), cutoff, &denied, 20, 10).await;
        assert_eq!((got.ids, got.total, got.shadow_count), (current.ids.clone(), current.total, current.shadow_count), "{older}");
    }
    schema.drop().await;
}
