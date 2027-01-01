// SPDX-License-Identifier: AGPL-3.0-or-later

//! R2 A-6 fix proof: the Postgres catalog is read in keyset pages, and paging returns exactly
//! the rows one unpaged read would (no row lost or repeated at page edges).
//!
//! Needs a test Postgres: NANOSIEM_TEST_DATABASE_URL=postgres://postgres:r2@127.0.0.1:18432/<db>

use nano_spool::storage::catalog::{PgSegmentCatalog, SegmentCatalog};
use std::collections::HashSet;

/// Both tests use the same throwaway database and table: run them one at a time.
static PG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2fix_catalog_reads_page_without_losing_or_repeating_rows() {
    let _serial = PG_LOCK.lock().await;
    let Ok(test_db) = nanosiem_test_db::PgDatabase::create("paging").await else {
        println!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let catalog = PgSegmentCatalog::connect(&url).await.expect("connect");
    catalog.ensure_schema().await.expect("ensure_schema");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    sqlx::query("TRUNCATE nanostore_segments").execute(&pool).await.unwrap();
    // 25,003 rows: 2 full pages plus a partial one. Every 7th row is tombstoned.
    const N: i64 = 25_003;
    sqlx::query(
        "INSERT INTO nanostore_segments (segment_id, node_id, object_key, object_uri, format, sha256, \
         class_uid, ocsf_version, min_event_time_ms, max_event_time_ms, row_count, bytes, tier, \
         created_at_ms, tombstoned_at_ms) \
         SELECT 'seg_' || g, 'node', 'k/' || g, 'file:///k/' || g, 'seg', \
                md5(g::text) || md5((g + 1)::text), 3002, '1.10.0', g, g + 1, 10, 100, 'hot', g, \
                CASE WHEN g % 7 = 0 THEN g ELSE NULL END \
         FROM generate_series(1, $1) g",
    )
    .bind(N)
    .execute(&pool)
    .await
    .unwrap();
    let active_expected = (1..=N).filter(|g| g % 7 != 0).count();

    let full = catalog.list_changes_since(0).await.expect("full resync");
    let ids: HashSet<&str> = full.records.iter().map(|r| r.segment_id.as_str()).collect();
    assert_eq!(full.records.len(), active_expected, "full resync row count");
    assert_eq!(ids.len(), active_expected, "no repeated rows across pages");
    assert!(full.records.iter().all(|r| r.is_active()));
    let max_seq: i64 = sqlx::query_scalar("SELECT MAX(updated_seq) FROM nanostore_segments")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(full.max_seq, max_seq as u64);

    // Incremental from a point that leaves more than one page to read (lookback included).
    let since = 3_000u64;
    let delta = catalog.list_changes_since(since).await.expect("delta");
    let lower: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nanostore_segments WHERE updated_seq > GREATEST($1 - 1024, 0)",
    )
    .bind(since as i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    let delta_ids: HashSet<&str> = delta.records.iter().map(|r| r.segment_id.as_str()).collect();
    assert_eq!(delta.records.len() as i64, lower, "delta row count (tombstones included)");
    assert_eq!(delta_ids.len(), delta.records.len());
    assert_eq!(delta.max_seq, max_seq as u64);
    println!(
        "R2FIX catalog paging: full={} delta={} max_seq={}",
        full.records.len(),
        delta.records.len(),
        full.max_seq
    );
}

/// Round 3 #7: a GDPR rewrite that drops every row tombstones the segment with no replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_7_pg_tombstone_segments_is_all_or_nothing() {
    let _serial = PG_LOCK.lock().await;
    let Ok(test_db) = nanosiem_test_db::PgDatabase::create("paging").await else {
        println!("skipped: set NANOSIEM_TEST_DATABASE_URL");
        return;
    };
    let url = test_db.url.clone();
    let catalog = PgSegmentCatalog::connect(&url).await.expect("connect");
    catalog.ensure_schema().await.expect("ensure_schema");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
    sqlx::query("TRUNCATE nanostore_segments").execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO nanostore_segments (segment_id, node_id, object_key, object_uri, format, sha256, \
         class_uid, ocsf_version, min_event_time_ms, max_event_time_ms, row_count, bytes, tier, created_at_ms) \
         SELECT 't_' || g, 'node', 'k/' || g, 'file:///k/' || g, 'seg', md5(g::text) || md5((g + 1)::text), \
                3002, '1.10.0', g, g + 1, 10, 100, 'hot', g FROM generate_series(1, 3) g",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(catalog.tombstone_segments(&["t_1".into()], 42).await.unwrap(), 1);
    // t_1 is already tombstoned: the whole call fails and t_2 stays active.
    assert!(catalog.tombstone_segments(&["t_1".into(), "t_2".into()], 43).await.is_err());
    let active: Vec<String> = sqlx::query_scalar(
        "SELECT segment_id FROM nanostore_segments WHERE tombstoned_at_ms IS NULL ORDER BY segment_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(active, vec!["t_2".to_string(), "t_3".to_string()]);
}
