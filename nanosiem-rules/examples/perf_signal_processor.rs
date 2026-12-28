// SPDX-License-Identifier: AGPL-3.0-or-later

//! How fast the real-time signal processor drains a backlog, and how many PostgreSQL
//! statements and ClickHouse queries it needs (NAN-6181). Needs a throwaway PostgreSQL started
//! with `shared_preload_libraries=pg_stat_statements` and a throwaway ClickHouse that already
//! has `nanosiem.signals` and `nanosiem.ocsf_logs` (the ignored `signal_batch_integration_tests`
//! create them). Both tables are emptied.
//!
//! `NANOSIEM_TEST_DATABASE_URL=… CLICKHOUSE_TEST_URL=… CLICKHOUSE_TEST_USER=… \
//!   CLICKHOUSE_TEST_PASSWORD=… NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1 \
//!   cargo run --release -p nanosiem-rules --example perf_signal_processor`

use std::time::{Duration, Instant};

use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::db::DualPool;
use nanosiem_core::models::NewDetectionRule;
use nanosiem_rules::detection::{SignalProcessor, SignalProcessorConfig};
use serde_json::json;

const SIGNALS: i64 = 2_000;
const RULES: i64 = 20;
/// Other events in the hour the signals fall in.
const OTHER_EVENTS: i64 = 200_000;

#[tokio::main]
async fn main() {
    let url = nanosiem_test_db::require_pg_url();
    nanosiem_test_db::assert_destructive_opt_in("perf_signal_processor");
    let name = format!("nano_perf_{}", uuid::Uuid::new_v4().simple());
    let admin = nanosiem_test_db::connect_pg(nanosiem_test_db::pg_pool_options(1), &url).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.unwrap();
    let pg = nanosiem_test_db::connect_pg(
        nanosiem_test_db::pg_pool_options(10),
        &nanosiem_test_db::with_database(&url, &name),
    )
    .await;
    nanosiem_core::db::run_postgres_migrations(&pg).await.expect("migrations");
    sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS pg_stat_statements").execute(&pg).await.unwrap();

    let ch = clickhouse::Client::default()
        .with_url(nanosiem_test_db::require_ch_url())
        .with_user(nanosiem_test_db::ch_user().unwrap_or_default())
        .with_password(nanosiem_test_db::ch_password().unwrap_or_default())
        .with_database("nanosiem");
    let pools = DualPool::for_live_tests(pg.clone(), ch.clone());
    let exec = |sql: String| {
        let ch = ch.clone();
        async move { ch.query(&sql).execute().await.expect("ClickHouse statement") }
    };
    exec("TRUNCATE TABLE nanosiem.ocsf_logs".into()).await;
    exec(format!(
        "INSERT INTO nanosiem.ocsf_logs (timestamp, id, class_uid, message, `src_endpoint.ip`) \
         SELECT now64(3) - toIntervalMillisecond(3600000 + number % 3600000), generateUUIDv4(), 3002, \
                concat('event ', toString(number)), concat('192.0.2.', toString(number % 250)) \
         FROM numbers({OTHER_EVENTS}) SETTINGS max_block_size = 8192, min_insert_block_size_rows = 20000, \
         max_insert_threads = 1"
    ))
    .await;

    for mode in ["live", "alerting"] {
        let repo = DetectionRuleRepository::new(pg.clone());
        let mut rules = Vec::new();
        for n in 0..RULES {
            let new: NewDetectionRule = serde_json::from_value(json!({
                "name": format!("perf_{mode}_{n}"), "query": "class_uid=3002", "severity": "high", "mode": mode,
                "alert_mode": "per_event", "detection_mode": "real-time", "risk_entity_field": "src_endpoint.ip",
            }))
            .unwrap();
            rules.push(format!("'{}'", repo.create(&new).await.unwrap().id));
        }
        exec("TRUNCATE TABLE nanosiem.signals".into()).await;
        exec(format!(
            "INSERT INTO nanosiem.signals (timestamp, rule_id, rule_name, severity, risk_score, risk_entity, \
             matched_log_id, _inserted_at) \
             SELECT timestamp, toUUID([{}][1 + rowNumberInAllBlocks() % {RULES}]), 'r', 'high', 50, \
                    `src_endpoint.ip`, id, now64(6) - toIntervalSecond(600) + toIntervalMillisecond(rowNumberInAllBlocks()) \
             FROM nanosiem.ocsf_logs LIMIT {SIGNALS}",
            rules.join(", ")
        ))
        .await;
        sqlx::query(
            "INSERT INTO signal_processor_watermarks (id, last_inserted_at, last_signal_id, processed_count) \
             VALUES ('default', NOW() - INTERVAL '1 hour', NULL, 0) ON CONFLICT (id) DO UPDATE \
             SET last_inserted_at = EXCLUDED.last_inserted_at, last_signal_id = NULL, processed_count = 0",
        )
        .execute(&pg)
        .await
        .unwrap();
        sqlx::raw_sql("SELECT pg_stat_statements_reset()").execute(&pg).await.unwrap();
        exec("SYSTEM FLUSH LOGS".into()).await;
        let ch_queries = "SELECT count() FROM system.query_log WHERE type = 'QueryFinish' \
                          AND query_kind = 'Select' AND query LIKE '%FROM nanosiem.ocsf_logs%' \
                          AND query NOT LIKE '%query_log%'";
        let ch_before: u64 = ch.query(ch_queries).fetch_one().await.unwrap();

        let processor = SignalProcessor::new(pools.clone(), SignalProcessorConfig::default());
        let started = Instant::now();
        let task = processor.start().await.expect("start");
        loop {
            let done: i64 = sqlx::query_scalar(
                "SELECT processed_count FROM signal_processor_watermarks WHERE id = 'default'",
            )
            .fetch_one(&pg)
            .await
            .unwrap();
            if done >= SIGNALS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let elapsed = started.elapsed().as_secs_f64();
        task.abort();
        let statements: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(calls), 0)::bigint FROM pg_stat_statements s \
             JOIN pg_database d ON d.oid = s.dbid WHERE d.datname = current_database() \
             AND query NOT LIKE 'SELECT processed_count%'",
        )
        .fetch_one(&pg)
        .await
        .unwrap();
        exec("SYSTEM FLUSH LOGS".into()).await;
        let ch_after: u64 = ch.query(ch_queries).fetch_one().await.unwrap();
        println!(
            "{mode}: {:.0} signals/s, {:.2} PostgreSQL statements and {:.3} log queries per signal",
            SIGNALS as f64 / elapsed,
            statements as f64 / SIGNALS as f64,
            (ch_after - ch_before) as f64 / SIGNALS as f64
        );
    }

    drop(pools);
    pg.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&admin).await.unwrap();
}
