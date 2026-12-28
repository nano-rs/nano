// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tier-0 drain against a real PostgreSQL (NAN-6181): what an idle tick costs, and how fast
//! a page of Live-mode signals is processed. Needs a throwaway server started with
//! `shared_preload_libraries=pg_stat_statements`:
//!
//! `NANOSIEM_TEST_DATABASE_URL=… NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1 \
//!   cargo run --release -p nanosiem-rules --example perf_tier0_drain`

use std::time::{Duration, Instant};

use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::models::{DetectionRule, NewDetectionRule};
use nanosiem_rules::detection::nano_signals::{NanoSignalEngine, NanoSignalProcessorConfig};
use serde_json::json;
use sqlx::PgPool;

const IDLE_TICKS: u32 = 40;
const SIGNALS: i64 = 2_000;

async fn statements(pg: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(calls), 0)::bigint FROM pg_stat_statements s \
         JOIN pg_database d ON d.oid = s.dbid WHERE d.datname = current_database()",
    )
    .fetch_one(pg)
    .await
    .expect("pg_stat_statements")
}

#[tokio::main]
async fn main() {
    let url = nanosiem_test_db::require_pg_url();
    nanosiem_test_db::assert_destructive_opt_in("perf_tier0_drain");
    let name = format!("nano_perf_{}", uuid::Uuid::new_v4().simple());
    let admin = nanosiem_test_db::connect_pg(nanosiem_test_db::pg_pool_options(1), &url).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.unwrap();
    let pg = nanosiem_test_db::connect_pg(
        nanosiem_test_db::pg_pool_options(20),
        &nanosiem_test_db::with_database(&url, &name),
    )
    .await;
    nanosiem_core::db::run_postgres_migrations(&pg).await.expect("migrations");
    sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS pg_stat_statements").execute(&pg).await.unwrap();

    let repo = DetectionRuleRepository::new(pg.clone());
    let mut rules: Vec<DetectionRule> = Vec::new();
    for n in 0..20 {
        let new: NewDetectionRule = serde_json::from_value(json!({
            "name": format!("perf_live_{n}"), "query": "class_uid=1007", "severity": "high", "mode": "live",
            "alert_mode": "per_event", "detection_mode": "real-time", "risk_entity_field": "src_endpoint.ip",
        }))
        .unwrap();
        rules.push(repo.create(&new).await.unwrap());
    }
    let engine = NanoSignalEngine::new(pg.clone(), NanoSignalProcessorConfig::default(), vec![]);
    engine.drain_and_process_once(&rules).await.unwrap();

    // Idle: the loop's real 250 ms cadence.
    let before = statements(&pg).await;
    let started = Instant::now();
    let mut busy = Duration::ZERO;
    for _ in 0..IDLE_TICKS {
        let tick = Instant::now();
        engine.drain_and_process_once(&rules).await.unwrap();
        busy += tick.elapsed();
        tokio::time::sleep(Duration::from_millis(250).saturating_sub(tick.elapsed())).await;
    }
    let calls = statements(&pg).await - before - 1;
    println!(
        "idle: {:.1} statements/s, {:.2} ms per tick",
        calls as f64 / started.elapsed().as_secs_f64(),
        busy.as_secs_f64() * 1e3 / f64::from(IDLE_TICKS)
    );

    for round in 0..3i64 {
        for n in 0..SIGNALS {
            let rule = &rules[n as usize % rules.len()];
            let seq = round * SIGNALS + n + 1;
            let payload = json!({
                "seq": seq, "event_id": uuid::Uuid::now_v7(), "tenant_id": "default", "source_type": "windows_sysmon",
                "class_uid": 1007, "ocsf_version": "1.10.0", "event_time_ms": 1_760_000_000_000i64 + seq,
                "ingest_time_ms": 1_760_000_000_005i64 + seq, "rule_id": 1, "rule_uid": rule.id, "rule_name": rule.name,
                "severity": "high",
                "matched_event": { "class_uid": 1007, "src_endpoint": { "ip": format!("10.0.{}.{}", n / 250, n % 250) },
                    "process": { "name": "x.exe", "cmd_line": "x ".repeat(100) } },
            });
            sqlx::query(
                "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, payload_json) VALUES ('n', 'b', $1, $2)",
            )
            .bind(seq)
            .bind(payload)
            .execute(&pg)
            .await
            .unwrap();
        }
        let before = statements(&pg).await;
        let started = Instant::now();
        let mut live = 0;
        while live < SIGNALS as usize {
            let report = engine.drain_and_process_once(&rules).await.unwrap();
            assert!(report.live_matches_recorded > 0, "{report:?}");
            live += report.live_matches_recorded;
        }
        let secs = started.elapsed().as_secs_f64();
        println!(
            "live: {SIGNALS} signals in {:.0} ms, {:.0}/s, {:.2} statements per signal",
            secs * 1e3,
            SIGNALS as f64 / secs,
            (statements(&pg).await - before - 1) as f64 / SIGNALS as f64
        );
    }

    pg.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&admin).await.unwrap();
}
