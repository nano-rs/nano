// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tier-0 drain against a real PostgreSQL, over both the durable queue and an
//! ingest node's HTTP ring: live-mode batching, `Alerting -> Live` demotion
//! and crash recovery (P1-05, NEW-P1-06, NAN-6181). Needs
//! `NANOSIEM_TEST_DATABASE_URL` and `NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1`.

use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::models::{DetectionRule, NewDetectionRule, RuleMode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use super::*;
use crate::detection::scratch_db::{run, ScratchDb};

const NODE: &str = "nan6181-ingest";
const NODE_URL: &str = "http://nan6181-ingest.test:18080";
/// Start of a day, so that offsets of a few seconds stay in one suppression bucket.
const T0: i64 = 1_759_968_000_000;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Via {
    Queue,
    Http,
}

/// An ingest node whose ring holds the signals a test pushed.
#[derive(Default)]
struct Ring {
    signals: Mutex<Vec<Tier0SignalRecord>>,
    delivered: Mutex<Vec<Value>>,
}

impl NanoSignalEndpointTransport for Ring {
    fn endpoint_url(&self) -> &str {
        NODE_URL
    }

    fn drain_signals(&self, since: u64, limit: usize) -> BoxFuture<'_, anyhow::Result<Tier0DrainPage>> {
        let ring = self.signals.lock().unwrap().clone();
        let latest_seq = ring.last().map_or(since, |s| s.seq);
        let signals: Vec<_> = ring.into_iter().filter(|s| s.seq > since).take(limit).collect();
        let next_seq = signals.last().map_or(since, |s| s.seq);
        Box::pin(async move {
            Ok(Tier0DrainPage { boot_id: "boot".into(), signals, next_seq, latest_seq, ..Default::default() })
        })
    }

    fn status(&self) -> BoxFuture<'_, anyhow::Result<Tier0EndpointStatus>> {
        Box::pin(async { Ok(Tier0EndpointStatus::default()) })
    }

    fn ingest_findings_2004<'a>(
        &'a self,
        _tenant: Option<&'a str>,
        findings: &'a [Value],
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        self.delivered.lock().unwrap().extend(findings.iter().cloned());
        Box::pin(async { Ok(()) })
    }
}

struct Fixture {
    db: ScratchDb,
    pg: PgPool,
    via: Via,
    ring: Arc<Ring>,
    rule: DetectionRule,
}

impl Fixture {
    async fn new(via: Via, alert_mode: &str) -> Self {
        let db = ScratchDb::create().await;
        let pg = db.pool.clone();
        let new: NewDetectionRule = serde_json::from_value(json!({
            "name": "nan6181_drain",
            "query": "class_uid=1007 process.name=\"mimikatz.exe\"",
            "severity": "high",
            "mode": "alerting",
            "alert_mode": alert_mode,
            "detection_mode": "real-time",
            "risk_entity_field": "src_endpoint.ip",
        }))
        .expect("NewDetectionRule");
        let rule = DetectionRuleRepository::new(pg.clone()).create(&new).await.expect("create rule");
        Self { db, pg, via, ring: Arc::default(), rule }
    }

    /// A freshly started engine: no suppression memory, watermark from PostgreSQL.
    fn engine(&self) -> NanoSignalEngine {
        let endpoints: Vec<Arc<dyn NanoSignalEndpointTransport>> = match self.via {
            Via::Queue => vec![],
            Via::Http => vec![self.ring.clone()],
        };
        NanoSignalEngine::new(self.pg.clone(), NanoSignalProcessorConfig::default(), endpoints)
    }

    fn signal(&self, seq: u64, ip: &str, note: &str) -> Tier0SignalRecord {
        Tier0SignalRecord {
            seq,
            event_id: Uuid::from_u128(0x6181_0000 + u128::from(seq)).to_string(),
            tenant_id: "default".into(),
            source_type: "windows_sysmon".into(),
            class_uid: 1007,
            ocsf_version: "1.10.0".into(),
            event_time_ms: T0 + seq as i64,
            ingest_time_ms: T0 + seq as i64 + 5,
            rule_id: rule_uuid_to_tier0_id(self.rule.id),
            rule_uid: self.rule.id.to_string(),
            rule_name: self.rule.name.clone(),
            severity: "high".into(),
            matched_event: json!({
                "class_uid": 1007,
                "src_endpoint": { "ip": ip },
                "process": { "name": "mimikatz.exe", "cmd_line": note },
            }),
        }
    }

    async fn push(&self, signals: &[Tier0SignalRecord]) {
        match self.via {
            Via::Http => self.ring.signals.lock().unwrap().extend(signals.iter().cloned()),
            Via::Queue => {
                for s in signals {
                    sqlx::query(
                        "INSERT INTO nanostore_tier0_signals (node_id, boot_id, ring_seq, payload_json) \
                         VALUES ($1, 'boot', $2, $3)",
                    )
                    .bind(NODE)
                    .bind(s.seq as i64)
                    .bind(serde_json::to_value(s).unwrap())
                    .execute(&self.pg)
                    .await
                    .unwrap();
                }
            }
        }
    }

    async fn waiting(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM nanostore_tier0_signals").fetch_one(&self.pg).await.unwrap()
    }

    /// Alert on `signal`, then crash before its position is saved and before
    /// the review row, finding and hooks are finished. Returns the alert id.
    async fn alert_then_crash(&self, signal: &Tier0SignalRecord) -> Uuid {
        self.push(std::slice::from_ref(signal)).await;
        let report = self.engine().drain_and_process_once(std::slice::from_ref(&self.rule)).await.unwrap();
        assert_eq!(report.alerts_created, 1);
        for sql in [
            "DELETE FROM nanostore_findings_outbox",
            "DELETE FROM nanostore_findings_delivery_receipts",
            "DELETE FROM detection_matches",
            "DELETE FROM nanostore_tier0_watermarks",
            "UPDATE nanostore_alert_hook_outbox SET dispatched_at = NULL, claimed_at = NULL",
        ] {
            sqlx::query(sql).execute(&self.pg).await.unwrap();
        }
        if self.via == Via::Queue {
            self.push(std::slice::from_ref(signal)).await;
        }
        sqlx::query_scalar("SELECT id FROM alerts").fetch_one(&self.pg).await.unwrap()
    }

    fn with_mode(&self, mode: RuleMode) -> DetectionRule {
        DetectionRule { mode, ..self.rule.clone() }
    }

    /// Keys of every finding ever queued, sorted.
    async fn finding_keys(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT dedup_key FROM nanostore_findings_outbox WHERE dedup_key IS NOT NULL \
             UNION SELECT dedup_key FROM nanostore_findings_delivery_receipts ORDER BY 1",
        )
        .fetch_all(&self.pg)
        .await
        .unwrap()
    }

    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&self.pg)
            .await
            .unwrap()
    }

    fn live_key(&self, seq: u64) -> String {
        match self.via {
            Via::Queue => format!("live:pg:{NODE}:boot:{seq}:{}", self.rule.id),
            Via::Http => format!("live:ep:{NODE_URL}:boot:{seq}:{}", self.rule.id),
        }
    }
}

/// The signal of an existing alert finishes under the alert's identity; the
/// signals around it are ordinary live matches.
async fn demotion_recovers_inside_a_batch(via: Via) {
    let f = Fixture::new(via, "per_event").await;
    let alerted = f.signal(1, "10.0.0.1", "one");
    let alert_id = f.alert_then_crash(&alerted).await;
    let rest: Vec<_> = (2..=9).map(|n| f.signal(n, &format!("10.0.0.{n}"), "other")).collect();
    f.push(&rest).await;

    let report = f.engine().drain_and_process_once(&[f.with_mode(RuleMode::Live)]).await.unwrap();
    assert_eq!(report.signals_drained, 9, "{report:?}");
    assert_eq!(report.pg_deduped, 1, "{report:?}");
    assert_eq!(report.live_matches_recorded, 8, "{report:?}");
    assert_eq!((report.alerts_created, report.pg_transient_errors), (0, 0), "{report:?}");
    assert_eq!(f.waiting().await, 0);
    assert_eq!(f.count("alerts").await, 1);
    assert_eq!(f.count("detection_matches").await, 9, "every match has its review row");
    let mut expected: Vec<String> = (2..=9).map(|n| f.live_key(n)).collect();
    expected.push(format!("alert:{alert_id}"));
    expected.sort();
    assert_eq!(f.finding_keys().await, expected);
    f.db.drop().await;
}

/// A grouped alert covers its time bucket. Only the event that raised it is
/// recovered; another event of the bucket is a live match, and the recovered
/// signal must not use up the live suppression slot.
async fn demotion_matches_the_event_not_the_bucket(via: Via) {
    let f = Fixture::new(via, "grouped").await;
    let alerted = f.signal(1, "10.0.0.1", "one");
    let alert_id = f.alert_then_crash(&alerted).await;
    f.push(&[f.signal(2, "10.0.0.1", "two"), f.signal(3, "10.0.0.1", "three")]).await;

    let report = f.engine().drain_and_process_once(&[f.with_mode(RuleMode::Live)]).await.unwrap();
    assert_eq!(report.pg_deduped, 1, "{report:?}");
    assert_eq!(report.live_matches_recorded, 1, "{report:?}");
    assert_eq!(report.window_deduped, 1, "{report:?}");
    let mut expected = vec![format!("alert:{alert_id}"), f.live_key(2)];
    expected.sort();
    assert_eq!(f.finding_keys().await, expected);
    f.db.drop().await;
}

/// Paused and archived rules finish an existing alert and start nothing new.
async fn stopped_rules_only_finish_existing_alerts(via: Via) {
    let f = Fixture::new(via, "per_event").await;
    let alerted = f.signal(1, "10.0.0.1", "one");
    let alert_id = f.alert_then_crash(&alerted).await;
    f.push(&[f.signal(2, "10.0.0.2", "two")]).await;

    let report = f.engine().drain_and_process_once(&[f.with_mode(RuleMode::Paused)]).await.unwrap();
    assert_eq!((report.pg_deduped, report.mode_skipped), (1, 1), "{report:?}");
    assert_eq!(report.live_matches_recorded, 0, "{report:?}");
    assert_eq!(f.finding_keys().await, vec![format!("alert:{alert_id}")]);
    assert_eq!(f.waiting().await, 0);
    f.db.drop().await;
}

/// When PostgreSQL cannot say whether an alert exists, no signal is
/// acknowledged; everything is processed once it can.
async fn a_failed_alert_check_holds_the_signals(via: Via) {
    let f = Fixture::new(via, "per_event").await;
    let alerted = f.signal(1, "10.0.0.1", "one");
    let alert_id = f.alert_then_crash(&alerted).await;
    f.push(&[f.signal(2, "10.0.0.2", "two")]).await;
    let live = [f.with_mode(RuleMode::Live)];

    sqlx::query("ALTER TABLE alerts RENAME TO alerts_away").execute(&f.pg).await.unwrap();
    let engine = f.engine();
    let report = engine.drain_and_process_once(&live).await.unwrap();
    assert!(report.pg_transient_errors > 0, "{report:?}");
    assert_eq!((report.pg_deduped, report.live_matches_recorded), (0, 0), "{report:?}");
    assert_eq!(f.finding_keys().await, Vec::<String>::new());
    if via == Via::Queue {
        assert_eq!(f.waiting().await, 2);
    }

    sqlx::query("ALTER TABLE alerts_away RENAME TO alerts").execute(&f.pg).await.unwrap();
    let report = engine.drain_and_process_once(&live).await.unwrap();
    assert_eq!((report.pg_deduped, report.live_matches_recorded), (1, 1), "{report:?}");
    let mut expected = vec![format!("alert:{alert_id}"), f.live_key(2)];
    expected.sort();
    assert_eq!(f.finding_keys().await, expected);
    f.db.drop().await;
}

/// The alert hash read off a Live plan is the one the recovery evaluation computes.
#[test]
fn alert_hash_of_a_live_plan_equals_the_recovery_evaluation() {
    let now = chrono::Utc::now();
    let mut eval = NanoSignalEvaluator::new(60, 1024);
    let mut rule = super::tests::sample_rule(
        RuleMode::Live,
        nanosiem_core::models::AlertMode::Grouped,
        nanosiem_core::models::DetectionMode::RealTime,
    );
    for alert_mode in [nanosiem_core::models::AlertMode::Grouped, nanosiem_core::models::AlertMode::PerEvent] {
        rule.alert_mode = alert_mode;
        for n in 0..200u64 {
            rule.alert_cooldown_minutes = (n % 3 == 0).then_some(15);
            rule.risk_entity_field = (n % 5 != 0).then(|| "src_endpoint.ip".to_string());
            let mut sig = super::tests::sample_signal(n, T0 + n as i64 * 7_919, &format!("10.0.0.{}", n % 7), rule.id);
            if n % 4 == 0 {
                sig.tenant_id = "acme".into();
                rule.tags = vec!["tenant:acme".into()];
            } else {
                rule.tags = vec![];
            }
            if n % 6 == 0 {
                sig.event_id.clear();
            }
            // Committed, so that later signals of a bucket are suppressed plans.
            let live = eval.evaluate_tier0_signal(&rule, &sig, 0.7, now);
            let recovery = eval.evaluate_tier0_signal_for_existing_alert_recovery(&rule, &sig, 0.7, now);
            assert_eq!(Some(eval.tier0_alert_dedup_hash(&rule, &sig, &live)), recovery.dedup_hash, "signal {n}");
            assert_ne!(live.dedup_hash, recovery.dedup_hash.filter(|_| !sig.event_id.is_empty() || alert_mode == nanosiem_core::models::AlertMode::Grouped));
        }
    }
}

/// Rows left by another process are picked up without waiting for a signal: at once on the
/// first tick, then every `IDLE_SWEEP_INTERVAL`, and on the next tick while rows keep coming.
async fn idle_ticks_still_finish_work_left_by_others(via: Via) {
    let f = Fixture::new(via, "per_event").await;
    f.alert_then_crash(&f.signal(1, "10.0.0.1", "one")).await;
    sqlx::query("DELETE FROM nanostore_tier0_signals").execute(&f.pg).await.unwrap();
    f.ring.signals.lock().unwrap().clear();
    let pending = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM nanostore_alert_hook_outbox WHERE dispatched_at IS NULL")
            .fetch_one(&f.pg)
            .await
            .unwrap()
    };
    let reopen = || async {
        sqlx::query("UPDATE nanostore_alert_hook_outbox SET dispatched_at = NULL, claimed_at = NULL")
            .execute(&f.pg)
            .await
            .unwrap();
    };
    let rules = [f.rule.clone()];
    let engine = f.engine();
    assert_eq!(pending().await, 1);
    engine.drain_and_process_once(&rules).await.unwrap();
    assert_eq!(pending().await, 0, "the first tick sweeps");
    reopen().await;
    engine.drain_and_process_once(&rules).await.unwrap();
    assert_eq!(pending().await, 0, "a sweep that found rows is followed by another");
    engine.drain_and_process_once(&rules).await.unwrap();
    reopen().await;
    let started = std::time::Instant::now();
    while pending().await > 0 {
        assert!(started.elapsed().as_secs() < 8, "an idle engine never swept");
        engine.drain_and_process_once(&rules).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(started.elapsed().as_millis() > 1_000, "idle ticks do not sweep every time");
    f.db.drop().await;
}

/// A node that registers just after the node list was cached hands its signals over through
/// PostgreSQL; its HTTP ring must not be processed as well.
#[test]
#[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
fn a_newly_registered_node_is_not_drained_twice() {
    run(async {
        let f = Fixture::new(Via::Http, "per_event").await;
        let rules = [f.with_mode(RuleMode::Live)];
        let engine = f.engine();
        engine.drain_and_process_once(&rules).await.unwrap();
        sqlx::query(
            "INSERT INTO nanostore_ingest_nodes (node_id, base_url, boot_id, state, last_heartbeat_at) \
             VALUES ($1, $2, 'boot', 'ready', NOW())",
        )
        .bind(NODE)
        .bind(NODE_URL)
        .execute(&f.pg)
        .await
        .unwrap();
        f.push(&[f.signal(1, "10.0.0.1", "one")]).await;
        let report = engine.drain_and_process_once(&rules).await.unwrap();
        assert_eq!((report.signals_drained, report.live_matches_recorded), (0, 0), "{report:?}");
        f.db.drop().await;
    });
}

macro_rules! both_paths {
    ($($name:ident)*) => {
        mod queue { $(
            #[test]
            #[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
            fn $name() { super::run(super::$name(super::Via::Queue)); }
        )* }
        mod http { $(
            #[test]
            #[ignore = "needs NANOSIEM_TEST_DATABASE_URL"]
            fn $name() { super::run(super::$name(super::Via::Http)); }
        )* }
    };
}

both_paths! {
    demotion_recovers_inside_a_batch
    demotion_matches_the_event_not_the_bucket
    stopped_rules_only_finish_existing_alerts
    a_failed_alert_check_holds_the_signals
    idle_ticks_still_finish_work_left_by_others
}
