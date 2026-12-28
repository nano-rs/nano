// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6181: one poll cycle of the real-time signal processor, against a scratch PostgreSQL
//! database and a disposable ClickHouse whose `nanosiem.signals` / `nanosiem.ocsf_logs` the
//! tests empty. They pin what must not change when a batch shares its reads and counter
//! writes: outcomes and counters per rule, where the watermark stops on a failure, and how
//! fast a pause takes effect.
//!
//! Needs `NANOSIEM_TEST_DATABASE_URL`, `CLICKHOUSE_TEST_URL` (with `CLICKHOUSE_TEST_USER` /
//! `CLICKHOUSE_TEST_PASSWORD`) and `NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1`.

use super::*;
use crate::detection::scratch_db::{run, ScratchDb};
use nanosiem_core::extensions::{AlertGrouped, ExtensionError, StormRollupStore};
use nanosiem_core::models::{Alert, NewDetectionRule};
use sqlx::PgPool;
use std::sync::atomic::AtomicI64;

/// The tests share the ClickHouse tables, so they take turns.
static CLICKHOUSE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn table_ddl(script: &str, table: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(script);
    let sql = std::fs::read_to_string(&path).expect("init script");
    let head = format!("CREATE TABLE IF NOT EXISTS {table}\n");
    let start = sql.find(&head).unwrap_or_else(|| panic!("{table} in {script}"));
    let end = start + sql[start..].find("\n;").expect("statement end");
    sql[start..end].to_string()
}

async fn clickhouse() -> clickhouse::Client {
    let ch = clickhouse::Client::default()
        .with_url(nanosiem_test_db::require_ch_url())
        .with_user(nanosiem_test_db::ch_user().unwrap_or_default())
        .with_password(nanosiem_test_db::ch_password().unwrap_or_default())
        .with_database("nanosiem");
    let mut ddl = Vec::new();
    // `ocsf_logs` columns default from these dictionaries.
    for (dict, key) in [
        ("hash_prevalence_dict", "file_hash"),
        ("domain_prevalence_dict", "domain"),
        ("ip_prevalence_dict", "ip"),
    ] {
        ddl.push(format!(
            "CREATE DICTIONARY IF NOT EXISTS nanosiem.{dict} ({key} String, host_count UInt16 DEFAULT 9999) \
             PRIMARY KEY {key} \
             SOURCE(NULL()) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)"
        ));
    }
    ddl.push(table_ddl("clickhouse/init.sql", "nanosiem.signals"));
    ddl.push(table_ddl("clickhouse/ocsf/init.sql", "nanosiem.ocsf_logs"));
    ddl.push("TRUNCATE TABLE nanosiem.signals".into());
    ddl.push("TRUNCATE TABLE nanosiem.ocsf_logs".into());
    for statement in ddl {
        ch.query(&statement).execute().await.expect("ClickHouse fixture");
    }
    ch
}

struct Fixture {
    db: ScratchDb,
    pg: PgPool,
    ch: clickhouse::Client,
    pools: DualPool,
    processor: SignalProcessor,
    /// Signals written so far; each arrives one second after the previous one.
    signals: AtomicI64,
    start: DateTime<Utc>,
}

struct Counters {
    matches: i64,
    live: i64,
    daily: (i64, i64),
    alerts: i64,
}

impl Fixture {
    async fn new(config: SignalProcessorConfig) -> Self {
        nanosiem_test_db::assert_destructive_opt_in("signal batch tests");
        let ch = clickhouse().await;
        let db = ScratchDb::create().await;
        let pg = db.pool.clone();
        let pools = DualPool::for_live_tests(pg.clone(), ch.clone());
        let start = DateTime::from_timestamp(Utc::now().timestamp() - 7200, 0).unwrap();
        sqlx::query(
            "INSERT INTO signal_processor_watermarks (id, last_inserted_at, last_signal_id, processed_count) \
             VALUES ('default', $1, NULL, 0) \
             ON CONFLICT (id) DO UPDATE SET last_inserted_at = $1, last_signal_id = NULL, processed_count = 0",
        )
        .bind(start)
        .execute(&pg)
        .await
        .unwrap();
        let processor = SignalProcessor::new(pools.clone(), config);
        Self { db, pg, ch, pools, processor, signals: AtomicI64::new(0), start }
    }

    async fn rule(&self, name: &str, mode: &str, alert_mode: &str) -> Uuid {
        let new: NewDetectionRule = serde_json::from_value(serde_json::json!({
            "name": name, "description": "NAN-6181 signal batch", "query": "class_uid=3002",
            "severity": "high", "mode": mode, "alert_mode": alert_mode, "detection_mode": "real-time",
            "risk_score": 50, "risk_entity_field": "src_endpoint.ip",
        }))
        .unwrap();
        DetectionRuleRepository::new(self.pg.clone()).create(&new).await.unwrap().id
    }

    /// Store one event and one signal for each rule in `rules`, returning the event's id.
    async fn event(&self, rules: &[Uuid], ip: &str, age_mins: i64, stored: bool) -> Uuid {
        let log_id = Uuid::new_v4();
        // `ocsf_logs.timestamp` has millisecond precision.
        let at = self.start - chrono::Duration::minutes(age_mins);
        let at = at.format("%Y-%m-%d %H:%M:%S%.3f");
        if stored {
            self.ch
                .query(&format!(
                    "INSERT INTO nanosiem.ocsf_logs (timestamp, id, class_uid, message, `src_endpoint.ip`) \
                     VALUES ('{at}', '{log_id}', 3002, 'event {log_id}', '{ip}')"
                ))
                .execute()
                .await
                .unwrap();
        }
        for rule in rules {
            let n = self.signals.fetch_add(1, Ordering::SeqCst) + 1;
            let inserted = self.inserted_at(n).format("%Y-%m-%d %H:%M:%S%.6f");
            self.ch
                .query(&format!(
                    "INSERT INTO nanosiem.signals (id, timestamp, rule_id, rule_name, severity, risk_score, \
                     risk_entity, matched_log_id, _inserted_at) VALUES \
                     (generateUUIDv7(), '{at}', '{rule}', 'r', 'high', 50, '{ip}', '{log_id}', '{inserted}')"
                ))
                .execute()
                .await
                .unwrap();
        }
        log_id
    }

    fn sent(&self) -> i64 {
        self.signals.load(Ordering::SeqCst)
    }

    fn inserted_at(&self, n: i64) -> DateTime<Utc> {
        self.start + chrono::Duration::seconds(n)
    }

    async fn poll(&self, hook: &dyn CaseGroupingHook) -> anyhow::Result<()> {
        SignalProcessor::poll_and_process(
            &self.pools,
            &DetectionRuleRepository::new(self.pg.clone()),
            &AlertRepository::new(self.pg.clone()),
            hook,
            &FindingLogger::with_dual_pool(&self.pools),
            &self.processor.config,
            &self.processor.watermark,
            &NoopShadowInvestigationHook,
            None,
        )
        .await
        .map(|_| ())
    }

    async fn watermark(&self) -> (DateTime<Utc>, i64) {
        sqlx::query_as("SELECT last_inserted_at, processed_count FROM signal_processor_watermarks WHERE id = 'default'")
            .fetch_one(&self.pg)
            .await
            .unwrap()
    }

    async fn counters(&self, rule: Uuid) -> Counters {
        let (matches, live): (i64, i64) = sqlx::query_as(
            "SELECT match_count::bigint, live_match_count::bigint FROM detection_rules WHERE id = $1",
        )
        .bind(rule)
        .fetch_one(&self.pg)
        .await
        .unwrap();
        let daily = sqlx::query_as(
            "SELECT COALESCE(SUM(match_count), 0)::bigint, COALESCE(SUM(alert_count), 0)::bigint \
             FROM detection_daily_stats WHERE rule_id = $1",
        )
        .bind(rule)
        .fetch_one(&self.pg)
        .await
        .unwrap();
        let alerts = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE rule_id = $1")
            .bind(rule)
            .fetch_one(&self.pg)
            .await
            .unwrap();
        Counters { matches, live, daily, alerts }
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(&self.pg).await.unwrap();
    }
}

fn serial(test: impl std::future::Future<Output = ()> + Send + 'static) {
    let _turn = CLICKHOUSE.lock().unwrap_or_else(|e| e.into_inner());
    run(test);
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn a_mixed_batch_gives_every_rule_its_own_outcome() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let per_event = f.rule("per_event", "alerting", "per_event").await;
        let grouped = f.rule("grouped", "alerting", "grouped").await;
        let live = f.rule("live", "live", "per_event").await;
        let paused = f.rule("paused", "paused", "per_event").await;
        let archived = f.rule("archived", "alerting", "per_event").await;
        sqlx::query("UPDATE detection_rules SET archived = true WHERE id = $1")
            .bind(archived)
            .execute(&f.pg)
            .await
            .unwrap();
        let deleted = Uuid::new_v4();

        // Two events of one entity in one minute, one of another entity days earlier.
        let first = f.event(&[per_event, grouped, live, paused, archived, deleted], "192.0.2.1", 0, true).await;
        f.event(&[per_event, grouped, live], "192.0.2.1", 0, true).await;
        f.event(&[per_event, grouped, live], "192.0.2.2", 3 * 24 * 60, true).await;
        // An event that is no longer stored.
        f.event(&[per_event, live], "192.0.2.3", 0, false).await;
        f.poll(&NoopCaseGroupingHook).await.unwrap();

        let c = f.counters(per_event).await;
        assert_eq!((c.matches, c.live, c.daily, c.alerts), (3, 0, (3, 3), 3), "per event");
        let c = f.counters(grouped).await;
        assert_eq!((c.matches, c.live, c.daily, c.alerts), (3, 0, (3, 2), 2), "grouped");
        let c = f.counters(live).await;
        assert_eq!((c.matches, c.live, c.daily, c.alerts), (3, 3, (3, 0), 0), "live");
        for rule in [paused, archived] {
            let c = f.counters(rule).await;
            assert_eq!((c.matches, c.live, c.daily, c.alerts), (0, 0, (0, 0), 0));
        }
        assert_eq!(f.watermark().await, (f.inserted_at(f.sent()), f.sent()));

        // Every alert carries its own event.
        let events: Vec<(serde_json::Value,)> =
            sqlx::query_as("SELECT matched_events FROM alerts WHERE rule_id = $1 ORDER BY created_at")
                .bind(per_event)
                .fetch_all(&f.pg)
                .await
                .unwrap();
        assert_eq!(events[0].0[0]["id"], first.to_string());
        assert_eq!(events[0].0[0]["message"], format!("event {first}"));
        assert_eq!(events[2].0[0]["src_endpoint.ip"], "192.0.2.2");
        f.db.drop().await;
    });
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn a_failing_signal_holds_the_watermark_and_keeps_the_work_before_it() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let good = f.rule("good", "alerting", "per_event").await;
        let failing = f.rule("failing", "alerting", "per_event").await;
        for _ in 0..3 {
            f.event(&[good], "192.0.2.1", 0, true).await;
        }
        f.event(&[failing], "192.0.2.1", 0, true).await;
        f.event(&[good], "192.0.2.1", 0, true).await;
        // SQLSTATE 53100 (disk full): the backend's fault, so the signal is held.
        f.sql(
            "CREATE FUNCTION nan6181_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             IF (SELECT name FROM detection_rules WHERE id = NEW.rule_id) = 'failing' THEN \
             RAISE EXCEPTION 'stand-in failure' USING ERRCODE = '53100'; END IF; RETURN NEW; END $$; \
             CREATE TRIGGER nan6181_fail BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION nan6181_fail()",
        )
        .await;
        for _ in 0..2 {
            f.poll(&NoopCaseGroupingHook).await.unwrap_err();
            assert_eq!(f.watermark().await, (f.inserted_at(3), 3), "held just before the failing signal");
            let c = f.counters(good).await;
            assert_eq!((c.matches, c.daily, c.alerts), (3, (3, 3), 3), "earlier work is kept, once");
            assert_eq!(f.counters(failing).await.matches, 0);
        }
        f.sql("DROP TRIGGER nan6181_fail ON alerts").await;
        f.poll(&NoopCaseGroupingHook).await.unwrap();
        assert_eq!(f.watermark().await, (f.inserted_at(5), 5));
        let c = f.counters(good).await;
        assert_eq!((c.matches, c.daily, c.alerts), (4, (4, 4), 4));
        let c = f.counters(failing).await;
        assert_eq!((c.matches, c.daily, c.alerts), (1, (1, 1), 1));
        f.db.drop().await;
    });
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn a_failed_rule_lookup_is_not_a_deleted_rule() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let rule = f.rule("rule", "alerting", "per_event").await;
        for _ in 0..2 {
            f.event(&[rule], "192.0.2.1", 0, true).await;
        }
        f.sql("ALTER TABLE detection_rules RENAME TO detection_rules_away").await;
        f.poll(&NoopCaseGroupingHook).await.unwrap_err();
        assert_eq!(f.watermark().await, (f.start, 0), "no signal may be skipped");
        f.sql("ALTER TABLE detection_rules_away RENAME TO detection_rules").await;
        f.poll(&NoopCaseGroupingHook).await.unwrap();
        assert_eq!(f.counters(rule).await.alerts, 2);
        assert_eq!(f.watermark().await, (f.inserted_at(2), 2));
        f.db.drop().await;
    });
}

/// Pauses every rule while the first alert is grouped, and takes a while doing so.
struct PauseDuringFirstAlert(PgPool);

#[async_trait::async_trait]
impl CaseGroupingHook for PauseDuringFirstAlert {
    async fn group_alert(
        &self,
        _alert: &Alert,
        _rule_name: Option<&str>,
        _permissions: Option<AlertCasePermissions>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        sqlx::query("UPDATE detection_rules SET mode = 'paused'").execute(&self.0).await.unwrap();
        sleep(Duration::from_millis(1100)).await;
        Ok(None)
    }

    fn storm_rollup_store(&self) -> Option<Arc<dyn StormRollupStore>> {
        None
    }
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn pausing_a_rule_stops_it_within_the_batch() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let rule = f.rule("noisy", "alerting", "per_event").await;
        for _ in 0..5 {
            f.event(&[rule], "192.0.2.1", 0, true).await;
        }
        f.poll(&PauseDuringFirstAlert(f.pg.clone())).await.unwrap();
        assert_eq!(f.counters(rule).await.alerts, 1, "the pause must not wait for the batch to end");
        assert_eq!(f.watermark().await, (f.inserted_at(5), 5));
        f.db.drop().await;
    });
}

/// Computed columns are not part of the fetched row, so this modifier needs one of its own.
const COLUMN_MODIFIER: &str = "prevalence_file_hash < 5";

/// Several rules match one event, and one of them needs an extra column for its risk modifier.
#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn a_shared_event_is_read_with_each_rules_own_modifier_columns() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let plain = f.rule("plain", "alerting", "per_event").await;
        let modified = f.rule("modified", "alerting", "per_event").await;
        sqlx::query("UPDATE detection_rules SET risk_modifiers = $2 WHERE id = $1")
            .bind(modified)
            .bind(serde_json::json!([{"condition": COLUMN_MODIFIER, "score": 30}]))
            .execute(&f.pg)
            .await
            .unwrap();
        for _ in 0..2 {
            f.event(&[plain, modified], "192.0.2.1", 0, true).await;
        }
        f.poll(&NoopCaseGroupingHook).await.unwrap();
        for (rule, has_column) in [(plain, false), (modified, true)] {
            let found: Vec<bool> =
                sqlx::query_scalar("SELECT matched_events->0 ? 'prevalence_file_hash' FROM alerts WHERE rule_id = $1")
                    .bind(rule)
                    .fetch_all(&f.pg)
                    .await
                    .unwrap();
            assert_eq!(found, [has_column; 2]);
        }
        f.db.drop().await;
    });
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn a_backlog_drains_without_waiting_between_full_batches() {
    serial(async {
        let config = SignalProcessorConfig { batch_size: 2, poll_interval_ms: 600_000, ..Default::default() };
        let f = Fixture::new(config).await;
        let rule = f.rule("rule", "alerting", "per_event").await;
        for _ in 0..7 {
            f.event(&[rule], "192.0.2.1", 0, true).await;
        }
        let task = f.processor.start().await.unwrap();
        let drained = tokio::time::timeout(Duration::from_secs(60), async {
            while f.watermark().await.1 < 7 {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        task.abort();
        assert!(drained.is_ok(), "a full batch must be followed by the next one at once");
        assert_eq!(f.counters(rule).await.alerts, 7);
        f.db.drop().await;
    });
}

#[test]
#[ignore = "requires a disposable PostgreSQL + ClickHouse"]
fn counters_of_a_rule_deleted_meanwhile_do_not_cost_the_others_theirs() {
    serial(async {
        let f = Fixture::new(SignalProcessorConfig::default()).await;
        let rule = f.rule("rule", "alerting", "per_event").await;
        let mut stats = crate::detection::nano_signals::hooks::CoalescedRuleStats::default();
        stats.record_alerting(rule, Utc::now().date_naive(), 3, 2);
        stats.record_live(Uuid::new_v4(), Utc::now().date_naive(), 1);
        stats.flush(&DetectionRuleRepository::new(f.pg.clone())).await;
        let c = f.counters(rule).await;
        assert_eq!((c.matches, c.daily), (3, (3, 2)));
        f.db.drop().await;
    });
}

fn signal(rule_id: Uuid, minutes: i64) -> ClickHouseSignal {
    ClickHouseSignal {
        id: Uuid::new_v4(),
        timestamp: DateTime::from_timestamp(1_800_000_000 + minutes * 60, 0).unwrap(),
        rule_id,
        rule_name: "r".into(),
        severity: "high".into(),
        risk_score: 50,
        risk_entity: String::new(),
        matched_log_id: Uuid::new_v4(),
        metadata: "{}".into(),
        inserted_at: Utc::now(),
    }
}

#[test]
fn log_groups_stay_narrow_and_skip_rules_that_read_no_log() {
    let rule = |id: u128, mode, modifier: Option<&str>| {
        let mut rule = super::tests::d13_test_rule(mode, AlertMode::PerEvent);
        rule.id = Uuid::from_u128(id);
        let modifier = modifier.map(|c| RiskModifier { condition: c.to_string(), score: 10 });
        rule.risk_modifiers = sqlx::types::Json(modifier.into_iter().collect());
        (rule.id, Arc::new(rule))
    };
    let rules = HashMap::from([
        rule(1, RuleMode::Alerting, None),
        rule(2, RuleMode::Live, None),
        rule(3, RuleMode::Alerting, Some(COLUMN_MODIFIER)),
        rule(4, RuleMode::Paused, None),
    ]);
    let id = Uuid::from_u128;
    let signals = [
        signal(id(1), 90),
        signal(id(2), 0),
        signal(id(1), 60),
        signal(id(3), 10),
        signal(id(4), 10),
        signal(id(5), 10),
    ];
    let profile = nanosiem_core::schema::OcsfProfile::new();
    let groups = batch::group_signals(&profile, &signals, &rules);
    let members: Vec<Vec<Uuid>> = groups.iter().map(|g| g.signals.iter().map(|s| s.id).collect()).collect();
    assert_eq!(
        members,
        [vec![signals[1].id, signals[2].id], vec![signals[3].id], vec![signals[0].id]],
        "one hour at most, one set of modifier columns, no paused or missing rule"
    );
    assert!(groups[0].modifier_cols.is_empty() && groups[1].modifier_cols.len() == 1);
}
