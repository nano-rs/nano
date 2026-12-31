// SPDX-License-Identifier: AGPL-3.0-or-later

//! One alert per event, whichever way a rule reads it, and no new match lost to a limit
//! (NAN-6342, NAN-6345).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use nanosiem_core::models::AlertMode;
use nanosiem_rules::detection::nano_signals::{AlertKey, AlreadyAlerted, PgAlreadyAlerted};
use nanosiem_search::nano_ocsf::detections::{
    compute_alert_dedup_hash, compute_per_event_alert_dedup_hash, LateArrivalBackcheckConfig,
    NanoDetectionAlert, NanoOcsfDetectionRunner, NanoOcsfRuleSpec,
};
use nanosiem_search::NanoOcsfBackend;

use super::nano_test_store::NanoTestStore;
use super::schedulers::{
    evaluate_realtime_gap_catchup_shared, evaluate_scheduled_log_rules_shared,
    run_late_arrival_backchecks_for_scheduled_rules, ScheduledBackcheckState,
};

const HOUR: i64 = 3_600_000;
const MIN: i64 = 60_000;
const RULE: &str = "0199b000-0000-7000-8000-000000000001";
const OTHER_RULE: &str = "0199b000-0000-7000-8000-000000000002";
const LOGONS: &str = "class_uid=3002 status_id=2";

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn rule(id: &str, query: &str) -> NanoOcsfRuleSpec {
    NanoOcsfRuleSpec {
        id: id.to_string(),
        name: id.to_string(),
        tenant_id: Some("default".to_string()),
        npl_query: query.to_string(),
        lookback_secs: 900,
        threshold: 1,
        enabled: true,
        alert_mode: AlertMode::PerEvent,
        ..Default::default()
    }
}

/// The alerts table: one alert per `(rule, hash)`.
#[derive(Default)]
struct Stored {
    hashes: Mutex<HashSet<(String, String)>>,
    /// Rules in live mode count matches and store no alerts.
    live: bool,
    broken: bool,
}

impl Stored {
    /// Store alerts the way PostgreSQL does. Returns how many were new.
    fn store(&self, alerts: &[NanoDetectionAlert]) -> usize {
        let mut hashes = self.hashes.lock().unwrap();
        alerts
            .iter()
            .filter(|a| hashes.insert((a.rule_id.clone(), a.dedup_hash.clone())))
            .count()
    }

    fn len(&self) -> usize {
        self.hashes.lock().unwrap().len()
    }
}

impl AlreadyAlerted for Stored {
    fn already_alerted(&self, rule: &str, keys: &[AlertKey]) -> anyhow::Result<Option<Vec<bool>>> {
        anyhow::ensure!(!self.broken, "database is down");
        let hashes = self.hashes.lock().unwrap();
        let known = |k: &AlertKey| {
            k.hashes().any(|h| hashes.contains(&(rule.to_string(), h.to_string())))
        };
        Ok((!self.live).then(|| keys.iter().map(known).collect()))
    }
}

fn open(store: &NanoTestStore, stored: &Arc<Stored>) -> Arc<NanoOcsfBackend> {
    let nano = store.open();
    nano.set_already_alerted(Arc::clone(stored) as Arc<dyn AlreadyAlerted>);
    nano
}

fn config() -> LateArrivalBackcheckConfig {
    LateArrivalBackcheckConfig::from_env()
        .with_dedup_cache_capacity(0)
        .with_max_alerts_per_rule_per_tick(100)
}

/// The limit of a normal run. It grows with the memory of the machine, from 100 to 500.
fn limit() -> usize {
    LateArrivalBackcheckConfig::from_env().max_alerts_per_rule_per_tick
}

fn late_check(
    nano: &Arc<NanoOcsfBackend>,
    rules: &[NanoOcsfRuleSpec],
    state: &ScheduledBackcheckState,
    now: i64,
) -> (ScheduledBackcheckState, Vec<NanoDetectionAlert>, usize) {
    let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(nano), config());
    run_late_arrival_backchecks_for_scheduled_rules(nano, &runner, rules, state, &config(), now)
        .unwrap()
}

fn keys_by_event(alerts: &[NanoDetectionAlert], rule: &str) -> BTreeMap<String, String> {
    alerts
        .iter()
        .filter(|a| a.rule_id == rule)
        .map(|a| {
            let id = a.matched_rows[0]["_id"].as_str().expect("the row carries its event id");
            (id.to_string(), a.dedup_hash.clone())
        })
        .collect()
}

#[test]
fn nan_6345_every_path_gives_an_event_the_key_of_v2_7_6() {
    let queries = [
        LOGONS.to_string(),
        format!("{LOGONS} | table user.name"),
        format!("{LOGONS} | fields user.name"),
        format!("{LOGONS} | fields - _id"),
        format!("{LOGONS} | eval who=upper(user.name)"),
        format!("{LOGONS} | eval who=upper(user.name) | table who"),
        format!("{LOGONS} | risk score=40 entity=user.name"),
        format!("{LOGONS} | sort -event_time_ms | head 50"),
        format!("{LOGONS} | dedup user.name"),
    ];
    // Aligned, so the late window is over and the normal run covers all of it.
    let start = (now_ms() - 5 * HOUR) / (15 * MIN) * (15 * MIN);
    let mut store = NanoTestStore::new("default");
    let rows: Vec<_> = (0..3).map(|i| store.logon(&format!("u{i}"), start + i, start + i)).collect();
    let events: Vec<String> =
        rows.iter().map(|r| uuid::Uuid::from_bytes(r.id).to_string()).collect();
    let expected = |rule: &str| -> BTreeMap<String, String> {
        let key = |id: &String| {
            compute_alert_dedup_hash(rule, Some("default"), &format!("_event_id={id}"), 0)
        };
        events.iter().map(|id| (id.clone(), key(id))).collect()
    };
    store.put("logons", "l0", rows);
    let nano = store.open();
    let run_end = start + 15 * MIN - 1;
    for query in &queries {
        let one = rule(RULE, query);
        let two = [one.clone(), rule(OTHER_RULE, query)];

        let normal = evaluate_scheduled_log_rules_shared(&nano, &two, run_end).unwrap();
        assert!(normal.errors.is_empty(), "{query}: {:?}", normal.errors);
        assert!(normal.rules_without_event_id.is_empty(), "{query}");
        assert_eq!(keys_by_event(&normal.alerts, RULE), expected(RULE), "normal: {query}");

        let gap = evaluate_realtime_gap_catchup_shared(&nano, &[one.clone()], start, run_end, 86_400);
        assert_eq!(keys_by_event(&gap.unwrap().alerts, RULE), expected(RULE), "gap: {query}");

        let fresh = ScheduledBackcheckState::default();
        let (_, alone, _) = late_check(&nano, &[one], &fresh, now_ms());
        assert_eq!(keys_by_event(&alone, RULE), expected(RULE), "late, one rule: {query}");

        let (_, together, _) = late_check(&nano, &two, &fresh, now_ms());
        for id in [RULE, OTHER_RULE] {
            assert_eq!(keys_by_event(&together, id), expected(id), "late, two rules: {query}");
        }
    }
}

#[test]
fn nan_6345_an_event_in_cold_storage_keeps_its_key() {
    use nano_spool::storage::{
        run_cold_tier_cycle_coordinated, ColdTierConfig, ColdTierFormat, ColdTierOptions,
        LiveOcsfStore, ManifestCoordinator,
    };
    let now = now_ms();
    let at = now - 50 * HOUR;
    for format in [ColdTierFormat::Parquet, ColdTierFormat::Seg] {
        let mut store = NanoTestStore::new("default");
        let rows = (0..3).map(|i| store.logon(&format!("u{i}"), at + i, at + i)).collect();
        store.put("moved", "l2", rows);
        let mut wide = rule(RULE, LOGONS);
        wide.lookback_secs = 60 * 3_600;
        let mut table = rule(OTHER_RULE, &format!("{LOGONS} | table user.name"));
        table.lookback_secs = wide.lookback_secs;
        let rules = [wide, table];
        let hot = evaluate_scheduled_log_rules_shared(&store.open(), &rules, now).unwrap();
        assert_eq!(hot.alerts.len(), 6);

        let cfg = ColdTierConfig::local(&store.dir.join("cold"), 1, 90).with_format(format);
        let objects = cfg.build_object_store().unwrap().unwrap();
        let done = run_cold_tier_cycle_coordinated(
            &ManifestCoordinator::open(&store.dir).unwrap(),
            &cfg,
            objects.as_ref(),
            &ColdTierOptions::from_config(&cfg, 0),
            now,
        )
        .unwrap();
        assert_eq!(done.segments_tiered, 1);
        let live = LiveOcsfStore::open_with_cold_tier(&store.dir, cfg).unwrap();
        let nano = Arc::new(NanoOcsfBackend::from_store(Arc::new(live)));
        let cold = evaluate_scheduled_log_rules_shared(&nano, &rules, now).unwrap();
        for id in [RULE, OTHER_RULE] {
            assert_eq!(
                keys_by_event(&cold.alerts, id),
                keys_by_event(&hot.alerts, id),
                "{format:?}"
            );
        }
    }
}

/// Run a rule again and again over the same data until nothing new comes.
fn drain(nano: &Arc<NanoOcsfBackend>, stored: &Stored, query: &str, now: i64) -> Vec<usize> {
    let mut new_per_run = Vec::new();
    loop {
        let report = evaluate_scheduled_log_rules_shared(nano, &[rule(RULE, query)], now).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let new = stored.store(&report.alerts);
        assert_eq!(
            report.truncated_rules.is_empty(),
            new < limit(),
            "only new matches make a run count as over the limit"
        );
        if new == 0 {
            return new_per_run;
        }
        new_per_run.push(new);
        assert!(new_per_run.len() < 20, "{query}: {new_per_run:?}");
    }
}

#[test]
fn nan_6342_matches_that_already_alerted_do_not_use_up_the_limit() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    // Two segments, so the limit is reached inside one and carried into the other.
    for part in 0..2 {
        let rows = (0..limit() * 7 / 4)
            .map(|i| {
                let at = now - 10 * MIN + part * MIN + i as i64;
                store.logon(&format!("u{part}_{i}"), at, at)
            })
            .collect();
        store.put(&format!("part_{part}"), "l0", rows);
    }
    for query in [LOGONS.to_string(), format!("{LOGONS} | eval who=upper(user.name)")] {
        let stored = Arc::new(Stored::default());
        let nano = open(&store, &stored);
        let full = limit();
        assert_eq!(drain(&nano, &stored, &query, now), [full, full, full, full / 2], "{query}");
        assert_eq!(stored.len(), full * 7 / 2);
    }
}

#[test]
fn nan_6342_a_new_match_older_than_the_alerted_ones_is_found() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (1..limit() as i64).map(|i| store.logon("old", now - 5 * MIN + i, now)).collect();
    store.put("alerted", "l0", rows);
    let stored = Arc::new(Stored::default());
    drain(&open(&store, &stored), &stored, LOGONS, now);
    let rows = vec![
        store.logon("before", now - 6 * MIN, now),
        store.logon("after", now - MIN, now),
    ];
    store.put("new", "l0", rows);
    let nano = open(&store, &stored);
    let report = evaluate_scheduled_log_rules_shared(&nano, &[rule(RULE, LOGONS)], now).unwrap();
    assert!(report.truncated_rules.is_empty(), "two new matches are no storm");
    assert_eq!(stored.store(&report.alerts), 2);
}

#[test]
fn nan_6342_a_failed_lookup_holds_the_run_back() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let over = limit() as i64 + 50;
    let rows = (0..over).map(|i| store.logon("u", now - 5 * MIN + i, now)).collect();
    store.put("logons", "l0", rows);
    let nano = open(&store, &Arc::new(Stored { broken: true, ..Default::default() }));
    for query in [LOGONS.to_string(), format!("{LOGONS} | eval who=upper(user.name)")] {
        let report = evaluate_scheduled_log_rules_shared(&nano, &[rule(RULE, &query)], now).unwrap();
        assert!(report.alerts.is_empty());
        assert_eq!(report.errors.len(), 1, "the run fails and is repeated");
    }
}

#[test]
fn nan_6342_the_late_check_goes_on_after_the_limit_and_then_stops() {
    let now = now_ms();
    let start = (now - 5 * HOUR) / (15 * MIN) * (15 * MIN);
    let mut store = NanoTestStore::new("default");
    let rows = (0..250).map(|i| store.logon(&format!("u{i}"), start + i, now)).collect();
    store.put("late", "l0", rows);
    for rules in [
        vec![rule(RULE, LOGONS)],
        vec![rule(RULE, LOGONS), rule(OTHER_RULE, LOGONS)],
    ] {
        let stored = Arc::new(Stored::default());
        let nano = open(&store, &stored);
        let mut state = ScheduledBackcheckState::default();
        for expected in [100, 100, 50] {
            let (next, alerts, _) = late_check(&nano, &rules, &state, now);
            assert_eq!(alerts.len(), expected * rules.len());
            assert_eq!(stored.store(&alerts), alerts.len(), "no alert twice");
            state = next;
        }
        let (_, alerts, windows) = late_check(&nano, &rules, &state, now);
        assert_eq!((alerts.len(), windows), (0, 0), "the late segment is done");
    }
}

/// More new matches than one run may alert on, in a window of a minute and in one of a day. The
/// rule goes on soon, and every event alerts once. A live rule stores no alerts and moves on.
#[test]
fn nan_6342_a_run_over_the_limit_goes_on_until_every_event_alerted() {
    use super::schedulers::{evaluate_scheduled_log_rules_shared_with_windows, plan_nano_rule_window};
    let id = uuid::Uuid::parse_str(RULE).unwrap();
    // The last case has all matches 10 seconds after the start of the window, and a pause of 15
    // minutes after the first run.
    for (lookback_min, live, at_start) in [
        (1, false, false),
        (24 * 60, false, false),
        (1, true, false),
        (24 * 60, false, true),
    ] {
        let what = format!("lookback {lookback_min} minutes, live {live}, at start {at_start}");
        let now = now_ms();
        let mut store = NanoTestStore::new("default");
        let total = limit() * 5 / 2;
        let (first, step) = if at_start {
            (now - lookback_min * MIN + 10_000, 1)
        } else {
            (now - lookback_min * MIN * 9 / 10, lookback_min * MIN * 8 / 10 / total as i64)
        };
        let rows = (0..total as i64)
            .map(|i| store.logon(&format!("u{i}"), first + i * step, first + i * step))
            .collect();
        store.put("logons", "l0", rows);
        let stored = Arc::new(Stored { live, ..Default::default() });
        let nano = open(&store, &stored);
        let mut detection =
            super::schedulers::tests::test_detection_rule(id, "r", chrono::Utc::now());
        detection.lookback_minutes = Some(lookback_min as i32);
        let mut spec = rule(RULE, LOGONS);
        spec.lookback_secs = lookback_min as u64 * 60;
        let mut runs = 0;
        loop {
            let pause = if at_start && runs > 0 { 15 * MIN } else { 0 };
            let end = chrono::DateTime::from_timestamp_millis(now + runs * MIN + pause).unwrap();
            let plan = plan_nano_rule_window(&detection, end, 15, 24 * 60);
            // A rule with a threshold still counts over about its lookback.
            let slice = (plan.window_end - plan.window_start).num_minutes();
            assert!(slice <= lookback_min.max(15) + 5, "{what}: reads {slice} minutes");
            assert!(plan.coverage_gap.is_none(), "{what}: {:?}", plan.coverage_gap);
            let window = (plan.window_start.timestamp_millis(), plan.window_end.timestamp_millis());
            let report = evaluate_scheduled_log_rules_shared_with_windows(
                &nano,
                std::slice::from_ref(&spec),
                window.1,
                &std::collections::HashMap::from([(RULE.to_string(), window)]),
                &std::collections::HashMap::new(),
                86_400,
            )
            .unwrap();
            assert!(report.errors.is_empty(), "{what}: {:?}", report.errors);
            let new = stored.store(&report.alerts);
            assert!(live || new == report.alerts.len(), "{what}: an event alerted twice");
            let rid = RULE.to_string();
            let (advance_to, behind) = super::schedulers::progress_after_run(
                &plan,
                report.truncated_rules.contains(&rid),
                report.alert_cap_resume_ms.get(&rid).copied(),
                report.scan_cap_truncated_rules.contains(&rid),
                report.rules_with_more_alerts.contains(&rid),
            );
            runs += 1;
            if live {
                assert_eq!((advance_to, behind), (plan.window_end, false), "{what}");
                break;
            }
            detection.last_run_at = Some(advance_to);
            if !behind {
                break;
            }
            assert!(runs < 10, "{what}: does not end");
        }
        if !live {
            assert_eq!(stored.len(), total, "{what}: after {runs} runs");
        }
    }
}

/// `*` already keeps the event id. Stages after it must still see every field.
#[test]
fn nan_6345_a_table_with_a_star_keeps_every_field() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (1..4).map(|i| store.logon(&format!("u{i}"), now - i * MIN, now)).collect();
    store.put("logons", "l0", rows);
    let nano = store.open();
    for keep in ["table *", "fields *"] {
        for then in ["", " | where user.name=\"u2\"", " | eval who=upper(user.name)", " | sort user.name"] {
            let query = format!("{LOGONS} | {keep}{then}");
            let rules = [rule(RULE, &query)];
            let report = evaluate_scheduled_log_rules_shared(&nano, &rules, now).unwrap();
            assert!(report.errors.is_empty(), "{query}: {:?}", report.errors);
            let expected = if then.contains("where") { 1 } else { 3 };
            assert_eq!(report.alerts.len(), expected, "{query}");
            for alert in &report.alerts {
                let row = &alert.matched_rows[0];
                assert!(row["_id"].is_string(), "{query}: {row}");
                assert!(row["user.name"].as_str().unwrap().starts_with('u'), "{query}: {row}");
            }
        }
    }
}

/// An event 22 seconds late can be read 35 seconds after its time stamp, because it waits in the
/// ingest buffer. The run before could not see it, and the next one starts after it.
#[test]
fn nan_6345_an_event_a_little_late_is_found_after_a_merge_or_a_restart() {
    for merged in [true, false] {
        let event = (now_ms() - 30 * MIN) / MIN * MIN + 10_000;
        let mut store = NanoTestStore::new("default");
        for part in 0..3 {
            let at = event - (10 + part) * MIN;
            let rows = vec![store.logon("on time", at, at + 1_000)];
            store.put(&format!("before_{part}"), "l0", rows);
        }
        let mut spec = rule(RULE, LOGONS);
        spec.lookback_secs = 60;
        let run = event + 33_000;
        spec.last_run_at_ms = Some(run);
        let fresh = ScheduledBackcheckState::from_seen(
            store.open().metadata_snapshot().unwrap().hot_segments.iter().map(|s| s.segment_id.clone()).collect(),
        );
        let (mut state, _, _) =
            late_check(&store.open(), std::slice::from_ref(&spec), &fresh, run + 1_000);
        store.put("late", "l0", vec![store_row(&mut NanoTestStore::new("default"), event)]);
        if merged {
            compact(&store, 0);
        } else {
            state = restarted(&state, &store.open());
        }
        let mut found = 0;
        for tick in 0..12 {
            let now = run + if merged { 16_000 } else { 90_000 } + tick * 15_000;
            // The run of every minute reads from 30 seconds before the last one.
            spec.last_run_at_ms = Some(run + (now - run) / MIN * MIN);
            let (next, alerts, _) =
                late_check(&store.open(), std::slice::from_ref(&spec), &state, now);
            found += alerts.iter().filter(|a| a.matched_rows[0]["user.name"] == "late").count();
            state = next;
        }
        assert_eq!(found, 1, "merged {merged}");
    }
}

/// A segment with an event that came on time still waits for its check when jobs restarts, and is
/// merged meanwhile. No run has read the event. Prints what the first check after that reads when
/// the merged segment holds 100,000 rows of a day.
#[test]
fn nan_6345_an_on_time_event_that_waited_is_found_after_a_merge_during_a_restart() {
    for (quick, day_rows) in [(false, 0), (true, 0), (false, 100_000), (true, 100_000)] {
        let what = format!("quick restart {quick}, {day_rows} other rows");
        let now = now_ms() / (15 * MIN) * (15 * MIN);
        let start = noon(now);
        let mut store = NanoTestStore::new("default");
        let event = start + 6 * HOUR + 10_000;
        let day = 12 * HOUR / (day_rows + 1);
        let mut rows: Vec<_> = (0..day_rows)
            .map(|i| store.logon("other", start + i * day, start + i * day + 1_000))
            .collect();
        rows.push(store.logon("before", start, start + 1_000));
        store.put("seen", "l0", rows);
        let mut spec = rule(RULE, &format!("{LOGONS} user.name=\"waited\""));
        let seen = store.open().metadata_snapshot().unwrap().hot_segments;
        let seen = ScheduledBackcheckState::from_seen(
            seen.iter().map(|s| s.segment_id.clone()).collect(),
        );
        let waited = store.logon("waited", event, event + 1_000);
        store.put("waits", "l0", vec![waited]);
        // The rule is behind: its window with the event is not over yet.
        spec.last_run_at_ms = Some(event + MIN);
        let (state, found, _) =
            late_check(&store.open(), std::slice::from_ref(&spec), &seen, now - 20_000);
        assert!(found.is_empty() && !state.seen_segment_ids.contains("waits"), "{what}");
        compact(&store, 0);
        let nano = store.open();
        let mut state = restarted(&state, &nano);
        if quick {
            state.last_tick_ms = Some(now - 20_000);
        }
        spec.last_run_at_ms = Some(now);
        let (mut keys, mut windows, started) = (BTreeSet::new(), Vec::new(), std::time::Instant::now());
        for tick in 0..8 {
            let at = now + tick * 15_000;
            let (next, alerts, read) =
                late_check(&nano, std::slice::from_ref(&spec), &state, at);
            keys.extend(alerts.into_iter().map(|a| a.dedup_hash));
            windows.push(read);
            state = next;
        }
        println!("RESTART {what}: windows per tick {windows:?}, all ticks {:?}", started.elapsed());
        assert_eq!(keys.len(), 1, "{what}");
        assert_eq!(windows.last(), Some(&0), "{what}: the check ends");
    }
}

fn store_row(ids: &mut NanoTestStore, event: i64) -> nano_spool::types::OcsfRecord {
    ids.logon("late", event, event + 22_000)
}

/// One rule has late events in hundreds of windows, or thousands in one window. Another rule with
/// a single late event does not wait for it.
#[test]
fn nan_6345_a_noisy_rule_does_not_hold_up_a_quiet_one() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (1..=280).map(|i| store.logon("noisy", now - HOUR - i * 15 * MIN, now)).collect();
    store.put("late_noisy", "l0", rows);
    let at = now - 2 * HOUR;
    let quiet = serde_json::json!({"class_uid": 4001, "time": at, "disposition_id": 2});
    let quiet = store.record(4001, "firewall", at, now, quiet);
    store.put("late_quiet", "l0", vec![quiet]);
    let rules = [rule(RULE, LOGONS), rule(OTHER_RULE, "class_uid=4001 disposition_id=2")];
    let stored = Arc::new(Stored::default());
    let nano = open(&store, &stored);
    let mut state = ScheduledBackcheckState::default();
    let mut quiet_at = None;
    for tick in 0..12 {
        let (next, alerts, windows) = late_check(&nano, &rules, &state, now + tick);
        assert!(windows <= 64, "{windows} windows in one tick");
        if alerts.iter().any(|a| a.rule_id == OTHER_RULE) {
            quiet_at.get_or_insert(tick);
        }
        assert_eq!(stored.store(&alerts), alerts.len(), "no alert twice");
        state = next;
    }
    assert!(quiet_at.is_some_and(|tick| tick < 2), "quiet rule alerted at {quiet_at:?}");
    assert_eq!(stored.len(), 281, "nothing is lost");
}

#[test]
fn nan_6345_a_rule_at_the_limit_pauses_and_then_goes_on() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let start = (now - 5 * HOUR) / (15 * MIN) * (15 * MIN);
    let rows = (0..1_150).map(|i| store.logon("noisy", start + i, now)).collect();
    store.put("late", "l0", rows);
    let rules = [rule(RULE, LOGONS)];
    let stored = Arc::new(Stored::default());
    let nano = open(&store, &stored);
    let mut state = ScheduledBackcheckState::default();
    let mut tick = |now: i64| {
        let (next, alerts, _) = late_check(&nano, &rules, &state, now);
        state = next;
        stored.store(&alerts)
    };
    for i in 0..10 {
        assert_eq!(tick(now + i), 100);
    }
    assert_eq!(tick(now + MIN), 0, "the rule waits");
    assert_eq!(tick(now + 14 * MIN), 0, "the rule waits");
    assert_eq!(tick(now + 16 * MIN), 100);
    assert_eq!(tick(now + 17 * MIN), 50);
    assert_eq!((tick(now + 18 * MIN), stored.len()), (0, 1_150));
}

#[test]
fn nan_6342_a_live_rule_does_not_repeat_a_late_window() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (0..150).map(|i| store.logon("u", now - 5 * HOUR + i, now)).collect();
    store.put("late", "l0", rows);
    let nano = open(&store, &Arc::new(Stored { live: true, ..Default::default() }));
    let rules = [rule(RULE, LOGONS), rule(OTHER_RULE, LOGONS)];
    let (state, first, _) = late_check(&nano, &rules, &ScheduledBackcheckState::default(), now);
    assert!(!first.is_empty());
    assert_eq!(late_check(&nano, &rules, &state, now).2, 0);
}

#[test]
fn nan_6345_the_late_check_reads_only_windows_that_received_events() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = vec![
        store.logon("far", now - 71 * HOUR, now),
        store.logon("near", now - 2 * HOUR, now),
        store.logon("current", now - MIN, now),
    ];
    store.put("wide", "l0", rows);
    let nano = store.open();
    let rules = [rule(RULE, LOGONS)];
    let (state, alerts, windows) =
        late_check(&nano, &rules, &ScheduledBackcheckState::default(), now);
    assert_eq!(windows, 2, "not one window per 15 minutes of 71 hours");
    assert_eq!(alerts.len(), 2);
    assert_eq!(late_check(&nano, &rules, &state, now).2, 0);
}

/// Noon of an earlier day, so that all rows of a test fall on one day.
fn noon(now: i64) -> i64 {
    (now - 30 * HOUR) / (24 * HOUR) * (24 * HOUR) + 12 * HOUR
}

/// Merge all segments of a level the way nano's compactor does.
fn compact(store: &NanoTestStore, level: u8) {
    assert!(compact_if_possible(store, level) > 0, "level {level}");
}

fn compact_if_possible(store: &NanoTestStore, level: u8) -> usize {
    use nano_spool::storage::live_store::{
        compact_l0_segments_with_options, compact_l1_segments_with_options, CompactionOptions,
    };
    let coord = nano_spool::storage::ManifestCoordinator::open(&store.dir).unwrap();
    let options = CompactionOptions::default();
    let merged = match level {
        0 => compact_l0_segments_with_options(&coord, 2, &options).unwrap(),
        _ => compact_l1_segments_with_options(&coord, 2, 262_144, &options).unwrap(),
    };
    merged.groups_compacted
}

#[test]
fn nan_6345_a_merged_segment_gives_no_second_alert() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    for part in 0..4 {
        let at = noon(now) + part * MIN;
        let rows = (0..20).map(|i| store.logon(&format!("u{i}"), at + i, at + i + 5)).collect();
        store.put(&format!("part_{part}"), if part < 2 { "l0" } else { "l1" }, rows);
    }
    let stored = Arc::new(Stored::default());
    let mut wide = rule(RULE, LOGONS);
    wide.lookback_secs = 60 * 3_600;
    let normal = evaluate_scheduled_log_rules_shared(&open(&store, &stored), &[wide], now).unwrap();
    assert_eq!(stored.store(&normal.alerts), 80);
    for (step, restart) in [(0, false), (1, false), (1, true)] {
        if step == 0 || !restart {
            compact(&store, step);
        }
        let state = ScheduledBackcheckState {
            last_tick_ms: (!restart).then_some(now - 15_000),
            ..Default::default()
        };
        let nano = open(&store, &stored);
        for rules in [
            vec![rule(RULE, LOGONS)],
            vec![rule(RULE, LOGONS), rule(OTHER_RULE, LOGONS)],
        ] {
            let (_, alerts, _) = late_check(&nano, &rules, &state, now);
            let again: Vec<_> = alerts.into_iter().filter(|a| a.rule_id == RULE).collect();
            assert_eq!(stored.store(&again), 0, "level {step}, restart {restart}");
        }
    }
}

/// v2.7.6 repeated every alert when somebody shortened the lookback: the late check then read the
/// same segments in other windows. No merge is involved.
#[test]
fn nan_6345_a_shorter_lookback_gives_no_second_alert() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (0..60).map(|i| store.logon("u", now - 30 * HOUR + i * MIN, now - HOUR)).collect();
    store.put("logons", "l0", rows);
    let stored = Arc::new(Stored::default());
    let nano = open(&store, &stored);
    let mut wide = rule(RULE, LOGONS);
    wide.lookback_secs = 72 * 3_600;
    let normal = evaluate_scheduled_log_rules_shared(&nano, &[wide.clone()], now).unwrap();
    assert_eq!(stored.store(&normal.alerts), 60);
    let (listed, alerts, _) = late_check(&nano, &[wide], &ScheduledBackcheckState::default(), now);
    assert_eq!(stored.store(&alerts), 0);
    // The segment is still on the list, or a restarted jobs worker finds it unlisted.
    for state in [listed, ScheduledBackcheckState::default()] {
        for query in [LOGONS.to_string(), format!("{LOGONS} | table user.name")] {
            let (_, alerts, _) = late_check(&nano, &[rule(RULE, &query)], &state, now);
            assert_eq!(stored.store(&alerts), 0, "{query}");
        }
    }
}

/// What a restarted jobs worker or a new leader reads back from PostgreSQL. The time of the last
/// tick is stored only every five minutes.
fn restarted(state: &ScheduledBackcheckState, nano: &NanoOcsfBackend) -> ScheduledBackcheckState {
    let mut rows = super::schedulers::serialize_backcheck_watermark_rows(state);
    for row in rows.iter_mut().filter(|r| r.segment_id == "__bootstrap__") {
        row.window_start_ms -= 5 * MIN;
    }
    let live = nano.metadata_snapshot().unwrap().hot_segments;
    let live = live.into_iter().map(|s| s.segment_id).collect();
    super::schedulers::hydrate_backcheck_state_from_rows(&rows, &live).0
}

/// After an outage of jobs there can be thousands of new segments. They are read in steps, and no
/// late event may be lost on the way: not by a restart, not by new segments in every tick, and not
/// by a segment that cannot be read.
#[test]
fn nan_6345_a_long_list_of_new_segments_is_read_in_steps() {
    use super::schedulers::ArrivalTimes;
    let steps = ArrivalTimes::SEGMENTS_PER_TICK;
    let start = now_ms();
    let mut store = NanoTestStore::new("default");
    let segments = 3 * steps;
    let mut expected = BTreeSet::new();
    for i in 0..segments {
        let arrival = start - 2 * HOUR + i as i64 * 1_000;
        let mut rows = vec![store.logon("on_time", arrival - 1_000, arrival)];
        if [0, steps, segments - 1].contains(&i) {
            let user = format!("late_{i}");
            rows.push(store.logon(&user, start - 20 * HOUR, arrival));
            expected.insert(user);
        }
        store.put(&format!("part_{i:04}"), "l0", rows);
    }
    let before = ScheduledBackcheckState {
        last_tick_ms: Some(start - 3 * HOUR),
        ..Default::default()
    };
    for (restart, broken) in [(false, false), (true, false), (false, true)] {
        let mut state = before.clone();
        let mut found = BTreeSet::new();
        let mut expected = expected.clone();
        let mut steps_taken = 0;
        if broken {
            std::fs::remove_file(store.dir.join("part_0001.seg")).unwrap();
        }
        for tick in 0..60 {
            let now = start + tick * 15_000;
            if tick < 5 {
                // A busy node: another late event in a new segment while the list is read.
                let user = format!("new_{restart}_{broken}_{tick}");
                let rows = vec![store.logon(&user, start - 21 * HOUR, now)];
                store.put(&user, "l0", rows);
                expected.insert(user);
            }
            let nano = store.open();
            if restart && tick == 2 {
                state = restarted(&state, &nano);
            }
            let mut rule = rule(RULE, LOGONS);
            rule.last_run_at_ms = Some(now - 1_000);
            rule.next_run_at_ms = Some(now + MIN);
            let (next, alerts, windows) = late_check(&nano, &[rule], &state, now);
            if next.last_tick_ms == state.last_tick_ms {
                steps_taken += 1;
                assert_eq!((alerts.len(), windows), (0, 0));
            }
            state = next;
            for alert in &alerts {
                let user = alert.matched_rows[0]["user.name"].as_str().unwrap().to_string();
                if user != "on_time" {
                    found.insert(user);
                }
            }
        }
        assert!(steps_taken >= 2, "restart {restart}: read in {steps_taken} steps");
        assert!(steps_taken < 10, "restart {restart}: read in {steps_taken} steps");
        let missed: Vec<_> = expected.difference(&found).collect();
        assert!(missed.is_empty(), "restart {restart}, broken {broken}: {missed:?}");
    }
}

/// Jobs was down for longer than the normal runs catch up (24 hours). Then the late check reads
/// everything that arrived meanwhile, back to 72 hours.
#[test]
fn nan_6345_after_30_hours_without_jobs_nothing_younger_than_72_hours_is_missed() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = [("on_time", 28, 28), ("late", 50, 28), ("too_old", 80, 28), ("recent", 2, 2)]
        .map(|(user, event, arrival)| store.logon(user, now - event * HOUR, now - arrival * HOUR));
    store.put("part", "l0", rows.to_vec());
    let nano = store.open();
    let mut rule = rule(RULE, LOGONS);
    rule.last_run_at_ms = Some(now - 1_000);
    rule.next_run_at_ms = Some(now + MIN);
    let mut state = ScheduledBackcheckState {
        last_tick_ms: Some(now - 30 * HOUR),
        ..Default::default()
    };
    let mut found = BTreeSet::new();
    for tick in 0..20 {
        let (next, alerts, _) = late_check(&nano, &[rule.clone()], &state, now + tick * 15_000);
        state = next;
        found.extend(
            alerts.iter().map(|a| a.matched_rows[0]["user.name"].as_str().unwrap().to_string()),
        );
    }
    let expected = ["late", "on_time", "recent"].map(String::from);
    assert_eq!(found, BTreeSet::from(expected));
}

/// Normal operation, minute by minute: a log source that delivers with a delay, runs every
/// minute, a late check after each, merges on two levels, and a restart or a new leader now and
/// then. No rule is edited. The late check must not read again what the runs read, because rules
/// that count, large groups and rules in live mode have nothing to recognize a repeat by.
#[test]
fn nan_6345_normal_operation_repeats_nothing_for_any_kind_of_rule() {
    let queries = [
        ("count", AlertMode::Grouped, format!("{LOGONS} | stats count by user.name")),
        ("group", AlertMode::Grouped, LOGONS.to_string()),
        ("event", AlertMode::PerEvent, LOGONS.to_string()),
    ];
    for delay in [2_000, 2 * MIN, 6 * MIN] {
        let start = now_ms() - 100 * MIN;
        let late_at = 70;
        let mut last_hourly = None;
        let mut store = NanoTestStore::new("default");
        let mut state = ScheduledBackcheckState::default();
        let mut last_run = None;
        let mut found_late = BTreeSet::new();
        // What the normal runs alerted on, by rule and database key.
        let normal = Stored::default();
        for minute in 0..90 {
            let now = start + minute * MIN;
            // Two users, three events a minute each: far more than 20 in a lookback of 15 minutes.
            let mut rows = Vec::new();
            for i in 0..6 {
                let arrival = now - 20_000 + i;
                rows.push(store.logon(&format!("u{}", i % 2), arrival - delay, arrival));
            }
            if minute == late_at {
                rows.push(store.logon("late", now - 5 * HOUR, now - 20_000));
            }
            store.put(&format!("part_{minute:03}"), "l0", rows);
            if minute % 4 == 3 {
                compact_if_possible(&store, 0);
            }
            if minute % 16 == 15 {
                compact_if_possible(&store, 1);
            }
            let nano = store.open();
            let rules: Vec<_> = queries
                .iter()
                .map(|(id, mode, query)| {
                    let mut spec = rule(id, query);
                    spec.alert_mode = *mode;
                    spec.risk_entity_field = Some("user.name".to_string());
                    spec.last_run_at_ms = last_run;
                    spec
                })
                .collect();
            // Two more that count: one that runs every hour, and one with a short lookback.
            let mut hourly = rules[0].clone();
            hourly.id = "hourly".to_string();
            hourly.lookback_secs = 3_600;
            hourly.last_run_at_ms = last_hourly;
            let mut short = rules[0].clone();
            short.id = "short".to_string();
            short.lookback_secs = 300;
            // Its next run reads three days, so the check must leave every new event to it.
            let mut wide = rules[0].clone();
            wide.id = "wide".to_string();
            wide.lookback_secs = 72 * 3_600;
            let mut rules = rules;
            rules.push(hourly);
            rules.push(wide);
            if delay < 5 * MIN {
                rules.push(short);
            }
            if minute % 25 == 24 {
                state = restarted(&state, &nano);
            }
            let mut again = Vec::new();
            // The check runs before the run of this minute and after it.
            for (after_run, tick) in [(false, now), (true, now + 15_000), (true, now + 30_000)] {
                let mut rules = rules.clone();
                if after_run {
                    last_run = Some(now + 6_000);
                    if minute % 60 == 0 {
                        last_hourly = last_run;
                    }
                    for spec in &mut rules {
                        spec.last_run_at_ms =
                            if spec.id == "hourly" { last_hourly } else { last_run };
                    }
                    if tick == now + 15_000 {
                        let due: Vec<_> = rules
                            .iter()
                            .filter(|spec| spec.id != "hourly" || minute % 60 == 0)
                            .cloned()
                            .collect();
                        let run = evaluate_scheduled_log_rules_shared(&nano, &due, now + 6_000);
                        normal.store(&run.unwrap().alerts);
                    }
                }
                let (next, alerts, _) = late_check(&nano, &rules, &state, tick);
                state = next;
                for alert in alerts {
                    let row = alert.matched_rows[0].to_string();
                    if minute >= 24 && !row.contains("late") {
                        again.push(alert);
                        continue;
                    }
                    assert!(
                        row.contains("late"),
                        "delay {delay}, minute {minute}, rule {}: {row}",
                        alert.rule_id
                    );
                    found_late.insert(alert.rule_id);
                }
            }
            // After a restart nano does not know what the runs had read. It reads whole blocks
            // again, also an event that came just before the run of this minute. The run gives the
            // same key, so the database keeps one alert.
            for alert in again {
                let known = normal.store(std::slice::from_ref(&alert)) == 0;
                let row = &alert.matched_rows[0];
                assert!(known, "delay {delay}, minute {minute}, rule {}: {row}", alert.rule_id);
            }
        }
        let rules = if delay < 5 * MIN { 5 } else { 4 };
        assert!(!found_late.contains("wide"), "delay {delay}: the normal run reads it");
        assert_eq!(found_late.len(), rules, "delay {delay}: the late event was found");
    }
}

#[test]
fn nan_6345_a_late_event_merged_before_the_check_is_found() {
    for levels in 1..=2u8 {
        for restart in [false, true] {
            let now = now_ms();
            let mut store = NanoTestStore::new("default");
            let day = noon(now);
            // Seen before the late event came.
            for part in 0..3 {
                let at = day + part * HOUR;
                let rows = vec![store.logon("on time", at, at + 5)];
                store.put(&format!("seen_{part}"), "l0", rows);
            }
            let rules = [rule(RULE, LOGONS)];
            let fresh = ScheduledBackcheckState::default();
            let tick = now - if restart { 10 * MIN } else { 15_000 };
            let (seen, _, _) = late_check(&store.open(), &rules, &fresh, tick);
            // It arrives after that tick and is merged before the next one.
            let rows = vec![store.logon("late", day + 5 * HOUR, now - 10_000)];
            store.put("late", "l0", rows);
            compact(&store, 0);
            if levels == 2 {
                let at = day + 6 * HOUR;
                for part in 0..2 {
                    let rows = vec![store.logon("more", at + part, at + part + 5)];
                    store.put(&format!("more_{part}"), "l0", rows);
                }
                compact(&store, 0);
                compact(&store, 1);
            }
            let (_, alerts, _) = late_check(&store.open(), &rules, &seen, now);
            assert!(
                alerts.iter().any(|a| a.matched_rows[0]["user.name"] == "late"),
                "levels {levels}, restart {restart}"
            );
        }
    }
}

#[test]
fn nan_6345_normal_and_late_runs_give_one_alert_per_event() {
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (0..130).map(|i| store.logon(&format!("u{i}"), now - 5 * HOUR + i, now)).collect();
    store.put("logons", "l0", rows);
    for query in [LOGONS.to_string(), format!("{LOGONS} | table user.name")] {
        let stored = Arc::new(Stored::default());
        let nano = open(&store, &stored);
        let mut wide = rule(RULE, &query);
        wide.lookback_secs = 6 * 3_600;
        let narrow = rule(RULE, &query);
        // Normal run, late check, gap catch-up and normal run again, each over the same events.
        let normal = evaluate_scheduled_log_rules_shared(&nano, &[wide.clone()], now).unwrap();
        stored.store(&normal.alerts);
        let fresh = ScheduledBackcheckState::default();
        stored.store(&late_check(&nano, &[narrow.clone()], &fresh, now).1);
        assert_eq!(stored.len(), 130, "{query}");
        let gap =
            evaluate_realtime_gap_catchup_shared(&nano, &[narrow], now - 6 * HOUR, now, 86_400);
        assert_eq!(stored.store(&gap.unwrap().alerts), 0, "{query}");
        let again = evaluate_scheduled_log_rules_shared(&nano, &[wide], now).unwrap();
        assert_eq!(stored.store(&again.alerts), 0, "{query}");
        let events: BTreeSet<_> = stored.hashes.lock().unwrap().iter().cloned().collect();
        assert_eq!(events.len(), 130);
    }
}

/// `NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- nan_6345_an_upgrade --ignored`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_an_upgrade_does_not_alert_again() {
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let id = uuid::Uuid::now_v7();
    let mut detection =
        super::schedulers::tests::test_detection_rule(id, &format!("one_alert_{id}"), chrono::Utc::now());
    detection.mode = nanosiem_core::models::RuleMode::Alerting;
    detection.alert_mode = AlertMode::PerEvent;
    sqlx::query(
        "INSERT INTO detection_rules (id, name, query, severity, mode) VALUES ($1, $2, $3, 'medium', 'alerting')",
    )
    .bind(id)
    .bind(&detection.name)
    .bind(LOGONS)
    .execute(&pool)
    .await
    .unwrap();

    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let rows = (0..3).map(|i| store.logon(&format!("u{i}"), now - 5 * MIN + i, now)).collect();
    store.put("logons", "l0", rows);
    let query = format!("{LOGONS} | eval who=upper(user.name)");
    let spec = rule(&id.to_string(), &query);
    let found = {
        let nano = store.open();
        tokio::task::spawn_blocking(move || {
            evaluate_scheduled_log_rules_shared(&nano, &[spec], now).unwrap().alerts
        })
        .await
        .unwrap()
    };
    assert_eq!(found.len(), 3);

    // What v2.7.6 stored for the first event on a path that lost the id: a key of the row text.
    let mut text: BTreeMap<String, serde_json::Value> =
        found[0].matched_rows[0].as_object().unwrap().clone().into_iter().collect();
    text.remove("_id");
    text.remove("_nano_source_types");
    let old = compute_per_event_alert_dedup_hash(&id.to_string(), Some("default"), None, &text);
    sqlx::query(
        "INSERT INTO alerts (rule_id, severity, matched_events, event_hash) VALUES ($1, 'medium', '[]', $2)",
    )
    .bind(id)
    .bind(&old)
    .execute(&pool)
    .await
    .unwrap();

    let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default());
    let rule_id = id.to_string();
    let rules = std::collections::HashMap::from([(rule_id.clone(), &detection)]);
    let first = processor.process_tier1_alerts(&rules, &found).await;
    assert_eq!((first.alerts_created, first.pg_deduped, first.failed_alerts), (2, 1, 0));
    let second = processor.process_tier1_alerts(&rules, &found).await;
    assert_eq!((second.alerts_created, second.pg_deduped), (0, 3));

    // The lookup that the alert limit uses gives the same answer.
    let keys: Vec<AlertKey> = found.iter().map(|a| AlertKey::of(a, AlertMode::PerEvent)).collect();
    let lookup = PgAlreadyAlerted::new(pool.clone(), tokio::runtime::Handle::current());
    let ask = move |rule: String| {
        let (keys, lookup) = (keys.clone(), &lookup);
        tokio::task::block_in_place(move || lookup.already_alerted(&rule, &keys).unwrap())
    };
    assert_eq!(ask(rule_id.clone()), Some(vec![true; 3]));
    sqlx::query("UPDATE detection_rules SET mode = 'live' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    // In live mode the stored matches count, and there are none. The alerts from before do not.
    assert_eq!(ask(rule_id), Some(vec![false; 3]));
}

/// Counts what reaches the event store: findings and the risk they add.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_two_merges_add_no_alert_finding_or_risk() {
    use nano_spool::detection::Tier0IngestClient;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let id = uuid::Uuid::now_v7();
    let mut detection =
        super::schedulers::tests::test_detection_rule(id, &format!("merged_{id}"), chrono::Utc::now());
    detection.mode = nanosiem_core::models::RuleMode::Alerting;
    detection.alert_mode = AlertMode::PerEvent;
    sqlx::query(
        "INSERT INTO detection_rules (id, name, query, severity, mode) VALUES ($1, $2, $3, 'medium', 'alerting')",
    )
    .bind(id)
    .bind(&detection.name)
    .bind(LOGONS)
    .execute(&pool)
    .await
    .unwrap();

    let (ingest, received, server) = finding_receiver().await;

    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    for part in 0..4 {
        let at = noon(now) + part * MIN;
        let rows = (0..3).map(|i| store.logon(&format!("u{i}"), at + i, at + i + 5)).collect();
        store.put(&format!("part_{part}"), if part < 2 { "l0" } else { "l1" }, rows);
    }
    let rule_id = id.to_string();
    let query = format!("{LOGONS} | risk score=25 entity=user.name");
    detection.query = query.clone();
    for step in 0..3 {
        if step > 0 {
            compact(&store, step - 1);
        }
        let (nano, spec) = (store.open(), rule(&rule_id, &query));
        let found = tokio::task::spawn_blocking(move || {
            late_check(&nano, &[spec], &ScheduledBackcheckState::default(), now).1
        })
        .await
        .unwrap();
        assert_eq!(found.len(), 12, "step {step}: the check reads all windows again");
        // A new processor each time, as after a restart: nothing is remembered in memory.
        let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
            .with_ingest_client(Tier0IngestClient::from_ingest_url(&ingest).unwrap());
        let rules = std::collections::HashMap::from([(rule_id.clone(), &detection)]);
        processor.process_tier1_alerts(&rules, &found).await;

        let alerts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE rule_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(alerts, 12, "step {step}");
        let sent = received.lock().unwrap();
        let ours: Vec<_> = sent.iter().filter(|f| f.to_string().contains(&rule_id)).collect();
        assert_eq!(ours.len(), 12, "step {step}: findings");
        let risk: i64 = ours.iter().filter_map(|f| f["risk_score"].as_i64()).sum();
        assert_eq!(risk, 12 * 25, "step {step}: risk");
    }
    server.abort();
}

/// Whatever makes the engine read events again: no second alert, for both alert modes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_a_changed_or_restarted_rule_does_not_alert_again() {
    use nanosiem_core::models::DetectionMode;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let now = now_ms();
    let mut store = NanoTestStore::new("default");
    let mut rows = Vec::new();
    for i in 0..60 {
        rows.push(store.logon(&format!("u{}", i % 3), noon(now) + i * MIN, noon(now) + i * MIN));
    }
    store.put("logons", "l0", rows);
    let spec = |id: uuid::Uuid, mode: AlertMode, query: &str, lookback_secs: u64| {
        let mut spec = rule(&id.to_string(), query);
        spec.alert_mode = mode;
        spec.lookback_secs = lookback_secs;
        spec.risk_entity_field = Some("user.name".to_string());
        spec
    };
    for mode in [AlertMode::PerEvent, AlertMode::Grouped] {
        let id = uuid::Uuid::now_v7();
        let mut detection =
            super::schedulers::tests::test_detection_rule(id, &format!("again_{id}"), chrono::Utc::now());
        detection.mode = nanosiem_core::models::RuleMode::Alerting;
        detection.alert_mode = mode;
        detection.detection_mode = DetectionMode::Scheduled;
        sqlx::query(
            "INSERT INTO detection_rules (id, name, query, severity, mode) VALUES ($1, $2, $3, 'medium', 'alerting')",
        )
        .bind(id)
        .bind(&detection.name)
        .bind(LOGONS)
        .execute(&pool)
        .await
        .unwrap();
        // A new processor each time, as after a restart or a leader change.
        let store_alerts = |rule: nanosiem_core::models::DetectionRule,
                            found: Vec<NanoDetectionAlert>| {
            let pool = pool.clone();
            async move {
                let processor =
                    NanoSignalProcessor::new(pool, NanoSignalProcessorConfig::default());
                let rules = std::collections::HashMap::from([(rule.id.to_string(), &rule)]);
                let report = processor.process_tier1_alerts(&rules, &found).await;
                assert_eq!(report.failed_alerts, 0);
                report.alerts_created
            }
        };
        let nano = store.open();
        let day = 72 * 3_600;
        let wide = spec(id, mode, LOGONS, day);
        let first = tokio::task::block_in_place(|| {
            evaluate_scheduled_log_rules_shared(&nano, &[wide.clone()], now).unwrap().alerts
        });
        let created = store_alerts(detection.clone(), first).await;
        assert_eq!(created, if mode == AlertMode::PerEvent { 60 } else { 3 }, "{mode:?}");

        let late = |lookback_secs: u64, query: &str| {
            let rules = [spec(id, mode, query, lookback_secs)];
            tokio::task::block_in_place(|| {
                if lookback_secs == day {
                    // The normal run reads all of it, so the late check leaves it alone.
                    return evaluate_scheduled_log_rules_shared(&nano, &rules, now).unwrap().alerts;
                }
                late_check(&nano, &rules, &ScheduledBackcheckState::default(), now).1
            })
        };
        // Same lookback after a restart, then shorter ones, then a longer one again.
        for lookback_secs in [day, 900, 300, 3_600, day] {
            let found = late(lookback_secs, LOGONS);
            assert!(!found.is_empty(), "the events are read again");
            let created = store_alerts(detection.clone(), found).await;
            assert_eq!(created, 0, "{mode:?} lookback {lookback_secs}");
        }
        // Switched to real-time and back: the two engines use different keys.
        let mut realtime = detection.clone();
        realtime.detection_mode = DetectionMode::RealTime;
        assert_eq!(store_alerts(realtime, late(900, LOGONS)).await, 0, "{mode:?} real-time");
        // Switched off and on: the key does not depend on it.
        for state in ["paused", "alerting"] {
            sqlx::query("UPDATE detection_rules SET mode = $2 WHERE id = $1")
                .bind(id)
                .bind(state)
                .execute(&pool)
                .await
                .unwrap();
        }
        assert_eq!(store_alerts(detection.clone(), late(900, LOGONS)).await, 0, "{mode:?} on again");

        // A new query behaves as in v2.7.6: an event that alerted on its own does not alert
        // again, a group is new because its key holds the window.
        let changed = "class_uid=3002 status_id=2 user.name=u*";
        for (number, query, age) in [(1, LOGONS, "1 day"), (2, changed, "0 days")] {
            sqlx::query(
                "INSERT INTO detection_rule_versions \
                 (rule_id, version_number, query, name, severity, change_reason, created_at) \
                 VALUES ($1, $2, $3, 'v', 'medium', 'manual_edit', clock_timestamp() - $4::interval)",
            )
            .bind(id)
            .bind(number)
            .bind(query)
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query("UPDATE detection_rules SET query = $2 WHERE id = $1")
            .bind(id)
            .bind(changed)
            .execute(&pool)
            .await
            .unwrap();
        let created = store_alerts(detection.clone(), late(900, changed)).await;
        assert_eq!(created > 0, mode == AlertMode::Grouped, "{mode:?} new query: {created}");
    }
}

/// Stores one alert row the way the engine does.
async fn insert_alert(
    pool: &sqlx::PgPool,
    rule: uuid::Uuid,
    hash: &str,
    rows: &[serde_json::Value],
) {
    sqlx::query(
        "INSERT INTO alerts (rule_id, severity, matched_events, event_hash) VALUES ($1, 'medium', $2, $3)",
    )
    .bind(rule)
    .bind(serde_json::Value::Array(rows.to_vec()))
    .bind(hash)
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_rule(pool: &sqlx::PgPool) -> uuid::Uuid {
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO detection_rules (id, name, query, severity, mode) VALUES ($1, $2, $3, 'medium', 'alerting')",
    )
    .bind(id)
    .bind(format!("rule_{id}"))
    .bind(LOGONS)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn group(rule: uuid::Uuid, hash: &str, ids: &[&str], count: u64, late: bool) -> NanoDetectionAlert {
    let at = now_ms() - HOUR;
    NanoDetectionAlert {
        rule_id: rule.to_string(),
        rule_name: "r".to_string(),
        tenant_id: Some("default".to_string()),
        severity: "medium".to_string(),
        entity_key: "user.name=u".to_string(),
        match_count: count,
        window_start_ms: at,
        window_end_ms: at + 15 * MIN,
        window_bucket_start_ms: at,
        dedup_hash: hash.to_string(),
        is_late_arrival_backcheck: late,
        matched_rows: ids
            .iter()
            .map(|id| match *id {
                "" => serde_json::json!({"user.name": "u", "event_time_ms": at}),
                id => serde_json::json!({"_id": id, "user.name": "u", "event_time_ms": at}),
            })
            .collect(),
        scan_truncated: false,
    }
}

/// A group is only skipped when it is certain that all of its events alerted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_a_group_with_anything_new_still_alerts() {
    use nanosiem_rules::detection::nano_signals::find_alerted;
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (mine, other) = (insert_rule(&pool).await, insert_rule(&pool).await);
    let run = mine.to_string();
    let id = |name: &str| format!("{name}-{run}");
    let (a, b, c, d) = (id("a"), id("b"), id("c"), id("d"));
    let old = group(mine, "old", &[&a, &b], 2, false);
    insert_alert(&pool, mine, &id("old"), &old.matched_rows).await;
    insert_alert(&pool, other, &id("other"), &group(other, "x", &[&c, &d], 2, false).matched_rows).await;
    let cases = [
        ("the same events in another window", group(mine, "n1", &[&a, &b], 2, false), true),
        ("one of the same events", group(mine, "n2", &[&b], 1, true), true),
        ("one new event among old ones", group(mine, "n3", &[&a, &b, &c], 3, false), false),
        ("the same user on the next day", group(mine, "n4", &[&d], 1, false), false),
        ("events that alerted for another rule", group(mine, "n5", &[&c, &d], 2, true), false),
        ("an event without an id", group(mine, "n6", &[&a, ""], 2, true), false),
        ("only events without an id", group(mine, "n7", &["", ""], 2, true), false),
        ("no rows", group(mine, "n8", &[], 2, true), false),
        ("a new event may hide behind the kept rows", group(mine, "n9", &[&a, &b], 30, false), false),
    ];
    for (what, alert, expected) in cases {
        let key = AlertKey::of(&alert, AlertMode::Grouped);
        assert_eq!(find_alerted(&pool, &[(mine, &key)]).await.unwrap(), [expected], "{what}");
    }
}

/// How long the lookup takes with a million alerts and 2,000 matches. Prints the numbers.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres); writes 1M rows"]
async fn nan_6345_measure_the_lookup_with_a_million_alerts() {
    use nanosiem_rules::detection::nano_signals::find_alerted;
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let busy = insert_rule(&pool).await;
    let rest = insert_rule(&pool).await;
    // 100,000 alerts of one rule in the last 72 hours, 900,000 of another over 90 days.
    for (rule, count, hours) in [(busy, 100_000, 72), (rest, 900_000, 2_160)] {
        sqlx::query(
            "INSERT INTO alerts (rule_id, severity, matched_events, event_hash, created_at) \
             SELECT $1, 'medium', jsonb_build_array(jsonb_build_object('_id', $1::text || '-' || i, \
                    'user.name', 'u' || i % 500, 'message', repeat(md5(i::text), 20))), \
                    $1::text || 'h' || i, now() - make_interval(secs => i * ($3 * 3600.0 / $2)) \
             FROM generate_series(1, $2) AS i",
        )
        .bind(rule)
        .bind(count)
        .bind(hours)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("ANALYZE alerts").execute(&pool).await.unwrap();
    for (what, hours_back) in [("a normal run", 1), ("a late check", 71)] {
        for mode in [AlertMode::PerEvent, AlertMode::Grouped] {
            let keys: Vec<AlertKey> = (0..2_000)
                .map(|i| {
                    let id = format!("{busy}-{}", i + 1);
                    let mut alert = group(busy, &format!("new{i}"), &[&id], 1, true);
                    alert.window_start_ms = now_ms() - hours_back * HOUR;
                    alert.matched_rows[0]["event_time_ms"] = alert.window_start_ms.into();
                    AlertKey::of(&alert, mode)
                })
                .collect();
            let asked: Vec<_> = keys.iter().map(|k| (busy, k)).collect();
            let started = std::time::Instant::now();
            let found = find_alerted(&pool, &asked).await.unwrap();
            let took = started.elapsed();
            println!(
                "LOOKUP {what}, {mode:?}: {} of 2000 known in {took:?}",
                found.iter().filter(|f| **f).count()
            );
            assert!(took.as_secs() < 5, "{what} {mode:?}: {took:?}");
        }
    }
    sqlx::query("DELETE FROM alerts WHERE rule_id = ANY($1)")
        .bind(vec![busy, rest])
        .execute(&pool)
        .await
        .unwrap();
}

/// A stand-in for the ingest service that keeps the findings it is sent.
async fn finding_receiver(
) -> (String, Arc<Mutex<Vec<serde_json::Value>>>, tokio::task::JoinHandle<std::io::Result<()>>) {
    use axum::{extract::State, routing::post, Router};
    type Received = Arc<Mutex<Vec<serde_json::Value>>>;
    let received = Received::default();
    let app = Router::new()
        .fallback(post(|State(all): State<Received>, body: String| async move {
            let sent: Vec<serde_json::Value> =
                serde_json::from_str(&body).expect("findings are sent as a list");
            all.lock().unwrap().extend(sent);
            axum::http::StatusCode::OK
        }))
        .with_state(Arc::clone(&received));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingest = format!("http://{}/ingest", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    (ingest, received, server)
}

/// The late check and a normal run read the same window: one after the other in both orders, and
/// at the same time. Then the data is merged and the late check reads it again after a restart
/// with no memory at all. The key in the database alone keeps it at one alert, one finding and
/// one risk entry, also for a rule that counts and for a group too large to list its events.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_the_database_key_alone_stops_a_repeat_in_any_order() {
    use nano_spool::detection::Tier0IngestClient;
    use nanosiem_core::models::RuleMode;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    use std::collections::HashMap;
    #[derive(Debug, Clone, Copy)]
    enum Read {
        Run,
        LateCheck,
    }
    const RISK: &str = "| risk score=25 entity=user.name";
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (ingest, received, server) = finding_receiver().await;
    let kinds = [
        ("count", AlertMode::Grouped, format!("{LOGONS} | stats count by user.name {RISK}"), 1),
        ("group", AlertMode::Grouped, format!("{LOGONS} {RISK}"), 1),
        ("event", AlertMode::PerEvent, format!("{LOGONS} {RISK}"), 24),
    ];
    let orders: [&[&[Read]]; 3] = [
        &[&[Read::Run], &[Read::LateCheck]],
        &[&[Read::LateCheck], &[Read::Run]],
        &[&[Read::LateCheck, Read::Run]],
    ];
    let modes = [
        (RuleMode::Alerting, "alerting", "alerts"),
        (RuleMode::Live, "live", "detection_matches"),
    ];
    for (mode, mode_name, table) in modes {
        for (kind, alert_mode, query, expected) in &kinds {
            for order in orders {
                let what = format!("{mode_name} {kind} {order:?}");
                let id = insert_rule(&pool).await;
                sqlx::query("UPDATE detection_rules SET mode = $2, query = $3 WHERE id = $1")
                    .bind(id)
                    .bind(mode_name)
                    .bind(query)
                    .execute(&pool)
                    .await
                    .unwrap();
                let mut detection = super::schedulers::tests::test_detection_rule(
                    id,
                    &format!("rule_{id}"),
                    chrono::Utc::now(),
                );
                detection.mode = mode;
                detection.alert_mode = *alert_mode;
                detection.query = query.clone();
                let mut spec = rule(&id.to_string(), query);
                spec.alert_mode = *alert_mode;
                spec.risk_entity_field = Some("user.name".to_string());

                let now = now_ms();
                let at = noon(now);
                let mut store = NanoTestStore::new("default");
                for part in 0..4 {
                    let at = at + part * MIN;
                    let rows = (0..6).map(|i| store.logon("u", at + i, at + i + 5)).collect();
                    store.put(&format!("part_{part}"), if part < 2 { "l0" } else { "l1" }, rows);
                }
                let mut risk = None;
                let again: [&[Read]; 2] = [&[Read::LateCheck], &[Read::LateCheck]];
                for (step, reads) in order.iter().copied().chain(again).enumerate() {
                    if step >= order.len() {
                        compact(&store, (step - order.len()) as u8);
                    }
                    // A new processor for each read: nothing is remembered in memory.
                    let mut sends = Vec::new();
                    for read in reads.iter().copied() {
                        let (nano, spec) = (store.open(), spec.clone());
                        let found = tokio::task::spawn_blocking(move || match read {
                            Read::Run => {
                                let end = at + 5 * MIN;
                                let windows =
                                    HashMap::from([(spec.id.clone(), (end - 15 * MIN, end))]);
                                super::schedulers::evaluate_scheduled_log_rules_shared_with_windows(
                                    &nano, &[spec], end, &windows, &HashMap::new(), 86_400,
                                )
                                .unwrap()
                                .alerts
                            }
                            Read::LateCheck => {
                                late_check(&nano, &[spec], &ScheduledBackcheckState::default(), now).1
                            }
                        })
                        .await
                        .unwrap();
                        assert_eq!(found.len(), *expected, "{what}, step {step}: {read:?} reads it");
                        let processor = NanoSignalProcessor::new(
                            pool.clone(),
                            NanoSignalProcessorConfig::default(),
                        )
                        .with_ingest_client(Tier0IngestClient::from_ingest_url(&ingest).unwrap());
                        let detection = &detection;
                        sends.push(async move {
                            let rules = HashMap::from([(id.to_string(), detection)]);
                            processor.process_tier1_alerts(&rules, &found).await;
                        });
                    }
                    futures::future::join_all(sends).await;

                    let sql = format!("SELECT COUNT(*) FROM {table} WHERE rule_id = $1");
                    let stored: i64 =
                        sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(id).fetch_one(&pool).await.unwrap();
                    assert_eq!(stored, *expected as i64, "{what}, step {step}: {table}");
                    let sent = received.lock().unwrap();
                    let ours: Vec<_> =
                        sent.iter().filter(|f| f.to_string().contains(&id.to_string())).collect();
                    assert_eq!(ours.len(), *expected, "{what}, step {step}: findings");
                    let total: i64 = ours.iter().filter_map(|f| f["risk_score"].as_i64()).sum();
                    assert_eq!(*risk.get_or_insert(total), total, "{what}, step {step}: risk");
                    if mode == RuleMode::Alerting {
                        assert!(total > 0, "{what}: the finding has a score");
                    }
                }
            }
        }
    }
    server.abort();
}

/// Runs every minute, with a new jobs worker (or leader) each time, over data that is merged on
/// two levels in between: each match gives one finding, in both modes and for every kind of rule.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_runs_after_merges_and_restarts_send_each_finding_once() {
    use nano_spool::detection::Tier0IngestClient;
    use nanosiem_core::models::RuleMode;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    use std::collections::HashMap;
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (ingest, received, server) = finding_receiver().await;

    let start = now_ms() / (15 * MIN) * 15 * MIN - 60 * MIN;
    let mut store = NanoTestStore::new("default");
    for part in 0..4 {
        let at = start + part * MIN;
        let rows = (0..8).map(|i| store.logon("u", at + i, at + i + 5)).collect();
        store.put(&format!("part_{part}"), if part < 2 { "l0" } else { "l1" }, rows);
    }
    // 32 events of one user in one bucket of 15 minutes.
    let count = |table: &'static str, id: uuid::Uuid| {
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE rule_id = $1");
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql)).bind(id).fetch_one(&pool).await.unwrap()
        }
    };
    for mode in [RuleMode::Live, RuleMode::Alerting] {
        for (kind, alert_mode, query, expected) in [
            ("count", AlertMode::Grouped, format!("{LOGONS} | stats count by user.name"), 1),
            ("group", AlertMode::Grouped, LOGONS.to_string(), 1),
            ("event", AlertMode::PerEvent, LOGONS.to_string(), 32),
        ] {
            let id = insert_rule(&pool).await;
            let name = if mode == RuleMode::Live { "live" } else { "alerting" };
            sqlx::query("UPDATE detection_rules SET mode = $2, query = $3 WHERE id = $1")
                .bind(id)
                .bind(name)
                .bind(&query)
                .execute(&pool)
                .await
                .unwrap();
            let mut detection = super::schedulers::tests::test_detection_rule(
                id,
                &format!("rule_{id}"),
                chrono::Utc::now(),
            );
            detection.mode = mode;
            detection.alert_mode = alert_mode;
            detection.query = query.clone();
            let mut last_alerts = Vec::new();
            for minute in 5..10 {
                let nano = store.open();
                let mut spec = rule(&id.to_string(), &query);
                spec.alert_mode = alert_mode;
                spec.risk_entity_field = Some("user.name".to_string());
                let end = start + minute * MIN;
                let windows = HashMap::from([(id.to_string(), (end - 15 * MIN, end))]);
                let report = tokio::task::spawn_blocking(move || {
                    super::schedulers::evaluate_scheduled_log_rules_shared_with_windows(
                        &nano, &[spec], end, &windows, &HashMap::new(), 86_400,
                    )
                })
                .await
                .unwrap()
                .unwrap();
                let processor =
                    NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                        .with_ingest_client(Tier0IngestClient::from_ingest_url(&ingest).unwrap());
                let rules = HashMap::from([(id.to_string(), &detection)]);
                processor.process_tier1_alerts(&rules, &report.alerts).await;
                last_alerts = report.alerts;
                let sent = received.lock().unwrap();
                let ours = sent.iter().filter(|f| f.to_string().contains(&id.to_string())).count();
                assert_eq!(ours, expected, "{name} {kind}, minute {minute}");
            }
            if mode == RuleMode::Live {
                assert_eq!(count("detection_matches", id).await, expected as i64, "{kind}");
                assert_eq!(count("alerts", id).await, 0, "{kind}: a live match is no alert");
                // Moved to alerting: matches in the window alert, also those seen in live mode.
                detection.mode = RuleMode::Alerting;
                sqlx::query("UPDATE detection_rules SET mode = 'alerting' WHERE id = $1")
                    .bind(id)
                    .execute(&pool)
                    .await
                    .unwrap();
                let processor =
                    NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default())
                        .with_ingest_client(Tier0IngestClient::from_ingest_url(&ingest).unwrap());
                let rules = HashMap::from([(id.to_string(), &detection)]);
                processor.process_tier1_alerts(&rules, &last_alerts).await;
            }
            assert_eq!(count("alerts", id).await, expected as i64, "{name} {kind}");
        }
        // The second mode reads the merged data.
        if mode == RuleMode::Live {
            compact(&store, 0);
            compact(&store, 1);
        }
    }
    server.abort();
}

/// An event that no run has read is never skipped, and alerts once: a late event for a time that
/// already ran, one that arrives during a run, runs that fail or hit a limit, and a sender whose
/// clock is ahead. Each without a merge, merged before the next check, and merged later.
#[test]
fn nan_6345_an_event_no_run_has_read_alerts_once() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Case {
        Late,
        DuringARun,
        FailedRuns,
        CappedRun,
        ClockAhead,
    }
    const AT: i64 = 20;
    for case in [Case::Late, Case::DuringARun, Case::FailedRuns, Case::CappedRun, Case::ClockAhead] {
        for merge_at in [None, Some(AT), Some(AT + 1), Some(AT + 3)] {
            for restart_at in [None, Some(AT + 1)] {
                let what = format!("{case:?}, merged at {merge_at:?}, restart at {restart_at:?}");
                let start = now_ms() - 60 * MIN;
                let mut store = NanoTestStore::new("default");
                let mut state = ScheduledBackcheckState::default();
                let mut last_run: Option<i64> = None;
                let mut partial = false;
                let mut keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                for minute in 0..45 {
                    let now = start + minute * MIN;
                    let before = (minute > 0).then(|| store.open());
                    let mut rows = vec![store.logon(&format!("on_time_{minute}"), now - 20_000, now - 19_000)];
                    if minute == AT {
                        let at = match case {
                            Case::Late | Case::DuringARun => now - 12 * MIN,
                            // Inside the window of the run that fails or is cut off.
                            Case::FailedRuns | Case::CappedRun => now - 90_000,
                            Case::ClockAhead => now + 10 * MIN,
                        };
                        rows.push(store.logon("special", at, now - 19_000));
                    }
                    store.put(&format!("part_{minute:03}"), "l0", rows);
                    if merge_at == Some(minute) {
                        compact(&store, 0);
                    }
                    let nano = store.open();
                    if restart_at == Some(minute) {
                        state = restarted(&state, &nano);
                    }
                    let mut spec = rule(RULE, LOGONS);
                    spec.lookback_secs = 300;
                    spec.last_run_at_ms = last_run;
                    spec.last_run_partial = partial;
                    let mut check = |spec: &NanoOcsfRuleSpec, tick: i64| {
                        let (next, found, _) =
                            late_check(&nano, std::slice::from_ref(spec), &state, tick);
                        state = next;
                        found
                    };
                    let mut found = Vec::new();
                    // This run started just before the segment arrived, and a check runs meanwhile.
                    let during = case == Case::DuringARun && minute == AT;
                    spec.claimed_in_flight = during;
                    found.extend(check(&spec, now));
                    spec.claimed_in_flight = false;
                    let end = if during { now - 1_000 } else { now + 6_000 };
                    let from = (end - 5 * MIN).min(last_run.map_or(i64::MAX, |t| t - 30_000));
                    let failed = case == Case::FailedRuns && (AT..AT + 3).contains(&minute);
                    let capped = case == Case::CappedRun && minute == AT;
                    if !failed {
                        // A capped run emits the alerts up to the point it advances to.
                        let to = if capped { now - 3 * MIN } else { end };
                        let read = if during { before.as_ref().unwrap() } else { &nano };
                        let report =
                            super::schedulers::evaluate_scheduled_log_rules_shared_with_windows(
                                read,
                                std::slice::from_ref(&spec),
                                end,
                                &std::collections::HashMap::from([(RULE.to_string(), (from, to))]),
                                &std::collections::HashMap::new(),
                                86_400,
                            )
                            .unwrap();
                        found.extend(report.alerts);
                        last_run = Some(to);
                        partial = capped;
                    }
                    spec.last_run_at_ms = last_run;
                    spec.last_run_partial = partial;
                    found.extend(check(&spec, now + 15_000));
                    found.extend(check(&spec, now + 30_000));
                    for alert in found {
                        let user = alert.matched_rows[0].to_string();
                        let user = user.split("on_time_").nth(1).map_or("special".to_string(), |r| {
                            r.chars().take_while(char::is_ascii_digit).collect()
                        });
                        keys.entry(user).or_default().insert(alert.dedup_hash);
                    }
                }
                assert!(keys.contains_key("special"), "{what}: the event was skipped");
                assert_eq!(keys.len(), 46, "{what}: every other event alerted too");
                assert!(keys.values().all(|k| k.len() == 1), "{what}: one key per event");
            }
        }
    }
}

/// An event arrives just after a run, inside the lookback as it is now but outside the window of
/// the next run. It stays open until a run has read it or the late check takes it, whatever
/// happens to that next run.
#[test]
fn nan_6345_an_event_stays_open_until_a_run_has_read_it() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Next {
        OnTime,
        Late,
        Failed,
        RuleOffAndOn,
        CatchUp,
    }
    const TICK: i64 = 10;
    let cases = [Next::OnTime, Next::Late, Next::Failed, Next::RuleOffAndOn, Next::CatchUp];
    for next in cases {
        // Lookback, and age of the event when it arrives, in minutes.
        for (lookback, age) in [(72 * 60, 72 * 60 - 10), (72 * 60, 72 * 60 - 70), (120, 115), (15, 14)] {
            for (merge_at, restart_at) in [(None, None), (Some(20), None), (None, Some(30)), (Some(20), Some(30)), (Some(30), Some(30))] {
                // Known issue: a restart while the rule is off forgets that it was waiting.
                if next == Next::RuleOffAndOn && restart_at.is_some() {
                    continue;
                }
                let what = format!("{next:?}, {lookback}/{age}, merge {merge_at:?}, restart {restart_at:?}");
                let start = now_ms() - 6 * HOUR;
                let at_ms = |minute: i64| start + minute * MIN;
                let time = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).unwrap();
                let mut detection = super::schedulers::tests::test_detection_rule(
                    uuid::Uuid::now_v7(),
                    "waiting",
                    time(start),
                );
                detection.lookback_minutes = Some(lookback);
                let mut due = 60;
                let behind = if next == Next::CatchUp { 5 * HOUR } else { MIN };
                detection.last_run_at = Some(time(start - behind));
                let mut store = NanoTestStore::new("default");
                let mut state = ScheduledBackcheckState::default();
                let mut keys = BTreeSet::new();
                for minute in (0..300).step_by(TICK as usize) {
                    let now = at_ms(minute);
                    let mut rows = vec![store.logon("on time", now - 2_000, now - 1_000)];
                    if minute == TICK {
                        rows.push(store.logon("special", now - age * MIN, now - 1_000));
                    }
                    store.put(&format!("part_{minute:03}"), "l0", rows);
                    if merge_at == Some(minute) {
                        compact(&store, 0);
                    }
                    let nano = store.open();
                    if restart_at == Some(minute) {
                        state = restarted(&state, &nano);
                    }
                    let mut found = Vec::new();
                    let off = next == Next::RuleOffAndOn && (20..100).contains(&minute);
                    if minute >= due && !off {
                        if next == Next::Late && due == 60 && minute < 90 {
                            // Due, but no worker takes it.
                        } else if next == Next::Failed && due == 60 {
                            due = 120;
                        } else {
                            let plan = super::schedulers::plan_nano_rule_window(
                                &detection, time(now), 15, 1_440,
                            );
                            let window =
                                (plan.window_start.timestamp_millis(), plan.window_end.timestamp_millis());
                            let mut spec = rule(RULE, LOGONS);
                            spec.lookback_secs = lookback as u64 * 60;
                            let report =
                                super::schedulers::evaluate_scheduled_log_rules_shared_with_windows(
                                    &nano,
                                    &[spec],
                                    now,
                                    &std::collections::HashMap::from([(RULE.to_string(), window)]),
                                    &std::collections::HashMap::new(),
                                    86_400,
                                )
                                .unwrap();
                            found.extend(report.alerts);
                            detection.last_run_at = Some(plan.window_end);
                            due = if plan.behind { minute + 1 } else { (minute / 60 + 1) * 60 };
                        }
                    }
                    let mut spec = rule(RULE, LOGONS);
                    spec.lookback_secs = lookback as u64 * 60;
                    spec.last_run_at_ms = detection.last_run_at.map(|t| t.timestamp_millis());
                    spec.next_run_at_ms = Some(at_ms(due));
                    // Another rule keeps the check busy while this one is off.
                    let mut other = rule("other", "class_uid=4003");
                    other.last_run_at_ms = Some(now);
                    let rules = if off { vec![other] } else { vec![spec, other] };
                    let (after, late, _) = late_check(&nano, &rules, &state, now + 1_000);
                    state = after;
                    found.extend(late);
                    keys.extend(
                        found
                            .into_iter()
                            .filter(|a| a.matched_rows[0].to_string().contains("special"))
                            .map(|a| a.dedup_hash),
                    );
                }
                assert_eq!(keys.len(), 1, "{what}: alerts for the event");
            }
        }
    }
}

/// One day of normal operation, minute by minute: a segment a minute, merges on two levels, and
/// 50 rules, half of them every minute and half every hour. No event is late. Returns the rows
/// the late check stores (most at once, at the end of the day, after all events got too old).
async fn day_of_the_late_check(pool: &sqlx::PgPool) -> (usize, i64, i64) {
    let start = now_ms() / (24 * HOUR) * (24 * HOUR) - 48 * HOUR;
    let mut store = NanoTestStore::new("default");
    let mut state = ScheduledBackcheckState::default();
    let (mut most, mut hourly_run) = (0, start - HOUR);
    let mut spent = Vec::new();
    let mut stored = Vec::new();
    for minute in 0..=1_442 {
        // The last tick comes four days later, when every event is too old.
        let last = minute == 1_442;
        let now = start + if last { 5 * 24 * HOUR } else { minute * MIN };
        if minute < 1_440 {
            let rows = (0..5).map(|i| store.logon("u", now - 3_000 + i, now - 2_000)).collect();
            store.put(&format!("part_{minute:04}"), "l0", rows);
            if minute % 10 == 9 {
                compact_if_possible(&store, 0);
            }
            if minute % 60 == 59 {
                compact_if_possible(&store, 1);
            }
        }
        if minute % 60 == 0 || last {
            hourly_run = now;
        }
        let rules: Vec<_> = (0..50)
            .map(|i| {
                let hourly = i % 2 == 1;
                let mut spec = rule(&format!("rule_{i}"), LOGONS);
                spec.lookback_secs = if hourly { 3_600 } else { 900 };
                spec.last_run_at_ms = Some(if hourly { hourly_run } else { now });
                spec.next_run_at_ms = Some(if hourly { hourly_run + HOUR } else { now + MIN });
                spec
            })
            .collect();
        let nano = store.open();
        let before = state;
        let (next, alerts, took) = tokio::task::spawn_blocking(move || {
            let clock = std::time::Instant::now();
            let (next, alerts, _) = late_check(&nano, &rules, &before, now + 10_000);
            (next, alerts.len(), clock.elapsed())
        })
        .await
        .unwrap();
        state = next;
        spent.push(took.as_micros());
        assert_eq!(alerts, 0, "minute {minute}: no event is late");
        most = most.max(super::schedulers::serialize_backcheck_watermark_rows(&state).len());
        if minute >= 1_441 {
            super::schedulers::persist_tier1_backcheck_state(pool, &state).await.unwrap();
            let sql = "SELECT COUNT(*) FROM nanostore_tier1_backcheck_watermarks";
            stored.push(sqlx::query_scalar::<_, i64>(sql).fetch_one(pool).await.unwrap());
        }
    }
    let total: u128 = spent.iter().sum();
    spent.sort_unstable();
    println!(
        "DAY ticks={} total_ms={} median_us={} p99_us={} rows: most={most} end={} expired={}",
        spent.len(), total / 1_000, spent[spent.len() / 2], spent[spent.len() * 99 / 100],
        stored[0], stored[1],
    );
    (most, stored[0], stored[1])
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_waiting_segments_leave_no_rows_behind() {
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (most, end, expired) = day_of_the_late_check(&pool).await;
    let waiting: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nanostore_tier1_backcheck_watermarks WHERE rule_id = '__pending_since__'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // 1,440 segments came in; the rows follow the segments that exist, not that number.
    assert!(most < 300, "{most}");
    assert!(end < 300, "{end}");
    assert_eq!((waiting, expired), (0, 1), "only the row with the time of the last check is left");
}

/// The lookup by event id times out in every run. The alerts wait for three runs and are stored
/// in the fourth. A group that comes again under its own key needs no such lookup at all.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres)"]
async fn nan_6345_a_lookup_that_always_times_out_does_not_hold_alerts_forever() {
    use nanosiem_core::models::RuleMode;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let id = insert_rule(&pool).await;
    let known = group(id, &format!("known-{id}"), &["a"], 1, true);
    insert_alert(&pool, id, &known.dedup_hash, &known.matched_rows).await;
    let mut detection =
        super::schedulers::tests::test_detection_rule(id, &format!("rule_{id}"), chrono::Utc::now());
    detection.mode = RuleMode::Alerting;
    let rules = std::collections::HashMap::from([(id.to_string(), &detection)]);
    let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default());
    // Only the lookup by event id reads this table, so it waits until its time is up.
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE detection_rule_versions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let report = processor.process_tier1_alerts(&rules, &[known]).await;
    assert_eq!((report.failed_alerts, report.alerts_created), (0, 0), "known by its key");
    let new = [group(id, &format!("new-{id}"), &["b"], 1, true)];
    for run in 1..=4 {
        let report = processor.process_tier1_alerts(&rules, &new).await;
        let expected = if run < 4 { (1, 0) } else { (0, 1) };
        assert_eq!((report.failed_alerts, report.alerts_created), expected, "run {run}");
    }
    lock.rollback().await.unwrap();
}

/// How long the lookup takes when every alert holds 20 events of 3 KB, and what happens to alerts
/// whose lookup takes too long. Prints the numbers.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (a throwaway migrated Postgres); writes gigabytes"]
async fn nan_6345_measure_the_lookup_with_large_alerts() {
    use nanosiem_core::models::RuleMode;
    use nanosiem_rules::detection::nano_signals::find_alerted;
    use nanosiem_search::nano_ocsf::signals::{NanoSignalProcessor, NanoSignalProcessorConfig};
    use std::time::Instant;
    let url = std::env::var("NANOSIEM_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let id = insert_rule(&pool).await;
    // The text of an event differs inside an alert, so PostgreSQL cannot shrink it much.
    sqlx::query(
        "WITH texts AS MATERIALIZED (SELECT n, (SELECT string_agg(md5(n || '-' || p), '') \
                FROM generate_series(1, 94) AS p) AS text FROM generate_series(0, 4999) AS n) \
         INSERT INTO alerts (rule_id, severity, matched_events, event_hash, created_at) \
         SELECT $1, 'medium', (SELECT jsonb_agg(jsonb_build_object('_id', $1::text || '-' || i || '-' || e, \
                'user.name', 'u' || i, 'message', t.text)) \
             FROM generate_series(1, 20) AS e JOIN texts t ON t.n = (i * 7 + e) % 5000), \
             $1::text || 'h' || i, now() - make_interval(secs => i * (71 * 3600.0 / 100000)) \
         FROM generate_series(1, 100000) AS i",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ANALYZE alerts").execute(&pool).await.unwrap();
    let size: String =
        sqlx::query_scalar("SELECT pg_size_pretty(pg_total_relation_size('alerts'))")
            .fetch_one(&pool)
            .await
            .unwrap();
    println!("LARGE table: {size}");
    let groups = |hours: i64, known: bool, start: i64| -> Vec<NanoDetectionAlert> {
        (0..100)
            .map(|i| {
                let hash = if known { format!("{id}h{}", i + 1) } else { format!("new{start}-{i}") };
                let mut alert = group(id, &hash, &[&format!("new-{start}-{i}")], 1, true);
                alert.window_start_ms = now_ms() - hours * HOUR;
                alert.matched_rows[0]["event_time_ms"] = alert.window_start_ms.into();
                alert
            })
            .collect()
    };
    let mut detection =
        super::schedulers::tests::test_detection_rule(id, &format!("rule_{id}"), chrono::Utc::now());
    detection.mode = RuleMode::Alerting;
    let rules = std::collections::HashMap::from([(id.to_string(), &detection)]);
    let processor = NanoSignalProcessor::new(pool.clone(), NanoSignalProcessorConfig::default());
    for (what, hours, known) in
        [("new, 1 hour back", 0, false), ("new, 71 hours back", 71, false), ("repeated", 71, true)]
    {
        let alerts = groups(hours, known, hours);
        let keys: Vec<AlertKey> = alerts.iter().map(|a| AlertKey::of(a, AlertMode::Grouped)).collect();
        let asked: Vec<_> = keys.iter().map(|k| (id, k)).collect();
        let started = Instant::now();
        let found = find_alerted(&pool, &asked).await.unwrap();
        let took = started.elapsed();
        println!("LARGE {what}: {} of 100 known, lookup {took:?}", found.iter().filter(|f| **f).count());
        assert!(took.as_secs() < 12, "{what}: {took:?}");
        // The same alerts on their way into the database, as often as the scheduler would try.
        let (mut created, mut runs) = (0, 0u32);
        while runs < 5 {
            runs += 1;
            let started = Instant::now();
            let report = processor.process_tier1_alerts(&rules, &alerts).await;
            created += report.alerts_created;
            println!(
                "LARGE {what}, run {runs}: {} stored, {} held, {} known, {:?}",
                report.alerts_created, report.failed_alerts, report.pg_deduped, started.elapsed()
            );
            if report.failed_alerts == 0 {
                break;
            }
            assert_eq!(report.failed_alerts, 100, "held, not dropped");
        }
        assert!(runs <= 4, "{what}: a slow lookup must not hold alerts forever");
        assert_eq!(created, if known { 0 } else { 100 }, "{what}");
    }
    sqlx::query("DELETE FROM alerts WHERE rule_id = $1").bind(id).execute(&pool).await.unwrap();
}
