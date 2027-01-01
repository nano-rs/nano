// SPDX-License-Identifier: AGPL-3.0-or-later
//! NAN-6181 baseline harness for `nanosiem-rules` CPU paths (measurement only; no PG / ClickHouse).
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, TimeZone, Utc};
use nanosiem_core::detection::risk::RiskModifier;
use nanosiem_core::models::detection_rule::{AiTriageHints, DetectionMode};
use nanosiem_core::models::{AlertMode, DetectionRule, RuleMode, Severity};
use nanosiem_core::query::parse_query;
use nanosiem_rules::detection::match_payload::bound_match_events;
use nanosiem_rules::detection::nano_signals::{compute_per_event_signal_dedup_hash, rule_uuid_to_tier0_id};
use nanosiem_rules::detection::risk::score_rule_match;
use nanosiem_rules::*;
use serde_json::{json, Value};
use uuid::Uuid;

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as i64, Relaxed);
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as i64 - l.size() as i64, Relaxed);
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A: Counting = Counting;

fn row(section: &str, case: &str, n: usize, ops: usize, ns: &mut Vec<f64>, allocs: f64, extra: &str) {
    ns.sort_by(|a, b| a.total_cmp(b));
    println!(
        "{section}\t{case}\t{n}\t{ops}\t{:.1}\t{:.1}\t{:.2}\t{extra}",
        ns[ns.len() / 2], ns[0], allocs
    );
}

/// Time `f(state)` on a fresh clone per repetition; per-op ns and allocs. Setup is untimed.
fn bench<S>(sec: &str, case: &str, n: usize, ops: usize, reps: usize, extra: &str,
            mut setup: impl FnMut() -> S, mut f: impl FnMut(&mut S)) {
    let mut v = Vec::with_capacity(reps);
    let mut al = 0.0;
    for _ in 0..reps {
        let mut s = setup();
        let a0 = ALLOCS.load(Relaxed);
        let t = Instant::now();
        f(&mut s);
        let el = t.elapsed().as_nanos() as f64;
        al = (ALLOCS.load(Relaxed) - a0) as f64 / ops as f64;
        v.push(el / ops as f64);
        drop(black_box(s));
    }
    row(sec, case, n, ops, &mut v, al, extra);
}


const QUERIES: &[(&str, &str)] = &[
    ("simple_eq", r#"class_uid=1007 process.name="mimikatz.exe""#),
    ("or_regex", r#"class_uid=1007 (process.name="powershell.exe" OR process.name="pwsh.exe") process.cmd_line=/.*-enc(odedcommand)?\s+.*/ NOT actor.user.name="svc_deploy""#),
    ("agg_where", r#"class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | where count > 10"#),
    ("wide_or_40", ""),
];

fn wide_or() -> String {
    let v: Vec<String> = (0..40).map(|i| format!(r#"process.cmd_line="*tool{i}*""#)).collect();
    format!("class_uid=1007 ({})", v.join(" OR "))
}

fn rule(i: u128, query: &str, mode: RuleMode, mods: usize) -> DetectionRule {
    let now = Utc.timestamp_opt(1_790_000_000, 0).unwrap();
    DetectionRule {
        id: Uuid::from_u128(0x1111_2222_3333_4444_0000_0000_0000_0000 + i), name: format!("rule_{i}"), description: None, query: query.to_string(),
        severity: Severity::High, mitre_tactics: vec!["TA0006".into()], mitre_techniques: vec!["T1003".into()], schedule_cron: None, mode,
        narrative: None, reference_url: None, author: None, tags: vec![], ai_generated: false, realtime_enabled: true, detection_mode: DetectionMode::RealTime,
        materialized_view_name: None, risk_score: Some(60), risk_entity_field: Some("src_endpoint.ip".into()),
        risk_modifiers: sqlx::types::Json((0..mods).map(|m| RiskModifier { condition: if m == 0 { "process.name = mimikatz.exe".into() } else { format!("device.hostname = host-{m}") }, score: 70 + m as i32 }).collect()),
        created_at: now, updated_at: now, last_run_at: None, last_match_at: None, match_count: 0, live_match_count: 0, archived: false, folder: None,
        ai_triage_hints: sqlx::types::Json(AiTriageHints::default()), lookback_minutes: Some(15), dataset: None, auto_tuning_enabled: false, auto_tuning_min_confidence: 0.8,
        auto_tuning_critical: false, auto_tuning_disabled_until: None, case_visibility: "public".into(), case_assigned_group: None, alert_mode: AlertMode::Grouped,
        next_run_at: None, claimed_by: None, claimed_at: None, playbook_selector_mode: "none".into(), playbook_id: None, source_path: None, source_repo_url: None,
        kind: "standard".into(), alert_cooldown_minutes: None, baseline_version: None, consecutive_failures: 0, failing_since: None, last_error: None, last_error_at: None, canary_events: sqlx::types::Json(vec![]),
    }
}

fn event(i: usize) -> Value {
    json!({"class_uid":1007,"category_uid":1,"activity_id":1,"time":1_790_000_000_000i64,"source_type":"windows_sysmon","message":"Process Create: ".to_string() + &"x".repeat(600),
        "metadata":{"uid":format!("ev-{i:08}"),"version":"1.10.0","log_source":"windows_sysmon"},
        "src_endpoint":{"ip":format!("10.{}.{}.{}", i>>16&255, i>>8&255, i&255),"hostname":format!("wkstn-{i}")},
        "device":{"hostname":format!("wkstn-{i}")},"actor":{"user":{"name":format!("user-{i}"),"uid":"S-1-5-21-1"}},
        "process":{"name":"mimikatz.exe","cmd_line":"mimikatz.exe sekurlsa::logonpasswords","file":{"path":"C:\\Users\\Public\\mimikatz.exe"},"parent_process":{"name":"cmd.exe"}}})
}

fn signal(i: usize, r: &DetectionRule) -> Tier0SignalRecord {
    let t = 1_790_000_000_000i64;
    Tier0SignalRecord { seq: i as u64 + 1, event_id: Uuid::from_u128(i as u128).to_string(), tenant_id: "default".into(), source_type: "windows_sysmon".into(), class_uid: 1007,
        ocsf_version: "1.10.0".into(), event_time_ms: t, ingest_time_ms: t + 5, rule_id: rule_uuid_to_tier0_id(r.id), rule_uid: r.id.to_string(), rule_name: r.name.clone(),
        severity: "high".into(), matched_event: event(i) }
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    println!("section\tcase\tn\tops\tns_op_median\tns_op_min\tallocs_op\textra");
    let now: DateTime<Utc> = Utc.timestamp_opt(1_790_000_010, 0).unwrap();
    let profile: Arc<dyn nanosiem_core::schema::SchemaProfile> = Arc::new(nanosiem_core::schema::OcsfProfile::new());

    // Rule compilation: nPL parse, and parse + real-time view DDL generation.
    let gen = MaterializedViewGenerator::new(clickhouse::Client::default()).with_profile(profile.clone());
    let wide = wide_or();
    for (name, q) in QUERIES {
        let q = if q.is_empty() { wide.as_str() } else { q };
        parse_query(q).unwrap_or_else(|e| panic!("{name}: {e}"));
        bench("compile", &format!("parse_query/{name}"), 1, 2_000, 5, "", || (), |_| { for _ in 0..2_000 { black_box(parse_query(q).unwrap()); } });
        let r = rule(1, q, RuleMode::Alerting, 1);
        match gen.generate_view_ddl(&r) {
            Ok(ddl) => bench("compile", &format!("generate_view_ddl/{name}"), 1, 500, 5, &format!("ddl_bytes={}", ddl.len()), || (), |_| { for _ in 0..500 { black_box(gen.generate_view_ddl(&r).unwrap()); } }),
            Err(e) => println!("compile\tgenerate_view_ddl/{name}\t1\t0\t-\t-\t-\tnot_eligible: {}", e.to_string().replace(['\n', '\t'], " ")),
        }
    }
    bench("compile", "calculate_next_run_phased", 1, 20_000, 5, "cron */5", || (), |_| { for i in 0..20_000u128 { black_box(calculate_next_run_phased("*/5 * * * *", now, Uuid::from_u128(i), 300)); } });

    // Risk scoring of one match group.
    let calc = ScoreCalculator::new().with_profile(profile.clone());
    for mods in [0usize, 1, 10] {
        for evs in [1usize, 100] {
            let r = rule(1, QUERIES[0].1, RuleMode::Alerting, mods);
            let e: Vec<Value> = (0..evs).map(event).collect();
            bench("score", &format!("score_rule_match/{mods}mods"), evs, 1_000, 5, "n = events in group", || (), |_| { for _ in 0..1_000 { black_box(score_rule_match(&calc, &r, &e, 1.0)); } });
        }
    }
    // Batch evaluation of already-matched Tier-0 signals: score + dedup hash + OCSF 2004 build.
    for &n in if quick { &[64usize, 1_000][..] } else { &[64usize, 1_000, 10_000][..] } {
        for (label, mode) in [("alerting", RuleMode::Alerting), ("live", RuleMode::Live)] {
            let rules: Vec<DetectionRule> = (0..100).map(|i| rule(i, QUERIES[0].1, mode, 1)).collect();
            let sigs: Vec<Tier0SignalRecord> = (0..n).map(|i| signal(i, &rules[i % 100])).collect();
            let plan = NanoSignalEvaluator::new(60, 65_536).evaluate_tier0_signal_uncommitted(&rules[0], &sigs[0], 1.0, now);
            bench("evaluate", &format!("tier0_uncommitted/{label}"), n, n, 5, &format!("outcome={:?}", plan.outcome), || NanoSignalEvaluator::new(60, 65_536), |ev| {
                for (i, s) in sigs.iter().enumerate() { black_box(ev.evaluate_tier0_signal_uncommitted(&rules[i % 100], s, 1.0, now)); } });
            if label == "live" {
                bench("evaluate", "tier0_live_as_shipped(recovery+uncommitted+rule_clone)", n, n, 5, "Live path evaluates twice", || NanoSignalEvaluator::new(60, 65_536), |ev| {
                    for (i, s) in sigs.iter().enumerate() { let r = &rules[i % 100];
                        black_box(ev.evaluate_tier0_signal_for_existing_alert_recovery(r, s, 1.0, now));
                        black_box(ev.evaluate_tier0_signal_uncommitted(r, s, 1.0, now)); black_box(r.clone()); } });
            }
        }
    }
    let r = rule(1, QUERIES[0].1, RuleMode::Alerting, 1);
    bench("evaluate", "detection_rule_clone", 1, 20_000, 5, "", || (), |_| { for _ in 0..20_000 { black_box(r.clone()); } });
    let rules: Vec<DetectionRule> = (0..500).map(|i| rule(i, QUERIES[0].1, RuleMode::Alerting, 1)).collect();
    bench("evaluate", "idle_tick_rule_map_500_rules", 500, 1, 9, "rebuilt every 250 ms tick", || (), |_| { black_box(rules.iter().map(|r| (r.id.to_string(), r)).collect::<HashMap<String, &DetectionRule>>()); });
    for n in [100usize, 2_000, 10_000] {
        let evs: Vec<Value> = (0..n).map(event).collect();
        bench("payload", "events_deep_clone", n, n, 5, "per surviving event, several times per run", || (), |_| { black_box(evs.to_vec()); });
        bench("payload", "bound_match_events", n, 1, 5, "ns_op = whole match set", || (), |_| { black_box(bound_match_events(&evs)); });
        bench("payload", "per_event_dedup_hash", n, n, 5, "", || (), |_| { for e in &evs { black_box(compute_per_event_signal_dedup_hash("r", None, r.id, None, std::slice::from_ref(e))); } });
        bench("breaker", "finding_rate_breaker_apply", n, n, 5, "", || { let mut m = HashMap::new(); m.insert(None, (0..n).map(|i| json!({"class_uid":2004,"risk_score":10,"finding_info":{"uid":format!("f{i}"),"analytic":{"uid":format!("r{}", i % 50),"name":"x"}}})).collect::<Vec<_>>()); (FindingRateBreaker::new(FindingRateBreakerConfig::default()), m) }, |(b, m)| { black_box(b.apply(m, 1_790_000_000_000)); });
    }
}
