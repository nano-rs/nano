// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure tests for the ClickHouse per-source health series (NAN-4922).

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, TimeZone, Utc};
use uuid::Uuid;

use super::health_series::*;
use super::types::LogSource;
use crate::auth::ScopeSet;

fn source(name: &str, match_values: Option<&[&str]>, enabled: bool) -> LogSource {
    let json = serde_json::json!({
        "id": Uuid::new_v4().to_string(),
        "name": name,
        "description": null,
        "source_type": "routed",
        "parser_vrl": "",
        "output_fields": null,
        "category": null, "vendor": null, "product": null, "icon": null, "color": null,
        "match_field": null, "match_pattern": null,
        "match_values": match_values.map(|v| v.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
        "validated": true, "validation_error": null,
        "deployed": true, "deployed_at": null, "enabled": enabled,
        "lifecycle_status": "active",
        "stale_alert_enabled": false, "stale_threshold_minutes": 60,
        "sampling_ratio": null, "sampling_exclude_condition": null,
        "source_parser_repository_id": null, "source_parser_path": null,
        "created_at": Utc::now(), "updated_at": Utc::now(),
    });
    serde_json::from_value(json).expect("log source fixture")
}

/// Wednesday 2026-11-04 12:30 UTC.
fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 4, 12, 30, 0).unwrap()
}

fn count(key: &str, hour: DateTime<Utc>, events: i64) -> HourlyCount {
    HourlyCount { route_key: key.into(), hour, events, last_event_at: Some(hour + Duration::minutes(59)) }
}

/// `events` every hour from `from` through the current hour.
fn steady(key: &str, from: DateTime<Utc>, events: i64) -> Vec<HourlyCount> {
    let mut out = Vec::new();
    let mut h = hour_floor(from);
    while h <= hour_floor(now()) {
        out.push(count(key, h, events));
        h += Duration::hours(1);
    }
    out
}

fn data_start() -> DateTime<Utc> {
    hour_floor(now()) - Duration::hours(read_hours(24))
}

#[test]
fn route_keys_follow_match_values_lowercased_else_safe_name() {
    assert_eq!(source_route_keys(&source("Fw", Some(&[" PAN ", "pan", "asa"]), true)), vec!["asa", "pan"]);
    assert_eq!(source_route_keys(&source("My Firewall", None, true)), vec![crate::vector_naming::safe_name("My Firewall")]);
}

#[test]
fn steady_source_with_a_week_of_history_is_healthy_with_a_band() {
    let counts = steady("pan", now() - Duration::days(7), 100);
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Healthy);
    assert_eq!(s.points.len(), 24);
    assert_eq!(s.points.last().unwrap().hour, hour_floor(now()));
    assert!(s.points.last().unwrap().assessment.is_none(), "current hour is never judged");
    let judged = &s.points[s.points.len() - 2];
    assert_eq!(judged.expected, Some(100.0));
    assert_eq!(judged.assessment, Some(BucketAssessment::Normal));
    assert!(s.baseline_days >= 3);
    assert_eq!(s.baseline_days_required, 3);
    assert!(s.segments.is_empty() && !s.segments_available);
    assert_eq!(s.source_slugs, vec!["pan".to_string()]);
}

#[test]
fn new_source_is_learning_not_healthy() {
    let counts = steady("pan", now() - Duration::hours(10), 100);
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Learning);
    assert_eq!(s.baseline_days, 0);
    // Hours before first-seen are unknown, reported as 0 events, no band.
    assert_eq!(s.points[0].events, 0);
    assert_eq!(s.points[0].expected, None);
}

#[test]
fn silent_source_is_stale_and_disabled_wins() {
    let counts: Vec<HourlyCount> = steady("pan", now() - Duration::days(7), 100)
        .into_iter()
        .filter(|c| c.hour < hour_floor(now()) - Duration::hours(3))
        .collect();
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Stale);
    let d = build_series(Uuid::nil(), "pan", &["pan".into()], false, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(d.state, SourceHealthState::Disabled);
}

#[test]
fn drop_below_band_is_degraded() {
    let judged = newest_judged_hour(now(), &HealthPolicy::default());
    let counts: Vec<HourlyCount> = steady("pan", now() - Duration::days(7), 1000)
        .into_iter()
        .map(|c| if c.hour >= judged { HourlyCount { events: 5, ..c } } else { c })
        .collect();
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Degraded);
}

#[test]
fn never_seen_source_is_stale_with_zero_points() {
    let s = build_series(Uuid::nil(), "x", &["x".into()], true, &[], data_start(), 6, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Stale);
    assert_eq!(s.points.len(), 6);
    assert!(s.points.iter().all(|p| p.events == 0 && p.expected.is_none()));
    assert!(s.last_event_at.is_none());
}

#[test]
fn multiple_keys_sum_and_other_sources_are_ignored() {
    let h = hour_floor(now());
    let counts = vec![count("a", h, 3), count("b", h, 4), count("c", h, 100)];
    let s = build_series(Uuid::nil(), "ab", &["a".into(), "b".into()], true, &counts, data_start(), 2, now(), &HealthPolicy::default());
    assert_eq!(s.points.last().unwrap().events, 7);
}

#[test]
fn window_is_clamped() {
    let s = build_series(Uuid::nil(), "x", &["x".into()], true, &[], data_start(), 10_000, now(), &HealthPolicy::default());
    assert_eq!(s.window_hours, MAX_SERIES_HOURS);
    let s = build_series(Uuid::nil(), "x", &["x".into()], true, &[], data_start(), 0, now(), &HealthPolicy::default());
    assert_eq!(s.window_hours, 1);
}

#[test]
fn build_all_skips_enrichment_sources() {
    let mut e = source("enr", Some(&["enr"]), true);
    e.kind = "enrichment".into();
    let all = build_all_series(&[source("pan", Some(&["pan"]), true), e], &[], data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].log_source_name, "pan");
}

#[test]
fn sql_escapes_keys_and_applies_scope() {
    let sql = hourly_sql("nanosiem.logs_per_source_5m_v2", "ocsf", 192, &ScopeSet::unrestricted(), &["o'brien".into(), "PAN".into()]);
    assert!(sql.contains("source_type IN ('o''brien', 'pan')"), "{sql}");
    assert!(sql.contains("schema_profile = 'ocsf'"));
    assert!(sql.contains("INTERVAL 192 HOUR"));
    assert!(!sql.contains("scope_source_type_complete"));
    let denied = ScopeSet::from_denied(BTreeSet::from(["secret".to_string()]));
    let sql = hourly_sql("t", "ocsf", 24, &denied, &["pan".into()]);
    assert!(sql.contains("scope_source_type_complete = 1"), "{sql}");
    // NAN-5793: the denied name is a bound parameter, not SQL text.
    assert!(!sql.contains("secret") && sql.contains("{nano_source_deny:Array(String)}"), "{sql}");
}

#[test]
fn read_hours_cover_window_and_lookback_within_retention() {
    assert_eq!(read_hours(24), 170);
    assert_eq!(read_hours(1), 169);
}

#[test]
fn parses_json_each_row() {
    let body = "{\"route_key\":\"pan\",\"hour_s\":\"1793793600\",\"events\":\"42\",\"last_ms\":\"1793795000000\"}\n\
                {\"route_key\":\"x\",\"hour_s\":1793793600,\"events\":0,\"last_ms\":0}\n\ngarbage\n";
    let rows = parse_hourly_rows(body);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].events, 42);
    assert_eq!(rows[0].hour.timestamp(), 1793793600);
    assert!(rows[0].last_event_at.is_some());
    assert!(rows[1].last_event_at.is_none());
}

#[test]
fn json_shape_matches_web_contract() {
    let s = build_series(Uuid::nil(), "x", &["x".into()], true, &[], data_start(), 1, now(), &HealthPolicy::default());
    let v = serde_json::to_value(&s).unwrap();
    for key in ["log_source_id", "log_source_name", "source_slugs", "state", "window_hours", "last_event_at",
        "baseline_days", "baseline_days_required", "points", "segments", "segments_available"] {
        assert!(v.get(key).is_some(), "missing {key}");
    }
    assert!(v["log_source_id"].as_str().unwrap().starts_with("lsrc_"));
    assert_eq!(v["state"], "stale");
    let p = &v["points"][0];
    for key in ["hour", "events", "expected", "low", "high", "assessment"] {
        assert!(p.get(key).is_some(), "missing point {key}");
    }
}

#[test]
fn undeployed_draft_is_judged_on_data_not_disabled() {
    // Connect-first: a draft receives through its tokens before any parser is
    // deployed, so `enabled = false` must not read as disabled (connect_state's rule).
    let mut draft = source("vpn", Some(&["acme_vpn"]), false);
    draft.deployed = false;
    draft.lifecycle_status = "draft".into();
    let mut off = source("pan", Some(&["pan"]), false);
    off.deployed = true;
    let counts = vec![HourlyCount { route_key: "acme_vpn".into(), hour: hour_floor(now()), events: 3, last_event_at: Some(now()) }];
    let all = build_all_series(&[draft, off], &counts, data_start(), 6, now(), &HealthPolicy::default());
    assert_ne!(all[0].state, SourceHealthState::Disabled);
    assert_eq!(all[0].points.last().map(|p| p.events), Some(3));
    assert_eq!(all[1].state, SourceHealthState::Disabled);
}

#[test]
fn exact_last_event_age_is_authoritative_for_stale() {
    // 12:59, low-volume source last seen at 11:01: the 11:00 bucket has an
    // event, but the source has been silent 118 minutes, so it is stale.
    let at = Utc.with_ymd_and_hms(2026, 11, 4, 12, 59, 0).unwrap();
    let eleven = Utc.with_ymd_and_hms(2026, 11, 4, 11, 0, 0).unwrap();
    let counts = vec![HourlyCount { route_key: "vpn".into(), hour: eleven, events: 1, last_event_at: Some(eleven + Duration::minutes(1)) }];
    let s = build_series(Uuid::nil(), "vpn", &["vpn".into()], true, &counts, at - Duration::days(8), 24, at, &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Stale);
    // Last seen 12:01: 58 minutes, not stale.
    let fresh = vec![HourlyCount { route_key: "vpn".into(), hour: eleven + Duration::hours(1), events: 1, last_event_at: Some(eleven + Duration::minutes(61)) }];
    let s = build_series(Uuid::nil(), "vpn", &["vpn".into()], true, &fresh, at - Duration::days(8), 24, at, &HealthPolicy::default());
    assert_ne!(s.state, SourceHealthState::Stale);
}

#[test]
fn empty_judged_hour_with_a_baseline_is_source_silent() {
    let judged = newest_judged_hour(now(), &HealthPolicy::default());
    let counts: Vec<HourlyCount> = steady("pan", now() - Duration::days(7), 100)
        .into_iter()
        .filter(|c| c.hour != judged)
        .collect();
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    let point = s.points.iter().find(|p| p.hour == judged).unwrap();
    assert_eq!(point.events, 0);
    assert_eq!(point.assessment, Some(BucketAssessment::SourceSilent));
    assert_eq!(assess(0, Some(Baseline { expected: 100.0, low: 50.0, high: 150.0, samples: 7 }), Some(0), &HealthPolicy::default()), BucketAssessment::SourceSilent);
}

#[test]
fn future_dated_events_cannot_keep_a_source_fresh() {
    let old = hour_floor(now()) - Duration::hours(5);
    let future = Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap();
    let counts = vec![
        HourlyCount { route_key: "pan".into(), hour: old, events: 10, last_event_at: Some(old + Duration::minutes(5)) },
        HourlyCount { route_key: "pan".into(), hour: future, events: 1, last_event_at: Some(future) },
        // A current-hour bucket whose max timestamp is ahead of now is clamped.
    ];
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &counts, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.state, SourceHealthState::Stale);
    assert_eq!(s.last_event_at, Some(old + Duration::minutes(5)));
    let ahead = vec![HourlyCount { route_key: "pan".into(), hour: hour_floor(now()), events: 2, last_event_at: Some(future) }];
    let s = build_series(Uuid::nil(), "pan", &["pan".into()], true, &ahead, data_start(), 24, now(), &HealthPolicy::default());
    assert_eq!(s.last_event_at, Some(now()));
}

#[test]
fn sql_bounds_the_scan_above_in_the_same_where() {
    let sql = hourly_sql("t", "ocsf", 24, &ScopeSet::unrestricted(), &["pan".into()]);
    assert!(sql.contains("AND bucket_start < toStartOfHour(now()) + INTERVAL 1 HOUR"), "{sql}");
    assert!(sql.contains("SETTINGS max_execution_time = 15"), "{sql}");
    assert_eq!(sql.matches("WHERE").count(), 1, "{sql}");
    assert!(!sql.to_uppercase().contains("PREWHERE"), "{sql}");
}

#[test]
fn sparse_webhook_is_quiet_normal_not_stale_and_active_when_events_in_24h() {
    // 7-day history with 1 event 5 full days before judged_until and 1 event 3 days ago: median is 0.
    let judged = newest_judged_hour(now(), &HealthPolicy::default());
    let counts = vec![
        count("stripe_events", judged - Duration::days(5), 1),
        count("stripe_events", judged - Duration::days(3), 2),
    ];
    let (series, last) = collect_hourly_series(&["stripe_events".into()], &counts, data_start(), now());
    let v = evaluate_source_volume_health(
        &series,
        0,
        last,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert!(v.normal_range_ready, "5 days observed >= 3");
    assert_eq!(v.baseline_days_observed, 5);
    assert_eq!(v.expected_events_per_hour, Some(0.0));
    assert_eq!(v.health_state, SmartSourceHealthState::QuietNormal);
    assert_eq!(v.health_reason.as_deref(), Some("Quiet, normal here"));
    assert!(!v.volume_anomaly_active);

    // Sparse webhook that sent 4 events 5 hours ago is `receiving`, not stale or quiet.
    let mut with_today = counts;
    with_today.push(count("stripe_events", hour_floor(now()) - Duration::hours(5), 4));
    let (series2, last2) =
        collect_hourly_series(&["stripe_events".into()], &with_today, data_start(), now());
    let v2 = evaluate_source_volume_health(
        &series2,
        4,
        last2,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v2.health_state, SmartSourceHealthState::Receiving);
    assert_eq!(v2.health_reason, None);
}

#[test]
fn sustained_volume_drop_reports_exact_rate_and_duration() {
    // cf_security_events: ~240 events/hr (4/min) for 7 days, collapsing 10h ago to 2/hr
    // while still trickling a recent event 14 minutes ago.
    let cur = hour_floor(now());
    let judged = newest_judged_hour(now(), &HealthPolicy::default());
    let drop_start = judged - Duration::hours(9); // 10 settled hours including `judged`
    let counts: Vec<HourlyCount> = steady("cf_security_events", now() - Duration::days(7), 240)
        .into_iter()
        .map(|c| {
            if c.hour == cur {
                HourlyCount {
                    events: 1,
                    last_event_at: Some(now() - Duration::minutes(14)),
                    ..c
                }
            } else if c.hour >= drop_start {
                HourlyCount { events: 2, ..c }
            } else {
                c
            }
        })
        .collect();
    let (series, last) =
        collect_hourly_series(&["cf_security_events".into()], &counts, data_start(), now());
    let v = evaluate_source_volume_health(
        &series,
        3400,
        last,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            parsed_pct: Some(100.0),
            ..Default::default()
        },
    );
    assert_eq!(v.hourly_24h.len(), 24);
    assert!(v.normal_range_ready);
    assert_eq!(v.expected_events_per_hour, Some(240.0));
    assert_eq!(v.normal_rate_per_min, Some(4.0));
    assert_eq!(v.health_state, SmartSourceHealthState::VolumeDropped);
    assert_eq!(v.drop_duration_hours, Some(10));
    assert_eq!(
        v.health_reason.as_deref(),
        Some("Volume fell from ~4/min to almost none, 10 hours ago")
    );
    assert!(v.volume_anomaly_active);
    assert_eq!(v.volume_anomaly_direction, Some("drop"));
    assert_eq!(v.parsed_pct, Some(100.0));
}

#[test]
fn unexpected_silence_vs_one_off_token_vs_never_sent_vs_not_parsed() {
    // 1. Steady 600/hr source silent for 3 hours -> silent_unexpected.
    let counts: Vec<HourlyCount> = steady("pan", now() - Duration::days(7), 600)
        .into_iter()
        .filter(|c| c.hour <= hour_floor(now()) - Duration::hours(4))
        .collect();
    let (series, last) = collect_hourly_series(&["pan".into()], &counts, data_start(), now());
    let v = evaluate_source_volume_health(
        &series,
        12_000,
        last,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v.health_state, SmartSourceHealthState::SilentUnexpected);
    assert!(
        v.health_reason.as_deref().unwrap().contains("Silent for 3 hours"),
        "{:?}",
        v.health_reason
    );

    // 2. Source with >7d silence but 7 prior token requests (cf_audit) -> silent_unexpected (28 days).
    let empty = HourlySeries::default();
    let v_audit = evaluate_source_volume_health(
        &empty,
        0,
        None,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            token_last_used_at: Some(now() - Duration::days(28)),
            token_request_count: 7,
            ..Default::default()
        },
    );
    assert_eq!(v_audit.health_state, SmartSourceHealthState::SilentUnexpected);
    assert_eq!(v_audit.health_reason.as_deref(), Some("Silent for 28 days"));

    // 3. One-off token with 1 lifetime request (doppler_activity) -> quiet_normal, not silent_unexpected.
    let v_doppler = evaluate_source_volume_health(
        &empty,
        0,
        None,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            token_last_used_at: Some(now() - Duration::days(20)),
            token_request_count: 1,
            ..Default::default()
        },
    );
    assert_eq!(v_doppler.health_state, SmartSourceHealthState::QuietNormal);
    assert_eq!(v_doppler.health_reason.as_deref(), Some("Quiet, normal here"));

    // 4. Never sent (empty counts, no historical/token usage) -> never_sent, no division-by-zero / NaN.
    let v_never = evaluate_source_volume_health(
        &empty,
        0,
        None,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v_never.health_state, SmartSourceHealthState::NeverSent);
    assert_eq!(v_never.current_rate_per_min, None);
    assert_eq!(v_never.normal_rate_per_min, None);
    assert_eq!(v_never.hourly_24h.len(), 24);
    assert!(v_never.hourly_24h.iter().all(|b| b.events == 0 && b.normal_median.is_none()));

    // 5. Draft receiving events -> not_parsed with 0% parsed_pct.
    let draft_counts = vec![HourlyCount {
        route_key: "github_webhook".into(),
        hour: hour_floor(now()),
        events: 212,
        last_event_at: Some(now() - Duration::minutes(6)),
    }];
    let (draft_series, draft_last) =
        collect_hourly_series(&["github_webhook".into()], &draft_counts, data_start(), now());
    let v_draft = evaluate_source_volume_health(
        &draft_series,
        212,
        draft_last,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: false,
            enabled: false,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v_draft.health_state, SmartSourceHealthState::NotParsed);
    assert_eq!(v_draft.parsed_pct, Some(0.0));
    assert_eq!(
        v_draft.health_reason.as_deref(),
        Some("Events are arriving, but no parser is live")
    );
}

#[test]
fn learning_phase_under_three_days_never_flags_volume_anomaly() {
    let judged = newest_judged_hour(now(), &HealthPolicy::default());
    let counts = steady("new_src", judged - Duration::days(2), 500);
    let (series, last) = collect_hourly_series(&["new_src".into()], &counts, data_start(), now());
    let v = evaluate_source_volume_health(
        &series,
        12_000,
        last,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v.baseline_days_observed, 2);
    assert!(!v.normal_range_ready);
    assert_eq!(v.expected_events_per_hour, None);
    assert_eq!(v.normal_rate_per_min, None);
    assert!(v.current_rate_per_min.unwrap() > 0.0);
    assert_eq!(v.health_state, SmartSourceHealthState::Receiving);
    assert!(!v.volume_anomaly_active);
}

#[test]
fn parse_rates_sql_is_scoped_and_parser_computes_clean_pct() {
    let id1 = Uuid::now_v7();
    let id2 = Uuid::now_v7();
    let denied = ScopeSet::from_denied(BTreeSet::from(["secret".to_string()]));
    let sql = parse_rates_24h_sql("nanosiem.parser_health_5m", &[id1, id2], &denied);
    assert!(sql.contains(&id1.to_string()));
    assert!(sql.contains("{nano_source_deny:Array(String)}"));
    assert!(!sql.contains("secret"));

    let body = format!(
        "{{\"parser_id\":\"{id1}\",\"parser_events_24h\":\"100\",\"parse_errors_24h\":\"2\",\"parse_fallbacks_24h\":\"3\"}}\n\
         {{\"parser_id\":\"{id2}\",\"parser_events_24h\":\"0\",\"parse_errors_24h\":\"0\",\"parse_fallbacks_24h\":\"0\"}}\n"
    );
    let rates = parse_parse_rates_rows(&body);
    assert!((rates[&id1] - 95.0).abs() < 1e-6);
    assert!(!rates.contains_key(&id2), "zero-attempt parsers omit parsed_pct");
}

#[test]
fn single_delayed_batch_hour_does_not_false_page_volume_drop() {
    // P2-5: an hourly S3/cloud-audit batch pull whose latest settled hour is
    // empty/low (1 hour only) must NOT trigger VolumeDropped or volume anomaly.
    let policy = HealthPolicy::default();
    let judged = newest_judged_hour(now(), &HealthPolicy { settle_minutes: 15, ..policy });
    let counts: Vec<HourlyCount> = steady("aws_cloudtrail", now() - Duration::days(7), 240)
        .into_iter()
        .map(|c| if c.hour == judged { HourlyCount { events: 2, ..c } } else { c })
        .collect();
    let (series, last) =
        collect_hourly_series(&["aws_cloudtrail".into()], &counts, data_start(), now());
    let v = evaluate_source_volume_health(
        &series,
        5500,
        last,
        now(),
        &policy,
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v.health_state, SmartSourceHealthState::Receiving);
    assert!(!v.volume_anomaly_active);
    assert_eq!(v.drop_duration_hours, None);
}

#[test]
fn bursty_source_with_zero_low_bound_detects_two_hour_total_outage() {
    // P2-6: bursty source with large MAD so `normal_low` clamps to 0.0,
    // while `normal_median` >= 10.0. Two consecutive settled 0-event hours
    // while events trickle in current hour must still trigger VolumeDropped!
    let policy = HealthPolicy::default();
    let cur = hour_floor(now());
    let judged = newest_judged_hour(now(), &HealthPolicy { settle_minutes: 15, ..policy });
    let mut counts = Vec::new();
    let burst_by_day = [20i64, 200, 10, 300, 80, 150, 40]; // median 80, MAD large -> low = 0.0
    for day_back in 1..=7i64 {
        let ev = burst_by_day[(day_back - 1) as usize];
        for h_off in 0..24i64 {
            let h = cur - Duration::days(day_back) - Duration::hours(h_off);
            counts.push(count("bursty_api", h, ev));
        }
    }
    // Today: healthy until 2 settled hours ago, then 0 for 2 settled hours, 1 trickle in cur hour.
    for back in 1..24i64 {
        let h = cur - Duration::hours(back);
        let ev = if h == judged || h == judged - Duration::hours(1) { 0 } else { 80 };
        if ev > 0 {
            counts.push(count("bursty_api", h, ev));
        }
    }
    counts.push(HourlyCount {
        route_key: "bursty_api".into(),
        hour: cur,
        events: 1,
        last_event_at: Some(now() - Duration::minutes(5)),
    });

    let (series, last) = collect_hourly_series(
        &["bursty_api".into()],
        &counts,
        cur - Duration::hours(read_hours(24)),
        now(),
    );
    let bl = seasonal_baseline(&series, judged, &policy).unwrap();
    assert_eq!(bl.low, 0.0, "fixture must exercise MAD low clamped to 0.0");
    assert!(bl.expected >= 10.0);

    let v = evaluate_source_volume_health(
        &series,
        1600,
        last,
        now(),
        &policy,
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v.health_state, SmartSourceHealthState::VolumeDropped);
    assert!(v.volume_anomaly_active);
    assert_eq!(v.drop_duration_hours, Some(2));
}

#[test]
fn clickhouse_seven_day_bounded_dark_deployed_source_is_not_never_sent() {
    // P1-4: On ClickHouse (7-day rollup TTL), a deployed source >7d old with 0 rollup rows
    // must NOT falsely claim NeverSent ("No events received yet").
    let empty = HourlySeries::default();
    let v_old = evaluate_source_volume_health(
        &empty,
        0,
        None,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            history_bounded_to_7d: true,
            source_age_days: Some(30),
            ..Default::default()
        },
    );
    assert_eq!(v_old.health_state, SmartSourceHealthState::QuietNormal);
    assert_eq!(
        v_old.health_reason.as_deref(),
        Some("No events in the last 7 days")
    );

    // By contrast, a deployed source only 2 days old IS proven NeverSent because the 7d
    // rollup covers 100% of its lifetime.
    let v_new = evaluate_source_volume_health(
        &empty,
        0,
        None,
        now(),
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            history_bounded_to_7d: true,
            source_age_days: Some(2),
            ..Default::default()
        },
    );
    assert_eq!(v_new.health_state, SmartSourceHealthState::NeverSent);
    assert_eq!(
        v_new.health_reason.as_deref(),
        Some("No events received yet")
    );
}

#[test]
fn baseline_days_observed_stays_seven_during_start_of_hour_settle_window() {
    // P3: at 12:05 UTC (inside the 15m settle window), judged_until is 10:00 UTC,
    // so day -7 is `cur - 170h`. `read_hours(24) = 170` keeps baseline_days_observed = 7!
    let at_05 = Utc.with_ymd_and_hms(2026, 11, 4, 12, 5, 0).unwrap();
    let cur = hour_floor(at_05);
    let read_start = cur - Duration::hours(read_hours(24));
    let mut counts = Vec::new();
    let mut h = read_start;
    while h <= cur {
        counts.push(count("steady_fw", h, 100));
        h += Duration::hours(1);
    }
    let (series, last) = collect_hourly_series(&["steady_fw".into()], &counts, read_start, at_05);
    let v = evaluate_source_volume_health(
        &series,
        2400,
        last,
        at_05,
        &HealthPolicy::default(),
        SmartHealthContext {
            deployed: true,
            enabled: true,
            stale_threshold_minutes: 60,
            ..Default::default()
        },
    );
    assert_eq!(v.baseline_days_observed, 7);
    assert!(v.normal_range_ready);
}

#[test]
fn nan6222_post_publish_connect_status_turns_healthy_and_avoids_stale_not_parsed() {
    use crate::auth::ScopeSet;
    use crate::log_sources::connect::{
        connect_statuses_enriched_with_post_publish, SourceActivity,
    };
    use std::collections::HashMap;

    let current = now();
    let published_5m_ago = current - Duration::minutes(5);
    let mut ls = source("ops_platform_audit", Some(&["ops_platform_audit"]), true);
    let source_id = ls.id;
    ls.parser_vrl = "# Deterministically compiled by etch\n. = parse_json!(.message)\n.class_uid = 6003\n".to_string();
    ls.deployed_at = Some(published_5m_ago);
    ls.created_at = current - Duration::days(3);
    ls.updated_at = published_5m_ago;

    let activity = vec![SourceActivity {
        route_key: "ops_platform_audit".to_string(),
        events_24h: 112,
        first_seen: Some(current - Duration::hours(20)),
        last_seen: Some(current - Duration::minutes(1)),
    }];
    let hourly = vec![count("ops_platform_audit", hour_floor(current), 112)];
    let stale_24h_rates = HashMap::from([(source_id, 0.0_f64)]);

    // Case 1: Pre-publish 24h was 0% parsed (100 class_uid=0), post-publish has 12 events @ 100% parsed (class_uid=6003).
    // Must immediately show Receiving + 100%, NEVER not_parsed!
    let post_pub_healthy = HashMap::from([(source_id, (100.0_f64, 12_u64))]);
    let statuses = connect_statuses_enriched_with_post_publish(
        std::slice::from_ref(&ls),
        &activity,
        &[],
        &hourly,
        data_start(),
        &stale_24h_rates,
        &post_pub_healthy,
        &HashMap::new(),
        &ScopeSet::unrestricted(),
        current,
        &HealthPolicy::default(),
        false,
    );
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].health_state, SmartSourceHealthState::Receiving);
    assert_eq!(statuses[0].parsed_pct, Some(100.0));
    assert_eq!(statuses[0].recent_parsed_pct, Some(100.0));
    assert_eq!(statuses[0].parser_updated_at, Some(published_5m_ago));

    // Case 2: Live non-passthrough parser published 5m ago, 0 post-publish events have arrived yet,
    // stale 24h rate was 0% -> must NOT mark `not_parsed`!
    let statuses_waiting = connect_statuses_enriched_with_post_publish(
        std::slice::from_ref(&ls),
        &activity,
        &[],
        &hourly,
        data_start(),
        &stale_24h_rates,
        &HashMap::new(),
        &HashMap::new(),
        &ScopeSet::unrestricted(),
        current,
        &HealthPolicy::default(),
        false,
    );
    assert_ne!(
        statuses_waiting[0].health_state,
        SmartSourceHealthState::NotParsed,
        "recently published live parser with 0 post-publish events must not be flagged not_parsed from stale pre-publish traffic"
    );
    assert_eq!(statuses_waiting[0].parsed_pct, None);

    // Case 3: Post-publish events STILL fail (20% parsed) -> marks NotParsed with "since parser publish" reason.
    let post_pub_failing = HashMap::from([(source_id, (20.0_f64, 10_u64))]);
    let statuses_failing = connect_statuses_enriched_with_post_publish(
        std::slice::from_ref(&ls),
        &activity,
        &[],
        &hourly,
        data_start(),
        &stale_24h_rates,
        &post_pub_failing,
        &HashMap::new(),
        &ScopeSet::unrestricted(),
        current,
        &HealthPolicy::default(),
        false,
    );
    assert_eq!(statuses_failing[0].health_state, SmartSourceHealthState::NotParsed);
    assert_eq!(statuses_failing[0].parsed_pct, Some(20.0));
    assert!(
        statuses_failing[0]
            .health_reason
            .as_deref()
            .is_some_and(|r| r.contains("since parser publish")),
        "expected post-publish reason, got {:?}",
        statuses_failing[0].health_reason
    );

    // Case 4: ClickHouse `parse_post_publish_rate_rows` strictly excludes pre-publish AND
    // straddling 5-minute buckets (P2-6: publish at 10:04:50 must exclude [10:00:00, 10:05:00)!).
    let publish_10_04_50 = Utc.with_ymd_and_hms(2026, 11, 4, 10, 4, 50).unwrap();
    let pre_bucket_09_55 = Utc.with_ymd_and_hms(2026, 11, 4, 9, 55, 0).unwrap().timestamp();
    let straddle_bucket_10_00 = Utc.with_ymd_and_hms(2026, 11, 4, 10, 0, 0).unwrap().timestamp();
    let post_bucket_10_05 = Utc.with_ymd_and_hms(2026, 11, 4, 10, 5, 0).unwrap().timestamp();
    let ch_body_straddle_only = format!(
        "{{\"parser_id\":\"{source_id}\",\"bucket_s\":{pre_bucket_09_55},\"parser_events\":100,\"parse_errors\":0,\"parse_fallbacks\":100}}\n\
         {{\"parser_id\":\"{source_id}\",\"bucket_s\":{straddle_bucket_10_00},\"parser_events\":80,\"parse_errors\":0,\"parse_fallbacks\":80}}\n"
    );
    let cutoffs = HashMap::from([(source_id, publish_10_04_50)]);
    let parsed_straddle_only = parse_post_publish_rate_rows(&ch_body_straddle_only, &cutoffs);
    assert!(
        parsed_straddle_only.is_empty(),
        "straddling bucket [10:00:00, 10:05:00) must be strictly excluded for publish at 10:04:50; got {parsed_straddle_only:?}"
    );

    let ch_body_with_post = format!(
        "{ch_body_straddle_only}\
         {{\"parser_id\":\"{source_id}\",\"bucket_s\":{post_bucket_10_05},\"parser_events\":10,\"parse_errors\":0,\"parse_fallbacks\":0}}\n"
    );
    let parsed_ch = parse_post_publish_rate_rows(&ch_body_with_post, &cutoffs);
    assert_eq!(parsed_ch.get(&source_id), Some(&(100.0, 10)));
}
