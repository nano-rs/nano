// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a6: per-source timezones (round 3 #13).
//! `r3_bug_*` tests assert correct behavior and FAIL while the gap exists.

use chrono::DateTime;
use nano_spool::ingest::ParserRegistry;
use std::collections::HashMap;
use std::sync::Arc;

fn ms(rfc3339: &str) -> i64 {
    DateTime::parse_from_rfc3339(rfc3339).unwrap().timestamp_millis()
}

/// Parser `acme_fw` (alias `acme_firewall`), no `default_timezone`, VRL parses a zone-less time.
fn registry() -> (Arc<ParserRegistry>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let pdir = tmp.path().join("acme_fw");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::write(
        pdir.join("parser.yaml"),
        r#"
name: acme_fw
ocsf_version: "1.10.0"
match_values:
  - acme_fw
  - acme_firewall
parser_vrl: |
  parsed = parse_json!(.message)
  .class_uid = 6002
  .category_uid = 6
  .activity_id = 99
  .type_uid = 600299
  .time = to_unix_timestamp(parse_timestamp!(parsed.ts, "%Y-%m-%d %H:%M:%S"), unit: "milliseconds")
  .message = parsed.msg
"#,
    )
    .unwrap();
    let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
    assert_eq!(rep.compiled_ok, 1, "{rep:?}");
    (Arc::new(reg), tmp)
}

fn raw(ts: &str) -> String {
    format!(r#"{{"ts":"{ts}","msg":"x"}}"#)
}

fn set(reg: &ParserRegistry, st: &str, tz: &str) {
    let mut m = HashMap::new();
    m.insert(st.to_string(), tz.to_string());
    reg.set_source_timezones(&m).expect("zone accepted");
}

/// Control: a DST-aware IANA name with a slash is applied with DST.
#[test]
fn r3_ok_europe_paris_applies_summer_time() {
    let (reg, _t) = registry();
    set(&reg, "acme_fw", "Europe/Paris");
    let got = reg.parse_raw(Some("acme_fw"), &raw("2026-07-15 12:00:00"), ms("2026-07-15T18:00:00Z"), 0).event_time_ms;
    assert_eq!(got, ms("2026-07-15T10:00:00Z"));
}

/// The API stores chrono-tz names such as `CET`, `EET`, `WET` (valid, DST-observing IANA zones,
/// accepted by `nanosiem_core::timezone::normalize_source_timezone`). nanostore's
/// `parse_ingest_timezone` only looks up chrono-tz first for names containing `/`; slash-less
/// names hit the fixed-offset abbreviation table, which maps them to their WINTER offset with no
/// DST. Every zone-less summer timestamp from such a source is stored one hour off.
#[test]
fn r3_bug_slashless_iana_zones_lose_daylight_saving() {
    let (reg, _t) = registry();
    let mut wrong = Vec::new();
    for (zone, expect) in [
        ("CET", "2026-07-15T10:00:00Z"),
        ("EET", "2026-07-15T09:00:00Z"),
        ("WET", "2026-07-15T11:00:00Z"),
    ] {
        assert!(zone.parse::<chrono_tz::Tz>().is_ok(), "{zone} is a chrono-tz zone the API accepts");
        set(&reg, "acme_fw", zone);
        let got = reg.parse_raw(Some("acme_fw"), &raw("2026-07-15 12:00:00"), ms("2026-07-15T18:00:00Z"), 0).event_time_ms;
        println!("{zone}: local noon July -> {} (expected {expect}) zone={:?}",
            chrono::DateTime::from_timestamp_millis(got).unwrap(), reg.source_timezone("acme_fw"));
        if got != ms(expect) {
            wrong.push((zone, got - ms(expect)));
        }
    }
    assert!(wrong.is_empty(), "zones stored without DST (zone, error ms): {wrong:?}");
}

/// The zone map is keyed by the parser NAME. A log source whose source_type is one of the
/// parser's match values (an alias) gets no zone: events stay in UTC, silently.
#[test]
fn r3_bug_zone_keyed_by_alias_is_not_applied() {
    let (reg, _t) = registry();
    set(&reg, "acme_firewall", "America/New_York");
    let got = reg.parse_raw(Some("acme_firewall"), &raw("2026-07-15 12:00:00"), ms("2026-07-15T18:00:00Z"), 0).event_time_ms;
    println!("alias-keyed zone: {}", chrono::DateTime::from_timestamp_millis(got).unwrap());
    assert_eq!(got, ms("2026-07-15T16:00:00Z"), "zone pushed under the alias source_type was ignored");
}

/// DST edge cases in America/New_York: the ambiguous fall-back hour and the spring-forward gap.
/// Correct: the ambiguous hour resolves to one of its two instants; the gap time is not
/// replaced by ingest time. Observed: both events fail the parser's `parse_timestamp!` (VRL now
/// runs in the source zone) and fall back to ingest time.
#[test]
fn r3_bug_dst_ambiguous_and_gap_times_fall_back_to_ingest_time() {
    let (reg, _t) = registry();
    set(&reg, "acme_fw", "America/New_York");
    // 2026-11-01 01:30 local happens twice: 05:30Z (EDT) and 06:30Z (EST).
    let amb_rec = reg.parse_raw(Some("acme_fw"), &raw("2026-11-01 01:30:00"), ms("2026-11-01T12:00:00Z"), 0);
    println!("ambiguous record: class_uid={} payload={}", amb_rec.class_uid, amb_rec.payload);
    let amb = amb_rec.event_time_ms;
    let ok_rec = reg.parse_raw(Some("acme_fw"), &raw("2026-11-01 03:30:00"), ms("2026-11-01T12:00:00Z"), 0);
    println!("unambiguous control: class_uid={} time={}", ok_rec.class_uid, ok_rec.event_time_ms);
    // 2026-03-08 02:30 local does not exist (clocks jump 02:00 -> 03:00).
    let gap = reg.parse_raw(Some("acme_fw"), &raw("2026-03-08 02:30:00"), ms("2026-03-08T12:00:00Z"), 0).event_time_ms;
    let f = |v: i64| chrono::DateTime::from_timestamp_millis(v).unwrap().to_rfc3339();
    println!("ambiguous 01:30 -> {}; gap 02:30 -> {}", f(amb), f(gap));
    assert!(amb == ms("2026-11-01T05:30:00Z") || amb == ms("2026-11-01T06:30:00Z"), "ambiguous: {}", f(amb));
    assert_ne!(gap, ms("2026-03-08T02:30:00Z"), "gap time read as UTC");
    assert_ne!(gap, ms("2026-03-08T12:00:00Z"), "gap time silently replaced by ingest time");
}

/// Wave 6B (a6-7): the rule picked for the DST edges is deterministic: the fold takes the
/// earlier instant (EDT, 05:30Z) and the gap is read on the pre-transition offset (EST, so
/// 02:30 becomes 07:30Z = 03:30 EDT). Stronger than the either-instant check above.
#[test]
fn w6b_dst_fold_and_gap_resolve_by_the_documented_rule() {
    let (reg, _t) = registry();
    set(&reg, "acme_fw", "America/New_York");
    let amb = reg.parse_raw(Some("acme_fw"), &raw("2026-11-01 01:30:00"), ms("2026-11-01T12:00:00Z"), 0).event_time_ms;
    let gap = reg.parse_raw(Some("acme_fw"), &raw("2026-03-08 02:30:00"), ms("2026-03-08T12:00:00Z"), 0).event_time_ms;
    assert_eq!(amb, ms("2026-11-01T05:30:00Z"));
    assert_eq!(gap, ms("2026-03-08T07:30:00Z"));
    // CET in summer and winter (a6-6), through the same path.
    set(&reg, "acme_fw", "CET");
    let jan = reg.parse_raw(Some("acme_fw"), &raw("2026-01-15 12:00:00"), ms("2026-01-15T18:00:00Z"), 0).event_time_ms;
    assert_eq!(jan, ms("2026-01-15T11:00:00Z"));
    // A non-tz-database abbreviation stays a fixed offset (CEST is always +02:00).
    set(&reg, "acme_fw", "CEST");
    let jan = reg.parse_raw(Some("acme_fw"), &raw("2026-01-15 12:00:00"), ms("2026-01-15T18:00:00Z"), 0).event_time_ms;
    assert_eq!(jan, ms("2026-01-15T10:00:00Z"));
}

/// Wave 6B (a6-16): pushed zones survive a restart. The PUT persists the map under the
/// control-state dir; a fresh registry loading that dir applies the zone before any new push,
/// including a zone keyed by an alias.
#[test]
fn w6b_source_timezones_persist_across_restart() {
    use nano_spool::ingest::{load_persisted_source_timezones, persist_source_timezones_atomic};
    let (reg, _t) = registry();
    let dir = tempfile::tempdir().unwrap();
    let mut m = HashMap::new();
    m.insert("acme_firewall".to_string(), "Europe/Paris".to_string());
    m.insert("other_src".to_string(), "+05:30".to_string());
    reg.set_source_timezones(&m).unwrap();
    persist_source_timezones_atomic(dir.path(), &reg.source_timezone_specs()).unwrap();

    let (fresh, _t2) = registry();
    assert!(fresh.source_timezone("acme_fw").is_none());
    assert_eq!(load_persisted_source_timezones(dir.path(), &fresh).unwrap(), 2);
    let got = fresh.parse_raw(Some("acme_fw"), &raw("2026-07-15 12:00:00"), ms("2026-07-15T18:00:00Z"), 0).event_time_ms;
    assert_eq!(got, ms("2026-07-15T10:00:00Z"), "alias-keyed persisted zone applies to the parser");
    assert_eq!(fresh.source_timezone_specs().get("other_src").map(String::as_str), Some("+05:30"));
    // A corrupt zone in the file is refused whole, nothing applied.
    std::fs::write(
        dir.path().join("source_timezones.json"),
        r#"{"version":1,"timezones":{"acme_fw":"Mars/Olympus"}}"#,
    )
    .unwrap();
    let (fresh2, _t3) = registry();
    assert!(load_persisted_source_timezones(dir.path(), &fresh2).is_err());
    assert!(fresh2.source_timezone("acme_fw").is_none());
}
