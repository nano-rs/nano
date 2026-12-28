// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-1747 pure-logic tests for the alert repository: the SOAR stream safety
//! lag (A5) and the status-count mapper (A12). Kept in a sibling file per the
//! repo convention (tests in dedicated files, not large inline modules).

use super::*;
use chrono::{TimeZone, Utc};

#[test]
fn apply_safety_lag_subtracts_positive_lag() {
    let now = Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 30).unwrap();
    let cutoff = apply_safety_lag(now, 5);
    assert_eq!(cutoff, Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 25).unwrap());
    // A row created within the lag window is excluded (created_at > cutoff);
    // one older than the lag is eligible.
    let just_created = Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 28).unwrap();
    let settled = Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 20).unwrap();
    assert!(just_created > cutoff, "recent row must be held back");
    assert!(settled <= cutoff, "settled row must be eligible");
}

#[test]
fn apply_safety_lag_zero_is_noop() {
    let now = Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 30).unwrap();
    assert_eq!(apply_safety_lag(now, 0), now);
}

#[test]
fn apply_safety_lag_negative_clamps_to_zero() {
    // A negative lag must never push the cutoff into the future (which would
    // re-open the out-of-order window); it clamps to 0.
    let now = Utc.with_ymd_and_hms(2026, 7, 7, 12, 0, 30).unwrap();
    assert_eq!(apply_safety_lag(now, -10), now);
}

#[test]
fn stream_safety_lag_secs_defaults_when_env_unset() {
    // Env is process-global; only assert the default when the var is absent so
    // this stays robust under parallel test execution.
    if std::env::var("NANOSIEM_ALERT_STREAM_SAFETY_LAG_SECS").is_err() {
        assert_eq!(stream_safety_lag_secs(), DEFAULT_ALERT_STREAM_SAFETY_LAG_SECS);
    }
}

#[test]
fn alert_totals_fold_both_ways_and_drop_an_unknown_status() {
    let rows = vec![
        ("new", "high", 1i64),
        ("new", "low", 2),
        ("acknowledged", "high", 2),
        ("closed", "low", 7),
        ("bogus", "low", 99), // unknown status is dropped
    ];
    let rows = rows.into_iter().map(|(st, sev, n)| (st.to_string(), sev.to_string(), n)).collect();
    let totals = AlertTotals::from_rows(rows);
    assert_eq!(totals.by_severity, [("high".to_string(), 3), ("low".to_string(), 108)]);
    let mapped = totals.by_status;
    assert_eq!(mapped.len(), 3, "unknown status must be dropped");
    assert!(mapped.contains(&(AlertStatus::New, 3)));
    assert!(mapped.contains(&(AlertStatus::Acknowledged, 2)));
    assert!(mapped.contains(&(AlertStatus::Closed, 7)));
}
