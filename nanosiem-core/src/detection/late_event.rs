// SPDX-License-Identifier: AGPL-3.0-or-later

//! The note on an alert that nano raised for a late event (NAN-6320 f126).
//!
//! The real-time engine writes these stamps on the matched rows of its late check. A sender
//! cannot: `_nano_*` keys inside an event are dropped before it is matched.

use chrono::{DateTime, Utc};
use serde_json::Value;

/// The event's own time, epoch milliseconds.
pub const LATE_EVENT_TIME_STAMP: &str = "_nano_late_event_ms";
/// When the event reached nano, epoch milliseconds.
pub const LATE_EVENT_ARRIVED_STAMP: &str = "_nano_late_arrived_ms";
/// Written instead of [`LATE_EVENT_ARRIVED_STAMP`] when only a lower bound is known.
pub const LATE_EVENT_ARRIVED_AFTER_STAMP: &str = "_nano_late_arrived_after_ms";

/// One sentence for people: when the event happened and when it reached nano. `None` for every
/// alert that does not come from the late check. Names the oldest event of the alert.
pub fn late_event_note(matched_events: &Value) -> Option<String> {
    let ms = |row: &Value, key: &str| row.get(key).and_then(Value::as_i64);
    let time = |ms: i64| {
        DateTime::<Utc>::from_timestamp_millis(ms)
            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
    };
    let (event_ms, row) = matched_events
        .as_array()?
        .iter()
        .filter_map(|row| Some((ms(row, LATE_EVENT_TIME_STAMP)?, row)))
        .min_by_key(|(event_ms, _)| *event_ms)?;
    let event = time(event_ms)?;
    let arrived = match ms(row, LATE_EVENT_ARRIVED_STAMP).and_then(time) {
        Some(at) => format!("It reached nano at {at}"),
        None => {
            let after = ms(row, LATE_EVENT_ARRIVED_AFTER_STAMP).and_then(time)?;
            format!("It reached nano after {after}")
        }
    };
    Some(format!("Late event: its time stamp is {event}. {arrived}, and nano checked it later."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn f126_the_note_names_the_oldest_event_and_its_arrival() {
        let events = json!([
            { "_nano_late_event_ms": 1_790_000_600_000_i64, "_nano_late_arrived_ms": 1_790_090_000_000_i64 },
            { "_nano_late_event_ms": 1_790_000_000_000_i64, "_nano_late_arrived_ms": 1_790_086_400_000_i64 },
        ]);
        assert_eq!(
            late_event_note(&events).unwrap(),
            "Late event: its time stamp is 2026-09-21 14:13:20 UTC. It reached nano at \
             2026-09-22 14:13:20 UTC, and nano checked it later."
        );
        let bound = json!([{ "_nano_late_event_ms": 1, "_nano_late_arrived_after_ms": 1_790_000_000_000_i64 }]);
        assert!(late_event_note(&bound).unwrap().contains("after 2026-09-21 14:13:20 UTC"));
        // Every other alert keeps its notification unchanged.
        assert_eq!(late_event_note(&json!([{ "_nano_late_arrival_backcheck": true }])), None);
        assert_eq!(late_event_note(&json!([])), None);
    }
}
