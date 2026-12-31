//! One nesting limit for everything the store writes as JSON (WAL frames, spill columns, array
//! element fragments), and a reader that still accepts what older versions wrote.
//!
//! `serde_json` refuses input nested deeper than 127 containers, but it happily *writes* deeper
//! values. An event close to that limit was accepted at ingest, wrapped in the `[{"payload": …}]`
//! of a WAL frame, and could then not be read back at replay (f014).

use crate::types::OcsfRecord;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Deepest payload that is stored as nested JSON (the payload object itself is level 1).
///
/// Leaves room for the wrappers around a payload (WAL frame, `_json_meta`, `__spilled_root__`,
/// API responses) under the 127-container limit every reader has, including v2.7.6. Real events
/// are far below this: the deepest OCSF, CloudTrail and Kubernetes audit events have < 25 levels.
pub(crate) const MAX_STORED_JSON_DEPTH: usize = 120;

/// Deepest JSON the store reads back from its own files. Older versions could store a payload of
/// 127 levels plus wrappers.
const MAX_READ_JSON_DEPTH: usize = 160;

/// Replace every object/array nested deeper than [`MAX_STORED_JSON_DEPTH`] with its JSON text, so
/// no byte of the event is lost and every reader can decode what we store. Returns `true` if
/// anything changed.
pub(crate) fn limit_json_depth(value: &mut Value) -> bool {
    limit_below(value, MAX_STORED_JSON_DEPTH)
}

/// `levels_left` = how many container levels `value` may still use.
fn limit_below(value: &mut Value, levels_left: usize) -> bool {
    let is_container = matches!(value, Value::Object(_) | Value::Array(_));
    if !is_container {
        return false;
    }
    if levels_left == 0 {
        *value = Value::String(value.to_string());
        return true;
    }
    let mut changed = false;
    match value {
        Value::Object(map) => {
            for v in map.values_mut() {
                changed |= limit_below(v, levels_left - 1);
            }
        }
        Value::Array(items) => {
            for v in items {
                changed |= limit_below(v, levels_left - 1);
            }
        }
        _ => {}
    }
    changed
}

/// [`limit_json_depth`] over a batch of records about to be logged, or just replayed.
pub(crate) fn limit_records_json_depth(records: &mut [OcsfRecord]) {
    for rec in records {
        if limit_json_depth(&mut rec.payload) {
            tracing::debug!(
                max_depth = MAX_STORED_JSON_DEPTH,
                "event nested too deeply; kept the innermost part as JSON text"
            );
        }
    }
}

pub(crate) fn is_recursion_limit_error(err: &serde_json::Error) -> bool {
    err.is_syntax() && err.to_string().starts_with("recursion limit exceeded")
}

/// Whether container nesting in `bytes` stays within `max` (string contents are skipped).
fn json_depth_within(bytes: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// `serde_json::from_slice` for JSON this store wrote itself. Costs nothing extra on normal input;
/// input over serde's own limit gets a second try up to [`MAX_READ_JSON_DEPTH`].
pub(crate) fn from_stored_slice<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    match serde_json::from_slice(bytes) {
        Err(err) if is_recursion_limit_error(&err) && json_depth_within(bytes, MAX_READ_JSON_DEPTH) => {
            let mut de = serde_json::Deserializer::from_slice(bytes);
            de.disable_recursion_limit();
            let value = T::deserialize(&mut de)?;
            de.end()?;
            Ok(value)
        }
        other => other,
    }
}

/// [`from_stored_slice`] for a string column cell.
pub(crate) fn from_stored_str<T: DeserializeOwned>(s: &str) -> serde_json::Result<T> {
    from_stored_slice(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nested(levels: usize) -> Value {
        let mut v = json!("core");
        for i in 0..levels {
            v = if i % 2 == 0 { json!({ "k": v }) } else { json!([v]) };
        }
        v
    }

    #[test]
    fn f014_depth_limit_keeps_all_bytes_and_leaves_normal_events_alone() {
        for ok in [0, 1, 25, MAX_STORED_JSON_DEPTH] {
            let mut v = nested(ok);
            assert!(!limit_json_depth(&mut v), "{ok} levels must not change");
            assert_eq!(v, nested(ok));
        }
        let mut deep = nested(MAX_STORED_JSON_DEPTH + 7);
        assert!(limit_json_depth(&mut deep));
        let mut cur = &deep;
        let mut levels = 0;
        while let Some(next) = cur.get("k").or_else(|| cur.get(0)) {
            cur = next;
            levels += 1;
        }
        assert_eq!(levels, MAX_STORED_JSON_DEPTH);
        let inner: Value = serde_json::from_str(cur.as_str().expect("text")).unwrap();
        assert_eq!(inner, nested(7));
        assert!(!limit_json_depth(&mut deep), "limiting twice changes nothing");
    }

    #[test]
    fn f014_stored_json_reader_accepts_legacy_depth_and_refuses_bombs() {
        let text = nested(140).to_string();
        assert!(serde_json::from_str::<Value>(&text).is_err());
        assert_eq!(from_stored_str::<Value>(&text).unwrap(), nested(140));

        let bomb = "[".repeat(200_000);
        assert!(from_stored_str::<Value>(&bomb).is_err());
        assert!(from_stored_str::<Value>(&nested(MAX_READ_JSON_DEPTH + 1).to_string()).is_err());
        // Brackets inside strings are not nesting.
        let quoted = json!({ "k": "[{\\\"".repeat(500) }).to_string();
        assert!(json_depth_within(quoted.as_bytes(), 1));
    }
}
