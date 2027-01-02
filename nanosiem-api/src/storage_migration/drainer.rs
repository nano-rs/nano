// SPDX-License-Identifier: AGPL-3.0-or-later

//! Newest-first, priority-range-aware, self-throttling background drainer
//! streaming historical ClickHouse data into `nanostore` via replay-safe NDJSON
//! (`NAN-6095`).

use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::{SearchRequest, TimeRangeInput};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::repository::StorageMigrationStore;
use super::{
    validate_sql_ident, DailyParityRecord, DecommissionMark, MigrationStatus, SliceProgressUpdate,
    StorageMigrationError,
};

/// ClickHouse `ocsf_logs` storage/internal columns excluded when merging promoted OCSF fields.
const OCSF_META_COLUMNS: &[&str] = &[
    "timestamp",
    "_inserted_at",
    "id",
    "source_type",
    "event",
    "unmapped",
    "event_bytes",
    "prevalence_file_hash",
    "prevalence_process_hash",
    "prevalence_dest_domain",
    "prevalence_dest_ip",
    "prevalence_min",
];

/// Legacy `logs` internal columns skipped when building fallback JSON `message` / `unmapped`.
const LEGACY_INTERNAL_COLUMNS: &[&str] = &[
    "timestamp",
    "id",
    "source_type",
    "ingest_time",
    "_inserted_at",
    "message",
];

/// Safe upper bound for serialized `unmapped` JSON on migrated legacy `logs` rows
/// (leaves >2 KiB headroom below `nano-spool`'s 16 KiB `MAX_ENVELOPE_UNMAPPED_BYTES`
/// so `_nano_dedup_key`, `_nano_replay`, and `_nano_replay_source` are never truncated).
pub const LEGACY_UNMAPPED_MAX_BYTES: usize = 14 * 1024;

/// HTTP header marking replayed/backfilled batches (bypasses Tier-0 live alert storms).
pub const NANO_REPLAY_HEADER: &str = "X-Nano-Replay";
/// HTTP header carrying the ingest bearer/token for `nanostore` `/ingest`.
pub const NANO_INGEST_TOKEN_HEADER: &str = "X-Nano-Ingest-Token";
/// HTTP header carrying the shared internal control token required alongside `X-Nano-Replay: true`.
pub const NANO_INTERNAL_TOKEN_HEADER: &str = "X-Nano-Internal-Token";

/// Default `source_type` normalizations for legacy ClickHouse `logs` table migrations,
/// matching `deploy/parsers-ocsf/` canonical parser names and `scripts/nano-ch-to-nanostore.py`.
pub fn default_legacy_source_type_map() -> HashMap<String, String> {
    HashMap::from([
        ("syslog".to_string(), "syslog".to_string()),
        ("auth".to_string(), "syslog".to_string()),
        ("cloudtrail".to_string(), "aws_cloudtrail".to_string()),
        ("windows_event".to_string(), "windows_event".to_string()),
    ])
}

/// Safely single-quote a string literal for ClickHouse read-only SQL queries.
pub fn sql_quote_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

/// Deterministic FNV-1a 64-bit hash used only as a fallback dedup key when a legacy
/// row has no `id` column.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Build the deterministic replay deduplication key (`unmapped._nano_dedup_key`),
/// matching `scripts/nano-ch-to-nanostore.py` (`ch:{database}:{table}:{row_id}`).
pub fn build_dedup_key(
    database: &str,
    table: &str,
    row_id: &str,
    fallback_seed: &str,
) -> String {
    let trimmed = row_id.trim();
    if !trimmed.is_empty() {
        format!("ch:{database}:{table}:{trimmed}")
    } else {
        let digest = fnv1a_64(fallback_seed.as_bytes());
        format!("ch:{database}:{table}:fnv1a64:{digest:016x}")
    }
}

/// Parse a ClickHouse `DateTime64` / RFC3339 / numeric epoch timestamp into
/// `(RFC3339 millisecond UTC string, epoch_ms)`.
pub fn parse_timestamp_to_iso_and_ms(
    raw: Option<&Value>,
) -> Result<(String, i64), StorageMigrationError> {
    let Some(val) = raw else {
        let now = Utc::now();
        return Ok((
            now.to_rfc3339_opts(SecondsFormat::Millis, true),
            now.timestamp_millis(),
        ));
    };

    if let Some(num) = val.as_f64() {
        let ms = if num > 1e14 {
            (num / 1000.0) as i64
        } else if num > 1e11 {
            num as i64
        } else {
            (num * 1000.0).round() as i64
        };
        let dt = Utc
            .timestamp_millis_opt(ms)
            .single()
            .ok_or_else(|| StorageMigrationError::ClickHouse(format!("out-of-range epoch {num}")))?;
        return Ok((dt.to_rfc3339_opts(SecondsFormat::Millis, true), ms));
    }

    let text = val.as_str().unwrap_or("").trim();
    if text.is_empty() {
        let now = Utc::now();
        return Ok((
            now.to_rfc3339_opts(SecondsFormat::Millis, true),
            now.timestamp_millis(),
        ));
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(text) {
        let utc = dt.with_timezone(&Utc);
        return Ok((
            utc.to_rfc3339_opts(SecondsFormat::Millis, true),
            utc.timestamp_millis(),
        ));
    }

    let normalized = if text.contains(' ') && !text.contains('T') {
        text.replacen(' ', "T", 1)
    } else {
        text.to_string()
    };

    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&normalized, fmt) {
            let utc = Utc.from_utc_datetime(&naive);
            return Ok((
                utc.to_rfc3339_opts(SecondsFormat::Millis, true),
                utc.timestamp_millis(),
            ));
        }
    }

    // Try with explicit Z suffix if offset omitted
    let with_z = if normalized.ends_with('Z') {
        normalized
    } else {
        format!("{normalized}Z")
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&with_z) {
        let utc = dt.with_timezone(&Utc);
        return Ok((
            utc.to_rfc3339_opts(SecondsFormat::Millis, true),
            utc.timestamp_millis(),
        ));
    }

    Err(StorageMigrationError::ClickHouse(format!(
        "cannot parse ClickHouse timestamp {text:?}"
    )))
}

fn is_empty_json_value(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Number(n) => n.as_i64() == Some(0) || n.as_u64() == Some(0),
        Value::Array(arr) => arr.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn value_as_positive_u64(val: Option<&Value>) -> Option<u64> {
    let n = match val? {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|v| u64::try_from(v).ok()))?,
        Value::String(s) => s.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    (n > 0).then_some(n)
}

fn map_legacy_severity_id(raw: Option<&str>) -> u8 {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    // Map only unambiguous textual severity names; never interpret bare numeric strings
    // so legacy syslog priorities (0=emerg .. 7=debug) are never inverted onto OCSF scale.
    match s.to_ascii_lowercase().as_str() {
        "informational" | "info" | "debug" | "trace" | "notice" => 1,
        "low" => 2,
        "medium" | "med" | "warn" | "warning" => 3,
        "high" | "err" | "error" => 4,
        "critical" | "crit" => 5,
        "fatal" | "emergency" | "emerg" | "alert" => 6,
        _ => 0,
    }
}

/// Map unambiguous legacy allow/block UDM `action` strings to OCSF `(action_id, disposition_id,
/// action_label, disposition_label)`. Returns `None` for non-allow/block values (e.g. `"login"`,
/// `"process_start"`) so they stay in `unmapped.action` instead of misusing `activity_name`.
fn map_legacy_action_to_ocsf(raw: &str) -> Option<(u8, u8, &'static str, &'static str)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "allowed" | "permit" | "permitted" | "accept" | "accepted" | "pass"
        | "passed" => Some((1, 1, "Allowed", "Allowed")),
        "block" | "blocked" | "deny" | "denied" | "drop" | "dropped" | "reject" | "rejected"
        | "quarantine" | "quarantined" => Some((2, 2, "Denied", "Blocked")),
        _ => None,
    }
}

/// Insert a dotted OCSF promoted column (e.g. `src_endpoint.ip`) into nested JSON objects
/// without overwriting an already-populated non-empty value.
fn set_nested_dotted(target: &mut Map<String, Value>, dotted_key: &str, value: Value) {
    let mut parts = dotted_key.split('.').peekable();
    let mut cur = target;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            let should_write = match cur.get(part) {
                None => true,
                Some(existing) => is_empty_json_value(existing),
            };
            if should_write {
                cur.insert(part.to_string(), value);
            }
            return;
        }
        let needs_obj = !matches!(cur.get(part), Some(Value::Object(_)));
        if needs_obj {
            cur.insert(part.to_string(), Value::Object(Map::new()));
        }
        if let Some(Value::Object(next_map)) = cur.get_mut(part) {
            cur = next_map;
        } else {
            return;
        }
    }
}

fn parse_json_object_field(val: Option<&Value>) -> Map<String, Value> {
    match val {
        Some(Value::Object(map)) => map.clone(),
        Some(Value::String(s)) if !s.trim().is_empty() => serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
        _ => Map::new(),
    }
}

fn value_as_non_empty_string(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// `source_type` names that nano-spool trusts as platform records. nano-spool refuses these on
/// normal ingest; the replay lane is trusted, so this file has to hold the same line.
/// `scripts/nano-ch-to-nanostore.py` has the same list; its test compares the two.
pub(super) const PLATFORM_SOURCE_TYPES: &[&str] = &[
    "audit",
    "findings",
    "signals",
    "detection_finding",
    "synthetics",
    // Other names that search reads as nano's own findings.
    "detection_findings",
    "nanosiem_detection",
];

/// OCSF Detection Finding.
const CLASS_DETECTION_FINDING: u64 = 2004;

fn is_platform_source_type(source_type: &str) -> bool {
    let name = source_type.trim().to_ascii_lowercase();
    PLATFORM_SOURCE_TYPES.contains(&name.strip_suffix("_ocsf").unwrap_or(&name))
        // Also covers a name that ingest starts to refuse later.
        || nano_spool::ingest::registry::is_privileged_internal_source_type(&name)
}

/// Decide the `source_type` a stored ClickHouse row may keep in nanostore.
///
/// Only `audit` and `findings`, spelled exactly like that in the row's own `source_type` column,
/// are real platform records: the audit emitter and the findings writer insert them, and the
/// ClickHouse landing views rewrite the same names when a log sender uses them
/// (`nanosiem_core::auth::reserved_source_types`). Any other platform name was chosen by a log
/// sender (or comes from the event body), so the row is kept under the usual spoof marker.
///
/// Returns `(source_type, is_platform_record, claimed_name)`.
fn guard_migrated_source_type(
    column_value: Option<&str>,
    mapped: String,
) -> (String, bool, Option<String>) {
    use nanosiem_core::auth::reserved_source_types::{ENFORCED, SPOOF_MARKER};
    if !is_platform_source_type(&mapped) {
        return (mapped, false, None);
    }
    if column_value == Some(mapped.as_str()) && ENFORCED.contains(&mapped.as_str()) {
        return (mapped, true, None);
    }
    (SPOOF_MARKER.to_string(), false, Some(mapped))
}

fn is_detection_finding_class(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Number(n)) => n.as_f64() == Some(CLASS_DETECTION_FINDING as f64),
        Some(Value::String(s)) => s.trim().parse::<u64>() == Ok(CLASS_DETECTION_FINDING),
        _ => false,
    }
}

/// Turn a Detection Finding that no real source stands behind into a Base Event, exactly as
/// nano-spool does for untrusted ingest. Findings of a named vendor source are not touched.
fn downgrade_unattributed_finding(event: &mut Map<String, Value>, source_type: &str) -> bool {
    let unattributed = source_type.trim().is_empty()
        || source_type.eq_ignore_ascii_case("unknown")
        || source_type == nanosiem_core::auth::reserved_source_types::SPOOF_MARKER;
    if !unattributed || !is_detection_finding_class(event.get("class_uid")) {
        return false;
    }
    event.insert("class_uid".to_string(), json!(0));
    event.insert("class_name".to_string(), json!("Base Event"));
    event.insert("category_uid".to_string(), json!(0));
    event.insert("category_name".to_string(), json!("Uncategorized"));
    event.insert("type_uid".to_string(), json!(0));
    true
}

/// Convert one ClickHouse `ocsf_logs` `JSONEachRow` object into a replay-safe OCSF event
/// matching `scripts/nano-ch-to-nanostore.py::transform_ocsf_row`.
pub fn transform_ocsf_row(
    row: &Value,
    database: &str,
    table: &str,
    source_type_map: &HashMap<String, String>,
) -> Result<(Value, String), StorageMigrationError> {
    let row_obj = row.as_object().ok_or_else(|| {
        StorageMigrationError::ClickHouse("expected JSON object row from ClickHouse".to_string())
    })?;

    let mut event_obj = parse_json_object_field(row_obj.get("event"));

    for (col, val) in row_obj {
        if OCSF_META_COLUMNS.contains(&col.as_str()) || val.is_null() {
            continue;
        }
        if let Value::String(s) = val {
            if s.is_empty() {
                continue;
            }
        }
        if let Value::Array(arr) = val {
            if arr.is_empty() {
                continue;
            }
        }
        if col.contains('.') {
            set_nested_dotted(&mut event_obj, col, val.clone());
        } else {
            let should_write = match event_obj.get(col) {
                None => true,
                Some(existing) => is_empty_json_value(existing),
            };
            if should_write {
                event_obj.insert(col.clone(), val.clone());
            }
        }
    }

    // Preserve original event timestamp
    let (iso_ts, epoch_ms) = parse_timestamp_to_iso_and_ms(row_obj.get("timestamp"))?;
    event_obj.insert("time".to_string(), json!(epoch_ms));
    event_obj.insert("time_dt".to_string(), json!(iso_ts));
    event_obj.insert("timestamp".to_string(), json!(iso_ts));

    // Clean Base-Event class_uid=0 fallback if an unparsed row lacked OCSF class_uid
    if !event_obj.contains_key("class_uid") || event_obj.get("class_uid").is_some_and(Value::is_null)
    {
        event_obj.insert("class_uid".to_string(), json!(0));
        event_obj
            .entry("category_uid".to_string())
            .or_insert_with(|| json!(0));
        event_obj
            .entry("activity_id".to_string())
            .or_insert_with(|| json!(0));
        event_obj
            .entry("type_uid".to_string())
            .or_insert_with(|| json!(0));
    }

    // Preserve / normalize source_type
    let raw_st = value_as_non_empty_string(row_obj.get("source_type"))
        .or_else(|| {
            event_obj
                .get("metadata")
                .and_then(Value::as_object)
                .and_then(|m| value_as_non_empty_string(m.get("log_source")))
        })
        .unwrap_or_else(|| "unknown".to_string());
    let mapped_st = source_type_map
        .get(&raw_st.to_ascii_lowercase())
        .cloned()
        .unwrap_or(raw_st);
    let (mapped_st, platform_record, claimed_st) =
        guard_migrated_source_type(row_obj.get("source_type").and_then(Value::as_str), mapped_st);
    event_obj.insert("source_type".to_string(), json!(mapped_st));
    if !platform_record {
        // `_nano_*` keys are engine annotations; from a log sender they are only claims.
        event_obj.retain(|k, _| !k.starts_with("_nano_"));
    }
    let downgraded_finding =
        !platform_record && downgrade_unattributed_finding(&mut event_obj, &mapped_st);

    let row_id = value_as_non_empty_string(row_obj.get("id")).unwrap_or_default();
    let metadata_entry = event_obj
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !metadata_entry.is_object() {
        *metadata_entry = Value::Object(Map::new());
    }
    if let Some(meta) = metadata_entry.as_object_mut() {
        if !platform_record {
            meta.retain(|k, _| !k.starts_with("_nano_"));
        }
        // Default missing/empty `metadata.version` to `"1.10.0"` so already-OCSF rows
        // hit nanostore's direct-OCSF fast path (`is_direct_ocsf_json`).
        if value_as_non_empty_string(meta.get("version")).is_none() {
            meta.insert("version".to_string(), json!("1.10.0"));
        }
        meta.insert("log_source".to_string(), json!(mapped_st));
        if !row_id.is_empty() && value_as_non_empty_string(meta.get("original_event_uid")).is_none()
        {
            meta.insert("original_event_uid".to_string(), json!(row_id));
        }
    }

    // Merge unmapped JSON + stamp deterministic replay dedup key
    let mut unmapped = parse_json_object_field(event_obj.get("unmapped"));
    let row_unmapped = parse_json_object_field(row_obj.get("unmapped"));
    for (k, v) in row_unmapped {
        unmapped.insert(k, v);
    }
    if !platform_record {
        unmapped.retain(|k, _| !k.starts_with("_nano_"));
    }
    if let Some(claimed) = claimed_st {
        unmapped.insert("claimed_source_type".to_string(), json!(claimed));
    }
    if downgraded_finding {
        unmapped.insert(
            "_downgraded_class_uid".to_string(),
            json!(CLASS_DETECTION_FINDING),
        );
    }
    let fallback_seed = format!(
        "{iso_ts}|{mapped_st}|{}",
        serde_json::to_string(row).unwrap_or_default()
    );
    let dedup_key = build_dedup_key(database, table, &row_id, &fallback_seed);
    unmapped.insert("_nano_dedup_key".to_string(), json!(dedup_key));
    unmapped.insert("_nano_replay".to_string(), json!(true));
    unmapped.insert(
        "_nano_replay_source".to_string(),
        json!(format!("{database}.{table}")),
    );
    event_obj.insert("unmapped".to_string(), Value::Object(unmapped));

    Ok((Value::Object(event_obj), mapped_st))
}

/// Convert one legacy ClickHouse `logs` UDM/unparsed row into a canonical direct-OCSF
/// `1.10.0` Base Event (`class_uid: 0`, `metadata.version: "1.10.0"`, `metadata.log_source`).
///
/// Intentional architectural trade-off: emitting `class_uid: 0` direct-OCSF ensures 100% of
/// historical ClickHouse `logs` rows (including custom/legacy `source_type`s and plain-text
/// rows) migrate with zero `unknown_quarantined` rejections while preserving `message` and
/// `metadata.log_source` for optional post-migration back-parsing (`/api/admin/backparse-jobs`).
/// Standard UDM columns are mapped into their canonical OCSF 1.10.0 slots (`src_endpoint`,
/// `dst_endpoint`, `device`, `connection_info`, `traffic`, `actor.user`, `user`, `process`,
/// `file`, `http_request`, `http_response`, `query`, `action_id`/`disposition_id`), and
/// remaining non-mapped legacy columns are retained in `unmapped` capped at 14 KiB
/// (`LEGACY_UNMAPPED_MAX_BYTES`) so `_nano_dedup_key`, `_nano_replay`, and `_nano_replay_source`
/// are never truncated.
pub fn transform_legacy_log_row(
    row: &Value,
    database: &str,
    table: &str,
    source_type_map: &HashMap<String, String>,
) -> Result<(Value, String), StorageMigrationError> {
    let row_obj = row.as_object().ok_or_else(|| {
        StorageMigrationError::ClickHouse("expected JSON object row from ClickHouse".to_string())
    })?;

    let (iso_ts, epoch_ms) = parse_timestamp_to_iso_and_ms(row_obj.get("timestamp"))?;
    let raw_st = value_as_non_empty_string(row_obj.get("source_type"))
        .unwrap_or_else(|| "unknown".to_string());
    let mapped_st = source_type_map
        .get(&raw_st.to_ascii_lowercase())
        .cloned()
        .unwrap_or(raw_st);
    let (mapped_st, _platform_record, claimed_st) =
        guard_migrated_source_type(row_obj.get("source_type").and_then(Value::as_str), mapped_st);
    let row_id = value_as_non_empty_string(row_obj.get("id")).unwrap_or_default();

    let message = match row_obj.get("message").and_then(Value::as_str) {
        Some(m) if !m.trim().is_empty() => m.to_string(),
        _ => {
            let mut structured = BTreeMap::new();
            for (k, v) in row_obj {
                if LEGACY_INTERNAL_COLUMNS.contains(&k.as_str()) || is_empty_json_value(v) {
                    continue;
                }
                structured.insert(k.clone(), v.clone());
            }
            serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string())
        }
    };

    // Track exact UDM columns consumed into first-class OCSF fields so we don't duplicate
    // them into `unmapped` (preserving the full 14 KiB budget for genuinely unmapped fields).
    let mut mapped_cols: BTreeSet<&'static str> = BTreeSet::new();

    // Build canonical direct-OCSF 1.10.0 Base Event (`class_uid: 0`, `metadata.version: "1.10.0"`).
    let mut event_obj = Map::new();
    event_obj.insert("class_uid".to_string(), json!(0));
    event_obj.insert("category_uid".to_string(), json!(0));
    event_obj.insert("activity_id".to_string(), json!(0));
    event_obj.insert("type_uid".to_string(), json!(0));
    let severity_str = value_as_non_empty_string(row_obj.get("severity"));
    event_obj.insert(
        "severity_id".to_string(),
        json!(map_legacy_severity_id(severity_str.as_deref())),
    );
    if let Some(sev) = severity_str {
        event_obj.insert("severity".to_string(), json!(sev));
        mapped_cols.insert("severity");
    }
    event_obj.insert("time".to_string(), json!(epoch_ms));
    event_obj.insert("time_dt".to_string(), json!(iso_ts));
    event_obj.insert("timestamp".to_string(), json!(iso_ts));
    event_obj.insert("source_type".to_string(), json!(mapped_st));
    event_obj.insert("message".to_string(), json!(message));

    // OCSF semantics: UDM `action` (allow/deny/block) maps to `action_id`/`disposition_id`,
    // NEVER to `activity_name`! Non-allow/block action values remain intact in `unmapped.action`.
    if let Some(action_raw) = value_as_non_empty_string(row_obj.get("action")) {
        if let Some((action_id, disposition_id, action_label, disp_label)) =
            map_legacy_action_to_ocsf(&action_raw)
        {
            event_obj.insert("action_id".to_string(), json!(action_id));
            event_obj.insert("action".to_string(), json!(action_label));
            event_obj.insert("disposition_id".to_string(), json!(disposition_id));
            event_obj.insert("disposition".to_string(), json!(disp_label));
            mapped_cols.insert("action");
        }
    }

    for key in ["status", "auth_result", "result"] {
        if let Some(status) = value_as_non_empty_string(row_obj.get(key)) {
            event_obj.insert("status".to_string(), json!(status));
            mapped_cols.insert(key);
            break;
        }
    }

    let mut metadata = Map::new();
    metadata.insert("version".to_string(), json!("1.10.0"));
    metadata.insert("log_source".to_string(), json!(mapped_st));
    if !row_id.is_empty() {
        metadata.insert("uid".to_string(), json!(row_id));
        metadata.insert("original_event_uid".to_string(), json!(row_id));
    }
    event_obj.insert("metadata".to_string(), Value::Object(metadata));

    // Map legacy ClickHouse `logs` UDM columns into standard OCSF 1.10.0 objects.
    let mut src_ep = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("src_ip")) {
        src_ep.insert("ip".to_string(), json!(v));
        mapped_cols.insert("src_ip");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("src_host")) {
        src_ep.insert("hostname".to_string(), json!(v));
        mapped_cols.insert("src_host");
    }
    if let Some(v) = value_as_positive_u64(row_obj.get("src_port")) {
        src_ep.insert("port".to_string(), json!(v));
        mapped_cols.insert("src_port");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("src_mac")) {
        src_ep.insert("mac".to_string(), json!(v));
        mapped_cols.insert("src_mac");
    }
    if !src_ep.is_empty() {
        event_obj.insert("src_endpoint".to_string(), Value::Object(src_ep));
    }

    let mut dst_ep = Map::new();
    for key in ["dest_ip", "dst_ip"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            dst_ep.insert("ip".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    for key in ["dest_host", "dst_host"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            dst_ep.insert("hostname".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    for key in ["dest_port", "dst_port"] {
        if let Some(v) = value_as_positive_u64(row_obj.get(key)) {
            dst_ep.insert("port".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    for key in ["dest_mac", "dst_mac"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            dst_ep.insert("mac".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    if !dst_ep.is_empty() {
        event_obj.insert("dst_endpoint".to_string(), Value::Object(dst_ep));
    }

    let mut device = Map::new();
    for key in ["dvc", "host"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            device.insert("hostname".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("dvc_ip")) {
        device.insert("ip".to_string(), json!(v));
        mapped_cols.insert("dvc_ip");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("dvc_mac")) {
        device.insert("mac".to_string(), json!(v));
        mapped_cols.insert("dvc_mac");
    }
    if !device.is_empty() {
        event_obj.insert("device".to_string(), Value::Object(device));
    }

    let mut conn_info = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("protocol")) {
        conn_info.insert("protocol_name".to_string(), json!(v));
        mapped_cols.insert("protocol");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("direction")) {
        conn_info.insert("direction".to_string(), json!(v));
        mapped_cols.insert("direction");
    }
    if !conn_info.is_empty() {
        event_obj.insert("connection_info".to_string(), Value::Object(conn_info));
    }

    let mut traffic = Map::new();
    for key in ["bytes_in", "bytes_out", "packets_in", "packets_out"] {
        if let Some(v) = value_as_positive_u64(row_obj.get(key)) {
            traffic.insert(key.to_string(), json!(v));
            mapped_cols.insert(key);
        }
    }
    if !traffic.is_empty() {
        event_obj.insert("traffic".to_string(), Value::Object(traffic));
    }

    // Preserve actor (`src_user` -> `actor.user.name`) separately from target/subject account
    // (`user_name` / `user` / `dest_user` -> `user.name`).
    if let Some(v) = value_as_non_empty_string(row_obj.get("src_user")) {
        event_obj.insert("actor".to_string(), json!({ "user": { "name": v } }));
        mapped_cols.insert("src_user");
    }

    let mut user = Map::new();
    for key in ["user_name", "user", "dest_user"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            user.insert("name".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("user_id")) {
        user.insert("uid".to_string(), json!(v));
        mapped_cols.insert("user_id");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("user_domain")) {
        user.insert("domain".to_string(), json!(v));
        mapped_cols.insert("user_domain");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("user_type")) {
        user.insert("type".to_string(), json!(v));
        mapped_cols.insert("user_type");
    }
    if !user.is_empty() {
        event_obj.insert("user".to_string(), Value::Object(user));
    }

    let mut process = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("process_name")) {
        process.insert("name".to_string(), json!(v));
        mapped_cols.insert("process_name");
    }
    if let Some(v) = value_as_positive_u64(row_obj.get("process_id")) {
        process.insert("pid".to_string(), json!(v));
        mapped_cols.insert("process_id");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("command_line")) {
        process.insert("cmd_line".to_string(), json!(v));
        mapped_cols.insert("command_line");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("process_path")) {
        set_nested_dotted(&mut process, "file.path", json!(v));
        mapped_cols.insert("process_path");
    }
    if let Some(v) = value_as_positive_u64(row_obj.get("parent_process_id")) {
        set_nested_dotted(&mut process, "parent_process.pid", json!(v));
        mapped_cols.insert("parent_process_id");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("parent_command_line")) {
        set_nested_dotted(&mut process, "parent_process.cmd_line", json!(v));
        mapped_cols.insert("parent_command_line");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("parent_process_path")) {
        set_nested_dotted(&mut process, "parent_process.file.path", json!(v));
        mapped_cols.insert("parent_process_path");
    }
    if !process.is_empty() {
        event_obj.insert("process".to_string(), Value::Object(process));
    }

    let mut file_obj = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("file_path")) {
        file_obj.insert("path".to_string(), json!(v));
        mapped_cols.insert("file_path");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("file_name")) {
        file_obj.insert("name".to_string(), json!(v));
        mapped_cols.insert("file_name");
    }
    if let Some(v) = value_as_positive_u64(row_obj.get("file_size")) {
        file_obj.insert("size".to_string(), json!(v));
        mapped_cols.insert("file_size");
    }
    if !file_obj.is_empty() {
        event_obj.insert("file".to_string(), Value::Object(file_obj));
    }

    let mut http_req = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("http_method")) {
        http_req.insert("http_method".to_string(), json!(v));
        mapped_cols.insert("http_method");
    }
    for key in ["http_user_agent", "user_agent"] {
        if let Some(v) = value_as_non_empty_string(row_obj.get(key)) {
            http_req.insert("user_agent".to_string(), json!(v));
            mapped_cols.insert(key);
            break;
        }
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("http_referrer")) {
        http_req.insert("referrer".to_string(), json!(v));
        mapped_cols.insert("http_referrer");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("url")) {
        set_nested_dotted(&mut http_req, "url.url_string", json!(v));
        mapped_cols.insert("url");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("url_domain")) {
        set_nested_dotted(&mut http_req, "url.hostname", json!(v));
        mapped_cols.insert("url_domain");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("uri_path")) {
        set_nested_dotted(&mut http_req, "url.path", json!(v));
        mapped_cols.insert("uri_path");
    }
    if !http_req.is_empty() {
        event_obj.insert("http_request".to_string(), Value::Object(http_req));
    }

    if let Some(code) = value_as_positive_u64(row_obj.get("http_status_code")) {
        let mut http_resp = Map::new();
        http_resp.insert("code".to_string(), json!(code));
        event_obj.insert("http_response".to_string(), Value::Object(http_resp));
        mapped_cols.insert("http_status_code");
    }

    let mut dns_query = Map::new();
    if let Some(v) = value_as_non_empty_string(row_obj.get("query")) {
        dns_query.insert("hostname".to_string(), json!(v));
        mapped_cols.insert("query");
    }
    if let Some(v) = value_as_non_empty_string(row_obj.get("query_type")) {
        dns_query.insert("type".to_string(), json!(v));
        mapped_cols.insert("query_type");
    }
    if !dns_query.is_empty() {
        event_obj.insert("query".to_string(), Value::Object(dns_query));
    }

    // Build `unmapped` with reserved replay keys FIRST so they can never be truncated
    // by the 14 KiB size cap when copying remaining non-mapped legacy columns.
    let fallback_seed = format!("{iso_ts}|{mapped_st}|{message}");
    let dedup_key = build_dedup_key(database, table, &row_id, &fallback_seed);
    let mut unmapped = Map::new();
    unmapped.insert("_nano_dedup_key".to_string(), json!(dedup_key));
    unmapped.insert("_nano_replay".to_string(), json!(true));
    unmapped.insert(
        "_nano_replay_source".to_string(),
        json!(format!("{database}.{table}")),
    );

    if let Some(claimed) = claimed_st {
        unmapped.insert("claimed_source_type".to_string(), json!(claimed));
    }

    let mut candidates: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in parse_json_object_field(row_obj.get("unmapped")) {
        if !k.starts_with("_nano_") && !is_empty_json_value(&v) {
            candidates.insert(k, v);
        }
    }
    for (k, v) in parse_json_object_field(row_obj.get("ext")) {
        if !k.starts_with("_nano_") && !is_empty_json_value(&v) {
            candidates.entry(k).or_insert(v);
        }
    }
    for (k, v) in row_obj {
        if LEGACY_INTERNAL_COLUMNS.contains(&k.as_str())
            || mapped_cols.contains(k.as_str())
            || k == "unmapped"
            || k == "ext"
            || k.starts_with("_nano_")
            || is_empty_json_value(v)
        {
            continue;
        }
        candidates.entry(k.clone()).or_insert_with(|| v.clone());
    }

    // Reserve space for `,"_nano_unmapped_truncated":true` (32 bytes) so even a truncated
    // `unmapped` object stays strictly <= LEGACY_UNMAPPED_MAX_BYTES (14 KiB).
    const TRUNC_MARKER_RESERVE: usize = 32;
    let max_body_bytes = LEGACY_UNMAPPED_MAX_BYTES.saturating_sub(TRUNC_MARKER_RESERVE);
    let mut current_bytes = serde_json::to_vec(&unmapped)
        .map(|b| b.len())
        .unwrap_or(0);
    let mut truncated = false;
    for (k, v) in candidates {
        if unmapped.contains_key(&k) {
            continue;
        }
        let key_bytes = serde_json::to_vec(&k).map(|b| b.len()).unwrap_or(0);
        let val_bytes = serde_json::to_vec(&v).map(|b| b.len()).unwrap_or(0);
        // Leading comma + quoted key + colon + serialized value
        let entry_bytes = 1usize
            .saturating_add(key_bytes)
            .saturating_add(1)
            .saturating_add(val_bytes);
        if current_bytes.saturating_add(entry_bytes) > max_body_bytes {
            truncated = true;
            continue;
        }
        unmapped.insert(k, v);
        current_bytes = current_bytes.saturating_add(entry_bytes);
    }
    if truncated {
        unmapped.insert("_nano_unmapped_truncated".to_string(), json!(true));
    }

    event_obj.insert("unmapped".to_string(), Value::Object(unmapped));

    Ok((Value::Object(event_obj), mapped_st))
}

/// Extract the UTC calendar date of an outgoing replay event (supporting both direct OCSF
/// payloads with epoch-ms `time` and legacy transport envelopes with RFC3339 `timestamp`).
pub(crate) fn extract_event_utc_day(ev: &Value) -> Option<NaiveDate> {
    if let Some(ms) = ev.get("time").and_then(Value::as_i64) {
        if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
            return Some(dt.date_naive());
        }
    }
    if let Some(ts_val) = ev.get("timestamp").or_else(|| ev.get("time_dt")) {
        if let Ok((_iso, ms)) = parse_timestamp_to_iso_and_ms(Some(ts_val)) {
            if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
                return Some(dt.date_naive());
            }
        }
    }
    None
}

/// Dispatch row transformation according to source table (`ocsf_logs` vs legacy `logs`).
pub fn transform_clickhouse_row(
    row: &Value,
    database: &str,
    table: &str,
    source_type_map: &HashMap<String, String>,
) -> Result<(Value, String), StorageMigrationError> {
    if table == "logs" {
        transform_legacy_log_row(row, database, table, source_type_map)
    } else {
        transform_ocsf_row(row, database, table, source_type_map)
    }
}

// =============================================================================
// Dual Token-Bucket Rate Limiter (EPS + MB/sec)
// =============================================================================

#[derive(Debug)]
struct LimiterState {
    max_eps: f64,
    max_bytes_per_sec: f64,
    event_tokens: f64,
    byte_tokens: f64,
    last_refill: Instant,
}

/// Monotonic dual token-bucket limiter enforcing BOTH `max_eps` and `max_mb_per_sec`
/// with live reconfiguration support.
pub struct DualRateLimiter {
    state: Mutex<LimiterState>,
}

impl DualRateLimiter {
    pub fn new(max_eps: i32, max_mb_per_sec: i32) -> Self {
        let eps = max_eps.max(1) as f64;
        let bps = (max_mb_per_sec.max(1) as f64) * 1_048_576.0;
        Self {
            state: Mutex::new(LimiterState {
                max_eps: eps,
                max_bytes_per_sec: bps,
                event_tokens: eps,
                byte_tokens: bps,
                last_refill: Instant::now(),
            }),
        }
    }

    /// Update rate limits live (for example after `POST /api/admin/storage-migration/throttle`).
    pub async fn reconfigure(&self, max_eps: i32, max_mb_per_sec: i32) {
        let mut st = self.state.lock().await;
        st.max_eps = max_eps.max(1) as f64;
        st.max_bytes_per_sec = (max_mb_per_sec.max(1) as f64) * 1_048_576.0;
        st.event_tokens = st.event_tokens.min(st.max_eps);
        st.byte_tokens = st.byte_tokens.min(st.max_bytes_per_sec);
    }

    /// Reserve permits for `events` and `bytes`, returning the required sleep duration
    /// without performing the sleep (useful for unit testing exact throttle timing).
    pub async fn reserve_delay(&self, events: usize, bytes: usize) -> StdDuration {
        if events == 0 && bytes == 0 {
            return StdDuration::ZERO;
        }
        let mut st = self.state.lock().await;
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;

        let ev_need = events as f64;
        let byte_need = bytes as f64;

        // Cap burst strictly at 1 second of configured throughput so an idle drainer
        // never overshoots max_eps or max_mb_per_sec.
        st.event_tokens = (st.event_tokens + elapsed * st.max_eps).min(st.max_eps);
        st.byte_tokens =
            (st.byte_tokens + elapsed * st.max_bytes_per_sec).min(st.max_bytes_per_sec);

        let ev_deficit = (ev_need - st.event_tokens).max(0.0);
        let byte_deficit = (byte_need - st.byte_tokens).max(0.0);

        let ev_wait = if ev_deficit > 0.0 && st.max_eps > 0.0 {
            ev_deficit / st.max_eps
        } else {
            0.0
        };
        let byte_wait = if byte_deficit > 0.0 && st.max_bytes_per_sec > 0.0 {
            byte_deficit / st.max_bytes_per_sec
        } else {
            0.0
        };

        st.event_tokens -= ev_need;
        st.byte_tokens -= byte_need;

        let wait_secs = ev_wait.max(byte_wait).min(60.0);
        if wait_secs > 0.0 {
            StdDuration::from_secs_f64(wait_secs)
        } else {
            StdDuration::ZERO
        }
    }

    /// Acquire permits for `(events, bytes)`, sleeping when the bucket is in deficit.
    pub async fn acquire(&self, events: usize, bytes: usize) -> StdDuration {
        let delay = self.reserve_delay(events, bytes).await;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        delay
    }
}

// =============================================================================
// Source & Sink Traits + Production HTTP Implementations
// =============================================================================

/// Keyset-paginated slice query against ClickHouse (`[start_ts, end_ts)`).
#[derive(Debug, Clone)]
pub struct SliceQuery {
    pub database: String,
    pub table: String,
    pub start_ts: DateTime<Utc>,
    pub end_ts: DateTime<Utc>,
    pub limit: usize,
    /// Optional intra-slice pagination cursor `(timestamp, id)` descending.
    pub cursor_ts: Option<String>,
    pub cursor_id: Option<String>,
}

/// Strictly read-only ClickHouse export source.
#[async_trait]
pub trait ClickHouseExportSource: Send + Sync {
    async fn fetch_slice(&self, req: SliceQuery) -> Result<Vec<Value>, StorageMigrationError>;

    async fn query_oldest_timestamp(
        &self,
        database: &str,
        table: &str,
    ) -> Result<Option<DateTime<Utc>>, StorageMigrationError>;

    async fn query_daily_counts(
        &self,
        database: &str,
        table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError>;

    /// Query `(raw_cnt, distinct_cnt)` in ClickHouse from a single consistent query for a bounded
    /// half-open window `[from_ts, to_ts)` (one UTC day).
    ///
    /// Called ONLY when a UTC day still lags after memtable flush convergence (and has zero
    /// dead-lettered rows) so duplicate `id` rows stored in ClickHouse `MergeTree` cannot
    /// permanently fail exact parity against `nano/spool`'s `dc(unmapped._nano_dedup_key)` while
    /// still failing closed on genuine loss or ClickHouse TTL expiration between queries.
    /// Returns `Ok(None)` when the source cannot compute distinct IDs (caller keeps raw count).
    async fn query_distinct_day_count(
        &self,
        _database: &str,
        _table: &str,
        _from_ts: DateTime<Utc>,
        _to_ts: DateTime<Utc>,
    ) -> Result<Option<(i64, i64)>, StorageMigrationError> {
        Ok(None)
    }

    async fn query_table_disk_bytes(
        &self,
        database: &str,
        table: &str,
    ) -> Result<i64, StorageMigrationError>;
}

/// Health snapshot returned by `nanostore` `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NanostoreHealth {
    pub healthy: bool,
    pub disk_pressure: bool,
    pub high_water: bool,
    pub ingest_paused: bool,
    pub status_code: u16,
    pub reason: Option<String>,
}

impl NanostoreHealth {
    pub fn ok() -> Self {
        Self {
            healthy: true,
            disk_pressure: false,
            high_water: false,
            ingest_paused: false,
            status_code: 200,
            reason: None,
        }
    }

    pub fn should_yield(&self) -> bool {
        !self.healthy
            || self.disk_pressure
            || self.high_water
            || self.ingest_paused
            || matches!(self.status_code, 429 | 503)
    }

    pub fn yield_reason(&self) -> String {
        if let Some(reason) = &self.reason {
            return reason.clone();
        }
        if self.disk_pressure {
            return "nanostore reported disk_pressure".to_string();
        }
        if self.high_water {
            return "nanostore reported high_water".to_string();
        }
        if self.ingest_paused {
            return "nanostore ingestion is paused".to_string();
        }
        if matches!(self.status_code, 429 | 503) {
            return format!("nanostore health returned HTTP {}", self.status_code);
        }
        format!("nanostore unhealthy (HTTP {})", self.status_code)
    }

    /// Parse a `GET /health` HTTP status + optional JSON body into a [`NanostoreHealth`].
    ///
    /// Recognizes both legacy/synthetic fields (`ingest_paused`, `disk_pressure`, `high_water`,
    /// `high_watermark`, `wal_cap_exceeded`) and `nano-spool`'s live `HealthResponse` fields
    /// (`ready`, `ingestion_paused`, `disk_backpressured`, `disk_emergency_paused`).
    pub fn from_http_response(status_code: u16, body: Option<&Value>) -> Self {
        let is_backpressure_http = matches!(status_code, 429 | 503);
        if !is_backpressure_http && !(200..300).contains(&status_code) {
            return Self {
                healthy: false,
                disk_pressure: false,
                high_water: false,
                ingest_paused: false,
                status_code,
                reason: Some(format!("nanostore /health returned HTTP {status_code}")),
            };
        }

        let Some(obj) = body.and_then(Value::as_object) else {
            if is_backpressure_http {
                return Self {
                    healthy: false,
                    disk_pressure: status_code == 503,
                    high_water: status_code == 429,
                    ingest_paused: false,
                    status_code,
                    reason: Some(format!("nanostore /health returned HTTP {status_code}")),
                };
            }
            return Self::ok();
        };

        let bool_flag = |map: &Map<String, Value>, key: &str| {
            map.get(key).and_then(Value::as_bool).unwrap_or(false)
        };
        let dp_obj = obj.get("disk_pressure").and_then(Value::as_object);

        let status_ok = obj
            .get("status")
            .and_then(Value::as_str)
            .is_none_or(|s| s.eq_ignore_ascii_case("ok") || s.eq_ignore_ascii_case("healthy"));
        let ready_ok = obj.get("ready").and_then(Value::as_bool).unwrap_or(true);

        let disk_emergency_paused = bool_flag(obj, "disk_emergency_paused")
            || dp_obj.is_some_and(|dp| bool_flag(dp, "disk_emergency_paused"));
        let disk_backpressured = bool_flag(obj, "disk_backpressured")
            || dp_obj.is_some_and(|dp| bool_flag(dp, "disk_backpressured"));

        let ingest_paused = bool_flag(obj, "ingest_paused")
            || bool_flag(obj, "ingestion_paused")
            || disk_emergency_paused
            || dp_obj.is_some_and(|dp| {
                bool_flag(dp, "ingest_paused") || bool_flag(dp, "ingestion_paused")
            });

        let disk_pressure_body = disk_backpressured
            || disk_emergency_paused
            || match obj.get("disk_pressure") {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => {
                    !s.eq_ignore_ascii_case("ok") && !s.eq_ignore_ascii_case("normal")
                }
                Some(Value::Object(dp)) => {
                    bool_flag(dp, "active")
                        || bool_flag(dp, "ingest_paused")
                        || bool_flag(dp, "ingestion_paused")
                        || bool_flag(dp, "wal_cap_exceeded")
                        || bool_flag(dp, "high_water")
                        || dp
                            .get("fs_used_pct")
                            .and_then(Value::as_u64)
                            .is_some_and(|pct| pct >= 85)
                }
                _ => false,
            };
        let disk_pressure = disk_pressure_body || status_code == 503;

        let high_water = bool_flag(obj, "high_water")
            || bool_flag(obj, "high_watermark")
            || bool_flag(obj, "wal_cap_exceeded")
            || status_code == 429;

        let healthy = !is_backpressure_http
            && status_ok
            && ready_ok
            && !disk_pressure
            && !high_water
            && !ingest_paused;
        let reason = if healthy {
            None
        } else if disk_emergency_paused {
            Some("nanostore disk_emergency_paused active".to_string())
        } else if disk_backpressured {
            Some("nanostore disk_backpressured active".to_string())
        } else if disk_pressure_body {
            Some("nanostore disk_pressure active".to_string())
        } else if ingest_paused {
            Some("nanostore ingestion_paused active".to_string())
        } else if high_water {
            Some(if status_code == 429 {
                "nanostore /health returned HTTP 429".to_string()
            } else {
                "nanostore high_water active".to_string()
            })
        } else if is_backpressure_http {
            Some(format!("nanostore /health returned HTTP {status_code}"))
        } else if !ready_ok {
            Some("nanostore ready=false".to_string())
        } else {
            Some(format!(
                "nanostore status={}",
                obj.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            ))
        };

        Self {
            healthy,
            disk_pressure,
            high_water,
            ingest_paused,
            status_code,
            reason,
        }
    }
}

/// Replay batch posted as NDJSON to `nanostore` `/ingest`.
#[derive(Debug, Clone)]
pub struct ReplayBatch {
    pub tenant_id: String,
    pub events: Vec<Value>,
    pub source_type_hint: Option<String>,
    /// Pre-serialized NDJSON bytes for accurate MB/s metering and zero double serialization.
    pub ndjson_bytes: Vec<u8>,
}

impl ReplayBatch {
    pub fn from_events(
        tenant_id: String,
        events: Vec<Value>,
        source_type_hint: Option<String>,
    ) -> Result<Self, StorageMigrationError> {
        let mut buf = Vec::with_capacity(events.len().saturating_mul(256));
        for ev in &events {
            let line = serde_json::to_vec(ev).map_err(|e| {
                StorageMigrationError::Nanostore(format!("serialize replay event: {e}"))
            })?;
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
        Ok(Self {
            tenant_id,
            events,
            source_type_hint,
            ndjson_bytes: buf,
        })
    }
}

/// Outcome returned by `nanostore` `/ingest` for one replay NDJSON batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayIngestResult {
    pub accepted: usize,
    pub unknown_quarantined: usize,
    pub malformed_events: usize,
    pub oversize_rejected_events: usize,
    pub bytes_sent: usize,
}

/// Target `nanostore` replay sink & health/parity probe.
#[async_trait]
pub trait NanostoreReplaySink: Send + Sync {
    async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError>;

    async fn ingest_replay_batch(
        &self,
        batch: ReplayBatch,
    ) -> Result<ReplayIngestResult, StorageMigrationError>;

    /// Query per-UTC-day row counts stored in `nanostore` for `[from_ts, to_ts)`.
    async fn query_daily_counts(
        &self,
        tenant_id: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError>;

    /// Query per-UTC-day distinct migrated row counts stored in `nanostore` strictly scoped
    /// to `unmapped._nano_replay_source="{database}.{source_table}"` for `[from_ts, to_ts)`.
    async fn query_daily_counts_for_source(
        &self,
        tenant_id: &str,
        _database: &str,
        _source_table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        self.query_daily_counts(tenant_id, from_ts, to_ts).await
    }
}

// =============================================================================
// Production HTTP ClickHouse Read-Only Source
// =============================================================================

/// Connection configuration for read-only ClickHouse HTTP export.
#[derive(Debug, Clone)]
pub struct ClickHouseHttpConfig {
    pub base_url: String,
    pub database: String,
    pub user: String,
    pub password: String,
    pub timeout_secs: u64,
}

impl ClickHouseHttpConfig {
    pub fn from_env() -> Result<Self, StorageMigrationError> {
        let base_url = std::env::var("CLICKHOUSE_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                StorageMigrationError::ClickHouse("CLICKHOUSE_URL is not configured".to_string())
            })?;
        let database = std::env::var("CLICKHOUSE_DATABASE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "nanosiem".to_string());
        validate_sql_ident(&database, "CLICKHOUSE_DATABASE")?;
        let user = std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "nanosiem".to_string());
        let password = std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default();
        Ok(Self {
            base_url,
            database,
            user,
            password,
            timeout_secs: 60,
        })
    }
}

/// Strictly read-only HTTP ClickHouse source (`FORMAT JSONEachRow`, `readonly=1`).
pub struct HttpClickHouseSource {
    cfg: ClickHouseHttpConfig,
    client: reqwest::Client,
}

impl HttpClickHouseSource {
    pub fn new(cfg: ClickHouseHttpConfig) -> Result<Self, StorageMigrationError> {
        validate_sql_ident(&cfg.database, "database")?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_secs(cfg.timeout_secs.max(5)))
            .build()
            .map_err(|e| {
                StorageMigrationError::ClickHouse(format!("build ClickHouse HTTP client: {e}"))
            })?;
        Ok(Self { cfg, client })
    }

    async fn query_json_each_row(&self, database: &str, sql: &str) -> Result<Vec<Value>, StorageMigrationError> {
        let db = validate_sql_ident(database, "database")?;
        let base = self.cfg.base_url.trim_end_matches('/');
        let url = format!("{base}/?database={db}&readonly=1");
        let mut req = self
            .client
            .post(&url)
            .header("Content-Type", "text/plain; charset=utf-8")
            .header("Accept", "application/x-ndjson")
            .body(sql.to_string());
        if !self.cfg.user.is_empty() {
            req = req.header("X-ClickHouse-User", &self.cfg.user);
        }
        if !self.cfg.password.is_empty() {
            req = req.header("X-ClickHouse-Key", &self.cfg.password);
        }
        let resp = req.send().await.map_err(|e| {
            StorageMigrationError::ClickHouse(format!("ClickHouse HTTP request failed: {e}"))
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            StorageMigrationError::ClickHouse(format!("read ClickHouse response body: {e}"))
        })?;
        if !status.is_success() {
            let snippet: String = text.chars().take(400).collect();
            return Err(StorageMigrationError::ClickHouse(format!(
                "ClickHouse query failed: HTTP {}: {snippet}",
                status.as_u16()
            )));
        }
        let mut rows = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                StorageMigrationError::ClickHouse(format!(
                    "malformed JSONEachRow from ClickHouse: {e}"
                ))
            })?;
            rows.push(parsed);
        }
        Ok(rows)
    }
}

/// Build the single-`WHERE` read-only slice SQL (no explicit `PREWHERE`, per NAN-1412).
/// Uses scale-9 `parseDateTime64BestEffort(..., 9, 'UTC')` so `DateTime64(6)` legacy `logs`
/// pagination never truncates or drops microsecond-resolution rows.
pub fn build_slice_sql(req: &SliceQuery) -> Result<String, StorageMigrationError> {
    let db = validate_sql_ident(&req.database, "database")?;
    let table = validate_sql_ident(&req.table, "table")?;
    let start_iso = req.start_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let end_iso = req.end_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let mut clauses = vec![
        format!(
            "timestamp >= parseDateTime64BestEffort({}, 9, 'UTC')",
            sql_quote_str(&start_iso)
        ),
        format!(
            "timestamp < parseDateTime64BestEffort({}, 9, 'UTC')",
            sql_quote_str(&end_iso)
        ),
    ];
    if let Some(cursor_ts) = req.cursor_ts.as_deref().filter(|s| !s.is_empty()) {
        let ts_lit = sql_quote_str(cursor_ts);
        let raw_id = req
            .cursor_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("00000000-0000-0000-0000-000000000000");
        let id_lit = sql_quote_str(raw_id);
        // Use native binary UUID comparison (`id < toUUID(...)`) so cursor ordering matches
        // `ORDER BY timestamp DESC, id DESC` 100% without ASCII-vs-UUID tie mismatches.
        clauses.push(format!(
            "(timestamp < parseDateTime64BestEffort({ts_lit}, 9, 'UTC') OR \
             (timestamp = parseDateTime64BestEffort({ts_lit}, 9, 'UTC') AND id < toUUID({id_lit})))"
        ));
    }
    let limit = req.limit.max(1);
    Ok(format!(
        "SELECT * FROM {db}.{table} WHERE {} ORDER BY timestamp DESC, id DESC LIMIT {limit} FORMAT JSONEachRow",
        clauses.join(" AND ")
    ))
}

#[async_trait]
impl ClickHouseExportSource for HttpClickHouseSource {
    async fn fetch_slice(&self, req: SliceQuery) -> Result<Vec<Value>, StorageMigrationError> {
        let sql = build_slice_sql(&req)?;
        self.query_json_each_row(&req.database, &sql).await
    }

    async fn query_oldest_timestamp(
        &self,
        database: &str,
        table: &str,
    ) -> Result<Option<DateTime<Utc>>, StorageMigrationError> {
        let db = validate_sql_ident(database, "database")?;
        let tbl = validate_sql_ident(table, "table")?;
        let sql = format!(
            "SELECT min(timestamp) AS oldest_ts, count() AS cnt FROM {db}.{tbl} FORMAT JSONEachRow"
        );
        let rows = self.query_json_each_row(&db, &sql).await?;
        let Some(first) = rows.first() else {
            return Ok(None);
        };
        let cnt = first
            .get("cnt")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .unwrap_or(0);
        if cnt <= 0 {
            return Ok(None);
        }
        let Some(raw_ts) = first.get("oldest_ts") else {
            return Ok(None);
        };
        let (_iso, ms) = parse_timestamp_to_iso_and_ms(Some(raw_ts))?;
        Ok(Utc.timestamp_millis_opt(ms).single())
    }

    async fn query_daily_counts(
        &self,
        database: &str,
        table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let db = validate_sql_ident(database, "database")?;
        let tbl = validate_sql_ident(table, "table")?;
        let from_iso = from_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
        let to_iso = to_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
        let sql = format!(
            "SELECT toDate(timestamp, 'UTC') AS day_utc, count() AS cnt \
             FROM {db}.{tbl} \
             WHERE timestamp >= parseDateTime64BestEffort({}, 9, 'UTC') \
               AND timestamp < parseDateTime64BestEffort({}, 9, 'UTC') \
             GROUP BY day_utc ORDER BY day_utc ASC FORMAT JSONEachRow",
            sql_quote_str(&from_iso),
            sql_quote_str(&to_iso)
        );
        let rows = self.query_json_each_row(&db, &sql).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(day_str) = row.get("day_utc").and_then(Value::as_str) else {
                continue;
            };
            let day = NaiveDate::parse_from_str(day_str, "%Y-%m-%d").map_err(|e| {
                StorageMigrationError::ClickHouse(format!("invalid day_utc {day_str:?}: {e}"))
            })?;
            let cnt = row
                .get("cnt")
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
                .unwrap_or(0);
            out.push((day, cnt));
        }
        Ok(out)
    }

    async fn query_distinct_day_count(
        &self,
        database: &str,
        table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Option<(i64, i64)>, StorageMigrationError> {
        if from_ts >= to_ts {
            return Ok(Some((0, 0)));
        }
        let db = validate_sql_ident(database, "database")?;
        let tbl = validate_sql_ident(table, "table")?;
        let from_iso = from_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
        let to_iso = to_ts.to_rfc3339_opts(SecondsFormat::Nanos, true);
        // Count both `raw_cnt` and distinct non-empty trimmed `id` values plus raw count of
        // empty/NULL `id` rows in the SAME query so ClickHouse TTL expiry between queries can
        // never masquerade as duplicate IDs (Fable H5). Matching `build_dedup_key`: non-empty
        // `id` keys collapse duplicates to 1 key, while empty/NULL `id` rows fall back to
        // per-row content hash; keeping raw count for empty `id`s is strictly fail-closed.
        let sql = format!(
            "SELECT \
               toInt64(count()) AS raw_cnt, \
               toInt64(uniqExactIf(coalesce(trimBoth(toString(id)), ''), coalesce(trimBoth(toString(id)), '') != '')) \
               + toInt64(countIf(coalesce(trimBoth(toString(id)), '') = '')) AS distinct_cnt \
             FROM {db}.{tbl} \
             WHERE timestamp >= parseDateTime64BestEffort({}, 9, 'UTC') \
               AND timestamp < parseDateTime64BestEffort({}, 9, 'UTC') \
             FORMAT JSONEachRow",
            sql_quote_str(&from_iso),
            sql_quote_str(&to_iso)
        );
        let rows = match self.query_json_each_row(&db, &sql).await {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(
                    database = %db,
                    table = %tbl,
                    %from_ts,
                    %to_ts,
                    error = %err,
                    "ClickHouse per-day distinct ID parity probe failed; retaining raw row count (fail-closed)"
                );
                return Ok(None);
            }
        };
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let parse_i64 = |field: &str| {
            row.get(field).and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })
        };
        let (Some(raw_cnt), Some(distinct_cnt)) = (parse_i64("raw_cnt"), parse_i64("distinct_cnt"))
        else {
            return Ok(None);
        };
        Ok(Some((raw_cnt.max(0), distinct_cnt.max(0))))
    }

    async fn query_table_disk_bytes(
        &self,
        database: &str,
        table: &str,
    ) -> Result<i64, StorageMigrationError> {
        let db = validate_sql_ident(database, "database")?;
        let tbl = validate_sql_ident(table, "table")?;
        let sql = format!(
            "SELECT sum(bytes_on_disk) AS bytes_on_disk \
             FROM system.parts \
             WHERE active = 1 AND database = {} AND table = {} \
             FORMAT JSONEachRow",
            sql_quote_str(&db),
            sql_quote_str(&tbl)
        );
        let rows = self.query_json_each_row(&db, &sql).await?;
        let bytes = rows
            .first()
            .and_then(|r| r.get("bytes_on_disk"))
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .unwrap_or(0);
        Ok(bytes.max(0))
    }
}

// =============================================================================
// Production HTTP Nanostore Replay Sink
// =============================================================================

/// Connection configuration for posting backfill-safe replay batches to `nanostore`.
#[derive(Debug, Clone)]
pub struct NanostoreHttpConfig {
    pub base_url: String,
    pub ingest_token: Option<String>,
    pub internal_control_token: Option<String>,
    /// Optional `nanosiem-search` origin (e.g. `http://nano-search:3002`) queried for
    /// authoritative per-UTC-day row counts during the decommission parity gate.
    pub search_base_url: Option<String>,
    /// Optional API key forwarded when querying `search_base_url`.
    pub search_api_key: Option<String>,
    pub timeout_secs: u64,
}

/// Resolve the ingest token from `NANO_INGEST_TOKEN`, falling back to the first
/// non-empty comma-separated entry in `NANO_INGEST_TOKENS`.
pub(crate) fn resolve_ingest_token_from_values(
    single: Option<&str>,
    list: Option<&str>,
) -> Option<String> {
    if let Some(tok) = single.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tok.to_string());
    }
    list.and_then(|raw| {
        raw.split(',')
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Normalize a search URL (`SEARCH_SERVICE_URL` / `NANO_OCSF_SEARCH_URL` /
/// `NANO_HEALTH_SEARCH_URL`, which may end with `/health`) into a base origin.
pub(crate) fn normalize_search_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let stripped = trimmed
        .strip_suffix("/health")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

impl NanostoreHttpConfig {
    /// Parse all configured base URLs (`self.base_url` may contain a single URL or a
    /// comma-separated Multi-VM failover list populated from `NANO_OCSF_INGEST_URLS`, WS3 P1-6).
    pub(crate) fn effective_base_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for part in self.base_url.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = part.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !out.iter().any(|e| e == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    pub fn from_env() -> Result<Self, StorageMigrationError> {
        let urls = crate::handlers::parsers_forge::resolve_forge_ingest_base_urls();
        if urls.is_empty() {
            return Err(StorageMigrationError::Nanostore(
                "NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL is not configured".to_string(),
            ));
        }
        let base_url = urls.join(",");
        let single_tok = std::env::var("NANO_INGEST_TOKEN").ok();
        let multi_tok = std::env::var("NANO_INGEST_TOKENS").ok();
        let ingest_token =
            resolve_ingest_token_from_values(single_tok.as_deref(), multi_tok.as_deref());
        let internal_control_token =
            crate::handlers::parsers_forge::resolve_internal_control_token();
        let search_base_url = ["NANO_OCSF_SEARCH_URL", "SEARCH_SERVICE_URL", "NANO_HEALTH_SEARCH_URL"]
            .into_iter()
            .find_map(|k| std::env::var(k).ok().and_then(|v| normalize_search_base_url(&v)));
        let search_api_key = ["NANO_SEARCH_API_KEY", "NANO_MIGRATION_API_KEY"]
            .into_iter()
            .find_map(|k| {
                std::env::var(k)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            });
        Ok(Self {
            base_url,
            ingest_token,
            internal_control_token,
            search_base_url,
            search_api_key,
            timeout_secs: 60,
        })
    }
}

/// Build a strictly source-scoped, deduplicated nPL daily parity query against `nanostore`:
/// filters strictly to `unmapped._nano_replay_source="{database}.{source_table}"` and counts
/// distinct `unmapped._nano_dedup_key` per UTC day so live traffic, other migrated tables, and
/// uncompacted duplicate writes cannot mask missing rows.
pub fn build_nanostore_daily_parity_query(
    database: &str,
    source_table: &str,
) -> Result<String, StorageMigrationError> {
    let db = validate_sql_ident(database, "database")?;
    let tbl = validate_sql_ident(source_table, "source_table")?;
    Ok(format!(
        "unmapped._nano_replay_source=\"{db}.{tbl}\" | timechart span=1d dc(unmapped._nano_dedup_key) as count"
    ))
}

/// Split a half-open UTC interval `[from_ts, to_ts)` into non-overlapping per-UTC-day
/// half-open slices `(day_utc, win_start, win_end)` ordered ascending.
///
/// Running one bounded `dc(unmapped._nano_dedup_key)` query per UTC day produces the exact
/// mathematical result of `timechart span=1d dc(...)` while keeping open `SegmentReader`s and
/// DuckDB distinct-aggregation state strictly O(1 day) instead of O(all historical days).
pub(crate) fn split_utc_day_windows(
    from_ts: DateTime<Utc>,
    to_ts: DateTime<Utc>,
) -> Vec<(NaiveDate, DateTime<Utc>, DateTime<Utc>)> {
    if from_ts >= to_ts {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = from_ts;
    while cursor < to_ts {
        let day = cursor.date_naive();
        let next_day_midnight = day
            .succ_opt()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|ndt| Utc.from_utc_datetime(&ndt))
            .unwrap_or(to_ts);
        let win_end = next_day_midnight.min(to_ts);
        if win_end <= cursor {
            break;
        }
        out.push((day, cursor, win_end));
        cursor = win_end;
    }
    out
}

/// Clamp a single UTC day `day` to the authoritative half-open verification window
/// `[verify_from, verify_to)`. Returns `None` if `day` does not intersect `[verify_from, verify_to)`.
pub(crate) fn clamped_utc_day_window(
    day: NaiveDate,
    verify_from: DateTime<Utc>,
    verify_to: DateTime<Utc>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let day_start = day
        .and_hms_opt(0, 0, 0)
        .map(|ndt| Utc.from_utc_datetime(&ndt))?;
    let day_end = day
        .succ_opt()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|ndt| Utc.from_utc_datetime(&ndt))?;
    let lo = day_start.max(verify_from);
    let hi = day_end.min(verify_to);
    (lo < hi).then_some((lo, hi))
}

/// Convert a half-open `[win_start, win_end)` window into the exact inclusive millisecond
/// `(start_inclusive, end_inclusive)` bounds expected by `TimeRangeInput` (which compiles to
/// `event_time_ms >= start_ms AND event_time_ms <= end_ms`).
///
/// Returns `None` if no integer millisecond falls inside `[win_start, win_end)`.
pub(crate) fn half_open_window_to_inclusive_ms_bounds(
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    if win_start >= win_end {
        return None;
    }
    let start_ms = win_start.timestamp_millis();
    let end_ms_raw = win_end.timestamp_millis();
    let end_has_sub_ms = (win_end.timestamp_subsec_nanos() % 1_000_000) != 0;
    let end_inclusive_ms = if end_has_sub_ms {
        end_ms_raw
    } else {
        end_ms_raw.checked_sub(1)?
    };
    if end_inclusive_ms < start_ms {
        return None;
    }
    let start_dt = Utc.timestamp_millis_opt(start_ms).single()?;
    // Fable C3: `TimeRangeInput::validate()` enforces strict `start < end`, while
    // `resolve_time_range_ms()` truncates to integer milliseconds (`event_time_ms <= end_ms`).
    // Adding `999_999 ns` to `end_inclusive_ms` guarantees `start_dt < end_dt` even on a
    // single-millisecond partial boundary slice (`start_ms == end_inclusive_ms`) without
    // changing `end_dt.timestamp_millis() == end_inclusive_ms`.
    let end_dt =
        Utc.timestamp_millis_opt(end_inclusive_ms).single()? + Duration::nanoseconds(999_999);
    Some((start_dt, end_dt))
}

fn is_degraded_parity_warning_code(code: &str) -> bool {
    code == "PARTIAL_RESULTS_DEGRADED" || code.ends_with("_TRUNCATED")
}

fn parity_response_degraded_reason(
    warnings: Option<&[nanosiem_core::search::QueryWarningOutput]>,
) -> Option<String> {
    for w in warnings? {
        if is_degraded_parity_warning_code(w.code.as_str()) {
            return Some(format!("{}: {}", w.code, w.message));
        }
    }
    None
}

fn json_warnings_degraded_reason(parsed: &Value) -> Option<String> {
    let arr = parsed.get("warnings").and_then(Value::as_array)?;
    for w in arr {
        let code = w.get("code").and_then(Value::as_str).unwrap_or("");
        if is_degraded_parity_warning_code(code) {
            let msg = w.get("message").and_then(Value::as_str).unwrap_or("");
            return Some(format!("{code}: {msg}"));
        }
    }
    None
}

/// Parse per-UTC-day row counts from a `nanostore` search/timechart response JSON array
/// (`_time` / `bucket` / `day_utc` / `timestamp` + `count` / `cnt` / `rows` / `dc(...)`).
pub(crate) fn parse_nanostore_daily_count_rows(
    rows: &[Value],
    from_day: NaiveDate,
    to_day: NaiveDate,
) -> Vec<(NaiveDate, i64)> {
    let mut totals: BTreeMap<NaiveDate, i64> = BTreeMap::new();
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let day = obj
            .get("day_utc")
            .and_then(Value::as_str)
            .and_then(|s| NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok())
            .or_else(|| {
                let ts_val = obj
                    .get("_time")
                    .or_else(|| obj.get("bucket"))
                    .or_else(|| obj.get("timestamp"))
                    .or_else(|| obj.get("time"))?;
                if let Some(s) = ts_val.as_str() {
                    if let Ok(d) = NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d") {
                        return Some(d);
                    }
                }
                let (_iso, ms) = parse_timestamp_to_iso_and_ms(Some(ts_val)).ok()?;
                Utc.timestamp_millis_opt(ms).single().map(|dt| dt.date_naive())
            });
        let Some(day) = day else {
            continue;
        };
        if day < from_day || day > to_day {
            continue;
        }
        let count = obj
            .get("count")
            .or_else(|| obj.get("cnt"))
            .or_else(|| obj.get("rows"))
            .or_else(|| obj.get("nanostore_rows"))
            .or_else(|| obj.get("dc(unmapped._nano_dedup_key)"))
            .or_else(|| {
                obj.iter()
                    .find(|(k, _)| k.starts_with("dc("))
                    .map(|(_, v)| v)
            })
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                    .or_else(|| v.as_f64().map(|f| f.round() as i64))
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })
            .unwrap_or(0);
        if count > 0 {
            *totals.entry(day).or_insert(0) += count;
        }
    }
    totals.into_iter().collect()
}

/// HTTP `nanostore` replay client posting NDJSON batches to `/ingest` with
/// `X-Nano-Replay: true`, `X-Nano-Internal-Token`, and `X-Nano-Ingest-Token`.
///
/// Daily parity verification queries live `nanostore` (in-process `NanoOcsfBackend`
/// or `search_base_url` `/api/search`) scoped strictly to `unmapped._nano_replay_source`
/// with `dc(unmapped._nano_dedup_key)` first and falls back to durable PostgreSQL
/// `storage_migration_daily_parity` accumulated slice counts — never an ephemeral
/// in-RAM map that is wiped on pause/restart.
pub struct HttpNanostoreSink {
    cfg: NanostoreHttpConfig,
    client: reqwest::Client,
    nano_backend: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
    fallback_store: Option<(Arc<dyn StorageMigrationStore>, String)>,
    database: String,
    dead_letter_bad_rows: bool,
}

impl HttpNanostoreSink {
    pub fn new(cfg: NanostoreHttpConfig) -> Result<Self, StorageMigrationError> {
        let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_secs(cfg.timeout_secs.max(5)))
            .build()
            .map_err(|e| {
                StorageMigrationError::Nanostore(format!("build nanostore HTTP client: {e}"))
            })?;
        let database = std::env::var("CLICKHOUSE_DATABASE")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && validate_sql_ident(v, "CLICKHOUSE_DATABASE").is_ok())
            .unwrap_or_else(|| "nanosiem".to_string());
        let dead_letter_bad_rows = BadRowPolicy::from_env().dead_letter_bad_rows;
        Ok(Self {
            cfg,
            client,
            nano_backend: None,
            fallback_store: None,
            database,
            dead_letter_bad_rows,
        })
    }

    /// Attach a durable [`StorageMigrationStore`] (and `source_table`) so
    /// [`Self::query_daily_counts`] can fall back to PostgreSQL-persisted per-day
    /// accumulated counts if live `nanostore` search/count APIs are unreachable.
    pub fn with_store(
        mut self,
        store: Arc<dyn StorageMigrationStore>,
        source_table: String,
    ) -> Self {
        self.fallback_store = Some((store, source_table));
        self
    }

    /// Attach an optional in-process [`nanosiem_search::NanoOcsfBackend`] for direct
    /// authoritative per-day count verification without an HTTP round-trip.
    pub fn with_nano_backend(
        mut self,
        nano_backend: Option<Arc<nanosiem_search::NanoOcsfBackend>>,
    ) -> Self {
        self.nano_backend = nano_backend;
        self
    }

    /// Override the ClickHouse database name used when building scoped parity queries.
    pub fn with_database(mut self, database: String) -> Self {
        self.database = database;
        self
    }

    /// Enable or disable returning partial-rejection counts to the drainer's dead-letter
    /// policy instead of failing the batch outright inside the HTTP sink.
    pub fn with_dead_letter_bad_rows(mut self, enabled: bool) -> Self {
        self.dead_letter_bad_rows = enabled;
        self
    }

    async fn query_single_day_via_search_http(
        &self,
        search_base_url: &str,
        tenant_id: &str,
        parity_query: &str,
        day: NaiveDate,
        inc_start: DateTime<Utc>,
        inc_end: DateTime<Utc>,
    ) -> Result<i64, StorageMigrationError> {
        let url = format!("{}/api/search", search_base_url.trim_end_matches('/'));
        let body = json!({
            "query": parity_query,
            "time_range": {
                "start": inc_start.to_rfc3339_opts(SecondsFormat::Millis, true),
                "end": inc_end.to_rfc3339_opts(SecondsFormat::Nanos, true),
            },
            "limit": 10000,
            "skip_histogram": true,
            "skip_field_stats": true,
            "use_cache": false,
        });
        for attempt in 0..2 {
            let mut req = self
                .client
                .post(&url)
                .header("X-Tenant-Id", tenant_id)
                .json(&body);
            if let Some(key) = self.cfg.search_api_key.as_deref() {
                req = req.header("X-API-Key", key);
            }
            if let Some(tok) = self.cfg.internal_control_token.as_deref() {
                req = req.header(NANO_INTERNAL_TOKEN_HEADER, tok);
            }
            let resp = req.send().await.map_err(|e| {
                StorageMigrationError::Nanostore(format!(
                    "nanostore search daily-count HTTP error for {day}: {e}"
                ))
            })?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(StorageMigrationError::Nanostore(format!(
                    "nanostore search daily-count returned HTTP {} for {day}: {}",
                    status.as_u16(),
                    text.chars().take(240).collect::<String>()
                )));
            }
            let parsed: Value = serde_json::from_str(&text).map_err(|e| {
                StorageMigrationError::Nanostore(format!(
                    "invalid JSON from nanostore search daily-count for {day}: {e}"
                ))
            })?;
            if let Some(reason) = json_warnings_degraded_reason(&parsed) {
                if attempt == 0 {
                    tracing::warn!(
                        tenant_id,
                        %day,
                        reason = %reason,
                        "HTTP nanostore daily parity query returned degraded warning; retrying day once"
                    );
                    tokio::time::sleep(StdDuration::from_millis(250)).await;
                    continue;
                }
                return Err(StorageMigrationError::Nanostore(format!(
                    "nanostore search daily-count degraded for {day}: {reason}"
                )));
            }
            let rows = parsed
                .get("results")
                .or_else(|| parsed.get("rows"))
                .or_else(|| parsed.get("daily_counts"))
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let day_counts = parse_nanostore_daily_count_rows(rows, day, day);
            let total: i64 = day_counts.into_iter().map(|(_, c)| c).sum();
            return Ok(total);
        }
        unreachable!("loop always returns on attempt 0 or 1")
    }

    async fn query_daily_counts_via_search_http(
        &self,
        search_base_url: &str,
        tenant_id: &str,
        parity_query: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let windows = split_utc_day_windows(from_ts, to_ts);
        let mut out = Vec::with_capacity(windows.len());
        for (day, win_start, win_end) in windows {
            let Some((inc_start, inc_end)) =
                half_open_window_to_inclusive_ms_bounds(win_start, win_end)
            else {
                continue;
            };
            let count = self
                .query_single_day_via_search_http(
                    search_base_url,
                    tenant_id,
                    parity_query,
                    day,
                    inc_start,
                    inc_end,
                )
                .await?;
            if count > 0 {
                out.push((day, count));
            }
        }
        Ok(out)
    }

    async fn query_daily_counts_via_in_process_backend(
        &self,
        nano: &Arc<nanosiem_search::NanoOcsfBackend>,
        tenant_id: &str,
        parity_query: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let windows = split_utc_day_windows(from_ts, to_ts);
        let mut out = Vec::with_capacity(windows.len());
        for (day, win_start, win_end) in windows {
            let Some((inc_start, inc_end)) =
                half_open_window_to_inclusive_ms_bounds(win_start, win_end)
            else {
                continue;
            };
            let req = SearchRequest {
                query: parity_query.to_string(),
                time_range: TimeRangeInput::new(inc_start, inc_end),
                limit: Some(10_000),
                offset: None,
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            };
            let mut day_total = 0i64;
            for attempt in 0..2 {
                let resp = nano
                    .execute_search_for_tenant(&req, &ScopeSet::unrestricted(), Some(tenant_id))
                    .await
                    .map_err(|e| {
                        StorageMigrationError::Nanostore(format!(
                            "in-process nanostore daily parity query failed for {day}: {e}"
                        ))
                    })?;
                if let Some(reason) = parity_response_degraded_reason(resp.warnings.as_deref()) {
                    if attempt == 0 {
                        tracing::warn!(
                            tenant_id,
                            %day,
                            reason = %reason,
                            "In-process nanostore daily parity query returned degraded warning; retrying day once"
                        );
                        tokio::time::sleep(StdDuration::from_millis(250)).await;
                        continue;
                    }
                    return Err(StorageMigrationError::Nanostore(format!(
                        "in-process nanostore daily parity query degraded for {day}: {reason}"
                    )));
                }
                let day_counts = parse_nanostore_daily_count_rows(&resp.results, day, day);
                day_total = day_counts.into_iter().map(|(_, c)| c).sum();
                break;
            }
            if day_total > 0 {
                out.push((day, day_total));
            }
        }
        Ok(out)
    }

    async fn query_daily_counts_from_store_fallback(
        &self,
        tenant_id: &str,
        source_table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let Some((ref store, ref fallback_table)) = self.fallback_store else {
            return Err(StorageMigrationError::Nanostore(
                "no live nanostore search count endpoint or durable PG parity store configured"
                    .to_string(),
            ));
        };
        let lookup_table = if source_table.is_empty() {
            fallback_table.as_str()
        } else {
            source_table
        };
        let Some(job) = store.get_job(tenant_id, lookup_table).await? else {
            return Ok(Vec::new());
        };
        let from_day = from_ts.date_naive();
        let to_day = to_ts.date_naive();
        let mut out: Vec<(NaiveDate, i64)> = store
            .list_daily_parity(job.id)
            .await?
            .into_iter()
            .filter(|rec| rec.day_utc >= from_day && rec.day_utc <= to_day && rec.nanostore_rows > 0)
            .map(|rec| (rec.day_utc, rec.nanostore_rows))
            .collect();
        out.sort_by_key(|(day, _)| *day);
        Ok(out)
    }
}

#[async_trait]
impl NanostoreReplaySink for HttpNanostoreSink {
    async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
        let base_urls = self.cfg.effective_base_urls();
        let mut last_err: Option<StorageMigrationError> = None;
        let mut fallback_health: Option<NanostoreHealth> = None;
        for base in &base_urls {
            let url = format!("{base}/health");
            match self.client.get(&url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let body_text = resp.text().await.unwrap_or_default();
                    let parsed = serde_json::from_str::<Value>(&body_text).ok();
                    let health = NanostoreHealth::from_http_response(status, parsed.as_ref());
                    if (200..300).contains(&status) {
                        return Ok(health);
                    }
                    fallback_health = Some(health);
                }
                Err(e) => {
                    last_err = Some(StorageMigrationError::Backpressure {
                        status: 503,
                        retry_after_secs: Some(5),
                        detail: format!("nanostore /health ({url}) unreachable: {e}"),
                    });
                }
            }
        }
        if let Some(health) = fallback_health {
            return Ok(health);
        }
        Err(last_err.unwrap_or_else(|| StorageMigrationError::Backpressure {
            status: 503,
            retry_after_secs: Some(5),
            detail: "no nanostore ingest URLs configured".to_string(),
        }))
    }

    async fn ingest_replay_batch(
        &self,
        batch: ReplayBatch,
    ) -> Result<ReplayIngestResult, StorageMigrationError> {
        if batch.events.is_empty() {
            return Ok(ReplayIngestResult::default());
        }
        let bytes_sent = batch.ndjson_bytes.len();
        let event_count = batch.events.len();
        let base_urls = self.cfg.effective_base_urls();
        if base_urls.is_empty() {
            return Err(StorageMigrationError::Nanostore(
                "no nanostore ingest URLs configured".to_string(),
            ));
        }

        let mut last_backpressure: Option<StorageMigrationError> = None;
        let mut success_text: Option<String> = None;
        for (idx, base) in base_urls.iter().enumerate() {
            let url = format!("{base}/ingest");

            let mut req = self
                .client
                .post(&url)
                .header("Content-Type", "application/x-ndjson")
                .header(NANO_REPLAY_HEADER, "true")
                .header("X-Tenant-Id", &batch.tenant_id);

            if let Some(tok) = self.cfg.ingest_token.as_deref() {
                req = req.header(NANO_INGEST_TOKEN_HEADER, tok);
            }
            if let Some(tok) = self.cfg.internal_control_token.as_deref() {
                req = req.header(NANO_INTERNAL_TOKEN_HEADER, tok);
            }
            if let Some(st) = batch.source_type_hint.as_deref().filter(|s| !s.is_empty()) {
                req = req.header("X-Source-Type", st);
            }

            let resp = match req.body(batch.ndjson_bytes.clone()).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_backpressure = Some(StorageMigrationError::Backpressure {
                        status: 503,
                        retry_after_secs: Some(5),
                        detail: format!("nanostore /ingest ({url}) transport error: {e}"),
                    });
                    if idx + 1 < base_urls.len() {
                        continue;
                    }
                    return Err(last_backpressure.unwrap());
                }
            };

            let status = resp.status().as_u16();
            let retry_after_secs = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            let text = resp.text().await.unwrap_or_default();

            let is_inflight_409 = status == 409
                && (retry_after_secs.is_some()
                    || text.to_ascii_lowercase().contains("still being written"));
            if matches!(status, 408 | 429 | 502 | 503 | 504) || is_inflight_409 {
                last_backpressure = Some(StorageMigrationError::Backpressure {
                    status,
                    retry_after_secs: retry_after_secs.or(Some(2)),
                    detail: text.chars().take(300).collect(),
                });
                if idx + 1 < base_urls.len() {
                    continue;
                }
                return Err(last_backpressure.unwrap());
            }
            if !(200..300).contains(&status) {
                return Err(StorageMigrationError::Nanostore(format!(
                    "nanostore /ingest ({url}) rejected replay batch: HTTP {status}: {}",
                    text.chars().take(300).collect::<String>()
                )));
            }
            success_text = Some(text);
            break;
        }
        let text = match success_text {
            Some(t) => t,
            None => {
                return Err(last_backpressure.unwrap_or_else(|| {
                    StorageMigrationError::Backpressure {
                        status: 503,
                        retry_after_secs: Some(5),
                        detail: "all nanostore ingest endpoints failed".to_string(),
                    }
                }));
            }
        };

        let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        let accepted = parsed
            .get("accepted")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(event_count);
        let unknown_quarantined = parsed
            .get("unknown_quarantined")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let malformed_events = parsed
            .get("malformed_events")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let oversize_rejected_events = parsed
            .get("oversize_rejected_events")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        // P0: Never silently certify parity when any event in the batch was dropped,
        // rejected as oversize, malformed, or quarantined as unknown unless explicit
        // dead-letter tolerance is enabled so the drainer tracks & bounds bad rows.
        let rejected_total = oversize_rejected_events
            .saturating_add(malformed_events)
            .saturating_add(unknown_quarantined);
        if rejected_total > 0 && !self.dead_letter_bad_rows {
            return Err(StorageMigrationError::Nanostore(format!(
                "nanostore /ingest partial batch rejection (accepted={accepted}, \
                 oversize_rejected_events={oversize_rejected_events}, \
                 malformed_events={malformed_events}, \
                 unknown_quarantined={unknown_quarantined})"
            )));
        }

        Ok(ReplayIngestResult {
            accepted,
            unknown_quarantined,
            malformed_events,
            oversize_rejected_events,
            bytes_sent,
        })
    }

    async fn query_daily_counts(
        &self,
        tenant_id: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let source_table = self
            .fallback_store
            .as_ref()
            .map(|(_, tbl)| tbl.as_str())
            .unwrap_or("ocsf_logs");
        self.query_daily_counts_for_source(tenant_id, &self.database, source_table, from_ts, to_ts)
            .await
    }

    async fn query_daily_counts_for_source(
        &self,
        tenant_id: &str,
        database: &str,
        source_table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        if from_ts >= to_ts {
            return Ok(Vec::new());
        }
        let parity_query = build_nanostore_daily_parity_query(database, source_table)?;

        let has_live_endpoint =
            self.nano_backend.is_some() || self.cfg.search_base_url.is_some();
        let mut last_live_err: Option<StorageMigrationError> = None;

        // 1. Prefer authoritative in-process `NanoOcsfBackend` per-UTC-day timechart when mounted.
        if let Some(ref nano) = self.nano_backend {
            match self
                .query_daily_counts_via_in_process_backend(
                    nano,
                    tenant_id,
                    &parity_query,
                    from_ts,
                    to_ts,
                )
                .await
            {
                Ok(counts) => return Ok(counts),
                Err(err) => {
                    tracing::warn!(
                        tenant_id,
                        database,
                        source_table,
                        error = %err,
                        "In-process nanostore daily parity query failed"
                    );
                    last_live_err = Some(err);
                }
            }
        }

        // 2. Query remote `nanostore` search/count API per-UTC-day when configured.
        if let Some(ref search_url) = self.cfg.search_base_url {
            match self
                .query_daily_counts_via_search_http(
                    search_url,
                    tenant_id,
                    &parity_query,
                    from_ts,
                    to_ts,
                )
                .await
            {
                Ok(counts) => return Ok(counts),
                Err(err) => {
                    tracing::warn!(
                        tenant_id,
                        database,
                        source_table,
                        search_url = %search_url,
                        error = %err,
                        "HTTP nanostore search daily parity query failed"
                    );
                    last_live_err = Some(err);
                }
            }
        }

        // Fable C1 (fail-closed): when ANY live verification path (`nano_backend` or
        // `search_base_url`) is configured, NEVER silently fall back to self-reported PG ingest
        // counters (`storage_migration_daily_parity`) — doing so could certify
        // `decommission_verified = true` after a degraded/corrupt/failed live storage query!
        if has_live_endpoint {
            return Err(last_live_err.unwrap_or_else(|| {
                StorageMigrationError::Nanostore(
                    "live nanostore daily parity verification failed".to_string(),
                )
            }));
        }

        // 3. Offline/no-search-endpoint fallback to durable PostgreSQL
        //    `storage_migration_daily_parity` accumulated counts (used only when neither
        //    in-process `nano_backend` nor HTTP `search_base_url` is configured).
        self.query_daily_counts_from_store_fallback(tenant_id, source_table, from_ts, to_ts)
            .await
    }
}

// =============================================================================
// Cross-Process PostgreSQL Advisory Lock Guard (`nanosiem-api` <-> `nanosiem-jobs`)
// =============================================================================

/// Default maximum wait (seconds) for `nanostore` memtable flush convergence before
/// failing the decommission parity gate when `ns_rows < expected_ns_rows`.
pub const DEFAULT_PARITY_FLUSH_WAIT_SECS: u64 = 12;

/// Default poll interval (milliseconds) while waiting for `nanostore` memtable flush convergence.
pub const DEFAULT_PARITY_FLUSH_POLL_MS: u64 = 1_000;

/// Upper bound on `NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS` to keep parity gating bounded.
const MAX_PARITY_FLUSH_WAIT_SECS: u64 = 300;

/// Deterministic, process-independent PostgreSQL advisory lock key for a
/// `(tenant_id, source_table)` migration drainer.
///
/// High 16 bits are pinned to `0x4d47` (`"MG"`) so migration drainer locks occupy a
/// dedicated positive `i64` namespace disjoint from [`nanosiem_core::leader::lock_ids`].
pub fn drainer_advisory_lock_key(tenant_id: &str, source_table: &str) -> i64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for part in [
        b"nanosiem:storage_migration:drainer:v1".as_slice(),
        &[0u8],
        tenant_id.as_bytes(),
        &[0u8],
        source_table.as_bytes(),
    ] {
        for &b in part {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    // SplitMix64 finalizer for strong avalanche across short tenant/table names.
    hash ^= hash >> 30;
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 27;
    hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    let namespaced = (0x4d47u64 << 48) | (hash & 0x0000_ffff_ffff_ffff);
    namespaced as i64
}

/// Read-only check against PostgreSQL `pg_locks` reporting whether ANY process
/// (`nanosiem-api` or `nanosiem-jobs`) currently holds the session-scoped advisory lock
/// for `(tenant_id, source_table)`.
pub async fn is_background_drainer_lock_held(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    source_table: &str,
) -> bool {
    let key = drainer_advisory_lock_key(tenant_id, source_table) as u64;
    let classid = ((key >> 32) as u32) as i64;
    let objid = ((key & 0xffff_ffff) as u32) as i64;
    match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS( \
             SELECT 1 FROM pg_locks l \
             WHERE l.locktype = 'advisory' \
               AND l.granted \
               AND l.objsubid = 1 \
               AND l.classid::bigint = $1 \
               AND l.objid::bigint = $2 \
               AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
         )",
    )
    .bind(classid)
    .bind(objid)
    .fetch_one(pool)
    .await
    {
        Ok(held) => held,
        Err(err) => {
            tracing::warn!(
                tenant_id,
                source_table,
                error = %err,
                "Failed to query pg_locks for storage migration drainer lock status"
            );
            false
        }
    }
}

/// Exclusive lease guard held for the lifetime of a background storage migration drainer.
///
/// Dropping a guard without calling [`Self::release`] MUST release the underlying lock
/// (for PostgreSQL, by detaching and closing the session connection instead of returning
/// a still-locked connection to the pool).
#[async_trait]
pub trait DrainerLockGuard: Send + Sync {
    /// Verify the lock-holding session is still alive before starting the next slice.
    async fn verify_alive(&mut self) -> bool;

    /// Explicitly unlock and release the lease cleanly on normal drainer exit.
    async fn release(self: Box<Self>);
}

/// Non-blocking factory acquiring a cross-process drainer lease for `(tenant_id, source_table)`.
#[async_trait]
pub trait DrainerLockProvider: Send + Sync {
    async fn try_acquire(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<Box<dyn DrainerLockGuard>>, StorageMigrationError>;
}

/// Session-scoped PostgreSQL advisory lock held on a dedicated checked-out pool connection
/// for the lifetime of one `(tenant_id, source_table)` drainer loop.
pub struct DrainerAdvisoryLock {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    lock_key: i64,
}

impl DrainerAdvisoryLock {
    /// Attempt a non-blocking `pg_try_advisory_lock(lock_key)` on a dedicated pool connection.
    ///
    /// Returns `Ok(Some(lock))` if acquired, or `Ok(None)` if another process already holds it.
    pub async fn try_acquire(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<Self>, StorageMigrationError> {
        let lock_key = drainer_advisory_lock_key(tenant_id, source_table);
        let mut conn = pool.acquire().await.map_err(|e| {
            StorageMigrationError::Database(format!(
                "acquire PG connection for storage migration advisory lock: {e}"
            ))
        })?;
        let acquired: bool = match sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(lock_key)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(acquired) => acquired,
            Err(e) => {
                // If the lock succeeded on PostgreSQL before the reply was lost, returning
                // `conn` to the pool would leak an advisory lock on an idle pooled session.
                // Detach & close the connection so PG immediately releases any acquired lock.
                drop(conn.detach());
                return Err(StorageMigrationError::Database(format!(
                    "pg_try_advisory_lock({lock_key}) failed: {e}"
                )));
            }
        };
        if !acquired {
            return Ok(None);
        }
        Ok(Some(Self {
            conn: Some(conn),
            lock_key,
        }))
    }

    pub fn lock_key(&self) -> i64 {
        self.lock_key
    }

    /// Explicitly release `pg_advisory_unlock($1)` and return the connection cleanly to the pool.
    /// If unlock fails, detaches and closes the connection so a locked session never returns to the pool.
    pub async fn unlock_and_drop(mut self) {
        if let Some(mut conn) = self.conn.take() {
            if let Err(err) = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(self.lock_key)
                .execute(&mut *conn)
                .await
            {
                tracing::warn!(
                    lock_key = self.lock_key,
                    error = %err,
                    "Failed to unlock storage migration PG advisory lock; closing connection"
                );
                drop(conn.detach());
            }
        }
    }
}

impl Drop for DrainerAdvisoryLock {
    fn drop(&mut self) {
        // If cancelled/aborted/panicked without calling `unlock_and_drop()`, close the
        // session immediately via `detach()` so PG auto-releases the advisory lock and
        // the pool never reuses a still-locked connection.
        if let Some(conn) = self.conn.take() {
            drop(conn.detach());
        }
    }
}

#[async_trait]
impl DrainerLockGuard for DrainerAdvisoryLock {
    async fn verify_alive(&mut self) -> bool {
        let Some(ref mut conn) = self.conn else {
            return false;
        };
        match sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&mut **conn)
            .await
        {
            Ok(_) => true,
            Err(err) => {
                tracing::warn!(
                    lock_key = self.lock_key,
                    error = %err,
                    "Storage migration PG advisory lock connection lost; detaching"
                );
                if let Some(dead) = self.conn.take() {
                    drop(dead.detach());
                }
                false
            }
        }
    }

    async fn release(self: Box<Self>) {
        (*self).unlock_and_drop().await;
    }
}

/// PostgreSQL-backed [`DrainerLockProvider`] coordinating `nanosiem-api` and `nanosiem-jobs`.
#[derive(Clone)]
pub struct PgDrainerLockProvider {
    pool: sqlx::PgPool,
}

impl PgDrainerLockProvider {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl DrainerLockProvider for PgDrainerLockProvider {
    async fn try_acquire(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<Option<Box<dyn DrainerLockGuard>>, StorageMigrationError> {
        let lock = DrainerAdvisoryLock::try_acquire(&self.pool, tenant_id, source_table).await?;
        Ok(lock.map(|l| Box::new(l) as Box<dyn DrainerLockGuard>))
    }
}

// =============================================================================
// BackgroundSyncDrainer
// =============================================================================

/// Runtime tuning knobs for [`BackgroundSyncDrainer`].
#[derive(Debug, Clone)]
pub struct DrainerConfig {
    pub database: String,
    /// Width of each newest-first time slice (default 1 hour).
    pub slice_window: Duration,
    /// Maximum events per NDJSON POST to `nanostore` `/ingest`.
    pub batch_size: usize,
    /// Maximum rows per ClickHouse keyset-paginated query.
    pub chunk_limit: usize,
    /// Initial bounded backoff (ms) when `nanostore` reports disk pressure / 429 / 503.
    pub initial_backoff_ms: u64,
    /// Maximum bounded backoff (ms).
    pub max_backoff_ms: u64,
    /// Whether `drain_one_slice` should sleep during backoff (disable in synchronous unit tests).
    pub sleep_on_backoff: bool,
    /// Bounded wait for `nanostore` memtable flush convergence (`NANO_OCSF_FLUSH_SECS`) before
    /// failing parity when `ns_rows < expected_ns_rows` (env `NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS`,
    /// default 12s; set to `StdDuration::ZERO` in synchronous mock unit tests).
    pub parity_flush_wait: StdDuration,
    /// Poll interval while waiting for `nanostore` memtable flush convergence (default 1s).
    pub parity_flush_poll_interval: StdDuration,
    /// Optional source_type mapping for legacy `logs` table migrations.
    pub source_type_map: HashMap<String, String>,
}

impl Default for DrainerConfig {
    fn default() -> Self {
        let parity_flush_wait_secs = std::env::var("NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|secs| secs.min(MAX_PARITY_FLUSH_WAIT_SECS))
            .unwrap_or(DEFAULT_PARITY_FLUSH_WAIT_SECS);
        Self {
            database: "nanosiem".to_string(),
            slice_window: Duration::hours(1),
            batch_size: 1_000,
            chunk_limit: 5_000,
            initial_backoff_ms: 500,
            max_backoff_ms: 30_000,
            sleep_on_backoff: true,
            parity_flush_wait: StdDuration::from_secs(parity_flush_wait_secs),
            parity_flush_poll_interval: StdDuration::from_millis(DEFAULT_PARITY_FLUSH_POLL_MS),
            source_type_map: default_legacy_source_type_map(),
        }
    }
}

/// Deterministic outcome of one [`BackgroundSyncDrainer::drain_one_slice`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SliceOutcome {
    /// Job does not exist or is not currently in `running` state (`idle`, `paused`, `completed`, `failed`).
    NoActiveJob,
    /// Yielded cleanly due to `nanostore` disk pressure, high-water, paused ingest, or HTTP 429/503.
    YieldedBackpressure { reason: String, backoff_ms: u64 },
    /// Drained one newest-first slice inside an analyst's requested priority window.
    DrainedPrioritySlice {
        slice_start: DateTime<Utc>,
        slice_end: DateTime<Utc>,
        rows_migrated: i64,
        bytes_migrated: i64,
        priority_completed: bool,
    },
    /// Drained one newest-first slice along the main historical watermark.
    DrainedMainSlice {
        slice_start: DateTime<Utc>,
        slice_end: DateTime<Utc>,
        rows_migrated: i64,
        bytes_migrated: i64,
        new_min_ts_migrated: DateTime<Utc>,
    },
    /// Main watermark reached `retention_floor_ts` (or ClickHouse oldest row) and daily parity gate ran.
    Completed {
        decommission_verified: bool,
        decommission_reclaim_bytes: i64,
        parity_days: usize,
        parity_mismatches: usize,
    },
}

/// Insert `[start, end)` into a sorted, non-overlapping, coalesced list of completed
/// half-open time intervals so already-drained priority windows are skipped later.
pub(crate) fn insert_completed_interval(
    intervals: &mut Vec<(DateTime<Utc>, DateTime<Utc>)>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) {
    if start >= end {
        return;
    }
    intervals.push((start, end));
    intervals.sort_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(DateTime<Utc>, DateTime<Utc>)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    *intervals = merged;
}

/// Move `cursor` backward past any completed `[s, e)` interval covering `cursor` (`s < cursor <= e`),
/// stopping no earlier than `floor`.
pub(crate) fn advance_past_completed_intervals(
    intervals: &[(DateTime<Utc>, DateTime<Utc>)],
    mut cursor: DateTime<Utc>,
    floor: DateTime<Utc>,
) -> DateTime<Utc> {
    loop {
        let mut moved = false;
        for &(s, e) in intervals {
            if s < cursor && cursor <= e {
                let next = s.max(floor);
                if next < cursor {
                    cursor = next;
                    moved = true;
                }
            }
        }
        if !moved || cursor <= floor {
            break;
        }
    }
    cursor
}

/// Clamp `slice_start` upward if a completed `[s, e)` interval sits strictly below `slice_end`
/// and overlaps `[slice_start, slice_end)`, so only uncovered time is queried from ClickHouse.
pub(crate) fn clamp_slice_start_for_completed_intervals(
    intervals: &[(DateTime<Utc>, DateTime<Utc>)],
    slice_start: DateTime<Utc>,
    slice_end: DateTime<Utc>,
) -> DateTime<Utc> {
    let mut clamped = slice_start;
    for &(_s, e) in intervals {
        if e > clamped && e < slice_end {
            clamped = e;
        }
    }
    clamped
}

/// Default sample IDs retained per migration drainer for dead-letter auditability.
const DEFAULT_MAX_DEAD_LETTER_SAMPLES: usize = 50;

/// Configurable dead-letter tolerance for malformed / rejected legacy rows during historical
/// backfill (`A7.5`).
///
/// By default (`dead_letter_bad_rows = false`, `max_bad_rows_per_slice = 0`), any malformed row
/// or partial `nanostore` batch rejection fails the slice immediately (preserving strict zero-loss
/// behavior). When enabled via `NANO_MIGRATION_DEAD_LETTER_BAD_ROWS=true` or
/// `NANO_MIGRATION_MAX_BAD_ROWS_PER_SLICE=<N>` (or [`BackgroundSyncDrainer::with_bad_row_policy`]),
/// isolated bad rows are quarantined with counts & sample IDs instead of halting a 100M-row
/// migration, while still failing the slice if the bad-row count or bad-row ratio exceeds bounds.
#[derive(Debug, Clone, PartialEq)]
pub struct BadRowPolicy {
    pub dead_letter_bad_rows: bool,
    pub max_bad_rows_per_slice: usize,
    /// Maximum tolerated fraction of bad rows in a slice (`0.0..=1.0`, e.g. `0.05` = 5%).
    /// Values `>= 1.0` disable the ratio gate and enforce only `max_bad_rows_per_slice`.
    pub max_bad_row_ratio: f64,
    pub max_sample_ids: usize,
}

impl Default for BadRowPolicy {
    fn default() -> Self {
        Self {
            dead_letter_bad_rows: false,
            max_bad_rows_per_slice: 0,
            max_bad_row_ratio: 0.0,
            max_sample_ids: DEFAULT_MAX_DEAD_LETTER_SAMPLES,
        }
    }
}

impl BadRowPolicy {
    /// Construct an explicit dead-letter tolerant policy for isolating rare malformed legacy rows.
    pub fn tolerant(max_bad_rows_per_slice: usize, max_bad_row_ratio: f64) -> Self {
        Self {
            dead_letter_bad_rows: true,
            max_bad_rows_per_slice: max_bad_rows_per_slice.max(1),
            max_bad_row_ratio: max_bad_row_ratio.clamp(0.0, 1.0),
            max_sample_ids: DEFAULT_MAX_DEAD_LETTER_SAMPLES,
        }
    }

    /// Parse dead-letter policy from environment variables:
    /// - `NANO_MIGRATION_DEAD_LETTER_BAD_ROWS` (`true`/`1`/`yes`/`on`)
    /// - `NANO_MIGRATION_MAX_BAD_ROWS_PER_SLICE` (default `100` when enabled)
    /// - `NANO_MIGRATION_MAX_BAD_ROW_RATIO` (`0.0..=1.0`, default `0.05` when enabled)
    pub fn from_env() -> Self {
        let flag_raw = std::env::var("NANO_MIGRATION_DEAD_LETTER_BAD_ROWS").ok();
        let explicit_flag = flag_raw.as_deref().map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let max_per_slice = std::env::var("NANO_MIGRATION_MAX_BAD_ROWS_PER_SLICE")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let ratio_env = std::env::var("NANO_MIGRATION_MAX_BAD_ROW_RATIO")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(0.0, 1.0));

        let enabled = match explicit_flag {
            Some(flag) => flag,
            None => max_per_slice > 0,
        };
        if !enabled {
            return Self::default();
        }
        Self {
            dead_letter_bad_rows: true,
            max_bad_rows_per_slice: if max_per_slice > 0 { max_per_slice } else { 100 },
            max_bad_row_ratio: ratio_env.unwrap_or(0.05),
            max_sample_ids: DEFAULT_MAX_DEAD_LETTER_SAMPLES,
        }
    }
}

/// Sample audit record for a malformed or rejected legacy row quarantined to dead-letter tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetterSample {
    pub tenant_id: String,
    pub source_table: String,
    pub row_id: String,
    pub timestamp: String,
    pub reason: String,
}

/// Accumulated dead-letter counts and sample IDs across committed slices of a drainer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeadLetterStats {
    pub total_bad_rows: u64,
    pub by_day: BTreeMap<NaiveDate, i64>,
    pub samples: Vec<DeadLetterSample>,
}

struct SliceReplayStats {
    rows_migrated: i64,
    bytes_migrated: i64,
    daily_counts: BTreeMap<NaiveDate, i64>,
    dead_letter_rows: usize,
    dead_letter_by_day: BTreeMap<NaiveDate, i64>,
    dead_letter_samples: Vec<DeadLetterSample>,
}

struct BatchFlushOutcome {
    accepted: i64,
    bytes_sent: i64,
    daily_counts: BTreeMap<NaiveDate, i64>,
    rejected: usize,
    rejected_by_day: BTreeMap<NaiveDate, i64>,
    sample_reason: Option<String>,
}

enum WindowDrainResult {
    Drained(SliceReplayStats),
    Stopped,
}

enum BatchFlushResult {
    Flushed(BatchFlushOutcome),
    Stopped,
}

struct ParityDaySummary {
    day: NaiveDate,
    ch_rows: i64,
    ns_rows: i64,
    dead_letter_rows: i64,
    expected_ns_rows: i64,
    verified: bool,
}

struct ParityEvaluation {
    days: Vec<ParityDaySummary>,
    parity_mismatches: usize,
    has_lagging_day: bool,
    has_excess_day: bool,
}

fn evaluate_daily_parity(
    ch_map: &BTreeMap<NaiveDate, i64>,
    ns_daily: Vec<(NaiveDate, i64)>,
    dl_by_day: &BTreeMap<NaiveDate, i64>,
    dead_letter_enabled: bool,
) -> ParityEvaluation {
    let mut ns_map: BTreeMap<NaiveDate, i64> = BTreeMap::new();
    for (day, cnt) in ns_daily {
        ns_map.insert(day, cnt);
    }

    let mut all_days: BTreeSet<NaiveDate> = BTreeSet::new();
    all_days.extend(ch_map.keys().copied());
    all_days.extend(ns_map.keys().copied());

    let mut days = Vec::with_capacity(all_days.len());
    let mut parity_mismatches = 0usize;
    let mut has_lagging_day = false;
    let mut has_excess_day = false;

    for day in all_days {
        let ch_rows = *ch_map.get(&day).unwrap_or(&0);
        let ns_rows = *ns_map.get(&day).unwrap_or(&0);
        let dead_letter_rows = if dead_letter_enabled {
            *dl_by_day.get(&day).unwrap_or(&0)
        } else {
            0
        };
        let expected_ns_rows = ch_rows.saturating_sub(dead_letter_rows);
        // Exact parity (A7.2): nanostore distinct replay rows for this source table must
        // equal ClickHouse rows (minus explicitly dead-lettered rows when configured).
        // Excess or missing rows both fail verification so unrelated traffic or duplicates
        // can never silently mask data loss.
        let verified = ns_rows == expected_ns_rows;
        if !verified {
            parity_mismatches += 1;
            if ns_rows < expected_ns_rows {
                has_lagging_day = true;
            } else if ns_rows > expected_ns_rows {
                has_excess_day = true;
            }
        }
        days.push(ParityDaySummary {
            day,
            ch_rows,
            ns_rows,
            dead_letter_rows,
            expected_ns_rows,
            verified,
        });
    }

    ParityEvaluation {
        days,
        parity_mismatches,
        has_lagging_day,
        has_excess_day,
    }
}

/// Zero-downtime, newest-first ClickHouse -> `nanostore` historical sync drainer.
pub struct BackgroundSyncDrainer {
    store: Arc<dyn StorageMigrationStore>,
    source: Arc<dyn ClickHouseExportSource>,
    sink: Arc<dyn NanostoreReplaySink>,
    config: DrainerConfig,
    bad_row_policy: BadRowPolicy,
    lock_provider: Option<Arc<dyn DrainerLockProvider>>,
    limiter: DualRateLimiter,
    consecutive_backpressure: AtomicU32,
    /// Coalesced half-open `[start, end)` windows already drained via analyst priority jumps,
    /// skipped when the main newest-first cursor reaches them so rows are never double-counted.
    completed_priority_intervals: Mutex<Vec<(DateTime<Utc>, DateTime<Utc>)>>,
    /// Per `(tenant_id, source_table)` committed dead-letter counters & sample IDs.
    dead_letter_by_job: Mutex<HashMap<(String, String), DeadLetterStats>>,
}

impl BackgroundSyncDrainer {
    pub fn new(
        store: Arc<dyn StorageMigrationStore>,
        source: Arc<dyn ClickHouseExportSource>,
        sink: Arc<dyn NanostoreReplaySink>,
        config: DrainerConfig,
    ) -> Self {
        Self {
            store,
            source,
            sink,
            config,
            bad_row_policy: BadRowPolicy::from_env(),
            lock_provider: None,
            limiter: DualRateLimiter::new(super::DEFAULT_MAX_EPS, super::DEFAULT_MAX_MB_PER_SEC),
            consecutive_backpressure: AtomicU32::new(0),
            completed_priority_intervals: Mutex::new(Vec::new()),
            dead_letter_by_job: Mutex::new(HashMap::new()),
        }
    }

    /// Configure an explicit [`BadRowPolicy`] for dead-letter tolerance on malformed rows.
    pub fn with_bad_row_policy(mut self, policy: BadRowPolicy) -> Self {
        self.bad_row_policy = policy;
        self
    }

    /// Attach a PostgreSQL pool so [`Self::run_until_stopped`] acquires a session-scoped
    /// advisory lock (`pg_try_advisory_lock`) preventing split-brain dual drainers across
    /// `nanosiem-api` and `nanosiem-jobs`.
    pub fn with_advisory_lock_pool(mut self, pool: sqlx::PgPool) -> Self {
        self.lock_provider = Some(Arc::new(PgDrainerLockProvider::new(pool)));
        self
    }

    /// Attach a custom [`DrainerLockProvider`] (for deterministic cross-process lock unit tests).
    pub fn with_lock_provider(mut self, provider: Arc<dyn DrainerLockProvider>) -> Self {
        self.lock_provider = Some(provider);
        self
    }

    async fn is_job_still_running(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<bool, StorageMigrationError> {
        Ok(self
            .store
            .get_job(tenant_id, source_table)
            .await?
            .is_some_and(|job| job.status == MigrationStatus::Running))
    }

    /// Re-read job status inside an active slice/batch, turning transient database errors into
    /// bounded backpressure yields instead of permanently marking a multi-day backfill `Failed`.
    async fn check_job_running_or_yield(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<bool, StorageMigrationError> {
        match self.is_job_still_running(tenant_id, source_table).await {
            Ok(running) => Ok(running),
            Err(err) => {
                tracing::warn!(
                    tenant_id,
                    source_table,
                    error = %err,
                    "Transient database error verifying storage migration job status; yielding with backoff"
                );
                Err(StorageMigrationError::Backpressure {
                    status: 503,
                    retry_after_secs: Some(2),
                    detail: format!("transient storage migration status-check error: {err}"),
                })
            }
        }
    }

    /// Snapshot accumulated dead-letter counts and sample IDs for `(tenant_id, source_table)`.
    pub async fn dead_letter_stats(&self, tenant_id: &str, source_table: &str) -> DeadLetterStats {
        let map = self.dead_letter_by_job.lock().await;
        map.get(&(tenant_id.to_string(), source_table.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    async fn commit_slice_dead_letters(
        &self,
        tenant_id: &str,
        source_table: &str,
        dead_letter_rows: usize,
        dead_letter_by_day: BTreeMap<NaiveDate, i64>,
        dead_letter_samples: Vec<DeadLetterSample>,
    ) {
        if dead_letter_rows == 0 {
            return;
        }
        let mut map = self.dead_letter_by_job.lock().await;
        let entry = map
            .entry((tenant_id.to_string(), source_table.to_string()))
            .or_default();
        entry.total_bad_rows = entry.total_bad_rows.saturating_add(dead_letter_rows as u64);
        for (day, cnt) in dead_letter_by_day {
            if cnt > 0 {
                *entry.by_day.entry(day).or_insert(0) += cnt;
            }
        }
        let cap = self.bad_row_policy.max_sample_ids;
        for sample in dead_letter_samples {
            if entry.samples.len() >= cap {
                break;
            }
            entry.samples.push(sample);
        }
    }

    async fn record_completed_interval(&self, start: DateTime<Utc>, end: DateTime<Utc>) {
        let mut intervals = self.completed_priority_intervals.lock().await;
        insert_completed_interval(&mut intervals, start, end);
    }

    async fn snapshot_completed_intervals(&self) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
        self.completed_priority_intervals.lock().await.clone()
    }

    /// Compute the next bounded exponential backoff in milliseconds.
    fn next_backoff_ms(&self, retry_after_secs: Option<u64>) -> u64 {
        let streak = self.consecutive_backpressure.fetch_add(1, Ordering::Relaxed);
        let shift = streak.min(10);
        let exp = self
            .config
            .initial_backoff_ms
            .saturating_mul(1u64 << shift);
        let hinted = retry_after_secs.map(|s| s.saturating_mul(1_000)).unwrap_or(0);
        exp.max(hinted).min(self.config.max_backoff_ms.max(1))
    }

    fn reset_backoff(&self) {
        self.consecutive_backpressure.store(0, Ordering::Relaxed);
    }

    async fn yield_backpressure(
        &self,
        reason: String,
        retry_after_secs: Option<u64>,
    ) -> SliceOutcome {
        let backoff_ms = self.next_backoff_ms(retry_after_secs);
        tracing::warn!(
            backoff_ms,
            reason = %reason,
            "Storage migration drainer yielding to nanostore backpressure"
        );
        if self.config.sleep_on_backoff {
            tokio::time::sleep(StdDuration::from_millis(backoff_ms)).await;
        }
        SliceOutcome::YieldedBackpressure { reason, backoff_ms }
    }

    /// Execute one checkpointed newest-first slice (priority jump first, then main cursor,
    /// then per-day parity decommission gate).
    pub async fn drain_one_slice(
        &self,
        tenant_id: &str,
        source_table: &str,
    ) -> Result<SliceOutcome, StorageMigrationError> {
        let Some(job) = self.store.get_job(tenant_id, source_table).await? else {
            return Ok(SliceOutcome::NoActiveJob);
        };
        if job.status != MigrationStatus::Running {
            return Ok(SliceOutcome::NoActiveJob);
        }

        // Apply any live throttle updates from PostgreSQL
        self.limiter
            .reconfigure(job.max_eps, job.max_mb_per_sec)
            .await;

        // 1. Priority-range jump takes precedence over main cursor (still newest-first inside range)
        if let (Some(prio_from), Some(prio_to)) = (job.priority_from_ts, job.priority_to_ts) {
            let completed = self.snapshot_completed_intervals().await;
            let effective_prio_to = advance_past_completed_intervals(&completed, prio_to, prio_from);
            if effective_prio_to <= prio_from {
                self.store.clear_priority_range(job.id).await?;
            } else {
                let slice_end = effective_prio_to;
                let naive_start = (slice_end - self.config.slice_window).max(prio_from);
                let slice_start =
                    clamp_slice_start_for_completed_intervals(&completed, naive_start, slice_end);

                let slice_stats = match self
                    .stream_and_replay_window(
                        tenant_id,
                        &job.source_table,
                        slice_start,
                        slice_end,
                    )
                    .await
                {
                    Ok(WindowDrainResult::Drained(stats)) => stats,
                    Ok(WindowDrainResult::Stopped) => {
                        tracing::info!(
                            tenant_id,
                            source_table = %job.source_table,
                            %slice_start,
                            %slice_end,
                            "Storage migration job stopped mid-priority-slice; exiting without advancing cursor"
                        );
                        return Ok(SliceOutcome::NoActiveJob);
                    }
                    Err(StorageMigrationError::Backpressure {
                        retry_after_secs,
                        detail,
                        ..
                    }) => {
                        return Ok(self.yield_backpressure(detail, retry_after_secs).await);
                    }
                    Err(err) => {
                        let _ = self
                            .store
                            .set_status_if_running(
                                job.id,
                                MigrationStatus::Failed,
                                Some(&err.to_string()),
                            )
                            .await;
                        return Err(err);
                    }
                };
                let SliceReplayStats {
                    rows_migrated,
                    bytes_migrated,
                    daily_counts,
                    dead_letter_rows,
                    dead_letter_by_day,
                    dead_letter_samples,
                } = slice_stats;

                self.commit_slice_dead_letters(
                    tenant_id,
                    &job.source_table,
                    dead_letter_rows,
                    dead_letter_by_day,
                    dead_letter_samples,
                )
                .await;
                self.record_completed_interval(slice_start, slice_end).await;
                let updated_completed = self.snapshot_completed_intervals().await;
                let next_prio_to =
                    advance_past_completed_intervals(&updated_completed, slice_start, prio_from);
                let priority_completed = next_prio_to <= prio_from;
                // Only advance contiguous main watermark if this priority slice touches/extends it
                let contiguous_min =
                    if slice_end >= job.min_ts_migrated && slice_start < job.min_ts_migrated {
                        Some(advance_past_completed_intervals(
                            &updated_completed,
                            slice_start,
                            job.retention_floor_ts,
                        ))
                    } else {
                        None
                    };

                if !daily_counts.is_empty() {
                    let deltas: Vec<(NaiveDate, i64)> = daily_counts.into_iter().collect();
                    self.store.add_daily_nanostore_rows(job.id, &deltas).await?;
                }

                self.store
                    .record_slice_progress(
                        job.id,
                        SliceProgressUpdate {
                            new_min_ts_migrated: contiguous_min,
                            clear_priority: priority_completed,
                            update_priority_to_ts: if priority_completed {
                                None
                            } else {
                                Some(next_prio_to)
                            },
                            rows_delta: rows_migrated,
                            bytes_delta: bytes_migrated,
                        },
                    )
                    .await?;
                self.reset_backoff();

                return Ok(SliceOutcome::DrainedPrioritySlice {
                    slice_start,
                    slice_end,
                    rows_migrated,
                    bytes_migrated,
                    priority_completed,
                });
            }
        }

        // Skip any already-drained completed priority intervals abutting `job.min_ts_migrated`
        // so rows migrated during priority jumps are never re-queried or double-counted.
        let completed_intervals = self.snapshot_completed_intervals().await;
        let effective_cursor = advance_past_completed_intervals(
            &completed_intervals,
            job.min_ts_migrated,
            job.retention_floor_ts,
        );
        let mut active_job = job;
        if effective_cursor < active_job.min_ts_migrated {
            active_job = self
                .store
                .record_slice_progress(
                    active_job.id,
                    SliceProgressUpdate {
                        new_min_ts_migrated: Some(effective_cursor),
                        clear_priority: false,
                        update_priority_to_ts: None,
                        rows_delta: 0,
                        bytes_delta: 0,
                    },
                )
                .await?;
        }

        // 2. Check completion & run Decommission Gate when main cursor reached retention floor
        //    or ClickHouse's oldest stored row.
        let oldest_ch_ts = self
            .source
            .query_oldest_timestamp(&self.config.database, &active_job.source_table)
            .await?;

        let reached_floor = active_job.min_ts_migrated <= active_job.retention_floor_ts
            || oldest_ch_ts.is_none_or(|oldest| active_job.min_ts_migrated <= oldest);

        if reached_floor {
            // Fable rc.7 H1 (fail-closed): retry transient non-backpressure decommission-gate
            // errors a bounded number of times in-place (preserving in-memory dead-letter stats),
            // and if live parity remains persistently broken/degraded, mark the job `Failed` with
            // `last_error` so the 30s leader supervisor never loops forever re-scanning history.
            const DECOMMISSION_GATE_MAX_ERROR_ATTEMPTS: usize = 3;
            let mut attempt = 0usize;
            loop {
                attempt += 1;
                match self.run_decommission_gate(&active_job, oldest_ch_ts).await {
                    Ok(outcome) => return Ok(outcome),
                    Err(StorageMigrationError::Backpressure {
                        retry_after_secs,
                        detail,
                        ..
                    }) => {
                        return Ok(self.yield_backpressure(detail, retry_after_secs).await);
                    }
                    Err(err) => {
                        if matches!(
                            self.is_job_still_running(&active_job.tenant_id, &active_job.source_table)
                                .await,
                            Ok(false)
                        ) {
                            return Ok(SliceOutcome::NoActiveJob);
                        }
                        if attempt < DECOMMISSION_GATE_MAX_ERROR_ATTEMPTS {
                            tracing::warn!(
                                tenant_id = %active_job.tenant_id,
                                source_table = %active_job.source_table,
                                attempt,
                                max_attempts = DECOMMISSION_GATE_MAX_ERROR_ATTEMPTS,
                                error = %err,
                                "Decommission parity gate failed transiently; retrying in-place"
                            );
                            if self.config.sleep_on_backoff {
                                tokio::time::sleep(StdDuration::from_secs(2)).await;
                            }
                            continue;
                        }
                        let msg = format!(
                            "decommission parity verification failed after {DECOMMISSION_GATE_MAX_ERROR_ATTEMPTS} attempts: {err}"
                        );
                        tracing::error!(
                            tenant_id = %active_job.tenant_id,
                            source_table = %active_job.source_table,
                            error = %msg,
                            "Marking storage migration job failed after persistent decommission parity errors"
                        );
                        let _ = self
                            .store
                            .set_status_if_running(
                                active_job.id,
                                MigrationStatus::Failed,
                                Some(&msg),
                            )
                            .await;
                        return Err(err);
                    }
                }
            }
        }

        // 3. Drain next newest-first uncovered main slice:
        //    [clamped(max(retention_floor_ts, cursor - window)), cursor)
        let slice_end = active_job.min_ts_migrated;
        let naive_start = (slice_end - self.config.slice_window).max(active_job.retention_floor_ts);
        let slice_start = clamp_slice_start_for_completed_intervals(
            &completed_intervals,
            naive_start,
            slice_end,
        );

        let slice_stats = match self
            .stream_and_replay_window(tenant_id, &active_job.source_table, slice_start, slice_end)
            .await
        {
            Ok(WindowDrainResult::Drained(stats)) => stats,
            Ok(WindowDrainResult::Stopped) => {
                tracing::info!(
                    tenant_id,
                    source_table = %active_job.source_table,
                    %slice_start,
                    %slice_end,
                    "Storage migration job stopped mid-slice; exiting without advancing cursor"
                );
                return Ok(SliceOutcome::NoActiveJob);
            }
            Err(StorageMigrationError::Backpressure {
                retry_after_secs,
                detail,
                ..
            }) => {
                return Ok(self.yield_backpressure(detail, retry_after_secs).await);
            }
            Err(err) => {
                let _ = self
                    .store
                    .set_status_if_running(
                        active_job.id,
                        MigrationStatus::Failed,
                        Some(&err.to_string()),
                    )
                    .await;
                return Err(err);
            }
        };
        let SliceReplayStats {
            rows_migrated,
            bytes_migrated,
            daily_counts,
            dead_letter_rows,
            dead_letter_by_day,
            dead_letter_samples,
        } = slice_stats;

        self.commit_slice_dead_letters(
            tenant_id,
            &active_job.source_table,
            dead_letter_rows,
            dead_letter_by_day,
            dead_letter_samples,
        )
        .await;

        if !daily_counts.is_empty() {
            let deltas: Vec<(NaiveDate, i64)> = daily_counts.into_iter().collect();
            self.store
                .add_daily_nanostore_rows(active_job.id, &deltas)
                .await?;
        }

        let new_min_ts = advance_past_completed_intervals(
            &completed_intervals,
            slice_start,
            active_job.retention_floor_ts,
        );
        let updated = self
            .store
            .record_slice_progress(
                active_job.id,
                SliceProgressUpdate {
                    new_min_ts_migrated: Some(new_min_ts),
                    clear_priority: false,
                    update_priority_to_ts: None,
                    rows_delta: rows_migrated,
                    bytes_delta: bytes_migrated,
                },
            )
            .await?;
        self.reset_backoff();

        Ok(SliceOutcome::DrainedMainSlice {
            slice_start,
            slice_end,
            rows_migrated,
            bytes_migrated,
            new_min_ts_migrated: updated.min_ts_migrated,
        })
    }

    /// Fetch, transform, rate-limit, and replay all rows in `[slice_start, slice_end)`
    /// with a pre-batch `/health` disk-pressure check and PG status check on every chunk/batch.
    async fn stream_and_replay_window(
        &self,
        tenant_id: &str,
        source_table: &str,
        slice_start: DateTime<Utc>,
        slice_end: DateTime<Utc>,
    ) -> Result<WindowDrainResult, StorageMigrationError> {
        if !self
            .check_job_running_or_yield(tenant_id, source_table)
            .await?
        {
            return Ok(WindowDrainResult::Stopped);
        }
        // Poll nanostore `/health` before even querying ClickHouse for this slice
        self.ensure_nanostore_ready().await?;

        let mut cursor_ts: Option<String> = None;
        let mut cursor_id: Option<String> = None;
        let mut total_rows: i64 = 0;
        let mut total_bytes: i64 = 0;
        let mut slice_seen_rows: usize = 0;
        let mut unmapped_truncated_rows: usize = 0;
        let mut daily_counts: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        let mut dead_letter_rows: usize = 0;
        let mut dead_letter_by_day: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        let mut dead_letter_samples: Vec<DeadLetterSample> = Vec::new();
        let batch_size = self.config.batch_size.max(1);
        let chunk_limit = self.config.chunk_limit.max(1);
        let fallback_day = slice_start.date_naive();

        loop {
            if !self
                .check_job_running_or_yield(tenant_id, source_table)
                .await?
            {
                return Ok(WindowDrainResult::Stopped);
            }
            let rows = self
                .source
                .fetch_slice(SliceQuery {
                    database: self.config.database.clone(),
                    table: source_table.to_string(),
                    start_ts: slice_start,
                    end_ts: slice_end,
                    limit: chunk_limit,
                    cursor_ts: cursor_ts.clone(),
                    cursor_id: cursor_id.clone(),
                })
                .await?;

            if rows.is_empty() {
                break;
            }

            let fetched_len = rows.len();
            let mut pending_events = Vec::with_capacity(batch_size.min(fetched_len));
            let mut pending_source_types = BTreeSet::new();
            let mut pending_row_ids: Vec<String> = Vec::with_capacity(batch_size.min(fetched_len));

            for row in &rows {
                slice_seen_rows = slice_seen_rows.saturating_add(1);
                let raw_ts = value_as_non_empty_string(row.get("timestamp")).unwrap_or_default();
                let raw_id = value_as_non_empty_string(row.get("id")).unwrap_or_default();
                cursor_ts = Some(raw_ts.clone());
                cursor_id = Some(raw_id.clone());

                match transform_clickhouse_row(
                    row,
                    &self.config.database,
                    source_table,
                    &self.config.source_type_map,
                ) {
                    Ok((event, mapped_st)) => {
                        if event
                            .get("unmapped")
                            .and_then(|u| u.get("_nano_unmapped_truncated"))
                            .and_then(Value::as_bool)
                            == Some(true)
                        {
                            unmapped_truncated_rows = unmapped_truncated_rows.saturating_add(1);
                        }
                        pending_events.push(event);
                        pending_source_types.insert(mapped_st);
                        pending_row_ids.push(raw_id);
                    }
                    Err(err) => {
                        if !self.bad_row_policy.dead_letter_bad_rows {
                            return Err(err);
                        }
                        dead_letter_rows = dead_letter_rows.saturating_add(1);
                        let row_day = parse_timestamp_to_iso_and_ms(row.get("timestamp"))
                            .ok()
                            .and_then(|(_, ms)| Utc.timestamp_millis_opt(ms).single())
                            .map(|dt| dt.date_naive())
                            .unwrap_or(fallback_day);
                        *dead_letter_by_day.entry(row_day).or_insert(0) += 1;
                        if dead_letter_samples.len() < self.bad_row_policy.max_sample_ids {
                            dead_letter_samples.push(DeadLetterSample {
                                tenant_id: tenant_id.to_string(),
                                source_table: source_table.to_string(),
                                row_id: raw_id.clone(),
                                timestamp: raw_ts.clone(),
                                reason: format!("transform_error: {err}"),
                            });
                        }
                        tracing::warn!(
                            tenant_id,
                            source_table,
                            row_id = %raw_id,
                            dead_letter_rows,
                            max_bad_rows_per_slice = self.bad_row_policy.max_bad_rows_per_slice,
                            error = %err,
                            "Quarantined malformed legacy row to migration dead-letter tracker"
                        );
                        if dead_letter_rows > self.bad_row_policy.max_bad_rows_per_slice {
                            let sample_ids: Vec<&str> = dead_letter_samples
                                .iter()
                                .take(5)
                                .map(|s| s.row_id.as_str())
                                .collect();
                            return Err(StorageMigrationError::ClickHouse(format!(
                                "dead-letter bad-row limit exceeded in slice ({dead_letter_rows} > max_bad_rows_per_slice={}; sample_ids={sample_ids:?}; last_error={err})",
                                self.bad_row_policy.max_bad_rows_per_slice
                            )));
                        }
                        continue;
                    }
                }

                if pending_events.len() >= batch_size {
                    let batch_ids = std::mem::take(&mut pending_row_ids);
                    let outcome = match self
                        .flush_replay_batch(
                            tenant_id,
                            source_table,
                            std::mem::take(&mut pending_events),
                            std::mem::take(&mut pending_source_types),
                        )
                        .await?
                    {
                        BatchFlushResult::Flushed(outcome) => outcome,
                        BatchFlushResult::Stopped => return Ok(WindowDrainResult::Stopped),
                    };
                    total_rows += outcome.accepted;
                    total_bytes += outcome.bytes_sent;
                    for (day, cnt) in outcome.daily_counts {
                        *daily_counts.entry(day).or_insert(0) += cnt;
                    }
                    if outcome.rejected > 0 {
                        dead_letter_rows = dead_letter_rows.saturating_add(outcome.rejected);
                        for (day, cnt) in outcome.rejected_by_day {
                            *dead_letter_by_day.entry(day).or_insert(0) += cnt;
                        }
                        let reason = outcome
                            .sample_reason
                            .unwrap_or_else(|| "nanostore_partial_rejection".to_string());
                        if dead_letter_samples.len() < self.bad_row_policy.max_sample_ids {
                            let id_range = match (batch_ids.first(), batch_ids.last()) {
                                (Some(a), Some(b)) if a != b => format!("{a}..{b}"),
                                (Some(a), _) => a.clone(),
                                _ => String::new(),
                            };
                            dead_letter_samples.push(DeadLetterSample {
                                tenant_id: tenant_id.to_string(),
                                source_table: source_table.to_string(),
                                row_id: id_range,
                                timestamp: slice_start.to_rfc3339_opts(SecondsFormat::Millis, true),
                                reason: reason.clone(),
                            });
                        }
                        if dead_letter_rows > self.bad_row_policy.max_bad_rows_per_slice {
                            return Err(StorageMigrationError::Nanostore(format!(
                                "dead-letter bad-row limit exceeded in slice ({dead_letter_rows} > max_bad_rows_per_slice={}; reason={reason})",
                                self.bad_row_policy.max_bad_rows_per_slice
                            )));
                        }
                    }
                }
            }

            if !pending_events.is_empty() {
                let outcome = match self
                    .flush_replay_batch(tenant_id, source_table, pending_events, pending_source_types)
                    .await?
                {
                    BatchFlushResult::Flushed(outcome) => outcome,
                    BatchFlushResult::Stopped => return Ok(WindowDrainResult::Stopped),
                };
                total_rows += outcome.accepted;
                total_bytes += outcome.bytes_sent;
                for (day, cnt) in outcome.daily_counts {
                    *daily_counts.entry(day).or_insert(0) += cnt;
                }
                if outcome.rejected > 0 {
                    dead_letter_rows = dead_letter_rows.saturating_add(outcome.rejected);
                    for (day, cnt) in outcome.rejected_by_day {
                        *dead_letter_by_day.entry(day).or_insert(0) += cnt;
                    }
                    let reason = outcome
                        .sample_reason
                        .unwrap_or_else(|| "nanostore_partial_rejection".to_string());
                    if dead_letter_samples.len() < self.bad_row_policy.max_sample_ids {
                        let id_range = match (pending_row_ids.first(), pending_row_ids.last()) {
                            (Some(a), Some(b)) if a != b => format!("{a}..{b}"),
                            (Some(a), _) => a.clone(),
                            _ => String::new(),
                        };
                        dead_letter_samples.push(DeadLetterSample {
                            tenant_id: tenant_id.to_string(),
                            source_table: source_table.to_string(),
                            row_id: id_range,
                            timestamp: slice_start.to_rfc3339_opts(SecondsFormat::Millis, true),
                            reason: reason.clone(),
                        });
                    }
                    if dead_letter_rows > self.bad_row_policy.max_bad_rows_per_slice {
                        return Err(StorageMigrationError::Nanostore(format!(
                            "dead-letter bad-row limit exceeded in slice ({dead_letter_rows} > max_bad_rows_per_slice={}; reason={reason})",
                            self.bad_row_policy.max_bad_rows_per_slice
                        )));
                    }
                }
            }

            if fetched_len < chunk_limit {
                break;
            }
        }

        // Enforce slice-wide error-rate cap once full slice row count is known (so row #1
        // being malformed in a 10k-row slice does not trip a premature ratio failure).
        if dead_letter_rows > 0
            && self.bad_row_policy.max_bad_row_ratio > 0.0
            && self.bad_row_policy.max_bad_row_ratio < 1.0
        {
            let ratio = dead_letter_rows as f64 / slice_seen_rows.max(1) as f64;
            if ratio > self.bad_row_policy.max_bad_row_ratio {
                let sample_ids: Vec<&str> = dead_letter_samples
                    .iter()
                    .take(5)
                    .map(|s| s.row_id.as_str())
                    .collect();
                return Err(StorageMigrationError::Nanostore(format!(
                    "dead-letter bad-row ratio exceeded in slice ({dead_letter_rows}/{slice_seen_rows} = {:.4} > max_bad_row_ratio={:.4}; sample_ids={sample_ids:?})",
                    ratio, self.bad_row_policy.max_bad_row_ratio
                )));
            }
        }

        if unmapped_truncated_rows > 0 {
            tracing::warn!(
                tenant_id,
                source_table,
                %slice_start,
                %slice_end,
                unmapped_truncated_rows,
                cap_bytes = LEGACY_UNMAPPED_MAX_BYTES,
                "Truncated oversized legacy unmapped columns above cap (replay keys preserved)"
            );
        }

        if dead_letter_rows > 0 {
            let sample_ids: Vec<&str> = dead_letter_samples
                .iter()
                .take(5)
                .map(|s| s.row_id.as_str())
                .collect();
            tracing::warn!(
                tenant_id,
                source_table,
                %slice_start,
                %slice_end,
                dead_letter_rows,
                slice_seen_rows,
                ?sample_ids,
                "Completed migration slice with quarantined dead-letter rows within configured tolerance"
            );
        }

        Ok(WindowDrainResult::Drained(SliceReplayStats {
            rows_migrated: total_rows,
            bytes_migrated: total_bytes,
            daily_counts,
            dead_letter_rows,
            dead_letter_by_day,
            dead_letter_samples,
        }))
    }

    async fn ensure_nanostore_ready(&self) -> Result<(), StorageMigrationError> {
        let health = self.sink.check_health().await?;
        if health.should_yield() {
            return Err(StorageMigrationError::Backpressure {
                status: if health.status_code == 200 {
                    503
                } else {
                    health.status_code
                },
                retry_after_secs: None,
                detail: health.yield_reason(),
            });
        }
        Ok(())
    }

    async fn flush_replay_batch(
        &self,
        tenant_id: &str,
        source_table: &str,
        events: Vec<Value>,
        source_types: BTreeSet<String>,
    ) -> Result<BatchFlushResult, StorageMigrationError> {
        if events.is_empty() {
            return Ok(BatchFlushResult::Flushed(BatchFlushOutcome {
                accepted: 0,
                bytes_sent: 0,
                daily_counts: BTreeMap::new(),
                rejected: 0,
                rejected_by_day: BTreeMap::new(),
                sample_reason: None,
            }));
        }

        // Re-read authoritative job status before every batch so `POST /pause` on
        // `nanosiem-api` stops a drainer running on `nanosiem-jobs` immediately.
        if !self
            .check_job_running_or_yield(tenant_id, source_table)
            .await?
        {
            return Ok(BatchFlushResult::Stopped);
        }

        // Poll `/health` before EVERY batch so disk pressure pauses backfill immediately
        self.ensure_nanostore_ready().await?;

        let mut batch_days: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        for ev in &events {
            if let Some(day) = extract_event_utc_day(ev) {
                *batch_days.entry(day).or_insert(0) += 1;
            }
        }

        let source_type_hint = if source_types.len() == 1 {
            source_types.into_iter().next()
        } else {
            None
        };
        let batch = ReplayBatch::from_events(tenant_id.to_string(), events, source_type_hint)?;
        let event_count = batch.events.len();
        let byte_count = batch.ndjson_bytes.len();

        // Enforce EPS + MB/s dual token bucket before transmitting
        let throttle_delay = self.limiter.acquire(event_count, byte_count).await;
        if !throttle_delay.is_zero()
            && !self
                .check_job_running_or_yield(tenant_id, source_table)
                .await?
        {
            return Ok(BatchFlushResult::Stopped);
        }

        let res = self.sink.ingest_replay_batch(batch).await?;
        let rejected_total = res
            .oversize_rejected_events
            .saturating_add(res.malformed_events)
            .saturating_add(res.unknown_quarantined);
        if rejected_total > 0 {
            let detail = format!(
                "accepted={}, oversize_rejected_events={}, malformed_events={}, unknown_quarantined={}",
                res.accepted,
                res.oversize_rejected_events,
                res.malformed_events,
                res.unknown_quarantined
            );
            if !self.bad_row_policy.dead_letter_bad_rows {
                return Err(StorageMigrationError::Nanostore(format!(
                    "nanostore replay batch failed with {rejected_total} rejected/quarantined event(s) ({detail})"
                )));
            }
            tracing::warn!(
                tenant_id,
                rejected_total,
                accepted = res.accepted,
                oversize_rejected_events = res.oversize_rejected_events,
                malformed_events = res.malformed_events,
                unknown_quarantined = res.unknown_quarantined,
                "Quarantined partial nanostore replay rejection to dead-letter tracker"
            );
            let mut remaining_reject = rejected_total as i64;
            let mut rejected_by_day: BTreeMap<NaiveDate, i64> = BTreeMap::new();
            for (&day, cnt) in batch_days.iter_mut().rev() {
                if remaining_reject <= 0 {
                    break;
                }
                let take = (*cnt).min(remaining_reject);
                if take > 0 {
                    *cnt -= take;
                    remaining_reject -= take;
                    *rejected_by_day.entry(day).or_insert(0) += take;
                }
            }
            batch_days.retain(|_, cnt| *cnt > 0);
            return Ok(BatchFlushResult::Flushed(BatchFlushOutcome {
                accepted: res.accepted as i64,
                bytes_sent: res.bytes_sent as i64,
                daily_counts: batch_days,
                rejected: rejected_total,
                rejected_by_day,
                sample_reason: Some(format!("nanostore_partial_rejection({detail})")),
            }));
        }
        Ok(BatchFlushResult::Flushed(BatchFlushOutcome {
            accepted: res.accepted as i64,
            bytes_sent: res.bytes_sent as i64,
            daily_counts: batch_days,
            rejected: 0,
            rejected_by_day: BTreeMap::new(),
            sample_reason: None,
        }))
    }

    /// Compute per-day parity (`storage_migration_daily_parity`) and verify safe ClickHouse
    /// decommission readiness before setting `status = 'completed'` & `decommission_verified = true`.
    ///
    /// When initial `nanostore` counts lag behind ClickHouse (`ns_rows < expected_ns_rows`),
    /// polls up to [`DrainerConfig::parity_flush_wait`] (default 12s, env
    /// `NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS`) so in-memory `nano-spool` memtables have
    /// time to flush `.seg` files to `manifest.json` (`NANO_OCSF_FLUSH_SECS`), aborting early
    /// as soon as counts converge, an excess mismatch appears, or the job is paused/stopped.
    async fn run_decommission_gate(
        &self,
        job: &super::StorageMigrationJob,
        oldest_ch_ts: Option<DateTime<Utc>>,
    ) -> Result<SliceOutcome, StorageMigrationError> {
        let verify_from = oldest_ch_ts
            .map(|o| o.max(job.retention_floor_ts))
            .unwrap_or(job.retention_floor_ts)
            .min(job.cutover_ts);

        let ch_daily = self
            .source
            .query_daily_counts(
                &self.config.database,
                &job.source_table,
                verify_from,
                job.cutover_ts,
            )
            .await?;
        let ns_daily = self
            .sink
            .query_daily_counts_for_source(
                &job.tenant_id,
                &self.config.database,
                &job.source_table,
                verify_from,
                job.cutover_ts,
            )
            .await?;

        let dl_stats = self
            .dead_letter_stats(&job.tenant_id, &job.source_table)
            .await;

        let mut ch_map: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        for (day, cnt) in ch_daily {
            ch_map.insert(day, cnt);
        }
        let mut ns_map: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        for (day, cnt) in ns_daily {
            ns_map.insert(day, cnt);
        }

        let mut eval = evaluate_daily_parity(
            &ch_map,
            ns_map.iter().map(|(&d, &c)| (d, c)).collect(),
            &dl_stats.by_day,
            self.bad_row_policy.dead_letter_bad_rows,
        );

        // Wait up to `parity_flush_wait` for nanostore memtable -> segment flush convergence
        // when one or more days lag (`ns_rows < expected_ns_rows`) and no day is in excess.
        // Re-query ONLY the specific lagging UTC day(s) instead of re-scanning the entire range.
        if eval.has_lagging_day && !eval.has_excess_day && !self.config.parity_flush_wait.is_zero()
        {
            let deadline = Instant::now() + self.config.parity_flush_wait;
            let poll_interval = self
                .config
                .parity_flush_poll_interval
                .max(StdDuration::from_millis(1));
            let initial_lag_preview: Vec<String> = eval
                .days
                .iter()
                .filter(|d| d.ns_rows < d.expected_ns_rows)
                .take(5)
                .map(|d| {
                    format!(
                        "{}: ch={}, ns={}, delta={:+}",
                        d.day,
                        d.ch_rows,
                        d.ns_rows,
                        d.ns_rows - d.expected_ns_rows
                    )
                })
                .collect();
            tracing::info!(
                tenant_id = %job.tenant_id,
                source_table = %job.source_table,
                lagging_days = eval.parity_mismatches,
                ?initial_lag_preview,
                max_wait_secs = self.config.parity_flush_wait.as_secs_f64(),
                "Nanostore daily parity lags ClickHouse; polling lagging UTC day(s) for memtable flush convergence"
            );
            let mut attempt = 0u32;
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(remaining.min(poll_interval)).await;
                match self
                    .is_job_still_running(&job.tenant_id, &job.source_table)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            "Aborting parity flush-convergence wait because job is no longer running"
                        );
                        return Ok(SliceOutcome::NoActiveJob);
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            error = %err,
                            "Transient DB error checking job status during parity flush wait; continuing poll"
                        );
                    }
                }
                attempt += 1;
                let lagging_days: Vec<NaiveDate> = eval
                    .days
                    .iter()
                    .filter(|d| d.ns_rows < d.expected_ns_rows)
                    .map(|d| d.day)
                    .collect();
                let mut refreshed_any = false;
                for lag_day in lagging_days {
                    let Some((day_lo, day_hi)) =
                        clamped_utc_day_window(lag_day, verify_from, job.cutover_ts)
                    else {
                        continue;
                    };
                    match self
                        .sink
                        .query_daily_counts_for_source(
                            &job.tenant_id,
                            &self.config.database,
                            &job.source_table,
                            day_lo,
                            day_hi,
                        )
                        .await
                    {
                        Ok(day_counts) => {
                            let fresh_cnt = day_counts
                                .into_iter()
                                .find(|(d, _)| *d == lag_day)
                                .map(|(_, c)| c)
                                .unwrap_or(0);
                            if fresh_cnt > 0 {
                                ns_map.insert(lag_day, fresh_cnt);
                            } else {
                                ns_map.remove(&lag_day);
                            }
                            refreshed_any = true;
                        }
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %job.tenant_id,
                                source_table = %job.source_table,
                                day = %lag_day,
                                attempt,
                                error = %err,
                                "Transient error polling nanostore daily parity during flush wait"
                            );
                        }
                    }
                }
                if refreshed_any {
                    eval = evaluate_daily_parity(
                        &ch_map,
                        ns_map.iter().map(|(&d, &c)| (d, c)).collect(),
                        &dl_stats.by_day,
                        self.bad_row_policy.dead_letter_bad_rows,
                    );
                    if eval.parity_mismatches == 0 {
                        tracing::info!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            attempt,
                            "Nanostore daily parity converged after memtable flush"
                        );
                        break;
                    }
                    if eval.has_excess_day {
                        break;
                    }
                }
            }
        }

        // ClickHouse MergeTree tables do not enforce PRIMARY KEY uniqueness on `id`, so retries
        // during historical ClickHouse ingest can leave duplicate `id` rows on a UTC day. Because
        // `nano/spool` verifies `dc(unmapped._nano_dedup_key)` (exact distinct source IDs), if a
        // UTC day still lags after memtable flush convergence we probe ClickHouse's exact distinct
        // ID count strictly for that lagging day. Genuine missing rows still fail closed.
        if eval.has_lagging_day && !eval.has_excess_day {
            if matches!(
                self.is_job_still_running(&job.tenant_id, &job.source_table)
                    .await,
                Ok(false)
            ) {
                return Ok(SliceOutcome::NoActiveJob);
            }
            let still_lagging: Vec<(NaiveDate, i64, i64)> = eval
                .days
                .iter()
                .filter(|d| d.ns_rows < d.expected_ns_rows)
                .map(|d| (d.day, d.ch_rows, d.ns_rows))
                .collect();
            let mut reconciled_any = false;
            for (lag_day, raw_ch_rows, ns_rows) in still_lagging {
                // Fable C2 (fail-closed): never reconcile ClickHouse duplicate IDs on a day that
                // also had dead-lettered rows, because `dl_stats.by_day` tracks raw dead-lettered
                // rows rather than distinct dedup keys and subtracting raw dead-letter counts
                // from distinct IDs could mask genuinely missing valid rows.
                let day_dead_letter_rows = if self.bad_row_policy.dead_letter_bad_rows {
                    dl_stats.by_day.get(&lag_day).copied().unwrap_or(0)
                } else {
                    0
                };
                if day_dead_letter_rows > 0 {
                    tracing::warn!(
                        tenant_id = %job.tenant_id,
                        source_table = %job.source_table,
                        day = %lag_day,
                        ch_raw_rows = raw_ch_rows,
                        dead_letter_rows = day_dead_letter_rows,
                        ns_rows,
                        "Skipping ClickHouse duplicate-ID reconciliation on UTC day with dead-lettered rows (fail-closed)"
                    );
                    continue;
                }
                let Some((day_lo, day_hi)) =
                    clamped_utc_day_window(lag_day, verify_from, job.cutover_ts)
                else {
                    continue;
                };
                match self
                    .source
                    .query_distinct_day_count(
                        &self.config.database,
                        &job.source_table,
                        day_lo,
                        day_hi,
                    )
                    .await
                {
                    // Fable H5 (fail-closed): require the probe's `raw_cnt` to match our baseline
                    // `raw_ch_rows` so ClickHouse TTL expiration between queries cannot masquerade
                    // as duplicate IDs.
                    Ok(Some((probe_raw_rows, distinct_rows)))
                        if probe_raw_rows == raw_ch_rows && distinct_rows < raw_ch_rows =>
                    {
                        tracing::info!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            day = %lag_day,
                            ch_raw_rows = raw_ch_rows,
                            ch_distinct_rows = distinct_rows,
                            ch_duplicate_id_rows = raw_ch_rows - distinct_rows,
                            ns_rows,
                            "ClickHouse source table contains duplicate row IDs on UTC day; reconciling parity against exact distinct source IDs"
                        );
                        ch_map.insert(lag_day, distinct_rows);
                        reconciled_any = true;
                    }
                    Ok(Some((probe_raw_rows, distinct_rows))) if probe_raw_rows != raw_ch_rows => {
                        tracing::warn!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            day = %lag_day,
                            expected_raw_rows = raw_ch_rows,
                            probe_raw_rows,
                            probe_distinct_rows = distinct_rows,
                            "ClickHouse raw row count changed during distinct-ID probe (possible TTL expiration); retaining baseline raw count (fail-closed)"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %job.tenant_id,
                            source_table = %job.source_table,
                            day = %lag_day,
                            error = %err,
                            "Error probing ClickHouse distinct row IDs for lagging UTC day; retaining raw row count (fail-closed)"
                        );
                    }
                }
            }
            if reconciled_any {
                eval = evaluate_daily_parity(
                    &ch_map,
                    ns_map.iter().map(|(&d, &c)| (d, c)).collect(),
                    &dl_stats.by_day,
                    self.bad_row_policy.dead_letter_bad_rows,
                );
            }
        }

        // If paused/cancelled while gating, exit cleanly instead of clobbering status with Failed.
        if eval.parity_mismatches > 0 {
            match self
                .is_job_still_running(&job.tenant_id, &job.source_table)
                .await
            {
                Ok(false) => return Ok(SliceOutcome::NoActiveJob),
                Ok(true) => {}
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %job.tenant_id,
                        source_table = %job.source_table,
                        error = %err,
                        "Transient DB error re-checking job status after parity wait; relying on conditional status guard"
                    );
                }
            }
        }

        let now = Utc::now();
        let mut mismatch_details: Vec<String> = Vec::new();
        for day_summary in &eval.days {
            if !day_summary.verified {
                let delta = day_summary.ns_rows - day_summary.expected_ns_rows;
                let detail = if day_summary.dead_letter_rows > 0 {
                    format!(
                        "{}: ch={}, ns={}, dead_letter={}, expected={}, delta={delta:+}",
                        day_summary.day,
                        day_summary.ch_rows,
                        day_summary.ns_rows,
                        day_summary.dead_letter_rows,
                        day_summary.expected_ns_rows,
                    )
                } else {
                    format!(
                        "{}: ch={}, ns={}, delta={delta:+}",
                        day_summary.day, day_summary.ch_rows, day_summary.ns_rows,
                    )
                };
                tracing::warn!(
                    tenant_id = %job.tenant_id,
                    source_table = %job.source_table,
                    day = %day_summary.day,
                    ch_rows = day_summary.ch_rows,
                    ns_rows = day_summary.ns_rows,
                    dead_letter_rows = day_summary.dead_letter_rows,
                    expected_ns_rows = day_summary.expected_ns_rows,
                    delta,
                    "Storage migration daily parity mismatch detected"
                );
                mismatch_details.push(detail);
            }
            self.store
                .upsert_daily_parity(DailyParityRecord {
                    job_id: job.id,
                    day_utc: day_summary.day,
                    clickhouse_rows: day_summary.ch_rows,
                    nanostore_rows: day_summary.ns_rows,
                    verified: day_summary.verified,
                    verified_at: if day_summary.verified { Some(now) } else { None },
                })
                .await?;
        }

        let reclaim_bytes = self
            .source
            .query_table_disk_bytes(&self.config.database, &job.source_table)
            .await
            .unwrap_or(0)
            .max(0);

        if eval.parity_mismatches == 0 {
            if dl_stats.total_bad_rows > 0 {
                let sample_ids: Vec<&str> = dl_stats
                    .samples
                    .iter()
                    .take(10)
                    .map(|s| s.row_id.as_str())
                    .collect();
                tracing::info!(
                    tenant_id = %job.tenant_id,
                    source_table = %job.source_table,
                    dead_letter_total = dl_stats.total_bad_rows,
                    ?sample_ids,
                    "Storage migration parity verified after accounting for quarantined dead-letter rows"
                );
            }
            self.store
                .mark_completed(
                    job.id,
                    DecommissionMark {
                        decommission_verified: true,
                        decommission_reclaim_bytes: reclaim_bytes,
                    },
                )
                .await?;
            Ok(SliceOutcome::Completed {
                decommission_verified: true,
                decommission_reclaim_bytes: reclaim_bytes,
                parity_days: eval.days.len(),
                parity_mismatches: 0,
            })
        } else {
            let preview = mismatch_details
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ");
            let extra = if mismatch_details.len() > 10 {
                format!(" (+{} more)", mismatch_details.len() - 10)
            } else {
                String::new()
            };
            let msg = format!(
                "daily parity verification failed for {} day(s) [{preview}{extra}]; ClickHouse decommission blocked",
                eval.parity_mismatches
            );
            // Conditionally fail ONLY if still `running`, so a concurrent `POST /pause`
            // landing during parity row upserts is never overwritten with `Failed`.
            if self
                .store
                .set_status_if_running(job.id, MigrationStatus::Failed, Some(&msg))
                .await?
                .is_none()
            {
                tracing::info!(
                    tenant_id = %job.tenant_id,
                    source_table = %job.source_table,
                    "Skipped marking migration failed because job was paused or transitioned concurrently"
                );
                return Ok(SliceOutcome::NoActiveJob);
            }
            Ok(SliceOutcome::Completed {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
                parity_days: eval.days.len(),
                parity_mismatches: eval.parity_mismatches,
            })
        }
    }

    /// Drive `drain_one_slice` continuously until the job pauses, completes, or fails.
    ///
    /// When a [`DrainerLockProvider`] (such as PostgreSQL advisory locks via
    /// [`Self::with_advisory_lock_pool`]) is attached, acquires the cross-process lock before
    /// draining and exits cleanly if another process already owns `(tenant_id, source_table)`.
    pub async fn run_until_stopped(&self, tenant_id: &str, source_table: &str) {
        let lock_guard = if let Some(ref provider) = self.lock_provider {
            match provider.try_acquire(tenant_id, source_table).await {
                Ok(Some(guard)) => Some(guard),
                Ok(None) => {
                    tracing::info!(
                        tenant_id,
                        source_table,
                        lock_key = drainer_advisory_lock_key(tenant_id, source_table),
                        "Storage migration drainer already owned by another process; skipping duplicate run"
                    );
                    return;
                }
                Err(err) => {
                    tracing::error!(
                        tenant_id,
                        source_table,
                        error = %err,
                        "Failed to acquire storage migration advisory lock; aborting drainer start"
                    );
                    return;
                }
            }
        } else {
            None
        };

        self.run_until_stopped_with_lock(tenant_id, source_table, lock_guard)
            .await;
    }

    /// Drive `drain_one_slice` while holding a pre-acquired cross-process [`DrainerLockGuard`],
    /// re-checking PostgreSQL job status and lock liveness before/after every slice, and
    /// releasing the lock cleanly on exit.
    pub async fn run_until_stopped_with_lock(
        &self,
        tenant_id: &str,
        source_table: &str,
        mut lock_guard: Option<Box<dyn DrainerLockGuard>>,
    ) {
        loop {
            if let Some(ref mut guard) = lock_guard {
                if !guard.verify_alive().await {
                    tracing::warn!(
                        tenant_id,
                        source_table,
                        "Storage migration advisory lock session lost; stopping drainer cleanly"
                    );
                    break;
                }
            }

            match self.is_job_still_running(tenant_id, source_table).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        tenant_id,
                        source_table,
                        "Storage migration job is no longer running; exiting drainer loop cleanly"
                    );
                    break;
                }
                Err(err) => {
                    tracing::error!(
                        tenant_id,
                        source_table,
                        error = %err,
                        "Failed to check storage migration job status before slice; stopping drainer"
                    );
                    break;
                }
            }

            match self.drain_one_slice(tenant_id, source_table).await {
                Ok(SliceOutcome::NoActiveJob) | Ok(SliceOutcome::Completed { .. }) => break,
                Ok(SliceOutcome::YieldedBackpressure { .. })
                | Ok(SliceOutcome::DrainedPrioritySlice { .. })
                | Ok(SliceOutcome::DrainedMainSlice { .. }) => {
                    match self.is_job_still_running(tenant_id, source_table).await {
                        Ok(true) => continue,
                        Ok(false) => {
                            tracing::info!(
                                tenant_id,
                                source_table,
                                "Storage migration job status changed after slice; exiting drainer loop cleanly"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::error!(
                                tenant_id,
                                source_table,
                                error = %err,
                                "Failed to check storage migration job status after slice; stopping drainer"
                            );
                            break;
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(
                        tenant_id,
                        source_table,
                        error = %err,
                        "Background storage migration drainer stopped on error"
                    );
                    break;
                }
            }
        }

        if let Some(guard) = lock_guard {
            guard.release().await;
        }
    }
}

#[cfg(test)]
mod drainer_unit_tests {
    use super::*;
    use crate::storage_migration::{
        InMemoryStorageMigrationStore, StartMigrationParams, StorageMigrationStore,
    };
    use std::sync::Mutex as StdMutex;

    #[test]
    fn build_slice_sql_uses_native_to_uuid_comparison_matching_order_by() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let sql = build_slice_sql(&SliceQuery {
            database: "nanosiem".to_string(),
            table: "ocsf_logs".to_string(),
            start_ts: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
            end_ts: Utc.with_ymd_and_hms(2026, 11, 1, 1, 0, 0).unwrap(),
            limit: 1000,
            cursor_ts: Some("2026-11-01 00:45:00.123456".to_string()),
            cursor_id: Some(uuid.to_string()),
        })
        .unwrap();

        assert!(
            sql.contains(&format!("AND id < toUUID('{uuid}')")),
            "cursor predicate must compare native ClickHouse UUID via toUUID(): {sql}"
        );
        assert!(
            !sql.contains("toString(id)"),
            "cursor predicate must NOT compare ASCII toString(id): {sql}"
        );
        assert!(sql.contains("ORDER BY timestamp DESC, id DESC"));

        // Empty cursor_id falls back to nil UUID so toUUID(...) stays syntactically valid
        let sql_empty_id = build_slice_sql(&SliceQuery {
            database: "nanosiem".to_string(),
            table: "logs".to_string(),
            start_ts: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
            end_ts: Utc.with_ymd_and_hms(2026, 11, 1, 1, 0, 0).unwrap(),
            limit: 500,
            cursor_ts: Some("2026-11-01 00:45:00.000000".to_string()),
            cursor_id: Some(String::new()),
        })
        .unwrap();
        assert!(
            sql_empty_id.contains("id < toUUID('00000000-0000-0000-0000-000000000000')"),
            "empty cursor_id must default to nil UUID: {sql_empty_id}"
        );
    }

    #[tokio::test]
    async fn nanostore_daily_parity_query_scopes_by_replay_source_and_distinct_dedup_key() {
        use axum::{http::StatusCode, routing::post, Json, Router};

        let query = build_nanostore_daily_parity_query("nanosiem", "ocsf_logs").unwrap();
        assert_eq!(
            query,
            "unmapped._nano_replay_source=\"nanosiem.ocsf_logs\" | timechart span=1d dc(unmapped._nano_dedup_key) as count"
        );
        assert!(build_nanostore_daily_parity_query("nanosiem; DROP", "ocsf_logs").is_err());

        // Verify parse_nanostore_daily_count_rows handles unaliased `dc(...)` keys too.
        let parsed = parse_nanostore_daily_count_rows(
            &[json!({
                "_time": "2026-11-08T00:00:00Z",
                "dc(unmapped._nano_dedup_key)": 42
            })],
            NaiveDate::from_ymd_opt(2026, 11, 8).unwrap(),
            NaiveDate::from_ymd_opt(2026, 11, 9).unwrap(),
        );
        assert_eq!(
            parsed,
            vec![(NaiveDate::from_ymd_opt(2026, 11, 8).unwrap(), 42)]
        );

        // Verify HttpNanostoreSink sends the scoped dc(...) query over HTTP `/api/search`.
        let seen_query = Arc::new(StdMutex::new(String::new()));
        let seen_clone = seen_query.clone();
        let app = Router::new().route(
            "/api/search",
            post(move |Json(payload): Json<Value>| {
                let seen_inner = seen_clone.clone();
                async move {
                    if let Some(q) = payload.get("query").and_then(Value::as_str) {
                        *seen_inner.lock().unwrap() = q.to_string();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "results": [
                                { "_time": "2026-11-08T00:00:00Z", "count": 7 }
                            ]
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let search_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let sink = HttpNanostoreSink::new(NanostoreHttpConfig {
            base_url: "http://127.0.0.1:1".to_string(),
            ingest_token: None,
            internal_control_token: None,
            search_base_url: Some(search_url),
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap();

        let counts = sink
            .query_daily_counts_for_source(
                "default",
                "nanosiem",
                "logs",
                Utc.with_ymd_and_hms(2026, 11, 8, 0, 0, 0).unwrap(),
                Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            counts,
            vec![(NaiveDate::from_ymd_opt(2026, 11, 8).unwrap(), 7)]
        );
        assert_eq!(
            *seen_query.lock().unwrap(),
            "unmapped._nano_replay_source=\"nanosiem.logs\" | timechart span=1d dc(unmapped._nano_dedup_key) as count"
        );
        server.abort();
    }

    struct StubSource {
        rows: Vec<Value>,
        daily_ch: Vec<(NaiveDate, i64)>,
    }

    #[async_trait]
    impl ClickHouseExportSource for StubSource {
        async fn fetch_slice(&self, req: SliceQuery) -> Result<Vec<Value>, StorageMigrationError> {
            if req.cursor_ts.is_some() {
                return Ok(Vec::new());
            }
            Ok(self.rows.clone())
        }

        async fn query_oldest_timestamp(
            &self,
            _database: &str,
            _table: &str,
        ) -> Result<Option<DateTime<Utc>>, StorageMigrationError> {
            Ok(Some(Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()))
        }

        async fn query_daily_counts(
            &self,
            _database: &str,
            _table: &str,
            _from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            Ok(self.daily_ch.clone())
        }

        async fn query_table_disk_bytes(
            &self,
            _database: &str,
            _table: &str,
        ) -> Result<i64, StorageMigrationError> {
            Ok(4_096)
        }
    }

    struct StubSink {
        daily_ns: StdMutex<Vec<(NaiveDate, i64)>>,
        accepted_rows: StdMutex<usize>,
        reject_per_batch: usize,
        seen_source_table: StdMutex<Option<String>>,
    }

    impl StubSink {
        fn new(daily_ns: Vec<(NaiveDate, i64)>, reject_per_batch: usize) -> Self {
            Self {
                daily_ns: StdMutex::new(daily_ns),
                accepted_rows: StdMutex::new(0),
                reject_per_batch,
                seen_source_table: StdMutex::new(None),
            }
        }
    }

    #[async_trait]
    impl NanostoreReplaySink for StubSink {
        async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
            Ok(NanostoreHealth::ok())
        }

        async fn ingest_replay_batch(
            &self,
            batch: ReplayBatch,
        ) -> Result<ReplayIngestResult, StorageMigrationError> {
            let rejected = self.reject_per_batch.min(batch.events.len());
            let accepted = batch.events.len().saturating_sub(rejected);
            *self.accepted_rows.lock().unwrap() += accepted;
            Ok(ReplayIngestResult {
                accepted,
                oversize_rejected_events: rejected,
                malformed_events: 0,
                unknown_quarantined: 0,
                bytes_sent: batch.ndjson_bytes.len(),
            })
        }

        async fn query_daily_counts(
            &self,
            _tenant_id: &str,
            _from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            Ok(self.daily_ns.lock().unwrap().clone())
        }

        async fn query_daily_counts_for_source(
            &self,
            tenant_id: &str,
            database: &str,
            source_table: &str,
            from_ts: DateTime<Utc>,
            to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            *self.seen_source_table.lock().unwrap() = Some(format!("{database}.{source_table}"));
            self.query_daily_counts(tenant_id, from_ts, to_ts).await
        }
    }

    #[tokio::test]
    async fn exact_parity_fails_on_excess_nanostore_rows_and_surfaces_discrepancy() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

        let store = Arc::new(InMemoryStorageMigrationStore::new());
        let source = Arc::new(StubSource {
            rows: vec![],
            daily_ch: vec![(day, 2)],
        });
        // Inflated nanostore count (5 > 2) must FAIL exact parity instead of passing `ns >= ch`!
        let sink = Arc::new(StubSink::new(vec![(day, 5)], 0));

        store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 2,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();

        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::ZERO,
            ..Default::default()
        };
        let drainer = BackgroundSyncDrainer::new(store.clone(), source, sink.clone(), cfg);

        // Drain the single window then run decommission gate
        let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
        let outcome = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome,
            SliceOutcome::Completed {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
                parity_days: 1,
                parity_mismatches: 1,
            }
        );
        assert_eq!(
            *sink.seen_source_table.lock().unwrap(),
            Some("nanosiem.ocsf_logs".to_string())
        );

        let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(job.status, MigrationStatus::Failed);
        assert!(!job.decommission_verified);
        let err_msg = job.last_error.unwrap_or_default();
        assert!(
            err_msg.contains("ch=2, ns=5, delta=+3"),
            "discrepancy must be surfaced clearly: {err_msg}"
        );
    }

    #[tokio::test]
    async fn dead_letter_policy_quarantines_isolated_bad_row_and_fails_when_threshold_exceeded() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

        // 4 valid legacy rows + 1 malformed legacy row (unparseable timestamp)
        let rows = vec![
            json!({ "timestamp": "2026-11-09 10:00:00.000000", "id": "00000000-0000-0000-0000-000000000001", "source_type": "syslog", "message": "ok1" }),
            json!({ "timestamp": "not-a-valid-timestamp", "id": "00000000-0000-0000-0000-000000000002", "source_type": "syslog", "message": "corrupt" }),
            json!({ "timestamp": "2026-11-09 10:01:00.000000", "id": "00000000-0000-0000-0000-000000000003", "source_type": "syslog", "message": "ok2" }),
            json!({ "timestamp": "2026-11-09 10:02:00.000000", "id": "00000000-0000-0000-0000-000000000004", "source_type": "syslog", "message": "ok3" }),
            json!({ "timestamp": "2026-11-09 10:03:00.000000", "id": "00000000-0000-0000-0000-000000000005", "source_type": "syslog", "message": "ok4" }),
        ];

        // Case 1: Tolerant policy (max 2 bad rows, max 25% ratio -> 1/5 = 20% allowed)
        let store = Arc::new(InMemoryStorageMigrationStore::new());
        let source = Arc::new(StubSource {
            rows: rows.clone(),
            daily_ch: vec![(day, 5)],
        });
        let sink = Arc::new(StubSink::new(vec![(day, 4)], 0));
        store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 5,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();

        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::ZERO,
            ..Default::default()
        };
        let drainer = BackgroundSyncDrainer::new(store.clone(), source, sink.clone(), cfg.clone())
            .with_bad_row_policy(BadRowPolicy::tolerant(2, 0.25));

        let slice = drainer.drain_one_slice("default", "logs").await.unwrap();
        assert!(matches!(
            slice,
            SliceOutcome::DrainedMainSlice { rows_migrated: 4, .. }
        ));
        assert_eq!(*sink.accepted_rows.lock().unwrap(), 4);
        let dl = drainer.dead_letter_stats("default", "logs").await;
        assert_eq!(dl.total_bad_rows, 1);
        assert_eq!(dl.by_day.get(&day), Some(&1));
        assert_eq!(dl.samples.len(), 1);
        assert_eq!(dl.samples[0].row_id, "00000000-0000-0000-0000-000000000002");

        // Decommission parity succeeds because 4 nanostore rows == 5 CH rows - 1 dead-letter row!
        let done = drainer.drain_one_slice("default", "logs").await.unwrap();
        assert_eq!(
            done,
            SliceOutcome::Completed {
                decommission_verified: true,
                decommission_reclaim_bytes: 4_096,
                parity_days: 1,
                parity_mismatches: 0,
            }
        );

        // Case 2: Ratio exceeded (1/5 = 20% > 10% cap) MUST fail the slice without advancing cursor
        let store_ratio = Arc::new(InMemoryStorageMigrationStore::new());
        let source_ratio = Arc::new(StubSource {
            rows: rows.clone(),
            daily_ch: vec![(day, 5)],
        });
        let sink_ratio = Arc::new(StubSink::new(vec![(day, 4)], 0));
        store_ratio
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 5,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let drainer_ratio =
            BackgroundSyncDrainer::new(store_ratio.clone(), source_ratio, sink_ratio, cfg.clone())
                .with_bad_row_policy(BadRowPolicy::tolerant(5, 0.10));
        let err = drainer_ratio
            .drain_one_slice("default", "logs")
            .await
            .expect_err("bad-row ratio 20% > 10% must fail slice");
        assert!(
            err.to_string().contains("dead-letter bad-row ratio exceeded"),
            "unexpected error: {err}"
        );
        let failed_job = store_ratio.get_job("default", "logs").await.unwrap().unwrap();
        assert_eq!(failed_job.status, MigrationStatus::Failed);
        assert_eq!(failed_job.min_ts_migrated, cutover);

        // Case 3: Partial nanostore ingest rejection tolerated within cap, fails if count exceeds cap
        let store_part = Arc::new(InMemoryStorageMigrationStore::new());
        let valid_rows = vec![
            json!({ "timestamp": "2026-11-09 10:00:00.000000", "id": "00000000-0000-0000-0000-000000000011", "source_type": "syslog", "message": "ok1" }),
            json!({ "timestamp": "2026-11-09 10:01:00.000000", "id": "00000000-0000-0000-0000-000000000012", "source_type": "syslog", "message": "huge" }),
        ];
        let source_part = Arc::new(StubSource {
            rows: valid_rows,
            daily_ch: vec![(day, 2)],
        });
        let sink_part = Arc::new(StubSink::new(vec![(day, 1)], 1));
        store_part
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 2,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let drainer_part =
            BackgroundSyncDrainer::new(store_part.clone(), source_part, sink_part, cfg)
                .with_bad_row_policy(BadRowPolicy::tolerant(1, 0.50));
        let slice_part = drainer_part.drain_one_slice("default", "logs").await.unwrap();
        assert!(matches!(
            slice_part,
            SliceOutcome::DrainedMainSlice { rows_migrated: 1, .. }
        ));
        assert_eq!(
            drainer_part.dead_letter_stats("default", "logs").await.total_bad_rows,
            1
        );
    }

    #[test]
    fn nanostore_health_recognizes_live_nano_spool_and_legacy_fields() {
        let healthy = NanostoreHealth::from_http_response(
            200,
            Some(&json!({
                "status": "ok",
                "ready": true,
                "ingestion_paused": false,
                "disk_backpressured": false,
                "disk_emergency_paused": false,
                "wal_cap_exceeded": false
            })),
        );
        assert!(healthy.healthy);
        assert!(!healthy.should_yield());
        assert!(!healthy.ingest_paused);
        assert!(!healthy.disk_pressure);

        let ing_paused = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "ok", "ingestion_paused": true })),
        );
        assert!(!ing_paused.healthy);
        assert!(ing_paused.ingest_paused);
        assert!(ing_paused.should_yield());

        let paused_status = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "paused", "ready": false, "ingestion_paused": true })),
        );
        assert!(!paused_status.healthy);
        assert!(paused_status.ingest_paused);
        assert!(paused_status.should_yield());

        let backpressured = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "ok", "disk_backpressured": true })),
        );
        assert!(!backpressured.healthy);
        assert!(backpressured.disk_pressure);
        assert!(backpressured.should_yield());

        let emergency = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "ok", "disk_emergency_paused": true })),
        );
        assert!(!emergency.healthy);
        assert!(emergency.disk_pressure);
        assert!(emergency.ingest_paused);
        assert!(emergency.should_yield());

        // Real 503 degraded payload preserves body flags too
        let degraded_503 = NanostoreHealth::from_http_response(
            503,
            Some(&json!({
                "status": "degraded",
                "ready": false,
                "ingestion_paused": false,
                "disk_backpressured": true,
                "disk_emergency_paused": true,
                "wal_cap_exceeded": true
            })),
        );
        assert!(!degraded_503.healthy);
        assert!(degraded_503.disk_pressure);
        assert!(degraded_503.ingest_paused);
        assert!(degraded_503.high_water);
        assert!(degraded_503.should_yield());

        // ready=false alone triggers yield
        let not_ready = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "ok", "ready": false })),
        );
        assert!(!not_ready.healthy);
        assert!(not_ready.should_yield());

        // Legacy fields remain supported
        let legacy_wal = NanostoreHealth::from_http_response(
            200,
            Some(&json!({ "status": "ok", "wal_cap_exceeded": true })),
        );
        assert!(!legacy_wal.healthy);
        assert!(legacy_wal.high_water);
        assert!(legacy_wal.should_yield());
    }

    #[test]
    fn advisory_lock_key_is_deterministic_namespaced_and_collision_resistant() {
        let k1 = drainer_advisory_lock_key("default", "ocsf_logs");
        let k2 = drainer_advisory_lock_key("default", "ocsf_logs");
        assert_eq!(k1, k2);
        assert!(k1 > 0, "lock key must be positive: {k1}");
        assert_eq!((k1 as u64) >> 48, 0x4d47, "namespace prefix must be 0x4d47");

        let k_logs = drainer_advisory_lock_key("default", "logs");
        let k_other_tenant = drainer_advisory_lock_key("acme", "ocsf_logs");
        assert_ne!(k1, k_logs);
        assert_ne!(k1, k_other_tenant);
        // Null-byte separator prevents concatenation ambiguity
        assert_ne!(
            drainer_advisory_lock_key("ab", "c"),
            drainer_advisory_lock_key("a", "bc")
        );
        // Disjoint from leader election lock_ids
        assert_ne!(k1, nanosiem_core::leader::lock_ids::API_SCHEDULER);
        assert_ne!(k1, nanosiem_core::leader::lock_ids::SCHEMA_MIGRATOR);
    }

    struct SequencedParitySink {
        responses: StdMutex<std::collections::VecDeque<Vec<(NaiveDate, i64)>>>,
        calls: std::sync::atomic::AtomicUsize,
        on_first_poll: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    #[async_trait]
    impl NanostoreReplaySink for SequencedParitySink {
        async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
            Ok(NanostoreHealth::ok())
        }

        async fn ingest_replay_batch(
            &self,
            batch: ReplayBatch,
        ) -> Result<ReplayIngestResult, StorageMigrationError> {
            Ok(ReplayIngestResult {
                accepted: batch.events.len(),
                bytes_sent: batch.ndjson_bytes.len(),
                ..Default::default()
            })
        }

        async fn query_daily_counts(
            &self,
            _tenant_id: &str,
            _from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                if let Some(cb) = self.on_first_poll.lock().unwrap().take() {
                    cb();
                }
            }
            let mut q = self.responses.lock().unwrap();
            if q.len() > 1 {
                Ok(q.pop_front().unwrap())
            } else {
                Ok(q.front().cloned().unwrap_or_default())
            }
        }
    }

    #[tokio::test]
    async fn decommission_gate_waits_for_memtable_flush_convergence_and_aborts_on_pause() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

        // Case A: Initial poll sees 0 (unflushed memtable), second poll converges to 3!
        let store = Arc::new(InMemoryStorageMigrationStore::new());
        let source = Arc::new(StubSource {
            rows: vec![],
            daily_ch: vec![(day, 3)],
        });
        let sink = Arc::new(SequencedParitySink {
            responses: StdMutex::new(std::collections::VecDeque::from([
                vec![(day, 0)],
                vec![(day, 3)],
            ])),
            calls: std::sync::atomic::AtomicUsize::new(0),
            on_first_poll: StdMutex::new(None),
        });
        store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 3,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::from_millis(500),
            parity_flush_poll_interval: StdDuration::from_millis(5),
            ..Default::default()
        };
        let drainer = BackgroundSyncDrainer::new(store.clone(), source.clone(), sink.clone(), cfg.clone());
        let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
        let outcome = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome,
            SliceOutcome::Completed {
                decommission_verified: true,
                decommission_reclaim_bytes: 4_096,
                parity_days: 1,
                parity_mismatches: 0,
            }
        );
        assert_eq!(sink.calls.load(Ordering::SeqCst), 2);
        let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(job.status, MigrationStatus::Completed);
        assert!(job.decommission_verified);

        // Case B: Job is paused during flush-convergence wait -> aborts cleanly without Failed!
        let store_p = Arc::new(InMemoryStorageMigrationStore::new());
        let job_p = store_p
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 3,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let store_for_cb = store_p.clone();
        let sink_p = Arc::new(SequencedParitySink {
            responses: StdMutex::new(std::collections::VecDeque::from([vec![(day, 0)]])),
            calls: std::sync::atomic::AtomicUsize::new(0),
            on_first_poll: StdMutex::new(Some(Box::new(move || {
                // Flip status to Paused right after the initial lagging poll
                let mut paused = job_p.clone();
                paused.min_ts_migrated = floor;
                paused.status = MigrationStatus::Paused;
                store_for_cb.seed_job(paused);
            }))),
        });
        let drainer_p = BackgroundSyncDrainer::new(store_p.clone(), source, sink_p.clone(), cfg);
        let _ = drainer_p.drain_one_slice("default", "ocsf_logs").await.unwrap();
        let paused_outcome = drainer_p.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(paused_outcome, SliceOutcome::NoActiveJob);
        assert_eq!(sink_p.calls.load(Ordering::SeqCst), 1);
        let after_pause = store_p.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(after_pause.status, MigrationStatus::Paused);
    }

    struct InMemoryDrainerLockProvider {
        held: Arc<StdMutex<BTreeSet<i64>>>,
    }

    impl InMemoryDrainerLockProvider {
        fn new() -> Self {
            Self {
                held: Arc::new(StdMutex::new(BTreeSet::new())),
            }
        }

        fn is_held(&self, tenant_id: &str, source_table: &str) -> bool {
            let key = drainer_advisory_lock_key(tenant_id, source_table);
            self.held.lock().unwrap().contains(&key)
        }
    }

    struct InMemoryDrainerLockGuard {
        held: Arc<StdMutex<BTreeSet<i64>>>,
        key: i64,
        released: bool,
    }

    impl Drop for InMemoryDrainerLockGuard {
        fn drop(&mut self) {
            if !self.released {
                self.held.lock().unwrap().remove(&self.key);
                self.released = true;
            }
        }
    }

    #[async_trait]
    impl DrainerLockGuard for InMemoryDrainerLockGuard {
        async fn verify_alive(&mut self) -> bool {
            !self.released && self.held.lock().unwrap().contains(&self.key)
        }

        async fn release(mut self: Box<Self>) {
            self.held.lock().unwrap().remove(&self.key);
            self.released = true;
        }
    }

    #[async_trait]
    impl DrainerLockProvider for InMemoryDrainerLockProvider {
        async fn try_acquire(
            &self,
            tenant_id: &str,
            source_table: &str,
        ) -> Result<Option<Box<dyn DrainerLockGuard>>, StorageMigrationError> {
            let key = drainer_advisory_lock_key(tenant_id, source_table);
            let mut set = self.held.lock().unwrap();
            if set.insert(key) {
                Ok(Some(Box::new(InMemoryDrainerLockGuard {
                    held: self.held.clone(),
                    key,
                    released: false,
                })))
            } else {
                Ok(None)
            }
        }
    }

    struct PausingBatchSink {
        store: Arc<InMemoryStorageMigrationStore>,
        job_id: uuid::Uuid,
        pause_after_batches: usize,
        batches_seen: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl NanostoreReplaySink for PausingBatchSink {
        async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
            Ok(NanostoreHealth::ok())
        }

        async fn ingest_replay_batch(
            &self,
            batch: ReplayBatch,
        ) -> Result<ReplayIngestResult, StorageMigrationError> {
            let seen = self.batches_seen.fetch_add(1, Ordering::SeqCst) + 1;
            if seen == self.pause_after_batches {
                let _ = self
                    .store
                    .set_status(self.job_id, MigrationStatus::Paused, None)
                    .await;
            }
            Ok(ReplayIngestResult {
                accepted: batch.events.len(),
                bytes_sent: batch.ndjson_bytes.len(),
                ..Default::default()
            })
        }

        async fn query_daily_counts(
            &self,
            _tenant_id: &str,
            _from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn cross_process_lock_guard_prevents_dual_drainers_and_stops_cleanly_on_remote_pause() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

        let lock_provider = Arc::new(InMemoryDrainerLockProvider::new());
        let store = Arc::new(InMemoryStorageMigrationStore::new());
        let rows = vec![
            json!({ "timestamp": "2026-11-09 10:00:00.000", "id": "00000000-0000-0000-0000-000000000001", "source_type": "aws_cloudtrail", "class_uid": 6003 }),
            json!({ "timestamp": "2026-11-09 10:01:00.000", "id": "00000000-0000-0000-0000-000000000002", "source_type": "aws_cloudtrail", "class_uid": 6003 }),
            json!({ "timestamp": "2026-11-09 10:02:00.000", "id": "00000000-0000-0000-0000-000000000003", "source_type": "aws_cloudtrail", "class_uid": 6003 }),
        ];
        let source = Arc::new(StubSource {
            rows: rows.clone(),
            daily_ch: vec![(day, 3)],
        });
        let sink = Arc::new(StubSink::new(vec![(day, 3)], 0));
        store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 3,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();

        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            batch_size: 1,
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::ZERO,
            ..Default::default()
        };

        // Hold lock as process A (e.g. nanosiem-api) -> process B (nanosiem-jobs) must skip!
        let held = lock_provider
            .try_acquire("default", "ocsf_logs")
            .await
            .unwrap()
            .expect("first lock acquisition must succeed");
        assert!(lock_provider.is_held("default", "ocsf_logs"));

        let drainer_b = BackgroundSyncDrainer::new(
            store.clone(),
            source.clone(),
            sink.clone(),
            cfg.clone(),
        )
        .with_lock_provider(lock_provider.clone());
        drainer_b.run_until_stopped("default", "ocsf_logs").await;
        // Process B did ZERO work because process A held the lock!
        assert_eq!(*sink.accepted_rows.lock().unwrap(), 0);
        let untouched = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(untouched.rows_migrated, 0);
        assert_eq!(untouched.status, MigrationStatus::Running);

        // Drop process A's guard (simulating abort/crash) -> lock auto-releases!
        drop(held);
        assert!(!lock_provider.is_held("default", "ocsf_logs"));

        // Now process B acquires lock, drains exact 3 rows once, verifies parity, and releases lock!
        drainer_b.run_until_stopped("default", "ocsf_logs").await;
        assert!(!lock_provider.is_held("default", "ocsf_logs"));
        assert_eq!(*sink.accepted_rows.lock().unwrap(), 3);
        let done = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(done.status, MigrationStatus::Completed);
        assert!(done.decommission_verified);
        assert_eq!(done.rows_migrated, 3);

        // Remote POST /pause mid-slice (after batch 1 of 3) must stop drainer cleanly before batch 2!
        let store_pause = Arc::new(InMemoryStorageMigrationStore::new());
        let job_pause = store_pause
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 3,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let pausing_sink = Arc::new(PausingBatchSink {
            store: store_pause.clone(),
            job_id: job_pause.id,
            pause_after_batches: 1,
            batches_seen: std::sync::atomic::AtomicUsize::new(0),
        });
        let drainer_remote = BackgroundSyncDrainer::new(
            store_pause.clone(),
            source,
            pausing_sink.clone(),
            cfg,
        )
        .with_lock_provider(lock_provider.clone());
        drainer_remote.run_until_stopped("default", "ocsf_logs").await;

        assert_eq!(
            pausing_sink.batches_seen.load(Ordering::SeqCst),
            1,
            "remote pause must stop drainer before posting batch 2"
        );
        assert!(
            !lock_provider.is_held("default", "ocsf_logs"),
            "lock must be released cleanly after remote pause exit"
        );
        let paused_job = store_pause
            .get_job("default", "ocsf_logs")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(paused_job.status, MigrationStatus::Paused);
        assert_eq!(
            paused_job.min_ts_migrated, cutover,
            "interrupted slice must NOT advance min_ts_migrated"
        );
    }

    struct FlakyStatusStore {
        inner: InMemoryStorageMigrationStore,
        fail_get_job_on_call: usize,
        get_job_calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl StorageMigrationStore for FlakyStatusStore {
        async fn get_job(
            &self,
            tenant_id: &str,
            source_table: &str,
        ) -> Result<Option<crate::storage_migration::StorageMigrationJob>, StorageMigrationError>
        {
            let call = self.get_job_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_get_job_on_call {
                return Err(StorageMigrationError::Database(
                    "simulated transient pool-acquire timeout".to_string(),
                ));
            }
            self.inner.get_job(tenant_id, source_table).await
        }

        async fn get_latest_job_for_tenant(
            &self,
            tenant_id: &str,
        ) -> Result<Option<crate::storage_migration::StorageMigrationJob>, StorageMigrationError>
        {
            self.inner.get_latest_job_for_tenant(tenant_id).await
        }

        async fn list_running_jobs(
            &self,
        ) -> Result<Vec<crate::storage_migration::StorageMigrationJob>, StorageMigrationError>
        {
            self.inner.list_running_jobs().await
        }

        async fn upsert_start_job(
            &self,
            params: StartMigrationParams,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.upsert_start_job(params).await
        }

        async fn set_status(
            &self,
            job_id: uuid::Uuid,
            status: MigrationStatus,
            last_error: Option<&str>,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.set_status(job_id, status, last_error).await
        }

        async fn set_status_if_running(
            &self,
            job_id: uuid::Uuid,
            status: MigrationStatus,
            last_error: Option<&str>,
        ) -> Result<Option<crate::storage_migration::StorageMigrationJob>, StorageMigrationError>
        {
            self.inner
                .set_status_if_running(job_id, status, last_error)
                .await
        }

        async fn set_priority_range(
            &self,
            job_id: uuid::Uuid,
            from_ts: DateTime<Utc>,
            to_ts: DateTime<Utc>,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.set_priority_range(job_id, from_ts, to_ts).await
        }

        async fn clear_priority_range(
            &self,
            job_id: uuid::Uuid,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.clear_priority_range(job_id).await
        }

        async fn update_throttle(
            &self,
            job_id: uuid::Uuid,
            max_eps: i32,
            max_mb_per_sec: i32,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner
                .update_throttle(job_id, max_eps, max_mb_per_sec)
                .await
        }

        async fn record_slice_progress(
            &self,
            job_id: uuid::Uuid,
            update: SliceProgressUpdate,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.record_slice_progress(job_id, update).await
        }

        async fn upsert_daily_parity(
            &self,
            record: DailyParityRecord,
        ) -> Result<(), StorageMigrationError> {
            self.inner.upsert_daily_parity(record).await
        }

        async fn add_daily_nanostore_rows(
            &self,
            job_id: uuid::Uuid,
            deltas: &[(NaiveDate, i64)],
        ) -> Result<(), StorageMigrationError> {
            self.inner.add_daily_nanostore_rows(job_id, deltas).await
        }

        async fn list_daily_parity(
            &self,
            job_id: uuid::Uuid,
        ) -> Result<Vec<DailyParityRecord>, StorageMigrationError> {
            self.inner.list_daily_parity(job_id).await
        }

        async fn mark_completed(
            &self,
            job_id: uuid::Uuid,
            mark: DecommissionMark,
        ) -> Result<crate::storage_migration::StorageMigrationJob, StorageMigrationError> {
            self.inner.mark_completed(job_id, mark).await
        }

        async fn dismiss_decommission_banner(
            &self,
            tenant_id: &str,
            source_table: &str,
        ) -> Result<Option<crate::storage_migration::StorageMigrationJob>, StorageMigrationError>
        {
            self.inner
                .dismiss_decommission_banner(tenant_id, source_table)
                .await
        }
    }

    #[tokio::test]
    async fn transient_db_error_during_status_check_yields_backpressure_without_failing_job() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 9).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

        let store = Arc::new(FlakyStatusStore {
            inner: InMemoryStorageMigrationStore::new(),
            // Call 1 is drain_one_slice's initial get_job; call 2 is stream_and_replay_window's check!
            fail_get_job_on_call: 2,
            get_job_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let job = store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 1,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();

        let source = Arc::new(StubSource {
            rows: vec![json!({
                "timestamp": "2026-11-09 10:00:00.000",
                "id": "00000000-0000-0000-0000-000000000001",
                "source_type": "aws_cloudtrail",
                "class_uid": 6003
            })],
            daily_ch: vec![(day, 1)],
        });
        let sink = Arc::new(StubSink::new(vec![(day, 1)], 0));
        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::ZERO,
            ..Default::default()
        };
        let drainer = BackgroundSyncDrainer::new(store.clone(), source, sink, cfg);

        // Must yield backpressure cleanly — NEVER mark the job Failed!
        let outcome = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert!(
            matches!(outcome, SliceOutcome::YieldedBackpressure { .. }),
            "expected YieldedBackpressure on transient PG error, got {outcome:?}"
        );
        let after_blip = store
            .inner
            .get_job("default", "ocsf_logs")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_blip.status, MigrationStatus::Running);
        assert_eq!(after_blip.min_ts_migrated, cutover);

        // Verify L2: set_status_if_running never overwrites Paused with Failed!
        store
            .inner
            .set_status(job.id, MigrationStatus::Paused, None)
            .await
            .unwrap();
        let guarded = store
            .inner
            .set_status_if_running(job.id, MigrationStatus::Failed, Some("should not apply"))
            .await
            .unwrap();
        assert!(guarded.is_none());
        let still_paused = store
            .inner
            .get_job("default", "ocsf_logs")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_paused.status, MigrationStatus::Paused);
        assert!(still_paused.last_error.is_none());
    }

    #[test]
    fn utc_day_window_splitting_and_half_open_ms_clamping_is_exact() {
        // Exact 15-day partial-start + partial-end window matching path.nano.rs production shape.
        let from = Utc.with_ymd_and_hms(2026, 11, 19, 3, 9, 9).unwrap();
        let to = Utc.with_ymd_and_hms(2026, 12, 3, 16, 14, 37).unwrap();
        let windows = split_utc_day_windows(from, to);
        assert_eq!(windows.len(), 15);
        assert_eq!(windows[0].0, NaiveDate::from_ymd_opt(2026, 11, 19).unwrap());
        assert_eq!(windows[0].1, from);
        assert_eq!(
            windows[0].2,
            Utc.with_ymd_and_hms(2026, 11, 20, 0, 0, 0).unwrap()
        );
        assert_eq!(windows[14].0, NaiveDate::from_ymd_opt(2026, 12, 3).unwrap());
        assert_eq!(
            windows[14].1,
            Utc.with_ymd_and_hms(2026, 12, 3, 0, 0, 0).unwrap()
        );
        assert_eq!(windows[14].2, to);

        // Consecutive windows are contiguous and non-overlapping in inclusive millisecond space.
        let mut prev_inc_end_ms: Option<i64> = None;
        for (day, lo, hi) in &windows {
            assert_eq!(lo.date_naive(), *day);
            assert!(lo < hi);
            let (inc_lo, inc_hi) = half_open_window_to_inclusive_ms_bounds(*lo, *hi)
                .expect("every non-empty day window must map to valid ms bounds");
            assert_eq!(inc_lo.date_naive(), *day);
            assert_eq!(inc_hi.date_naive(), *day);
            if let Some(prev_end) = prev_inc_end_ms {
                assert_eq!(
                    inc_lo.timestamp_millis(),
                    prev_end + 1,
                    "adjacent day windows must be contiguous with 0 gap and 0 overlap"
                );
            }
            prev_inc_end_ms = Some(inc_hi.timestamp_millis());
        }
        // Final inclusive ms must be cutover_ts - 1ms (exact match to ClickHouse `< cutover_ts`).
        assert_eq!(prev_inc_end_ms, Some(to.timestamp_millis() - 1));

        // Empty / inverted ranges produce empty slices & None bounds.
        assert!(split_utc_day_windows(to, to).is_empty());
        assert!(split_utc_day_windows(to, from).is_empty());
        assert!(half_open_window_to_inclusive_ms_bounds(to, to).is_none());

        // Sub-millisecond exclusive end preserves rows truncated to that integer millisecond.
        let sub_start = Utc.with_ymd_and_hms(2026, 12, 3, 0, 0, 0).unwrap();
        let sub_end = Utc
            .with_ymd_and_hms(2026, 12, 3, 16, 14, 37)
            .unwrap()
            + Duration::microseconds(500);
        let (inc_s, inc_e) =
            half_open_window_to_inclusive_ms_bounds(sub_start, sub_end).unwrap();
        assert_eq!(inc_s.timestamp_millis(), sub_start.timestamp_millis());
        assert_eq!(inc_e.timestamp_millis(), sub_end.timestamp_millis());
        assert!(inc_s < inc_e);
        TimeRangeInput::new(inc_s, inc_e)
            .validate()
            .expect("sub-ms boundary window must pass TimeRangeInput::validate()");

        // Fable C3: single-millisecond partial boundary slices (e.g. cutover_ts = 00:00:00.000500Z
        // or verify_from = 23:59:59.999Z) MUST produce `start < end` that passes
        // `TimeRangeInput::validate()` while keeping the exact inclusive millisecond bound.
        let one_ms_start = Utc.with_ymd_and_hms(2026, 11, 24, 0, 0, 0).unwrap();
        let one_ms_end = one_ms_start + Duration::microseconds(500);
        let (b_start, b_end) =
            half_open_window_to_inclusive_ms_bounds(one_ms_start, one_ms_end).unwrap();
        assert_eq!(b_start.timestamp_millis(), one_ms_start.timestamp_millis());
        assert_eq!(b_end.timestamp_millis(), one_ms_start.timestamp_millis());
        assert!(b_start < b_end, "strict start < end required for validation");
        TimeRangeInput::new(b_start, b_end)
            .validate()
            .expect("1-ms partial UTC day window must pass TimeRangeInput::validate()");

        let tail_start = Utc.with_ymd_and_hms(2026, 11, 24, 23, 59, 59).unwrap()
            + Duration::milliseconds(999);
        let tail_end = Utc.with_ymd_and_hms(2026, 11, 25, 0, 0, 0).unwrap();
        let (t_start, t_end) =
            half_open_window_to_inclusive_ms_bounds(tail_start, tail_end).unwrap();
        assert_eq!(t_start.timestamp_millis(), tail_start.timestamp_millis());
        assert_eq!(t_end.timestamp_millis(), tail_start.timestamp_millis());
        assert!(t_start < t_end);
        TimeRangeInput::new(t_start, t_end)
            .validate()
            .expect("tail 1-ms UTC day window must pass TimeRangeInput::validate()");
    }

    #[tokio::test]
    async fn http_nanostore_sink_chunks_multi_day_parity_per_utc_day_and_retries_degraded_warnings() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        use std::sync::atomic::AtomicUsize;

        let seen_ranges: Arc<StdMutex<Vec<(String, String)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let seen_clone = seen_ranges.clone();
        let day2_attempts = Arc::new(AtomicUsize::new(0));
        let day2_clone = day2_attempts.clone();

        let app = Router::new().route(
            "/api/search",
            post(move |Json(payload): Json<Value>| {
                let seen_inner = seen_clone.clone();
                let d2 = day2_clone.clone();
                async move {
                    let start = payload["time_range"]["start"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let end = payload["time_range"]["end"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    seen_inner.lock().unwrap().push((start.clone(), end));
                    if start.starts_with("2026-11-20") {
                        let attempt = d2.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "results": [{ "_time": "2026-11-20T00:00:00Z", "count": 50 }],
                                    "warnings": [{
                                        "severity": "warning",
                                        "code": "PARTIAL_RESULTS_DEGRADED",
                                        "message": "Skipped 1 segment"
                                    }]
                                })),
                            );
                        }
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "results": [{ "_time": "2026-11-20T00:00:00Z", "count": 100 }]
                            })),
                        );
                    }
                    let (day_iso, cnt) = if start.starts_with("2026-11-19") {
                        ("2026-11-19T00:00:00Z", 10)
                    } else {
                        ("2026-11-21T00:00:00Z", 200)
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "results": [{ "_time": day_iso, "count": cnt }]
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let search_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let sink = HttpNanostoreSink::new(NanostoreHttpConfig {
            base_url: "http://127.0.0.1:1".to_string(),
            ingest_token: None,
            internal_control_token: None,
            search_base_url: Some(search_url),
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap();

        let counts = sink
            .query_daily_counts_for_source(
                "default",
                "nanosiem",
                "ocsf_logs",
                Utc.with_ymd_and_hms(2026, 11, 19, 3, 9, 9).unwrap(),
                Utc.with_ymd_and_hms(2026, 11, 21, 12, 0, 0).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            counts,
            vec![
                (NaiveDate::from_ymd_opt(2026, 11, 19).unwrap(), 10),
                (NaiveDate::from_ymd_opt(2026, 11, 20).unwrap(), 100),
                (NaiveDate::from_ymd_opt(2026, 11, 21).unwrap(), 200),
            ]
        );
        assert_eq!(
            day2_attempts.load(Ordering::SeqCst),
            2,
            "degraded warning on day 2 must trigger 1 retry"
        );
        let ranges = seen_ranges.lock().unwrap().clone();
        assert_eq!(
            ranges.len(),
            4,
            "expected 3 UTC-day queries + 1 degraded retry: {ranges:?}"
        );
        assert_eq!(ranges[0].1, "2026-11-19T23:59:59.999999999Z");
        assert_eq!(ranges[1].1, "2026-11-20T23:59:59.999999999Z");
        assert_eq!(ranges[3].1, "2026-11-21T11:59:59.999999999Z");
        server.abort();

        // Fable C1 regression test: when a live search endpoint IS configured alongside a durable
        // PG store (`.with_store(...)`), persistent `PARTIAL_RESULTS_DEGRADED` MUST fail closed
        // with `Err` and NEVER silently fall back to PG's self-reported ingest counters!
        let degraded_app = Router::new().route(
            "/api/search",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "results": [{ "_time": "2026-11-20T00:00:00Z", "count": 100 }],
                        "warnings": [{
                            "severity": "warning",
                            "code": "PARTIAL_RESULTS_DEGRADED",
                            "message": "Skipped 1 corrupt segment"
                        }]
                    })),
                )
            }),
        );
        let degraded_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let degraded_url = format!("http://{}", degraded_listener.local_addr().unwrap());
        let degraded_server = tokio::spawn(async move {
            let _ = axum::serve(degraded_listener, degraded_app).await;
        });

        let pg_store = Arc::new(InMemoryStorageMigrationStore::new());
        let pg_job = pg_store
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: Utc.with_ymd_and_hms(2026, 11, 21, 0, 0, 0).unwrap(),
                retention_floor_ts: Utc.with_ymd_and_hms(2026, 11, 20, 0, 0, 0).unwrap(),
                total_estimated_rows: 100,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        pg_store
            .add_daily_nanostore_rows(
                pg_job.id,
                &[(NaiveDate::from_ymd_opt(2026, 11, 20).unwrap(), 100)],
            )
            .await
            .unwrap();

        let sink_with_both = HttpNanostoreSink::new(NanostoreHttpConfig {
            base_url: "http://127.0.0.1:1".to_string(),
            ingest_token: None,
            internal_control_token: None,
            search_base_url: Some(degraded_url),
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap()
        .with_store(pg_store, "ocsf_logs".to_string());

        let err = sink_with_both
            .query_daily_counts_for_source(
                "default",
                "nanosiem",
                "ocsf_logs",
                Utc.with_ymd_and_hms(2026, 11, 20, 0, 0, 0).unwrap(),
                Utc.with_ymd_and_hms(2026, 11, 21, 0, 0, 0).unwrap(),
            )
            .await
            .expect_err("persistent degraded live search MUST fail closed even when PG store is attached");
        assert!(
            err.to_string().contains("PARTIAL_RESULTS_DEGRADED"),
            "expected PARTIAL_RESULTS_DEGRADED error, got: {err}"
        );
        degraded_server.abort();
    }

    struct DuplicateIdAwareSource {
        daily_ch: Vec<(NaiveDate, i64)>,
        /// `(probe_raw_cnt, probe_distinct_cnt)` returned by `query_distinct_day_count`.
        distinct_by_day: BTreeMap<NaiveDate, (i64, i64)>,
        distinct_probed_days: StdMutex<Vec<NaiveDate>>,
    }

    #[async_trait]
    impl ClickHouseExportSource for DuplicateIdAwareSource {
        async fn fetch_slice(&self, _req: SliceQuery) -> Result<Vec<Value>, StorageMigrationError> {
            Ok(Vec::new())
        }

        async fn query_oldest_timestamp(
            &self,
            _database: &str,
            _table: &str,
        ) -> Result<Option<DateTime<Utc>>, StorageMigrationError> {
            Ok(Some(Utc.with_ymd_and_hms(2026, 11, 23, 0, 0, 0).unwrap()))
        }

        async fn query_daily_counts(
            &self,
            _database: &str,
            _table: &str,
            _from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            Ok(self.daily_ch.clone())
        }

        async fn query_distinct_day_count(
            &self,
            _database: &str,
            _table: &str,
            from_ts: DateTime<Utc>,
            _to_ts: DateTime<Utc>,
        ) -> Result<Option<(i64, i64)>, StorageMigrationError> {
            let day = from_ts.date_naive();
            self.distinct_probed_days.lock().unwrap().push(day);
            Ok(self.distinct_by_day.get(&day).copied())
        }

        async fn query_table_disk_bytes(
            &self,
            _database: &str,
            _table: &str,
        ) -> Result<i64, StorageMigrationError> {
            Ok(8_192)
        }
    }

    struct WindowTrackingSink {
        counts_by_day: BTreeMap<NaiveDate, i64>,
        queried_windows: StdMutex<Vec<(DateTime<Utc>, DateTime<Utc>)>>,
    }

    #[async_trait]
    impl NanostoreReplaySink for WindowTrackingSink {
        async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
            Ok(NanostoreHealth::ok())
        }

        async fn ingest_replay_batch(
            &self,
            batch: ReplayBatch,
        ) -> Result<ReplayIngestResult, StorageMigrationError> {
            Ok(ReplayIngestResult {
                accepted: batch.events.len(),
                bytes_sent: batch.ndjson_bytes.len(),
                ..Default::default()
            })
        }

        async fn query_daily_counts(
            &self,
            _tenant_id: &str,
            from_ts: DateTime<Utc>,
            to_ts: DateTime<Utc>,
        ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
            self.queried_windows.lock().unwrap().push((from_ts, to_ts));
            let days: BTreeSet<NaiveDate> = split_utc_day_windows(from_ts, to_ts)
                .into_iter()
                .map(|(d, _, _)| d)
                .collect();
            Ok(self
                .counts_by_day
                .iter()
                .filter(|(d, _)| days.contains(d))
                .map(|(&d, &c)| (d, c))
                .collect())
        }
    }

    #[tokio::test]
    async fn decommission_gate_polls_only_lagging_days_and_reconciles_clickhouse_duplicate_ids_fail_closed() {
        let d1 = NaiveDate::from_ymd_opt(2026, 11, 23).unwrap();
        let d2 = NaiveDate::from_ymd_opt(2026, 11, 24).unwrap();
        let d3 = NaiveDate::from_ymd_opt(2026, 11, 25).unwrap();
        let floor = Utc.with_ymd_and_hms(2026, 11, 23, 0, 0, 0).unwrap();
        let cutover = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();

        // Case A: d2 has 1 duplicate `id` in ClickHouse (raw=100, distinct=99); nanostore has 99.
        // Convergence polling must ONLY re-query d2 (never d1 or d3), and ClickHouse distinct-ID
        // reconciliation must verify all 3 days cleanly!
        let store_a = Arc::new(InMemoryStorageMigrationStore::new());
        let job_a = store_a
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 300,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let mut ready_a = job_a.clone();
        ready_a.min_ts_migrated = floor;
        store_a.seed_job(ready_a);

        let source_a = Arc::new(DuplicateIdAwareSource {
            daily_ch: vec![(d1, 100), (d2, 100), (d3, 100)],
            distinct_by_day: BTreeMap::from([(d2, (100, 99))]),
            distinct_probed_days: StdMutex::new(Vec::new()),
        });
        let sink_a = Arc::new(WindowTrackingSink {
            counts_by_day: BTreeMap::from([(d1, 100), (d2, 99), (d3, 100)]),
            queried_windows: StdMutex::new(Vec::new()),
        });
        let cfg = DrainerConfig {
            slice_window: Duration::hours(24),
            sleep_on_backoff: false,
            parity_flush_wait: StdDuration::from_millis(30),
            parity_flush_poll_interval: StdDuration::from_millis(10),
            ..Default::default()
        };
        let drainer_a =
            BackgroundSyncDrainer::new(store_a.clone(), source_a.clone(), sink_a.clone(), cfg.clone());
        let outcome_a = drainer_a.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome_a,
            SliceOutcome::Completed {
                decommission_verified: true,
                decommission_reclaim_bytes: 8_192,
                parity_days: 3,
                parity_mismatches: 0,
            }
        );
        // Every convergence poll after the initial full-range query must target ONLY d2!
        let windows = sink_a.queried_windows.lock().unwrap().clone();
        assert!(windows.len() >= 2, "expected initial query + >=1 lagging poll");
        for &(lo, hi) in &windows[1..] {
            assert_eq!(lo, Utc.with_ymd_and_hms(2026, 11, 24, 0, 0, 0).unwrap());
            assert_eq!(hi, Utc.with_ymd_and_hms(2026, 11, 25, 0, 0, 0).unwrap());
        }
        assert_eq!(*source_a.distinct_probed_days.lock().unwrap(), vec![d2]);

        // Case B (Fail-Closed): ClickHouse has 1 duplicate id (raw=100, distinct=99), AND
        // nanostore genuinely lost 1 distinct row (ns=98) -> MUST FAIL CLOSED!
        let store_b = Arc::new(InMemoryStorageMigrationStore::new());
        let job_b = store_b
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 300,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let mut ready_b = job_b.clone();
        ready_b.min_ts_migrated = floor;
        store_b.seed_job(ready_b);

        let source_b = Arc::new(DuplicateIdAwareSource {
            daily_ch: vec![(d1, 100), (d2, 100), (d3, 100)],
            distinct_by_day: BTreeMap::from([(d2, (100, 99))]),
            distinct_probed_days: StdMutex::new(Vec::new()),
        });
        let sink_b = Arc::new(WindowTrackingSink {
            counts_by_day: BTreeMap::from([(d1, 100), (d2, 98), (d3, 100)]),
            queried_windows: StdMutex::new(Vec::new()),
        });
        let drainer_b = BackgroundSyncDrainer::new(store_b.clone(), source_b, sink_b, cfg.clone());
        let outcome_b = drainer_b.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome_b,
            SliceOutcome::Completed {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
                parity_days: 3,
                parity_mismatches: 1,
            }
        );
        let failed_job = store_b.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(failed_job.status, MigrationStatus::Failed);
        assert!(!failed_job.decommission_verified);
        assert!(
            failed_job
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("2026-11-24: ch=99, ns=98, delta=-1"),
            "unexpected failure detail: {:?}",
            failed_job.last_error
        );

        // Case C (Fable C2 Fail-Closed): Day has 1 dead-lettered row AND ClickHouse has a duplicate
        // ID (raw=3, distinct=2, dead_letter=1, ns=1 because 1 valid row was lost). Reconciling
        // distinct_ch against raw dead-letter would compute `2 - 1 == 1` and FALSE-PASS!
        // MUST skip duplicate-ID reconciliation on dead-lettered days and FAIL CLOSED!
        let store_c = Arc::new(InMemoryStorageMigrationStore::new());
        let job_c = store_c
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 203,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let mut ready_c = job_c.clone();
        ready_c.min_ts_migrated = floor;
        store_c.seed_job(ready_c);

        let source_c = Arc::new(DuplicateIdAwareSource {
            daily_ch: vec![(d1, 100), (d2, 3), (d3, 100)],
            distinct_by_day: BTreeMap::from([(d2, (3, 2))]),
            distinct_probed_days: StdMutex::new(Vec::new()),
        });
        let sink_c = Arc::new(WindowTrackingSink {
            counts_by_day: BTreeMap::from([(d1, 100), (d2, 1), (d3, 100)]),
            queried_windows: StdMutex::new(Vec::new()),
        });
        let drainer_c =
            BackgroundSyncDrainer::new(store_c.clone(), source_c.clone(), sink_c, cfg.clone())
                .with_bad_row_policy(BadRowPolicy::tolerant(5, 0.50));
        drainer_c
            .commit_slice_dead_letters(
                "default",
                "ocsf_logs",
                1,
                BTreeMap::from([(d2, 1)]),
                Vec::new(),
            )
            .await;
        let outcome_c = drainer_c.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome_c,
            SliceOutcome::Completed {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
                parity_days: 3,
                parity_mismatches: 1,
            }
        );
        assert!(
            source_c.distinct_probed_days.lock().unwrap().is_empty(),
            "dead-lettered day must NOT invoke distinct-ID reconciliation"
        );

        // Case D (Fable H5 Fail-Closed): ClickHouse TTL dropped 1 row between `query_daily_counts`
        // (raw=100) and `query_distinct_day_count` (probe_raw=99, probe_distinct=99). Because
        // `probe_raw != baseline_raw`, TTL expiration must NEVER masquerade as a duplicate ID!
        let store_d = Arc::new(InMemoryStorageMigrationStore::new());
        let job_d = store_d
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 300,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let mut ready_d = job_d.clone();
        ready_d.min_ts_migrated = floor;
        store_d.seed_job(ready_d);

        let source_d = Arc::new(DuplicateIdAwareSource {
            daily_ch: vec![(d1, 100), (d2, 100), (d3, 100)],
            distinct_by_day: BTreeMap::from([(d2, (99, 99))]),
            distinct_probed_days: StdMutex::new(Vec::new()),
        });
        let sink_d = Arc::new(WindowTrackingSink {
            counts_by_day: BTreeMap::from([(d1, 100), (d2, 99), (d3, 100)]),
            queried_windows: StdMutex::new(Vec::new()),
        });
        let drainer_d = BackgroundSyncDrainer::new(store_d.clone(), source_d, sink_d, cfg);
        let outcome_d = drainer_d.drain_one_slice("default", "ocsf_logs").await.unwrap();
        assert_eq!(
            outcome_d,
            SliceOutcome::Completed {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
                parity_days: 3,
                parity_mismatches: 1,
            }
        );

        // Case E (Fable rc.7 H1): persistent live parity `Err` (e.g. corrupt segment returning
        // `PARTIAL_RESULTS_DEGRADED` on every attempt) must retry a bounded 3 times in-place and
        // then mark the job `Failed` with `last_error` so the 30s supervisor stops looping.
        struct AlwaysDegradedParitySink {
            attempts: std::sync::atomic::AtomicUsize,
        }
        #[async_trait]
        impl NanostoreReplaySink for AlwaysDegradedParitySink {
            async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
                Ok(NanostoreHealth::ok())
            }
            async fn ingest_replay_batch(
                &self,
                batch: ReplayBatch,
            ) -> Result<ReplayIngestResult, StorageMigrationError> {
                Ok(ReplayIngestResult {
                    accepted: batch.events.len(),
                    bytes_sent: batch.ndjson_bytes.len(),
                    ..Default::default()
                })
            }
            async fn query_daily_counts(
                &self,
                _tenant_id: &str,
                _from_ts: DateTime<Utc>,
                _to_ts: DateTime<Utc>,
            ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                Err(StorageMigrationError::Nanostore(
                    "PARTIAL_RESULTS_DEGRADED: Skipped 1 corrupt segment".to_string(),
                ))
            }
        }
        let store_e = Arc::new(InMemoryStorageMigrationStore::new());
        let job_e = store_e
            .upsert_start_job(StartMigrationParams {
                tenant_id: "default".to_string(),
                source_table: "ocsf_logs".to_string(),
                cutover_ts: cutover,
                retention_floor_ts: floor,
                total_estimated_rows: 300,
                max_eps: Some(50_000),
                max_mb_per_sec: Some(500),
            })
            .await
            .unwrap();
        let mut ready_e = job_e.clone();
        ready_e.min_ts_migrated = floor;
        store_e.seed_job(ready_e);
        let source_e = Arc::new(DuplicateIdAwareSource {
            daily_ch: vec![(d1, 100), (d2, 100), (d3, 100)],
            distinct_by_day: BTreeMap::new(),
            distinct_probed_days: StdMutex::new(Vec::new()),
        });
        let sink_e = Arc::new(AlwaysDegradedParitySink {
            attempts: std::sync::atomic::AtomicUsize::new(0),
        });
        let drainer_e = BackgroundSyncDrainer::new(
            store_e.clone(),
            source_e,
            sink_e.clone(),
            DrainerConfig {
                slice_window: Duration::hours(24),
                sleep_on_backoff: false,
                ..Default::default()
            },
        );
        let err_e = drainer_e
            .drain_one_slice("default", "ocsf_logs")
            .await
            .expect_err("persistent degraded parity must return Err");
        assert!(err_e.to_string().contains("PARTIAL_RESULTS_DEGRADED"));
        assert_eq!(
            sink_e.attempts.load(Ordering::SeqCst),
            3,
            "decommission gate must retry transiently up to 3 attempts before failing"
        );
        let failed_e = store_e.get_job("default", "ocsf_logs").await.unwrap().unwrap();
        assert_eq!(failed_e.status, MigrationStatus::Failed);
        assert!(!failed_e.decommission_verified);
        assert!(
            failed_e
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("PARTIAL_RESULTS_DEGRADED"),
            "job must record last_error on persistent parity failure: {:?}",
            failed_e.last_error
        );
    }

    #[test]
    fn ws3_p1_6_nanostore_http_config_parses_multinode_failover_urls() {
        let cfg = NanostoreHttpConfig {
            base_url: "http://ingest-1:18080/, http://ingest-2:18080 http://ingest-1:18080".into(),
            ingest_token: None,
            internal_control_token: None,
            search_base_url: None,
            search_api_key: None,
            timeout_secs: 5,
        };
        assert_eq!(
            cfg.effective_base_urls(),
            vec![
                "http://ingest-1:18080".to_string(),
                "http://ingest-2:18080".to_string(),
            ]
        );
    }
}
