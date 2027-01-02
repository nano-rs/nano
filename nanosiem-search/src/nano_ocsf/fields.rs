// SPDX-License-Identifier: AGPL-3.0-or-later

//! OCSF 1.9/2.0+ field normalization, legacy UDM query alias resolution, and UI row formatting
//! for `nano-ocsf`.
//!
//! Per `CLAUDE.md` backward-compatibility guarantees:
//! - [`map_udm_to_ocsf_field`] transparently maps canonical engine/system aliases (`timestamp`/
//!   `_time`/`time` → `event_time_ms`, `id`/`_id` → `_id`, `_raw` → `raw_data`,
//!   `sourcetype` → `source_type`) AND legacy user-typed UDM field aliases (`src_ip` →
//!   `src_endpoint.ip`, `dest_ip` → `dst_endpoint.ip`, `user` → `actor.user.name` / `user.name`,
//!   `host` → `device.hostname`, `process_name` → `process.name`, `command_line` →
//!   `process.cmd_line`, `url` → `http_request.url.url_string`,
//!   `domain` → `query.hostname`, `ext.*` → `unmapped.*`, etc.) while passing every native OCSF
//!   1.9/2.0+ dotted path straight through untouched.
//! - [`udm_filter_candidate_fields`] expands class-split legacy aliases (`user`, `domain`,
//!   `action`) and dual-field ID lookups (`id`/`_id` → `_id` + `metadata.uid`) across relevant
//!   OCSF paths on cross-class searches while preserving single-path lookup for native OCSF paths.
//! - [`format_ocsf_row_for_ui`] and [`format_ocsf_row_for_ui_owned`] emit clean pure OCSF 1.9+
//!   rows without injecting UDM alias keys, fabricated `message` strings, or internal storage
//!   columns.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub use nanosiem_rules::detection::nano_signals::finding_2004::map_udm_to_ocsf_field;

/// Class-aware OCSF field resolution for legacy UDM aliases.
///
/// - On OCSF Authentication (`3002`) and Authorize Session (`3003`), the account lives in
///   `user.name` rather than `actor.user.name`.
/// - On OCSF HTTP Activity (`4002`), `domain` resolves to `http_request.url.hostname` rather than
///   DNS `query.hostname`.
pub fn map_udm_to_ocsf_field_for_class(
    field: &str,
    class_uid_hint: Option<u32>,
) -> Cow<'_, str> {
    let trimmed = field.trim();
    if matches!(class_uid_hint, Some(3002 | 3003))
        && (trimmed.eq_ignore_ascii_case("user")
            || trimmed.eq_ignore_ascii_case("username")
            || trimmed.eq_ignore_ascii_case("src_user"))
    {
        return Cow::Borrowed("user.name");
    }
    if matches!(class_uid_hint, Some(4002)) && trimmed.eq_ignore_ascii_case("domain") {
        return Cow::Borrowed("http_request.url.hostname");
    }
    map_udm_to_ocsf_field(field)
}

/// Return all OCSF candidate column paths a filter predicate field should match against.
///
/// For cross-class searches (no pinned `class_uid`):
/// - Legacy `user` / `username` / `src_user` expands to BOTH `actor.user.name` (Process/Network/API)
///   and `user.name` (Authentication 3002 / Authorize Session 3003).
/// - Legacy `domain` expands to BOTH `query.hostname` (DNS 4003) and `http_request.url.hostname`
///   (HTTP 4002).
/// Native OCSF paths (`user.name`, `actor.user.name`, `query.hostname`, etc.) always remain a
/// single exact path.
pub fn udm_filter_candidate_fields(
    field: &str,
    class_uid_hint: Option<u32>,
) -> Vec<Cow<'_, str>> {
    // R3-a4-7: one table for the adapter and Tier-0 / npl.rs, so a legacy name matches the
    // same events in every path.
    if let Some(paths) = nano_spool::detection::legacy_alias_candidates(field, class_uid_hint) {
        return paths.into_iter().map(Cow::Borrowed).collect();
    }
    vec![map_udm_to_ocsf_field_for_class(field, class_uid_hint)]
}

/// Format Unix epoch milliseconds into canonical ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`).
pub fn format_epoch_ms_rfc3339(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_millis(0).expect("unix epoch"))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Internal storage-only / synthetic predicate columns that must not leak onto UI event rows.
pub(crate) fn is_internal_storage_column(key: &str) -> bool {
    matches!(
        key,
        "_id" | "event_time_ms" | "ingest_time_ms" | "_json_meta" | "unmapped_tail"
    ) || key.starts_with("__nano_pred_")
}

/// Format an execution row (`BTreeMap<String, Value>`) from `nano-spool` as a clean
/// 100% pure OCSF 1.9+ row for the NanoSIEM React UI.
///
/// - When `is_raw_events == true`: emits canonical top-level `id` (RFC 9562 UUIDv8),
///   `timestamp` (ISO-8601 UTC derived from `event_time_ms`), `source_type`, `class_uid`,
///   and every populated OCSF dotted column — with ZERO UDM aliases, ZERO fabricated
///   `message`, and ZERO internal storage columns (`_id`, `event_time_ms`, `ingest_time_ms`).
/// - When `is_raw_events == false`: preserves aggregated/tabular columns verbatim, adding
///   ISO-8601 `time_bucket` / `_time` alongside `_time_bucket_ms` on `timechart` rows.
pub fn format_ocsf_row_for_ui(
    row: &BTreeMap<String, Value>,
    is_raw_events: bool,
) -> Value {
    if !is_raw_events {
        let has_explicit_id = row.contains_key("id");
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            if !has_explicit_id && k == "_id" {
                obj.insert("id".to_string(), v.clone());
            } else {
                obj.insert(k.clone(), v.clone());
            }
        }
        if let Some(bucket_ms) = extract_i64(row, "_time_bucket_ms") {
            let iso = format_epoch_ms_rfc3339(bucket_ms);
            obj.entry("time_bucket".to_string())
                .or_insert_with(|| Value::String(iso.clone()));
            obj.entry("_time".to_string())
                .or_insert_with(|| Value::String(iso));
        }
        return Value::Object(obj);
    }

    let mut obj = Map::with_capacity(row.len() + 4);

    // 1. Copy all populated OCSF columns (skipping empty `""` fill placeholders from
    //    heterogeneous multi-class scans and internal storage columns).
    //    Empirical RC-6: strip Dremel storage `[]` markers (`evidences[].file.hashes` ->
    //    `evidences.file.hashes`) so UI rows never leak unqueryable bracketed column names.
    for (k, v) in row {
        if is_internal_storage_column(k) {
            continue;
        }
        if is_non_empty_value(v) {
            if k.contains("[]") {
                let norm = k.replace("[].", ".").replace("[]", "");
                obj.entry(norm).or_insert_with(|| v.clone());
            } else {
                obj.insert(k.clone(), v.clone());
            }
        }
    }

    // 2. Canonical top-level `id` (prefer RFC 9562 UUIDv8 in `_id`, then `id`, then `metadata.uid`).
    let id = first_non_empty_str(row, &["_id", "id", "metadata.uid"])
        .unwrap_or("")
        .to_string();
    obj.insert("id".to_string(), Value::String(id));

    // 3. Canonical top-level `timestamp` (ISO-8601 UTC derived from `event_time_ms`).
    let timestamp = if let Some(ms) =
        extract_i64(row, "event_time_ms").or_else(|| extract_i64(row, "time"))
    {
        format_epoch_ms_rfc3339(ms)
    } else if let Some(ts_str) = first_non_empty_str(row, &["timestamp", "_time"]) {
        ts_str.to_string()
    } else {
        format_epoch_ms_rfc3339(0)
    };
    obj.insert("timestamp".to_string(), Value::String(timestamp));

    // 4. Canonical top-level `source_type` & `class_uid`.
    let source_type = first_non_empty_str(row, &["source_type", "_source_type", "metadata.log_source"])
        .unwrap_or("")
        .to_string();
    obj.insert("source_type".to_string(), Value::String(source_type));

    let class_uid = extract_i64(row, "class_uid")
        .or_else(|| extract_i64(row, "_class_uid"))
        .unwrap_or(0);
    obj.insert("class_uid".to_string(), Value::Number(class_uid.into()));

    // Note: `message` is optional in OCSF and is preserved verbatim ONLY if the event itself
    // contained a non-empty `message` field (copied in step 1). Never fabricate one.

    Value::Object(obj)
}

/// Translate internal storage column names in a `column_order` list to the UI
/// field names emitted by [`format_ocsf_row_for_ui_owned`] (preserving exact
/// user-declared column positions, e.g. `| table timestamp, id, activity_name`
/// maps `event_time_ms` -> `timestamp` and `_id` -> `id` in their original slots).
pub fn normalize_ui_column_order(columns: Vec<String>) -> Vec<String> {
    let has_explicit_ts = columns.iter().any(|c| c == "timestamp");
    let has_explicit_id = columns.iter().any(|c| c == "id");
    let mut out = Vec::with_capacity(columns.len());
    for col in columns {
        let mapped = match col.as_str() {
            "event_time_ms" if !has_explicit_ts => "timestamp".to_string(),
            "_id" if !has_explicit_id => "id".to_string(),
            s if s.contains("[]") => s.replace("[].", ".").replace("[]", ""),
            _ => col,
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    out
}

/// Translate internal `_id` -> `id` in aggregated `column_order` lists (e.g. `stats count by id`,
/// `top id`) without rewriting `event_time_ms` on non-table aggregations (NAN-6241).
pub fn normalize_ui_id_column_order(columns: Vec<String>) -> Vec<String> {
    if columns.iter().any(|c| c == "id") || !columns.iter().any(|c| c == "_id") {
        return columns;
    }
    let mut out = Vec::with_capacity(columns.len());
    for col in columns {
        let mapped = if col == "_id" {
            "id".to_string()
        } else {
            col
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    out
}

/// Move-semantics counterpart to [`format_ocsf_row_for_ui`] that consumes an owned
/// `BTreeMap<String, Value>` directly into a `serde_json::Map` without cloning keys or values,
/// avoiding triple-buffering on large result pages.
pub fn format_ocsf_row_for_ui_owned(
    row: BTreeMap<String, Value>,
    is_raw_events: bool,
) -> Value {
    if !is_raw_events {
        let bucket_ms = extract_i64(&row, "_time_bucket_ms");
        let has_explicit_id = row.contains_key("id");
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            if !has_explicit_id && k == "_id" {
                obj.insert("id".to_string(), v);
            } else {
                obj.insert(k, v);
            }
        }
        if let Some(ms) = bucket_ms {
            let iso = format_epoch_ms_rfc3339(ms);
            obj.entry("time_bucket".to_string())
                .or_insert_with(|| Value::String(iso.clone()));
            obj.entry("_time".to_string())
                .or_insert_with(|| Value::String(iso));
        }
        return Value::Object(obj);
    }

    let id = first_non_empty_str(&row, &["_id", "id", "metadata.uid"])
        .unwrap_or("")
        .to_string();
    let timestamp = if let Some(ms) =
        extract_i64(&row, "event_time_ms").or_else(|| extract_i64(&row, "time"))
    {
        format_epoch_ms_rfc3339(ms)
    } else if let Some(ts_str) = first_non_empty_str(&row, &["timestamp", "_time"]) {
        ts_str.to_string()
    } else {
        format_epoch_ms_rfc3339(0)
    };
    let source_type = first_non_empty_str(&row, &["source_type", "_source_type", "metadata.log_source"])
        .unwrap_or("")
        .to_string();
    let class_uid = extract_i64(&row, "class_uid")
        .or_else(|| extract_i64(&row, "_class_uid"))
        .unwrap_or(0);

    let mut obj = Map::with_capacity(row.len() + 4);
    for (k, v) in row {
        if is_internal_storage_column(&k) {
            continue;
        }
        if is_non_empty_value(&v) {
            if k.contains("[]") {
                let norm = k.replace("[].", ".").replace("[]", "");
                obj.entry(norm).or_insert(v);
            } else {
                obj.insert(k, v);
            }
        }
    }
    obj.insert("id".to_string(), Value::String(id));
    obj.insert("timestamp".to_string(), Value::String(timestamp));
    obj.insert("source_type".to_string(), Value::String(source_type));
    obj.insert("class_uid".to_string(), Value::Number(class_uid.into()));
    Value::Object(obj)
}

fn is_non_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn first_non_empty_str<'a>(row: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(Value::String(s)) = row.get(k) {
            if !s.is_empty() {
                return Some(s.as_str());
            }
        }
    }
    None
}

fn extract_i64(row: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    match row.get(key)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn r2_review_tier0_legacy_alias_table_matches_search_table() {
        // Tier-0 resolves legacy names with its own copy in nano-spool (it cannot depend on
        // this crate). Every name it maps must map the same way here.
        for k in nano_spool::detection::LEGACY_ALIAS_KEYS {
            let engine = nano_spool::detection::legacy_alias_to_ocsf(k).unwrap();
            assert_eq!(map_udm_to_ocsf_field(k), engine, "legacy name `{k}` drifted");
        }
    }

    #[test]
    fn maps_system_and_udm_aliases_while_preserving_native_ocsf_paths() {
        let system_and_udm_cases = [
            ("timestamp", "event_time_ms"),
            ("_time", "event_time_ms"),
            ("time", "event_time_ms"),
            ("id", "_id"),
            ("_id", "_id"),
            ("sourcetype", "source_type"),
            ("_raw", "raw_data"),
            ("src_ip", "src_endpoint.ip"),
            ("dest_ip", "dst_endpoint.ip"),
            ("dst_ip", "dst_endpoint.ip"),
            ("src_port", "src_endpoint.port"),
            ("dest_port", "dst_endpoint.port"),
            ("dst_port", "dst_endpoint.port"),
            ("user", "actor.user.name"),
            ("host", "device.hostname"),
            ("hostname", "device.hostname"),
            ("src_host", "device.hostname"),
            ("dest_host", "dst_endpoint.hostname"),
            ("process_name", "process.name"),
            ("command_line", "process.cmd_line"),
            ("action", "action"),
            ("status", "status"),
            ("url", "http_request.url.url_string"),
            ("domain", "query.hostname"),
            ("bytes_in", "traffic.bytes_in"),
            ("bytes_out", "traffic.bytes_out"),
            ("file_path", "file.path"),
            ("file_name", "file.name"),
            ("file_hash", "file.hashes.value"),
            ("prevalence_dest_ip", "prevalence_dst_ip"),
            ("prevalence_dest_domain", "prevalence_domain"),
            ("prevalence_process_hash", "prevalence_file_hash"),
            ("ext.custom_id", "unmapped.custom_id"),
        ];
        for (alias, expected) in system_and_udm_cases {
            assert_eq!(
                map_udm_to_ocsf_field(alias),
                expected,
                "unexpected mapping for `{alias}`"
            );
        }

        // Class-aware resolution for `user` (3002/3003 auth -> user.name; 1007 -> actor.user.name)
        assert_eq!(map_udm_to_ocsf_field_for_class("user", Some(3002)), "user.name");
        assert_eq!(map_udm_to_ocsf_field_for_class("user", Some(3003)), "user.name");
        assert_eq!(map_udm_to_ocsf_field_for_class("user", Some(1007)), "actor.user.name");
        assert_eq!(
            udm_filter_candidate_fields("user", None)
                .into_iter()
                .map(Cow::into_owned)
                .collect::<Vec<_>>(),
            vec!["actor.user.name", "user.name"]
        );
        assert_eq!(
            map_udm_to_ocsf_field_for_class("domain", Some(4002)),
            "http_request.url.hostname"
        );
        assert_eq!(
            udm_filter_candidate_fields("domain", None)
                .into_iter()
                .map(Cow::into_owned)
                .collect::<Vec<_>>(),
            vec!["query.hostname", "http_request.url.hostname"]
        );

        // Native OCSF 1.9/2.0+ paths pass through untouched.
        for native in [
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "dst_endpoint.location.country_name",
            "process.name",
            "process.cmd_line",
            "unmapped.vendor_field",
            "class_uid",
            "source_type",
            "user.name",
            "actor.user.name",
            "event_time_ms",
            "metadata.uid",
            "query.hostname",
            "http_request.url.url_string",
        ] {
            let mapped = map_udm_to_ocsf_field(native);
            assert!(matches!(mapped, Cow::Borrowed(_)));
            assert_eq!(mapped, native);
            let cands = udm_filter_candidate_fields(native, None);
            assert_eq!(cands.len(), 1);
            assert_eq!(cands[0], native);
        }
    }

    #[test]
    fn formats_pure_ocsf_row_without_udm_aliases_or_fabricated_message() {
        let mut row = BTreeMap::new();
        row.insert(
            "_id".into(),
            json!("0192a3b4-c5d6-8000-8000-000000000001"),
        );
        row.insert("event_time_ms".into(), json!(1_787_048_100_000i64));
        row.insert("ingest_time_ms".into(), json!(1_787_048_100_500i64));
        row.insert("source_type".into(), json!("windows_sysmon_ocsf"));
        row.insert("class_uid".into(), json!(1007));
        row.insert("src_endpoint.ip".into(), json!("10.0.0.15"));
        row.insert("dst_endpoint.ip".into(), json!("8.8.8.8"));
        row.insert("device.hostname".into(), json!("WKS-01"));
        row.insert("actor.user.name".into(), json!("alice"));
        row.insert("process.name".into(), json!("powershell.exe"));
        row.insert(
            "process.cmd_line".into(),
            json!("powershell.exe -enc SQBFAFgA"),
        );
        row.insert("activity_name".into(), json!("Launch"));
        row.insert("status".into(), json!("Success"));
        row.insert("empty_col".into(), json!(""));

        let ui = format_ocsf_row_for_ui(&row, true);
        assert_eq!(ui["id"], "0192a3b4-c5d6-8000-8000-000000000001");
        assert_eq!(ui["timestamp"], "2026-08-18T10:15:00.000Z");
        assert_eq!(ui["source_type"], "windows_sysmon_ocsf");
        assert_eq!(ui["class_uid"], 1007);
        assert_eq!(ui["src_endpoint.ip"], "10.0.0.15");
        assert_eq!(ui["process.cmd_line"], "powershell.exe -enc SQBFAFgA");
        // No fabricated message when event has no message
        assert!(ui.get("message").is_none());
        // No UDM convenience aliases injected
        for udm_key in [
            "src_ip",
            "dest_ip",
            "src_host",
            "user",
            "process_name",
            "command_line",
            "action",
            "file_name",
            "file_path",
        ] {
            assert!(ui.get(udm_key).is_none(), "UDM alias `{udm_key}` must not be emitted");
        }
        // Internal storage columns & empty fill placeholders omitted
        assert!(ui.get("empty_col").is_none());
        assert!(ui.get("_id").is_none());
        assert!(ui.get("event_time_ms").is_none());
        assert!(ui.get("ingest_time_ms").is_none());
    }

    #[test]
    fn preserves_real_ocsf_message_when_present() {
        let mut row = BTreeMap::new();
        row.insert("metadata.uid".into(), json!("auth-uid-1"));
        row.insert("event_time_ms".into(), json!(1_787_048_100_000i64));
        row.insert("source_type".into(), json!("okta_ocsf"));
        row.insert("class_uid".into(), json!(3002));
        row.insert("user.name".into(), json!("bob@corp.example"));
        row.insert("message".into(), json!("User login succeeded"));
        row.insert("raw_data".into(), json!(r#"{"actor":"bob"}"#));

        let ui = format_ocsf_row_for_ui(&row, true);
        assert_eq!(ui["id"], "auth-uid-1");
        assert_eq!(ui["user.name"], "bob@corp.example");
        assert_eq!(ui["message"], "User login succeeded");
        assert!(ui.get("user").is_none());
    }

    #[test]
    fn formats_timechart_row_preserving_columns_and_adding_iso_bucket() {
        let mut row = BTreeMap::new();
        row.insert("_time_bucket_ms".into(), json!(1_787_048_100_000i64));
        row.insert("count".into(), json!(42));

        let ui = format_ocsf_row_for_ui(&row, false);
        assert_eq!(ui["_time_bucket_ms"], 1_787_048_100_000i64);
        assert_eq!(ui["time_bucket"], "2026-08-18T10:15:00.000Z");
        assert_eq!(ui["_time"], "2026-08-18T10:15:00.000Z");
        assert_eq!(ui["count"], 42);
    }

    #[test]
    fn normalize_ui_column_order_preserves_timestamp_position() {
        let cols = vec![
            "event_time_ms".to_string(),
            "activity_name".to_string(),
            "status".to_string(),
            "user.name".to_string(),
        ];
        assert_eq!(
            normalize_ui_column_order(cols),
            vec!["timestamp", "activity_name", "status", "user.name"]
        );
    }

    #[test]
    fn maps_bare_non_colliding_vendor_fields_to_unmapped_and_guards_collisions() {
        // Non-colliding bare vendor names (flat & nested) map to `unmapped.*`.
        assert_eq!(
            map_udm_to_ocsf_field("gcp_resource_type"),
            "unmapped.gcp_resource_type"
        );
        assert_eq!(
            map_udm_to_ocsf_field("jsonPayload.backendTargetProjectNumber"),
            "unmapped.jsonPayload.backendTargetProjectNumber"
        );
        assert_eq!(
            map_udm_to_ocsf_field("event_data.TargetUserName"),
            "unmapped.event_data.TargetUserName"
        );
        // Explicit `unmapped.*` and `ext.*` remain 100% backward compatible.
        assert_eq!(
            map_udm_to_ocsf_field("unmapped.gcp_resource_type"),
            "unmapped.gcp_resource_type"
        );
        assert_eq!(
            map_udm_to_ocsf_field("ext.gcp_resource_type"),
            "unmapped.gcp_resource_type"
        );
        assert_eq!(
            map_udm_to_ocsf_field("unmapped.status"),
            "unmapped.status"
        );
        // Colliding OCSF / UDM / RBA fields MUST NOT map to `unmapped.*`.
        assert_eq!(map_udm_to_ocsf_field("user"), "actor.user.name");
        assert_eq!(map_udm_to_ocsf_field("status"), "status");
        assert_eq!(map_udm_to_ocsf_field("action"), "action");
        assert_eq!(map_udm_to_ocsf_field("src_ip"), "src_endpoint.ip");
        assert_eq!(map_udm_to_ocsf_field("risk_score"), "risk_score");
        assert_eq!(map_udm_to_ocsf_field("user.custom_tag"), "user.custom_tag");
    }

    #[test]
    fn cross_layer_collision_parity_across_fields_ocsf_profile_and_compat_adapter() {
        use nano_spool::query::compat::CompatAdapter;
        use nanosiem_core::schema::{OcsfProfile, SchemaProfile};

        // Every LHS alias mapped by `map_udm_to_ocsf_field`, every `normalize_field_name` alias
        // that resolves on OCSF, and every Tier-0 legacy alias MUST be marked colliding by BOTH
        // `OcsfProfile::bare_unmapped_collides` AND `!CompatAdapter::is_bare_unmapped_fallback_eligible`.
        let aliases_to_pin = [
            // System & operational
            "timestamp", "_time", "time", "time_dt", "id", "_id", "source_type", "sourcetype",
            "_raw", "raw_data", "message", "class_uid",
            // Network / host / identity / process / file / HTTP / DNS / cloud / enrichment aliases
            "src_ip", "dest_ip", "dst_ip", "src_port", "dest_port", "dst_port",
            "src_host", "dest_host", "dst_host", "host", "hostname", "user", "username",
            "src_user", "dest_user", "target_user", "process_name", "command_line",
            "cmd_line", "cmdline", "parent_process_name", "parent_command_line",
            "process", "parent_process", "pid", "ppid", "action", "status", "severity",
            "auth_result", "auth_type", "event_type", "url", "url_path", "http_host",
            "http_method", "http_user_agent", "http_referrer", "referrer", "referer",
            "http_status", "http_status_code", "domain", "query", "dns_query", "dns_response",
            "dns_answer", "bytes_in", "bytes_out", "file_path", "file_name", "file_hash",
            "process_hash", "cloud_provider", "cloud_region", "cloud_account_id", "cloud_service",
            "api_operation", "event_code", "event_id", "eventid", "service_name",
            "method", "request_method", "http_response_code", "resp_code", "response_code",
            "outcome", "uri", "useragent", "filename", "filepath", "source_ip",
            "destination", "destination_ip", "dest_hostname", "src_hostname",
            "src_address", "dest_address", "source_port", "destination_port",
            "source_mac", "destination_mac",
            "enriched_src_country", "enriched_dest_country", "enriched_dst_country",
            "enriched_src_country_name", "enriched_dest_country_name", "enriched_dst_country_name",
            "enriched_src_asn", "enriched_dest_asn", "enriched_dst_asn",
            "enriched_src_as_name", "enriched_dest_as_name", "enriched_dst_as_name",
            "prevalence_dest_ip", "prevalence_dest_domain", "prevalence_process_hash",
            "risk_score", "raw_risk_score", "risk_entity", "risk_level", "risk_factors",
        ];

        for alias in aliases_to_pin
            .into_iter()
            .chain(nano_spool::detection::LEGACY_ALIAS_KEYS.iter().copied())
        {
            assert!(
                OcsfProfile::bare_unmapped_collides(alias),
                "OcsfProfile::bare_unmapped_collides({alias}) must be true"
            );
            assert!(
                !CompatAdapter::is_bare_unmapped_fallback_eligible(alias),
                "CompatAdapter::is_bare_unmapped_fallback_eligible({alias}) must be false"
            );
            let mapped = map_udm_to_ocsf_field(alias);
            assert!(
                !mapped.starts_with("unmapped."),
                "map_udm_to_ocsf_field({alias}) must not map colliding alias to unmapped.* (got {mapped})"
            );
        }

        // Every promoted OCSF column in OcsfProfile::fields() MUST also agree!
        let profile = OcsfProfile::new();
        for f in profile.fields() {
            assert!(
                OcsfProfile::bare_unmapped_collides(f.name),
                "promoted column {} must collide",
                f.name
            );
            assert!(
                !CompatAdapter::is_bare_unmapped_fallback_eligible(f.name),
                "promoted column {} must not be bare-unmapped eligible in CompatAdapter",
                f.name
            );
        }

        // Non-colliding vendor keys MUST agree in the positive direction across all 3 layers!
        for bare in [
            "gcp_resource_type",
            "jsonPayload.backendTargetProjectNumber",
            "event_data.TargetUserName",
            "rare_vendor_key",
            "client_ip",
            "task",
        ] {
            assert!(!OcsfProfile::bare_unmapped_collides(bare), "{bare}");
            assert!(CompatAdapter::is_bare_unmapped_fallback_eligible(bare), "{bare}");
            assert_eq!(map_udm_to_ocsf_field(bare), format!("unmapped.{bare}"));
        }
    }

    #[tokio::test]
    async fn nano_ocsf_backend_bare_vs_unmapped_vendor_parity_e2e() {
        use crate::handlers::search::{FieldStatsRequest, FieldValuesRequest};
        use crate::nano_ocsf::backend::NanoOcsfBackend;
        use chrono::{TimeZone, Utc};
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::{SearchRequest, TimeRangeInput};

        let dir = std::env::temp_dir().join(format!(
            "bare_vendor_parity_e2e_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now_ms: i64 = 1_767_560_000_000;

        let mut recs = Vec::with_capacity(6);
        for i in 0..6usize {
            let ts = now_ms - ((6 - i) as i64) * 1_000;
            let rtype = if i < 4 { "gce_instance" } else { "gke_cluster" };
            let proj = if i < 2 { "projects/1001" } else { "projects/2002" };
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 6003, 1, i as u64 + 1),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 6003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "gcp_audit".to_string(),
                wire_bytes: 256,
                payload: json!({
                    "class_uid": 6003,
                    "status": "Success",
                    "actor": { "user": { "name": "alice" } },
                    "unmapped": {
                        "gcp_resource_type": rtype,
                        "jsonPayload": { "backendTargetProjectNumber": proj },
                        "status": "vendor_only_status"
                    }
                }),
                matched_rule_ids: Vec::new(),
            });
        }

        let seg_path = dir.join("seg_bare_vendor.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            recs,
            WriterConfig {
                segment_id: "seg_bare_vendor".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_bare_vendor.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = std::sync::Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let start = Utc.timestamp_millis_opt(now_ms - 60_000).unwrap();
        let end = Utc.timestamp_millis_opt(now_ms + 60_000).unwrap();
        let tr = TimeRangeInput::new(start, end);
        let scope = ScopeSet::unrestricted();

        let run = |q: &str| {
            let backend = std::sync::Arc::clone(&backend);
            let tr = tr.clone();
            let scope = scope.clone();
            let q = q.to_string();
            async move {
                let req = SearchRequest {
                    query: q,
                    time_range: tr,
                    limit: Some(50),
                    offset: Some(0),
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
                backend.execute_search(&req, &scope).await.unwrap()
            }
        };

        // 1. WHERE operators: =, !=, wildcard, regex, IN, exists, nested dotted path
        for (bare, pref, expected_len) in [
            (
                r#"gcp_resource_type="gce_instance""#,
                r#"unmapped.gcp_resource_type="gce_instance""#,
                4usize,
            ),
            (
                r#"gcp_resource_type!="gce_instance""#,
                r#"unmapped.gcp_resource_type!="gce_instance""#,
                2usize,
            ),
            (
                r#"gcp_resource_type="gce_*""#,
                r#"unmapped.gcp_resource_type="gce_*""#,
                4usize,
            ),
            (
                r#"gcp_resource_type=/^gke_/"#,
                r#"unmapped.gcp_resource_type=/^gke_/"#,
                2usize,
            ),
            (
                r#"gcp_resource_type IN ("gce_instance", "gke_cluster")"#,
                r#"unmapped.gcp_resource_type IN ("gce_instance", "gke_cluster")"#,
                6usize,
            ),
            (
                r#"gcp_resource_type=*"#,
                r#"unmapped.gcp_resource_type=*"#,
                6usize,
            ),
            (
                r#"jsonPayload.backendTargetProjectNumber="projects/1001""#,
                r#"unmapped.jsonPayload.backendTargetProjectNumber="projects/1001""#,
                2usize,
            ),
        ] {
            let rb = run(bare).await;
            let rp = run(pref).await;
            assert_eq!(rb.results.len(), expected_len, "bare: {bare}");
            assert_eq!(rp.results.len(), expected_len, "prefixed: {pref}");
        }

        // 2. Pipeline commands: stats, top, rare, table, fields, sort, where, eval
        let stats_bare = run("* | stats count by gcp_resource_type | sort -count").await;
        let stats_pref = run("* | stats count by unmapped.gcp_resource_type | sort -count").await;
        assert_eq!(stats_bare.results, stats_pref.results);
        assert_eq!(stats_bare.results.len(), 2);
        assert_eq!(stats_bare.results[0]["count"].as_u64(), Some(4));

        let top_bare = run("* | top gcp_resource_type").await;
        let top_pref = run("* | top unmapped.gcp_resource_type").await;
        assert_eq!(top_bare.results, top_pref.results);
        assert_eq!(top_bare.results.len(), 2);

        let rare_bare = run("* | rare gcp_resource_type").await;
        let rare_pref = run("* | rare unmapped.gcp_resource_type").await;
        assert_eq!(rare_bare.results, rare_pref.results);
        assert_eq!(rare_bare.results[0]["count"].as_u64(), Some(2));

        let table_bare = run("* | table gcp_resource_type | sort gcp_resource_type").await;
        let table_pref =
            run("* | table unmapped.gcp_resource_type | sort unmapped.gcp_resource_type").await;
        assert_eq!(table_bare.results, table_pref.results);
        assert_eq!(table_bare.results.len(), 6);

        let fields_bare = run("* | fields gcp_resource_type").await;
        let fields_pref = run("* | fields unmapped.gcp_resource_type").await;
        assert_eq!(fields_bare.results.len(), 6);
        assert_eq!(fields_bare.results.len(), fields_pref.results.len());

        let where_bare = run(r#"* | where gcp_resource_type="gke_cluster""#).await;
        let where_pref = run(r#"* | where unmapped.gcp_resource_type="gke_cluster""#).await;
        assert_eq!(where_bare.results.len(), 2);
        assert_eq!(where_pref.results.len(), 2);

        let eval_bare =
            run(r#"* | eval x=gcp_resource_type | where x="gce_instance" | stats count by x"#).await;
        let eval_pref = run(
            r#"* | eval x=unmapped.gcp_resource_type | where x="gce_instance" | stats count by x"#,
        )
        .await;
        assert_eq!(eval_bare.results, eval_pref.results);
        assert_eq!(eval_bare.results[0]["count"].as_u64(), Some(4));

        // 3. Collision preservation: bare `status` reads OCSF `status`, NOT `unmapped.status`!
        let col_bare = run(r#"status="vendor_only_status""#).await;
        let col_pref = run(r#"unmapped.status="vendor_only_status""#).await;
        assert_eq!(col_bare.results.len(), 0);
        assert_eq!(col_pref.results.len(), 6);

        // 4. `field_values` parity for bare vs `unmapped.*` (flat AND nested)
        for (bare_f, pref_f) in [
            ("gcp_resource_type", "unmapped.gcp_resource_type"),
            (
                "jsonPayload.backendTargetProjectNumber",
                "unmapped.jsonPayload.backendTargetProjectNumber",
            ),
        ] {
            let vb = backend
                .field_values(
                    &FieldValuesRequest {
                        field: bare_f.to_string(),
                        query: "*".to_string(),
                        start,
                        end,
                        limit: 20,
                        dataset: None,
                    },
                    &scope,
                )
                .await
                .unwrap();
            let vp = backend
                .field_values(
                    &FieldValuesRequest {
                        field: pref_f.to_string(),
                        query: "*".to_string(),
                        start,
                        end,
                        limit: 20,
                        dataset: None,
                    },
                    &scope,
                )
                .await
                .unwrap();
            assert_eq!(vb.total_count, 6, "field_values total_count for {bare_f}");
            assert_eq!(vb.values.len(), vp.values.len(), "field_values len for {bare_f}");
            let bare_pairs: Vec<(&str, u64)> =
                vb.values.iter().map(|v| (v.value.as_str(), v.count)).collect();
            let pref_pairs: Vec<(&str, u64)> =
                vp.values.iter().map(|v| (v.value.as_str(), v.count)).collect();
            assert_eq!(bare_pairs, pref_pairs, "field_values parity for {bare_f}");
        }

        // 5. `field_stats` parity when columns request bare vs `unmapped.*`
        let sb = backend
            .field_stats_for_query(
                &FieldStatsRequest {
                    query: "*".to_string(),
                    start,
                    end,
                    request_id: None,
                    columns: Some(vec!["gcp_resource_type".to_string()]),
                    dataset: None,
                },
                &scope,
            )
            .await
            .unwrap();
        let sp = backend
            .field_stats_for_query(
                &FieldStatsRequest {
                    query: "*".to_string(),
                    start,
                    end,
                    request_id: None,
                    columns: Some(vec!["unmapped.gcp_resource_type".to_string()]),
                    dataset: None,
                },
                &scope,
            )
            .await
            .unwrap();
        assert_eq!(sb.fields.len(), sp.fields.len());
        assert_eq!(sb.fields[0].cardinality, sp.fields[0].cardinality);
        assert_eq!(sb.fields[0].cardinality, Some(2));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc3_ws2_fields_action_case_insensitive_and_rc6_bracket_normalization() {
        // 1. Empirical RC-4: native OCSF `action` is NOT hijacked to `activity_name`.
        assert_eq!(map_udm_to_ocsf_field("action"), "action");
        assert_eq!(map_udm_to_ocsf_field("ACTION"), "action");

        // 2. Case-insensitive fallback for known UDM aliases & OCSF paths, preserving
        //    exact casing for `unmapped.*` and bare vendor keys.
        assert_eq!(map_udm_to_ocsf_field("SRC_IP"), "src_endpoint.ip");
        assert_eq!(map_udm_to_ocsf_field("Process.Name"), "process.name");
        assert_eq!(
            map_udm_to_ocsf_field("unmapped.MixedCaseKey"),
            "unmapped.MixedCaseKey"
        );
        assert_eq!(
            map_udm_to_ocsf_field("CustomVendorKey"),
            "unmapped.CustomVendorKey"
        );

        // 3. Empirical RC-6: `format_ocsf_row_for_ui*` & `normalize_ui_column_order` strip
        //    Dremel storage `[]` markers (`evidences[].file.hashes.value` -> `evidences.file.hashes.value`).
        let mut raw = BTreeMap::new();
        raw.insert("_id".to_string(), Value::String("01960000-0000-7000-8000-000000000001".into()));
        raw.insert("event_time_ms".to_string(), Value::Number(1_770_000_000_000i64.into()));
        raw.insert(
            "evidences[].file.hashes.value".to_string(),
            Value::Array(vec![Value::String("abc123".into())]),
        );
        let ui = format_ocsf_row_for_ui(&raw, true);
        let obj = ui.as_object().unwrap();
        assert!(
            !obj.contains_key("evidences[].file.hashes.value"),
            "UI row must not leak literal [] keys: {obj:?}"
        );
        assert_eq!(
            obj.get("evidences.file.hashes.value"),
            Some(&Value::Array(vec![Value::String("abc123".into())]))
        );

        let ui_owned = format_ocsf_row_for_ui_owned(raw, true);
        let obj_owned = ui_owned.as_object().unwrap();
        assert!(!obj_owned.contains_key("evidences[].file.hashes.value"));
        assert_eq!(
            obj_owned.get("evidences.file.hashes.value"),
            Some(&Value::Array(vec![Value::String("abc123".into())]))
        );

        let cols = normalize_ui_column_order(vec![
            "event_time_ms".to_string(),
            "evidences[].file.hashes.value".to_string(),
        ]);
        assert!(cols.contains(&"timestamp".to_string()));
        assert!(cols.contains(&"evidences.file.hashes.value".to_string()));
        assert!(!cols.iter().any(|c| c.contains("[]")));
    }

    #[test]
    fn deviation_namespace_is_preserved_without_unmapped_prefix() {
        use nanosiem_core::schema::{DEVIATIONS_COLUMNS, DEVIATION_CLASS_UID};

        for &col in DEVIATIONS_COLUMNS {
            if !col.starts_with("deviation.") {
                continue;
            }
            assert_eq!(
                map_udm_to_ocsf_field(col),
                col,
                "map_udm_to_ocsf_field({col}) must NOT add unmapped. prefix"
            );
            assert_eq!(
                map_udm_to_ocsf_field_for_class(col, Some(DEVIATION_CLASS_UID)),
                col,
                "map_udm_to_ocsf_field_for_class({col}, 2099) must NOT add unmapped. prefix"
            );
            let cands = udm_filter_candidate_fields(col, Some(DEVIATION_CLASS_UID));
            assert_eq!(
                cands.iter().map(|c| c.as_ref()).collect::<Vec<_>>(),
                vec![col],
                "udm_filter_candidate_fields({col}) must stay exact"
            );
        }
        // Mixed-case known deviation columns canonicalize to lowercase `deviation.*` (never `unmapped.`).
        assert_eq!(
            map_udm_to_ocsf_field("DEVIATION.ORIGIN_SOURCE_TYPE"),
            "deviation.origin_source_type"
        );
        assert_eq!(
            map_udm_to_ocsf_field("Deviation.Relation"),
            "deviation.relation"
        );
        assert_eq!(
            map_udm_to_ocsf_field("Deviation.Subject"),
            "deviation.subject"
        );
    }

    #[tokio::test]
    async fn deviation_fields_e2e_stats_table_where_sort_eval_and_restricted_provenance() {
        use crate::nano_ocsf::backend::NanoOcsfBackend;
        use chrono::{TimeZone, Utc};
        use nano_spool::storage::{
            BehaviorRelation, DeviationRecord, ManifestCoordinator, ManifestSegmentEntry,
            SegmentWriter, WriterConfig,
        };
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::{SearchRequest, TimeRangeInput};
        use serde_json::json;

        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_p02_deviation_fields_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now_ms = 1_767_560_000_000i64;

        let mk_dev = |seq: u64,
                      offset_ms: i64,
                      rel: BehaviorRelation,
                      subj: &str,
                      obj: &str,
                      surprise: f64,
                      origin: &str| {
            DeviationRecord {
                tenant_id: "default".to_string(),
                event_time_ms: now_ms - offset_ms,
                ingest_time_ms: now_ms - offset_ms + 500,
                relation: rel,
                subject: subj.to_string(),
                object: obj.to_string(),
                observed: 3.0,
                expected: 0.05,
                peer_expected: 0.04,
                surprise_bits: surprise,
                active_days: 10,
                coverage: "established".to_string(),
                baseline_version: 1,
                shadow: false,
                origin_source_type: origin.to_string(),
                parser_quarantined: false,
                fast_lane_ewma: 0.2,
                lexical_perplexity_bits: 1.5,
                privileged_budget_30d: 1,
                exemplar_event_uids: vec![format!("uid-{seq}")],
                src_ip: None,
                device_hostname: None,
                source_segment_id: None,
                custom_relation_name: None,
                custom_family: None,
                custom_privileged: None,
                definition_id: Some("def-cloud-priv".to_string()),
                definition_version: Some(2),
                subject_display: None,
            }
            .to_ocsf_record(1, seq)
        };

        let recs = vec![
            mk_dev(
                1,
                5_000,
                BehaviorRelation::CloudPrivilegedOp,
                "alice",
                "iam:attachrolepolicy",
                6.5,
                "public_src",
            ),
            mk_dev(
                2,
                4_000,
                BehaviorRelation::CloudPrivilegedOp,
                "alice",
                "iam:putrolepolicy",
                8.2,
                "public_src",
            ),
            mk_dev(
                3,
                3_000,
                BehaviorRelation::HostParentChild,
                "ws-01",
                "winword.exe->powershell.exe",
                9.4,
                "secret_src",
            ),
        ];

        let meta = SegmentWriter::write_to_file(
            &dir.join("seg_devs.seg"),
            recs,
            WriterConfig {
                segment_id: "seg-p02-devs".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_devs.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = std::sync::Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(
            Utc.timestamp_millis_opt(now_ms - 60_000).unwrap(),
            Utc.timestamp_millis_opt(now_ms + 60_000).unwrap(),
        );
        let mk_req = |query: &str, ds: Option<&str>| SearchRequest {
            query: query.to_string(),
            time_range: tr.clone(),
            limit: Some(100),
            offset: None,
            table_view: false,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            request_id: None,
            async_mode: false,
            dataset: ds.map(str::to_string),
            priority: None,
            deep_scan: None,
        };
        let assert_no_unmapped_deviation_keys = |label: &str, rows: &[Value], cols: &[String]| {
            assert!(
                !cols.iter().any(|c| c.starts_with("unmapped.deviation.")),
                "{label}: column_order leaked unmapped.deviation.*: {cols:?}"
            );
            for row in rows {
                if let Some(obj) = row.as_object() {
                    for key in obj.keys() {
                        assert!(
                            !key.starts_with("unmapped.deviation."),
                            "{label}: row key leaked unmapped.deviation.*: {obj:?}"
                        );
                    }
                }
            }
        };

        let unrestricted = ScopeSet::unrestricted();
        let restricted = ScopeSet::from_denied(["secret_src".to_string()].into_iter().collect());

        // 1. `stats count by deviation.relation, deviation.subject`
        let stats_resp = backend
            .execute_search(
                &mk_req(
                    "* | stats count by deviation.relation, deviation.subject | sort -count",
                    Some("deviations"),
                ),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "stats by relation/subject",
            &stats_resp.results,
            stats_resp.column_order.as_deref().unwrap_or(&[]),
        );
        assert_eq!(stats_resp.results.len(), 2);
        assert_eq!(stats_resp.results[0]["deviation.subject"], json!("alice"));
        assert_eq!(
            stats_resp.results[0]["deviation.relation"],
            json!("cloud.privileged_op")
        );
        assert_eq!(stats_resp.results[0]["count"], json!(2));
        assert_eq!(stats_resp.results[1]["deviation.subject"], json!("ws-01"));
        assert_eq!(stats_resp.results[1]["count"], json!(1));

        // 2. Aggregated detection rule provenance companion query:
        //    `... | stats count by deviation.origin_source_type` MUST emit clean
        //    `deviation.origin_source_type` (NEVER `unmapped.deviation.origin_source_type`)!
        let companion_unrestricted = backend
            .execute_search(
                &mk_req(
                    "deviation.surprise_bits >= 6 | stats count by deviation.origin_source_type",
                    Some("deviations"),
                ),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "companion unrestricted",
            &companion_unrestricted.results,
            companion_unrestricted.column_order.as_deref().unwrap_or(&[]),
        );
        let origins_all: Vec<&str> = companion_unrestricted
            .results
            .iter()
            .filter_map(|r| r.get("deviation.origin_source_type").and_then(Value::as_str))
            .collect();
        assert!(
            origins_all.contains(&"public_src") && origins_all.contains(&"secret_src"),
            "companion query must return clean deviation.origin_source_type values, got: {:?}",
            companion_unrestricted.results
        );

        // Under source-restricted scope (`denied = [secret_src]`), the exact same companion
        // query attributes ONLY `public_src` and hides `secret_src`!
        let companion_restricted = backend
            .execute_search(
                &mk_req(
                    "deviation.surprise_bits >= 6 | stats count by deviation.origin_source_type",
                    Some("deviations"),
                ),
                &restricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "companion restricted",
            &companion_restricted.results,
            companion_restricted.column_order.as_deref().unwrap_or(&[]),
        );
        assert_eq!(companion_restricted.results.len(), 1);
        assert_eq!(
            companion_restricted.results[0]["deviation.origin_source_type"],
            json!("public_src")
        );
        assert_eq!(companion_restricted.results[0]["count"], json!(2));

        // 3. `table` + `where` + `sort` + `eval` on `deviation.*`
        let table_resp = backend
            .execute_search(
                &mk_req(
                    "* | where deviation.surprise_bits > 7 AND deviation.origin_source_type=\"public_src\" \
                     | eval high=if(deviation.surprise_bits > 8, \"yes\", \"no\") \
                     | sort -deviation.surprise_bits \
                     | table deviation.relation, deviation.subject, deviation.origin_source_type, deviation.surprise_bits, high",
                    Some("deviations"),
                ),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "where+eval+sort+table",
            &table_resp.results,
            table_resp.column_order.as_deref().unwrap_or(&[]),
        );
        assert_eq!(table_resp.results.len(), 1);
        assert_eq!(table_resp.results[0]["deviation.subject"], json!("alice"));
        assert_eq!(
            table_resp.results[0]["deviation.origin_source_type"],
            json!("public_src")
        );
        assert_eq!(table_resp.results[0]["high"], json!("yes"));

        // 4. `sort -deviation.surprise_bits` ordering check across all rows
        let sort_resp = backend
            .execute_search(
                &mk_req(
                    "dataset=deviations * | sort -deviation.surprise_bits | table deviation.subject, deviation.surprise_bits, deviation.origin_source_type",
                    None,
                ),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "sort desc",
            &sort_resp.results,
            sort_resp.column_order.as_deref().unwrap_or(&[]),
        );
        assert_eq!(sort_resp.results.len(), 3);
        assert_eq!(sort_resp.results[0]["deviation.subject"], json!("ws-01"));
        assert_eq!(sort_resp.results[0]["deviation.origin_source_type"], json!("secret_src"));
        assert_eq!(sort_resp.results[2]["deviation.surprise_bits"], json!(6.5));

        // 5. Base search filter on `deviation.origin_source_type` without `unmapped.`
        let base_filter_resp = backend
            .execute_search(
                &mk_req(
                    "dataset=deviations deviation.origin_source_type=\"public_src\"",
                    None,
                ),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_no_unmapped_deviation_keys(
            "base filter",
            &base_filter_resp.results,
            base_filter_resp.column_order.as_deref().unwrap_or(&[]),
        );
        assert_eq!(base_filter_resp.results.len(), 2);
        assert!(base_filter_resp
            .results
            .iter()
            .all(|r| r["deviation.origin_source_type"] == json!("public_src")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nan_6241_id_alias_normalization_and_filter_candidates() {
        // Projection / aggregation resolution maps `id` / `_id` -> canonical `_id` (UUIDv8),
        // while keeping explicit `metadata.uid` untouched.
        assert_eq!(map_udm_to_ocsf_field("id"), "_id");
        assert_eq!(map_udm_to_ocsf_field("_id"), "_id");
        assert_eq!(map_udm_to_ocsf_field("ID"), "_id");
        assert_eq!(map_udm_to_ocsf_field("metadata.uid"), "metadata.uid");

        // Filter predicates still match BOTH canonical `_id` AND vendor `metadata.uid`.
        let id_cands: Vec<String> = udm_filter_candidate_fields("id", None)
            .into_iter()
            .map(Cow::into_owned)
            .collect();
        assert_eq!(id_cands, vec!["_id", "metadata.uid"]);
        let uscore_cands: Vec<String> = udm_filter_candidate_fields("_id", None)
            .into_iter()
            .map(Cow::into_owned)
            .collect();
        assert_eq!(uscore_cands, vec!["_id", "metadata.uid"]);

        // UI column order & non-raw tabular formatting rewrite `_id` -> `id` when no explicit `id` exists.
        assert_eq!(
            normalize_ui_column_order(vec![
                "_id".to_string(),
                "event_time_ms".to_string(),
                "src_endpoint.ip".to_string(),
            ]),
            vec!["id", "timestamp", "src_endpoint.ip"]
        );
        assert_eq!(
            normalize_ui_id_column_order(vec!["_id".to_string(), "count".to_string()]),
            vec!["id", "count"]
        );
        // Preserves explicit `id` without clobbering if both exist.
        assert_eq!(
            normalize_ui_id_column_order(vec!["id".to_string(), "_id".to_string()]),
            vec!["id", "_id"]
        );

        let mut tab_row = BTreeMap::new();
        tab_row.insert(
            "_id".to_string(),
            json!("0192a3b4-c5d6-8000-8000-000000000001"),
        );
        tab_row.insert("src_endpoint.ip".to_string(), json!("10.1.2.3"));
        let ui_ref = format_ocsf_row_for_ui(&tab_row, false);
        assert_eq!(ui_ref["id"], json!("0192a3b4-c5d6-8000-8000-000000000001"));
        assert!(ui_ref.get("_id").is_none());
        let ui_owned = format_ocsf_row_for_ui_owned(tab_row, false);
        assert_eq!(ui_owned, ui_ref);
    }

    #[tokio::test]
    async fn nan_6241_stats_dedup_table_and_evidence_resolve_canonical_uuidv8_across_gears() {
        use crate::nano_ocsf::backend::NanoOcsfBackend;
        use chrono::{TimeZone, Utc};
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::{SearchRequest, TimeRangeInput};
        use std::collections::{BTreeMap, HashSet};

        let dir = std::env::temp_dir().join(format!(
            "nan_6241_canonical_uuidv8_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now_ms: i64 = 1_767_560_000_000;

        // 4 events across 2 source IPs, EACH having BOTH a canonical RFC 9562 UUIDv8 `_id`
        // AND a distinct UUIDv4 `metadata.uid` (matching Etch / `nano-platform-api` / `aws_waf`).
        let fixtures: Vec<(&str, i64, u64)> = vec![
            ("10.10.0.1", now_ms - 4_000, 1),
            ("10.10.0.1", now_ms - 3_000, 2),
            ("10.10.0.2", now_ms - 2_000, 3),
            ("10.10.0.2", now_ms - 1_000, 4),
        ];

        let mut recs = Vec::with_capacity(fixtures.len());
        let mut expected_v8_by_ip: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
        let mut expected_v4_by_ip: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
        let mut all_v8: Vec<String> = Vec::new();
        let mut all_v4: Vec<String> = Vec::new();

        for (ip, ts, seq) in fixtures {
            let v8_bytes = mint_uuidv8(ts, 6003, 1, seq);
            let v8_uuid = uuid::Uuid::from_bytes(v8_bytes);
            assert_eq!(v8_uuid.get_version_num(), 8, "canonical _id must be UUIDv8");
            let v8_str = v8_uuid.to_string();

            let v4_uuid = uuid::Uuid::new_v4();
            assert_eq!(v4_uuid.get_version_num(), 4, "metadata.uid must be UUIDv4");
            let v4_str = v4_uuid.to_string();
            assert_ne!(v8_str, v4_str);

            expected_v8_by_ip.entry(ip).or_default().insert(v8_str.clone());
            expected_v4_by_ip.entry(ip).or_default().insert(v4_str.clone());
            all_v8.push(v8_str);
            all_v4.push(v4_str.clone());

            recs.push(OcsfRecord {
                id: v8_bytes,
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 6003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "nano-platform-api".to_string(),
                wire_bytes: 256,
                payload: json!({
                    "class_uid": 6003,
                    "metadata": {
                        "uid": v4_str,
                        "log_source": "nano-platform-api"
                    },
                    "src_endpoint": { "ip": ip },
                    "api": { "operation": format!("op_{seq}") },
                    "status": "Success"
                }),
                matched_rule_ids: Vec::new(),
            });
        }

        let seg_path = dir.join("seg_nan_6241.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            recs,
            WriterConfig {
                segment_id: "seg_nan_6241".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_nan_6241.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = std::sync::Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(
            Utc.timestamp_millis_opt(now_ms - 60_000).unwrap(),
            Utc.timestamp_millis_opt(now_ms + 60_000).unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        let run = |q: &str| {
            let backend = std::sync::Arc::clone(&backend);
            let tr = tr.clone();
            let scope = scope.clone();
            let q = q.to_string();
            async move {
                let req = SearchRequest {
                    query: q,
                    time_range: tr,
                    limit: Some(50),
                    offset: Some(0),
                    include_sql: Some(true),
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
                backend.execute_search(&req, &scope).await.unwrap()
            }
        };

        let assert_gear = |label: &str, sql_str: &str, expected_substr: &str| {
            assert!(
                sql_str.contains(expected_substr),
                "{label}: expected executed_gear `{expected_substr}` in generated_sql, got: {sql_str}"
            );
        };

        let all_v8_set: HashSet<String> = all_v8.iter().cloned().collect();
        let all_v4_set: HashSet<String> = all_v4.iter().cloned().collect();

        // 1. Direct `stats` aggregations (`first`, `last`, `values`, `list`, `earliest`, `latest`, `dc`)
        //    in BOTH Gear-1 and Gear-2 DuckDB return canonical UUIDv8 `_id` (NEVER UUIDv4 `metadata.uid`).
        for (label, prefix, expected_gear) in [
            ("gear1", "*", "executed_gear=gear1-rust"),
            (
                "gear2",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR""#,
                "executed_gear=gear2-duckdb",
            ),
        ] {
            let q = format!(
                "{prefix} | stats first(id) as eid, last(id) as lid, values(id) as eids, \
                 list(id) as lid_list, earliest(id) as early_id, latest(id) as late_id, \
                 dc(id) as distinct_ids by src_endpoint.ip | sort src_endpoint.ip"
            );
            let resp = run(&q).await;
            assert_gear(
                &format!("stats({label})"),
                resp.generated_sql.as_ref().map(|s| s.as_str()).unwrap_or(""),
                expected_gear,
            );
            assert_eq!(resp.results.len(), 2, "stats({label}) rows: {:?}", resp.results);
            for row in &resp.results {
                let ip = row["src_endpoint.ip"].as_str().unwrap();
                let exp_v8 = &expected_v8_by_ip[ip];
                let exp_v4 = &expected_v4_by_ip[ip];
                for col in ["eid", "lid", "early_id", "late_id"] {
                    let val = row[col].as_str().unwrap_or_else(|| {
                        panic!("stats({label}) ip={ip} missing string col `{col}`: {row:?}")
                    });
                    assert!(
                        exp_v8.contains(val),
                        "stats({label}) ip={ip} `{col}`={val} must be canonical UUIDv8 in {exp_v8:?} (not UUIDv4 {exp_v4:?})"
                    );
                    assert!(!exp_v4.contains(val));
                }
                for arr_col in ["eids", "lid_list"] {
                    let arr = row[arr_col].as_array().unwrap_or_else(|| {
                        panic!("stats({label}) ip={ip} expected array for `{arr_col}`: {row:?}")
                    });
                    assert_eq!(arr.len(), 2, "stats({label}) ip={ip} `{arr_col}`: {arr:?}");
                    for item in arr {
                        let s = item.as_str().unwrap();
                        assert!(
                            exp_v8.contains(s),
                            "stats({label}) ip={ip} `{arr_col}` item {s} must be canonical UUIDv8"
                        );
                    }
                }
                assert_eq!(row["distinct_ids"].as_u64(), Some(2));
            }
        }

        // 2. Exact production hunt shape: `dedup src_endpoint.ip | stats first(id) as eid, first(timestamp) as t by src_endpoint.ip`
        //    in Gear-1, Gear-2 DuckDB, AND `pipes.rs` post-pipeline!
        let mut dedup_eids: Vec<String> = Vec::new();
        for (label, q, expected_gear) in [
            (
                "gear1-dedup-stats",
                "* | dedup src_endpoint.ip | stats first(id) as eid, first(timestamp) as t by src_endpoint.ip | sort src_endpoint.ip",
                Some("executed_gear=gear1-rust"),
            ),
            (
                "gear2-dedup-stats",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | dedup src_endpoint.ip | stats first(id) as eid, first(timestamp) as t by src_endpoint.ip | sort src_endpoint.ip"#,
                Some("executed_gear=gear2-duckdb"),
            ),
            (
                "pipes-dedup-stats",
                "* | dedup src_endpoint.ip | streamstats count as seq | stats first(id) as eid, first(timestamp) as t by src_endpoint.ip | sort src_endpoint.ip",
                None,
            ),
        ] {
            let resp = run(q).await;
            if let Some(gear) = expected_gear {
                assert_gear(
                    label,
                    resp.generated_sql.as_ref().map(|s| s.as_str()).unwrap_or(""),
                    gear,
                );
            }
            assert_eq!(resp.results.len(), 2, "{label}: {:?}", resp.results);
            for row in &resp.results {
                let ip = row["src_endpoint.ip"].as_str().unwrap();
                let eid = row["eid"].as_str().unwrap();
                let parsed = uuid::Uuid::parse_str(eid).expect("eid must be valid UUID");
                assert_eq!(
                    parsed.get_version_num(),
                    8,
                    "{label} ip={ip}: eid `{eid}` must be RFC 9562 UUIDv8, NOT metadata.uid UUIDv4!"
                );
                assert!(expected_v8_by_ip[ip].contains(eid));
                assert!(!all_v4_set.contains(eid));
                if label == "gear1-dedup-stats" || label == "gear2-dedup-stats" {
                    dedup_eids.push(eid.to_string());
                }
            }
        }

        // 3. Explicit `metadata.uid` STILL returns the UUIDv4 `metadata.uid` in BOTH Gear-1 & Gear-2!
        for (label, q, expected_gear) in [
            (
                "gear1-meta-uid",
                "* | stats first(metadata.uid) as muid by src_endpoint.ip | sort src_endpoint.ip",
                "executed_gear=gear1-rust",
            ),
            (
                "gear2-meta-uid",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | stats first(metadata.uid) as muid by src_endpoint.ip | sort src_endpoint.ip"#,
                "executed_gear=gear2-duckdb",
            ),
        ] {
            let resp = run(q).await;
            assert_gear(
                label,
                resp.generated_sql.as_ref().map(|s| s.as_str()).unwrap_or(""),
                expected_gear,
            );
            assert_eq!(resp.results.len(), 2);
            for row in &resp.results {
                let ip = row["src_endpoint.ip"].as_str().unwrap();
                let muid = row["muid"].as_str().unwrap();
                assert!(
                    expected_v4_by_ip[ip].contains(muid),
                    "{label} ip={ip}: metadata.uid must still return UUIDv4, got {muid}"
                );
            }
        }

        // 4. Filter predicates `id = "<uuidv8>"` AND `id = "<metadata_uid>"` BOTH still match!
        for q in [
            format!(r#"id="{}""#, all_v8[0]),
            format!(r#"id="{}""#, all_v4[0]),
            format!(r#"_id="{}""#, all_v8[2]),
            format!(r#"_id="{}""#, all_v4[2]),
            format!(
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" AND id="{}""#,
                all_v8[1]
            ),
            format!(
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" AND id="{}""#,
                all_v4[1]
            ),
        ] {
            let resp = run(&q).await;
            assert_eq!(resp.results.len(), 1, "filter predicate `{q}` must match 1 row");
        }

        // 5. `| table id, src_endpoint.ip` and `| fields id, src_endpoint.ip` emit column `"id"`
        //    (never `"_id"`) holding the canonical UUIDv8 `_id`, in BOTH Gear-1 and Gear-2 DuckDB!
        for (label, q, expected_gear) in [
            (
                "gear1-table",
                "* | table id, src_endpoint.ip",
                "executed_gear=gear1-rust",
            ),
            (
                "gear2-table",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | table id, src_endpoint.ip"#,
                "executed_gear=gear2-duckdb",
            ),
            (
                "gear1-fields",
                "* | fields id, src_endpoint.ip",
                "executed_gear=gear1-rust",
            ),
            (
                "gear2-fields",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | fields id, src_endpoint.ip"#,
                "executed_gear=gear2-duckdb",
            ),
        ] {
            let resp = run(q).await;
            assert_gear(
                label,
                resp.generated_sql.as_ref().map(|s| s.as_str()).unwrap_or(""),
                expected_gear,
            );
            assert_eq!(
                resp.column_order.as_deref(),
                Some(&["id".to_string(), "src_endpoint.ip".to_string()][..]),
                "{label} column_order must emit `id`, not `_id`"
            );
            assert_eq!(resp.results.len(), 4);
            for row in &resp.results {
                let obj = row.as_object().unwrap();
                assert!(!obj.contains_key("_id"), "{label} must not leak `_id`: {obj:?}");
                let id_val = obj["id"].as_str().unwrap();
                assert!(
                    all_v8_set.contains(id_val),
                    "{label} id `{id_val}` must be canonical UUIDv8"
                );
            }
        }

        // 6. `table id, metadata.uid`, `eval x=id`, `rename id as eid`, `stats count by id`
        let tbl_both = run("* | table id, metadata.uid | head 4").await;
        assert_eq!(
            tbl_both.column_order.as_deref(),
            Some(&["id".to_string(), "metadata.uid".to_string()][..])
        );
        for row in &tbl_both.results {
            assert!(all_v8_set.contains(row["id"].as_str().unwrap()));
            assert!(all_v4_set.contains(row["metadata.uid"].as_str().unwrap()));
        }

        for (label, q) in [
            ("eval-x-id", "* | eval x=id | table x"),
            ("rename-id", "* | rename id as eid | table eid"),
        ] {
            let resp = run(q).await;
            let key = if label == "eval-x-id" { "x" } else { "eid" };
            assert_eq!(resp.results.len(), 4, "{label}");
            for row in &resp.results {
                let v = row[key].as_str().unwrap();
                assert!(all_v8_set.contains(v), "{label}: got {v}");
            }
        }

        let by_id = run("* | stats count by id").await;
        assert_eq!(
            by_id.column_order.as_deref(),
            Some(&["id".to_string(), "count".to_string()][..])
        );
        assert_eq!(by_id.results.len(), 4);
        for row in &by_id.results {
            assert!(row.get("_id").is_none());
            assert!(all_v8_set.contains(row["id"].as_str().unwrap()));
            assert_eq!(row["count"].as_u64(), Some(1));
        }

        // 7. `fetch_log_by_id` resolves 100% of `eid`s returned by `dedup | stats first(id) as eid`,
        //    while UUIDv4 `metadata.uid` fails to resolve on hot segments (confirming the root cause).
        assert!(!dedup_eids.is_empty());
        for eid in &dedup_eids {
            let fetched = backend
                .fetch_log_by_id(eid, &scope)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("fetch_log_by_id MUST resolve canonical UUIDv8 `{eid}`"));
            assert_eq!(fetched["id"].as_str(), Some(eid.as_str()));
        }
        assert!(
            backend.fetch_log_by_id(&all_v4[0], &scope).await.unwrap().is_none(),
            "UUIDv4 metadata.uid is not a canonical NanoStore hot-segment _id"
        );

        // 8. Enterprise E2E: `NanoOcsfEvidenceResolver::resolve` resolves 100% of `eid`s with 0 unresolved!
        #[cfg(feature = "enterprise")]
        {
            use nanosiem_hunts::evidence::EvidenceResolver;
            use nanosiem_hunts::nano_evidence::NanoOcsfEvidenceResolver;
            let dual = nanosiem_core::db::DualPool::new_lazy_standalone("postgres://127.0.0.1:1/test")
                .unwrap();
            let exec = std::sync::Arc::new(
                crate::nano_ocsf::backend::NanoOcsfCoreSearchExecutor::new(std::sync::Arc::clone(
                    &backend,
                )),
            );
            let search_svc =
                nanosiem_core::SearchService::with_dual_pool(&dual).with_external_executor(exec);
            let resolver = NanoOcsfEvidenceResolver::new(search_svc);
            let resolved = resolver.resolve(&dedup_eids, &scope).await.unwrap();
            assert!(
                resolved.unresolved.is_empty(),
                "NanoOcsfEvidenceResolver::resolve must resolve 100% of dedup|stats first(id) eids, unresolved={:?}",
                resolved.unresolved
            );
            let unique_eids: HashSet<&str> = dedup_eids.iter().map(String::as_str).collect();
            assert_eq!(resolved.events.len(), unique_eids.len());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nan_6241_fable_r1_join_subsearch_fields_drop_rename_and_prefix_table_parity() {
        use crate::nano_ocsf::backend::NanoOcsfBackend;
        use chrono::TimeZone;
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::{SearchRequest, TimeRangeInput};
        use serde_json::json;
        use std::collections::HashSet;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!(
            "nanosiem_nan_6241_r1_parity_{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();

        let base_ms: i64 = 1_763_254_800_000;
        let auth_v8_id = mint_uuidv8(base_ms + 1_000, 3002, 0, 101);
        let auth_v8_str = Uuid::from_bytes(auth_v8_id).to_string();
        let auth_v4_uid = Uuid::new_v4().to_string();

        let net_v8_id = mint_uuidv8(base_ms + 2_000, 4001, 0, 202);
        let net_v8_str = Uuid::from_bytes(net_v8_id).to_string();
        let net_v4_uid = Uuid::new_v4().to_string();

        let net_other_v8_id = mint_uuidv8(base_ms + 3_000, 4001, 0, 203);
        let net_other_v8_str = Uuid::from_bytes(net_other_v8_id).to_string();
        let net_other_v4_uid = Uuid::new_v4().to_string();

        let all_v8_set: HashSet<String> = [
            auth_v8_str.clone(),
            net_v8_str.clone(),
            net_other_v8_str.clone(),
        ]
        .into_iter()
        .collect();
        let all_v4_set: HashSet<String> = [
            auth_v4_uid.clone(),
            net_v4_uid.clone(),
            net_other_v4_uid.clone(),
        ]
        .into_iter()
        .collect();

        // Segment 1: OCSF 3002 Authentication event
        {
            let recs = vec![OcsfRecord {
                id: auth_v8_id,
                event_time_ms: base_ms + 1_000,
                ingest_time_ms: base_ms + 1_500,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "nano-platform-api".to_string(),
                wire_bytes: 256,
                payload: json!({
                    "class_uid": 3002,
                    "metadata": {
                        "uid": auth_v4_uid,
                        "log_source": "nano-platform-api"
                    },
                    "src_endpoint": { "ip": "198.51.100.10" },
                    "user": { "name": "alice" }
                }),
                matched_rule_ids: Vec::new(),
            }];
            let path = dir.join("seg_r1_auth_3002.seg");
            let meta = SegmentWriter::write_to_file(
                &path,
                recs,
                WriterConfig {
                    segment_id: "seg_r1_auth_3002".into(),
                    tenant_id: "default".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, "seg_r1_auth_3002.seg".into(), "l0"),
                    None,
                )
                .unwrap();
        }

        // Segment 2: OCSF 4001 Network events (one correlated to `auth_v8_str`, one unrelated)
        {
            let mut recs = Vec::new();
            for (id_bytes, ts, v4_uid, ip, corr_uid) in [
                (
                    net_v8_id,
                    base_ms + 2_000,
                    &net_v4_uid,
                    "198.51.100.10",
                    auth_v8_str.as_str(),
                ),
                (
                    net_other_v8_id,
                    base_ms + 3_000,
                    &net_other_v4_uid,
                    "198.51.100.99",
                    "unrelated-corr-id",
                ),
            ] {
                recs.push(OcsfRecord {
                    id: id_bytes,
                    event_time_ms: ts,
                    ingest_time_ms: ts + 500,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 2,
                    source_type: "aws_waf".to_string(),
                    wire_bytes: 256,
                    payload: json!({
                        "class_uid": 4001,
                        "metadata": {
                            "uid": v4_uid,
                            "correlation_uid": corr_uid,
                            "log_source": "aws_waf"
                        },
                        "src_endpoint": { "ip": ip }
                    }),
                    matched_rule_ids: Vec::new(),
                });
            }
            let path = dir.join("seg_r1_net_4001.seg");
            let meta = SegmentWriter::write_to_file(
                &path,
                recs,
                WriterConfig {
                    segment_id: "seg_r1_net_4001".into(),
                    tenant_id: "default".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, "seg_r1_net_4001.seg".into(), "l0"),
                    None,
                )
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let scope = ScopeSet::unrestricted();
        let tr = TimeRangeInput::new(
            Utc.timestamp_millis_opt(base_ms - 60_000).unwrap(),
            Utc.timestamp_millis_opt(base_ms + 60_000).unwrap(),
        );
        let run = |q: &str| {
            let backend = Arc::clone(&backend);
            let scope = scope.clone();
            let tr = tr.clone();
            let q = q.to_string();
            async move {
                backend
                    .execute_search(
                        &SearchRequest {
                            query: q,
                            time_range: tr,
                            limit: Some(50),
                            offset: Some(0),
                            include_sql: Some(true),
                            skip_histogram: true,
                            skip_field_stats: true,
                            use_cache: false,
                            table_view: false,
                            request_id: None,
                            async_mode: false,
                            priority: None,
                            dataset: None,
                            deep_scan: None,
                        },
                        &scope,
                    )
                    .await
                    .unwrap()
            }
        };

        // P1-1: `join` + `| table id` & `| fields id` — both matching rows and 0-row empty fallback.
        for (label, q) in [
            (
                "join-table-id",
                "class_uid=4001 | join type=inner src_endpoint.ip [ search class_uid=3002 | stats count by src_endpoint.ip ] | table id, src_endpoint.ip, count",
            ),
            (
                "join-fields-id",
                "class_uid=4001 | join type=inner src_endpoint.ip [ search class_uid=3002 | stats count by src_endpoint.ip ] | fields id, src_endpoint.ip, count",
            ),
        ] {
            let resp = run(q).await;
            assert_eq!(
                resp.column_order.as_deref(),
                Some(&[
                    "id".to_string(),
                    "src_endpoint.ip".to_string(),
                    "count".to_string()
                ][..]),
                "{label} column_order={:?}",
                resp.column_order
            );
            assert_eq!(resp.results.len(), 1, "{label} rows={:?}", resp.results);
            let row = &resp.results[0];
            assert_eq!(row["id"].as_str(), Some(net_v8_str.as_str()), "{label} row={row:?}");
            assert!(row.get("_id").is_none(), "{label} must not leak `_id`: {row:?}");
            assert!(
                row.get("class_uid").is_none() && row.get("source_type").is_none(),
                "{label} explicit table/fields projection must not inject raw envelope keys: {row:?}"
            );
        }
        let join_empty = run(
            r#"class_uid=4001 src_endpoint.ip="198.51.100.250" | join type=inner src_endpoint.ip [ search class_uid=3002 | stats count by src_endpoint.ip ] | table id, src_endpoint.ip, count"#,
        )
        .await;
        assert!(join_empty.results.is_empty());
        assert_eq!(
            join_empty.column_order.as_deref(),
            Some(&[
                "id".to_string(),
                "src_endpoint.ip".to_string(),
                "count".to_string()
            ][..]),
            "0-row join table fallback must normalize `_id` -> `id`, got {:?}",
            join_empty.column_order
        );

        // P1-2: `IN [ search ... | table id ]` / `| fields id` (DuckDB & post-pipeline) and RHS `join` projecting `id`.
        for (label, q) in [
            (
                "in-subsearch-table-id",
                "class_uid=4001 metadata.correlation_uid IN [ search class_uid=3002 | table id ]",
            ),
            (
                "in-subsearch-fields-id",
                "class_uid=4001 metadata.correlation_uid IN [ search class_uid=3002 | fields id ]",
            ),
            (
                "in-subsearch-post-pipe-table-id",
                "class_uid=4001 | streamstats count as seq | where metadata.correlation_uid IN [ search class_uid=3002 | table id ]",
            ),
        ] {
            let resp = run(q).await;
            assert_eq!(
                resp.results.len(),
                1,
                "{label} must match correlated 4001 event, got {:?}",
                resp.results
            );
            assert_eq!(resp.results[0]["id"].as_str(), Some(net_v8_str.as_str()), "{label}");
        }

        let stats_join_rhs_id = run(
            "class_uid=4001 | stats count by src_endpoint.ip | join type=inner src_endpoint.ip [ search class_uid=3002 | table src_endpoint.ip, id ]",
        )
        .await;
        assert_eq!(stats_join_rhs_id.results.len(), 1, "{:?}", stats_join_rhs_id.results);
        let sj_row = &stats_join_rhs_id.results[0];
        assert_eq!(
            sj_row["id"].as_str(),
            Some(auth_v8_str.as_str()),
            "RHS projected `id` must survive join onto aggregated LHS: {sj_row:?}"
        );
        assert!(sj_row.get("_id").is_none(), "must not leak `_id`: {sj_row:?}");
        if let Some(cols) = stats_join_rhs_id.column_order.as_deref() {
            assert!(cols.iter().any(|c| c == "id"), "column_order={cols:?}");
            assert!(!cols.iter().any(|c| c == "_id"), "column_order={cols:?}");
        }

        // P1-3: `| fields - id` and `| rename id as eid` (without trailing `| table`) across
        // Gear-1, Gear-2 DuckDB, and `pipes.rs` (`streamstats` before and after).
        for (label, q) in [
            ("gear1-fields-drop-id", "* | fields - id"),
            (
                "gear2-fields-drop-id",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | fields - id"#,
            ),
            ("pipes-post-fields-drop-id", "* | streamstats count as seq | fields - id"),
            ("pipes-pre-fields-drop-id", "* | fields - id | streamstats count as seq"),
        ] {
            let resp = run(q).await;
            assert_eq!(resp.results.len(), 3, "{label}");
            for row in &resp.results {
                assert!(
                    row.get("id").is_none(),
                    "{label} must NOT resurrect `id` (e.g. from UUIDv4 metadata.uid): {row:?}"
                );
                assert!(row.get("_id").is_none(), "{label} must not leak `_id`: {row:?}");
            }
        }

        for (label, q) in [
            ("gear1-rename-id", "* | rename id as eid"),
            (
                "gear2-rename-id",
                r#"* | eval _g2="g2" | where typeof(_g2)=="VARCHAR" | rename id as eid"#,
            ),
            ("pipes-post-rename-id", "* | streamstats count as seq | rename id as eid"),
            ("pipes-pre-rename-id", "* | rename id as eid | streamstats count as seq"),
        ] {
            let resp = run(q).await;
            assert_eq!(resp.results.len(), 3, "{label}");
            for row in &resp.results {
                let eid = row
                    .get("eid")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("{label} missing `eid`: {row:?}"));
                assert!(
                    all_v8_set.contains(eid),
                    "{label} `eid` must be canonical UUIDv8, got `{eid}`"
                );
                assert!(
                    !all_v4_set.contains(eid),
                    "{label} `eid` must NOT be UUIDv4 metadata.uid"
                );
                assert!(
                    row.get("id").is_none(),
                    "{label} must NOT resurrect `id` from UUIDv4 metadata.uid: {row:?}"
                );
                assert!(row.get("_id").is_none(), "{label} must not leak `_id`: {row:?}");
            }
        }

        // P3-1 & Fable R2 P1-1: Prefix `| table timestamp, id, src_endpoint.ip | streamstats count as seq`
        // must surface RFC3339 `"timestamp"` and canonical UUIDv8 `"id"` without leaking
        // `"event_time_ms"` or `"_id"`.
        let prefix_tbl =
            run("* | table timestamp, id, src_endpoint.ip | streamstats count as seq").await;
        assert_eq!(prefix_tbl.results.len(), 3);
        for row in &prefix_tbl.results {
            let id_val = row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("prefix table+streamstats missing `id`: {row:?}"));
            assert!(all_v8_set.contains(id_val), "got non-v8 id `{id_val}`");
            assert!(
                row.get("_id").is_none(),
                "prefix table+streamstats must NOT leak `_id` alongside `id`: {row:?}"
            );
            let ts_val = row
                .get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("prefix table+streamstats missing RFC3339 `timestamp`: {row:?}"));
            assert!(
                chrono::DateTime::parse_from_rfc3339(ts_val).is_ok(),
                "prefix table+streamstats `timestamp` must be RFC3339, got `{ts_val}`"
            );
            assert!(
                row.get("event_time_ms").is_none(),
                "prefix table+streamstats must NOT leak raw `event_time_ms`: {row:?}"
            );
            assert!(row.get("seq").is_some(), "missing `seq`: {row:?}");
        }

        // Fable R2 P1-2: LHS drops/renames `id` BEFORE joining RHS that explicitly projects `id`
        // — live RHS `raw_id` MUST survive into output `"id"` (not be discarded by LHS `id_dropped`!).
        let drop_then_join = run(
            "class_uid=4001 | fields - id | join type=inner src_endpoint.ip [ search class_uid=3002 | table src_endpoint.ip, id ]",
        )
        .await;
        assert_eq!(drop_then_join.results.len(), 1, "{:?}", drop_then_join.results);
        assert_eq!(
            drop_then_join.results[0].get("id").and_then(Value::as_str),
            Some(auth_v8_str.as_str()),
            "fields - id | join [table k, id] must preserve live RHS canonical UUIDv8 `id`: {:?}",
            drop_then_join.results[0]
        );

        let rename_then_join = run(
            "class_uid=4001 | rename id as lhs_id | join type=inner src_endpoint.ip [ search class_uid=3002 | table src_endpoint.ip, id ]",
        )
        .await;
        assert_eq!(rename_then_join.results.len(), 1, "{:?}", rename_then_join.results);
        assert_eq!(
            rename_then_join.results[0].get("lhs_id").and_then(Value::as_str),
            Some(net_v8_str.as_str()),
            "rename id as lhs_id must keep LHS UUIDv8 in `lhs_id`: {:?}",
            rename_then_join.results[0]
        );
        assert_eq!(
            rename_then_join.results[0].get("id").and_then(Value::as_str),
            Some(auth_v8_str.as_str()),
            "rename id as lhs_id | join [table k, id] must preserve live RHS canonical UUIDv8 `id`: {:?}",
            rename_then_join.results[0]
        );

        // Fable R2 P3-1: Case-insensitive `fields - ID` and `rename ID as eid` in post-pipeline.
        let ci_drop = run("* | streamstats count as seq | fields - ID").await;
        assert_eq!(ci_drop.results.len(), 3);
        for row in &ci_drop.results {
            assert!(row.get("id").is_none() && row.get("_id").is_none(), "fields - ID failed: {row:?}");
        }
        let ci_rename = run("* | streamstats count as seq | rename ID as eid").await;
        assert_eq!(ci_rename.results.len(), 3);
        for row in &ci_rename.results {
            assert!(all_v8_set.contains(row["eid"].as_str().unwrap()));
            assert!(row.get("id").is_none() && row.get("_id").is_none(), "rename ID as eid failed: {row:?}");
        }

        // Fable R2 P3-2: RHS `stats count as _id` with `join overwrite=true` coerces cleanly (no DuckDB type error).
        let rhs_int_id = run(
            "class_uid=4001 | join type=inner overwrite=true src_endpoint.ip [ search class_uid=3002 | stats count as _id by src_endpoint.ip ]",
        )
        .await;
        assert_eq!(rhs_int_id.results.len(), 1, "non-VARCHAR RHS _id join must not fail: {:?}", rhs_int_id.results);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
