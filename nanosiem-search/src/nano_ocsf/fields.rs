// SPDX-License-Identifier: AGPL-3.0-or-later

//! OCSF 1.9/2.0+ field normalization, legacy UDM query alias resolution, and UI row formatting
//! for `nano-ocsf`.
//!
//! Per `CLAUDE.md` backward-compatibility guarantees:
//! - [`map_udm_to_ocsf_field`] transparently maps canonical engine/system aliases (`timestamp`/
//!   `_time`/`time` → `event_time_ms`, `id`/`_id` → `metadata.uid`, `_raw` → `raw_data`,
//!   `sourcetype` → `source_type`) AND legacy user-typed UDM field aliases (`src_ip` →
//!   `src_endpoint.ip`, `dest_ip` → `dst_endpoint.ip`, `user` → `actor.user.name` / `user.name`,
//!   `host` → `device.hostname`, `process_name` → `process.name`, `command_line` →
//!   `process.cmd_line`, `action` → `activity_name`, `url` → `http_request.url.url_string`,
//!   `domain` → `query.hostname`, `ext.*` → `unmapped.*`, etc.) while passing every native OCSF
//!   1.9/2.0+ dotted path straight through untouched.
//! - [`udm_filter_candidate_fields`] expands class-split legacy aliases (`user`, `domain`) across
//!   relevant OCSF paths on cross-class searches while preserving single-path lookup for native
//!   OCSF paths.
//! - [`format_ocsf_row_for_ui`] and [`format_ocsf_row_for_ui_owned`] emit clean pure OCSF 1.9+
//!   rows without injecting UDM alias keys, fabricated `message` strings, or internal storage
//!   columns.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Map canonical engine/system column aliases and legacy NanoSIEM UDM field aliases onto
/// canonical `nano-ocsf` OCSF 1.9/2.0+ column paths while passing all native OCSF dotted paths
/// straight through untouched.
pub fn map_udm_to_ocsf_field(field: &str) -> Cow<'_, str> {
    let trimmed = field.trim();
    match trimmed {
        // Engine/system timestamp & identifier aliases
        "timestamp" | "_time" | "time" => Cow::Borrowed("event_time_ms"),
        "id" | "_id" => Cow::Borrowed("metadata.uid"),
        "sourcetype" => Cow::Borrowed("source_type"),
        "_raw" => Cow::Borrowed("raw_data"),

        // Network endpoints & device
        "src_ip" => Cow::Borrowed("src_endpoint.ip"),
        "dest_ip" | "dst_ip" => Cow::Borrowed("dst_endpoint.ip"),
        "src_port" => Cow::Borrowed("src_endpoint.port"),
        "dest_port" | "dst_port" => Cow::Borrowed("dst_endpoint.port"),
        "src_host" | "dvc" | "host" | "hostname" => Cow::Borrowed("device.hostname"),
        "dest_host" | "dst_host" => Cow::Borrowed("dst_endpoint.hostname"),

        // Identity (class-dependent `user.name` on 3002/3003 auth is handled by
        // `map_udm_to_ocsf_field_for_class` and `udm_filter_candidate_fields`).
        "user" | "src_user" | "username" => Cow::Borrowed("actor.user.name"),
        "dest_user" | "target_user" => Cow::Borrowed("user.name"),

        // Process
        "command_line" | "cmd_line" | "cmdline" => Cow::Borrowed("process.cmd_line"),
        "process_name" => Cow::Borrowed("process.name"),
        "process_id" | "pid" => Cow::Borrowed("process.pid"),
        "process_path" => Cow::Borrowed("process.file.path"),
        "process_guid" => Cow::Borrowed("process.uid"),
        "process_hash" => Cow::Borrowed("process.file.hashes.value"),
        "parent_process_name" => Cow::Borrowed("process.parent_process.name"),
        "parent_process_id" | "ppid" => Cow::Borrowed("process.parent_process.pid"),
        "parent_command_line" => Cow::Borrowed("process.parent_process.cmd_line"),

        // File
        "file_path" => Cow::Borrowed("file.path"),
        "file_name" => Cow::Borrowed("file.name"),
        "file_hash" => Cow::Borrowed("file.hashes.value"),

        // HTTP / Web
        "url" => Cow::Borrowed("http_request.url.url_string"),
        "uri_path" | "url_path" => Cow::Borrowed("http_request.url.path"),
        "url_domain" | "http_host" => Cow::Borrowed("http_request.url.hostname"),
        "http_method" => Cow::Borrowed("http_request.http_method"),
        "http_user_agent" | "user_agent" => Cow::Borrowed("http_request.user_agent"),
        "http_referrer" | "referrer" => Cow::Borrowed("http_request.referrer"),
        // R3-a4-7: `status_code` is a native OCSF attribute and stays as written; filters also
        // match the legacy HTTP meaning (`udm_filter_candidate_fields`).
        "http_status" => Cow::Borrowed("http_response.code"),

        // DNS & Traffic
        "domain" | "query" | "dns_query" => Cow::Borrowed("query.hostname"),
        "protocol" => Cow::Borrowed("connection_info.protocol_name"),
        "bytes_in" => Cow::Borrowed("traffic.bytes_in"),
        "bytes_out" => Cow::Borrowed("traffic.bytes_out"),
        // R3-a4-7: no `bytes` alias. Neither Tier-0 nor the ClickHouse alias layer has one, so
        // `bytes>1000` matched `traffic.bytes` here and a field named `bytes` everywhere else.

        // GeoIP & ASN enrichments
        "enriched_src_country" => Cow::Borrowed("src_endpoint.location.country"),
        "enriched_dest_country" | "enriched_dst_country" => {
            Cow::Borrowed("dst_endpoint.location.country")
        }
        "enriched_src_country_name" => Cow::Borrowed("src_endpoint.location.country_name"),
        "enriched_dest_country_name" | "enriched_dst_country_name" => {
            Cow::Borrowed("dst_endpoint.location.country_name")
        }
        "enriched_src_asn" => Cow::Borrowed("src_endpoint.autonomous_system.number"),
        "enriched_dest_asn" | "enriched_dst_asn" => {
            Cow::Borrowed("dst_endpoint.autonomous_system.number")
        }
        "enriched_src_as_name" => Cow::Borrowed("src_endpoint.autonomous_system.name"),
        "enriched_dest_as_name" | "enriched_dst_as_name" => {
            Cow::Borrowed("dst_endpoint.autonomous_system.name")
        }

        // ClickHouse scalar prevalence column aliases -> nano-spool stamped column names
        "prevalence_dest_ip" => Cow::Borrowed("prevalence_dst_ip"),
        "prevalence_dest_domain" => Cow::Borrowed("prevalence_domain"),
        "prevalence_process_hash" => Cow::Borrowed("prevalence_file_hash"),

        // Taxonomy & Cloud
        "action" => Cow::Borrowed("activity_name"),
        "severity" => Cow::Borrowed("severity"),
        "status" => Cow::Borrowed("status"),
        "cloud_provider" => Cow::Borrowed("cloud.provider"),
        "cloud_region" => Cow::Borrowed("cloud.region"),
        "cloud_account_id" => Cow::Borrowed("cloud.account.uid"),
        "cloud_service" => Cow::Borrowed("api.service.name"),
        "api_operation" => Cow::Borrowed("api.operation"),
        "event_code" | "event_id" => Cow::Borrowed("metadata.event_code"),

        // Legacy UDM `ext.*` tail → OCSF `unmapped.*`; all native OCSF dotted paths pass through.
        other => {
            if let Some(rest) = other.strip_prefix("ext.") {
                Cow::Owned(format!("unmapped.{rest}"))
            } else {
                Cow::Borrowed(field)
            }
        }
    }
}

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
        && matches!(trimmed, "user" | "username" | "src_user")
    {
        return Cow::Borrowed("user.name");
    }
    if matches!(class_uid_hint, Some(4002)) && trimmed == "domain" {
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
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            obj.insert(k.clone(), v.clone());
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
    for (k, v) in row {
        if is_internal_storage_column(k) {
            continue;
        }
        if is_non_empty_value(v) {
            obj.insert(k.clone(), v.clone());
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
/// user-declared column positions, e.g. `| table timestamp, activity_name`
/// maps `event_time_ms` back to `timestamp` in slot 0).
pub fn normalize_ui_column_order(columns: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(columns.len());
    for col in columns {
        let mapped = match col.as_str() {
            "event_time_ms" => "timestamp".to_string(),
            _ => col,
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
        let mut obj = Map::with_capacity(row.len() + 2);
        for (k, v) in row {
            if k.starts_with("__nano_pred_") {
                continue;
            }
            obj.insert(k, v);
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
            obj.insert(k, v);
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
            ("id", "metadata.uid"),
            ("_id", "metadata.uid"),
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
            ("action", "activity_name"),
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
}
