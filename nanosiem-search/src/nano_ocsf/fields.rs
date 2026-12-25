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

fn map_udm_alias_lowercase(lower: &str) -> Option<&'static str> {
    Some(match lower {
        // Engine/system timestamp & identifier aliases
        "timestamp" | "_time" | "time" => "event_time_ms",
        "id" | "_id" => "metadata.uid",
        "sourcetype" => "source_type",
        "_raw" => "raw_data",

        // Network endpoints & device
        "src_ip" => "src_endpoint.ip",
        "dest_ip" | "dst_ip" => "dst_endpoint.ip",
        "src_port" => "src_endpoint.port",
        "dest_port" | "dst_port" => "dst_endpoint.port",
        "src_host" | "dvc" | "host" | "hostname" => "device.hostname",
        "dest_host" | "dst_host" => "dst_endpoint.hostname",

        // Identity (class-dependent `user.name` on 3002/3003 auth is handled by
        // `map_udm_to_ocsf_field_for_class` and `udm_filter_candidate_fields`).
        "user" | "src_user" | "username" => "actor.user.name",
        "dest_user" | "target_user" => "user.name",

        // Process
        "command_line" | "cmd_line" | "cmdline" => "process.cmd_line",
        "process_name" => "process.name",
        "process_id" | "pid" => "process.pid",
        "process_path" => "process.file.path",
        "process_guid" => "process.uid",
        "process_hash" => "process.file.hashes.value",
        "parent_process_name" => "process.parent_process.name",
        "parent_process_id" | "ppid" => "process.parent_process.pid",
        "parent_command_line" => "process.parent_process.cmd_line",

        // File
        "file_path" => "file.path",
        "file_name" => "file.name",
        "file_hash" => "file.hashes.value",

        // HTTP / Web
        "url" => "http_request.url.url_string",
        "uri_path" | "url_path" => "http_request.url.path",
        "url_domain" | "http_host" => "http_request.url.hostname",
        "http_method" => "http_request.http_method",
        "http_user_agent" | "user_agent" => "http_request.user_agent",
        "http_referrer" | "referrer" => "http_request.referrer",
        // R3-a4-7: `status_code` is a native OCSF attribute and stays as written; filters also
        // match the legacy HTTP meaning (`udm_filter_candidate_fields`).
        "http_status" => "http_response.code",

        // DNS & Traffic
        "domain" | "query" | "dns_query" => "query.hostname",
        "protocol" => "connection_info.protocol_name",
        "bytes_in" => "traffic.bytes_in",
        "bytes_out" => "traffic.bytes_out",

        // GeoIP & ASN enrichments
        "enriched_src_country" => "src_endpoint.location.country",
        "enriched_dest_country" | "enriched_dst_country" => "dst_endpoint.location.country",
        "enriched_src_country_name" => "src_endpoint.location.country_name",
        "enriched_dest_country_name" | "enriched_dst_country_name" => {
            "dst_endpoint.location.country_name"
        }
        "enriched_src_asn" => "src_endpoint.autonomous_system.number",
        "enriched_dest_asn" | "enriched_dst_asn" => "dst_endpoint.autonomous_system.number",
        "enriched_src_as_name" => "src_endpoint.autonomous_system.name",
        "enriched_dest_as_name" | "enriched_dst_as_name" => "dst_endpoint.autonomous_system.name",

        // ClickHouse scalar prevalence column aliases -> nano-spool stamped column names
        "prevalence_dest_ip" => "prevalence_dst_ip",
        "prevalence_dest_domain" => "prevalence_domain",
        "prevalence_process_hash" => "prevalence_file_hash",

        // Taxonomy & Cloud — Empirical RC-4: preserve OCSF's native top-level `action` column
        // instead of rewriting it strictly to `activity_name` (`udm_filter_candidate_fields`
        // expands `action` to `["action", "activity_name"]` for filter predicates).
        "action" => "action",
        "severity" => "severity",
        "status" => "status",
        "cloud_provider" => "cloud.provider",
        "cloud_region" => "cloud.region",
        "cloud_account_id" => "cloud.account.uid",
        "cloud_service" => "api.service.name",
        "api_operation" => "api.operation",
        "event_code" | "event_id" => "metadata.event_code",
        _ => return None,
    })
}

/// Map canonical engine/system column aliases and legacy NanoSIEM UDM field aliases onto
/// canonical `nano-ocsf` OCSF 1.9/2.0+ column paths while passing all native OCSF dotted paths
/// straight through untouched.
pub fn map_udm_to_ocsf_field(field: &str) -> Cow<'_, str> {
    let trimmed = field.trim();
    if let Some(mapped) = map_udm_alias_lowercase(trimmed) {
        return Cow::Borrowed(mapped);
    }
    if let Some(rest) = trimmed.strip_prefix("ext.") {
        return Cow::Owned(format!("unmapped.{rest}"));
    }
    if trimmed.starts_with("unmapped.") {
        return Cow::Borrowed(field);
    }
    // Case-insensitive fallback for known UDM aliases & OCSF paths (`SRC_IP`, `Process.Name`)
    // before falling through to `unmapped.*` (which preserves exact vendor key casing).
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(mapped) = map_udm_alias_lowercase(&lower) {
            return Cow::Borrowed(mapped);
        }
        if let Some(canon) = nanosiem_core::schema::OcsfProfile::canonical_known_ocsf_field(trimmed)
        {
            return Cow::Owned(canon);
        }
    }
    // Bare non-colliding vendor fields (e.g. `gcp_resource_type`,
    // `jsonPayload.backendTargetProjectNumber`) resolve to `unmapped.<field>` for full parity
    // with ClickHouse (`OcsfProfile::resolve`); all native OCSF/operational/colliding paths
    // pass through untouched.
    if !trimmed.is_empty() && !nanosiem_core::schema::OcsfProfile::bare_unmapped_collides(trimmed) {
        Cow::Owned(format!("unmapped.{trimmed}"))
    } else {
        Cow::Borrowed(field)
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
/// user-declared column positions, e.g. `| table timestamp, activity_name`
/// maps `event_time_ms` back to `timestamp` in slot 0).
pub fn normalize_ui_column_order(columns: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(columns.len());
    for col in columns {
        let mapped = match col.as_str() {
            "event_time_ms" => "timestamp".to_string(),
            s if s.contains("[]") => s.replace("[].", ".").replace("[]", ""),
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
}
