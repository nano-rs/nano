// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared OCSF prevalence artifact extraction, normalization, and kind-mapping helpers.
//!
//! Single source of truth reused across `backend.rs`, `cutover.rs`, `prevalence_cutover.rs`,
//! and `pipes.rs` so web-row classification, JSON-array XFF parsing, domain columns, process
//! basename extraction, and `ArtifactType <-> PrevalenceEntityKind` mapping stay 100% consistent.

use std::collections::{BTreeMap, BTreeSet};

use nano_spool::types::{
    canonical_public_ip, extract_registered_domain, format_parent_child_process,
    normalize_prevalence_domain, normalize_prevalence_hex_hash, normalize_process_basename,
    PrevalenceEntityKind,
};
use nanosiem_core::prevalence::ArtifactType;
use serde_json::Value;

pub(crate) const PREVALENCE_HASH_COLUMNS: &[&str] = &[
    "file.hashes.sha256",
    "file.hashes.md5",
    "file.hashes.value",
    "process.file.hashes.sha256",
    "process.file.hashes.md5",
    "process.file.hashes.value",
    "actor.process.file.hashes.sha256",
    "actor.process.file.hashes.md5",
    "actor.process.file.hashes.value",
    "file.hash",
];

pub(crate) const PREVALENCE_DOMAIN_COLUMNS: &[&str] = &[
    "dst_endpoint.hostname",
    "dst_endpoint.domain",
    "query.hostname",
    "http_request.url.hostname",
];

pub(crate) const PREVALENCE_DST_IP_COLUMNS: &[&str] = &["dst_endpoint.ip"];

pub(crate) const PREVALENCE_SRC_IP_COLUMNS: &[&str] = &["src_endpoint.ip"];

pub(crate) const PREVALENCE_WEB_SRC_IP_COLUMNS: &[&str] = &[
    "http_request.x_forwarded_for",
    "src_endpoint.ip",
];

pub(crate) const PREVALENCE_WEB_CLASSIFIER_COLUMNS: &[&str] = &[
    "class_uid",
    "http_request.http_method",
    "http_request.url.hostname",
    "http_request.x_forwarded_for",
];

pub(crate) const OCSF_PROCESS_COLUMNS: &[&str] = &[
    "process.name",
    "process.file.name",
    "process.file.path",
];

pub(crate) const OCSF_PARENT_PROCESS_COLUMNS: &[&str] = &[
    "process.parent_process.name",
    "process.parent_process.file.name",
    "process.parent_process.file.path",
    "actor.process.name",
    "actor.process.file.name",
    "actor.process.file.path",
];

#[inline]
pub(crate) fn is_non_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

#[inline]
fn json_value_as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok())),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Returns `true` when a flat `BTreeMap` OCSF row represents web/HTTP/proxy/WAF traffic
/// (`class_uid == 4002` or any non-empty `http_request` / `http_request.*` attribute).
pub(crate) fn is_web_flat_row(row: &BTreeMap<String, Value>) -> bool {
    let class_uid = row.get("class_uid").and_then(json_value_as_u64).unwrap_or(0) as u32;
    if class_uid == 4002 {
        return true;
    }
    if let Some(Value::Object(m)) = row.get("http_request") {
        if !m.is_empty() {
            return true;
        }
    }
    row.iter()
        .any(|(k, v)| k.starts_with("http_request.") && is_non_empty_json_value(v))
}

/// Returns `true` when a `serde_json::Value` OCSF row (flat dotted keys or nested objects)
/// represents web/HTTP/proxy/WAF traffic.
pub(crate) fn is_web_json_row(row: &Value) -> bool {
    let Some(obj) = row.as_object() else {
        return false;
    };
    let class_uid = obj.get("class_uid").and_then(json_value_as_u64).unwrap_or(0) as u32;
    if class_uid == 4002 {
        return true;
    }
    if let Some(Value::Object(m)) = obj.get("http_request") {
        if !m.is_empty() {
            return true;
        }
    }
    obj.iter()
        .any(|(k, v)| k.starts_with("http_request.") && is_non_empty_json_value(v))
}

/// Extract the first canonical public IP from an `http_request.x_forwarded_for` value,
/// handling JSON arrays (`["192.0.2.88", "10.0.0.5"]`), JSON-array-stringified strings
/// (`"[\"192.0.2.88\", \"10.0.0.5\"]"`), and comma-delimited hop lists with quote/bracket
/// trimming (100% parity with `nano-spool` Gear-1).
pub(crate) fn extract_first_public_xff_value(val: &Value) -> Option<String> {
    match val {
        Value::Array(items) => items.iter().find_map(extract_first_public_xff_value),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    return extract_first_public_xff_value(&parsed);
                }
            }
            for hop in trimmed.split(',') {
                let cleaned = hop
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
                if let Some((_, canon)) = canonical_public_ip(cleaned) {
                    return Some(canon);
                }
            }
            None
        }
        _ => None,
    }
}

/// Extract the canonical public client IP for a web/HTTP/proxy row (`WebSrcIp`), preferring
/// `http_request.x_forwarded_for` and falling back to `src_endpoint.ip` only when XFF carries
/// no public IP. Returns `None` for non-web rows.
pub(crate) fn extract_web_src_ip_from_row(row: &BTreeMap<String, Value>) -> Option<String> {
    if !is_web_flat_row(row) {
        return None;
    }
    row.get("http_request.x_forwarded_for")
        .and_then(extract_first_public_xff_value)
        .or_else(|| {
            row.get("src_endpoint.ip")
                .and_then(Value::as_str)
                .and_then(|s| canonical_public_ip(s).map(|(_, canon)| canon))
        })
}

/// Extract the canonical public non-web source IP (`SrcIp`). Returns `None` for web rows.
pub(crate) fn extract_src_ip_from_row(row: &BTreeMap<String, Value>) -> Option<String> {
    if is_web_flat_row(row) {
        return None;
    }
    row.get("src_endpoint.ip")
        .and_then(Value::as_str)
        .and_then(|s| canonical_public_ip(s).map(|(_, canon)| canon))
}

/// Extract the primary child process `(raw, normalized_basename)` across all `OCSF_PROCESS_COLUMNS`.
pub(crate) fn extract_row_child_process<'a>(
    row: &'a BTreeMap<String, Value>,
) -> Option<(&'a str, String)> {
    OCSF_PROCESS_COLUMNS.iter().find_map(|&col| {
        let raw = row.get(col)?.as_str()?;
        let norm = normalize_process_basename(raw)?;
        Some((raw, norm))
    })
}

/// Extract the normalized `parent->child` lineage across all `OCSF_PARENT_PROCESS_COLUMNS`.
pub(crate) fn extract_row_parent_child_process(
    row: &BTreeMap<String, Value>,
    child_raw: &str,
) -> Option<String> {
    OCSF_PARENT_PROCESS_COLUMNS.iter().find_map(|&col| {
        let parent_raw = row.get(col)?.as_str()?;
        format_parent_child_process(parent_raw, child_raw)
    })
}

fn insert_prevalence_artifacts_from_json(
    seen: &mut BTreeSet<(PrevalenceEntityKind, String)>,
    kind: PrevalenceEntityKind,
    val: &Value,
) {
    match val {
        Value::String(s) => {
            let norm = normalize_prevalence_artifact(kind, s);
            if !norm.is_empty() {
                seen.insert((kind, norm));
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    let norm = normalize_prevalence_artifact(kind, s);
                    if !norm.is_empty() {
                        seen.insert((kind, norm));
                    }
                }
            }
        }
        _ => {}
    }
}

/// Extract all 8 prevalence entity kinds from a flat OCSF row into `seen`.
pub(crate) fn extract_row_prevalence_artifacts(
    row: &BTreeMap<String, Value>,
    seen: &mut BTreeSet<(PrevalenceEntityKind, String)>,
) {
    for &col in PREVALENCE_HASH_COLUMNS {
        if let Some(val) = row.get(col) {
            insert_prevalence_artifacts_from_json(seen, PrevalenceEntityKind::FileHash, val);
        }
    }
    for &col in PREVALENCE_DOMAIN_COLUMNS {
        if let Some(val) = row.get(col) {
            insert_prevalence_artifacts_from_json(seen, PrevalenceEntityKind::Domain, val);
            match val {
                Value::String(s) => {
                    if let Some(reg) = extract_registered_domain(s) {
                        seen.insert((PrevalenceEntityKind::RegisteredDomain, reg));
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            if let Some(reg) = extract_registered_domain(s) {
                                seen.insert((PrevalenceEntityKind::RegisteredDomain, reg));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for &col in PREVALENCE_DST_IP_COLUMNS {
        if let Some(val) = row.get(col) {
            match val {
                Value::String(s) => {
                    if let Some((_, canon)) = canonical_public_ip(s) {
                        seen.insert((PrevalenceEntityKind::DestIp, canon));
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            if let Some((_, canon)) = canonical_public_ip(s) {
                                seen.insert((PrevalenceEntityKind::DestIp, canon));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(web_ip) = extract_web_src_ip_from_row(row) {
        seen.insert((PrevalenceEntityKind::WebSrcIp, web_ip));
    } else if let Some(src_ip) = extract_src_ip_from_row(row) {
        seen.insert((PrevalenceEntityKind::SrcIp, src_ip));
    }

    if let Some((child_raw, proc_name)) = extract_row_child_process(row) {
        seen.insert((PrevalenceEntityKind::ProcessName, proc_name));
        if let Some(pair) = extract_row_parent_child_process(row, child_raw) {
            seen.insert((PrevalenceEntityKind::ParentChildProcess, pair));
        }
    }
}

pub(crate) fn artifact_type_to_kind(t: ArtifactType) -> PrevalenceEntityKind {
    match t {
        ArtifactType::HashMd5 | ArtifactType::HashSha256 | ArtifactType::HashUnknown => {
            PrevalenceEntityKind::FileHash
        }
        ArtifactType::Domain | ArtifactType::Subdomain => PrevalenceEntityKind::Domain,
        ArtifactType::RegisteredDomain => PrevalenceEntityKind::RegisteredDomain,
        ArtifactType::IpAddress | ArtifactType::IpAddressPrivate => PrevalenceEntityKind::DestIp,
        ArtifactType::SrcIp => PrevalenceEntityKind::SrcIp,
        ArtifactType::WebSrcIp => PrevalenceEntityKind::WebSrcIp,
        ArtifactType::ProcessName => PrevalenceEntityKind::ProcessName,
        ArtifactType::ParentChildProcess => PrevalenceEntityKind::ParentChildProcess,
    }
}

pub(crate) fn normalize_prevalence_artifact(kind: PrevalenceEntityKind, raw: &str) -> String {
    match kind {
        PrevalenceEntityKind::FileHash => {
            normalize_prevalence_hex_hash(raw).unwrap_or_else(|| raw.trim().to_ascii_lowercase())
        }
        PrevalenceEntityKind::Domain => normalize_prevalence_domain(raw)
            .unwrap_or_else(|| raw.trim().trim_end_matches('.').to_ascii_lowercase()),
        PrevalenceEntityKind::RegisteredDomain => extract_registered_domain(raw)
            .or_else(|| normalize_prevalence_domain(raw))
            .unwrap_or_else(|| raw.trim().trim_end_matches('.').to_ascii_lowercase()),
        PrevalenceEntityKind::DestIp
        | PrevalenceEntityKind::SrcIp
        | PrevalenceEntityKind::WebSrcIp => canonical_public_ip(raw)
            .map(|(_, canon)| canon)
            .unwrap_or_else(|| raw.trim().to_ascii_lowercase()),
        PrevalenceEntityKind::ProcessName => {
            normalize_process_basename(raw).unwrap_or_else(|| raw.trim().to_ascii_lowercase())
        }
        PrevalenceEntityKind::ParentChildProcess => raw
            .trim()
            .split_once("->")
            .and_then(|(p, c)| format_parent_child_process(p, c))
            .unwrap_or_else(|| raw.trim().to_ascii_lowercase()),
    }
}

/// Strict entity normalization matching `nano-spool` Gear-1's `normalize_prevalence_lookup_value`.
/// Returns `None` for invalid/private/empty values so `PostPipeStage::Prevalence` only treats
/// genuinely trackable unseen entities as `NOVEL` (`host_count = 1`).
pub(crate) fn normalize_prevalence_lookup_strict(
    kind: PrevalenceEntityKind,
    raw: &str,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        PrevalenceEntityKind::FileHash => normalize_prevalence_hex_hash(trimmed),
        PrevalenceEntityKind::Domain => normalize_prevalence_domain(trimmed),
        PrevalenceEntityKind::RegisteredDomain => extract_registered_domain(trimmed),
        PrevalenceEntityKind::DestIp | PrevalenceEntityKind::SrcIp => {
            canonical_public_ip(trimmed).map(|(_, canon)| canon)
        }
        PrevalenceEntityKind::WebSrcIp => {
            extract_first_public_xff_value(&Value::String(trimmed.to_string()))
        }
        PrevalenceEntityKind::ProcessName => normalize_process_basename(trimmed),
        PrevalenceEntityKind::ParentChildProcess => {
            let (parent, child) = trimmed.split_once("->")?;
            if child.contains("->") {
                return None;
            }
            format_parent_child_process(parent, child)
        }
    }
}

pub(crate) fn resolve_artifact_type(kind: PrevalenceEntityKind, artifact: &str) -> ArtifactType {
    let detected = ArtifactType::detect(artifact);
    match kind {
        PrevalenceEntityKind::FileHash => match detected {
            ArtifactType::HashMd5 | ArtifactType::HashSha256 => detected,
            _ => ArtifactType::HashUnknown,
        },
        PrevalenceEntityKind::Domain => match detected {
            ArtifactType::Domain | ArtifactType::Subdomain => detected,
            _ => ArtifactType::Domain,
        },
        PrevalenceEntityKind::RegisteredDomain => ArtifactType::RegisteredDomain,
        PrevalenceEntityKind::DestIp => match detected {
            ArtifactType::IpAddress | ArtifactType::IpAddressPrivate => detected,
            _ => ArtifactType::IpAddress,
        },
        PrevalenceEntityKind::SrcIp => ArtifactType::SrcIp,
        PrevalenceEntityKind::WebSrcIp => ArtifactType::WebSrcIp,
        PrevalenceEntityKind::ProcessName => ArtifactType::ProcessName,
        PrevalenceEntityKind::ParentChildProcess => ArtifactType::ParentChildProcess,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xff_extractor_unwraps_json_array_strings_and_skips_private_hops() {
        assert_eq!(
            extract_first_public_xff_value(&json!(r#"["10.0.0.5", "198.51.100.88", "203.0.113.1"]"#)),
            Some("198.51.100.88".to_string())
        );
        assert_eq!(
            extract_first_public_xff_value(&json!(["192.168.1.10", "198.51.100.42"])),
            Some("198.51.100.42".to_string())
        );
        assert_eq!(
            extract_first_public_xff_value(&json!("10.0.0.1, '203.0.113.77', 198.51.100.1")),
            Some("203.0.113.77".to_string())
        );
        assert_eq!(
            extract_first_public_xff_value(&json!(r#"["10.0.0.1", "172.16.0.9"]"#)),
            None
        );
    }

    #[test]
    fn web_row_classification_ignores_empty_http_request_object() {
        let mut empty_http = BTreeMap::new();
        empty_http.insert("class_uid".to_string(), json!(4001));
        empty_http.insert("http_request".to_string(), json!({}));
        assert!(!is_web_flat_row(&empty_http));
        assert!(!is_web_json_row(&json!({ "class_uid": 4001, "http_request": {} })));

        let mut web_by_xff = BTreeMap::new();
        web_by_xff.insert("class_uid".to_string(), json!(4001));
        web_by_xff.insert(
            "http_request.x_forwarded_for".to_string(),
            json!(r#"["198.51.100.77"]"#),
        );
        assert!(is_web_flat_row(&web_by_xff));
        assert_eq!(
            extract_web_src_ip_from_row(&web_by_xff),
            Some("198.51.100.77".to_string())
        );
        assert_eq!(extract_src_ip_from_row(&web_by_xff), None);
    }

    #[test]
    fn domain_columns_exclude_src_endpoint_hostname() {
        assert!(!PREVALENCE_DOMAIN_COLUMNS.contains(&"src_endpoint.hostname"));
        let mut row = BTreeMap::new();
        row.insert("src_endpoint.hostname".to_string(), json!("client-host.corp.local"));
        let mut seen = BTreeSet::new();
        extract_row_prevalence_artifacts(&row, &mut seen);
        assert!(seen.is_empty());
    }
}
