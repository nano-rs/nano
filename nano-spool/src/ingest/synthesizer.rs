// SPDX-License-Identifier: AGPL-3.0-or-later

//! $0 Tier-1 / Tier-2 Deterministic Auto-OCSF Parser Synthesizer.
//!
//! Automatically converts previously-unseen quarantined log shapes into compiled,
//! sample-verified OCSF 1.9.0 VRL 0.38 parsers (`parser.yaml`) and hot-swaps them live via
//! `ArcSwap` (`< 1 ms`) with **ZERO LLM calls ($0 cost)**:
//!
//! - **Tier 1 (Deterministic Transport Unwrappers & Standard Formats)**:
//!   - Unwraps AWS EventBridge (`{"detail": {...}}`), Azure Event Hub (`{"records": [...]}`),
//!     Splunk HEC (`{"event": ...}`), and RFC3164/RFC5424 Syslog prefixes, then re-runs Tier-0
//!     [`classify_raw`]!
//!   - Native extractors for **CEF**, **LEEF**, **`key=value` / `logfmt`**, and **ECS/CIM JSON**.
//! - **Tier 2 (Statistical Schema & Value-Shape Profiler)**:
//!   - Profiles every field's `(normalized key name + empirical value-shape distribution)` across
//!     quarantine samples (timestamps, IPv4/IPv6, ports, emails/users, MD5/SHA1/SHA256, HTTP
//!     methods/status/URLs, DNS qtype/rcode/domain, PID/cmdline/file paths, allow/deny/auth outcomes).
//!   - Deterministically selects the best OCSF 1.9 target class (`1001`, `1007`, `3002`, `4001`,
//!     `4002`, `4003`, `6003`) with confidence score `0.0..=1.0`, generates strict VRL 0.38 code
//!     + `parser.yaml` (preserving `raw_data` & low-confidence keys under `unmapped`), compiles &
//!     verifies against ALL samples, and atomically hot-swaps into [`ParserRegistry`]!

use crate::ingest::fingerprint::{classify_raw, structural_fingerprint, Classification};
use crate::ingest::registry::{compile_vrl, ParserRegistry};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;
use vrl::compiler::runtime::Runtime as VrlRuntime;
use vrl::compiler::{TargetValue, TimeZone};
use vrl::value::{KeyString, Secrets, Value as VrlValue};

/// Detected outer transport envelope stripped by Tier 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvelopeKind {
    None,
    AwsEventBridge,
    AzureEventHub,
    SplunkHec,
    SyslogPrefix,
}

/// Result of Tier-1 transport envelope unwrapping + Tier-0 re-classification.
#[derive(Debug, Clone)]
pub struct UnwrapResult {
    pub envelope: EnvelopeKind,
    pub inner_payload: String,
    pub tier0_match: Option<Classification>,
}

/// Detected inner wire syntax after stripping any outer transport envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InnerFormat {
    Json,
    EcsCimJson,
    Cef,
    Leef,
    KeyValue,
}

/// Semantic OCSF slot inferred by combining normalized key name + empirical value shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SemanticSlot {
    Time,
    SrcIp,
    DstIp,
    SrcPort,
    DstPort,
    Proto,
    User,
    Action,
    Outcome,
    HttpMethod,
    HttpStatus,
    Url,
    UrlPath,
    UserAgent,
    DnsQuery,
    DnsQtype,
    DnsRcode,
    ProcessName,
    ProcessPid,
    ProcessCmdLine,
    ParentProcessName,
    FilePath,
    FileHashSha256,
    ApiOperation,
    ApiService,
    CloudAccount,
    CloudRegion,
    DeviceHostname,
    Message,
    Severity,
    BytesIn,
    BytesOut,
}

/// Target OCSF 1.9 class chosen by the Tier-2 deterministic classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfClassTarget {
    pub class_uid: u32,
    pub class_name: &'static str,
    pub category_uid: u32,
    pub category_name: &'static str,
    pub default_activity_id: u32,
    pub default_activity_name: &'static str,
}

impl OcsfClassTarget {
    pub const FILE_ACTIVITY: Self = Self {
        class_uid: 1001,
        class_name: "File System Activity",
        category_uid: 1,
        category_name: "System Activity",
        default_activity_id: 1,
        default_activity_name: "Create",
    };
    pub const PROCESS_ACTIVITY: Self = Self {
        class_uid: 1007,
        class_name: "Process Activity",
        category_uid: 1,
        category_name: "System Activity",
        default_activity_id: 1,
        default_activity_name: "Launch",
    };
    pub const AUTHENTICATION: Self = Self {
        class_uid: 3002,
        class_name: "Authentication",
        category_uid: 3,
        category_name: "Identity & Access Management",
        default_activity_id: 1,
        default_activity_name: "Logon",
    };
    pub const NETWORK_ACTIVITY: Self = Self {
        class_uid: 4001,
        class_name: "Network Activity",
        category_uid: 4,
        category_name: "Network Activity",
        default_activity_id: 6,
        default_activity_name: "Traffic",
    };
    pub const HTTP_ACTIVITY: Self = Self {
        class_uid: 4002,
        class_name: "HTTP Activity",
        category_uid: 4,
        category_name: "Network Activity",
        default_activity_id: 3,
        default_activity_name: "Get",
    };
    pub const DNS_ACTIVITY: Self = Self {
        class_uid: 4003,
        class_name: "DNS Activity",
        category_uid: 4,
        category_name: "Network Activity",
        default_activity_id: 1,
        default_activity_name: "Query",
    };
    pub const API_ACTIVITY: Self = Self {
        class_uid: 6003,
        class_name: "API Activity",
        category_uid: 6,
        category_name: "Application Activity",
        default_activity_id: 2,
        default_activity_name: "Read",
    };
}

/// Complete output of [`synthesize_parser_from_samples`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesizedParser {
    pub parser_name: String,
    pub source_type: String,
    pub fingerprint: String,
    pub envelope: EnvelopeKind,
    pub inner_format: InnerFormat,
    /// When Tier 1 unwrapped a known parser (e.g. EventBridge -> `aws_cloudtrail_ocsf`).
    pub delegated_tier0_parser: Option<String>,
    pub target_class_uid: u32,
    pub target_class_name: String,
    pub confidence: f64,
    pub mapped_fields: BTreeMap<String, String>,
    pub parser_vrl: String,
    pub parser_yaml: String,
}

/// Verification summary from executing the synthesized VRL 0.38 program on all input samples.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesisVerification {
    pub samples_tested: usize,
    pub samples_passed: usize,
    pub verified_class_uids: Vec<u32>,
    pub compile_us: u64,
}

/// Combined result returned by [`synthesize_and_hotswap`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotSwapSynthesisResult {
    pub parser: SynthesizedParser,
    pub verification: SynthesisVerification,
    pub generation: u64,
    pub hotswap_us: u64,
}

// -----------------------------------------------------------------------------
// Tier 1: Deterministic Transport Envelope Unwrapper
// -----------------------------------------------------------------------------

/// Detect & unwrap common outer transport envelopes (AWS EventBridge, Azure Event Hub,
/// Splunk HEC, RFC3164/RFC5424 Syslog prefixes) and re-run Tier-0 [`classify_raw`] on the
/// inner payload.
pub fn unwrap_transport_envelope(raw: &str) -> UnwrapResult {
    let trimmed = raw.trim();

    if trimmed.starts_with('{') {
        if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
            // 1. AWS EventBridge: `{"detail": {...}, "detail-type": ..., "source": ...}`
            if let Some(detail) = obj.get("detail") {
                if detail.is_object()
                    && (obj.contains_key("detail-type")
                        || (obj.contains_key("source") && obj.contains_key("account"))
                        || obj.contains_key("region"))
                {
                    let inner = serde_json::to_string(detail).unwrap_or_default();
                    let tier0_match = classify_raw(&inner);
                    return UnwrapResult {
                        envelope: EnvelopeKind::AwsEventBridge,
                        inner_payload: inner,
                        tier0_match,
                    };
                }
            }

            // 2. Azure Event Hub batch wrapper: `{"records": [{...}, ...]}`
            if let Some(JsonValue::Array(recs)) = obj.get("records") {
                if let Some(first @ JsonValue::Object(_)) = recs.first() {
                    if obj.len() <= 2 {
                        let inner = serde_json::to_string(first).unwrap_or_default();
                        let tier0_match = classify_raw(&inner);
                        return UnwrapResult {
                            envelope: EnvelopeKind::AzureEventHub,
                            inner_payload: inner,
                            tier0_match,
                        };
                    }
                }
            }

            // 3. Splunk HEC envelope: `{"event": ..., "sourcetype"|"time"|"host": ...}`
            if let Some(ev) = obj.get("event") {
                if !obj.contains_key("routing")
                    && !obj.contains_key("metadata")
                    && (obj.contains_key("sourcetype")
                        || obj.contains_key("host")
                        || obj.contains_key("index")
                        || obj.contains_key("time"))
                {
                    let inner = match ev {
                        JsonValue::String(s) => s.clone(),
                        other => serde_json::to_string(other).unwrap_or_default(),
                    };
                    let tier0_match = classify_raw(&inner);
                    return UnwrapResult {
                        envelope: EnvelopeKind::SplunkHec,
                        inner_payload: inner,
                        tier0_match,
                    };
                }
            }
        }
    }

    // 4. Syslog RFC3164/RFC5424 prefix wrapping JSON, CEF, LEEF, or structured KV
    if let Some(inner) = strip_syslog_prefix(trimmed) {
        let tier0_match = classify_raw(inner);
        return UnwrapResult {
            envelope: EnvelopeKind::SyslogPrefix,
            inner_payload: inner.to_string(),
            tier0_match,
        };
    }

    UnwrapResult {
        envelope: EnvelopeKind::None,
        inner_payload: trimmed.to_string(),
        tier0_match: classify_raw(trimmed),
    }
}

/// If `s` begins with a syslog `<PRI>...` header wrapping CEF, LEEF, JSON, or `k=v` pairs,
/// return the inner structured body slice.
fn strip_syslog_prefix(s: &str) -> Option<&str> {
    if !s.starts_with('<') {
        return None;
    }
    let gt = s.find('>')?;
    if gt > 5 {
        return None;
    }
    let rest = &s[gt + 1..];
    // Look for embedded CEF:, LEEF:, or JSON `{` after header.
    if let Some(pos) = rest.find("CEF:") {
        return Some(&rest[pos..]);
    }
    if let Some(pos) = rest.find("LEEF:") {
        return Some(&rest[pos..]);
    }
    if let Some(pos) = rest.find('{') {
        if rest.trim_end().ends_with('}') {
            return Some(rest[pos..].trim());
        }
    }
    // Look for structured KV body after `proc: ` or RFC5424 ` - `
    if let Some(pos) = rest.find(" - ") {
        let after = rest[pos + 3..].trim();
        if count_kv_pairs(after) >= 3 {
            return Some(after);
        }
    }
    if let Some(colon) = rest.find(": ") {
        let after = rest[colon + 2..].trim();
        if count_kv_pairs(after) >= 3 {
            return Some(after);
        }
    }
    None
}

// -----------------------------------------------------------------------------
// Tier 1/2 Field Extraction & Empirical Shape Profiling
// -----------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FieldProfile {
    /// Original raw field path (e.g. `source.ip` for nested JSON, `src` for CEF/KV).
    raw_path: String,
    /// Path segments (e.g. `["source", "ip"]` for nested JSON, `["src"]` for flat KV/CEF).
    path_segments: Vec<String>,
    non_empty_count: usize,
    total_seen: usize,
    ip_hits: usize,
    port_hits: usize,
    int_hits: usize,
    ts_rfc3339_hits: usize,
    ts_epoch_ms_hits: usize,
    ts_epoch_sec_hits: usize,
    email_hits: usize,
    url_hits: usize,
    url_path_hits: usize,
    http_method_hits: usize,
    http_status_hits: usize,
    sha256_hits: usize,
    dns_qtype_hits: usize,
    dns_rcode_hits: usize,
    domain_hits: usize,
    file_path_hits: usize,
    proto_hits: usize,
    outcome_hits: usize,
    sample_values: Vec<String>,
}

impl FieldProfile {
    fn observe(&mut self, val: &str) {
        self.total_seen += 1;
        let v = val.trim();
        if v.is_empty() || v == "-" || v == "null" {
            return;
        }
        self.non_empty_count += 1;
        if self.sample_values.len() < 8 {
            self.sample_values.push(v.to_string());
        }

        if v.parse::<IpAddr>().is_ok() {
            self.ip_hits += 1;
        }
        if let Ok(n) = v.parse::<i64>() {
            self.int_hits += 1;
            if (0..=65535).contains(&n) {
                self.port_hits += 1;
            }
            if (100..=599).contains(&n) {
                self.http_status_hits += 1;
            }
            if (1_000_000_000_000..=4_102_444_800_000).contains(&n) {
                self.ts_epoch_ms_hits += 1;
            } else if (1_000_000_000..=4_102_444_800).contains(&n) {
                self.ts_epoch_sec_hits += 1;
            }
        }
        if chrono::DateTime::parse_from_rfc3339(v).is_ok() {
            self.ts_rfc3339_hits += 1;
        }
        if v.contains('@') && v.contains('.') && !v.contains(' ') && v.len() >= 5 {
            self.email_hits += 1;
        }
        if v.starts_with("http://") || v.starts_with("https://") {
            self.url_hits += 1;
        } else if v.starts_with('/') && !v.contains(' ') {
            self.url_path_hits += 1;
        }
        if matches!(
            v.to_ascii_uppercase().as_str(),
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT"
        ) {
            self.http_method_hits += 1;
        }
        if v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()) {
            self.sha256_hits += 1;
        }
        if matches!(
            v.to_ascii_uppercase().as_str(),
            "A" | "AAAA" | "CNAME" | "TXT" | "MX" | "PTR" | "SRV" | "NS" | "SOA"
        ) {
            self.dns_qtype_hits += 1;
        }
        if matches!(
            v.to_ascii_uppercase().as_str(),
            "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "FORMERR"
        ) {
            self.dns_rcode_hits += 1;
        }
        if looks_like_domain(v) {
            self.domain_hits += 1;
        }
        if looks_like_file_path(v) {
            self.file_path_hits += 1;
        }
        if matches!(
            v.to_ascii_lowercase().as_str(),
            "tcp" | "udp" | "icmp" | "icmpv6" | "sctp" | "gre" | "esp" | "6" | "17"
        ) {
            self.proto_hits += 1;
        }
        if matches!(
            v.to_ascii_lowercase().as_str(),
            "allow"
                | "allowed"
                | "accept"
                | "accepted"
                | "permit"
                | "permitted"
                | "pass"
                | "block"
                | "blocked"
                | "deny"
                | "denied"
                | "drop"
                | "dropped"
                | "reject"
                | "rejected"
                | "success"
                | "succeeded"
                | "ok"
                | "failure"
                | "failed"
                | "fail"
                | "error"
        ) {
            self.outcome_hits += 1;
        }
    }

    fn ratio(&self, hits: usize) -> f64 {
        if self.non_empty_count == 0 {
            0.0
        } else {
            hits as f64 / self.non_empty_count as f64
        }
    }
}

fn looks_like_domain(v: &str) -> bool {
    if v.len() < 4 || v.len() > 253 || v.contains(' ') || v.contains('/') || v.contains('@') {
        return false;
    }
    if v.parse::<IpAddr>().is_ok() {
        return false;
    }
    let parts: Vec<&str> = v.trim_end_matches('.').split('.').collect();
    parts.len() >= 2
        && parts.last().is_some_and(|tld| {
            tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_alphabetic())
        })
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

fn looks_like_file_path(v: &str) -> bool {
    (v.starts_with('/') && v.matches('/').count() >= 2)
        || (v.len() >= 4
            && v.as_bytes()[0].is_ascii_alphabetic()
            && v.as_bytes()[1] == b':'
            && (v.as_bytes()[2] == b'\\' || v.as_bytes()[2] == b'/'))
}

fn detect_inner_format(inners: &[String]) -> InnerFormat {
    let mut json_cnt = 0usize;
    let mut ecs_cnt = 0usize;
    let mut cef_cnt = 0usize;
    let mut leef_cnt = 0usize;
    let mut kv_cnt = 0usize;

    for s in inners {
        let t = s.trim();
        if t.starts_with("CEF:") {
            cef_cnt += 1;
        } else if t.starts_with("LEEF:") {
            leef_cnt += 1;
        } else if t.starts_with('{') && t.ends_with('}') {
            json_cnt += 1;
            if t.contains("\"source\"") && t.contains("\"destination\"")
                || t.contains("\"ecs\"")
                || t.contains("\"@timestamp\"") && (t.contains("\"event\"") || t.contains("\"host\""))
            {
                ecs_cnt += 1;
            }
        } else if count_kv_pairs(t) >= 2 {
            kv_cnt += 1;
        }
    }

    if cef_cnt >= json_cnt && cef_cnt >= leef_cnt && cef_cnt >= kv_cnt && cef_cnt > 0 {
        InnerFormat::Cef
    } else if leef_cnt >= json_cnt && leef_cnt >= kv_cnt && leef_cnt > 0 {
        InnerFormat::Leef
    } else if json_cnt >= kv_cnt && json_cnt > 0 {
        if ecs_cnt > 0 {
            InnerFormat::EcsCimJson
        } else {
            InnerFormat::Json
        }
    } else {
        InnerFormat::KeyValue
    }
}

fn count_kv_pairs(s: &str) -> usize {
    parse_kv_pairs_rust(s).len()
}

/// Simple deterministic `key=value` / `logfmt` tokenizer (handles double-quoted values).
fn parse_kv_pairs_rust(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' || i == k_start {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = s[k_start..i].to_string();
        i += 1; // skip '='
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' {
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let v = s[v_start..i].to_string();
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            v
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            s[v_start..i].to_string()
        };
        if key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.')
        {
            out.push((key, val));
        }
    }
    out
}

/// Parse CEF header + extension KV pairs into flat `(key, value)` pairs for profiling.
fn parse_cef_fields_rust(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(rest) = s.trim().strip_prefix("CEF:") else {
        return out;
    };
    let parts: Vec<&str> = rest.splitn(8, '|').collect();
    if parts.len() < 7 {
        return out;
    }
    out.push(("deviceVendor".to_string(), parts[1].to_string()));
    out.push(("deviceProduct".to_string(), parts[2].to_string()));
    out.push(("deviceVersion".to_string(), parts[3].to_string()));
    out.push(("deviceEventClassId".to_string(), parts[4].to_string()));
    out.push(("name".to_string(), parts[5].to_string()));
    out.push(("severity".to_string(), parts[6].to_string()));
    if let Some(ext) = parts.get(7) {
        // CEF extensions are `key=value` where values may contain spaces until next `word=`.
        let tokens: Vec<&str> = ext.split_ascii_whitespace().collect();
        let mut cur_k: Option<String> = None;
        let mut cur_v = String::new();
        for tok in tokens {
            if let Some((k, v)) = tok.split_once('=') {
                if !k.is_empty() && k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    if let Some(prev_k) = cur_k.take() {
                        out.push((prev_k, cur_v.trim().to_string()));
                    }
                    cur_k = Some(k.to_string());
                    cur_v = v.to_string();
                    continue;
                }
            }
            if cur_k.is_some() {
                cur_v.push(' ');
                cur_v.push_str(tok);
            }
        }
        if let Some(prev_k) = cur_k {
            out.push((prev_k, cur_v.trim().to_string()));
        }
    }
    out
}

/// Parse LEEF header + tab/space-delimited KV pairs into flat `(key, value)` pairs.
fn parse_leef_fields_rust(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(rest) = s.trim().strip_prefix("LEEF:") else {
        return out;
    };
    let parts: Vec<&str> = rest.splitn(6, '|').collect();
    if parts.len() < 6 {
        return out;
    }
    out.push(("vendor".to_string(), parts[1].to_string()));
    out.push(("product".to_string(), parts[2].to_string()));
    out.push(("event_id".to_string(), parts[4].to_string()));
    let body = parts[5];
    let delim = if body.contains('\t') { '\t' } else { ' ' };
    for chunk in body.split(delim) {
        if let Some((k, v)) = chunk.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                out.push((k.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

fn flatten_json_into_profiles(
    val: &JsonValue,
    prefix: &[String],
    profiles: &mut BTreeMap<String, FieldProfile>,
) {
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                let mut segs = prefix.to_vec();
                segs.push(k.clone());
                match v {
                    JsonValue::Object(_) => {
                        if segs.len() <= 4 {
                            flatten_json_into_profiles(v, &segs, profiles);
                        }
                    }
                    JsonValue::Array(_) => {}
                    JsonValue::Null => {}
                    JsonValue::String(s) => {
                        let path = segs.join(".");
                        let p = profiles.entry(path.clone()).or_insert_with(|| FieldProfile {
                            raw_path: path,
                            path_segments: segs,
                            ..FieldProfile::default()
                        });
                        p.observe(s);
                    }
                    JsonValue::Number(n) => {
                        let path = segs.join(".");
                        let p = profiles.entry(path.clone()).or_insert_with(|| FieldProfile {
                            raw_path: path,
                            path_segments: segs,
                            ..FieldProfile::default()
                        });
                        p.observe(&n.to_string());
                    }
                    JsonValue::Bool(b) => {
                        let path = segs.join(".");
                        let p = profiles.entry(path.clone()).or_insert_with(|| FieldProfile {
                            raw_path: path,
                            path_segments: segs,
                            ..FieldProfile::default()
                        });
                        p.observe(if *b { "true" } else { "false" });
                    }
                }
            }
        }
        _ => {}
    }
}

/// Infer the best semantic OCSF slot for one profiled field using BOTH normalized key name
/// AND empirical value-shape statistics across samples.
fn infer_slot(profile: &FieldProfile) -> Option<(SemanticSlot, f64)> {
    let k = normalize_key(&profile.raw_path);
    let last = profile
        .path_segments
        .last()
        .map(|s| normalize_key(s))
        .unwrap_or_else(|| k.clone());

    // 1. Timestamps
    if (profile.ratio(profile.ts_rfc3339_hits) >= 0.5
        || profile.ratio(profile.ts_epoch_ms_hits) >= 0.5
        || profile.ratio(profile.ts_epoch_sec_hits) >= 0.5)
        && (k.contains("time") || k.contains("date") || k == "ts" || k == "rt" || k == "end")
    {
        return Some((SemanticSlot::Time, 0.98));
    }
    if matches!(
        k.as_str(),
        "timestamp" | "@timestamp" | "eventtime" | "event_time" | "created_at" | "occurred_at" | "ts" | "rt" | "devtime"
    ) {
        return Some((SemanticSlot::Time, 0.90));
    }

    // 2. Source & Destination IPs (require IP shape or explicit IP key)
    let is_ip_shaped = profile.ratio(profile.ip_hits) >= 0.5;
    if is_ip_shaped || k.ends_with("_ip") || k.ends_with(".ip") || matches!(last.as_str(), "src" | "dst" | "srcip" | "dstip" | "clientip" | "sourceipaddress") {
        if matches!(
            k.as_str(),
            "src"
                | "src_ip"
                | "srcip"
                | "source_ip"
                | "source.ip"
                | "sourceaddress"
                | "client_ip"
                | "clientip"
                | "client.ip"
                | "remote_ip"
                | "remote_addr"
                | "actor_ip"
                | "sourceipaddress"
                | "ip_address"
                | "ip"
        ) || (is_ip_shaped && (k.contains("src") || k.contains("source") || k.contains("client") || k.contains("remote") || k.contains("caller")))
        {
            return Some((SemanticSlot::SrcIp, if is_ip_shaped { 0.98 } else { 0.85 }));
        }
        if matches!(
            k.as_str(),
            "dst"
                | "dst_ip"
                | "dstip"
                | "dest_ip"
                | "destip"
                | "destination_ip"
                | "destination.ip"
                | "destinationaddress"
                | "server_ip"
                | "target_ip"
        ) || (is_ip_shaped && (k.contains("dst") || k.contains("dest") || k.contains("target") || k.contains("server")))
        {
            return Some((SemanticSlot::DstIp, if is_ip_shaped { 0.98 } else { 0.85 }));
        }
        if is_ip_shaped {
            return Some((SemanticSlot::SrcIp, 0.72));
        }
    }

    // 3. Ports
    let is_port_shaped = profile.ratio(profile.port_hits) >= 0.5;
    if matches!(k.as_str(), "spt" | "src_port" | "srcport" | "source_port" | "source.port" | "client_port" | "sport") {
        return Some((SemanticSlot::SrcPort, if is_port_shaped { 0.95 } else { 0.80 }));
    }
    if matches!(k.as_str(), "dpt" | "dst_port" | "dstport" | "dest_port" | "destination_port" | "destination.port" | "server_port" | "dport" | "target_port") {
        return Some((SemanticSlot::DstPort, if is_port_shaped { 0.95 } else { 0.80 }));
    }

    // 4. Protocol
    if matches!(k.as_str(), "proto" | "protocol" | "network.transport" | "network.protocol")
        || (profile.ratio(profile.proto_hits) >= 0.6 && k.contains("proto"))
    {
        return Some((SemanticSlot::Proto, 0.92));
    }

    // 5. Identity / User
    if matches!(
        k.as_str(),
        "user"
            | "username"
            | "user_name"
            | "user.name"
            | "user.email"
            | "email"
            | "user_email"
            | "actor"
            | "actor_email"
            | "actor.email"
            | "actor_user"
            | "suser"
            | "duser"
            | "usrname"
            | "account"
            | "principal"
            | "login"
            | "useridentity.username"
    ) || (profile.ratio(profile.email_hits) >= 0.5
        && (k.contains("user") || k.contains("email") || k.contains("actor") || k.contains("account")))
    {
        return Some((SemanticSlot::User, 0.94));
    }

    // 6. HTTP fields
    if matches!(k.as_str(), "method" | "http_method" | "http.request.method" | "requestmethod")
        || (profile.ratio(profile.http_method_hits) >= 0.6 && k.contains("method"))
    {
        return Some((SemanticSlot::HttpMethod, 0.96));
    }
    if matches!(k.as_str(), "status_code" | "http_status" | "http.response.status_code" | "response_code")
        || (profile.ratio(profile.http_status_hits) >= 0.7 && k.contains("status"))
    {
        return Some((SemanticSlot::HttpStatus, 0.94));
    }
    if matches!(k.as_str(), "url" | "full_url" | "url.full" | "request" | "http_url")
        || profile.ratio(profile.url_hits) >= 0.7
    {
        return Some((SemanticSlot::Url, 0.93));
    }
    if matches!(k.as_str(), "uri" | "path" | "url_path" | "url.path" | "request_uri")
        && (profile.ratio(profile.url_path_hits) >= 0.5 || k.contains("uri") || k.contains("url"))
    {
        return Some((SemanticSlot::UrlPath, 0.88));
    }
    if matches!(k.as_str(), "user_agent" | "useragent" | "user_agent.original" | "http_user_agent" | "ua") {
        return Some((SemanticSlot::UserAgent, 0.94));
    }

    // 7. DNS fields
    if matches!(k.as_str(), "qname" | "query_name" | "dns_query" | "dns.question.name" | "query")
        && (profile.ratio(profile.domain_hits) >= 0.5 || k.contains("dns") || k.contains("qname"))
    {
        return Some((SemanticSlot::DnsQuery, 0.95));
    }
    if matches!(k.as_str(), "qtype" | "query_type" | "dns.question.type")
        || profile.ratio(profile.dns_qtype_hits) >= 0.7
    {
        return Some((SemanticSlot::DnsQtype, 0.95));
    }
    if matches!(k.as_str(), "rcode" | "dns_rcode" | "dns.response_code")
        || profile.ratio(profile.dns_rcode_hits) >= 0.7
    {
        return Some((SemanticSlot::DnsRcode, 0.95));
    }

    // 8. Process / File / Hash fields
    if matches!(k.as_str(), "cmd" | "cmdline" | "cmd_line" | "command_line" | "process.command_line" | "process_cmdline") {
        return Some((SemanticSlot::ProcessCmdLine, 0.96));
    }
    if matches!(k.as_str(), "process" | "process_name" | "process.name" | "proc_name" | "comm" | "exe_name") {
        return Some((SemanticSlot::ProcessName, 0.93));
    }
    if matches!(k.as_str(), "pid" | "process_id" | "process.pid") && profile.ratio(profile.int_hits) >= 0.5 {
        return Some((SemanticSlot::ProcessPid, 0.94));
    }
    if matches!(k.as_str(), "parent_process" | "parent_name" | "process.parent.name") {
        return Some((SemanticSlot::ParentProcessName, 0.90));
    }
    if matches!(k.as_str(), "file_path" | "file.path" | "filepath" | "target_file" | "path")
        && (profile.ratio(profile.file_path_hits) >= 0.5 || k.contains("file"))
    {
        return Some((SemanticSlot::FilePath, 0.92));
    }
    if matches!(k.as_str(), "sha256" | "file_sha256" | "file.hash.sha256" | "process_sha256")
        || profile.ratio(profile.sha256_hits) >= 0.7
    {
        return Some((SemanticSlot::FileHashSha256, 0.95));
    }

    // 9. API / Cloud fields
    if matches!(k.as_str(), "eventname" | "operation" | "api_operation" | "api_action" | "rpc_method") {
        return Some((SemanticSlot::ApiOperation, 0.94));
    }
    if matches!(k.as_str(), "eventsource" | "service" | "api_service" | "service_name") {
        return Some((SemanticSlot::ApiService, 0.88));
    }
    if matches!(k.as_str(), "recipientaccountid" | "account_id" | "cloud.account.id" | "aws_account") {
        return Some((SemanticSlot::CloudAccount, 0.92));
    }
    if matches!(k.as_str(), "awsregion" | "region" | "cloud.region") {
        return Some((SemanticSlot::CloudRegion, 0.90));
    }

    // 10. Action & Outcome
    if matches!(k.as_str(), "outcome" | "result" | "auth_result" | "event.outcome" | "verdict" | "disposition")
        || (matches!(k.as_str(), "status" | "action" | "act") && profile.ratio(profile.outcome_hits) >= 0.5)
    {
        return Some((SemanticSlot::Outcome, 0.92));
    }
    if matches!(k.as_str(), "action" | "act" | "event_type" | "event_action" | "event.action" | "auth_event" | "name") {
        return Some((SemanticSlot::Action, 0.88));
    }

    // 11. Host / Traffic / Message / Severity
    if matches!(k.as_str(), "host" | "hostname" | "host.name" | "device" | "device_name" | "computer" | "dvc" | "shost") {
        return Some((SemanticSlot::DeviceHostname, 0.90));
    }
    if matches!(k.as_str(), "bytes_in" | "in_bytes" | "rx_bytes" | "received_bytes") {
        return Some((SemanticSlot::BytesIn, 0.90));
    }
    if matches!(k.as_str(), "bytes_out" | "out_bytes" | "tx_bytes" | "sent_bytes" | "bytes") {
        return Some((SemanticSlot::BytesOut, 0.88));
    }
    if matches!(k.as_str(), "message" | "msg" | "description" | "reason" | "summary") {
        return Some((SemanticSlot::Message, 0.82));
    }
    if matches!(k.as_str(), "severity" | "level" | "sev" | "priority") {
        return Some((SemanticSlot::Severity, 0.85));
    }

    None
}

fn normalize_key(k: &str) -> String {
    k.trim().to_ascii_lowercase()
}

/// Choose the target OCSF 1.9 class deterministically from inferred slots + sample vocabulary.
fn classify_target_ocsf_class(
    slots: &BTreeMap<SemanticSlot, (&FieldProfile, f64)>,
    all_keys: &BTreeSet<String>,
    raw_samples: &[String],
) -> (OcsfClassTarget, f64) {
    let mut scores: Vec<(OcsfClassTarget, f64)> = vec![
        (OcsfClassTarget::AUTHENTICATION, 0.0),
        (OcsfClassTarget::DNS_ACTIVITY, 0.0),
        (OcsfClassTarget::HTTP_ACTIVITY, 0.0),
        (OcsfClassTarget::PROCESS_ACTIVITY, 0.0),
        (OcsfClassTarget::FILE_ACTIVITY, 0.0),
        (OcsfClassTarget::API_ACTIVITY, 0.0),
        (OcsfClassTarget::NETWORK_ACTIVITY, 0.0),
    ];

    let bump = |scores: &mut Vec<(OcsfClassTarget, f64)>, cuid: u32, delta: f64| {
        if let Some(entry) = scores.iter_mut().find(|(c, _)| c.class_uid == cuid) {
            entry.1 += delta;
        }
    };

    // Auth signals (3002)
    let auth_vocab = all_keys.iter().any(|k| {
        k.contains("auth")
            || k.contains("login")
            || k.contains("logon")
            || k.contains("signin")
            || k.contains("mfa")
            || k.contains("sso")
            || k.contains("session")
    }) || raw_samples.iter().any(|s| {
        let lc = s.to_ascii_lowercase();
        lc.contains("login")
            || lc.contains("logon")
            || lc.contains("sign_in")
            || lc.contains("signin")
            || lc.contains("auth_")
            || lc.contains("authentication")
            || lc.contains("mfa")
    });
    if auth_vocab {
        bump(&mut scores, 3002, 3.5);
    }
    if slots.contains_key(&SemanticSlot::User) {
        bump(&mut scores, 3002, 1.5);
    }
    if slots.contains_key(&SemanticSlot::Outcome) && slots.contains_key(&SemanticSlot::User) {
        bump(&mut scores, 3002, 1.2);
    }

    // DNS signals (4003)
    if slots.contains_key(&SemanticSlot::DnsQuery) {
        bump(&mut scores, 4003, 4.0);
    }
    if slots.contains_key(&SemanticSlot::DnsQtype) {
        bump(&mut scores, 4003, 2.5);
    }
    if slots.contains_key(&SemanticSlot::DnsRcode) {
        bump(&mut scores, 4003, 2.5);
    }

    // HTTP signals (4002)
    if slots.contains_key(&SemanticSlot::HttpMethod) {
        bump(&mut scores, 4002, 3.5);
    }
    if slots.contains_key(&SemanticSlot::Url) || slots.contains_key(&SemanticSlot::UrlPath) {
        bump(&mut scores, 4002, 2.5);
    }
    if slots.contains_key(&SemanticSlot::HttpStatus) {
        bump(&mut scores, 4002, 2.0);
    }

    // Process signals (1007)
    if slots.contains_key(&SemanticSlot::ProcessCmdLine) {
        bump(&mut scores, 1007, 4.5);
    }
    if slots.contains_key(&SemanticSlot::ProcessName) {
        bump(&mut scores, 1007, 2.5);
    }
    if slots.contains_key(&SemanticSlot::ProcessPid) {
        bump(&mut scores, 1007, 2.0);
    }

    // File signals (1001)
    if slots.contains_key(&SemanticSlot::FilePath) {
        bump(&mut scores, 1001, 3.0);
    }
    if slots.contains_key(&SemanticSlot::FileHashSha256) {
        bump(&mut scores, 1001, 2.0);
    }

    // API signals (6003)
    if slots.contains_key(&SemanticSlot::ApiOperation) {
        bump(&mut scores, 6003, 4.5);
    }
    if slots.contains_key(&SemanticSlot::ApiService) {
        bump(&mut scores, 6003, 2.0);
    }
    if slots.contains_key(&SemanticSlot::CloudAccount)
        || slots.contains_key(&SemanticSlot::CloudRegion)
    {
        bump(&mut scores, 6003, 2.0);
    }

    // Network / Firewall signals (4001)
    if slots.contains_key(&SemanticSlot::SrcIp) && slots.contains_key(&SemanticSlot::DstIp) {
        bump(&mut scores, 4001, 3.5);
    }
    if slots.contains_key(&SemanticSlot::DstPort) {
        bump(&mut scores, 4001, 1.5);
    }
    if slots.contains_key(&SemanticSlot::Proto) {
        bump(&mut scores, 4001, 1.5);
    }
    if slots.contains_key(&SemanticSlot::Outcome) && slots.contains_key(&SemanticSlot::DstIp) {
        bump(&mut scores, 4001, 1.0);
    }

    scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let (best_target, best_score) = scores[0];
    let second_score = scores.get(1).map(|s| s.1).unwrap_or(0.0);

    if best_score <= 0.0 {
        return (OcsfClassTarget::API_ACTIVITY, 0.50);
    }
    let margin = (best_score - second_score).max(0.0);
    let confidence = ((0.55 + (best_score / 10.0).min(0.30) + (margin / 6.0).min(0.14)).min(0.99)
        * 100.0)
        .round()
        / 100.0;
    (best_target, confidence)
}

// -----------------------------------------------------------------------------
// Tier 2: Strict VRL 0.38 Code Generator
// -----------------------------------------------------------------------------

/// Synthesize a real, strict-VRL-0.38 OCSF 1.9.0 parser + `parser.yaml` deterministically
/// from quarantined sample payloads (**$0 cost, ZERO LLM calls**).
pub fn synthesize_parser_from_samples(
    fingerprint: &str,
    samples: &[String],
) -> anyhow::Result<SynthesizedParser> {
    if samples.is_empty() {
        anyhow::bail!("synthesize_parser_from_samples requires at least 1 sample");
    }

    // Tier 1: unwrap outer transport envelopes & check if inner matches a known Tier-0 parser!
    let unwrapped: Vec<UnwrapResult> = samples
        .iter()
        .map(|s| unwrap_transport_envelope(s))
        .collect();
    let envelope = unwrapped
        .iter()
        .map(|u| u.envelope)
        .find(|e| *e != EnvelopeKind::None)
        .unwrap_or(EnvelopeKind::None);
    let inner_strings: Vec<String> = unwrapped.iter().map(|u| u.inner_payload.clone()).collect();

    // Check if Tier-1 unwrapping revealed a known Tier-0 parser (e.g. EventBridge -> aws_cloudtrail_ocsf!)
    let delegated_tier0 = unwrapped.iter().find_map(|u| u.tier0_match);
    let inner_format = detect_inner_format(&inner_strings);

    // Profile every extracted field across all samples.
    let mut profiles: BTreeMap<String, FieldProfile> = BTreeMap::new();
    for inner in &inner_strings {
        match inner_format {
            InnerFormat::Json | InnerFormat::EcsCimJson => {
                if let Ok(val) = serde_json::from_str::<JsonValue>(inner) {
                    flatten_json_into_profiles(&val, &[], &mut profiles);
                }
            }
            InnerFormat::Cef => {
                for (k, v) in parse_cef_fields_rust(inner) {
                    let p = profiles.entry(k.clone()).or_insert_with(|| FieldProfile {
                        raw_path: k.clone(),
                        path_segments: vec![k],
                        ..FieldProfile::default()
                    });
                    p.observe(&v);
                }
            }
            InnerFormat::Leef => {
                for (k, v) in parse_leef_fields_rust(inner) {
                    let p = profiles.entry(k.clone()).or_insert_with(|| FieldProfile {
                        raw_path: k.clone(),
                        path_segments: vec![k],
                        ..FieldProfile::default()
                    });
                    p.observe(&v);
                }
            }
            InnerFormat::KeyValue => {
                for (k, v) in parse_kv_pairs_rust(inner) {
                    let p = profiles.entry(k.clone()).or_insert_with(|| FieldProfile {
                        raw_path: k.clone(),
                        path_segments: vec![k],
                        ..FieldProfile::default()
                    });
                    p.observe(&v);
                }
            }
        }
    }

    // Assign highest-confidence field to each semantic OCSF slot.
    let mut best_slots: BTreeMap<SemanticSlot, (&FieldProfile, f64)> = BTreeMap::new();
    let mut all_keys_lc: BTreeSet<String> = BTreeSet::new();
    for (raw_key, prof) in &profiles {
        all_keys_lc.insert(raw_key.to_ascii_lowercase());
        if let Some((slot, conf)) = infer_slot(prof) {
            let replace = match best_slots.get(&slot) {
                None => true,
                Some((prev_prof, prev_conf)) => {
                    conf > *prev_conf
                        || ((conf - *prev_conf).abs() < 1e-6
                            && prof.non_empty_count > prev_prof.non_empty_count)
                }
            };
            if replace {
                best_slots.insert(slot, (prof, conf));
            }
        }
    }

    let (mut target, mut confidence) =
        classify_target_ocsf_class(&best_slots, &all_keys_lc, &inner_strings);

    // If Tier-1 unwrapped EventBridge-CloudTrail (or another known CloudTrail/API parser),
    // boost confidence & pin class cleanly.
    if let Some(cls) = delegated_tier0 {
        if cls.parser_name == "aws_cloudtrail_ocsf" {
            target = OcsfClassTarget::API_ACTIVITY;
            confidence = 0.99;
        }
    }

    // Derive deterministic slug name strictly sanitized to `[a-z0-9_]` so an attacker-crafted
    // fingerprint can NEVER panic on UTF-8 boundaries or inject VRL/YAML code!
    let fp_hash: String = fingerprint
        .split(':')
        .nth(1)
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(8)
                .map(|c| c.to_ascii_lowercase())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "custom".to_string());
    let source_type = match (envelope, delegated_tier0) {
        (EnvelopeKind::AwsEventBridge, Some(cls)) => {
            let safe_src: String = cls
                .source_type
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let safe_src = if safe_src.is_empty() {
                "custom".to_string()
            } else {
                safe_src
            };
            format!("eventbridge_{safe_src}")
        }
        _ => format!("auto_{}_{fp_hash}", format_slug(inner_format)),
    };
    let parser_name = format!("{source_type}_ocsf");

    let mut mapped_fields = BTreeMap::new();
    for (slot, (prof, _)) in &best_slots {
        mapped_fields.insert(prof.raw_path.clone(), format!("{slot:?}"));
    }

    let parser_vrl = generate_vrl_program(
        &source_type,
        envelope,
        inner_format,
        target,
        &best_slots,
        delegated_tier0.map(|c| c.parser_name),
    );

    let parser_yaml = render_parser_yaml(
        &parser_name,
        &source_type,
        target,
        confidence,
        &parser_vrl,
        samples.first().map(String::as_str).unwrap_or(""),
    );

    Ok(SynthesizedParser {
        parser_name,
        source_type,
        fingerprint: fingerprint.to_string(),
        envelope,
        inner_format,
        delegated_tier0_parser: delegated_tier0.map(|c| c.parser_name.to_string()),
        target_class_uid: target.class_uid,
        target_class_name: target.class_name.to_string(),
        confidence,
        mapped_fields,
        parser_vrl,
        parser_yaml,
    })
}

fn format_slug(fmt: InnerFormat) -> &'static str {
    match fmt {
        InnerFormat::Json => "json",
        InnerFormat::EcsCimJson => "ecs",
        InnerFormat::Cef => "cef",
        InnerFormat::Leef => "leef",
        InnerFormat::KeyValue => "kv",
    }
}

/// Safely quote any untrusted string as a VRL 0.38 string literal (`"..."`),
/// escaping `\`, `"`, control characters (`\n`, `\r`, `\t`, `\0`), AND template
/// interpolation sequences (`{{` -> `\{{`) so untrusted field names or metadata
/// can NEVER break out of a VRL string or execute template expressions!
pub fn vrl_quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\u0000"),
            '{' if chars.peek() == Some(&'{') => {
                // Escape VRL 0.38 `StringLiteralToken::template()` `{{` interpolation opener!
                chars.next();
                out.push_str("\\{{");
            }
            c if (c as u32) < 0x20 || c == '\x7f' => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn vrl_path_expr(root_var: &str, segs: &[String]) -> String {
    let mut out = root_var.to_string();
    for s in segs {
        if !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !s.as_bytes()[0].is_ascii_digit()
        {
            out.push('.');
            out.push_str(s);
        } else {
            out.push('.');
            out.push_str(&vrl_quote_str(s));
        }
    }
    out
}

fn vrl_str_getter(
    slots: &BTreeMap<SemanticSlot, (&FieldProfile, f64)>,
    slot: SemanticSlot,
    inner_format: InnerFormat,
) -> String {
    match slots.get(&slot) {
        Some((prof, _)) => {
            let expr = vrl_path_expr("p", &prof.path_segments);
            match inner_format {
                // `parse_cef` yields `Object<String | Null>` where `to_string` is infallible
                // (triggers VRL 0.38 E651 with `??`); `string(...) ?? ""` is strictly fallible
                // on missing (`null`) keys and handles all CEF/LEEF/KV scalar values cleanly.
                InnerFormat::Cef | InnerFormat::Leef | InnerFormat::KeyValue => {
                    format!("string({expr}) ?? \"\"")
                }
                InnerFormat::Json | InnerFormat::EcsCimJson => {
                    format!("to_string({expr}) ?? \"\"")
                }
            }
        }
        None => "\"\"".to_string(),
    }
}

fn vrl_int_getter(slots: &BTreeMap<SemanticSlot, (&FieldProfile, f64)>, slot: SemanticSlot) -> String {
    match slots.get(&slot) {
        Some((prof, _)) => format!("to_int({}) ?? 0", vrl_path_expr("p", &prof.path_segments)),
        None => "0".to_string(),
    }
}

fn generate_vrl_program(
    source_type: &str,
    envelope: EnvelopeKind,
    inner_format: InnerFormat,
    target: OcsfClassTarget,
    slots: &BTreeMap<SemanticSlot, (&FieldProfile, f64)>,
    delegated_tier0: Option<&str>,
) -> String {
    let mut v = String::with_capacity(2048);
    v.push_str(&format!(
        "# Auto-synthesized ($0 Tier-1/Tier-2) OCSF 1.9.0 VRL parser for {source_type} -> {} ({})\n",
        target.class_name, target.class_uid
    ));
    v.push_str("raw_log = string!(.message)\n");
    v.push_str("work = raw_log\n");

    // Step 1: Envelope unwrap + inner parser preamble -> yields object `p`
    match envelope {
        EnvelopeKind::AwsEventBridge => {
            v.push_str("env_parsed, env_err = parse_json(work)\n");
            v.push_str("p = {}\n");
            v.push_str("if env_err == null && is_object(env_parsed) {\n");
            v.push_str("    env_obj = object!(env_parsed)\n");
            v.push_str("    p = object(env_obj.detail) ?? env_obj\n");
            v.push_str("}\n");
        }
        EnvelopeKind::AzureEventHub => {
            v.push_str("env_parsed, env_err = parse_json(work)\n");
            v.push_str("p = {}\n");
            v.push_str("if env_err == null && is_object(env_parsed) {\n");
            v.push_str("    env_obj = object!(env_parsed)\n");
            v.push_str("    recs = array(env_obj.records) ?? []\n");
            v.push_str("    p = if length(recs) > 0 { object(recs[0]) ?? env_obj } else { env_obj }\n");
            v.push_str("}\n");
        }
        EnvelopeKind::SplunkHec => {
            v.push_str("env_parsed, env_err = parse_json(work)\n");
            v.push_str("if env_err == null && is_object(env_parsed) {\n");
            v.push_str("    env_obj = object!(env_parsed)\n");
            v.push_str("    if is_string(env_obj.event) { work = string!(env_obj.event) }\n");
            v.push_str("    if is_object(env_obj.event) { work = encode_json(env_obj.event) }\n");
            v.push_str("}\n");
            emit_inner_parse(&mut v, inner_format);
        }
        EnvelopeKind::SyslogPrefix => {
            v.push_str("sm, serr = parse_regex(work, r'^<\\d+>(?:1\\s+\\S+\\s+\\S+\\s+\\S+\\s+\\S+\\s+\\S+\\s+-\\s+|[A-Z][a-z]{2}\\s+\\d+\\s+\\S+\\s+\\S+\\s+[^:]+:\\s*)(?P<body>.*)$')\n");
            v.push_str("if serr == null { work = string(sm.body) ?? work }\n");
            emit_inner_parse(&mut v, inner_format);
        }
        EnvelopeKind::None => {
            emit_inner_parse(&mut v, inner_format);
        }
    }

    // Step 2: Timestamp extraction -> epoch ms (`0` is auto-repaired to `ingest_time_ms` by registry)
    v.push_str("time_ms = 0\n");
    if let Some((tprof, _)) = slots.get(&SemanticSlot::Time) {
        let texpr = vrl_path_expr("p", &tprof.path_segments);
        v.push_str(&format!("t_raw = {texpr}\n"));
        match inner_format {
            InnerFormat::Cef | InnerFormat::Leef | InnerFormat::KeyValue => {
                v.push_str("ts_s = string(t_raw) ?? \"\"\n");
                v.push_str("if ts_s != \"\" {\n");
                v.push_str("    ti, ti_err = to_int(ts_s)\n");
                v.push_str("    if ti_err == null {\n");
                v.push_str("        time_ms = if ti > 100000000000 { ti } else if ti > 1000000000 { ti * 1000 } else { 0 }\n");
                v.push_str("    } else {\n");
                v.push_str("        parsed_t, t_err = parse_timestamp(ts_s, \"%+\")\n");
                v.push_str("        if t_err == null { time_ms = to_unix_timestamp(parsed_t, unit: \"milliseconds\") }\n");
                v.push_str("    }\n");
                v.push_str("}\n");
            }
            InnerFormat::Json | InnerFormat::EcsCimJson => {
                v.push_str("if is_integer(t_raw) {\n");
                v.push_str("    ti = int!(t_raw)\n");
                v.push_str("    time_ms = if ti > 100000000000 { ti } else if ti > 1000000000 { ti * 1000 } else { 0 }\n");
                v.push_str("} else {\n");
                v.push_str("    ts_s = to_string(t_raw) ?? \"\"\n");
                v.push_str("    if ts_s != \"\" {\n");
                v.push_str("        parsed_t, t_err = parse_timestamp(ts_s, \"%+\")\n");
                v.push_str("        if t_err == null { time_ms = to_unix_timestamp(parsed_t, unit: \"milliseconds\") }\n");
                v.push_str("    }\n");
                v.push_str("}\n");
            }
        }
    }

    // Step 3: Outcome / disposition / status_id
    let outcome_expr = vrl_str_getter(slots, SemanticSlot::Outcome, inner_format);
    let action_expr = vrl_str_getter(slots, SemanticSlot::Action, inner_format);
    v.push_str(&format!("outcome_lc = downcase({outcome_expr})\n"));
    v.push_str(&format!("action_str = {action_expr}\n"));
    v.push_str("status_id = 1\n");
    v.push_str("status_str = \"Success\"\n");
    v.push_str("disposition_id = 0\n");
    v.push_str("if includes([\"fail\", \"failed\", \"failure\", \"deny\", \"denied\", \"block\", \"blocked\", \"drop\", \"dropped\", \"reject\", \"rejected\", \"error\"], outcome_lc) {\n");
    v.push_str("    status_id = 2\n");
    v.push_str("    status_str = \"Failure\"\n");
    v.push_str("    disposition_id = 2\n");
    v.push_str("} else if includes([\"allow\", \"allowed\", \"accept\", \"accepted\", \"permit\", \"permitted\", \"pass\", \"success\", \"succeeded\", \"ok\"], outcome_lc) {\n");
    v.push_str("    status_id = 1\n");
    v.push_str("    status_str = \"Success\"\n");
    v.push_str("    disposition_id = 1\n");
    v.push_str("}\n");

    // Step 4: Base OCSF 1.9 envelope (every interpolated string goes through `vrl_quote_str`!)
    v.push_str(&format!(
        "class_uid = {}\nactivity_id = {}\n",
        target.class_uid, target.default_activity_id
    ));
    let q_class = vrl_quote_str(target.class_name);
    let q_cat = vrl_quote_str(target.category_name);
    let q_act = vrl_quote_str(target.default_activity_name);
    let q_src = vrl_quote_str(source_type);
    v.push_str(&format!(
        "ocsf = {{\n    \"class_uid\": class_uid,\n    \"class_name\": {q_class},\n    \"category_uid\": {},\n    \"category_name\": {q_cat},\n    \"activity_id\": activity_id,\n    \"activity_name\": {q_act},\n    \"type_uid\": class_uid * 100 + activity_id,\n    \"severity_id\": 1,\n    \"severity\": \"Informational\",\n    \"status_id\": status_id,\n    \"status\": status_str,\n    \"time\": time_ms,\n    \"raw_data\": raw_log,\n    \"metadata\": {{\n        \"version\": \"1.10.0\",\n        \"uid\": uuid_v4(),\n        \"log_source\": {q_src},\n        \"product\": {{ \"name\": {q_src}, \"vendor_name\": \"AutoOCSF\" }}\n    }}\n}}\n",
        target.category_uid,
    ));

    // Step 5: Emit mapped OCSF class-aware objects!
    // Endpoints
    let src_ip = vrl_str_getter(slots, SemanticSlot::SrcIp, inner_format);
    let src_port = vrl_int_getter(slots, SemanticSlot::SrcPort);
    if slots.contains_key(&SemanticSlot::SrcIp) || slots.contains_key(&SemanticSlot::SrcPort) {
        v.push_str(&format!("src_ip = downcase({src_ip})\nsrc_port = {src_port}\n"));
        v.push_str("src_ep = {}\n");
        v.push_str("if src_ip != \"\" { src_ep.ip = src_ip }\n");
        v.push_str("if src_port > 0 { src_ep.port = src_port }\n");
        v.push_str("if src_ep != {} { ocsf.src_endpoint = src_ep }\n");
    }

    let dst_ip = vrl_str_getter(slots, SemanticSlot::DstIp, inner_format);
    let dst_port = vrl_int_getter(slots, SemanticSlot::DstPort);
    if slots.contains_key(&SemanticSlot::DstIp) || slots.contains_key(&SemanticSlot::DstPort) {
        v.push_str(&format!("dst_ip = downcase({dst_ip})\ndst_port = {dst_port}\n"));
        v.push_str("dst_ep = {}\n");
        v.push_str("if dst_ip != \"\" { dst_ep.ip = dst_ip }\n");
        v.push_str("if dst_port > 0 { dst_ep.port = dst_port }\n");
        v.push_str("if dst_ep != {} { ocsf.dst_endpoint = dst_ep }\n");
    }

    // Identity placement is strictly class-aware per OCSF 1.9 (`user.name` on 3002, `actor.user.name` elsewhere!)
    if slots.contains_key(&SemanticSlot::User) {
        let uexpr = vrl_str_getter(slots, SemanticSlot::User, inner_format);
        v.push_str(&format!("uname = {uexpr}\n"));
        if target.class_uid == 3002 {
            v.push_str("if uname != \"\" { ocsf.user = { \"name\": uname } }\n");
        } else {
            v.push_str("if uname != \"\" { ocsf.actor = { \"user\": { \"name\": uname } } }\n");
        }
    }

    if slots.contains_key(&SemanticSlot::DeviceHostname) {
        let hexpr = vrl_str_getter(slots, SemanticSlot::DeviceHostname, inner_format);
        v.push_str(&format!("dhost = downcase({hexpr})\n"));
        v.push_str("if dhost != \"\" { ocsf.device = { \"hostname\": dhost } }\n");
    }

    if slots.contains_key(&SemanticSlot::Proto) {
        let pexpr = vrl_str_getter(slots, SemanticSlot::Proto, inner_format);
        v.push_str(&format!("proto_s = downcase({pexpr})\n"));
        v.push_str("if proto_s != \"\" { ocsf.connection_info = { \"protocol_name\": proto_s } }\n");
    }

    if target.class_uid == 4001 && slots.contains_key(&SemanticSlot::Outcome) {
        v.push_str("if disposition_id != 0 { ocsf.disposition_id = disposition_id }\n");
    }

    if slots.contains_key(&SemanticSlot::BytesIn) || slots.contains_key(&SemanticSlot::BytesOut) {
        let bi = vrl_int_getter(slots, SemanticSlot::BytesIn);
        let bo = vrl_int_getter(slots, SemanticSlot::BytesOut);
        v.push_str(&format!("b_in = {bi}\nb_out = {bo}\ntraffic = {{}}\n"));
        v.push_str("if b_in > 0 { traffic.bytes_in = b_in }\n");
        v.push_str("if b_out > 0 { traffic.bytes_out = b_out }\n");
        v.push_str("if traffic != {} { ocsf.traffic = traffic }\n");
    }

    // Class-specific fields
    match target.class_uid {
        4002 => {
            let m = vrl_str_getter(slots, SemanticSlot::HttpMethod, inner_format);
            let u = vrl_str_getter(slots, SemanticSlot::Url, inner_format);
            let up = vrl_str_getter(slots, SemanticSlot::UrlPath, inner_format);
            let ua = vrl_str_getter(slots, SemanticSlot::UserAgent, inner_format);
            let sc = vrl_int_getter(slots, SemanticSlot::HttpStatus);
            v.push_str(&format!("hm = upcase({m})\nhurl = {u}\nhpath = {up}\nhua = {ua}\nhcode = {sc}\n"));
            v.push_str("hreq = {}\n");
            v.push_str("if hm != \"\" { hreq.http_method = hm }\n");
            v.push_str("if hua != \"\" { hreq.user_agent = hua }\n");
            v.push_str("uobj = {}\n");
            v.push_str("if hurl != \"\" { uobj.url_string = hurl }\n");
            v.push_str("if hpath != \"\" { uobj.path = hpath }\n");
            v.push_str("if uobj != {} { hreq.url = uobj }\n");
            v.push_str("if hreq != {} { ocsf.http_request = hreq }\n");
            v.push_str("if hcode > 0 { ocsf.http_response = { \"code\": hcode } }\n");
        }
        4003 => {
            let q = vrl_str_getter(slots, SemanticSlot::DnsQuery, inner_format);
            let qt = vrl_str_getter(slots, SemanticSlot::DnsQtype, inner_format);
            let rc = vrl_str_getter(slots, SemanticSlot::DnsRcode, inner_format);
            v.push_str(&format!("qhost = downcase({q})\nqtype = upcase({qt})\nqrc = upcase({rc})\n"));
            v.push_str("qobj = {}\n");
            v.push_str("if qhost != \"\" { qobj.hostname = qhost }\n");
            v.push_str("if qtype != \"\" { qobj.type = qtype }\n");
            v.push_str("if qobj != {} { ocsf.query = qobj }\n");
            v.push_str("if qrc != \"\" { ocsf.rcode = qrc }\n");
        }
        1007 => {
            let pn = vrl_str_getter(slots, SemanticSlot::ProcessName, inner_format);
            let pc = vrl_str_getter(slots, SemanticSlot::ProcessCmdLine, inner_format);
            let ppid = vrl_int_getter(slots, SemanticSlot::ProcessPid);
            let ppn = vrl_str_getter(slots, SemanticSlot::ParentProcessName, inner_format);
            v.push_str(&format!("pname = {pn}\npcmd = {pc}\nppid = {ppid}\nparent_name = {ppn}\n"));
            v.push_str("proc = { \"name\": pname, \"cmd_line\": pcmd, \"pid\": ppid }\n");
            v.push_str("if parent_name != \"\" { proc.parent_process = { \"name\": parent_name } }\n");
            v.push_str("ocsf.process = proc\n");
        }
        1001 => {
            let fp = vrl_str_getter(slots, SemanticSlot::FilePath, inner_format);
            let sha = vrl_str_getter(slots, SemanticSlot::FileHashSha256, inner_format);
            v.push_str(&format!("fpath = {fp}\nfsha = downcase({sha})\n"));
            v.push_str("fobj = { \"path\": fpath }\n");
            v.push_str("if fsha != \"\" { fobj.hashes = [{ \"algorithm_id\": 3, \"value\": fsha }] }\n");
            v.push_str("ocsf.file = fobj\n");
        }
        6003 => {
            let op = vrl_str_getter(slots, SemanticSlot::ApiOperation, inner_format);
            let svc = vrl_str_getter(slots, SemanticSlot::ApiService, inner_format);
            let acct = vrl_str_getter(slots, SemanticSlot::CloudAccount, inner_format);
            let reg = vrl_str_getter(slots, SemanticSlot::CloudRegion, inner_format);
            v.push_str(&format!("api_op = {op}\napi_svc = {svc}\n"));
            v.push_str("if api_op == \"\" { api_op = action_str }\n");
            if delegated_tier0 == Some("aws_cloudtrail_ocsf") {
                v.push_str("sm_svc, sm_err = parse_regex(api_svc, r'^(?P<s>[^.]+)')\n");
                v.push_str("if sm_err == null { api_svc = string(sm_svc.s) ?? api_svc }\n");
            }
            v.push_str("ocsf.api = { \"operation\": api_op, \"service\": { \"name\": api_svc } }\n");
            v.push_str(&format!("c_acct = {acct}\nc_reg = {reg}\n"));
            if delegated_tier0 == Some("aws_cloudtrail_ocsf") {
                v.push_str("ocsf.cloud = { \"provider\": \"AWS\", \"region\": c_reg, \"account\": { \"uid\": c_acct } }\n");
            } else {
                v.push_str("if c_acct != \"\" || c_reg != \"\" { ocsf.cloud = { \"region\": c_reg, \"account\": { \"uid\": c_acct } } }\n");
            }
        }
        _ => {}
    }

    if slots.contains_key(&SemanticSlot::Message) {
        let msg = vrl_str_getter(slots, SemanticSlot::Message, inner_format);
        v.push_str(&format!("msg_s = {msg}\nif msg_s != \"\" {{ ocsf.message = msg_s }}\n"));
    }

    // Step 6: Preserve all remaining source keys in `unmapped` (zero data loss!).
    v.push_str("ocsf.unmapped = p\n");
    v.push_str(". = ocsf\n");
    v
}

fn emit_inner_parse(v: &mut String, inner_format: InnerFormat) {
    match inner_format {
        InnerFormat::Json | InnerFormat::EcsCimJson => {
            v.push_str("parsed, perr = parse_json(work)\n");
            v.push_str("p = if perr == null && is_object(parsed) { object!(parsed) } else { {} }\n");
        }
        InnerFormat::Cef => {
            v.push_str("parsed, perr = parse_cef(work, translate_custom_fields: true)\n");
            v.push_str("p = if perr == null && is_object(parsed) { object!(parsed) } else { {} }\n");
        }
        InnerFormat::Leef => {
            v.push_str("p = {}\n");
            v.push_str("lm, lerr = parse_regex(work, r'^LEEF:[^|]+\\|(?P<vendor>[^|]*)\\|(?P<product>[^|]*)\\|[^|]*\\|(?P<event_id>[^|]*)\\|(?P<body>.*)$')\n");
            v.push_str("if lerr == null {\n");
            v.push_str("    body = string(lm.body) ?? \"\"\n");
            v.push_str("    delim = if contains(body, \"\\t\") { \"\\t\" } else { \" \" }\n");
            v.push_str("    kv, kerr = parse_key_value(body, field_delimiter: delim)\n");
            v.push_str("    if kerr == null && is_object(kv) { p = object!(kv) }\n");
            v.push_str("    p.vendor = string(lm.vendor) ?? \"\"\n");
            v.push_str("    p.product = string(lm.product) ?? \"\"\n");
            v.push_str("    p.event_id = string(lm.event_id) ?? \"\"\n");
            v.push_str("}\n");
        }
        InnerFormat::KeyValue => {
            v.push_str("parsed, perr = parse_key_value(work)\n");
            v.push_str("p = if perr == null && is_object(parsed) { object!(parsed) } else { {} }\n");
        }
    }
}

#[derive(Serialize)]
struct ParserYamlExpect {
    class_uid: u32,
}

#[derive(Serialize)]
struct ParserYamlSample<'a> {
    raw: &'a str,
    expect: ParserYamlExpect,
}

#[derive(Serialize)]
struct ParserYamlDoc<'a> {
    name: &'a str,
    display_name: String,
    version: &'static str,
    ocsf_version: &'static str,
    description: String,
    match_values: Vec<&'a str>,
    category: &'static str,
    vendor: &'static str,
    product: &'a str,
    parser_vrl: &'a str,
    samples: Vec<ParserYamlSample<'a>>,
}

/// Serialize `parser.yaml` strictly through `serde_yaml::to_string` — zero format-string
/// interpolation and zero YAML breakout even on adversarial multi-line `sample_raw`!
fn render_parser_yaml(
    parser_name: &str,
    source_type: &str,
    target: OcsfClassTarget,
    confidence: f64,
    parser_vrl: &str,
    sample_raw: &str,
) -> String {
    let doc = ParserYamlDoc {
        name: parser_name,
        display_name: format!("Auto-Synthesized {source_type} (OCSF)"),
        version: "1.0.0",
        ocsf_version: "1.10.0",
        description: format!(
            "Deterministically synthesized ($0 Tier-1/Tier-2, confidence={confidence:.2}) for {} ({})",
            target.class_name, target.class_uid
        ),
        match_values: vec![source_type],
        category: "auto",
        vendor: "AutoOCSF",
        product: source_type,
        parser_vrl,
        samples: vec![ParserYamlSample {
            raw: sample_raw,
            expect: ParserYamlExpect {
                class_uid: target.class_uid,
            },
        }],
    };
    serde_yaml::to_string(&doc).expect("ParserYamlDoc serialization is infallible")
}

// -----------------------------------------------------------------------------
// Automated Verification Gate + Sub-ms ArcSwap Live Hot-Swap
// -----------------------------------------------------------------------------

/// Synthesize, compile under strict `vrl 0.38`, verify against EVERY provided sample,
/// and atomically hot-swap into `registry` via `ArcSwap` (`< 1 ms`) promoting `fingerprint`
/// for the default tenant!
///
/// **$0 cost — ZERO LLM calls!**
pub fn synthesize_and_hotswap(
    registry: &ParserRegistry,
    fingerprint: &str,
    samples: &[String],
) -> anyhow::Result<HotSwapSynthesisResult> {
    synthesize_and_hotswap_for_tenant(
        registry,
        crate::ingest::fingerprint::DEFAULT_TENANT_ID,
        fingerprint,
        samples,
    )
}

/// Tenant-scoped synthesis + verification + atomic `< 1 ms` `ArcSwap` hot-swap: removes ONLY
/// `tenant_id`'s quarantine bucket for `fingerprint` (never wiping other tenants' quarantine!).
pub fn synthesize_and_hotswap_for_tenant(
    registry: &ParserRegistry,
    tenant_id: &str,
    fingerprint: &str,
    samples: &[String],
) -> anyhow::Result<HotSwapSynthesisResult> {
    let effective_fp = if fingerprint.trim().is_empty() {
        samples
            .first()
            .map(|s| structural_fingerprint(s))
            .unwrap_or_else(|| "auto:0000000000000000".to_string())
    } else {
        fingerprint.to_string()
    };

    let parser = synthesize_parser_from_samples(&effective_fp, samples)?;

    // 1. Strict VRL 0.38 compile check
    let t_compile = Instant::now();
    let program = compile_vrl(&parser.parser_vrl)
        .map_err(|e| anyhow::anyhow!("synthesized VRL failed strict 0.38 compile:\n{e}"))?;
    let compile_us = t_compile.elapsed().as_micros() as u64;

    // 2. Execute against ALL captured samples & verify valid OCSF output
    let mut rt = VrlRuntime::default();
    let tz = TimeZone::parse("UTC").expect("UTC timezone");
    let mut verified_class_uids = Vec::with_capacity(samples.len());
    let mut passed = 0usize;

    for (idx, raw) in samples.iter().enumerate() {
        let mut map = BTreeMap::new();
        map.insert(
            KeyString::from("message"),
            VrlValue::Bytes(raw.as_bytes().to_vec().into()),
        );
        let mut target = TargetValue {
            value: VrlValue::Object(map),
            metadata: VrlValue::Object(BTreeMap::new()),
            secrets: Secrets::default(),
        };
        rt.clear();
        rt.resolve(&mut target, &program, &tz)
            .map_err(|e| anyhow::anyhow!("synthesized VRL runtime error on sample {idx}: {e}"))?;

        let out_json = crate::ingest::registry::vrl_value_to_json(&target.value);
        let cuid = out_json
            .get("class_uid")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let cat_uid = out_json
            .get("category_uid")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let has_raw = out_json
            .get("raw_data")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        let ver_ok = out_json
            .get("metadata")
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_str())
            == Some("1.10.0");

        if cuid == 0 || cat_uid == 0 || !has_raw || !ver_ok {
            anyhow::bail!(
                "synthesized VRL failed OCSF validation on sample {idx}: class_uid={cuid}, category_uid={cat_uid}, has_raw={has_raw}, ver_ok={ver_ok}"
            );
        }
        verified_class_uids.push(cuid);
        passed += 1;
    }

    // 3. Atomic `< 1 ms` ArcSwap hot-swap (reusing the already-compiled & verified Program!)
    // + tenant-scoped fingerprint promotion (NEVER wipes other tenants' quarantine)!
    let t_swap = Instant::now();
    let generation = registry.hot_swap_compiled_parser_for_tenant(
        tenant_id,
        &parser.parser_name,
        program,
        parser.parser_vrl.len(),
        "1.10.0",
        &[parser.source_type.clone()],
        Some(&effective_fp),
    );
    let hotswap_us = t_swap.elapsed().as_micros() as u64;

    Ok(HotSwapSynthesisResult {
        parser,
        verification: SynthesisVerification {
            samples_tested: samples.len(),
            samples_passed: passed,
            verified_class_uids,
            compile_us,
        },
        generation,
        hotswap_us,
    })
}
