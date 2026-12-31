// SPDX-License-Identifier: AGPL-3.0-or-later

//! Microsecond structural fingerprinter & zero-drop unknown-source quarantine.
//!
//! Classifies raw log payloads across all 64 real OCSF 1.9 parsers in
//! `../parsers/parsers-ocsf/` WITHOUT requiring a `source_type` header, using a
//! zero-DOM single-pass JSON top-level key scanner and fast byte/prefix checks
//! for XML and delimited/text formats (`< 1 µs` typical latency).
//!
//! Unrecognized shapes NEVER drop: [`UnknownQuarantine`] buffers their stable
//! structural fingerprint (`keyset_hash` or normalized text signature) and up
//! to 50 representative raw samples for async Auto-OCSF VRL synthesis.

use crate::types::RbacScope;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use xxhash_rust::xxh3::{xxh3_64, Xxh3};

/// Maximum representative raw samples buffered per unknown fingerprint.
pub const MAX_SAMPLES_PER_FINGERPRINT: usize = 50;
/// Default per-tenant cap on distinct unknown fingerprints tracked in memory
/// (`NANO_QUARANTINE_MAX_PER_TENANT`).
pub const DEFAULT_QUARANTINE_MAX_PER_TENANT: usize = 512;
/// Default global cap on distinct unknown fingerprints tracked in memory
/// (`NANO_QUARANTINE_MAX_TOTAL`).
pub const DEFAULT_QUARANTINE_MAX_TOTAL: usize = 4_096;
/// Backwards-compatible alias for [`DEFAULT_QUARANTINE_MAX_TOTAL`].
pub const MAX_QUARANTINE_FINGERPRINTS: usize = DEFAULT_QUARANTINE_MAX_TOTAL;
/// Environment variable overriding the per-tenant quarantine cap.
pub const ENV_QUARANTINE_MAX_PER_TENANT: &str = "NANO_QUARANTINE_MAX_PER_TENANT";
/// Environment variable overriding the global quarantine cap.
pub const ENV_QUARANTINE_MAX_TOTAL: &str = "NANO_QUARANTINE_MAX_TOTAL";
/// Environment variable overriding the total retained sample byte budget across all quarantine
/// buckets (`NANO_QUARANTINE_MAX_SAMPLE_BYTES`, default 32 MiB or cgroup-scaled).
pub const ENV_QUARANTINE_MAX_SAMPLE_BYTES: &str = "NANO_QUARANTINE_MAX_SAMPLE_BYTES";
/// Default global cap on total retained raw sample bytes across all quarantine buckets (`P2-05`).
pub const DEFAULT_QUARANTINE_MAX_SAMPLE_BYTES: usize = 32 * 1024 * 1024;
/// Default cap on total cloned sample bytes returned by a single status listing call (`P2-05`).
pub const DEFAULT_QUARANTINE_LIST_MAX_CLONED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum raw bytes kept per quarantined sample to bound memory (128 KiB,
/// matching `MAX_FORGE_SAMPLE_BYTES` so large webhooks like GitHub `workflow_run`
/// and GCP/CloudTrail audit payloads remain intact; total quarantine memory stays
/// bounded by `NANO_QUARANTINE_MAX_SAMPLE_BYTES` and `MAX_QUARANTINE_BYTES_PER_FINGERPRINT`).
pub const MAX_QUARANTINE_SAMPLE_BYTES: usize = 128 * 1024;
/// Maximum total raw sample bytes buffered for a single quarantined fingerprint (512 KiB,
/// strictly below `MAX_FORGE_TOTAL_BYTES = 2 MiB` so sending all buffered samples for a
/// fingerprint into Forge never triggers HTTP 413 `Fable P2-7`).
pub const MAX_QUARANTINE_BYTES_PER_FINGERPRINT: usize = 512 * 1024;
/// Default tenant used by legacy non-tenant-scoped quarantine helpers.
pub const DEFAULT_TENANT_ID: &str = "default";
/// Number of independent lock shards in [`UnknownQuarantine`] to eliminate global write contention.
const QUARANTINE_SHARDS: usize = 16;

/// Canonicalize a `source_hint` for quarantine slot keying, summary deduplication, and
/// cross-node auto-heal aggregation (`P1-10`).
pub fn normalize_quarantine_source_hint(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(bound_quarantine_hint(trimmed).to_ascii_lowercase())
}

/// Longest structural fingerprint kept (the 64-bit hash comes first, only the preview is cut).
pub const MAX_STRUCTURAL_FINGERPRINT_BYTES: usize = 512;
/// Longest source hint kept as a quarantine key.
pub const MAX_QUARANTINE_SOURCE_HINT_BYTES: usize = 256;

/// Bound a sender-supplied source hint before it becomes a quarantine key. A longer hint is cut
/// and gets a hash of the full value, so two long hints with one prefix stay separate feeds.
fn bound_quarantine_hint(trimmed: &str) -> Cow<'_, str> {
    if trimmed.len() <= MAX_QUARANTINE_SOURCE_HINT_BYTES {
        return Cow::Borrowed(trimmed);
    }
    let hash = xxh3_64(trimmed.to_ascii_lowercase().as_bytes());
    let prefix = cap_utf8_prefix(trimmed, MAX_QUARANTINE_SOURCE_HINT_BYTES - 17);
    Cow::Owned(format!("{prefix}~{hash:016x}"))
}

/// Cut a fingerprint's preview to [`MAX_STRUCTURAL_FINGERPRINT_BYTES`]. The kind and hash prefix
/// is untouched, so bounded fingerprints stay distinct; cutting twice changes nothing.
fn bound_fingerprint(mut fp: String) -> String {
    let end = cap_utf8_prefix(&fp, MAX_STRUCTURAL_FINGERPRINT_BYTES).len();
    if end < fp.len() {
        fp.truncate(end);
        fp.shrink_to_fit();
    }
    fp
}

fn cgroup_derived_quarantine_sample_budget() -> usize {
    // Check cgroup v2 `memory.max` when running inside a Linux container and bound quarantine
    // raw sample retention to container_limit / 64 clamped into [4 MiB, 64 MiB].
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
            let trimmed = raw.trim();
            if let Ok(limit_bytes) = trimmed.parse::<u64>() {
                let derived = (limit_bytes / 64) as usize;
                return derived.clamp(4 * 1024 * 1024, 64 * 1024 * 1024);
            }
        }
    }
    DEFAULT_QUARANTINE_MAX_SAMPLE_BYTES
}

/// Structural auto-classification result for a raw log payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    /// Canonical OCSF parser name (matches `parser.yaml` `name:` field).
    pub parser_name: &'static str,
    /// Primary `match_values` source_type key.
    pub source_type: &'static str,
    /// Detected framing family (`"json"`, `"xml"`, or `"text"`).
    pub format: &'static str,
    /// Short diagnostic label describing which structural rule matched.
    pub reason: &'static str,
}

impl Classification {
    #[inline]
    const fn json(parser_name: &'static str, source_type: &'static str, reason: &'static str) -> Self {
        Self {
            parser_name,
            source_type,
            format: "json",
            reason,
        }
    }

    #[inline]
    const fn xml(parser_name: &'static str, source_type: &'static str, reason: &'static str) -> Self {
        Self {
            parser_name,
            source_type,
            format: "xml",
            reason,
        }
    }

    #[inline]
    const fn text(parser_name: &'static str, source_type: &'static str, reason: &'static str) -> Self {
        Self {
            parser_name,
            source_type,
            format: "text",
            reason,
        }
    }
}

/// Fast `<100 ns` pre-check for direct OCSF JSON payloads (`class_uid` + `metadata.version`).
#[inline]
pub fn is_direct_ocsf_json(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    trimmed.starts_with('{')
        && trimmed.contains("\"class_uid\"")
        && trimmed.contains("\"metadata\"")
        && trimmed.contains("\"version\"")
}

/// If `raw` is a single-key JSON wrapper `{"message": "<string>"}` (the shape used
/// by `parsers-ocsf/*/samples/*.json`), unwrap and return the inner message string.
/// Multi-key JSON logs are returned untouched (`None`).
pub fn unwrap_single_message_envelope(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    single_message(&scan_json_top_level(trimmed.as_bytes())?)
}

fn single_message(scan: &JsonTopScan<'_>) -> Option<String> {
    if scan.len() == 1 && scan.inline[0].0 == "message" {
        if let JsonValKind::Str(raw_quoted) = scan.inline[0].1 {
            // Decode JSON string escapes accurately via serde_json on just the value slice.
            if let Ok(inner) = serde_json::from_str::<String>(raw_quoted) {
                return Some(inner);
            }
        }
    }
    None
}

/// Unwrapped inner payload from a container or log-shipper transport wrapper (K8s CRI, Docker
/// JSON, Filebeat, or Cribl) extracted prior to structural fingerprinting and VRL routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedShipper {
    /// Transport wrapper family (`"k8s_cri"`, `"docker_json"`, `"filebeat"`, `"cribl"`).
    pub kind: &'static str,
    /// Unwrapped inner raw event payload.
    pub inner: String,
    /// Optional outer wrapper timestamp in Unix epoch milliseconds.
    pub envelope_time_ms: Option<i64>,
}

/// Split a JSON batch array envelope (`{"records": [...]}` for Azure EventHub/Monitor/Entra/O365/WAF
/// OR `{"Records": [...]}` for AWS CloudTrail S3 / AWS S3 notifications) into `N` individual JSON
/// items before fingerprinting & VRL so `records[1..N]` are never silently dropped.
pub fn split_json_batch_envelope(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<serde_json::Value>> {
    if obj.len() > 4
        || obj.contains_key("class_uid")
        || obj.contains_key("event_id")
        || obj.contains_key("eventName")
        || obj.contains_key("eventSource")
    {
        return None;
    }
    let arr = obj
        .get("records")
        .or_else(|| obj.get("Records"))
        .and_then(serde_json::Value::as_array)?;
    if arr.is_empty() {
        return None;
    }
    let items: Vec<serde_json::Value> = arr
        .iter()
        .filter(|v| v.is_object() || v.is_string())
        .cloned()
        .collect();
    if items.is_empty() {
        None
    } else {
        Some(items)
    }
}

/// Coalesce multiline stack traces (Java/JS/Go/Python continuation lines starting with whitespace,
/// `\tat `, `"at "`, `"Caused by:"`, `"Suppressed:"`, `"Traceback "`, `"File \""`, or `"... N more"`)
/// into their parent log event before splitting raw text ingest into individual events.
///
/// Single-line events (including NDJSON batches) are returned as zero-copy `Cow::Borrowed` slices
/// into `text`; heap allocation only occurs when a continuation line is actually appended (`NAN-6235`).
pub fn coalesce_multiline_text_events<'a>(text: &'a str) -> Vec<Cow<'a, str>> {
    const TRACEBACK_MARKER: &str = "Traceback (most recent call last):";
    let mut events: Vec<Cow<'a, str>> = Vec::new();
    let mut last_was_blank = false;
    // Traceback search state of the LAST event: `(marker found, bytes already searched)`. Each
    // byte of an event is searched at most once, so one long merged event stays linear (f009).
    // Searches start at a line boundary and the marker holds no newline, so none is missed.
    let mut traceback_seen = (false, 0usize);
    let mut lines = text.lines().peekable();

    while let Some(raw_line) = lines.next() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            last_was_blank = true;
            continue;
        }

        let can_attach = !last_was_blank
            && !trimmed.starts_with('{')
            && events.last().is_some_and(|prev| {
                let pt = prev.trim();
                // Never merge lines onto a complete standalone JSON object.
                !(pt.starts_with('{') && pt.ends_with('}'))
            })
            && !starts_with_new_event_header(trimmed);

        let is_cont = can_attach
            && (is_stack_trace_continuation_line(line, trimmed)
                || (is_exception_class_line(trimmed)
                    && (lines.peek().is_some_and(|next_raw| {
                        let nl = next_raw.trim_end_matches('\r');
                        let nt = nl.trim();
                        !nt.is_empty()
                            && (nl.starts_with('\t')
                                || nl.starts_with("  ")
                                || nt.starts_with("at ")
                                || nt.starts_with("File \""))
                    }) || events.last().is_some_and(|prev| {
                        let (found, searched) = &mut traceback_seen;
                        if !*found {
                            *found = prev[*searched..].contains(TRACEBACK_MARKER);
                            *searched = prev.len();
                        }
                        *found
                    }))));

        if is_cont {
            if let Some(prev) = events.last_mut() {
                let owned = prev.to_mut();
                owned.push('\n');
                owned.push_str(line);
            }
        } else {
            events.push(Cow::Borrowed(trimmed));
            traceback_seen = (false, 0);
        }
        last_was_blank = false;
    }

    events
}

/// Zero-allocation top-level JSON pre-screen for HTTP NDJSON `ingest_line` (`NAN-6235`).
///
/// Determines whether a `{...}` JSON line actually requires a `serde_json::Value` DOM parse for
/// batch splitting (`records`/`Records`), transport envelope unwrapping (`message` + allowlisted
/// envelope keys only), or per-record `idempotency_key` extraction. Avoids building and dropping a
/// full JSON DOM on every event that merely contains `"message"` nested inside a child object
/// (e.g. Kubernetes audit `responseStatus.message`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct JsonLineEnvelopeFlags {
    pub may_be_batch: bool,
    pub may_be_transport_envelope: bool,
    pub may_have_idempotency_key: bool,
}

impl JsonLineEnvelopeFlags {
    #[inline]
    pub(crate) fn needs_dom_parse(self, oversize: bool) -> bool {
        self.may_be_batch
            || (!oversize && (self.may_be_transport_envelope || self.may_have_idempotency_key))
    }
}

pub(crate) fn inspect_json_line_envelope_flags(trimmed: &str) -> JsonLineEnvelopeFlags {
    let mut flags = JsonLineEnvelopeFlags::default();
    if !trimmed.starts_with('{') {
        return flags;
    }
    let has_records_sub = trimmed.contains("\"records\"") || trimmed.contains("\"Records\"");
    let has_message_sub = trimmed.contains("\"message\"");
    let has_idem_sub = trimmed.contains("\"idempotency_key\"");
    let has_unicode_escape = trimmed.contains("\\u");
    if !has_records_sub && !has_message_sub && !has_idem_sub && !has_unicode_escape {
        return flags;
    }

    let Some(scan) = scan_json_top_level(trimmed.as_bytes()) else {
        // Not a syntactically valid top-level JSON object; skip DOM parse and let
        // `line_is_malformed_with_utf8` classify it without allocating.
        return flags;
    };

    // Conservative fallback if any top-level key uses JSON escape sequences (e.g. `\u006dessage`).
    if scan.iter_keys().any(|k| k.contains('\\')) {
        flags.may_be_batch = true;
        flags.may_be_transport_envelope = true;
        flags.may_have_idempotency_key = true;
        return flags;
    }

    if has_records_sub
        && scan.len() <= 4
        && !scan.has("class_uid")
        && !scan.has("event_id")
        && !scan.has("eventName")
        && !scan.has("eventSource")
        && scan.iter_entries().any(|(k, v)| {
            (k == "records" || k == "Records") && matches!(v, JsonValKind::Other)
        })
    {
        flags.may_be_batch = true;
    }

    if has_message_sub
        && scan.len() < MAX_TOTAL_SCAN_KEYS
        && scan.has("message")
        && scan.iter_keys().all(|k| {
            matches!(
                k,
                "message"
                    | "timestamp"
                    | "time"
                    | "source_type"
                    | "sourcetype"
                    | "display_label"
                    | "host"
                    | "unmapped"
                    | "original_event_uid"
                    | "idempotency_key"
            )
        })
    {
        flags.may_be_transport_envelope = true;
    }

    if (has_idem_sub
        && (scan.has("idempotency_key")
            || scan.iter_entries().any(|(k, v)| {
                k == "unmapped"
                    && matches!(v, JsonValKind::Object(raw) if raw.contains("\"idempotency_key\""))
            })
            || scan.len() >= MAX_TOTAL_SCAN_KEYS))
        || (has_unicode_escape
            && scan.iter_entries().any(|(k, v)| {
                k == "unmapped" && matches!(v, JsonValKind::Object(raw) if raw.contains("\\u"))
            }))
    {
        flags.may_have_idempotency_key = true;
    }

    flags
}

fn starts_with_new_event_header(trimmed: &str) -> bool {
    let b = trimmed.as_bytes();
    // Syslog `<PRI>` header
    if b.len() >= 4 && b[0] == b'<' {
        let mut i = 1;
        while i < b.len() && i <= 4 && b[i].is_ascii_digit() {
            i += 1;
        }
        if i > 1 && i < b.len() && b[i] == b'>' {
            return true;
        }
    }
    // ISO-8601 / RFC3339 or YYYY-MM-DD / YYYY/MM/DD timestamp header
    if b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && (b[4] == b'-' || b[4] == b'/')
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b[4]
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
    {
        return true;
    }
    // RFC3164 `MMM DD HH:MM:SS `
    if b.len() >= 16
        // Compare bytes: `&trimmed[..3]` panics when byte 3 falls inside a multi-byte char
        // (R2 #60: invalid UTF-8 decoded to U+FFFD crashed the ingest worker).
        && matches!(
            &b[..3],
            b"Jan"
                | b"Feb"
                | b"Mar"
                | b"Apr"
                | b"May"
                | b"Jun"
                | b"Jul"
                | b"Aug"
                | b"Sep"
                | b"Oct"
                | b"Nov"
                | b"Dec"
        )
        && b[3] == b' '
    {
        let mut toks = trimmed.split_ascii_whitespace();
        if let (Some(_m), Some(d), Some(hms)) = (toks.next(), toks.next(), toks.next()) {
            if (1..=2).contains(&d.len())
                && d.bytes().all(|c| c.is_ascii_digit())
                && hms.len() == 8
                && hms.as_bytes()[2] == b':'
                && hms.as_bytes()[5] == b':'
            {
                return true;
            }
        }
    }
    false
}

#[inline]
fn is_stack_trace_continuation_line(raw_line: &str, trimmed: &str) -> bool {
    raw_line.starts_with('\t')
        || raw_line.starts_with(' ')
        || trimmed.starts_with("at ")
        || trimmed.starts_with("Caused by:")
        || trimmed.starts_with("Suppressed:")
        || trimmed.starts_with("Traceback ")
        || trimmed.starts_with("File \"")
        || (trimmed.starts_with("... ") && (trimmed.ends_with(" more") || trimmed.ends_with(" omitted")))
}

fn is_exception_class_line(trimmed: &str) -> bool {
    if trimmed.starts_with("Exception in thread ") {
        return true;
    }
    let exc_type = trimmed
        .split_once(':')
        .map(|(head, _)| head)
        .unwrap_or(trimmed);
    !exc_type.is_empty()
        && exc_type.len() <= 120
        && exc_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$')
        && (exc_type.ends_with("Error")
            || exc_type.ends_with("Exception")
            || exc_type.ends_with("Throwable")
            || exc_type.ends_with("Warning")
            || exc_type.ends_with("Exit")
            || exc_type.ends_with("Interrupt"))
}

const FILEBEAT_CRIBL_ENVELOPE_KEYS: &[&str] = &[
    "@timestamp",
    "@metadata",
    "message",
    "host",
    "agent",
    "ecs",
    "input",
    "log",
    "beat",
    "fields",
    "tags",
    "cloud",
    "kubernetes",
    "container",
    "source",
    "sourcetype",
    "index",
    "service",
    "stream",
    "type",
    "offset",
    "prospector",
    "fileset",
    "event",
    "cribl_pipe",
    "cribl_breaker",
    "cribl_wp",
    "_raw",
    "_time",
    "time",
    "timestamp",
];

const DOCKER_CRI_ENVELOPE_KEYS: &[&str] = &[
    "log",
    "stream",
    "time",
    "attrs",
    "tag",
    "kubernetes",
    "docker",
    "container_id",
    "container_name",
    "source",
    "partial_message",
    "partial_id",
    "partial_ordinal",
    "partial_last",
];

fn parse_shipper_time_ms(raw_ts: &str) -> Option<i64> {
    let t = raw_ts.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(i) = t.parse::<i64>() {
        if i > 100_000_000_000 {
            return Some(i);
        } else if i > 1_000_000_000 {
            return Some(i.saturating_mul(1_000));
        }
    }
    if let Ok(f) = t.parse::<f64>() {
        if f.is_finite() && f > 1_000_000_000.0 && f < 4_102_444_800.0 {
            return Some((f * 1_000.0).round() as i64);
        }
    }
    None
}

fn unwrap_shipper_once(raw: &str) -> Option<UnwrappedShipper> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. K8s CRI text line: `<RFC3339> (stdout|stderr) (F|P) <payload>`
    if !trimmed.starts_with('{') && !trimmed.starts_with('<') {
        let mut parts = trimmed.splitn(4, ' ');
        if let (Some(ts), Some(stream), Some(tag), Some(rest)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            if matches!(stream, "stdout" | "stderr")
                && matches!(tag, "F" | "P")
                && ts.len() >= 20
                && ts.as_bytes().get(4) == Some(&b'-')
                && ts.as_bytes().get(10) == Some(&b'T')
            {
                if let Some(ts_ms) = parse_shipper_time_ms(ts) {
                    let inner = rest.trim();
                    if !inner.is_empty() {
                        return Some(UnwrappedShipper {
                            kind: "k8s_cri",
                            inner: inner.to_string(),
                            envelope_time_ms: Some(ts_ms),
                        });
                    }
                }
            }
        }
        return None;
    }

    // 2. JSON shipper envelopes: Docker/K8s CRI JSON (`{log, stream, time}`) and Filebeat/Cribl (`{@timestamp, host, message}`).
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    unwrap_json_shipper(&scan_json_top_level(trimmed.as_bytes())?)
}

fn unwrap_json_shipper(scan: &JsonTopScan<'_>) -> Option<UnwrappedShipper> {
    if scan.len() < 2 || scan.has("class_uid") {
        return None;
    }

    // 2a. Docker / K8s CRI JSON: `{"log": "...", "stream": "stdout"|"stderr", "time": "..."}`
    if let Some(JsonValKind::Str(quoted_log)) = scan.get("log") {
        let has_stream = scan
            .get_str_unquoted("stream")
            .is_some_and(|s| matches!(s, "stdout" | "stderr"));
        let all_docker_keys = scan
            .iter_keys()
            .all(|k| DOCKER_CRI_ENVELOPE_KEYS.contains(&k));
        if has_stream || (all_docker_keys && scan.has("time")) {
            if let Ok(decoded) = serde_json::from_str::<String>(quoted_log) {
                let inner = decoded.trim();
                if !inner.is_empty() {
                    let env_ts = scan
                        .get_str_unquoted("time")
                        .and_then(parse_shipper_time_ms);
                    return Some(UnwrappedShipper {
                        kind: "docker_json",
                        inner: inner.to_string(),
                        envelope_time_ms: env_ts,
                    });
                }
            }
        }
    }

    // 2b. Filebeat / Cribl JSON: `{"@timestamp": ..., "host": ..., "message": "..."}` or Cribl `{"_raw": ...}`
    let all_shipper_keys = scan
        .iter_keys()
        .all(|k| FILEBEAT_CRIBL_ENVELOPE_KEYS.contains(&k));
    if all_shipper_keys {
        if let Some(JsonValKind::Str(quoted_msg)) = scan.get("message") {
            let has_beat_or_cribl_sig = (scan.has("@timestamp")
                && (scan.has("host")
                    || scan.has("agent")
                    || scan.has("ecs")
                    || scan.has("input")
                    || scan.has("log")
                    || scan.has("beat")))
                || scan.has("cribl_pipe")
                || scan.has("cribl_breaker")
                || (scan.has("host") && scan.has("source") && scan.has("sourcetype"));
            if has_beat_or_cribl_sig {
                if let Ok(decoded) = serde_json::from_str::<String>(quoted_msg) {
                    let inner = decoded.trim();
                    if !inner.is_empty() {
                        let env_ts = scan
                            .get_str_unquoted("@timestamp")
                            .or_else(|| scan.get_str_unquoted("_time"))
                            .or_else(|| scan.get_str_unquoted("time"))
                            .and_then(parse_shipper_time_ms)
                            .or_else(|| {
                                scan.get_int("_time").or_else(|| scan.get_int("time")).and_then(|v| {
                                    if v > 100_000_000_000 {
                                        Some(v)
                                    } else if v > 1_000_000_000 {
                                        Some(v.saturating_mul(1_000))
                                    } else {
                                        None
                                    }
                                })
                            });
                        let kind = if scan.has("cribl_pipe") || scan.has("cribl_breaker") {
                            "cribl"
                        } else {
                            "filebeat"
                        };
                        return Some(UnwrappedShipper {
                            kind,
                            inner: inner.to_string(),
                            envelope_time_ms: env_ts,
                        });
                    }
                }
            }
        }
        if let Some(JsonValKind::Str(quoted_raw)) = scan.get("_raw") {
            let has_cribl_meta = scan.has("_time")
                || scan.has("host")
                || scan.has("source")
                || scan.has("sourcetype")
                || scan.has("cribl_pipe")
                || scan.has("cribl_breaker");
            if has_cribl_meta {
                if let Ok(decoded) = serde_json::from_str::<String>(quoted_raw) {
                    let inner = decoded.trim();
                    if !inner.is_empty() {
                        let env_ts = scan
                            .get_str_unquoted("_time")
                            .or_else(|| scan.get_str_unquoted("@timestamp"))
                            .and_then(parse_shipper_time_ms)
                            .or_else(|| {
                                scan.get_int("_time").and_then(|v| {
                                    if v > 100_000_000_000 {
                                        Some(v)
                                    } else if v > 1_000_000_000 {
                                        Some(v.saturating_mul(1_000))
                                    } else {
                                        None
                                    }
                                })
                            });
                        return Some(UnwrappedShipper {
                            kind: "cribl",
                            inner: inner.to_string(),
                            envelope_time_ms: env_ts,
                        });
                    }
                }
            }
        }
    }

    None
}

/// Recursively unwrap up to 3 layers of K8s CRI (`<ts> stdout F ...`), Docker JSON
/// (`{log, stream, time}`), and Filebeat/Cribl (`{@timestamp, host, message}`) shipper wrappers
/// before fingerprinting and VRL parsing.
pub fn unwrap_shipper_envelope(raw: &str) -> Option<UnwrappedShipper> {
    unwrap_shipper_once(raw).map(unwrap_nested_shippers)
}

fn unwrap_nested_shippers(mut cur: UnwrappedShipper) -> UnwrappedShipper {
    for _ in 0..2 {
        let Some(next) = unwrap_shipper_once(&cur.inner) else {
            break;
        };
        if next.inner == cur.inner {
            break;
        }
        cur.inner = next.inner;
        if cur.envelope_time_ms.is_none() {
            cur.envelope_time_ms = next.envelope_time_ms;
        }
    }
    cur
}

/// [`unwrap_shipper_envelope`], else [`unwrap_single_message_envelope`], reading a JSON line once
/// instead of once for each (NAN-6178). Returns the inner event and the wrapper's time.
pub(crate) fn unwrap_transport(raw: &str) -> Option<(String, Option<i64>)> {
    let trimmed = raw.trim();
    let unwrapped = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let scan = scan_json_top_level(trimmed.as_bytes())?;
        if let Some(inner) = single_message(&scan) {
            return Some((inner, None));
        }
        unwrap_nested_shippers(unwrap_json_shipper(&scan)?)
    } else {
        unwrap_shipper_envelope(raw)?
    };
    Some((unwrapped.inner, unwrapped.envelope_time_ms))
}

/// Classify a raw log line/payload into one of the real OCSF parsers without
/// requiring a `source_type` header. Returns `None` for unknown/unrecognized
/// shapes so callers route them to `class_uid = 0` + [`UnknownQuarantine`].
pub fn classify_raw(raw: &str) -> Option<Classification> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Unwrap K8s CRI / Docker JSON / Filebeat / Cribl shipper envelopes before classification.
    if let Some(unwrapped) = unwrap_shipper_envelope(trimmed) {
        return classify_raw_inner(&unwrapped.inner);
    }
    let first = trimmed.as_bytes()[0];
    match first {
        b'{' => {
            // Unwrap single-key `{"message": "..."}` sample files transparently.
            if let Some(inner) = unwrap_single_message_envelope(trimmed) {
                return classify_raw_inner(&inner);
            }
            classify_json(trimmed)
        }
        b'<' => {
            if is_xml_event(trimmed) {
                classify_xml(trimmed)
            } else {
                classify_text(trimmed)
            }
        }
        _ => classify_text(trimmed),
    }
}

/// [`classify_raw`] for text that [`unwrap_transport`] found no wrapper around.
pub(crate) fn classify_raw_inner(raw: &str) -> Option<Classification> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.as_bytes()[0] {
        b'{' => classify_json(trimmed),
        b'<' if is_xml_event(trimmed) => classify_xml(trimmed),
        _ => classify_text(trimmed),
    }
}

#[inline]
pub(crate) fn starts_with_event_open_tag(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 7
        && b[0] == b'<'
        && b[1..6].eq_ignore_ascii_case(b"event")
        && matches!(b[6], b' ' | b'>' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn is_xml_event(trimmed: &str) -> bool {
    starts_with_event_open_tag(trimmed) || trimmed.starts_with("<?xml")
}

pub(crate) fn find_event_open_tag(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 7 <= bytes.len() {
        let rel = bytes[i..].iter().position(|&b| b == b'<')?;
        let pos = i + rel;
        if pos + 7 > bytes.len() {
            return None;
        }
        if bytes[pos + 1..pos + 6].eq_ignore_ascii_case(b"event")
            && matches!(bytes[pos + 6], b' ' | b'>' | b'\t' | b'\r' | b'\n')
        {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

pub(crate) fn has_valid_windows_xml_envelope(s: &str) -> bool {
    let ev_pos = if starts_with_event_open_tag(s) {
        0
    } else if s.starts_with("<?xml") {
        let Some(decl_end) = s.find("?>") else {
            return false;
        };
        let after = s[decl_end + 2..].trim_start();
        if !starts_with_event_open_tag(after) {
            return false;
        }
        s.len() - after.len()
    } else {
        return false;
    };
    let tail = &s[ev_pos..];
    let Some(close_rel) = tail.find("</Event>").or_else(|| tail.find("</event>")) else {
        return false;
    };
    let inside = &tail[..close_rel];
    inside
        .find("<System>")
        .or_else(|| inside.find("<System "))
        .or_else(|| inside.find("<system>"))
        .or_else(|| inside.find("<system "))
        .is_some_and(|sys_pos| {
            inside[sys_pos..].contains("<EventID") || inside[sys_pos..].contains("<eventid")
        })
}

fn is_denied_syslog_xml_app(token: &str) -> bool {
    let no_path = token.rsplit('/').next().unwrap_or(token);
    let base = no_path
        .trim_end_matches(':')
        .split('[')
        .next()
        .unwrap_or(no_path)
        .trim_end_matches(':');
    matches!(
        base.to_ascii_lowercase().as_str(),
        "sshd"
            | "sshd-session"
            | "sudo"
            | "su"
            | "kernel"
            | "cron"
            | "crond"
            | "systemd"
            | "systemd-journald"
            | "systemd-logind"
            | "nginx"
            | "apache"
            | "apache2"
            | "httpd"
            | "postfix"
            | "dovecot"
            | "named"
            | "dhcpd"
            | "auditd"
            | "rsyslogd"
            | "syslog-ng"
            | "syslogd"
            | "login"
            | "pam"
            | "passwd"
            | "useradd"
            | "groupadd"
            | "dockerd"
            | "containerd"
            | "kubelet"
            | "haproxy"
            | "envoy"
            | "squid"
            | "unbound"
            | "chronyd"
            | "ntpd"
            | "postgres"
            | "mysqld"
            | "mongod"
            | "redis-server"
    )
}

fn extract_syslog_wrapped_windows_xml(trimmed: &str) -> Option<&str> {
    // Check syslog header FIRST (O(1)) so arbitrarily large non-syslog lines
    // never scan the payload body.
    let (app_opt, body) = if trimmed.starts_with('<') {
        strip_syslog_pri_and_header(trimmed)?
    } else {
        (None, strip_priless_syslog_ts_and_host(trimmed)?)
    };
    if let Some(app) = app_opt {
        if is_denied_syslog_xml_app(app) {
            return None;
        }
    }
    let mut body_trimmed = body.trim_start();
    // Handle `<PRI>2026-08-18T12:00:00Z host [<app>:] <Event ...>` where an ISO-8601 header follows `<PRI>`.
    if let Some(after_iso) = strip_priless_syslog_ts_and_host(body_trimmed) {
        body_trimmed = after_iso.trim_start();
    }
    // Allow `<Event ...>` right after the syslog header or after a single non-denied shipper tag
    // token (e.g., `MSWinEventLog <Event ...>` or `WinEventLog: <Event ...>`), never mid-prose
    // and never when the tag is a standard Unix daemon (`sshd`, `sudo`, `kernel`, `nginx`, etc.).
    let xml_slice = if starts_with_event_open_tag(body_trimmed) || body_trimmed.starts_with("<?xml")
    {
        body_trimmed
    } else {
        let ws = body_trimmed.find(char::is_whitespace)?;
        let tag = &body_trimmed[..ws];
        if is_denied_syslog_xml_app(tag) {
            return None;
        }
        let after_tag = body_trimmed[ws..].trim_start();
        let tag_clean = tag.trim_end_matches(':');
        let tag_ok = !tag_clean.is_empty()
            && tag_clean.len() <= 64
            && !tag_clean.contains('=')
            && tag_clean.bytes().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/' | b'[' | b']')
            });
        if tag_ok && (starts_with_event_open_tag(after_tag) || after_tag.starts_with("<?xml")) {
            after_tag
        } else {
            return None;
        }
    };
    // Guard against hostname-less syslog lines (`<38>Aug 18 12:00:00 sshd[1]: <Event ...>` or
    // `Aug 18 12:00:00 /usr/sbin/sshd[1]: <Event ...>`) where the 4th header token IS the daemon
    // tag: also check the token immediately preceding `xml_slice`.
    let xml_offset = trimmed.len().saturating_sub(xml_slice.len());
    if let Some(prev_tok) = trimmed[..xml_offset].split_whitespace().last() {
        if is_denied_syslog_xml_app(prev_tok) {
            return None;
        }
    }
    if has_valid_windows_xml_envelope(xml_slice) {
        Some(xml_slice)
    } else {
        None
    }
}

fn classify_xml(trimmed: &str) -> Option<Classification> {
    find_event_open_tag(trimmed)?;
    if trimmed.contains("Linux-Sysmon") || trimmed.contains("ff032593-a8d3-4f13-b0d6-01fc615a0f97") {
        return Some(Classification::xml(
            "sysmon_linux_xml_ocsf",
            "linux_sysmon",
            "xml_linux_sysmon_provider",
        ));
    }
    if trimmed.contains("Microsoft-Windows-Sysmon")
        || trimmed.contains("5770385f-c22a-43e0-bf4c-060bfcb039b9")
    {
        return Some(Classification::xml(
            "sysmon_xml_ocsf",
            "windows_sysmon",
            "xml_windows_sysmon_provider",
        ));
    }
    if trimmed.contains("<System>")
        || trimmed.contains("<System ")
        || trimmed.contains("schemas.microsoft.com/win/2004/08/events/event")
        || trimmed.contains("<EventID")
    {
        return Some(Classification::xml(
            "windows_event_xml_ocsf",
            "windows_event",
            "xml_windows_event",
        ));
    }
    None
}

// -----------------------------------------------------------------------------
// Zero-DOM single-pass top-level JSON structural scanner (< 500 ns)
// -----------------------------------------------------------------------------

/// Fast-path stack-allocated key slots (zero heap allocation for <= 64-key JSON).
const INLINE_SCAN_KEYS: usize = 64;
/// Anti-DoS upper bound on scanned top-level keys (supports 200+ key EDR/M365 logs losslessly).
const MAX_TOTAL_SCAN_KEYS: usize = 4_096;

#[derive(Clone, Copy)]
enum JsonValKind<'a> {
    /// Raw quoted JSON string literal including outer quotes (e.g. `"foo"`).
    Str(&'a str),
    /// Parsed signed integer when top-level value is an integer token.
    Int(i64),
    /// Raw JSON object slice `{...}`.
    Object(&'a str),
    /// Other JSON value (float, bool, null, array).
    Other,
}

struct JsonTopScan<'a> {
    inline: [(&'a str, JsonValKind<'a>); INLINE_SCAN_KEYS],
    inline_len: usize,
    overflow: Vec<(&'a str, JsonValKind<'a>)>,
}

impl<'a> JsonTopScan<'a> {
    #[inline]
    fn len(&self) -> usize {
        self.inline_len + self.overflow.len()
    }

    #[inline]
    fn has(&self, key: &str) -> bool {
        self.inline[..self.inline_len].iter().any(|(k, _)| *k == key)
            || self.overflow.iter().any(|(k, _)| *k == key)
    }

    #[inline]
    fn get(&self, key: &str) -> Option<JsonValKind<'a>> {
        self.inline[..self.inline_len]
            .iter()
            .chain(self.overflow.iter())
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    #[inline]
    fn iter_entries(&self) -> impl Iterator<Item = (&'a str, JsonValKind<'a>)> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .chain(self.overflow.iter())
            .copied()
    }

    #[inline]
    fn iter_keys(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .chain(self.overflow.iter())
            .map(|(k, _)| *k)
    }

    #[inline]
    fn get_str_unquoted(&self, key: &str) -> Option<&'a str> {
        match self.get(key)? {
            JsonValKind::Str(quoted) if quoted.len() >= 2 => {
                Some(&quoted[1..quoted.len() - 1])
            }
            _ => None,
        }
    }

    #[inline]
    fn get_int(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            JsonValKind::Int(n) => Some(n),
            JsonValKind::Str(quoted) if quoted.len() >= 2 => {
                quoted[1..quoted.len() - 1].parse::<i64>().ok()
            }
            _ => None,
        }
    }

    #[inline]
    fn get_obj_raw(&self, key: &str) -> Option<&'a str> {
        match self.get(key)? {
            JsonValKind::Object(raw) => Some(raw),
            _ => None,
        }
    }
}

/// Fast single-pass top-level JSON object scanner.
/// Zero heap allocations for objects with <= 64 top-level keys, spilling seamlessly
/// to an overflow `Vec` (up to 4,096 keys) so wide 100–200+ key CrowdStrike/Defender/M365
/// JSON payloads never truncate keys during classification or fingerprinting.
fn scan_json_top_level(bytes: &[u8]) -> Option<JsonTopScan<'_>> {
    let len = bytes.len();
    let mut i = skip_ws(bytes, 0);
    if i >= len || bytes[i] != b'{' {
        return None;
    }
    i += 1;

    let mut inline: [(&str, JsonValKind<'_>); INLINE_SCAN_KEYS] =
        [("", JsonValKind::Other); INLINE_SCAN_KEYS];
    let mut inline_len = 0usize;
    let mut overflow: Vec<(&str, JsonValKind<'_>)> = Vec::new();

    loop {
        i = skip_ws(bytes, i);
        if i >= len {
            return None;
        }
        if bytes[i] == b'}' {
            let end = skip_ws(bytes, i + 1);
            if end == len {
                return Some(JsonTopScan {
                    inline,
                    inline_len,
                    overflow,
                });
            }
            return None;
        }
        if bytes[i] != b'"' {
            return None;
        }
        let key_start = i + 1;
        let key_end = skip_json_string_end(bytes, i)?;
        let key = std::str::from_utf8(&bytes[key_start..key_end]).ok()?;
        i = skip_ws(bytes, key_end + 1);
        if i >= len || bytes[i] != b':' {
            return None;
        }
        i = skip_ws(bytes, i + 1);
        if i >= len {
            return None;
        }

        let (val_kind, next_i) = scan_json_value(bytes, i)?;
        i = next_i;

        if inline_len < INLINE_SCAN_KEYS {
            inline[inline_len] = (key, val_kind);
            inline_len += 1;
        } else if inline_len + overflow.len() < MAX_TOTAL_SCAN_KEYS {
            overflow.push((key, val_kind));
        }

        i = skip_ws(bytes, i);
        if i >= len {
            return None;
        }
        match bytes[i] {
            b',' => i += 1,
            b'}' => {
                let end = skip_ws(bytes, i + 1);
                if end == len {
                    return Some(JsonTopScan {
                        inline,
                        inline_len,
                        overflow,
                    });
                }
                return None;
            }
            _ => return None,
        }
    }
}

#[inline]
fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Given `bytes[open_quote] == b'"'`, returns the index of the closing `"`.
#[inline]
fn skip_json_string_end(bytes: &[u8], open_quote: usize) -> Option<usize> {
    let mut i = open_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some(i);
        }
        if b == b'\\' {
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

fn scan_json_value(bytes: &[u8], start: usize) -> Option<(JsonValKind<'_>, usize)> {
    let b = bytes[start];
    match b {
        b'"' => {
            let end = skip_json_string_end(bytes, start)?;
            let s = std::str::from_utf8(&bytes[start..=end]).ok()?;
            Some((JsonValKind::Str(s), end + 1))
        }
        b'{' => {
            let end = skip_balanced(bytes, start, b'{', b'}')?;
            let s = std::str::from_utf8(&bytes[start..=end]).ok()?;
            Some((JsonValKind::Object(s), end + 1))
        }
        b'[' => {
            let end = skip_balanced(bytes, start, b'[', b']')?;
            Some((JsonValKind::Other, end + 1))
        }
        b't' => {
            if bytes.get(start..start + 4) == Some(b"true") {
                Some((JsonValKind::Other, start + 4))
            } else {
                None
            }
        }
        b'f' => {
            if bytes.get(start..start + 5) == Some(b"false") {
                Some((JsonValKind::Other, start + 5))
            } else {
                None
            }
        }
        b'n' => {
            if bytes.get(start..start + 4) == Some(b"null") {
                Some((JsonValKind::Other, start + 4))
            } else {
                None
            }
        }
        b'-' | b'0'..=b'9' => {
            let mut i = start;
            let mut is_int = true;
            if bytes[i] == b'-' {
                i += 1;
            }
            let digits_start = i;
            while i < bytes.len() {
                match bytes[i] {
                    b'0'..=b'9' => i += 1,
                    b'.' | b'e' | b'E' | b'+' | b'-' => {
                        is_int = false;
                        i += 1;
                    }
                    _ => break,
                }
            }
            if i == digits_start {
                return None;
            }
            if is_int {
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    if let Ok(n) = s.parse::<i64>() {
                        return Some((JsonValKind::Int(n), i));
                    }
                }
            }
            Some((JsonValKind::Other, i))
        }
        _ => None,
    }
}

fn skip_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i = skip_json_string_end(bytes, i)? + 1;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

// -----------------------------------------------------------------------------
// JSON Classifier across all real JSON OCSF parsers
// -----------------------------------------------------------------------------

fn classify_json(trimmed: &str) -> Option<Classification> {
    let s = scan_json_top_level(trimmed.as_bytes())?;
    if s.len() == 0 {
        return None;
    }

    // 1. AWS CloudTrail
    if s.has("eventSource")
        && (s.has("eventVersion")
            || s.has("eventName")
            || s.has("userIdentity")
            || s.has("awsRegion"))
    {
        return Some(Classification::json(
            "aws_cloudtrail_ocsf",
            "aws_cloudtrail",
            "json_cloudtrail_keys",
        ));
    }

    // 2. AWS GuardDuty
    if s.has("schemaVersion")
        && s.has("accountId")
        && (s.has("arn") || (s.has("service") && s.has("resource")))
    {
        return Some(Classification::json(
            "aws_guardduty_ocsf",
            "aws_guardduty",
            "json_guardduty_keys",
        ));
    }

    // 3. AWS WAF
    if s.has("webaclId")
        || (s.has("httpRequest")
            && (s.has("formatVersion")
                || s.has("terminatingRuleId")
                || s.has("ruleGroupList")))
    {
        return Some(Classification::json(
            "aws_waf_ocsf",
            "aws_waf",
            "json_aws_waf_keys",
        ));
    }

    // 4. AWS VPC Flow (JSON)
    if (s.has("interface_id") && (s.has("srcaddr") || s.has("dstaddr") || s.has("log_status")))
        || (s.has("srcaddr") && s.has("dstaddr") && s.has("account_id"))
    {
        return Some(Classification::json(
            "aws_vpc_flow_ocsf",
            "aws_vpc_flow",
            "json_vpc_flow_keys",
        ));
    }

    // 5. GCP Audit
    if s.has("protoPayload") {
        return Some(Classification::json(
            "gcp_audit_ocsf",
            "gcp_audit",
            "json_gcp_proto_payload",
        ));
    }

    // 6. Kubernetes Audit
    if s.has("auditID")
        || (s
            .get_str_unquoted("apiVersion")
            .is_some_and(|v| v.starts_with("audit.k8s.io"))
            && s.get_str_unquoted("kind") == Some("Event"))
    {
        return Some(Classification::json(
            "kubernetes_audit_ocsf",
            "kubernetes_audit",
            "json_k8s_audit",
        ));
    }

    // 7. Azure Firewall / Sign-In / Activity
    if let Some(cat) = s.get_str_unquoted("category") {
        if cat.starts_with("AzureFirewall") {
            return Some(Classification::json(
                "azure_firewall_ocsf",
                "azure_firewall",
                "json_azure_firewall_category",
            ));
        }
        if cat.contains("SignInLogs") {
            return Some(Classification::json(
                "azure_signin_ocsf",
                "azure_signin",
                "json_azure_signin_category",
            ));
        }
    }
    if s.has("userPrincipalName")
        && (s.has("resultType") || s.has("appDisplayName") || s.has("isInteractive"))
    {
        return Some(Classification::json(
            "azure_signin_ocsf",
            "azure_signin",
            "json_azure_signin_flat",
        ));
    }
    if s.has("eventTimestamp")
        && (s.has("subscriptionId")
            || s.has("caller")
            || s.has("eventName")
            || s.has("operationName")
            || s.has("resourceId"))
    {
        return Some(Classification::json(
            "azure_activity_ocsf",
            "azure_activity",
            "json_azure_activity_keys",
        ));
    }
    // Azure Monitor Event Hub Diagnostic Settings export for Azure Activity Logs.
    // Require an explicit Activity Log `category` (case-insensitive) so other Azure resource logs
    // (Key Vault AuditEvent, App Gateway WAF, Entra RiskyUsers, AuditLogs) are never hijacked.
    if s.has("time")
        && s.has("resourceId")
        && s.has("operationName")
        && s.get_str_unquoted("category").is_some_and(|c| {
            c.eq_ignore_ascii_case("Administrative")
                || c.eq_ignore_ascii_case("Security")
                || c.eq_ignore_ascii_case("ServiceHealth")
                || c.eq_ignore_ascii_case("Alert")
                || c.eq_ignore_ascii_case("Recommendation")
                || c.eq_ignore_ascii_case("Policy")
                || c.eq_ignore_ascii_case("Autoscale")
                || c.eq_ignore_ascii_case("ResourceHealth")
        })
    {
        return Some(Classification::json(
            "azure_activity_ocsf",
            "azure_activity",
            "json_azure_activity_eventhub",
        ));
    }

    // 8. Windows Sysmon vs Windows Event (JSON: nano/flat, NXLog/EVTX PascalCase, Winlogbeat)
    if s.has("event_id")
        && (s.has("event_data") || s.has("computer") || s.has("record_id") || s.has("channel"))
    {
        let is_sysmon_channel = s
            .get_str_unquoted("channel")
            .is_some_and(|c| c.contains("Sysmon") || c.contains("sysmon"))
            || s.get_str_unquoted("provider_name")
                .is_some_and(|p| p.contains("Sysmon") || p.contains("sysmon"));
        let eid = s.get_int("event_id").unwrap_or(0);
        let is_sysmon_eid = (1..=29).contains(&eid) || eid == 255;
        let is_sysmon_data = s.get_obj_raw("event_data").is_some_and(|ed| {
            ed.contains("\"ProcessGuid\"")
                || ed.contains("\"ParentImage\"")
                || ed.contains("\"ImageLoaded\"")
                || ed.contains("\"SourceImage\"")
                || ed.contains("\"TargetFilename\"")
                || ed.contains("\"TargetObject\"")
                || ed.contains("\"QueryName\"")
                || ed.contains("\"UtcTime\"")
                || ed.contains("\"Image\"")
        });
        if is_sysmon_channel || is_sysmon_eid || is_sysmon_data {
            return Some(Classification::json(
                "windows_sysmon_ocsf",
                "windows_sysmon",
                "json_windows_sysmon",
            ));
        }
        return Some(Classification::json(
            "windows_event_ocsf",
            "windows_event",
            "json_windows_event",
        ));
    }
    if s.has("EventID")
        && (s.has("EventData")
            || s.has("Channel")
            || s.has("Computer")
            || s.has("Hostname")
            || s.has("EventRecordID")
            || s.has("SourceName")
            || s.has("ProviderName"))
    {
        let chan = s.get_str_unquoted("Channel").unwrap_or("");
        let prov = s
            .get_str_unquoted("ProviderName")
            .or_else(|| s.get_str_unquoted("SourceName"))
            .unwrap_or("");
        let is_sysmon_channel = chan.to_ascii_lowercase().contains("sysmon")
            || prov.to_ascii_lowercase().contains("sysmon");
        let has_explicit_source = !chan.is_empty() || !prov.is_empty();
        // Use the numeric EventID / EventData heuristics ONLY when both Channel and Provider are
        // absent so non-Sysmon channels (e.g. TerminalServices-LocalSessionManager EID 21/22,
        // Security, System, Application, PowerShell) are never misrouted into Sysmon.
        let is_sysmon_fallback = if has_explicit_source {
            false
        } else {
            let eid = s.get_int("EventID").unwrap_or(0);
            let is_sysmon_eid = (1..=29).contains(&eid) || eid == 255;
            let is_sysmon_data = s.get_obj_raw("EventData").is_some_and(|ed| {
                ed.contains("\"ProcessGuid\"")
                    || ed.contains("\"ParentImage\"")
                    || ed.contains("\"ImageLoaded\"")
                    || ed.contains("\"SourceImage\"")
                    || ed.contains("\"TargetFilename\"")
                    || ed.contains("\"TargetObject\"")
                    || ed.contains("\"QueryName\"")
                    || ed.contains("\"UtcTime\"")
            }) || s.has("ProcessGuid")
                || s.has("ParentImage");
            is_sysmon_eid || is_sysmon_data
        };
        if is_sysmon_channel || is_sysmon_fallback {
            return Some(Classification::json(
                "windows_sysmon_ocsf",
                "windows_sysmon",
                "json_windows_sysmon_eventid",
            ));
        }
        return Some(Classification::json(
            "windows_event_ocsf",
            "windows_event",
            "json_windows_event_eventid",
        ));
    }
    if let Some(wl) = s.get_obj_raw("winlog") {
        if let Some(wls) = scan_json_top_level(wl.as_bytes()) {
            if wls.has("event_id") {
                let chan = wls.get_str_unquoted("channel").unwrap_or("");
                let prov = wls.get_str_unquoted("provider_name").unwrap_or("");
                let is_sysmon_channel = chan.to_ascii_lowercase().contains("sysmon")
                    || prov.to_ascii_lowercase().contains("sysmon");
                let is_sysmon_fallback = chan.is_empty()
                    && prov.is_empty()
                    && wls.get_obj_raw("event_data").is_some_and(|ed| {
                        ed.contains("\"ProcessGuid\"")
                            || ed.contains("\"ParentImage\"")
                            || ed.contains("\"ImageLoaded\"")
                            || ed.contains("\"TargetFilename\"")
                            || ed.contains("\"QueryName\"")
                    });
                if is_sysmon_channel || is_sysmon_fallback {
                    return Some(Classification::json(
                        "windows_sysmon_ocsf",
                        "windows_sysmon",
                        "json_winlogbeat_sysmon",
                    ));
                }
                return Some(Classification::json(
                    "windows_event_ocsf",
                    "windows_event",
                    "json_winlogbeat_event",
                ));
            }
        }
    }

    // 9. Google Workspace
    if s.get_str_unquoted("kind")
        .is_some_and(|k| k.starts_with("admin#reports"))
    {
        return Some(Classification::json(
            "google_workspace_ocsf",
            "google_workspace",
            "json_google_workspace_kind",
        ));
    }

    // 10. Okta
    if s.has("published")
        && s.has("eventType")
        && (s.has("outcome")
            || s.has("displayMessage")
            || s.has("authenticationContext")
            || s.has("actor"))
    {
        return Some(Classification::json(
            "okta_ocsf",
            "okta",
            "json_okta_keys",
        ));
    }

    // 11. Auth0
    if s.has("log_id")
        && s.has("date")
        && s.has("type")
        && (s.has("client_id") || s.has("user_id") || s.has("connection") || s.has("strategy"))
    {
        return Some(Classification::json(
            "auth0_ocsf",
            "auth0",
            "json_auth0_keys",
        ));
    }

    // 12. Duo
    if s.has("eventtype")
        && (s.has("isotimestamp")
            || s.has("txid")
            || s.has("access_device")
            || s.has("auth_device")
            || s.has("factor")
            || s.has("username"))
    {
        return Some(Classification::json("duo_ocsf", "duo", "json_duo_keys"));
    }

    // 13. 1Password
    if s.has("actor_uuid")
        || s.has("vault_uuid")
        || s.has("item_uuid")
        || (s.has("session_uuid") && s.has("uuid"))
    {
        return Some(Classification::json(
            "onepassword_ocsf",
            "onepassword",
            "json_onepassword_keys",
        ));
    }

    // 14. GitHub Audit
    if (s.has("_document_id")
        && (s.has("actor") || s.has("action") || s.has("org") || s.has("operation_type")))
        || (s.has("org_id") && s.has("actor_id") && s.has("action"))
    {
        return Some(Classification::json(
            "github_audit_ocsf",
            "github_audit",
            "json_github_audit_keys",
        ));
    }

    // 15. Slack Access & Slack Audit
    if s.has("date_first") && s.has("date_last") && s.has("user_id") {
        return Some(Classification::json(
            "slack_access_ocsf",
            "slack_access",
            "json_slack_access_keys",
        ));
    }
    if s.has("date_create") && s.has("actor") && s.has("entity") && s.has("action") {
        return Some(Classification::json(
            "slack_audit_ocsf",
            "slack_audit",
            "json_slack_audit_keys",
        ));
    }

    // 16. Suricata EVE JSON
    if s.has("event_type")
        && (s.has("flow_id")
            || s.has("in_iface")
            || (s.get_str_unquoted("event_type") == Some("stats") && s.has("stats"))
            || (s.has("src_ip") && s.has("dest_ip") && s.has("proto")))
    {
        return Some(Classification::json(
            "suricata_ocsf",
            "suricata",
            "json_suricata_eve",
        ));
    }

    // 17. Zeek JSON
    if s.has("_path")
        || (s.has("id.orig_h") && s.has("id.resp_h"))
        || (s.has("uid") && s.has("ts") && (s.has("conn_state") || s.has("qtype_name")))
    {
        return Some(Classification::json("zeek_ocsf", "zeek", "json_zeek_keys"));
    }

    // 18. Conduit Proxy
    if s.has("threat_blocked")
        || s.has("threat_tier")
        || s.has("threat_signals")
        || (s.has("client_ip")
            && s.has("full_url")
            && s.has("request_bytes")
            && s.has("response_bytes"))
    {
        return Some(Classification::json(
            "conduit_proxy_ocsf",
            "conduit_proxy",
            "json_conduit_proxy_keys",
        ));
    }

    // 19. Cloudflare Logpush
    if s.has("RayID")
        || s.has("EdgeStartTimestamp")
        || s.has("EdgeColoCode")
        || s.has("ClientRequestHost")
        || (s.has("ColoCode") && s.has("QueryName"))
    {
        return Some(Classification::json(
            "cloudflare_ocsf",
            "cloudflare",
            "json_cloudflare_keys",
        ));
    }

    // 20. CrowdStrike Falcon (FDR + Event Streams)
    if s.has("event_simpleName")
        || (s.has("aid") && s.has("cid") && s.has("event_platform"))
        || (s.has("event")
            && s.get_obj_raw("metadata").is_some_and(|m| {
                m.contains("\"customerIDHash\"") || m.contains("\"eventCreationTime\"")
            }))
    {
        return Some(Classification::json(
            "crowdstrike_falcon_ocsf",
            "crowdstrike_falcon",
            "json_crowdstrike_falcon",
        ));
    }

    // 21. Microsoft Defender EDR
    if s.has("DeviceId")
        && s.has("DeviceName")
        && (s.has("ActionType")
            || s.has("InitiatingProcessFileName")
            || s.has("AlertId")
            || s.has("ReportId"))
    {
        return Some(Classification::json(
            "defender_edr_ocsf",
            "defender_edr",
            "json_defender_edr_keys",
        ));
    }

    // 22. SentinelOne (incl. v2.1 `threatInfo` nested payloads)
    if (s.has("activityType") && s.has("createdAt"))
        || (s.has("agentName") && s.has("EventType") && s.has("createdAt"))
        || s.has("threatId")
        || (s.has("threatName") && s.has("fileContentHash"))
        || (s.has("createdAt") && s.has("siteName") && s.has("accountId"))
        || (s.has("threatInfo")
            && (s.has("agentRealtimeInfo")
                || s.has("agentDetectionInfo")
                || s.has("indicators")
                || s.has("mitigationStatus")))
    {
        return Some(Classification::json(
            "sentinelone_ocsf",
            "sentinelone",
            "json_sentinelone_keys",
        ));
    }

    // 23. VMware Carbon Black
    if s.get_str_unquoted("type")
        .is_some_and(|t| t == "CB_ANALYTICS" || t.starts_with("watchlist.hit"))
        || (s.has("org_key") && s.has("backend_timestamp"))
        || (s.has("process_guid") && s.has("device_internal_ip") && s.has("process_sha256"))
    {
        return Some(Classification::json(
            "carbon_black_ocsf",
            "carbon_black",
            "json_carbon_black_keys",
        ));
    }

    // 24. LimaCharlie
    if s.has("routing") && s.has("event") {
        return Some(Classification::json(
            "limacharlie_ocsf",
            "limacharlie",
            "json_limacharlie_routing_event",
        ));
    }

    // 25. Linux journald JSON
    if s.has("__REALTIME_TIMESTAMP")
        || (s.has("SYSLOG_IDENTIFIER") && s.has("PRIORITY") && s.has("MESSAGE"))
    {
        return Some(Classification::json(
            "linux_journald_ocsf",
            "linux_journald",
            "json_linux_journald",
        ));
    }

    // 26. Microsoft 365 Unified Audit
    if s.has("Workload")
        && (s.has("CreationTime")
            || s.has("RecordType")
            || s.has("OrganizationId")
            || s.has("Operation"))
    {
        return Some(Classification::json(
            "microsoft_365_ocsf",
            "microsoft_365",
            "json_microsoft_365",
        ));
    }

    // 27. Mimecast
    if s.has("acc")
        && s.has("datetime")
        && (s.get_str_unquoted("type").is_some_and(|t| {
            matches!(
                t,
                "attachment_protect" | "receipt" | "impersonation_protect" | "url_protect"
            )
        }) || s.has("Rcpt")
            || s.has("recipientAddress"))
    {
        return Some(Classification::json(
            "mimecast_ocsf",
            "mimecast",
            "json_mimecast_keys",
        ));
    }

    // 28. Proofpoint
    if s.get_str_unquoted("type")
        .is_some_and(|t| matches!(t, "tap_click" | "tap_message" | "dlp_incident"))
        || (s.get_str_unquoted("type") == Some("message")
            && s.has("envelope")
            && s.has("filter")
            && s.has("guid"))
        || s.has("threatsInfoMap")
        || s.has("clickIP")
        || s.has("threatURL")
    {
        return Some(Classification::json(
            "proofpoint_ocsf",
            "proofpoint",
            "json_proofpoint_keys",
        ));
    }

    // 29. Netskope
    if s.has("_id") && s.has("record_type") {
        return Some(Classification::json(
            "netskope_ocsf",
            "netskope",
            "json_netskope_keys",
        ));
    }

    // 30. Qualys (require Qualys-specific vuln/scan context alongside `qid`/`QID` so
    // generic DNS JSON with `"qid"` never hijacks into Qualys!)
    if s.has("DETECTION_LIST")
        || s.has("TRACKING_METHOD")
        || (s.has("controlId") && s.has("policyName"))
        || (s.has("QID")
            && (s.has("VULN_TYPE")
                || s.has("CVSS_BASE")
                || s.has("CVSS_V3_BASE")
                || s.has("CVE_LIST")
                || s.has("PATCHABLE")
                || s.has("LAST_SCAN_DATETIME")))
        || (s.has("qid")
            && (s.has("vulnType")
                || s.has("webApp")
                || s.has("cvss_v3")
                || s.has("owasp")
                || s.has("firstDetectedDate")
                || s.has("timesDetected")))
    {
        return Some(Classification::json(
            "qualys_ocsf",
            "qualys",
            "json_qualys_keys",
        ));
    }

    // 31. Rapid7 InsightVM
    if s.has("vulnerability_id")
        || s.has("last_assessed_for_vulnerabilities")
        || (s
            .get_str_unquoted("type")
            .is_some_and(|t| matches!(t, "asset" | "remediation" | "vulnerability"))
            && (s.has("risk_score")
                || s.has("solution_id")
                || s.has("cvss_v3_score")
                || s.has("site_name")))
    {
        return Some(Classification::json(
            "rapid7_insightvm_ocsf",
            "rapid7_insightvm",
            "json_rapid7_keys",
        ));
    }

    // 32. Zscaler ZIA NSS JSON
    if s.get_str_unquoted("sourcetype")
        .is_some_and(|st| st.starts_with("zscalernss"))
    {
        return Some(Classification::json(
            "zscaler_zia_ocsf",
            "zscaler_zia",
            "json_zscaler_zia_sourcetype",
        ));
    }

    // 33. Nginx JSON access log (`time_local` / `time_iso8601`, or `timestamp` + Nginx-specific keys)
    if s.has("remote_addr")
        && (((s.has("time_local") || s.has("time_iso8601"))
            && (s.has("body_bytes_sent")
                || s.has("upstream_response_time")
                || s.has("request_uri")
                || s.has("request_method")
                || s.has("http_user_agent")))
            || (s.has("timestamp")
                && (s.has("body_bytes_sent")
                    || s.has("upstream_response_time")
                    || (s.has("request_uri")
                        && (s.has("http_user_agent")
                            || s.has("http_host")
                            || s.has("http_referer"))))))
    {
        return Some(Classification::json(
            "nginx_ocsf",
            "nginx",
            "json_nginx_access",
        ));
    }

    // 34. Cisco Umbrella JSON
    if s.has("internalIp")
        && s.has("externalIp")
        && (s.has("queryType") || s.has("domain") || s.has("categories"))
    {
        return Some(Classification::json(
            "cisco_umbrella_ocsf",
            "cisco_umbrella",
            "json_cisco_umbrella",
        ));
    }

    // 35. CyberArk JSON
    if s.has("safe") && s.has("target_user") && s.has("action") && s.has("src") && s.has("dst") {
        return Some(Classification::json(
            "cyberark_ocsf",
            "cyberark",
            "json_cyberark_keys",
        ));
    }

    // 36. nano-platform-api (Pino JSON: numeric level + numeric time + msg)
    if let (Some(JsonValKind::Int(lvl)), Some(JsonValKind::Int(_)), Some(JsonValKind::Str(_))) =
        (s.get("level"), s.get("time"), s.get("msg"))
    {
        if matches!(lvl, 10 | 20 | 30 | 40 | 50 | 60) {
            return Some(Classification::json(
                "nano-platform-api_ocsf",
                "nano-platform-api",
                "json_nano_platform_api_pino",
            ));
        }
    }

    // 37. nano_operational (Rust tracing JSON: timestamp + level + message + service.name/service_name)
    if (s.has("service.name") || s.has("service_name"))
        && s.has("timestamp")
        && s.has("level")
        && s.has("message")
    {
        return Some(Classification::json(
            "nano_operational_ocsf",
            "nano_operational",
            "json_nano_operational_tracing",
        ));
    }

    // Deliberately do NOT swallow arbitrary unrecognized JSON into json_generic_ocsf;
    // return None so unknown custom shapes land cleanly in UnknownQuarantine (class_uid = 0)!
    None
}

// -----------------------------------------------------------------------------
// Text / Delimited / Syslog-framed Classifier
// -----------------------------------------------------------------------------

fn classify_text(trimmed: &str) -> Option<Classification> {
    let b = trimmed.as_bytes();

    // 1. CEF (CyberArk vendor ONLY — do NOT hijack third-party CEF vendors into CyberArk!)
    if is_cyberark_cef(trimmed) {
        return Some(Classification::text(
            "cyberark_ocsf",
            "cyberark",
            "text_cef_cyberark",
        ));
    }

    // 2. Cisco ASA / FTD / PIX
    if trimmed.contains("%ASA-") || trimmed.contains("%FTD-") || trimmed.contains("%PIX-") {
        return Some(Classification::text(
            "cisco_asa_ocsf",
            "cisco_asa",
            "text_cisco_asa_tag",
        ));
    }

    // 3. Linux auditd
    if trimmed.contains("msg=audit(") {
        return Some(Classification::text(
            "linux_auditd_ocsf",
            "linux_auditd",
            "text_linux_auditd",
        ));
    }

    // 4. Windows Event Text (Splunk WinEventLog multi-key text & Snare MSWinEventLog TSV)
    if trimmed.contains("MSWinEventLog\t")
        || (trimmed.contains("LogName=")
            && (trimmed.contains("EventCode=") || trimmed.contains("SourceName=")))
    {
        return Some(Classification::text(
            "windows_event_text_ocsf",
            "windows_event",
            "text_windows_event",
        ));
    }

    // 5. AWS ALB access log: `(http|https|h2|ws|wss) YYYY-MM-DDTHH:MM:SS... app/...`
    if is_aws_alb_line(trimmed) {
        return Some(Classification::text(
            "aws_alb_ocsf",
            "aws_alb",
            "text_aws_alb",
        ));
    }

    // 6. AWS S3 Server Access Log: `<64-hex-owner> <bucket> [DD/Mon/YYYY:...`
    if is_aws_s3_access_line(trimmed) {
        return Some(Classification::text(
            "aws_s3_access_ocsf",
            "aws_s3_access",
            "text_aws_s3_access",
        ));
    }

    // 7. AWS VPC Flow text (v2-v5): `<ver> <12-digit-acct> eni-...`
    if is_aws_vpc_flow_text(trimmed) {
        return Some(Classification::text(
            "aws_vpc_flow_ocsf",
            "aws_vpc_flow",
            "text_aws_vpc_flow",
        ));
    }

    // 8. Palo Alto PAN-OS CSV
    if is_palo_alto_csv(trimmed) {
        return Some(Classification::text(
            "palo_alto_ocsf",
            "palo_alto",
            "text_palo_alto_csv",
        ));
    }

    // 9. Cisco Umbrella CSV (`"YYYY-MM-DD HH:MM:SS","...","..."`)
    if is_cisco_umbrella_csv(trimmed) {
        return Some(Classification::text(
            "cisco_umbrella_ocsf",
            "cisco_umbrella",
            "text_cisco_umbrella_csv",
        ));
    }

    // 10. Sophos XG/XGS Firewall KV
    if trimmed.contains("device=\"SFW\"")
        || (trimmed.contains("device_name=")
            && trimmed.contains("log_id=")
            && trimmed.contains("log_component="))
    {
        return Some(Classification::text(
            "sophos_ocsf",
            "sophos",
            "text_sophos_kv",
        ));
    }

    // 11. Fortinet FortiGate KV
    if trimmed.contains("devname=")
        && (trimmed.contains("logid=")
            || trimmed.contains("devid=")
            || (trimmed.contains("date=") && trimmed.contains("time=")))
    {
        return Some(Classification::text(
            "fortinet_ocsf",
            "fortinet",
            "text_fortinet_kv",
        ));
    }

    // 12. SonicWall KV
    if trimmed.contains("id=firewall ") && (trimmed.contains("sn=") || trimmed.contains("fw=")) {
        return Some(Classification::text(
            "sonicwall_ocsf",
            "sonicwall",
            "text_sonicwall_kv",
        ));
    }

    // 13. Check Point (RFC5424 structured or pipe-delimited LEA)
    if trimmed.contains(" CheckPoint ")
        || (trimmed.contains("loc=")
            && trimmed.contains("|filename=")
            && trimmed.contains("|orig="))
        || (trimmed.contains("[action:") && trimmed.contains("origin:"))
    {
        return Some(Classification::text(
            "checkpoint_ocsf",
            "checkpoint",
            "text_checkpoint",
        ));
    }

    // 14. Juniper SRX
    if trimmed.contains("[junos@")
        || trimmed.contains(" RT_FLOW ")
        || trimmed.contains(" RT_IDP ")
        || trimmed.contains(" RT_UTM ")
    {
        return Some(Classification::text(
            "juniper_srx_ocsf",
            "juniper_srx",
            "text_juniper_srx",
        ));
    }

    // 15. F5 BIG-IP ASM/WAF
    if trimmed.contains(" ASM:")
        || (trimmed.contains("attack_type=\"")
            && trimmed.contains("src_ip=\"")
            && trimmed.contains("dest_ip=\""))
    {
        return Some(Classification::text(
            "f5_waf_ocsf",
            "f5_waf",
            "text_f5_waf",
        ));
    }

    // 16. Cisco Meraki syslog (`<PRI>1 <epoch.ns> <host> (flows|urls|events|ids-alerts) ...`)
    if is_meraki_line(trimmed) {
        return Some(Classification::text(
            "meraki_ocsf",
            "meraki",
            "text_meraki",
        ));
    }

    // 17. Infoblox DHCP (`dhcpd[...]: DHCP...`)
    if trimmed.contains("dhcpd[")
        && (trimmed.contains("DHCP") || trimmed.contains("leases file"))
    {
        return Some(Classification::text(
            "infoblox_dhcp_ocsf",
            "infoblox_dhcp",
            "text_infoblox_dhcp",
        ));
    }

    // 18. MikroTik RouterOS
    if is_routeros_line(trimmed) {
        return Some(Classification::text(
            "routeros_ocsf",
            "routeros",
            "text_routeros",
        ));
    }

    // 19. Broadcom / BlueCoat ProxySG
    if is_broadcom_proxy_line(trimmed) {
        return Some(Classification::text(
            "broadcom_proxy_ocsf",
            "broadcom_proxy",
            "text_broadcom_proxy",
        ));
    }

    // 20. Squid Proxy (`<epoch.ms> <elapsed> <ip> <CODE>/<STATUS> ...`)
    if is_squid_proxy_line(trimmed) {
        return Some(Classification::text(
            "squid_proxy_ocsf",
            "squid_proxy",
            "text_squid_proxy",
        ));
    }

    // 21. Nginx error log (`YYYY/MM/DD HH:MM:SS [level] pid#tid: ...`)
    if is_nginx_error_line(trimmed) {
        return Some(Classification::text(
            "nginx_ocsf",
            "nginx",
            "text_nginx_error",
        ));
    }

    // 22. Apache / Nginx Combined or Common HTTP Access Log
    if is_http_combined_access_line(trimmed) {
        return Some(Classification::text(
            "apache_ocsf",
            "apache_access",
            "text_apache_combined",
        ));
    }

    // 22b. Syslog-wrapped Windows Event XML / Sysmon XML (`<PRI>... <Event ...>...</Event>`),
    //      evaluated AFTER all vendor checks and requiring a strict syslog-framed XML envelope
    //      so attacker-controlled text in SSH/Apache/ASA/Fortinet/CyberArk logs cannot hijack it.
    if let Some(xml_slice) = extract_syslog_wrapped_windows_xml(trimmed) {
        if let Some(c) = classify_xml(xml_slice) {
            return Some(c);
        }
    }

    // 23. Generic RFC5424 / RFC3164 Syslog with `<PRI>` header
    if b[0] == b'<' && is_syslog_pri_line(trimmed) {
        return Some(Classification::text(
            "syslog_ocsf",
            "syslog",
            "text_syslog_pri",
        ));
    }

    // 24. PRI-less RFC3164 / ISO-8601 syslog lines (e.g. file-shipped `/var/log/auth.log` or
    //     `/var/log/syslog`), evaluated strictly AFTER all vendor checks and with identical
    //     vendor-payload rejection so unknown appliances still route to UnknownQuarantine.
    if is_syslog_priless_line(trimmed) {
        return Some(Classification::text(
            "syslog_ocsf",
            "syslog",
            "text_syslog_priless",
        ));
    }

    None
}

fn is_cyberark_cef(s: &str) -> bool {
    let Some(cef_pos) = s.find("CEF:") else {
        return false;
    };
    let rest = &s[cef_pos + 4..];
    // CEF format: `CEF:<ver>|<Device Vendor>|<Device Product>|...`
    let mut fields = rest.split('|');
    let Some(_ver) = fields.next() else {
        return false;
    };
    let Some(vendor) = fields.next() else {
        return false;
    };
    vendor.eq_ignore_ascii_case("CyberArk")
}

fn is_aws_alb_line(s: &str) -> bool {
    let rest = if let Some(r) = s.strip_prefix("https ") {
        r
    } else if let Some(r) = s.strip_prefix("http ") {
        r
    } else if let Some(r) = s.strip_prefix("h2 ") {
        r
    } else if let Some(r) = s.strip_prefix("wss ") {
        r
    } else if let Some(r) = s.strip_prefix("ws ") {
        r
    } else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() > 25
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && (rest.contains(" app/") || rest.contains(" net/"))
}

fn is_aws_s3_access_line(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 75 || b[64] != b' ' {
        return false;
    }
    b[..64].iter().all(|c| c.is_ascii_hexdigit()) && s.contains(" [") && s.contains(" +")
}

fn is_aws_vpc_flow_text(s: &str) -> bool {
    let mut parts = s.split_ascii_whitespace();
    let Some(ver) = parts.next() else { return false };
    let Some(acct) = parts.next() else { return false };
    let Some(eni) = parts.next() else { return false };
    ver.len() == 1
        && matches!(ver.as_bytes()[0], b'2'..=b'9')
        && acct.len() == 12
        && acct.bytes().all(|c| c.is_ascii_digit())
        && eni.starts_with("eni-")
}

fn is_palo_alto_csv(s: &str) -> bool {
    // `1,2024/10/30 09:54:00,013101000123,TRAFFIC|THREAT|AUTHENTICATION|CONFIG|SYSTEM|GLOBALPROTECT|HIPMATCH,...`
    let b = s.as_bytes();
    if b.len() < 30 {
        return false;
    }
    let has_ts_prefix = (b[0].is_ascii_digit() && b[1] == b',' && b.get(6) == Some(&b'/') && b.get(9) == Some(&b'/'))
        || s.contains(",TRAFFIC,")
        || s.contains(",THREAT,")
        || s.contains(",GLOBALPROTECT,")
        || s.contains(",HIPMATCH,");
    has_ts_prefix
        && (s.contains(",TRAFFIC,")
            || s.contains(",THREAT,")
            || s.contains(",SYSTEM,")
            || s.contains(",CONFIG,")
            || s.contains(",AUTHENTICATION,")
            || s.contains(",GLOBALPROTECT,")
            || s.contains(",HIPMATCH,")
            || s.contains(",USERID,")
            || s.contains(",CORRELATION,"))
}

fn is_cisco_umbrella_csv(s: &str) -> bool {
    // `"2026-08-12 09:15:25","...","..."`
    let b = s.as_bytes();
    if b.len() < 30 || b[0] != b'"' {
        return false;
    }
    b.get(5) == Some(&b'-')
        && b.get(8) == Some(&b'-')
        && b.get(11) == Some(&b' ')
        && b.get(14) == Some(&b':')
        && b.get(20) == Some(&b'"')
        && b.get(21) == Some(&b',')
        && b.get(22) == Some(&b'"')
        && s.bytes().filter(|&c| c == b',').count() >= 5
}

fn is_meraki_line(s: &str) -> bool {
    if !s.starts_with('<') {
        return false;
    }
    let Some(gt) = s.find('>') else { return false };
    let rest = &s[gt + 1..];
    // `<PRI>1 1730281900.000000000 <device> (flows|urls|events|ids-alerts|security_event) ...`
    if let Some(after_v1) = rest.strip_prefix("1 ") {
        let mut parts = after_v1.split_ascii_whitespace();
        let Some(ts) = parts.next() else { return false };
        let Some(_host) = parts.next() else { return false };
        let Some(kind) = parts.next() else { return false };
        let is_epoch_float = ts.len() >= 12
            && ts.as_bytes()[0].is_ascii_digit()
            && ts.contains('.')
            && ts.bytes().all(|c| c.is_ascii_digit() || c == b'.');
        return is_epoch_float
            && matches!(
                kind,
                "flows" | "urls" | "events" | "ids-alerts" | "security_event" | "airmarshal_events"
            );
    }
    false
}

fn is_routeros_line(s: &str) -> bool {
    s.contains(" dhcp,info ")
        || s.contains(" firewall,info ")
        || s.contains(" system,info,account ")
        || s.contains(" system,error,critical ")
        || s.contains(" dns,packet ")
        || s.contains(" ssh,debug ")
        || s.contains(" done query: #")
        || (s.contains(" query from ") && s.contains(": #"))
}

fn is_broadcom_proxy_line(s: &str) -> bool {
    if s.contains("bcreportermain:") || s.starts_with("#Fields: date time time-taken c-ip") {
        return true;
    }
    // `2026-08-12 09:15:22 231 10.30.2.44 200 TCP_NC_MISS ...`
    let b = s.as_bytes();
    b.len() > 40
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && (s.contains(" TCP_") || s.contains(" UDP_") || s.contains(" ERR_"))
        && !s.contains("TCP_MISS/")
        && !s.contains("TCP_TUNNEL/")
        && !s.contains("TCP_DENIED/")
}

fn is_squid_proxy_line(s: &str) -> bool {
    // `1786000530.881 5012 10.20.1.56 TCP_TUNNEL/200 ...`
    let mut parts = s.split_ascii_whitespace();
    let Some(ts) = parts.next() else { return false };
    let Some(dur) = parts.next() else { return false };
    let Some(_ip) = parts.next() else { return false };
    let Some(code) = parts.next() else { return false };
    ts.len() >= 10
        && ts.contains('.')
        && ts.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && dur.bytes().all(|c| c.is_ascii_digit())
        && (code.starts_with("TCP_")
            || code.starts_with("UDP_")
            || code.starts_with("NONE_")
            || code.starts_with("TAG_"))
        && code.contains('/')
}

fn is_nginx_error_line(s: &str) -> bool {
    // `2026/08/12 09:16:05 [emerg] 2840#2840: ...`
    let b = s.as_bytes();
    b.len() > 28
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[19] == b' '
        && b[20] == b'['
        && s.contains("#")
        && s.contains(": ")
}

fn is_http_combined_access_line(s: &str) -> bool {
    // `<host> <ident> <user> [DD/Mon/YYYY:HH:MM:SS +ZZZZ] "METHOD /path HTTP/..." <status> <size>`
    let Some(open_b) = s.find(" [") else { return false };
    let Some(close_b) = s[open_b..].find("] \"") else {
        return false;
    };
    let ts = &s[open_b + 2..open_b + close_b];
    // Must contain `/` and `:` like `10/Oct/2000:13:55:36 -0700`
    if ts.len() < 20 || !ts.contains('/') || !ts.contains(':') {
        return false;
    }
    let after_req = &s[open_b + close_b + 3..];
    after_req.starts_with("GET ")
        || after_req.starts_with("POST ")
        || after_req.starts_with("PUT ")
        || after_req.starts_with("DELETE ")
        || after_req.starts_with("HEAD ")
        || after_req.starts_with("OPTIONS ")
        || after_req.starts_with("PATCH ")
        || after_req.starts_with("CONNECT ")
        || after_req.starts_with("TRACE ")
}

/// Strip a leading `<PRI>` (1..=3 digits) and optional RFC5424/RFC3164 header, returning
/// `(app_name, body)`. Returns `None` if `s` does not begin with a valid `<PRI>` prefix.
fn strip_syslog_pri_and_header(s: &str) -> Option<(Option<&str>, &str)> {
    let b = s.as_bytes();
    if b.len() < 6 || b[0] != b'<' {
        return None;
    }
    let mut i = 1;
    while i < b.len() && i <= 4 && b[i].is_ascii_digit() {
        i += 1;
    }
    if !(i > 1 && i < b.len() && b[i] == b'>') {
        return None;
    }
    let after_pri = s[i + 1..].trim_start();
    if after_pri.is_empty() {
        return Some((None, ""));
    }

    // RFC5424: `1 <ts> <host> <app> <procid> <msgid> (-|[...]+) <body>`
    if let Some(rest) = after_pri.strip_prefix("1 ") {
        let mut cursor = rest.trim_start();
        let mut app_name: Option<&str> = None;
        for field_idx in 0..5 {
            let Some(ws) = cursor.find(char::is_whitespace) else {
                return Some((app_name, after_pri));
            };
            let tok = &cursor[..ws];
            if field_idx == 2 && tok != "-" {
                app_name = Some(tok);
            }
            cursor = cursor[ws..].trim_start();
        }
        // Skip structured data: either `-` or one or more `[...]` blocks.
        if let Some(after_dash) = cursor.strip_prefix("- ") {
            return Some((app_name, after_dash.trim_start()));
        }
        if cursor.starts_with('[') {
            let mut sd = cursor;
            while sd.starts_with('[') {
                let Some(close) = sd.find(']') else {
                    break;
                };
                sd = &sd[close + 1..];
            }
            return Some((app_name, sd.trim_start()));
        }
        return Some((app_name, cursor));
    }

    // RFC3164: `MMM DD HH:MM:SS <host> [<app>[pid]:] <body>`
    // Carbon-06 P0-1: inspect raw bytes (`get(..4)`) instead of `&after_pri[..3]` so multibyte
    // UTF-8 inputs (e.g. `{"é":"hello world"}`) never panic on a non-char-boundary slice.
    if after_pri.len() >= 16
        && after_pri.as_bytes().get(..4).is_some_and(|head| {
            head[3] == b' '
                && matches!(
                    &head[..3],
                    b"Jan"
                        | b"Feb"
                        | b"Mar"
                        | b"Apr"
                        | b"May"
                        | b"Jun"
                        | b"Jul"
                        | b"Aug"
                        | b"Sep"
                        | b"Oct"
                        | b"Nov"
                        | b"Dec"
                )
        })
    {
        let mut cursor = after_pri;
        // Skip MMM, DD, HH:MM:SS, hostname (4 whitespace-separated tokens).
        for _ in 0..4 {
            let Some(ws) = cursor.find(char::is_whitespace) else {
                return Some((None, after_pri));
            };
            cursor = cursor[ws..].trim_start();
        }
        // Optional `app[pid]:` tag (must NOT be `CEF:` / `LEEF:` / `%TAG-...:` / `key=val`).
        if let Some(ws_or_end) = cursor.find(char::is_whitespace) {
            let tag = &cursor[..ws_or_end];
            if let Some(tag_no_colon) = tag.strip_suffix(':') {
                if !tag_no_colon.is_empty()
                    && !tag_no_colon.starts_with('%')
                    && !tag_no_colon.contains('=')
                    && !tag_no_colon.eq_ignore_ascii_case("CEF")
                    && !tag_no_colon.eq_ignore_ascii_case("LEEF")
                {
                    let app = tag_no_colon.split('[').next().unwrap_or(tag_no_colon);
                    return Some((Some(app), cursor[ws_or_end..].trim_start()));
                }
            }
        }
        return Some((None, cursor));
    }

    // Bare `<PRI><body>` (e.g. FortiGate `<189>date=... devid=...`).
    Some((None, after_pri))
}

fn has_vendor_appliance_tag(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut idx = 0usize;
    while let Some(rel) = body[idx..].find('%') {
        let pos = idx + rel;
        let prev_ok = pos == 0 || bytes[pos - 1].is_ascii_whitespace() || bytes[pos - 1] == b':';
        if prev_ok {
            let tok = body[pos + 1..]
                .split(|c: char| c.is_ascii_whitespace() || c == ':')
                .next()
                .unwrap_or("");
            let mut segs = tok.split('-');
            if let (Some(vendor), Some(sev), Some(code)) = (segs.next(), segs.next(), segs.next()) {
                if vendor.len() >= 2
                    && vendor
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && !sev.is_empty()
                    && sev.bytes().all(|b| b.is_ascii_digit())
                    && !code.is_empty()
                    && code
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return true;
                }
            }
        }
        idx = pos + 1;
    }
    false
}

fn is_structured_csv_body(body: &str) -> bool {
    if body.bytes().filter(|&b| b == b',').count() < 5 {
        return false;
    }
    // Reject prose sentences with ", " spaces after most commas.
    let comma_count = body.bytes().filter(|&b| b == b',').count();
    let comma_space_count = body.matches(", ").count();
    if comma_space_count * 2 > comma_count {
        return false;
    }
    let mut cols = 0usize;
    let mut data_like = 0usize;
    for cell in body.split(',').take(32) {
        cols += 1;
        let c = cell.trim().trim_matches('"');
        if c.is_empty() {
            continue;
        }
        if c.parse::<std::net::IpAddr>().is_ok()
            || c.parse::<i64>().is_ok()
            || (c.len() >= 19
                && (c.as_bytes()[4] == b'/' || c.as_bytes()[4] == b'-')
                && c.as_bytes()[10] == b' ')
        {
            data_like += 1;
        }
    }
    cols >= 6 && data_like >= 2
}

fn count_structured_kv_pairs(body: &str) -> usize {
    let mut count = 0usize;
    for tok in body.split_ascii_whitespace().take(48) {
        let tok = tok.trim_end_matches(';');
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        if !k.is_empty()
            && !v.is_empty()
            && k.len() <= 40
            && (k.as_bytes()[0].is_ascii_alphabetic() || k.as_bytes()[0] == b'_')
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            count += 1;
        }
    }
    count
}

fn is_syslog_body_acceptable(app_opt: Option<&str>, body: &str) -> bool {
    let body_trimmed = body.trim();
    if body_trimmed.is_empty() {
        return false;
    }
    if body_trimmed.starts_with('{') && body_trimmed.ends_with('}') {
        return false;
    }
    if has_vendor_appliance_tag(body_trimmed) || is_structured_csv_body(body_trimmed) {
        return false;
    }
    // Generic `syslog_ocsf` natively parses Linux `kernel:` iptables/netfilter (`SRC=`/`DST=`/`PROTO=`)
    // and `sudo` (`TTY=`/`PWD=`/`USER=`/`COMMAND=`); other structured KV appliances (>= 3 k=v
    // pairs) must route to quarantine/forge.
    let kv_pairs = count_structured_kv_pairs(body_trimmed);
    if kv_pairs >= 3 {
        let is_kernel_iptables = app_opt.is_some_and(|a| a.eq_ignore_ascii_case("kernel"))
            && body_trimmed.contains("SRC=")
            && body_trimmed.contains("DST=")
            && body_trimmed.contains("PROTO=");
        let is_sudo_kv = app_opt.is_some_and(|a| a.eq_ignore_ascii_case("sudo"))
            && body_trimmed.contains("TTY=")
            && body_trimmed.contains("USER=");
        if !is_kernel_iptables && !is_sudo_kv {
            return false;
        }
    }
    true
}

fn is_syslog_pri_line(s: &str) -> bool {
    let Some((app_opt, body)) = strip_syslog_pri_and_header(s) else {
        return false;
    };
    let after_pri = s.split_once('>').map(|(_, r)| r).unwrap_or("");
    // Reject vendor structured payloads so unknown appliance syslogs route to quarantine/forge
    // instead of being blindly swallowed by generic `syslog_ocsf`!
    if after_pri.contains("devid=")
        || after_pri.contains("CEF:")
        || after_pri.contains("LEEF:")
    {
        return false;
    }
    is_syslog_body_acceptable(app_opt, body)
}

/// Strip a PRI-less RFC 3164 (`MMM DD HH:MM:SS <host>`) or ISO-8601 (`YYYY-MM-DDTHH:MM:SS... <host>`)
/// prefix and return the remainder after `<host>`.
fn strip_priless_syslog_ts_and_host(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    if s.len() >= 18
        && b.get(..4).is_some_and(|head| {
            head[3] == b' '
                && matches!(
                    &head[..3],
                    b"Jan"
                        | b"Feb"
                        | b"Mar"
                        | b"Apr"
                        | b"May"
                        | b"Jun"
                        | b"Jul"
                        | b"Aug"
                        | b"Sep"
                        | b"Oct"
                        | b"Nov"
                        | b"Dec"
                )
        })
    {
        // RFC 3164: `MMM`, `DD`, `HH:MM:SS`, `<host>`
        let mut cursor = s;
        for idx in 0..4 {
            let ws = cursor.find(char::is_whitespace)?;
            let tok = &cursor[..ws];
            if idx == 1 && !(1..=2).contains(&tok.len())
                || (idx == 1 && !tok.bytes().all(|c| c.is_ascii_digit()))
            {
                return None;
            }
            if idx == 2 {
                let tb = tok.as_bytes();
                if !(tb.len() == 8
                    && tb[0].is_ascii_digit()
                    && tb[1].is_ascii_digit()
                    && tb[2] == b':'
                    && tb[3].is_ascii_digit()
                    && tb[4].is_ascii_digit()
                    && tb[5] == b':'
                    && tb[6].is_ascii_digit()
                    && tb[7].is_ascii_digit())
                {
                    return None;
                }
            }
            cursor = cursor[ws..].trim_start();
        }
        Some(cursor)
    } else if s.len() >= 24
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T'
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
    {
        // ISO-8601: `<iso_ts> <host> <rest>`
        let ws1 = s.find(char::is_whitespace)?;
        let rest = s[ws1..].trim_start();
        let ws2 = rest.find(char::is_whitespace)?;
        Some(rest[ws2..].trim_start())
    } else {
        None
    }
}

/// Detect PRI-less RFC 3164 (`MMM DD HH:MM:SS <host> <app>[pid]: <body>`) or ISO-8601
/// (`YYYY-MM-DDTHH:MM:SS... <host> <app>[pid]: <body>`) syslog lines (such as file-shipped
/// `/var/log/auth.log` or `/var/log/syslog`), requiring an explicit `<app>:` tag and applying the
/// same vendor-structured rejection rules as [`is_syslog_pri_line`].
fn is_syslog_priless_line(s: &str) -> bool {
    if s.contains("devid=") || s.contains("CEF:") || s.contains("LEEF:") {
        return false;
    }
    let Some(after_ts_and_host) = strip_priless_syslog_ts_and_host(s) else {
        return false;
    };

    // Require an explicit `<app>[pid]: ` tag so generic timestamped prose stays quarantined.
    let Some(ws) = after_ts_and_host.find(char::is_whitespace) else {
        return false;
    };
    let tag = &after_ts_and_host[..ws];
    let Some(tag_no_colon) = tag.strip_suffix(':') else {
        return false;
    };
    if tag_no_colon.is_empty()
        || tag_no_colon.starts_with('%')
        || tag_no_colon.contains('=')
        || tag_no_colon.eq_ignore_ascii_case("CEF")
        || tag_no_colon.eq_ignore_ascii_case("LEEF")
    {
        return false;
    }
    let app = tag_no_colon.split('[').next().unwrap_or(tag_no_colon);
    if app.is_empty()
        || app.len() > 64
        || !app
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/'))
    {
        return false;
    }
    let body = after_ts_and_host[ws..].trim_start();
    is_syslog_body_acceptable(Some(app), body)
}

// -----------------------------------------------------------------------------
// Structural Fingerprinting & Zero-Drop Unknown Quarantine
// -----------------------------------------------------------------------------

/// Compute a stable structural fingerprint for an unknown/unrecognized payload
/// so events sharing the same schema cluster into one quarantine bucket.
///
/// Automatically unwraps K8s CRI / Docker JSON / Filebeat / Cribl shipper envelopes (and
/// single-key `{"message":"..."}` wrappers) BEFORE fingerprinting so distinct apps sharing
/// a shipper wrapper produce distinct fingerprints instead of colliding into 1!
pub fn structural_fingerprint(raw: &str) -> String {
    let mut owned_inner: Option<String> = None;
    if let Some(unwrapped) = unwrap_shipper_envelope(raw) {
        owned_inner = Some(unwrapped.inner);
    } else if let Some(inner) = unwrap_single_message_envelope(raw) {
        owned_inner = Some(inner);
    }
    structural_fingerprint_inner(owned_inner.as_deref().unwrap_or(raw))
}

/// [`structural_fingerprint`] for text that [`unwrap_transport`] found no wrapper around.
pub(crate) fn structural_fingerprint_inner(raw: &str) -> String {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() {
        return "empty:0000000000000000".to_string();
    }

    // Strip syslog `<PRI>` (+ optional RFC5424/RFC3164 header) so vendor syslogs like
    // `<189>devid=...` or `<134>Nov 26 ... CEF:0|...` fingerprint their inner structure
    // instead of treating `<189>` as an XML tag!
    if trimmed.starts_with('<') && !is_xml_event(trimmed) {
        if let Some((_, body)) = strip_syslog_pri_and_header(trimmed) {
            let b = body.trim();
            if !b.is_empty() {
                trimmed = b;
            }
        }
    }

    // JSON object: hash the full sorted top-level keyset (including >64 overflow keys).
    // For AWS EventBridge envelopes, include `detail-type` so distinct wrapped sources
    // (e.g. CloudTrail vs GuardDuty) never collide into the same quarantine bucket.
    if trimmed.starts_with('{') {
        if let Some(scan) = scan_json_top_level(trimmed.as_bytes()) {
            let mut key_list: Vec<&str> = scan.iter_keys().collect();
            key_list.sort_unstable();
            let mut joined = key_list.join(",");
            if scan.has("detail") {
                if let Some(dt) = scan.get_str_unquoted("detail-type") {
                    joined.push('|');
                    joined.push_str(dt);
                }
            }
            let hash = xxh3_64(joined.as_bytes());
            let preview: String = key_list
                .iter()
                .take(5)
                .copied()
                .collect::<Vec<_>>()
                .join(",");
            return bound_fingerprint(format!("json:{hash:016x}:{preview}"));
        }
    }

    // CEF (`CEF:ver|vendor|product|...`): cluster by `vendor|product` so varying extension
    // attributes from the same appliance route into one stable synthesized parser!
    if let Some(cef_pos) = trimmed.find("CEF:") {
        let rest = &trimmed[cef_pos + 4..];
        let mut parts = rest.splitn(5, '|');
        let _ver = parts.next();
        if let (Some(vendor), Some(product)) = (parts.next(), parts.next()) {
            let sig = format!("cef|{vendor}|{product}");
            let hash = xxh3_64(sig.as_bytes());
            return bound_fingerprint(format!("cef:{hash:016x}:{vendor}_{product}"));
        }
    }

    // LEEF (`LEEF:ver|vendor|product|...`): cluster by `vendor|product`.
    if let Some(leef_pos) = trimmed.find("LEEF:") {
        let rest = &trimmed[leef_pos + 5..];
        let mut parts = rest.splitn(5, '|');
        let _ver = parts.next();
        if let (Some(vendor), Some(product)) = (parts.next(), parts.next()) {
            let sig = format!("leef|{vendor}|{product}");
            let hash = xxh3_64(sig.as_bytes());
            return bound_fingerprint(format!("leef:{hash:016x}:{vendor}_{product}"));
        }
    }

    // XML: hash opening tag name.
    if trimmed.starts_with('<') {
        let tag: String = trimmed[1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == ':')
            .collect();
        let hash = xxh3_64(tag.as_bytes());
        return bound_fingerprint(format!("xml:{hash:016x}:{tag}"));
    }

    // Key=value text: hash sorted key names when >= 2 `k=v` pairs exist.
    let mut kv_keys: Vec<&str> = Vec::new();
    for tok in trimmed.split_ascii_whitespace().take(32) {
        if let Some((k, _)) = tok.split_once('=') {
            if !k.is_empty()
                && k.len() <= 32
                && k.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.')
            {
                kv_keys.push(k);
            }
        }
    }
    if kv_keys.len() >= 2 {
        kv_keys.sort_unstable();
        kv_keys.dedup();
        let joined = kv_keys.join(",");
        let hash = xxh3_64(joined.as_bytes());
        let preview: String = kv_keys
            .iter()
            .take(5)
            .copied()
            .collect::<Vec<_>>()
            .join(",");
        return format!("kv:{hash:016x}:{preview}");
    }

    // Generic delimited/plain text (P0-09): normalize EVERY token into a structural type-class
    // for the persisted preview (so raw free-text words/identifiers NEVER appear in cleartext in
    // persisted fingerprints), while incorporating purely alphabetic structural keywords into the
    // one-way 64-bit hash (normalizing volatile values + underscore/digit identifiers like
    // `alice_login_success` to `<id>`) so distinct plain-text formats like `"alpha bravo charlie"`
    // and `"delta echo foxtrot"` never collide on unhinted routing!
    let mut sig_tokens: Vec<&'static str> = Vec::with_capacity(12);
    let mut hash_tokens: Vec<String> = Vec::with_capacity(12);
    for tok in trimmed.split_ascii_whitespace().take(12) {
        let stripped = tok
            .trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']'));
        let (class, hash_tok) = if stripped.is_empty() {
            ("<punct>", "<punct>".to_string())
        } else if stripped.contains('@')
            && stripped
                .split_once('@')
                .is_some_and(|(u, d)| !u.is_empty() && d.contains('.'))
        {
            ("<email>", "<email>".to_string())
        } else if stripped.parse::<std::net::IpAddr>().is_ok() {
            ("<ip>", "<ip>".to_string())
        } else if stripped
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b':' | b'-' | b'/'))
        {
            ("<num>", "<num>".to_string())
        } else if stripped.len() >= 16
            && stripped
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'-')
        {
            ("<hex>", "<hex>".to_string())
        } else if stripped.contains('=') {
            ("<kv>", "<kv>".to_string())
        } else if stripped.starts_with('/') || stripped.contains("://") {
            ("<path>", "<path>".to_string())
        } else if stripped.len() <= 24 && stripped.bytes().all(|b| b.is_ascii_alphabetic()) {
            ("<word>", stripped.to_ascii_lowercase())
        } else {
            ("<word>", "<id>".to_string())
        };
        sig_tokens.push(class);
        hash_tokens.push(hash_tok);
    }
    let sig_for_hash = hash_tokens.join(" ");
    let hash = xxh3_64(sig_for_hash.as_bytes());
    let preview: String = sig_tokens
        .iter()
        .take(4)
        .copied()
        .collect::<Vec<_>>()
        .join("_");
    format!("text:{hash:016x}:{preview}")
}

/// Maximum number of sorted top-level JSON keys hashed by [`compute_shape_key`].
const MAX_SHAPE_TOP_KEYS: usize = 64;
/// Maximum UTF-8 byte length of the human-readable `shape_label` returned by [`compute_shape_key`].
pub const MAX_SHAPE_LABEL_BYTES: usize = 96;
/// Maximum byte prefix scanned for non-JSON text/KV fallback classification in [`compute_shape_key`].
const MAX_NON_JSON_SHAPE_SCAN_BYTES: usize = 8 * 1024;
/// Maximum raw bytes of a single discriminator value fed into [`compute_shape_key`] hashing.
const MAX_DISCRIMINATOR_VAL_BYTES: usize = 160;

/// Well-known vendor scalar discriminator keys checked in priority order by [`compute_shape_key`].
const SHAPE_DISCRIMINATOR_KEYS: &[&str] = &[
    "event_simpleName",
    "eventName",
    "eventSource",
    "eventType",
    "EventID",
    "event_id",
    "operationName",
    "OperationName",
    "Action",
    "action",
    "type",
    "event_type",
    "category",
];

#[inline]
fn sanitize_and_bound_shape_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SHAPE_LABEL_BYTES));
    for ch in raw.trim().chars() {
        let mapped = if ch.is_control() || ch == '\n' || ch == '\r' || ch == '\t' {
            '_'
        } else {
            ch
        };
        if out.len() + mapped.len_utf8() > MAX_SHAPE_LABEL_BYTES {
            break;
        }
        out.push(mapped);
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

#[inline]
fn cap_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Normalize GCP `logName` values (`projects/<id>/logs/<log>`, `organizations/<id>/logs/<log>`,
/// `folders/<id>/logs/<log>`, `billingAccounts/<id>/logs/<log>`) using the exact same
/// after-delimiter `"/logs/"` semantics as `ocsf_forge::ir::DiscriminatorNormalize::AfterDelimiter`
/// so events across arbitrary projects collapse into the same shape key with zero heap allocation.
#[inline]
fn normalize_gcp_log_name(val: &str) -> &str {
    if let Some((_, rest)) = val.split_once("/logs/") {
        if !rest.is_empty() {
            return rest;
        }
    }
    if let Some((_, rest)) = val.split_once("\\/logs\\/") {
        if !rest.is_empty() {
            return rest;
        }
    }
    val
}

/// Format an `i64` into a caller-provided stack buffer with zero heap allocation.
#[inline]
fn format_i64_stack(n: i64, buf: &mut [u8; 24]) -> &str {
    let neg = n < 0;
    let mut mag: u64 = if neg {
        n.wrapping_neg() as u64
    } else {
        n as u64
    };
    let mut pos = buf.len();
    if mag == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while mag > 0 {
            pos -= 1;
            buf[pos] = b'0' + (mag % 10) as u8;
            mag /= 10;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    // All written bytes are ASCII digits and optional '-'.
    std::str::from_utf8(&buf[pos..]).unwrap_or("0")
}

/// Extract a scalar string or integer discriminator value from a [`JsonTopScan`] without heap
/// allocation, returning a slice borrowed either from `scan` or `int_buf`.
#[inline]
fn scan_scalar_val<'a>(
    scan: &JsonTopScan<'a>,
    key: &str,
    int_buf: &'a mut [u8; 24],
) -> Option<&'a str> {
    match scan.get(key)? {
        JsonValKind::Str(quoted) if quoted.len() >= 2 => {
            let inner = quoted[1..quoted.len() - 1].trim();
            if inner.is_empty() {
                None
            } else {
                Some(cap_utf8_prefix(inner, MAX_DISCRIMINATOR_VAL_BYTES))
            }
        }
        JsonValKind::Int(n) => Some(format_i64_stack(n, int_buf)),
        _ => None,
    }
}

/// Extract an optional `<EventID ...>NNNN</EventID>` scalar from an XML event via zero-DOM byte scan.
fn extract_xml_event_id(xml: &str) -> Option<&str> {
    let hay = cap_utf8_prefix(xml, MAX_NON_JSON_SHAPE_SCAN_BYTES);
    let pos = hay.find("<EventID").or_else(|| hay.find("<eventid"))?;
    let after_open = &hay[pos + 8..];
    let gt = after_open.find('>')?;
    let body = after_open[gt + 1..].trim_start();
    let end = body.find('<')?;
    let val = body[..end].trim();
    if !val.is_empty() && val.len() <= 32 {
        Some(val)
    } else {
        None
    }
}

#[inline]
fn clean_syslog_prog(raw: &str) -> &str {
    let no_path = raw.rsplit('/').next().unwrap_or(raw);
    let no_colon = no_path.trim_end_matches(':');
    let base = no_colon.split('[').next().unwrap_or(no_colon);
    base.trim_end_matches(':')
}

/// Extract optional PRI-less syslog `(prog_opt, body)` without heap allocation.
fn split_priless_syslog_prog(s: &str) -> Option<(Option<&str>, &str)> {
    let after = strip_priless_syslog_ts_and_host(s)?;
    if let Some(ws) = after.find(char::is_whitespace) {
        let tok = &after[..ws];
        if let Some(tag) = tok.strip_suffix(':') {
            let prog = clean_syslog_prog(tag);
            if !prog.is_empty()
                && prog.len() <= 48
                && !prog.contains('=')
                && prog
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
            {
                return Some((Some(prog), after[ws..].trim_start()));
            }
        }
    }
    Some((None, after))
}

fn compute_json_shape_key(scan: &JsonTopScan<'_>) -> (u64, String) {
    let mut hasher = Xxh3::new();
    hasher.update(b"json\0");

    // Sort up to 64 top-level keys with zero heap allocation on the common `<= 64` key path.
    let mut stack_keys: [&str; MAX_SHAPE_TOP_KEYS] = [""; MAX_SHAPE_TOP_KEYS];
    let mut stack_len = 0usize;
    let mut overflow_keys: Vec<&str> = Vec::new();
    if scan.overflow.is_empty() {
        for &(k, _) in &scan.inline[..scan.inline_len] {
            if stack_len < MAX_SHAPE_TOP_KEYS {
                stack_keys[stack_len] = k;
                stack_len += 1;
            }
        }
        stack_keys[..stack_len].sort_unstable();
        let mut prev: Option<&str> = None;
        for &k in &stack_keys[..stack_len] {
            if prev == Some(k) {
                continue;
            }
            prev = Some(k);
            hasher.update(k.as_bytes());
            hasher.update(b",");
        }
    } else {
        overflow_keys.extend(scan.iter_keys());
        overflow_keys.sort_unstable();
        overflow_keys.dedup();
        overflow_keys.truncate(MAX_SHAPE_TOP_KEYS);
        for &k in &overflow_keys {
            hasher.update(k.as_bytes());
            hasher.update(b",");
        }
    }

    // 1. Primary scalar discriminator across well-known vendor keys.
    let mut int_buf_a = [0u8; 24];
    let primary_disc_key = SHAPE_DISCRIMINATOR_KEYS.iter().copied().find(|&key| {
        matches!(
            scan.get(key),
            Some(JsonValKind::Str(q)) if q.len() >= 2 && !q[1..q.len() - 1].trim().is_empty()
        ) || matches!(scan.get(key), Some(JsonValKind::Int(_)))
    });
    let primary_disc: Option<(&str, &str)> = primary_disc_key
        .and_then(|key| scan_scalar_val(scan, key, &mut int_buf_a).map(|val| (key, val)));

    // Pair `eventSource` alongside `eventName` (e.g. AWS CloudTrail) so distinct AWS services
    // sharing the same action name remain cleanly separated.
    let mut int_buf_src = [0u8; 24];
    let paired_event_source = if matches!(primary_disc, Some(("eventName", _))) {
        scan_scalar_val(scan, "eventSource", &mut int_buf_src)
    } else {
        None
    };

    // 2. GCP `logName` normalized after `/logs/` (same semantics as
    //    `DiscriminatorNormalize::AfterDelimiter { delimiter: "/logs/" }`).
    let mut int_buf_log = [0u8; 24];
    let normalized_log_name =
        scan_scalar_val(scan, "logName", &mut int_buf_log).map(normalize_gcp_log_name);

    // 3. Shallow zero-DOM scan of `protoPayload` (`@type`, `methodName`) and `resource` (`type`).
    let proto_scan = scan
        .get_obj_raw("protoPayload")
        .and_then(|raw_obj| scan_json_top_level(raw_obj.as_bytes()));
    let mut int_buf_pt = [0u8; 24];
    let mut int_buf_pm = [0u8; 24];
    let proto_type = proto_scan
        .as_ref()
        .and_then(|ps| scan_scalar_val(ps, "@type", &mut int_buf_pt))
        .map(|t| t.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(t));
    let proto_method = proto_scan
        .as_ref()
        .and_then(|ps| scan_scalar_val(ps, "methodName", &mut int_buf_pm));

    let resource_scan = scan
        .get_obj_raw("resource")
        .and_then(|raw_obj| scan_json_top_level(raw_obj.as_bytes()));
    let mut int_buf_rt = [0u8; 24];
    let resource_type = resource_scan
        .as_ref()
        .and_then(|rs| scan_scalar_val(rs, "type", &mut int_buf_rt));

    if let Some((dk, dv)) = primary_disc {
        hasher.update(b"\0disc:");
        hasher.update(dk.as_bytes());
        hasher.update(b"=");
        hasher.update(dv.as_bytes());
    }
    if let Some(src) = paired_event_source {
        hasher.update(b"\0src:");
        hasher.update(src.as_bytes());
    }
    if let Some(ln) = normalized_log_name {
        hasher.update(b"\0logName:");
        hasher.update(ln.as_bytes());
    }
    if let Some(pt) = proto_type {
        hasher.update(b"\0proto@type:");
        hasher.update(pt.as_bytes());
    }
    // Only split on high-cardinality `protoPayload.methodName` / variable `resource.type`
    // when no normalized `logName` is present; otherwise GCP audit logs (`cloudaudit/activity`)
    // across many API methods & resource types would fracture a single log family into dozens
    // of spurious shapes.
    if normalized_log_name.is_none() {
        if let Some(pm) = proto_method {
            hasher.update(b"\0proto.methodName:");
            hasher.update(pm.as_bytes());
        }
        if let Some(rt) = resource_type {
            hasher.update(b"\0resource.type:");
            hasher.update(rt.as_bytes());
        }
    }

    let hash = hasher.digest();

    // Build concise human-readable bounded label (`<= 96` UTF-8 bytes).
    let label_raw = if let Some((dk, dv)) = primary_disc {
        if let Some(src) = paired_event_source {
            let short_src = src.split('.').next().unwrap_or(src);
            format!("{short_src}:{dv}")
        } else {
            format!("{dk}={dv}")
        }
    } else if let Some(ln) = normalized_log_name {
        format!("logName={ln}")
    } else if let Some(pm) = proto_method {
        format!("protoPayload.methodName={pm}")
    } else if let Some(pt) = proto_type {
        format!("protoPayload.@type={pt}")
    } else if let Some(rt) = resource_type {
        format!("resource.type={rt}")
    } else {
        let mut preview = String::from("json:");
        let slice: &[&str] = if scan.overflow.is_empty() {
            &stack_keys[..stack_len]
        } else {
            &overflow_keys
        };
        let mut added = 0usize;
        let mut prev: Option<&str> = None;
        for &k in slice {
            if prev == Some(k) {
                continue;
            }
            prev = Some(k);
            if added > 0 {
                preview.push(',');
            }
            preview.push_str(k);
            added += 1;
            if added >= 4 || preview.len() >= MAX_SHAPE_LABEL_BYTES {
                break;
            }
        }
        preview
    };

    (hash, sanitize_and_bound_shape_label(&label_raw))
}

/// Compute a fast, zero-DOM structural `(shape_hash, shape_label)` key for a raw log payload
/// (`NAN-6207`).
///
/// Built directly on [`scan_json_top_level`] (no `serde_json::from_str` DOM allocation on the hot
/// path):
/// - **JSON**: hashes up to 64 sorted top-level keys plus normalized discriminators across
///   well-known vendor keys (`event_simpleName`, `eventName`, `eventSource`, `eventType`,
///   `EventID`, `event_id`, `operationName`, `OperationName`, `Action`, `action`, `type`,
///   `event_type`, `category`), GCP `logName` (normalized after `"/logs/"`), and shallow-scanned
///   `protoPayload` (`@type`, `methodName`) / `resource` (`type`).
/// - **Non-JSON fallback**: extracts compact structural keys + labels for CEF, LEEF, XML, syslog
///   program lines, key-value logs, and generic text (scrubbing volatile IPs/emails/numbers/hex
///   out of the label).
///
/// Guaranteed bounded (`shape_label.len() <= 96`) and panic-free on empty, malformed, multi-byte
/// UTF-8, or oversized payloads.
pub fn compute_shape_key(raw: &str) -> (u64, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (xxh3_64(b"empty"), "empty".to_string());
    }

    // Fast path: direct JSON object without syslog prefix.
    if trimmed.starts_with('{') {
        if let Some(scan) = scan_json_top_level(trimmed.as_bytes()) {
            return compute_json_shape_key(&scan);
        }
    }

    // Strip optional syslog `<PRI>` or PRI-less RFC3164/ISO header, preserving program tag.
    let mut syslog_prog: Option<&str> = None;
    let mut body = trimmed;
    if trimmed.starts_with('<') && !is_xml_event(trimmed) {
        if let Some((app_opt, inner)) = strip_syslog_pri_and_header(trimmed) {
            let b = inner.trim();
            if !b.is_empty() {
                syslog_prog = app_opt.map(clean_syslog_prog).filter(|p| !p.is_empty());
                body = b;
            }
        }
    } else if !trimmed.starts_with('<') {
        if let Some((app_opt, inner)) = split_priless_syslog_prog(trimmed) {
            let b = inner.trim();
            if !b.is_empty() {
                syslog_prog = app_opt;
                body = b;
            }
        }
    }

    // Syslog-wrapped JSON payload.
    if body.starts_with('{') {
        if let Some(scan) = scan_json_top_level(body.as_bytes()) {
            return compute_json_shape_key(&scan);
        }
    }

    let scan_window = cap_utf8_prefix(body, MAX_NON_JSON_SHAPE_SCAN_BYTES);

    // CEF (`CEF:ver|vendor|product|dev_ver|sig_id|...`)
    if let Some(cef_pos) = scan_window.find("CEF:") {
        let rest = &scan_window[cef_pos + 4..];
        let mut parts = rest.splitn(6, '|');
        let _ver = parts.next();
        if let (Some(vendor), Some(product)) = (parts.next(), parts.next()) {
            let _dev_ver = parts.next();
            let sig_id = parts.next().map(str::trim).filter(|s| !s.is_empty());
            let v_clean = vendor.trim();
            let p_clean = product.trim();
            let mut h = Xxh3::new();
            h.update(b"cef\0");
            h.update(v_clean.as_bytes());
            h.update(b"\0");
            h.update(p_clean.as_bytes());
            if let Some(eid) = sig_id {
                h.update(b"\0");
                h.update(eid.as_bytes());
            }
            let second = sig_id.unwrap_or(p_clean);
            let label = format!("cef:{v_clean}:{second}");
            return (h.digest(), sanitize_and_bound_shape_label(&label));
        }
    }

    // LEEF (`LEEF:ver|vendor|product|dev_ver|event_id|...`)
    if let Some(leef_pos) = scan_window.find("LEEF:") {
        let rest = &scan_window[leef_pos + 5..];
        let mut parts = rest.splitn(6, '|');
        let _ver = parts.next();
        if let (Some(vendor), Some(product)) = (parts.next(), parts.next()) {
            let _dev_ver = parts.next();
            let event_id = parts.next().map(str::trim).filter(|s| !s.is_empty());
            let v_clean = vendor.trim();
            let p_clean = product.trim();
            let mut h = Xxh3::new();
            h.update(b"leef\0");
            h.update(v_clean.as_bytes());
            h.update(b"\0");
            h.update(p_clean.as_bytes());
            if let Some(eid) = event_id {
                h.update(b"\0");
                h.update(eid.as_bytes());
            }
            let second = event_id.unwrap_or(p_clean);
            let label = format!("leef:{v_clean}:{second}");
            return (h.digest(), sanitize_and_bound_shape_label(&label));
        }
    }

    // XML event (`<Event ...>` or `<?xml ...>`)
    if scan_window.starts_with('<') {
        let tag_src = if scan_window.starts_with("<?xml") {
            scan_window
                .find("?>")
                .map(|p| scan_window[p + 2..].trim_start())
                .unwrap_or(scan_window)
        } else {
            scan_window
        };
        if let Some(after_lt) = tag_src.strip_prefix('<') {
            let tag_end = after_lt
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
                .count();
            if tag_end > 0 {
                let tag = &after_lt[..tag_end];
                let eid = extract_xml_event_id(tag_src);
                let mut h = Xxh3::new();
                h.update(b"xml\0");
                h.update(tag.as_bytes());
                if let Some(id) = eid {
                    h.update(b"\0");
                    h.update(id.as_bytes());
                }
                let label = match eid {
                    Some(id) => format!("xml:{tag}:{id}"),
                    None => format!("xml:{tag}"),
                };
                return (h.digest(), sanitize_and_bound_shape_label(&label));
            }
        }
    }

    // Key=Value pairs (stack-allocated up to 32 keys, zero heap allocation).
    let mut kv_keys: [&str; 32] = [""; 32];
    let mut kv_len = 0usize;
    let mut kv_disc: Option<(&str, &str)> = None;
    for tok in scan_window.split_ascii_whitespace().take(32) {
        if let Some((k, raw_v)) = tok.split_once('=') {
            if !k.is_empty()
                && k.len() <= 32
                && k.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            {
                if kv_len < kv_keys.len() {
                    kv_keys[kv_len] = k;
                    kv_len += 1;
                }
                if kv_disc.is_none() && SHAPE_DISCRIMINATOR_KEYS.contains(&k) {
                    let clean_v = raw_v
                        .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'))
                        .trim();
                    if !clean_v.is_empty() {
                        kv_disc = Some((k, cap_utf8_prefix(clean_v, 64)));
                    }
                }
            }
        }
    }
    if kv_len >= 2 {
        kv_keys[..kv_len].sort_unstable();
        let mut h = Xxh3::new();
        if let Some(prog) = syslog_prog {
            h.update(b"syslog\0");
            h.update(prog.as_bytes());
            h.update(b"\0kv\0");
        } else {
            h.update(b"kv\0");
        }
        let mut prev: Option<&str> = None;
        for &k in &kv_keys[..kv_len] {
            if prev == Some(k) {
                continue;
            }
            prev = Some(k);
            h.update(k.as_bytes());
            h.update(b",");
        }
        if let Some((dk, dv)) = kv_disc {
            h.update(b"\0");
            h.update(dk.as_bytes());
            h.update(b"=");
            h.update(dv.as_bytes());
        }
        let label = if let Some(prog) = syslog_prog {
            match kv_disc {
                Some((_, dv)) => format!("syslog:{prog}:{dv}"),
                None => format!("syslog:{prog}"),
            }
        } else if let Some((dk, dv)) = kv_disc {
            format!("kv:{dk}={dv}")
        } else {
            let mut s = String::from("kv:");
            let mut added = 0usize;
            let mut prev_l: Option<&str> = None;
            for &k in &kv_keys[..kv_len] {
                if prev_l == Some(k) {
                    continue;
                }
                prev_l = Some(k);
                if added > 0 {
                    s.push(',');
                }
                s.push_str(k);
                added += 1;
                if added >= 4 {
                    break;
                }
            }
            s
        };
        return (h.digest(), sanitize_and_bound_shape_label(&label));
    }

    // Syslog or generic plain text structural token shape (PII-safe label: only token classes
    // or syslog daemon name, never raw user values).
    let mut h = Xxh3::new();
    if let Some(prog) = syslog_prog {
        h.update(b"syslog\0");
        h.update(prog.as_bytes());
        h.update(b"\0");
    } else {
        h.update(b"text\0");
    }
    let mut sig_tokens: [&'static str; 4] = [""; 4];
    let mut sig_len = 0usize;
    let mut lower_buf = [0u8; 24];
    for (tok_idx, tok) in scan_window.split_ascii_whitespace().take(12).enumerate() {
        let stripped = tok
            .trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']'));
        let class: &'static str = if stripped.is_empty() {
            h.update(b"<punct> ");
            "<punct>"
        } else if stripped.contains('@')
            && stripped
                .split_once('@')
                .is_some_and(|(u, d)| !u.is_empty() && d.contains('.'))
        {
            h.update(b"<email> ");
            "<email>"
        } else if stripped.parse::<std::net::IpAddr>().is_ok() {
            h.update(b"<ip> ");
            "<ip>"
        } else if stripped
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b':' | b'-' | b'/'))
        {
            h.update(b"<num> ");
            "<num>"
        } else if stripped.len() >= 16
            && stripped
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'-')
        {
            h.update(b"<hex> ");
            "<hex>"
        } else if stripped.contains('=') {
            h.update(b"<kv> ");
            "<kv>"
        } else if stripped.starts_with('/') || stripped.contains("://") {
            h.update(b"<path> ");
            "<path>"
        } else if tok_idx < 2
            && stripped.len() <= lower_buf.len()
            && stripped.bytes().all(|b| b.is_ascii_alphabetic())
        {
            // Hash the leading 2 alphabetic verb/template tokens literally (e.g. `Failed password`
            // vs `Accepted publickey`) while abstracting later words (usernames, hosts) as `<word>`
            // so volatile identities don't explode shape cardinality.
            for (idx, b) in stripped.bytes().enumerate() {
                lower_buf[idx] = b.to_ascii_lowercase();
            }
            h.update(&lower_buf[..stripped.len()]);
            h.update(b" ");
            "<word>"
        } else if stripped.bytes().all(|b| b.is_ascii_alphabetic()) {
            h.update(b"<word> ");
            "<word>"
        } else {
            h.update(b"<id> ");
            "<word>"
        };
        if sig_len < sig_tokens.len() {
            sig_tokens[sig_len] = class;
            sig_len += 1;
        }
    }

    let label = if let Some(prog) = syslog_prog {
        format!("syslog:{prog}")
    } else {
        let mut s = String::from("text:");
        for (i, tok) in sig_tokens[..sig_len].iter().enumerate() {
            if i > 0 {
                s.push('_');
            }
            s.push_str(tok);
        }
        s
    };
    (h.digest(), sanitize_and_bound_shape_label(&label))
}

/// Composite RBAC/tenant-isolated key for [`UnknownQuarantine`] buckets.
///
/// Includes BOTH numeric `source_type_id` AND normalized `source_hint` (`P1-10`) so two distinct
/// unknown feeds with `source_type_id == 0` and identical top-level JSON keys NEVER share a slot
/// or pool counts to cross auto-heal thresholds together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QuarantineKey {
    pub tenant_id: String,
    pub source_type_id: u16,
    pub normalized_source_hint: String,
    pub fingerprint: String,
}

/// One clustered unknown-source shape buffered for async Auto-OCSF VRL synthesis,
/// strictly scoped by `(tenant_id, source_type_id, normalized_source_hint)` so restricted raw
/// logs never leak and distinct feeds never contaminate one another.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub tenant_id: String,
    pub source_type_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    pub fingerprint: String,
    pub total_count: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    /// Up to [`MAX_SAMPLES_PER_FINGERPRINT`] representative raw samples.
    pub samples: Vec<String>,
}

/// API/status summary of a single quarantined unknown-source fingerprint bucket,
/// suitable for `ForgeStatusResponse` and operator triage UIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedEntrySummary {
    pub fingerprint: String,
    pub tenant_id: String,
    /// Preserved numeric source identity (`0` for unresolved unknown feeds) so cross-node
    /// aggregation never collapses distinct source IDs (`P1-10`).
    #[serde(default)]
    pub source_type_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    pub event_count: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub sample_lines: Vec<String>,
}

#[derive(Debug)]
struct QuarantineSlot {
    tenant_id: String,
    source_type_id: u16,
    normalized_source_hint: String,
    source_hint: Option<String>,
    fingerprint: String,
    total_count: AtomicU64,
    first_seen_ms: i64,
    last_seen_ms: AtomicI64,
    access_seq: AtomicU64,
    sample_count: AtomicUsize,
    sample_bytes: AtomicUsize,
    /// Sticky seal once this slot hits `max_samples_per_fp` or per-fingerprint
    /// byte cap (`Fable R2 P1`), preventing repeated compaction on every event.
    samples_sealed: AtomicBool,
    samples: Mutex<Vec<String>>,
}

impl QuarantineSlot {
    fn snapshot(&self) -> QuarantineEntry {
        let samples = self
            .samples
            .lock()
            .expect("quarantine sample lock poisoned")
            .clone();
        QuarantineEntry {
            tenant_id: self.tenant_id.clone(),
            source_type_id: self.source_type_id,
            source_hint: self.source_hint.clone(),
            fingerprint: self.fingerprint.clone(),
            total_count: self.total_count.load(Ordering::Relaxed),
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms.load(Ordering::Relaxed),
            samples,
        }
    }

    fn summary_with_byte_budget(
        &self,
        remaining_bytes: &mut usize,
        cloned_bytes: &mut usize,
    ) -> QuarantinedEntrySummary {
        let sample_lines = if *remaining_bytes == 0 {
            Vec::new()
        } else {
            let guard = self.samples.lock().expect("quarantine sample lock poisoned");
            let mut out = Vec::with_capacity(guard.len());
            for s in guard.iter() {
                let len = s.len();
                if len > *remaining_bytes {
                    continue;
                }
                *remaining_bytes -= len;
                *cloned_bytes = cloned_bytes.saturating_add(len);
                out.push(s.clone());
            }
            out
        };
        QuarantinedEntrySummary {
            fingerprint: self.fingerprint.clone(),
            tenant_id: self.tenant_id.clone(),
            source_type_id: self.source_type_id,
            source_hint: self.source_hint.clone(),
            event_count: self.total_count.load(Ordering::Relaxed),
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms.load(Ordering::Relaxed),
            sample_lines,
        }
    }
}

/// Thread-safe, sharded, per-tenant-quota-bounded quarantine map for unrecognized/drifted shapes.
///
/// Uses 16 lock shards + lock-free atomic counters on the fast path so floods of known
/// unknown-shape fingerprints NEVER contend on a global write lock!
///
/// Eviction guarantees:
/// - **Per-tenant quota** (`NANO_QUARANTINE_MAX_PER_TENANT`, default `512`): a noisy or hostile
///   tenant flooding distinct shapes evicts ONLY its own LRU entries and can NEVER evict another
///   tenant's quarantined feeds.
/// - **Global fair-share quota** (`NANO_QUARANTINE_MAX_TOTAL`, default `4,096`): when the global
///   cap is reached, evicts the LRU entry from the tenant holding the largest bucket count first
///   (preferring the inserting tenant itself on ties).
/// - **Retained sample byte budget** (`NANO_QUARANTINE_MAX_SAMPLE_BYTES`, default 32 MiB or
///   cgroup-derived): bounds total raw sample bytes retained in memory across all tenants (`P2-05`).
/// - Strictly scoped by `(tenant_id, source_type_id, normalized_source_hint)` for fail-closed
///   RBAC and unknown-feed isolation (`P1-10`).
pub struct UnknownQuarantine {
    shards: [RwLock<HashMap<QuarantineKey, Arc<QuarantineSlot>>>; QUARANTINE_SHARDS],
    /// Exact per-tenant active bucket counts; also serializes slow-path inserts/evictions/removals.
    /// Strict lock hierarchy: Level 1 (`tenant_counts`) -> Level 2 (at most one `shards[i]`).
    tenant_counts: Mutex<HashMap<String, usize>>,
    fingerprint_count: AtomicUsize,
    total_events: AtomicU64,
    evicted_entries: AtomicU64,
    access_clock: AtomicU64,
    retained_sample_bytes: AtomicUsize,
    /// Sticky hint set when a compacted oversized sample fails global budget
    /// reservation; cleared whenever `release_retained_bytes` frees space (`Fable R2 P1`).
    global_compaction_saturated: AtomicBool,
    last_list_cloned_bytes: AtomicUsize,
    max_total: usize,
    max_per_tenant: usize,
    max_samples_per_fp: usize,
    max_retained_sample_bytes: usize,
    /// Optional post-scrub hook registered by `ParserRegistry` so every GDPR scrub path (both
    /// HTTP `/internal/gdpr/erase` and background `control_plane_sync` jobs) also scrubs resident
    /// per-tenant parser drift sample rings (`P0-09`).
    #[allow(clippy::type_complexity)]
    extra_scrub_hook:
        RwLock<Option<Arc<dyn Fn(&dyn Fn(&str, &mut String) -> bool) -> usize + Send + Sync>>>,
}

impl std::fmt::Debug for UnknownQuarantine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnknownQuarantine")
            .field("fingerprint_count", &self.fingerprint_count.load(Ordering::Relaxed))
            .field("total_events", &self.total_events.load(Ordering::Relaxed))
            .field("retained_sample_bytes", &self.retained_sample_bytes.load(Ordering::Relaxed))
            .field("max_total", &self.max_total)
            .field("max_per_tenant", &self.max_per_tenant)
            .field("max_retained_sample_bytes", &self.max_retained_sample_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for UnknownQuarantine {
    fn default() -> Self {
        Self::from_env()
    }
}

impl UnknownQuarantine {
    /// Register an extra GDPR scrub callback invoked whenever [`Self::scrub_samples`] runs (`P0-09`).
    #[allow(clippy::type_complexity)]
    pub(crate) fn set_extra_scrub_hook(
        &self,
        hook: Arc<dyn Fn(&dyn Fn(&str, &mut String) -> bool) -> usize + Send + Sync>,
    ) {
        if let Ok(mut guard) = self.extra_scrub_hook.write() {
            *guard = Some(hook);
        }
    }

    /// Rewrite buffered raw samples with `scrub(tenant_id, sample)` (true when changed). Wave 6B
    /// (R3-a3-14) + Astra P0-09: a GDPR erasure must not leave the subject in quarantine samples
    /// or resident per-tenant drift sample rings waiting for Forge.
    pub fn scrub_samples(&self, scrub: &dyn Fn(&str, &mut String) -> bool) -> usize {
        let mut n = 0usize;
        for shard in &self.shards {
            let Ok(map) = shard.read() else { continue };
            for slot in map.values() {
                let Ok(mut samples) = slot.samples.lock() else { continue };
                let old_bytes: usize = samples.iter().map(String::len).sum();
                let mut slot_changed = false;
                for sample in samples.iter_mut() {
                    if scrub(&slot.tenant_id, sample) {
                        n += 1;
                        slot_changed = true;
                    }
                }
                if slot_changed {
                    let new_bytes: usize = samples.iter().map(String::len).sum();
                    slot.sample_bytes.store(new_bytes, Ordering::Release);
                    if new_bytes >= old_bytes {
                        self.retained_sample_bytes
                            .fetch_add(new_bytes - old_bytes, Ordering::Relaxed);
                    } else {
                        self.release_retained_bytes(old_bytes - new_bytes);
                    }
                }
            }
        }
        if let Some(hook) = self.extra_scrub_hook.read().ok().and_then(|g| g.clone()) {
            n += hook(scrub);
        }
        n
    }

    /// Construct an [`UnknownQuarantine`] reading `NANO_QUARANTINE_MAX_PER_TENANT` (default `512`),
    /// `NANO_QUARANTINE_MAX_TOTAL` (default `4,096`), and `NANO_QUARANTINE_MAX_SAMPLE_BYTES`
    /// (default 32 MiB or cgroup-scaled) from the process environment.
    pub fn from_env() -> Self {
        Self::from_env_with_lookup(|k| std::env::var(k).ok())
    }

    /// Testable env-driven constructor accepting a custom env lookup closure.
    pub fn from_env_with_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let parse_usize = |key: &str, default: usize| -> usize {
            lookup(key)
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(default)
        };
        let max_total = parse_usize(ENV_QUARANTINE_MAX_TOTAL, DEFAULT_QUARANTINE_MAX_TOTAL);
        let max_per_tenant = parse_usize(
            ENV_QUARANTINE_MAX_PER_TENANT,
            DEFAULT_QUARANTINE_MAX_PER_TENANT,
        );
        let max_sample_bytes = parse_usize(
            ENV_QUARANTINE_MAX_SAMPLE_BYTES,
            cgroup_derived_quarantine_sample_budget(),
        );
        Self::with_quotas_and_byte_budget(
            max_total,
            max_per_tenant,
            MAX_SAMPLES_PER_FINGERPRINT,
            max_sample_bytes,
        )
    }

    /// Backwards-compatible constructor specifying global total cap and max samples per fingerprint.
    pub fn new(max_fingerprints: usize, max_samples_per_fp: usize) -> Self {
        let max_total = max_fingerprints.max(1);
        let max_per_tenant = DEFAULT_QUARANTINE_MAX_PER_TENANT.min(max_total).max(1);
        Self::with_quotas(max_total, max_per_tenant, max_samples_per_fp)
    }

    /// Construct with explicit global total cap, per-tenant cap, and max buffered samples per bucket.
    pub fn with_quotas(
        max_total: usize,
        max_per_tenant: usize,
        max_samples_per_fp: usize,
    ) -> Self {
        Self::with_quotas_and_byte_budget(
            max_total,
            max_per_tenant,
            max_samples_per_fp,
            DEFAULT_QUARANTINE_MAX_SAMPLE_BYTES,
        )
    }

    /// Construct with explicit bucket quotas AND total retained raw-sample byte budget (`P2-05`).
    pub fn with_quotas_and_byte_budget(
        max_total: usize,
        max_per_tenant: usize,
        max_samples_per_fp: usize,
        max_retained_sample_bytes: usize,
    ) -> Self {
        let clamped_total = max_total.max(1);
        let clamped_per_tenant = max_per_tenant.max(1).min(clamped_total);
        Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            tenant_counts: Mutex::new(HashMap::new()),
            fingerprint_count: AtomicUsize::new(0),
            total_events: AtomicU64::new(0),
            evicted_entries: AtomicU64::new(0),
            access_clock: AtomicU64::new(0),
            retained_sample_bytes: AtomicUsize::new(0),
            global_compaction_saturated: AtomicBool::new(false),
            last_list_cloned_bytes: AtomicUsize::new(0),
            max_total: clamped_total,
            max_per_tenant: clamped_per_tenant,
            max_samples_per_fp: max_samples_per_fp.max(1),
            max_retained_sample_bytes,
            extra_scrub_hook: RwLock::new(None),
        }
    }

    pub fn max_total(&self) -> usize {
        self.max_total
    }

    pub fn max_per_tenant(&self) -> usize {
        self.max_per_tenant
    }

    pub fn max_retained_sample_bytes(&self) -> usize {
        self.max_retained_sample_bytes
    }

    pub fn retained_sample_bytes(&self) -> usize {
        self.retained_sample_bytes.load(Ordering::Relaxed)
    }

    pub fn last_list_cloned_bytes(&self) -> usize {
        self.last_list_cloned_bytes.load(Ordering::Relaxed)
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_entries.load(Ordering::Relaxed)
    }

    pub fn tenant_fingerprint_count(&self, tenant_id: &str) -> usize {
        self.tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned")
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
    }

    fn try_reserve_sample_bytes(&self, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let max = self.max_retained_sample_bytes;
        let mut cur = self.retained_sample_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(len).filter(|&n| n <= max) else {
                return false;
            };
            match self.retained_sample_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_retained_bytes(&self, len: usize) {
        if len == 0 {
            return;
        }
        let mut cur = self.retained_sample_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(len);
            match self.retained_sample_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.global_compaction_saturated
                        .store(false, Ordering::SeqCst);
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Lock-free pre-check BEFORE copying or compacting a raw sample (`Fable R2 P1`).
    ///
    /// - For samples `<= MAX_QUARANTINE_SAMPLE_BYTES`, `truncate_sample` preserves `raw.len()`
    ///   exactly, so we check `raw.len() <= remaining` directly with zero allocation.
    /// - For oversized samples (`> MAX_QUARANTINE_SAMPLE_BYTES`), skips JSON compaction once the
    ///   global budget has already failed a compacted reservation (until bytes are released) or
    ///   when remaining headroom is below the minimum useful threshold.
    #[inline]
    fn can_fit_global_sample_hint(&self, raw_len: usize) -> bool {
        const MIN_COMPACT_HEADROOM: usize = 256;
        let retained = self.retained_sample_bytes.load(Ordering::Relaxed);
        let remaining = self.max_retained_sample_bytes.saturating_sub(retained);
        if remaining == 0 {
            return false;
        }
        if raw_len <= MAX_QUARANTINE_SAMPLE_BYTES {
            raw_len <= remaining
        } else {
            !self.global_compaction_saturated.load(Ordering::Acquire)
                && remaining >= MIN_COMPACT_HEADROOM.min(self.max_retained_sample_bytes)
        }
    }

    #[inline]
    fn note_compaction_saturated(&self) {
        self.global_compaction_saturated
            .store(true, Ordering::SeqCst);
        // Fable R3 P3: Dekker re-check after storing `true` so a concurrent
        // `release_retained_bytes` cannot leave the flag stuck `true` with headroom free.
        let remaining = self
            .max_retained_sample_bytes
            .saturating_sub(self.retained_sample_bytes.load(Ordering::SeqCst));
        if remaining >= MAX_QUARANTINE_SAMPLE_BYTES {
            self.global_compaction_saturated
                .store(false, Ordering::Release);
        }
    }

    fn release_slot_bytes(&self, slot: &QuarantineSlot) {
        // Fable R3 P2: synchronize with `touch_existing_slot` under `slot.samples`
        // so an in-flight touch on a concurrently evicted/removed slot can never
        // reserve bytes into an orphaned slot after `sample_bytes` is swapped to 0.
        // We intentionally keep `samples` intact so `remove*` callers can still
        // take `slot.snapshot()` immediately after releasing accounting bytes.
        let released = {
            let _samples = slot.samples.lock().expect("quarantine sample lock poisoned");
            slot.samples_sealed.store(true, Ordering::Release);
            slot.sample_bytes.swap(0, Ordering::AcqRel)
        };
        self.release_retained_bytes(released);
    }

    #[inline]
    fn shard_idx(
        tenant_id: &str,
        source_type_id: u16,
        normalized_source_hint: &str,
        fingerprint: &str,
    ) -> usize {
        let mut h = xxh3_64(fingerprint.as_bytes());
        h ^= xxh3_64(tenant_id.as_bytes()).rotate_left(13);
        if !normalized_source_hint.is_empty() {
            h ^= xxh3_64(normalized_source_hint.as_bytes()).rotate_left(29);
        }
        h ^= (source_type_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h as usize) & (QUARANTINE_SHARDS - 1)
    }

    #[inline]
    fn next_access_seq(&self) -> u64 {
        self.access_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Record an unrecognized raw payload under the default tenant & `source_type_id = 0`.
    pub fn record(&self, raw: &str, ingest_time_ms: i64) -> String {
        self.record_scoped(DEFAULT_TENANT_ID, 0, raw, ingest_time_ms)
    }

    /// Record an unrecognized or VRL-error raw payload scoped by `(tenant_id, source_type_id)`.
    pub fn record_scoped(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        raw: &str,
        ingest_time_ms: i64,
    ) -> String {
        self.record_scoped_with_hint(tenant_id, source_type_id, None, raw, ingest_time_ms)
    }

    /// Record an unrecognized or VRL-error raw payload scoped by `(tenant_id, source_type_id)`
    /// while preserving an optional caller-supplied `source_hint`.
    pub fn record_scoped_with_hint(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
    ) -> String {
        let fp = structural_fingerprint(raw);
        self.record_scoped_with_fingerprint_and_hint(
            tenant_id,
            source_type_id,
            source_hint,
            &fp,
            raw,
            ingest_time_ms,
        );
        fp
    }

    /// Record under default tenant & `source_type_id = 0` with an already-computed fingerprint.
    pub fn record_with_fingerprint(&self, fingerprint: &str, raw: &str, ingest_time_ms: i64) {
        self.record_scoped_with_fingerprint(
            DEFAULT_TENANT_ID,
            0,
            fingerprint,
            raw,
            ingest_time_ms,
        );
    }

    /// Lock-free-counting fast path: acquires only a shared shard read lock when the
    /// `(tenant_id, source_type_id, fingerprint)` bucket already exists, avoiding global
    /// write-lock contention under unknown-source traffic bursts.
    pub fn record_scoped_with_fingerprint(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        fingerprint: &str,
        raw: &str,
        ingest_time_ms: i64,
    ) {
        self.record_scoped_with_fingerprint_and_hint(
            tenant_id,
            source_type_id,
            None,
            fingerprint,
            raw,
            ingest_time_ms,
        );
    }

    /// Same as [`Self::record_scoped_with_fingerprint`] preserving an optional `source_hint`.
    pub fn record_scoped_with_fingerprint_and_hint(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        source_hint: Option<&str>,
        fingerprint: &str,
        raw: &str,
        ingest_time_ms: i64,
    ) {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        let clean_hint = source_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(|h| bound_quarantine_hint(h).into_owned());
        let normalized_hint = clean_hint
            .as_deref()
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_default();
        let shard_idx = Self::shard_idx(tenant_id, source_type_id, &normalized_hint, fingerprint);
        let shard = &self.shards[shard_idx];
        let key = QuarantineKey {
            tenant_id: tenant_id.to_string(),
            source_type_id,
            normalized_source_hint: normalized_hint.clone(),
            fingerprint: fingerprint.to_string(),
        };

        // Fast path: clone `Arc` under shared shard read lock and DROP the shard read
        // guard BEFORE touching/compacting the slot (`Fable R2 P1`).
        let existing_slot = {
            let map = shard.read().expect("quarantine shard lock poisoned");
            map.get(&key).map(Arc::clone)
        };
        if let Some(slot) = existing_slot {
            self.touch_existing_slot(&slot, raw, ingest_time_ms);
            return;
        }

        // Fable P1-4 + R2 P1: pre-truncate/compact OUTSIDE the global `tenant_counts` mutex
        // and ONLY when the global retained sample budget still has headroom so oversized JSON
        // never stalls cross-tenant ingest or burns CPU after the budget is exhausted.
        let prepared_sample = if self.can_fit_global_sample_hint(raw.len()) {
            Some(truncate_sample(raw))
        } else {
            None
        };

        // Slow path: first occurrence of a new `(tenant_id, source_type_id, normalized_hint, fingerprint)`.
        // Acquire Level 1 (`tenant_counts`) BEFORE touching any Level 2 shard lock.
        let mut tenant_counts = self
            .tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned");

        // Re-check under Level 1 lock in case another thread inserted concurrently.
        {
            let map = shard.read().expect("quarantine shard lock poisoned");
            if let Some(slot) = map.get(&key) {
                let slot = Arc::clone(slot);
                drop(map);
                drop(tenant_counts);
                self.touch_existing_slot(&slot, raw, ingest_time_ms);
                return;
            }
        }

        // 1. Enforce per-tenant cap FIRST: a flooding tenant evicts ONLY its own LRU entries!
        while tenant_counts.get(tenant_id).copied().unwrap_or(0) >= self.max_per_tenant {
            if !self.evict_lru_matching(&mut tenant_counts, |t| t == tenant_id) {
                break;
            }
        }

        // 2. Enforce global cap with fair-share eviction: evict LRU from tenant(s) holding
        //    the largest bucket count first (preferring `tenant_id` itself on ties).
        while self.fingerprint_count.load(Ordering::Relaxed) >= self.max_total {
            let Some(max_bucket_count) = tenant_counts.values().copied().max() else {
                break;
            };
            if max_bucket_count == 0 {
                break;
            }
            let incoming_at_max =
                tenant_counts.get(tenant_id).copied().unwrap_or(0) == max_bucket_count;
            let evicted = if incoming_at_max {
                self.evict_lru_matching(&mut tenant_counts, |t| t == tenant_id)
            } else {
                let largest_tenants: std::collections::HashSet<String> = tenant_counts
                    .iter()
                    .filter(|(_, &cnt)| cnt == max_bucket_count)
                    .map(|(t, _)| t.clone())
                    .collect();
                self.evict_lru_matching(&mut tenant_counts, |t| largest_tenants.contains(t))
            };
            if !evicted {
                break;
            }
        }

        let mut samples = Vec::with_capacity(self.max_samples_per_fp.min(8));
        let mut init_sample_count = 0usize;
        let mut init_sample_bytes = 0usize;
        if let Some(truncated) = prepared_sample {
            let sample_len = truncated.len();
            if self.try_reserve_sample_bytes(sample_len) {
                samples.push(truncated);
                init_sample_count = 1;
                init_sample_bytes = sample_len;
            } else if raw.len() > MAX_QUARANTINE_SAMPLE_BYTES {
                self.note_compaction_saturated();
            }
        }
        let init_sealed = init_sample_count >= self.max_samples_per_fp
            || init_sample_bytes >= MAX_QUARANTINE_BYTES_PER_FINGERPRINT;
        let slot = Arc::new(QuarantineSlot {
            tenant_id: key.tenant_id.clone(),
            source_type_id,
            normalized_source_hint: normalized_hint,
            source_hint: clean_hint,
            fingerprint: key.fingerprint.clone(),
            total_count: AtomicU64::new(1),
            first_seen_ms: ingest_time_ms,
            last_seen_ms: AtomicI64::new(ingest_time_ms),
            access_seq: AtomicU64::new(self.next_access_seq()),
            sample_count: AtomicUsize::new(init_sample_count),
            sample_bytes: AtomicUsize::new(init_sample_bytes),
            samples_sealed: AtomicBool::new(init_sealed),
            samples: Mutex::new(samples),
        });
        let mut map = shard.write().expect("quarantine shard lock poisoned");
        if let Some(existing) = map.get(&key) {
            let existing = Arc::clone(existing);
            drop(map);
            drop(tenant_counts);
            self.release_slot_bytes(&slot);
            self.touch_existing_slot(&existing, raw, ingest_time_ms);
            return;
        }
        map.insert(key, slot);
        drop(map);
        self.fingerprint_count.fetch_add(1, Ordering::Relaxed);
        *tenant_counts.entry(tenant_id.to_string()).or_insert(0) += 1;
    }

    fn touch_existing_slot(&self, slot: &QuarantineSlot, raw: &str, ingest_time_ms: i64) {
        slot.total_count.fetch_add(1, Ordering::Relaxed);
        slot.last_seen_ms.fetch_max(ingest_time_ms, Ordering::Relaxed);
        slot.access_seq
            .store(self.next_access_seq(), Ordering::Relaxed);
        // Fable P1-4 + P2-7 + R2 P1: lock-free sticky seal, exact non-oversized length
        // check, per-fingerprint byte cap, and global headroom check BEFORE taking
        // `slot.samples` lock or parsing/compacting JSON!
        if slot.samples_sealed.load(Ordering::Acquire) {
            return;
        }
        let cur_count = slot.sample_count.load(Ordering::Relaxed);
        let cur_bytes = slot.sample_bytes.load(Ordering::Relaxed);
        if cur_count >= self.max_samples_per_fp
            || cur_bytes >= MAX_QUARANTINE_BYTES_PER_FINGERPRINT
        {
            slot.samples_sealed.store(true, Ordering::Release);
            return;
        }
        if raw.len() <= MAX_QUARANTINE_SAMPLE_BYTES
            && cur_count > 0
            && cur_bytes.saturating_add(raw.len()) > MAX_QUARANTINE_BYTES_PER_FINGERPRINT
        {
            slot.samples_sealed.store(true, Ordering::Release);
            return;
        }
        if !self.can_fit_global_sample_hint(raw.len()) {
            return;
        }
        let truncated = truncate_sample(raw);
        let len = truncated.len();
        let mut samples = slot.samples.lock().expect("quarantine sample lock poisoned");
        // Fable R3 P2: re-check under `slot.samples` lock so an orphaned slot sealed by
        // `release_slot_bytes` during eviction/removal can never reserve leaked budget bytes.
        if slot.samples_sealed.load(Ordering::Acquire) {
            return;
        }
        if samples.len() >= self.max_samples_per_fp {
            slot.samples_sealed.store(true, Ordering::Release);
            return;
        }
        let cur_bytes = slot.sample_bytes.load(Ordering::Relaxed);
        if !samples.is_empty()
            && cur_bytes.saturating_add(len) > MAX_QUARANTINE_BYTES_PER_FINGERPRINT
        {
            // Sticky seal: once a fingerprint cannot fit another representative sample
            // within its 512 KiB budget, stop compacting subsequent events for this slot.
            slot.samples_sealed.store(true, Ordering::Release);
            return;
        }
        if self.try_reserve_sample_bytes(len) {
            samples.push(truncated);
            let new_bytes = slot.sample_bytes.fetch_add(len, Ordering::AcqRel) + len;
            let new_count = samples.len();
            slot.sample_count.store(new_count, Ordering::Release);
            if new_count >= self.max_samples_per_fp
                || new_bytes >= MAX_QUARANTINE_BYTES_PER_FINGERPRINT
            {
                slot.samples_sealed.store(true, Ordering::Release);
            }
        } else if raw.len() > MAX_QUARANTINE_SAMPLE_BYTES {
            self.note_compaction_saturated();
        }
    }

    /// Scan all shards one-by-one (holding at most one Level-2 read lock at a time) to locate
    /// the LRU entry whose `tenant_id` satisfies `tenant_pred`, then remove it atomically.
    /// Caller MUST hold Level 1 (`tenant_counts`).
    fn evict_lru_matching<F>(
        &self,
        tenant_counts: &mut HashMap<String, usize>,
        tenant_pred: F,
    ) -> bool
    where
        F: Fn(&str) -> bool,
    {
        let mut best: Option<((i64, u64), usize, QuarantineKey)> = None;
        for (idx, shard) in self.shards.iter().enumerate() {
            let map = shard.read().expect("quarantine shard lock poisoned");
            for (k, slot) in map.iter() {
                if !tenant_pred(&k.tenant_id) {
                    continue;
                }
                let rank = (
                    slot.last_seen_ms.load(Ordering::Relaxed),
                    slot.access_seq.load(Ordering::Relaxed),
                );
                let is_older = match &best {
                    None => true,
                    Some((best_rank, _, _)) => rank < *best_rank,
                };
                if is_older {
                    best = Some((rank, idx, k.clone()));
                }
            }
        }
        let Some((_, victim_shard, victim_key)) = best else {
            return false;
        };
        let mut map = self.shards[victim_shard]
            .write()
            .expect("quarantine shard lock poisoned");
        if let Some(slot) = map.remove(&victim_key) {
            drop(map);
            self.release_slot_bytes(&slot);
            self.fingerprint_count.fetch_sub(1, Ordering::Relaxed);
            self.evicted_entries.fetch_add(1, Ordering::Relaxed);
            decrement_tenant_count(tenant_counts, &victim_key.tenant_id);
            true
        } else {
            false
        }
    }

    /// Look up a quarantine entry for `(DEFAULT_TENANT_ID, 0, fingerprint)`.
    pub fn get(&self, fingerprint: &str) -> Option<QuarantineEntry> {
        self.get_scoped(DEFAULT_TENANT_ID, 0, fingerprint)
    }

    /// Look up an exact `(tenant_id, source_type_id, source_hint, fingerprint)` quarantine entry.
    pub fn get_scoped_with_hint(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        source_hint: Option<&str>,
        fingerprint: &str,
    ) -> Option<QuarantineEntry> {
        let norm_hint = normalize_quarantine_source_hint(source_hint).unwrap_or_default();
        let shard = &self.shards[Self::shard_idx(tenant_id, source_type_id, &norm_hint, fingerprint)];
        let key = QuarantineKey {
            tenant_id: tenant_id.to_string(),
            source_type_id,
            normalized_source_hint: norm_hint,
            fingerprint: fingerprint.to_string(),
        };
        shard
            .read()
            .expect("quarantine shard lock poisoned")
            .get(&key)
            .map(|s| s.snapshot())
    }

    /// Look up a specific `(tenant_id, source_type_id, fingerprint)` quarantine entry (checks
    /// the unhinted slot in O(1) first, then falls back to any hinted slot for the same scope).
    pub fn get_scoped(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        fingerprint: &str,
    ) -> Option<QuarantineEntry> {
        if let Some(found) = self.get_scoped_with_hint(tenant_id, source_type_id, None, fingerprint) {
            return Some(found);
        }
        for shard in &self.shards {
            let map = shard.read().expect("quarantine shard lock poisoned");
            for (k, slot) in map.iter() {
                if k.tenant_id == tenant_id
                    && k.source_type_id == source_type_id
                    && k.fingerprint == fingerprint
                {
                    return Some(slot.snapshot());
                }
            }
        }
        None
    }

    /// List all quarantined entries (admin/unrestricted view).
    pub fn list(&self) -> Vec<QuarantineEntry> {
        self.list_for_rbac(&RbacScope::unrestricted())
    }

    /// List quarantined entry summaries filtered strictly by optional `tenant_id` (sorted by
    /// descending `event_count`, then descending `last_seen_ms`), truncated to `limit`.
    ///
    /// P2-05: Ranks lightweight metadata/counters FIRST, slices to `limit`, and ONLY clones
    /// samples for the winning entries under [`DEFAULT_QUARANTINE_LIST_MAX_CLONED_BYTES`].
    /// Fail-closed: `Some("")` or whitespace-only returns an empty list rather than widening to
    /// all tenants. Ready for direct exposure inside `ForgeStatusResponse` in `server.rs`.
    pub fn list_entries_for_tenant(
        &self,
        tenant_id: Option<&str>,
        limit: usize,
    ) -> Vec<QuarantinedEntrySummary> {
        self.list_entries_for_tenant_with_byte_cap(
            tenant_id,
            limit,
            DEFAULT_QUARANTINE_LIST_MAX_CLONED_BYTES,
        )
    }

    /// Bounded variant of [`Self::list_entries_for_tenant`] enforcing an explicit cap on total
    /// cloned sample bytes across the returned winners (`P2-05`).
    pub fn list_entries_for_tenant_with_byte_cap(
        &self,
        tenant_id: Option<&str>,
        limit: usize,
        max_cloned_bytes: usize,
    ) -> Vec<QuarantinedEntrySummary> {
        let filter_tid = match tenant_id {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    self.last_list_cloned_bytes.store(0, Ordering::Relaxed);
                    return Vec::new();
                }
                Some(trimmed)
            }
            None => None,
        };
        if limit == 0 {
            self.last_list_cloned_bytes.store(0, Ordering::Relaxed);
            return Vec::new();
        }

        // Phase 1: Collect ONLY lightweight metadata & Arc<QuarantineSlot> — zero sample clones!
        let mut candidates: Vec<(u64, i64, Arc<QuarantineSlot>)> = Vec::new();
        for shard in &self.shards {
            let map = shard.read().expect("quarantine shard lock poisoned");
            for slot in map.values() {
                if let Some(tid) = filter_tid {
                    if slot.tenant_id != tid {
                        continue;
                    }
                }
                candidates.push((
                    slot.total_count.load(Ordering::Relaxed),
                    slot.last_seen_ms.load(Ordering::Relaxed),
                    Arc::clone(slot),
                ));
            }
        }
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.tenant_id.cmp(&b.2.tenant_id))
                .then_with(|| a.2.source_type_id.cmp(&b.2.source_type_id))
                .then_with(|| a.2.normalized_source_hint.cmp(&b.2.normalized_source_hint))
                .then_with(|| a.2.fingerprint.cmp(&b.2.fingerprint))
        });
        candidates.truncate(limit);

        // Phase 2: Clone samples ONLY for the `<= limit` winning entries under `max_cloned_bytes`.
        let mut remaining_bytes = max_cloned_bytes;
        let mut cloned_bytes = 0usize;
        let out = candidates
            .into_iter()
            .map(|(_, _, slot)| {
                slot.summary_with_byte_budget(&mut remaining_bytes, &mut cloned_bytes)
            })
            .collect();
        self.last_list_cloned_bytes
            .store(cloned_bytes, Ordering::Relaxed);
        out
    }

    /// Fail-closed RBAC-filtered quarantine listing: ONLY returns entries permitted
    /// by `rbac.allows_tenant(&entry.tenant_id) && rbac.allows(entry.source_type_id)`.
    pub fn list_for_rbac(&self, rbac: &RbacScope) -> Vec<QuarantineEntry> {
        let mut out = Vec::new();
        for shard in &self.shards {
            let map = shard.read().expect("quarantine shard lock poisoned");
            for slot in map.values() {
                if rbac.allows_tenant(&slot.tenant_id) && rbac.allows(slot.source_type_id) {
                    out.push(slot.snapshot());
                }
            }
        }
        out.sort_by(|a, b| {
            b.total_count
                .cmp(&a.total_count)
                .then_with(|| a.tenant_id.cmp(&b.tenant_id))
                .then_with(|| a.source_type_id.cmp(&b.source_type_id))
                .then_with(|| a.source_hint.cmp(&b.source_hint))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        out
    }

    pub fn fingerprint_count(&self) -> usize {
        self.fingerprint_count.load(Ordering::Relaxed)
    }

    pub fn total_quarantined_events(&self) -> u64 {
        self.total_events.load(Ordering::Relaxed)
    }

    /// Remove all buckets matching `fingerprint` across scopes (used when a synthesized
    /// parser is promoted globally via `hot_swap_parser_with_options`).
    pub fn remove(&self, fingerprint: &str) -> Option<QuarantineEntry> {
        let mut tenant_counts = self
            .tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned");
        let mut removed = None;
        for shard in &self.shards {
            let mut map = shard.write().expect("quarantine shard lock poisoned");
            let keys: Vec<QuarantineKey> = map
                .keys()
                .filter(|k| k.fingerprint == fingerprint)
                .cloned()
                .collect();
            for k in keys {
                if let Some(slot) = map.remove(&k) {
                    self.release_slot_bytes(&slot);
                    self.fingerprint_count.fetch_sub(1, Ordering::Relaxed);
                    decrement_tenant_count(&mut tenant_counts, &k.tenant_id);
                    if removed.is_none() {
                        removed = Some(slot.snapshot());
                    }
                }
            }
        }
        removed
    }

    /// Remove buckets matching `fingerprint` strictly for `tenant_id` ONLY (preserving all
    /// other tenants' quarantine buckets!).
    pub fn remove_for_tenant(
        &self,
        tenant_id: &str,
        fingerprint: &str,
    ) -> Option<QuarantineEntry> {
        let mut tenant_counts = self
            .tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned");
        let mut removed = None;
        for shard in &self.shards {
            let mut map = shard.write().expect("quarantine shard lock poisoned");
            let keys: Vec<QuarantineKey> = map
                .keys()
                .filter(|k| k.tenant_id == tenant_id && k.fingerprint == fingerprint)
                .cloned()
                .collect();
            for k in keys {
                if let Some(slot) = map.remove(&k) {
                    self.release_slot_bytes(&slot);
                    self.fingerprint_count.fetch_sub(1, Ordering::Relaxed);
                    decrement_tenant_count(&mut tenant_counts, &k.tenant_id);
                    if removed.is_none() {
                        removed = Some(slot.snapshot());
                    }
                }
            }
        }
        removed
    }

    /// Remove buckets matching `(tenant_id, fingerprint)` ONLY when their normalized source hint
    /// is empty OR matches `match_values` (case-insensitively, ignoring optional `_ocsf` suffix),
    /// preserving distinct hinted feeds that happen to share identical JSON top-level keys (`P1-10`).
    pub fn remove_for_tenant_matching_hints(
        &self,
        tenant_id: &str,
        fingerprint: &str,
        match_values: &[String],
    ) -> Option<QuarantineEntry> {
        self.remove_for_tenant_matching_feed(tenant_id, fingerprint, 0, match_values, true)
    }

    /// Remove buckets matching `(tenant_id, fingerprint)` strictly for the specified feed identity
    /// `(source_type_id, match_values)` (`P1-10`).
    ///
    /// - Buckets carrying a non-empty `normalized_source_hint` are removed ONLY when their hint
    ///   matches `match_values` (case-insensitively, ignoring optional `_ocsf` suffix).
    /// - Buckets with an empty `normalized_source_hint` (hint-free) are removed ONLY when
    ///   `evict_unhinted == true` AND `(k.source_type_id == 0 || source_type_id == 0 || k.source_type_id == source_type_id)`.
    ///   When two or more active parsers share `(tenant_id, fingerprint)`, callers pass
    ///   `evict_unhinted = false` so ambiguous hint-free buckets are preserved!
    pub fn remove_for_tenant_matching_feed(
        &self,
        tenant_id: &str,
        fingerprint: &str,
        source_type_id: u16,
        match_values: &[String],
        evict_unhinted: bool,
    ) -> Option<QuarantineEntry> {
        let allowed_hints: std::collections::HashSet<String> = match_values
            .iter()
            .flat_map(|mv| {
                let lc = mv.trim().to_ascii_lowercase();
                let stripped = lc.strip_suffix("_ocsf").unwrap_or(&lc).to_string();
                [lc, stripped]
            })
            .filter(|s| !s.is_empty())
            .collect();
        if allowed_hints.is_empty() && source_type_id == 0 && evict_unhinted {
            return self.remove_for_tenant(tenant_id, fingerprint);
        }
        let mut tenant_counts = self
            .tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned");
        let mut removed = None;
        for shard in &self.shards {
            let mut map = shard.write().expect("quarantine shard lock poisoned");
            let keys: Vec<QuarantineKey> = map
                .keys()
                .filter(|k| {
                    if k.tenant_id != tenant_id || k.fingerprint != fingerprint {
                        return false;
                    }
                    if k.normalized_source_hint.is_empty() {
                        evict_unhinted
                            && (k.source_type_id == 0
                                || source_type_id == 0
                                || k.source_type_id == source_type_id)
                    } else {
                        allowed_hints.contains(&k.normalized_source_hint)
                    }
                })
                .cloned()
                .collect();
            for k in keys {
                if let Some(slot) = map.remove(&k) {
                    self.release_slot_bytes(&slot);
                    self.fingerprint_count.fetch_sub(1, Ordering::Relaxed);
                    decrement_tenant_count(&mut tenant_counts, &k.tenant_id);
                    if removed.is_none() {
                        removed = Some(slot.snapshot());
                    }
                }
            }
        }
        removed
    }

    /// Remove one exact `(tenant_id, source_type_id, fingerprint)` bucket (removes unhinted
    /// bucket if present, else any matching `(tenant_id, source_type_id, fingerprint)` bucket).
    pub fn remove_scoped(
        &self,
        tenant_id: &str,
        source_type_id: u16,
        fingerprint: &str,
    ) -> Option<QuarantineEntry> {
        let mut tenant_counts = self
            .tenant_counts
            .lock()
            .expect("quarantine tenant_counts lock poisoned");
        let mut removed = None;
        for shard in &self.shards {
            let mut map = shard.write().expect("quarantine shard lock poisoned");
            let keys: Vec<QuarantineKey> = map
                .keys()
                .filter(|k| {
                    k.tenant_id == tenant_id
                        && k.source_type_id == source_type_id
                        && k.fingerprint == fingerprint
                })
                .cloned()
                .collect();
            for k in keys {
                if let Some(slot) = map.remove(&k) {
                    self.release_slot_bytes(&slot);
                    self.fingerprint_count.fetch_sub(1, Ordering::Relaxed);
                    decrement_tenant_count(&mut tenant_counts, &k.tenant_id);
                    if removed.is_none() {
                        removed = Some(slot.snapshot());
                    }
                }
            }
        }
        removed
    }
}

fn decrement_tenant_count(tenant_counts: &mut HashMap<String, usize>, tenant_id: &str) {
    if let Some(cnt) = tenant_counts.get_mut(tenant_id) {
        if *cnt <= 1 {
            tenant_counts.remove(tenant_id);
        } else {
            *cnt -= 1;
        }
    }
}

/// Upper bound on raw input size we are willing to parse with `serde_json` for structural
/// compaction before falling back to UTF-8-safe raw slicing (512 KiB, `Fable P1-4`).
const MAX_JSON_COMPACT_PARSE_BYTES: usize = 512 * 1024;

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Type-preserving JSON compaction (`Fable P2-5`):
/// - Truncates oversized strings without altering their JSON type.
/// - Caps array length (and at `max_depth` empties arrays rather than turning them into strings).
/// - Caps object key count on wide objects (and at `max_depth` collapses to `{"_nano_truncated": true}`),
///   preserving JSON object types so VRL synthesis & golden tests never infer wrong field types.
/// Returns `true` when any truncation/pruning occurred.
fn compact_json_value(
    value: &mut serde_json::Value,
    max_str_bytes: usize,
    max_array_items: usize,
    max_obj_keys: usize,
    depth: usize,
    max_depth: usize,
) -> bool {
    if depth >= max_depth {
        match value {
            serde_json::Value::Object(map) => {
                if !map.is_empty() {
                    let mut marker = serde_json::Map::with_capacity(1);
                    marker.insert("_nano_truncated".to_string(), serde_json::Value::Bool(true));
                    *map = marker;
                    return true;
                }
                return false;
            }
            serde_json::Value::Array(items) => {
                if !items.is_empty() {
                    items.clear();
                    return true;
                }
                return false;
            }
            _ => {}
        }
    }
    let mut modified = false;
    match value {
        serde_json::Value::String(s) => {
            if s.len() > max_str_bytes {
                *s = truncate_utf8_prefix(s, max_str_bytes);
                modified = true;
            }
        }
        serde_json::Value::Array(items) => {
            if items.len() > max_array_items {
                items.truncate(max_array_items);
                modified = true;
            }
            for item in items.iter_mut() {
                if compact_json_value(
                    item,
                    max_str_bytes,
                    max_array_items,
                    max_obj_keys,
                    depth + 1,
                    max_depth,
                ) {
                    modified = true;
                }
            }
        }
        serde_json::Value::Object(map) => {
            let mut dropped_keys = false;
            if map.len() > max_obj_keys {
                let keep_keys: Vec<String> = map
                    .keys()
                    .filter(|k| k.as_str() != "_nano_truncated")
                    .take(max_obj_keys)
                    .cloned()
                    .collect();
                let mut trimmed = serde_json::Map::with_capacity(keep_keys.len() + 1);
                for k in keep_keys {
                    if let Some(v) = map.remove(&k) {
                        trimmed.insert(k, v);
                    }
                }
                *map = trimmed;
                dropped_keys = true;
                modified = true;
            }
            for (k, v) in map.iter_mut() {
                if k == "_nano_truncated" {
                    continue;
                }
                if compact_json_value(
                    v,
                    max_str_bytes,
                    max_array_items,
                    max_obj_keys,
                    depth + 1,
                    max_depth,
                ) {
                    modified = true;
                }
            }
            if dropped_keys {
                map.insert("_nano_truncated".to_string(), serde_json::Value::Bool(true));
            }
        }
        _ => {}
    }
    modified
}

fn compact_oversized_json_sample(raw: &str, max_bytes: usize) -> Option<String> {
    if raw.len() > MAX_JSON_COMPACT_PARSE_BYTES {
        return None;
    }
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let mut parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let mut any_truncated = false;
    for &(max_str, max_arr, max_keys, max_depth) in &[
        (256usize, 4usize, 128usize, 10usize),
        (64usize, 2usize, 48usize, 7usize),
        (32usize, 1usize, 20usize, 4usize),
        (16usize, 1usize, 10usize, 3usize),
    ] {
        if compact_json_value(&mut parsed, max_str, max_arr, max_keys, 0, max_depth) {
            any_truncated = true;
        }
        if any_truncated {
            if let Some(obj) = parsed.as_object_mut() {
                obj.insert("_nano_truncated".to_string(), serde_json::Value::Bool(true));
            }
        }
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            if serialized.len() <= max_bytes {
                return Some(serialized);
            }
        }
    }
    None
}

pub(crate) fn truncate_sample(raw: &str) -> String {
    if raw.len() <= MAX_QUARANTINE_SAMPLE_BYTES {
        return raw.to_string();
    }
    if let Some(compacted) = compact_oversized_json_sample(raw, MAX_QUARANTINE_SAMPLE_BYTES) {
        return compacted;
    }
    truncate_utf8_prefix(raw, MAX_QUARANTINE_SAMPLE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-6178: one scan per line gives what the separate envelope checks gave.
    #[test]
    fn unwrap_transport_equals_the_separate_checks() {
        let docker = |inner: &str| {
            serde_json::json!({"log": inner, "stream": "stdout", "time": "2026-12-24T10:00:00Z"}).to_string()
        };
        let mut lines: Vec<String> = [
            "", "  ", "{}", "{", "}", "[]", "plain text", "{\"message\":5}", "{\"message\":\"m\"} x",
            r#" {"message":"m"} "#, r#"{"message":""}"#, r#"{"message":"m","k":1}"#, r#"{"message":"\ud800"}"#,
            r#"{"message":"{\"message\":\"twice\"}"}"#,
            r#"{"@timestamp":"2026-12-24T10:00:00Z","host":"h","message":"beat"}"#,
            r#"{"_raw":"cribl","_time":1766570400,"host":"h"}"#,
            r#"{"class_uid":1007,"message":"m"}"#,
            r#"{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"GetObject"}"#,
            "2026-12-24T10:00:00Z stdout F from cri",
            "2026-12-24T10:00:00Z stdout F {\"message\":\"in cri\"}",
            "<34>Oct 11 22:14:15 host su: failed",
            "<Event xmlns='x'><System/></Event>",
            "CEF:0|V|P|1|100|name|5|src=10.0.0.1",
        ]
        .map(String::from)
        .into();
        for inner in lines.clone() {
            lines.push(docker(&inner));
            lines.push(docker(&docker(&inner)));
        }
        for line in &lines {
            let separate = unwrap_shipper_envelope(line)
                .map(|u| (u.inner, u.envelope_time_ms))
                .or_else(|| unwrap_single_message_envelope(line).map(|inner| (inner, None)));
            let once = unwrap_transport(line);
            assert_eq!(once, separate, "{line}");
            if once.is_none() {
                assert_eq!(classify_raw_inner(line), classify_raw(line), "{line}");
                assert_eq!(structural_fingerprint_inner(line), structural_fingerprint(line), "{line}");
            }
        }
    }

    /// R2 #60 follow-up: the RFC3164 header check sliced `&trimmed[..3]` and panicked when byte
    /// 3 fell inside a multi-byte char (invalid UTF-8 lines decode to U+FFFD).
    #[test]
    fn r2_60_event_header_check_multibyte_never_panics() {
        assert!(!starts_with_new_event_header("a\u{FFFD}bc 29 16:32:25 host x"));
        assert!(!starts_with_new_event_header("J\u{e9}n 29 16:32:25 host x"));
        assert!(starts_with_new_event_header("Nov 29 16:32:25 host x"));
    }

    #[test]
    fn tenant_flood_evicts_only_noisy_tenant_lru_and_never_evicts_other_tenants() {
        let q = UnknownQuarantine::with_quotas(64, 4, 8);

        // Tenant B inserts 3 distinct unknown feeds at early timestamps.
        for i in 0..3 {
            q.record_scoped_with_fingerprint_and_hint(
                "tenant-b",
                0,
                Some("tenant_b_source"),
                &format!("fp-b-{i}"),
                &format!(r#"{{"tenant_b_k{i}":1}}"#),
                1_000 + i as i64,
            );
        }
        assert_eq!(q.tenant_fingerprint_count("tenant-b"), 3);

        // Tenant A floods 25 distinct fingerprints (> max_per_tenant = 4)!
        for i in 0..25 {
            q.record_scoped_with_fingerprint(
                "tenant-a",
                0,
                &format!("fp-a-{i:02}"),
                &format!(r#"{{"flood_k{i}":1}}"#),
                2_000 + i as i64,
            );
        }

        // Tenant A is capped strictly at 4 (retaining its 4 MRU entries: 21, 22, 23, 24).
        assert_eq!(q.tenant_fingerprint_count("tenant-a"), 4);
        assert!(q.get_scoped("tenant-a", 0, "fp-a-00").is_none());
        assert!(q.get_scoped("tenant-a", 0, "fp-a-20").is_none());
        for i in 21..25 {
            assert!(
                q.get_scoped("tenant-a", 0, &format!("fp-a-{i:02}")).is_some(),
                "MRU entry fp-a-{i:02} should survive"
            );
        }

        // Tenant B's 3 entries are 100% untouched despite older timestamps!
        assert_eq!(q.tenant_fingerprint_count("tenant-b"), 3);
        for i in 0..3 {
            let entry = q
                .get_scoped("tenant-b", 0, &format!("fp-b-{i}"))
                .expect("Tenant B entry must NEVER be evicted by Tenant A flood");
            assert_eq!(entry.source_hint.as_deref(), Some("tenant_b_source"));
        }
        assert_eq!(q.fingerprint_count(), 7);
    }

    #[test]
    fn global_cap_fair_share_evicts_largest_tenant_lru_first() {
        // Global cap = 6, per-tenant cap = 6.
        let q = UnknownQuarantine::with_quotas(6, 6, 4);

        // Tenant A takes 4 slots (t=100..103), Tenant B takes 2 slots (t=50..51, OLDER than A!).
        for i in 0..2 {
            q.record_scoped_with_fingerprint(
                "tenant-b",
                0,
                &format!("fp-b-{i}"),
                &format!(r#"{{"b":{i}}}"#),
                50 + i as i64,
            );
        }
        for i in 0..4 {
            q.record_scoped_with_fingerprint(
                "tenant-a",
                0,
                &format!("fp-a-{i}"),
                &format!(r#"{{"a":{i}}}"#),
                100 + i as i64,
            );
        }
        assert_eq!(q.fingerprint_count(), 6);

        // Tenant A inserts 2 more: global cap hit, A is largest (4 > 2) -> evicts A's own LRU, NEVER B!
        for i in 4..6 {
            q.record_scoped_with_fingerprint(
                "tenant-a",
                0,
                &format!("fp-a-{i}"),
                &format!(r#"{{"a":{i}}}"#),
                200 + i as i64,
            );
        }
        assert_eq!(q.tenant_fingerprint_count("tenant-b"), 2);
        assert_eq!(q.tenant_fingerprint_count("tenant-a"), 4);
        assert!(q.get_scoped("tenant-b", 0, "fp-b-0").is_some());
        assert!(q.get_scoped("tenant-b", 0, "fp-b-1").is_some());
        assert!(q.get_scoped("tenant-a", 0, "fp-a-0").is_none());
        assert!(q.get_scoped("tenant-a", 0, "fp-a-1").is_none());

        // Tenant C arrives: largest tenant is A (4 > 2) -> fair-share evicts A's LRU!
        q.record_scoped_with_fingerprint("tenant-c", 0, "fp-c-0", r#"{"c":0}"#, 300);
        assert_eq!(q.fingerprint_count(), 6);
        assert_eq!(q.tenant_fingerprint_count("tenant-a"), 3);
        assert_eq!(q.tenant_fingerprint_count("tenant-b"), 2);
        assert_eq!(q.tenant_fingerprint_count("tenant-c"), 1);
    }

    #[test]
    fn list_entries_for_tenant_strictly_filters_and_sorts() {
        let q = UnknownQuarantine::with_quotas(64, 16, 4);
        q.record_scoped_with_fingerprint_and_hint("t1", 0, Some("src_low"), "fp-1", "a", 100);
        for ts in 200..205 {
            q.record_scoped_with_fingerprint_and_hint("t1", 0, Some("src_high"), "fp-2", "b", ts);
        }
        q.record_scoped_with_fingerprint_and_hint("t2", 0, Some("other"), "fp-3", "c", 300);

        let t1_all = q.list_entries_for_tenant(Some("t1"), 10);
        assert_eq!(t1_all.len(), 2);
        assert!(t1_all.iter().all(|e| e.tenant_id == "t1"));
        assert_eq!(t1_all[0].fingerprint, "fp-2");
        assert_eq!(t1_all[0].event_count, 5);
        assert_eq!(t1_all[0].source_hint.as_deref(), Some("src_high"));
        assert_eq!(t1_all[0].first_seen_ms, 200);
        assert_eq!(t1_all[0].last_seen_ms, 204);
        assert_eq!(t1_all[0].sample_lines.len(), 4); // capped at max_samples_per_fp = 4
        assert_eq!(t1_all[1].fingerprint, "fp-1");

        let t1_lim = q.list_entries_for_tenant(Some("t1"), 1);
        assert_eq!(t1_lim.len(), 1);
        assert_eq!(t1_lim[0].fingerprint, "fp-2");

        let t2_only = q.list_entries_for_tenant(Some("t2"), 10);
        assert_eq!(t2_only.len(), 1);
        assert_eq!(t2_only[0].fingerprint, "fp-3");

        // Fail-closed: empty/whitespace explicit tenant filter must NEVER widen to all tenants!
        assert!(q.list_entries_for_tenant(Some(""), 10).is_empty());
        assert!(q.list_entries_for_tenant(Some("   "), 10).is_empty());

        let all = q.list_entries_for_tenant(None, 10);
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn from_env_with_lookup_parses_caps_and_defaults() {
        let def = UnknownQuarantine::from_env_with_lookup(|_| None);
        assert_eq!(def.max_per_tenant(), DEFAULT_QUARANTINE_MAX_PER_TENANT);
        assert_eq!(def.max_total(), DEFAULT_QUARANTINE_MAX_TOTAL);

        let custom = UnknownQuarantine::from_env_with_lookup(|k| match k {
            ENV_QUARANTINE_MAX_PER_TENANT => Some("128".to_string()),
            ENV_QUARANTINE_MAX_TOTAL => Some("1024".to_string()),
            _ => None,
        });
        assert_eq!(custom.max_per_tenant(), 128);
        assert_eq!(custom.max_total(), 1024);
    }

    #[test]
    fn astra_p1_10_identical_json_keys_distinct_hints_stay_separate_quarantine_slots() {
        let q = UnknownQuarantine::with_quotas(64, 32, 8);
        let sample_a = r#"{"ts":"2026-12-01T00:00:00Z","msg":"alpha event","lvl":"info"}"#;
        let sample_b = r#"{"ts":"2026-12-01T00:00:01Z","msg":"beta event","lvl":"warn"}"#;
        let fp_a = structural_fingerprint(sample_a);
        let fp_b = structural_fingerprint(sample_b);
        assert_eq!(fp_a, fp_b, "both feeds intentionally share identical top-level JSON keys");

        // 5 events for `feed_a` and 5 events for `feed_b` -> neither crosses a 10-event threshold!
        for i in 0..5 {
            q.record_scoped_with_fingerprint_and_hint(
                "tenant-1",
                0,
                Some("feed_a"),
                &fp_a,
                &format!(r#"{{"ts":"2026-12-01T00:00:0{i}Z","msg":"alpha-{i}","lvl":"info"}}"#),
                1_000 + i as i64,
            );
            q.record_scoped_with_fingerprint_and_hint(
                "tenant-1",
                0,
                Some("feed_b"),
                &fp_b,
                &format!(r#"{{"ts":"2026-12-01T00:00:1{i}Z","msg":"beta-{i}","lvl":"warn"}}"#),
                2_000 + i as i64,
            );
        }

        let entries = q.list_entries_for_tenant(Some("tenant-1"), 10);
        assert_eq!(
            entries.len(),
            2,
            "distinct source hints with identical JSON keyset must stay 2 separate quarantine slots"
        );
        for e in &entries {
            assert_eq!(e.event_count, 5, "feeds must NEVER pool counts: {e:?}");
        }
        assert!(entries.iter().any(|e| e.source_hint.as_deref() == Some("feed_a")));
        assert!(entries.iter().any(|e| e.source_hint.as_deref() == Some("feed_b")));

        // Promoting `feed_a` clears ONLY `feed_a`'s quarantine slot, leaving `feed_b` untouched!
        let removed = q.remove_for_tenant_matching_hints("tenant-1", &fp_a, &["feed_a".to_string()]);
        assert!(removed.is_some());
        let remaining = q.list_entries_for_tenant(Some("tenant-1"), 10);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].source_hint.as_deref(), Some("feed_b"));
        assert_eq!(remaining[0].event_count, 5);
    }

    #[test]
    fn astra_p2_05_list_ranks_before_cloning_and_enforces_retained_sample_byte_budget() {
        // 128 KiB total retained sample budget across up to 256 shapes.
        let budget = 128 * 1024;
        let q = UnknownQuarantine::with_quotas_and_byte_budget(256, 256, 8, budget);

        // Insert 120 distinct shapes with ~8 KiB samples each (>960 KiB attempted >> 128 KiB cap).
        // Make shapes 115..120 the highest event_count winners.
        let payload_pad = "x".repeat(8 * 1024);
        for shape in 0..120usize {
            let events = if shape >= 115 { 50 + shape } else { 1 + (shape % 5) };
            for ev in 0..events {
                q.record_scoped_with_fingerprint_and_hint(
                    "tenant-big",
                    0,
                    Some(&format!("src_{shape}")),
                    &format!("fp-{shape:03}"),
                    &format!(r#"{{"shape":{shape},"ev":{ev},"pad":"{payload_pad}"}}"#),
                    10_000 + (shape as i64) * 100 + ev as i64,
                );
            }
        }

        // Global retained sample bytes must NEVER exceed configured budget!
        assert!(
            q.retained_sample_bytes() <= budget,
            "retained_sample_bytes {} exceeded budget {}",
            q.retained_sample_bytes(),
            budget
        );
        assert!(q.retained_sample_bytes() > 0);

        // Listing top 5 with a strict 24 KiB clone cap ranks metadata first and clones ONLY winners!
        let list_cap = 24 * 1024;
        let winners = q.list_entries_for_tenant_with_byte_cap(Some("tenant-big"), 5, list_cap);
        assert_eq!(winners.len(), 5);
        assert_eq!(winners[0].fingerprint, "fp-119");
        assert_eq!(winners[1].fingerprint, "fp-118");
        assert_eq!(winners[2].fingerprint, "fp-117");
        assert_eq!(winners[3].fingerprint, "fp-116");
        assert_eq!(winners[4].fingerprint, "fp-115");
        assert!(
            q.last_list_cloned_bytes() <= list_cap,
            "list cloned {} bytes, exceeding byte cap {}",
            q.last_list_cloned_bytes(),
            list_cap
        );
    }

    #[test]
    fn astra_r3_p0_09_text_structural_fingerprint_never_embeds_raw_free_text_words() {
        let fp_alice = structural_fingerprint("alice@example.com login success from 10.1.2.3");
        let fp_bob = structural_fingerprint("bob@example.com login success from 10.9.8.7");
        assert!(
            fp_alice.starts_with("text:"),
            "plain text should use text: prefix, got {fp_alice}"
        );
        for forbidden in ["alice", "bob", "example.com", "login", "success", "10.1.2.3"] {
            assert!(
                !fp_alice.to_ascii_lowercase().contains(forbidden),
                "P0-09: structural fingerprint `{fp_alice}` leaked raw word `{forbidden}`"
            );
            assert!(
                !fp_bob.to_ascii_lowercase().contains(forbidden),
                "P0-09: structural fingerprint `{fp_bob}` leaked raw word `{forbidden}`"
            );
        }
        assert_eq!(
            fp_alice, fp_bob,
            "same plain-text structure with volatile email/IP tokens must cluster identically without leaking subject PII"
        );

        let fp_alpha = structural_fingerprint("alpha bravo charlie");
        let fp_delta = structural_fingerprint("delta echo foxtrot");
        assert_ne!(
            fp_alpha, fp_delta,
            "distinct plain-text keyword formats must retain distinct opaque hashes to prevent unhinted parser collisions"
        );
        for forbidden in ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"] {
            assert!(!fp_alpha.to_ascii_lowercase().contains(forbidden));
            assert!(!fp_delta.to_ascii_lowercase().contains(forbidden));
        }

        let fp_pii =
            structural_fingerprint("2026-12-12 10.1.2.3 alice@example.com /var/secret/token failed");
        for forbidden in ["alice", "example.com", "10.1.2.3", "secret", "token", "failed"] {
            assert!(
                !fp_pii.to_ascii_lowercase().contains(forbidden),
                "P0-09: structural fingerprint `{fp_pii}` leaked raw PII token `{forbidden}`"
            );
        }
        assert!(
            fp_pii.contains("<num>_<ip>_<email>_<path>"),
            "expected structural type-class preview, got `{fp_pii}`"
        );
    }

    #[test]
    fn nan_6185_quarantine_preserves_35kib_github_webhook_json_intact() {
        // Real GitHub workflow_run webhooks are ~20-35 KiB JSON; previously sliced mid-string at 16 KiB.
        let mut jobs = Vec::new();
        for i in 0..80 {
            jobs.push(serde_json::json!({
                "id": 1000 + i,
                "name": format!("build-and-test-step-{i}"),
                "status": "completed",
                "conclusion": "success",
                "releases_url": format!("https://api.github.com/repos/nanos-sh/nano/releases/{{/id}}?step={i}"),
                "html_url": format!("https://github.com/nanos-sh/nano/actions/runs/999/job/{i}")
            }));
        }
        let payload = serde_json::json!({
            "action": "completed",
            "workflow_run": {
                "id": 999888777u64,
                "name": "CI",
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "jobs": jobs
            }
        })
        .to_string();
        assert!(payload.len() > 16 * 1024 && payload.len() < MAX_QUARANTINE_SAMPLE_BYTES);

        let kept = truncate_sample(&payload);
        assert_eq!(kept, payload, "35 KiB JSON webhook must remain completely intact");
        assert!(serde_json::from_str::<serde_json::Value>(&kept).is_ok());
    }

    #[test]
    fn nan_6185_oversized_json_sample_compacts_structurally_into_valid_json() {
        let huge_body = "x".repeat(4000);
        let items: Vec<serde_json::Value> = (0..40)
            .map(|i| {
                serde_json::json!({
                    "index": i,
                    "log_excerpt": huge_body,
                    "releases_url": "https://api.github.com/repos/org/repo/releases{/id}"
                })
            })
            .collect();
        let raw = serde_json::json!({
            "action": "completed",
            "repository": { "full_name": "nanos-sh/nano" },
            "entries": items
        })
        .to_string();
        assert!(raw.len() > MAX_QUARANTINE_SAMPLE_BYTES);

        let compacted = truncate_sample(&raw);
        assert!(
            compacted.len() <= MAX_QUARANTINE_SAMPLE_BYTES,
            "compacted sample {} exceeds {} bytes",
            compacted.len(),
            MAX_QUARANTINE_SAMPLE_BYTES
        );
        let reparsed: serde_json::Value = serde_json::from_str(&compacted)
            .expect("structurally compacted oversized JSON must remain valid JSON");
        assert_eq!(reparsed["action"], "completed");
        assert_eq!(reparsed["repository"]["full_name"], "nanos-sh/nano");
        assert_eq!(reparsed["_nano_truncated"], true);
        assert!(reparsed["entries"].as_array().is_some_and(|a| a.len() <= 4));
    }

    #[test]
    fn nan_6185_type_preserving_compaction_keeps_deep_and_wide_objects_typed() {
        // Deeply nested object + wide object (400 keys) must preserve object/array types
        // and stamp `_nano_truncated: true` instead of turning objects into strings.
        let mut deep = serde_json::json!({ "leaf": "v".repeat(2000), "arr": [1, 2, 3, 4, 5] });
        for i in 0..14 {
            deep = serde_json::json!({ format!("level_{i}"): deep });
        }
        let mut wide = serde_json::Map::new();
        wide.insert("deep".to_string(), deep);
        for i in 0..700 {
            wide.insert(format!("field_{i:04}"), serde_json::Value::String("a".repeat(200)));
        }
        let raw = serde_json::Value::Object(wide).to_string();
        assert!(raw.len() > MAX_QUARANTINE_SAMPLE_BYTES);

        let compacted = truncate_sample(&raw);
        assert!(compacted.len() <= MAX_QUARANTINE_SAMPLE_BYTES);
        let parsed: serde_json::Value =
            serde_json::from_str(&compacted).expect("wide+deep JSON must stay valid JSON");
        assert_eq!(parsed["_nano_truncated"], true);
        // Walk down to the pruned depth: every level must still be an Object (never a String!).
        let mut cur = &parsed["deep"];
        assert!(cur.is_object());
        for i in (4..14).rev() {
            if let Some(next) = cur.get(format!("level_{i}")) {
                assert!(next.is_object(), "nested level_{i} must remain an object");
                cur = next;
            }
        }
    }

    #[test]
    fn nan_6185_per_fingerprint_byte_cap_stays_below_1mib_forge_limit() {
        let q = UnknownQuarantine::with_quotas(64, 32, MAX_SAMPLES_PER_FINGERPRINT);
        let pad = "a".repeat(48 * 1024);
        let sample = serde_json::json!({
            "event": "github_workflow_run",
            "payload": pad
        })
        .to_string();
        assert!(sample.len() > 48 * 1024 && sample.len() < MAX_QUARANTINE_SAMPLE_BYTES);

        for i in 0..25 {
            q.record_scoped_with_hint("default", 0, Some("github"), &sample, 1000 + i);
        }
        let entries = q.list_entries_for_tenant(Some("default"), 10);
        assert_eq!(entries.len(), 1);
        let total_bytes: usize = entries[0].sample_lines.iter().map(String::len).sum();
        assert!(
            total_bytes <= MAX_QUARANTINE_BYTES_PER_FINGERPRINT,
            "per-fingerprint bytes {total_bytes} exceeded cap {MAX_QUARANTINE_BYTES_PER_FINGERPRINT}"
        );
        assert!(
            total_bytes < 1024 * 1024,
            "per-fingerprint bytes must remain strictly under 1 MiB Forge total limit"
        );
        assert!(entries[0].sample_lines.len() >= 8);
        // Fable R2 P1: once per-fingerprint byte cap rejects a sample, the slot becomes
        // sticky-sealed so subsequent events skip compaction/allocation completely.
        let shard_idx = UnknownQuarantine::shard_idx(
            "default",
            0,
            "github",
            &entries[0].fingerprint,
        );
        let sealed = q.shards[shard_idx]
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .samples_sealed
            .load(Ordering::Acquire);
        assert!(sealed, "slot must sticky-seal once per-fingerprint byte cap is reached");
    }

    #[test]
    fn nan_6185_oversized_non_json_sample_truncates_safely_on_utf8_boundary() {
        let raw = format!("prefix {}", "é".repeat(70_000));
        assert!(raw.len() > MAX_QUARANTINE_SAMPLE_BYTES);
        let cut = truncate_sample(&raw);
        assert!(cut.len() <= MAX_QUARANTINE_SAMPLE_BYTES);
        assert!(cut.starts_with("prefix "));
    }

    #[test]
    fn nan_6185_orphaned_slot_after_release_never_leaks_retained_sample_bytes() {
        let q = UnknownQuarantine::with_quotas(16, 16, 10);
        let sample = r#"{"event":"orphan_race","payload":"hello_world"}"#;
        let fp = q.record_scoped_with_hint("default", 0, Some("orphan_src"), sample, 1_000);
        let shard_idx = UnknownQuarantine::shard_idx("default", 0, "orphan_src", &fp);

        // Simulate a fast-path reader that cloned `Arc<QuarantineSlot>` before eviction/removal.
        let orphaned_slot = {
            let map = q.shards[shard_idx].read().unwrap();
            Arc::clone(map.values().next().unwrap())
        };
        assert!(q.retained_sample_bytes() > 0);

        // Removing the entry releases its bytes AND seals the slot under `slot.samples`.
        let removed = q.remove_for_tenant("default", &fp).expect("entry removed");
        assert_eq!(removed.samples.len(), 1, "removed snapshot must preserve buffered samples");
        assert_eq!(q.retained_sample_bytes(), 0);

        // An in-flight `touch_existing_slot` completing on the orphaned Arc must NOT
        // reserve bytes into the global retained sample budget.
        q.touch_existing_slot(&orphaned_slot, sample, 2_000);
        assert_eq!(
            q.retained_sample_bytes(),
            0,
            "touching an orphaned slot after release_slot_bytes must never leak retained_sample_bytes"
        );
    }

    #[test]
    fn nan_6205_85kib_github_workflow_run_webhook_stays_intact_under_128kib_cap() {
        assert_eq!(MAX_QUARANTINE_SAMPLE_BYTES, 128 * 1024);
        assert_eq!(MAX_QUARANTINE_BYTES_PER_FINGERPRINT, 512 * 1024);
        let jobs: Vec<serde_json::Value> = (0..175)
            .map(|i| {
                serde_json::json!({
                    "id": 100_000 + i,
                    "name": format!("build-and-verify-matrix-shard-{i:03}"),
                    "status": "completed",
                    "conclusion": "success",
                    "runner_name": format!("gh-runner-linux-x64-{:02}", i % 16),
                    "html_url": format!("https://github.com/nanos-sh/nano/actions/runs/999888777/job/{i}"),
                    "steps": [
                        { "name": "Checkout repository", "status": "completed", "conclusion": "success", "number": 1 },
                        { "name": "Run cargo test --workspace", "status": "completed", "conclusion": "success", "number": 2 },
                        { "name": "Publish coverage artifact", "status": "completed", "conclusion": "success", "number": 3 }
                    ]
                })
            })
            .collect();
        let payload = serde_json::json!({
            "action": "completed",
            "repository": {
                "full_name": "nanos-sh/nano",
                "visibility": "private",
                "default_branch": "main"
            },
            "sender": { "login": "octocat", "id": 1 },
            "workflow_run": {
                "id": 999_888_777u64,
                "name": "CI Release Pipeline",
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "jobs": jobs
            }
        })
        .to_string();
        assert!(
            payload.len() >= 75 * 1024 && payload.len() <= 105 * 1024,
            "expected realistic ~85 KiB GitHub workflow_run payload, got {} bytes",
            payload.len()
        );

        let kept = truncate_sample(&payload);
        assert_eq!(
            kept, payload,
            "~85 KiB GitHub workflow_run webhook must remain 100% intact under 128 KiB cap"
        );
    }

    #[test]
    fn nan_6207_compute_shape_key_collapses_gcp_projects_and_handles_vendor_discriminators() {
        // 1. 50 different GCP projects with identical `compute.googleapis.com%2Fnat_flows`
        //    MUST collapse to the exact same shape_hash & label!
        let (base_hash, base_label) = compute_shape_key(
            r#"{"insertId":"1","logName":"projects/proj-01/logs/compute.googleapis.com%2Fnat_flows","resource":{"type":"nat_gateway"},"jsonPayload":{"bytes_sent":100}}"#,
        );
        assert_eq!(base_label, "logName=compute.googleapis.com%2Fnat_flows");
        for i in 2..=50 {
            let raw = format!(
                r#"{{"insertId":"{i}","logName":"projects/enterprise-prod-project-{i:02}/logs/compute.googleapis.com%2Fnat_flows","resource":{{"type":"nat_gateway"}},"jsonPayload":{{"bytes_sent":{i}}}}}"#
            );
            let (h, lbl) = compute_shape_key(&raw);
            assert_eq!(h, base_hash, "project {i} must collapse to same GCP shape key");
            assert_eq!(lbl, base_label);
        }

        // Escaped `\/logs\/` variant collapses identically.
        let (escaped_h, _) = compute_shape_key(
            r#"{"insertId":"99","logName":"organizations\/999\/logs\/compute.googleapis.com%2Fnat_flows","resource":{"type":"nat_gateway"},"jsonPayload":{"bytes_sent":5}}"#,
        );
        assert_eq!(escaped_h, base_hash);

        // GCP cloudaudit events across distinct methodNames & projects still collapse into 1 log family shape.
        let (aud1, aud_lbl) = compute_shape_key(
            r#"{"insertId":"a1","logName":"projects/proj-01/logs/cloudaudit.googleapis.com%2Factivity","resource":{"type":"gce_instance"},"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"v1.compute.instances.insert"}}"#,
        );
        let (aud2, _) = compute_shape_key(
            r#"{"insertId":"a2","logName":"projects/proj-09/logs/cloudaudit.googleapis.com%2Factivity","resource":{"type":"service_account"},"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"google.iam.admin.v1.SetIamPolicy"}}"#,
        );
        assert_eq!(aud1, aud2);
        assert_eq!(aud_lbl, "logName=cloudaudit.googleapis.com%2Factivity");
        assert_ne!(aud1, base_hash);

        // 2. Standalone protoPayload / resource JSON without logName shallow-scans @type, methodName, resource.type.
        let (p1, pl1) = compute_shape_key(
            r#"{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"storage.buckets.update"},"resource":{"type":"gcs_bucket"}}"#,
        );
        let (p2, _) = compute_shape_key(
            r#"{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"storage.buckets.delete"},"resource":{"type":"gcs_bucket"}}"#,
        );
        assert_ne!(p1, p2);
        assert_eq!(pl1, "protoPayload.methodName=storage.buckets.update");

        // 3. Key-order invariance + CloudTrail `eventSource` + `eventName` pairing.
        let (ct1, ctl1) = compute_shape_key(
            r#"{"eventSource":"iam.amazonaws.com","eventName":"CreateUser","awsRegion":"us-east-1"}"#,
        );
        let (ct2, ctl2) = compute_shape_key(
            r#"{"awsRegion":"eu-west-1","eventName":"CreateUser","eventSource":"iam.amazonaws.com"}"#,
        );
        let (ct3, _) = compute_shape_key(
            r#"{"awsRegion":"us-east-1","eventName":"CreateUser","eventSource":"sts.amazonaws.com"}"#,
        );
        assert_eq!(ct1, ct2);
        assert_eq!(ctl1, "iam:CreateUser");
        assert_eq!(ctl2, "iam:CreateUser");
        assert_ne!(ct1, ct3);

        // 4. CrowdStrike `event_simpleName` + >64 keys capped deterministically.
        let mut wide = String::from(r#"{"event_simpleName":"ProcessRollup2""#);
        for k in 0..80 {
            wide.push_str(&format!(r#","k_{k:03}":"v""#));
        }
        wide.push('}');
        let (wh1, wlbl) = compute_shape_key(&wide);
        assert_eq!(wlbl, "event_simpleName=ProcessRollup2");
        assert_ne!(wh1, 0);
    }

    #[test]
    fn nan_6207_compute_shape_key_non_json_fallbacks_and_edge_cases_never_panic() {
        // CEF
        let (cef1, cef_lbl1) = compute_shape_key(
            "CEF:0|Palo Alto Networks|PAN-OS|10.1|THREAT|Threat Event|7|src=10.0.0.1 dst=1.2.3.4",
        );
        let (cef2, cef_lbl2) = compute_shape_key(
            "CEF:0|Palo Alto Networks|PAN-OS|10.1|THREAT|Threat Event|7|src=192.168.1.9 dst=8.8.8.8",
        );
        assert_eq!(cef1, cef2);
        assert_eq!(cef_lbl1, "cef:Palo Alto Networks:THREAT");
        assert_eq!(cef_lbl2, cef_lbl1);

        // LEEF
        let (_leef_h, leef_lbl) = compute_shape_key(
            "LEEF:2.0|IBM|QRadar|7.5|LoginFailed|\tsrc=10.1.1.1\tusrName=alice",
        );
        assert_eq!(leef_lbl, "leef:IBM:LoginFailed");

        // Syslog (same template with different users/IPs/ports collapses; distinct template splits)
        let (sys1, sys_lbl1) = compute_shape_key(
            "<38>Dec 26 12:00:01 web01 sshd[12345]: Failed password for alice from 10.0.0.5 port 51234 ssh2",
        );
        let (sys2, sys_lbl2) = compute_shape_key(
            "<38>Dec 26 12:00:09 web02 sshd[99999]: Failed password for bob from 10.0.0.9 port 44444 ssh2",
        );
        let (sys3, _) = compute_shape_key(
            "<38>Dec 26 12:00:10 web01 sshd[12346]: Accepted publickey for alice from 10.0.0.5 port 51235 ssh2",
        );
        assert_eq!(sys1, sys2);
        assert_ne!(sys1, sys3);
        assert_eq!(sys_lbl1, "syslog:sshd");
        assert_eq!(sys_lbl2, "syslog:sshd");

        // KV (order-invariant for same discriminator; distinct discriminator splits shapes!)
        let (kv1, kv_lbl) = compute_shape_key("action=allow proto=tcp src_ip=10.0.0.1 dst_port=443");
        let (kv2, _) = compute_shape_key("dst_port=80 src_ip=192.168.1.5 proto=udp action=allow");
        let (kv3, _) = compute_shape_key("dst_port=80 src_ip=192.168.1.5 proto=udp action=deny");
        assert_eq!(kv1, kv2);
        assert_ne!(kv1, kv3);
        assert!(kv_lbl.starts_with("kv:"), "got {kv_lbl}");

        // XML EventID
        let (_xml_h, xml_lbl) = compute_shape_key(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID></System></Event>"#,
        );
        assert_eq!(xml_lbl, "xml:Event:4625");

        // Adversarial / empty / malformed / multi-byte UTF-8 / huge inputs: bounded <= 96 bytes, zero panics.
        let long_utf8_disc = format!(r#"{{"eventType":"{}"}}"#, "🔥".repeat(80));
        let huge_malformed = format!("{{not json {}", "é".repeat(50_000));
        for input in [
            "",
            "   \n\t  ",
            "{",
            "{\"a\":",
            "\x00\x01\x02\x03",
            long_utf8_disc.as_str(),
            huge_malformed.as_str(),
        ] {
            let (_h, lbl) = compute_shape_key(input);
            assert!(
                lbl.len() <= MAX_SHAPE_LABEL_BYTES,
                "label exceeded {} bytes: len={} lbl={lbl:?}",
                MAX_SHAPE_LABEL_BYTES,
                lbl.len()
            );
            assert!(!lbl.is_empty());
        }
    }

    #[test]
    fn nan_6235_coalesce_multiline_borrows_ndjson_and_envelope_prescreen_skips_nested_message() {
        // 1. Single-line NDJSON events borrow zero-copy slices (`Cow::Borrowed`).
        let ndjson = "{\"a\":1}\n{\"b\":2,\"responseStatus\":{\"message\":\"ok\"}}\n";
        let events = coalesce_multiline_text_events(ndjson);
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], Cow::Borrowed(_)));
        assert!(matches!(events[1], Cow::Borrowed(_)));

        // 2. Multiline Java stack trace coalesces into `Cow::Owned` while standalone lines stay borrowed.
        let mixed = "2026-08-18T12:00:00Z ERROR boom\n\tat com.example.App.main(App.java:10)\n2026-08-18T12:00:01Z INFO ok\n";
        let coalesced = coalesce_multiline_text_events(mixed);
        assert_eq!(coalesced.len(), 2);
        assert!(matches!(coalesced[0], Cow::Owned(_)));
        assert!(coalesced[0].contains("App.java:10"));
        assert!(matches!(coalesced[1], Cow::Borrowed(_)));

        // 3. `inspect_json_line_envelope_flags` skips full DOM parse when `"message"` is nested
        //    (e.g. Kubernetes audit) or accompanied by non-envelope top-level keys (`nano_operational`).
        let k8s_audit = r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1","responseStatus":{"code":200,"message":"ok"}}"#;
        let k8s_flags = inspect_json_line_envelope_flags(k8s_audit);
        assert!(!k8s_flags.may_be_batch);
        assert!(!k8s_flags.may_be_transport_envelope);
        assert!(!k8s_flags.may_have_idempotency_key);
        assert!(!k8s_flags.needs_dom_parse(false));

        let app_log = r#"{"level":"info","target":"api","message":"started"}"#;
        let app_flags = inspect_json_line_envelope_flags(app_log);
        assert!(!app_flags.may_be_transport_envelope);
        assert!(!app_flags.needs_dom_parse(false));

        // 4. Genuine transport envelope, batch envelope, and idempotency_key ARE flagged accurately.
        let transport = r#"{"message":"<38>sshd: hi","source_type":"syslog","timestamp":1750000000000}"#;
        let tr_flags = inspect_json_line_envelope_flags(transport);
        assert!(tr_flags.may_be_transport_envelope);
        assert!(tr_flags.needs_dom_parse(false));

        let batch_env = r#"{"records":[{"operationName":"SignIn"}]}"#;
        let batch_flags = inspect_json_line_envelope_flags(batch_env);
        assert!(batch_flags.may_be_batch);
        assert!(batch_flags.needs_dom_parse(true));

        let nested_idem = r#"{"class_uid":6003,"unmapped":{"idempotency_key":"req-123"}}"#;
        let idem_flags = inspect_json_line_envelope_flags(nested_idem);
        assert!(idem_flags.may_have_idempotency_key);
        assert!(idem_flags.needs_dom_parse(false));

        // 5. P2-1: Escaped top-level key (`\u006dessage`) conservatively triggers DOM fallback.
        let escaped_env = r#"{"\u006dessage":"<38>sshd: hi","source_type":"syslog"}"#;
        let esc_flags = inspect_json_line_envelope_flags(escaped_env);
        assert!(esc_flags.may_be_batch);
        assert!(esc_flags.may_be_transport_envelope);
        assert!(esc_flags.may_have_idempotency_key);
        assert!(esc_flags.needs_dom_parse(false));
    }

    /// f009: hostile input for the old code: every exception line searched the whole merged event.
    #[test]
    fn f009_coalescing_one_long_event_is_linear() {
        // The marker stands at the far end of the first line, so searching the event again for
        // each of the 60,000 lines reads 1.9 TB; searching each byte once reads 33 MB.
        let text = format!(
            "{} Traceback (most recent call last):\n{}",
            "x".repeat(32 << 20),
            "ValueError: b\n".repeat(60_000)
        );
        let started = std::time::Instant::now();
        let events = coalesce_multiline_text_events(&text);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn f009_traceback_marker_is_still_found_wherever_it_was_added() {
        let tb = "Traceback (most recent call last):";
        for (text, want) in [
            (format!("{tb}\n  File \"a.py\", line 1\n    x()\nValueError: bad"), 1),
            (format!("job failed\n{tb}\n  File \"a.py\", line 1\nValueError: bad"), 1),
            // The marker of an earlier event does not count for the next one.
            (format!("{tb}\n  File \"a.py\", line 1\n\nnext event\nValueError: bad"), 3),
        ] {
            let events = coalesce_multiline_text_events(&text);
            assert_eq!(events.len(), want, "{text}\n{events:?}");
        }
    }

    #[test]
    fn f167_fingerprints_and_hints_are_bounded_and_stay_distinct() {
        let big = "k".repeat(200_000);
        for raw in [
            format!(r#"{{"{big}1":1,"{big}2":2}}"#),
            format!("CEF:0|{big}|prod|1|x|y|5|a=b"),
            format!("LEEF:1.0|{big}|prod|1|x|a=b"),
            format!("<{big}><a/></{big}>"),
        ] {
            let fp = structural_fingerprint(&raw);
            assert!(fp.len() <= MAX_STRUCTURAL_FINGERPRINT_BYTES, "{}", fp.len());
        }
        let a = structural_fingerprint(&format!(r#"{{"{big}1":1}}"#));
        let b = structural_fingerprint(&format!(r#"{{"{big}2":1}}"#));
        assert_ne!(a, b);

        let q = UnknownQuarantine::default();
        let (h1, h2) = (format!("{big}é1"), format!("{big}é2"));
        for h in [&h1, &h2] {
            q.record_scoped_with_hint("t", 0, Some(h), r#"{"a":1}"#, 1);
        }
        let entries = q.list();
        assert_eq!(entries.len(), 2, "two long hints stay two feeds");
        for e in &entries {
            assert!(e.source_hint.as_ref().unwrap().len() <= MAX_QUARANTINE_SOURCE_HINT_BYTES);
        }
        // Lookups with the original hint still find the bucket.
        assert!(entries.iter().any(|e| normalize_quarantine_source_hint(Some(&h1))
            == normalize_quarantine_source_hint(e.source_hint.as_deref())));
    }
}
