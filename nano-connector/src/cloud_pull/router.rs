// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloud pull event routing, payload splitting (Azure Event Hubs & S3), and
//! strict-durability Splunk HEC batch emission to `nanostore`.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io::{BufRead as _, BufReader, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use nanosiem_core::source_configs::types::RoutingRule;
use regex::{Regex, RegexBuilder};
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use url::Url;

use crate::cloud_pull::sanitize_reqwest_error;
use crate::service::feed::Secret;

/// Maximum number of records one Azure Event Hubs batch message explodes into
/// before appending a truncation marker (matches
/// `nanosiem_core::source_configs::azure_event_hubs::AZURE_RECORDS_CAP`).
pub const AZURE_RECORDS_CAP: usize = 10_000;

/// Default maximum decompressed payload size for S3 / FDR objects (`256 MiB`)
/// to defend against zip-bomb / decompression-bomb payloads.
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum number of lines emitted per streaming S3/FDR chunk.
pub const DEFAULT_STREAM_CHUNK_LINES: usize = 500;

/// Default maximum payload bytes accumulated per streaming S3/FDR chunk (`2 MiB`).
pub const DEFAULT_STREAM_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Maximum compiled regex NFA/DFA size (`1 MiB`) for user-defined routing rules.
const ROUTING_REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Default maximum events packed into one HEC HTTP POST batch.
pub const DEFAULT_HEC_MAX_BATCH_EVENTS: usize = 500;

/// Default maximum wire bytes packed into one HEC HTTP POST batch (`2 MiB`).
pub const DEFAULT_HEC_MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

/// Hard ceiling for a single oversized HEC line (`32 MiB`, matching ingress cap).
const HARD_SINGLE_EVENT_MAX_BYTES: usize = 32 * 1024 * 1024;

const HEC_EVENT_PATH: &str = "/services/collector/event";

/// Metadata top-level field namespaces that must NEVER fall back to parsing the
/// untrusted JSON message body (prevents spoofing transport attributes/headers).
const TRANSPORT_ONLY_ROOTS: &[&str] = &[
    "attributes",
    "headers",
    "properties",
    "bucket",
    "key",
    "object",
    "fdr",
    "topic",
    "subscription",
    "event_hub_name",
    "source_type",
    "host",
];

/// A single event extracted from a cloud pull source prior to / after routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulledEvent {
    pub message: String,
    pub source_type: Option<String>,
    pub tenant_id: Option<String>,
    pub host: Option<String>,
    pub fields: Map<String, Value>,
}

impl PulledEvent {
    /// Construct a `PulledEvent` carrying only a raw `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source_type: None,
            tenant_id: None,
            host: None,
            fields: Map::new(),
        }
    }
}

/// Errors encountered while compiling routing rules.
#[derive(Debug, thiserror::Error)]
pub enum RouterError {
    #[error("unsupported routing match_type `{0}`")]
    UnsupportedMatchType(String),
    #[error("invalid regex in routing rule `{rule_id}`: {reason}")]
    InvalidRegex { rule_id: String, reason: String },
}

#[derive(Debug)]
enum CompiledMatcher {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(Regex),
}

impl CompiledMatcher {
    fn is_match(&self, candidate: &str) -> bool {
        match self {
            Self::Exact(v) => candidate == v,
            Self::Prefix(v) => candidate.starts_with(v.as_str()),
            Self::Suffix(v) => candidate.ends_with(v.as_str()),
            Self::Contains(v) => candidate.contains(v.as_str()),
            Self::Regex(re) => re.is_match(candidate),
        }
    }
}

#[derive(Debug)]
struct CompiledRule {
    match_field: String,
    matcher: CompiledMatcher,
    target_source_type: String,
}

/// Priority-ordered routing engine compiled from `RoutingRule`s + fallback
/// `default_source_type`. Mirrors Vector's generated pull-source routing VRL.
#[derive(Debug)]
pub struct CloudPullRouter {
    rules: Vec<CompiledRule>,
    default_source_type: String,
}

impl CloudPullRouter {
    /// Compile routing rules (sorted by `priority ASC`) with an optional
    /// fallback `default_source_type`.
    ///
    /// Precedence for unmatched events matches `source_configs/service.rs`:
    /// 1. Explicit `match_type == "default"` rule (lowest `priority` first)
    /// 2. Legacy coalesced `match_field == "source_type"` non-default rule (pull sources)
    /// 3. `default_source_type` (trimmed, non-empty)
    /// 4. `"unknown"`
    pub fn compile(
        routing_rules: &[RoutingRule],
        default_source_type: Option<String>,
    ) -> Result<Self, RouterError> {
        let mut sorted: Vec<&RoutingRule> = routing_rules.iter().collect();
        sorted.sort_by_key(|r| r.priority);

        let mut rules = Vec::new();
        let mut explicit_default: Option<String> = None;
        let mut coalesced_default: Option<String> = None;

        for rule in sorted {
            let match_type = rule.match_type.trim().to_ascii_lowercase();
            if matches!(match_type.as_str(), "default" | "fallback") {
                if explicit_default.is_none() && !rule.target_source_type.trim().is_empty() {
                    explicit_default = Some(rule.target_source_type.trim().to_string());
                }
                continue;
            }

            let field = rule.match_field.trim().trim_start_matches('.').to_string();
            if field == "source_type" && coalesced_default.is_none() {
                if !rule.target_source_type.trim().is_empty() {
                    coalesced_default = Some(rule.target_source_type.trim().to_string());
                }
            }

            let raw_val = rule.match_value.as_deref().unwrap_or("");
            let matcher = match match_type.as_str() {
                "exact" => CompiledMatcher::Exact(raw_val.to_string()),
                "prefix" | "starts_with" => CompiledMatcher::Prefix(raw_val.to_string()),
                "suffix" | "ends_with" => CompiledMatcher::Suffix(raw_val.to_string()),
                "contains" => CompiledMatcher::Contains(raw_val.to_string()),
                "regex" => {
                    let pattern = if raw_val.is_empty() { ".*" } else { raw_val };
                    let re = RegexBuilder::new(pattern)
                        .size_limit(ROUTING_REGEX_SIZE_LIMIT)
                        .dfa_size_limit(ROUTING_REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|e| RouterError::InvalidRegex {
                            rule_id: rule.id.to_string(),
                            reason: e.to_string(),
                        })?;
                    CompiledMatcher::Regex(re)
                }
                other => return Err(RouterError::UnsupportedMatchType(other.to_string())),
            };

            rules.push(CompiledRule {
                match_field: field,
                matcher,
                target_source_type: rule.target_source_type.trim().to_string(),
            });
        }

        let fallback = explicit_default
            .or(coalesced_default)
            .or_else(|| {
                default_source_type
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "unknown".to_string());

        Ok(Self {
            rules,
            default_source_type: fallback,
        })
    }

    /// Construct a router with no rules that stamps `default_source_type`
    /// (or `"unknown"` if `None`).
    pub fn with_default(default_source_type: Option<String>) -> Self {
        Self {
            rules: Vec::new(),
            default_source_type: default_source_type
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string()),
        }
    }

    /// The fallback `source_type` used when no routing rule matches.
    pub fn default_source_type(&self) -> &str {
        &self.default_source_type
    }

    /// Resolve the target `source_type` for `event` without mutating it.
    pub fn resolve(&self, event: &PulledEvent) -> String {
        // Lazily parse `event.message` as JSON at most once per event.
        let mut parsed_message: Option<Option<Value>> = None;

        for rule in &self.rules {
            if let Some(val) = extract_field(event, &rule.match_field, &mut parsed_message) {
                if rule.matcher.is_match(val.as_ref()) {
                    return rule.target_source_type.clone();
                }
            }
        }

        self.default_source_type.clone()
    }

    /// Resolve and stamp `event.source_type`, returning the resolved value.
    pub fn route(&self, event: &mut PulledEvent) -> String {
        let target = self.resolve(event);
        event.source_type = Some(target.clone());
        target
    }

    /// Route every event in a slice in place.
    pub fn route_all(&self, events: &mut [PulledEvent]) {
        for event in events {
            self.route(event);
        }
    }
}

/// Extract a string candidate for `match_field` from `event`.
///
/// Supports:
/// - `"message"` -> raw `event.message` string
/// - `"message.<dot.path>"` -> nested JSON field inside `event.message`
/// - Nested dot-paths in `event.fields` (e.g. `attributes.source_type`,
///   `properties.source_type`, `fdr.file`, `bucket`, `key`, `object`,
///   `event_hub_name`, `topic`, `subscription`) — supports both nested JSON
///   objects (`{"fdr": {"file": "..."}}`) and flat dotted keys (`"fdr.file"`).
/// - For non-transport fields absent from `event.fields`, falls back to
///   traversing the parsed JSON object of `event.message`.
fn extract_field<'a>(
    event: &'a PulledEvent,
    match_field: &str,
    parsed_message: &mut Option<Option<Value>>,
) -> Option<Cow<'a, str>> {
    let path = match_field.trim().trim_start_matches('.');
    if path.is_empty() {
        return None;
    }

    if path == "message" {
        return Some(Cow::Borrowed(event.message.as_str()));
    }

    if let Some(sub_path) = path.strip_prefix("message.") {
        let json = parsed_message.get_or_insert_with(|| {
            let trimmed = event.message.trim();
            if trimmed.starts_with('{') {
                serde_json::from_str::<Value>(trimmed).ok()
            } else {
                None
            }
        });
        return json
            .as_ref()
            .and_then(|v| lookup_dot_path_value(v, sub_path))
            .and_then(json_value_to_string)
            .map(Cow::Owned);
    }

    // Check `event.fields` (nested lookup first, then flat dotted key lookup).
    if let Some(val) = lookup_dot_path_map(&event.fields, path) {
        return json_value_to_string(val).map(Cow::Owned);
    }

    // Alias `key` <-> `object` for AWS S3 parity between Vector's `object` and `key`.
    if path == "key" {
        if let Some(val) = event.fields.get("object") {
            return json_value_to_string(val).map(Cow::Owned);
        }
    } else if path == "object" {
        if let Some(val) = event.fields.get("key") {
            return json_value_to_string(val).map(Cow::Owned);
        }
    }

    if path == "host" {
        return event.host.as_deref().map(Cow::Borrowed);
    }
    if path == "source_type" {
        return event.source_type.as_deref().map(Cow::Borrowed);
    }

    // Do not fall back to the untrusted JSON body for transport metadata namespaces.
    let root = path.split('.').next().unwrap_or(path);
    if TRANSPORT_ONLY_ROOTS.contains(&root) {
        return None;
    }

    let json = parsed_message.get_or_insert_with(|| {
        let trimmed = event.message.trim();
        if trimmed.starts_with('{') {
            serde_json::from_str::<Value>(trimmed).ok()
        } else {
            None
        }
    });
    json.as_ref()
        .and_then(|v| lookup_dot_path_value(v, path))
        .and_then(json_value_to_string)
        .map(Cow::Owned)
}

fn lookup_dot_path_map<'a>(map: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    // 1. Direct flat key match (e.g. `"fdr.file"` inserted flat).
    if let Some(v) = map.get(path) {
        return Some(v);
    }
    // 2. Nested object traversal.
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut cur = map.get(first)?;
    for part in parts {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

fn lookup_dot_path_value<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let obj = root.as_object()?;
    lookup_dot_path_map(obj, path)
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// Structured truncation marker so serialized JSON preserves exact field order.
#[derive(Serialize)]
struct AzureTruncationMarker {
    nano_pull_error: &'static str,
    records_total: usize,
    records_kept: usize,
}

/// Split an Azure Event Hubs message (`{"records": [...]}` or bare JSON array)
/// into one event string per record, matching `AZURE_RECORDS_SPLIT_VRL` in
/// `nanosiem-parsers/src/source_configs/azure_event_hubs.rs`.
///
/// Semantics:
/// - `{"records": [...]}` or bare `[...]`: 1 string per record, capped at
///   [`AZURE_RECORDS_CAP`] (`10_000`). If the batch exceeded the cap, appends
///   one truncation marker:
///   `{"nano_pull_error":"azure_records_truncated","records_total":N,"records_kept":10000}`.
/// - Empty array (`{"records": []}` or `[]`): returns 0 events.
/// - Single JSON object (without array `records`), scalar, or non-JSON string:
///   passes through untouched as 1 event (never dropped).
pub fn split_azure_records_batch(raw: &str) -> Vec<String> {
    let Some(ExpandedRecords { mut events, total }) =
        expand_json_records(raw, "records", true, AZURE_RECORDS_CAP)
    else {
        return vec![raw.to_string()];
    };

    if total > AZURE_RECORDS_CAP {
        let marker = AzureTruncationMarker {
            nano_pull_error: "azure_records_truncated",
            records_total: total,
            records_kept: AZURE_RECORDS_CAP,
        };
        if let Ok(encoded) = serde_json::to_string(&marker) {
            events.push(encoded);
        }
    }

    events
}

/// Records of a JSON batch envelope, one event string each.
pub(crate) struct ExpandedRecords {
    pub events: Vec<String>,
    /// Records in the batch, including those past `keep`.
    pub total: usize,
}

/// Records up to this size are normalized through [`Value`]. That can take 16
/// times the text's size in memory, so larger ones keep their original text.
const NORMALIZE_RECORD_MAX_BYTES: usize = 1024 * 1024;

/// Split `{"<key>": [...]}` (or a bare `[...]` when `allow_bare_array`) into one
/// event per record, keeping the first `keep`.
///
/// Works on the text one record at a time. Building the whole batch as a
/// [`Value`] costs up to 16 times the payload, which is itself up to 256 MiB.
///
/// `None` when `raw` is not such an envelope or not valid JSON.
pub(crate) fn expand_json_records(
    raw: &str,
    key: &str,
    allow_bare_array: bool,
    keep: usize,
) -> Option<ExpandedRecords> {
    let is_array = |json: &str| json.trim_start().starts_with('[');
    let records: &str = if is_array(raw) {
        if !allow_bare_array {
            return None;
        }
        raw
    } else {
        let mut de = serde_json::Deserializer::from_str(raw);
        let field = serde::Deserializer::deserialize_map(&mut de, LastField { key }).ok()?;
        de.end().ok()?;
        field.map(RawValue::get).filter(|json| is_array(json))?
    };

    let mut de = serde_json::Deserializer::from_str(records);
    let expanded = serde::Deserializer::deserialize_seq(&mut de, RecordStrings { keep }).ok()?;
    de.end().ok()?;
    Some(expanded)
}

/// Finds one field of an object without building the others. As with a parsed
/// [`Value`], the last duplicate wins.
struct LastField<'k> {
    key: &'k str,
}

impl<'de> Visitor<'de> for LastField<'_> {
    type Value = Option<&'de RawValue>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<String>()? {
            if key == self.key {
                found = Some(map.next_value::<&RawValue>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }
}

struct RecordStrings {
    keep: usize,
}

impl<'de> Visitor<'de> for RecordStrings {
    type Value = ExpandedRecords;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array of records")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut events = Vec::new();
        let mut total = 0usize;
        while events.len() < self.keep {
            let Some(record) = seq.next_element::<&RawValue>()? else {
                return Ok(ExpandedRecords { events, total });
            };
            total += 1;
            events.push(record_event_text(record.get()).map_err(serde::de::Error::custom)?);
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {
            total += 1;
        }
        Ok(ExpandedRecords { events, total })
    }
}

/// A string record becomes its own text; anything else becomes compact JSON.
fn record_event_text(json: &str) -> Result<String, serde_json::Error> {
    if json.starts_with('"') {
        serde_json::from_str(json)
    } else if json.len() <= NORMALIZE_RECORD_MAX_BYTES {
        serde_json::to_string(&serde_json::from_str::<Value>(json)?)
    } else {
        Ok(json.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionKind {
    Plain,
    Gzip,
    Zstd,
}

fn detect_compression(bytes: &[u8], key: &str, compression: Option<&str>) -> Result<CompressionKind, String> {
    if let Some(explicit) = compression.map(str::trim).filter(|s| !s.is_empty()) {
        return match explicit.to_ascii_lowercase().as_str() {
            "none" | "plain" | "uncompressed" => Ok(CompressionKind::Plain),
            "gzip" | "gz" => Ok(CompressionKind::Gzip),
            "zstd" | "zst" => Ok(CompressionKind::Zstd),
            "auto" => detect_auto_compression(bytes, key),
            other => Err(format!("unsupported compression mode `{other}`")),
        };
    }
    detect_auto_compression(bytes, key)
}

fn detect_auto_compression(bytes: &[u8], key: &str) -> Result<CompressionKind, String> {
    // Magic bytes take priority over file extension.
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        return Ok(CompressionKind::Gzip);
    }
    if bytes.len() >= 4 && bytes[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok(CompressionKind::Zstd);
    }
    let lower = key.to_ascii_lowercase();
    if lower.ends_with(".gz") || lower.ends_with(".gzip") {
        return Ok(CompressionKind::Gzip);
    }
    if lower.ends_with(".zst") || lower.ends_with(".zstd") {
        return Ok(CompressionKind::Zstd);
    }
    Ok(CompressionKind::Plain)
}

/// Bounded reader that enforces `max_bytes` incrementally during streaming
/// decompression (stopping immediately on zip-bombs without materializing
/// unbounded buffers in RAM).
struct BoundedDecompressReader<R> {
    inner: R,
    kind_label: &'static str,
    bytes_read: usize,
    max_bytes: usize,
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.bytes_read > self.max_bytes {
            return Err(std::io::Error::other(format!(
                "decompressed {} payload exceeds cap ({} bytes)",
                self.kind_label, self.max_bytes
            )));
        }
        let remaining_plus_one = self.max_bytes.saturating_sub(self.bytes_read).saturating_add(1);
        let to_read = buf.len().min(remaining_plus_one);
        let n = self.inner.read(&mut buf[..to_read])?;
        self.bytes_read = self.bytes_read.saturating_add(n);
        if self.bytes_read > self.max_bytes {
            return Err(std::io::Error::other(format!(
                "decompressed {} payload exceeds cap ({} bytes)",
                self.kind_label, self.max_bytes
            )));
        }
        Ok(n)
    }
}

enum StreamState<'a> {
    Done,
    /// Pre-buffered records/lines (used only for single-object `{"Records": [...]}`
    /// CloudTrail envelopes or multi-line JSON envelope fallback).
    Queued(VecDeque<String>),
    /// A multi-line JSON document that turned out not to be an envelope. Its
    /// lines are cut on demand: one `String` per short line would take many times
    /// the document's size.
    Buffered { text: String, pos: usize },
    /// Pure streaming line-by-line mode (O(chunk) RAM, never buffers the full file).
    Lines {
        reader: BufReader<BoundedDecompressReader<Box<dyn Read + Send + 'a>>>,
        pending: VecDeque<String>,
        buf: Vec<u8>,
        eof: bool,
    },
}

/// Streaming bounded-memory S3/FDR object chunk reader.
///
/// Decompresses gzip, zstd, or plain objects incrementally while enforcing
/// `max_decompressed_bytes`, yielding chunks of at most `max_lines` / `max_bytes`
/// so large NDJSON/FDR objects never materialize the full decompressed file or
/// `Vec<PulledEvent>` in RAM. Still transparently splits AWS CloudTrail / S3 /
/// GuardDuty single-object `{"Records": [...]}` envelopes (bounded by
/// `max_decompressed_bytes`).
pub struct S3LineChunkReader<'a> {
    state: StreamState<'a>,
}

/// Open a streaming bounded-memory [`S3LineChunkReader`] over `bytes`.
pub fn open_s3_line_chunk_reader<'a>(
    bytes: &'a [u8],
    key: &str,
    compression: Option<&str>,
    max_decompressed_bytes: usize,
) -> Result<S3LineChunkReader<'a>, String> {
    if bytes.is_empty() {
        return Ok(S3LineChunkReader {
            state: StreamState::Done,
        });
    }
    let kind = detect_compression(bytes, key, compression)?;
    let (boxed_reader, kind_label): (Box<dyn Read + Send + 'a>, &'static str) = match kind {
        CompressionKind::Plain => {
            if bytes.len() > max_decompressed_bytes {
                return Err(format!(
                    "object payload size ({} bytes) exceeds cap ({max_decompressed_bytes} bytes)",
                    bytes.len()
                ));
            }
            (Box::new(bytes), "plain")
        }
        CompressionKind::Gzip => (Box::new(MultiGzDecoder::new(bytes)), "gzip"),
        CompressionKind::Zstd => {
            let dec = zstd::stream::read::Decoder::new(bytes)
                .map_err(|e| format!("zstd decoder init failed: {e}"))?;
            (Box::new(dec), "zstd")
        }
    };

    let bounded = BoundedDecompressReader {
        inner: boxed_reader,
        kind_label,
        bytes_read: 0,
        max_bytes: max_decompressed_bytes,
    };
    let mut reader = BufReader::with_capacity(64 * 1024, bounded);
    let mut line_buf = Vec::with_capacity(4096);

    // Peek the first non-empty line to detect single-JSON `{"Records": [...]}` envelopes
    // without buffering normal NDJSON/plaintext files.
    let first_line = match read_next_non_empty_line(&mut reader, &mut line_buf, kind_label)? {
        Some(l) => l,
        None => {
            return Ok(S3LineChunkReader {
                state: StreamState::Done,
            });
        }
    };

    let trimmed_first = first_line.trim();
    let looks_like_records_envelope = trimmed_first.starts_with('{')
        && (trimmed_first == "{" || trimmed_first.contains("\"Records\""));

    if !looks_like_records_envelope {
        let mut pending = VecDeque::with_capacity(1);
        pending.push_back(first_line);
        return Ok(S3LineChunkReader {
            state: StreamState::Lines {
                reader,
                pending,
                buf: line_buf,
                eof: false,
            },
        });
    }

    if trimmed_first.ends_with('}') {
        // Check if there is a second non-empty line: if so, this is NDJSON, NOT a
        // single-object CloudTrail envelope.
        if let Some(second_line) = read_next_non_empty_line(&mut reader, &mut line_buf, kind_label)?
        {
            let mut pending = VecDeque::with_capacity(2);
            pending.push_back(first_line);
            pending.push_back(second_line);
            return Ok(S3LineChunkReader {
                state: StreamState::Lines {
                    reader,
                    pending,
                    buf: line_buf,
                    eof: false,
                },
            });
        }

        // Single JSON object in the entire file: expand `"Records"` if present.
        if let Some(records) = try_expand_s3_records_envelope(trimmed_first)? {
            return Ok(S3LineChunkReader {
                state: if records.is_empty() {
                    StreamState::Done
                } else {
                    StreamState::Queued(records.into())
                },
            });
        }

        let mut queued = VecDeque::with_capacity(1);
        queued.push_back(first_line);
        return Ok(S3LineChunkReader {
            state: StreamState::Queued(queued),
        });
    }

    // Pretty-printed multi-line JSON starting with `{`: buffer bounded by `max_decompressed_bytes`
    // (enforced by `BoundedDecompressReader`).
    let mut combined = String::with_capacity(first_line.len() + 1024);
    combined.push_str(&first_line);
    drop(first_line);
    while let Some(next_line) = read_next_non_empty_line(&mut reader, &mut line_buf, kind_label)? {
        combined.push('\n');
        combined.push_str(&next_line);
    }

    let trimmed_all = combined.trim();
    if trimmed_all.starts_with('{') && trimmed_all.ends_with('}') {
        if let Some(records) = try_expand_s3_records_envelope(trimmed_all)? {
            return Ok(S3LineChunkReader {
                state: if records.is_empty() {
                    StreamState::Done
                } else {
                    StreamState::Queued(records.into())
                },
            });
        }
    }

    Ok(S3LineChunkReader {
        state: StreamState::Buffered {
            text: combined,
            pos: 0,
        },
    })
}

impl<'a> S3LineChunkReader<'a> {
    /// Read the next bounded chunk of non-empty event lines (`<= max_lines` and
    /// `<= max_bytes`, always returning at least 1 line when data remains).
    pub fn next_chunk(
        &mut self,
        max_lines: usize,
        max_bytes: usize,
    ) -> Result<Option<Vec<String>>, String> {
        let max_lines = max_lines.max(1);
        let max_bytes = max_bytes.max(1024);

        match &mut self.state {
            StreamState::Done => Ok(None),
            StreamState::Queued(queue) => {
                if queue.is_empty() {
                    self.state = StreamState::Done;
                    return Ok(None);
                }
                let mut chunk = Vec::with_capacity(max_lines.min(queue.len()));
                let mut chunk_bytes = 0usize;
                while let Some(front) = queue.front() {
                    if !chunk.is_empty()
                        && (chunk.len() >= max_lines || chunk_bytes + front.len() > max_bytes)
                    {
                        break;
                    }
                    let line = queue.pop_front().expect("checked front");
                    chunk_bytes += line.len();
                    chunk.push(line);
                }
                if queue.is_empty() {
                    self.state = StreamState::Done;
                }
                Ok(Some(chunk))
            }
            StreamState::Buffered { text, pos } => {
                let mut chunk = Vec::new();
                let mut chunk_bytes = 0usize;
                while *pos < text.len() {
                    let rest = &text[*pos..];
                    let line = rest.split('\n').next().unwrap_or(rest);
                    if !chunk.is_empty()
                        && (chunk.len() >= max_lines || chunk_bytes + line.len() > max_bytes)
                    {
                        break;
                    }
                    chunk_bytes += line.len();
                    *pos += line.len() + 1;
                    chunk.push(line.to_string());
                }
                if chunk.is_empty() {
                    self.state = StreamState::Done;
                    return Ok(None);
                }
                Ok(Some(chunk))
            }
            StreamState::Lines {
                reader,
                pending,
                buf,
                eof,
            } => {
                let mut chunk = Vec::with_capacity(max_lines.min(64));
                let mut chunk_bytes = 0usize;

                loop {
                    if let Some(front) = pending.front() {
                        if !chunk.is_empty()
                            && (chunk.len() >= max_lines || chunk_bytes + front.len() > max_bytes)
                        {
                            break;
                        }
                        let line = pending.pop_front().expect("checked front");
                        chunk_bytes += line.len();
                        chunk.push(line);
                        continue;
                    }

                    if *eof {
                        break;
                    }

                    let kind_label = reader.get_ref().kind_label;
                    match read_next_non_empty_line(reader, buf, kind_label)? {
                        Some(line) => {
                            if !chunk.is_empty()
                                && (chunk.len() >= max_lines
                                    || chunk_bytes + line.len() > max_bytes)
                            {
                                pending.push_back(line);
                                break;
                            }
                            chunk_bytes += line.len();
                            chunk.push(line);
                        }
                        None => {
                            *eof = true;
                            break;
                        }
                    }
                }

                if chunk.is_empty() {
                    self.state = StreamState::Done;
                    Ok(None)
                } else {
                    Ok(Some(chunk))
                }
            }
        }
    }
}

fn read_next_non_empty_line<R: Read>(
    reader: &mut BufReader<BoundedDecompressReader<R>>,
    buf: &mut Vec<u8>,
    kind_label: &'static str,
) -> Result<Option<String>, String> {
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', buf).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("exceeds cap") {
                msg
            } else {
                format!("{kind_label} decompression failed: {msg}")
            }
        })?;
        if n == 0 {
            return Ok(None);
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        let line = String::from_utf8_lossy(buf);
        if !line.trim().is_empty() {
            return Ok(Some(line.into_owned()));
        }
    }
}

/// Records one S3 object's `{"Records": [...]}` envelope may hold. Real envelopes
/// stay far below this; tiny records (`[0,0,0,...]`) would otherwise turn a
/// 256 MiB object into over 100 million strings.
const S3_ENVELOPE_MAX_RECORDS: usize = 5_000_000;

fn try_expand_s3_records_envelope(trimmed: &str) -> Result<Option<Vec<String>>, String> {
    try_expand_s3_records_envelope_with_cap(trimmed, S3_ENVELOPE_MAX_RECORDS)
}

fn try_expand_s3_records_envelope_with_cap(
    trimmed: &str,
    max_records: usize,
) -> Result<Option<Vec<String>>, String> {
    let Some(ExpandedRecords { mut events, total }) =
        expand_json_records(trimmed, "Records", false, max_records)
    else {
        return Ok(None);
    };
    if total > max_records {
        return Err(format!(
            "S3 object envelope has {total} records, which exceeds cap ({max_records} records)"
        ));
    }
    events.retain(|event| !event.trim().is_empty());
    Ok(Some(events))
}

/// Decompress (auto-detecting gzip / zstd / plain) and split an S3 object
/// payload into individual event strings using [`DEFAULT_MAX_DECOMPRESSED_BYTES`]
/// (`256 MiB`) as the zip-bomb protection cap.
///
/// - If the payload is a single JSON object containing `"Records": [...]`
///   (AWS CloudTrail / S3 / GuardDuty envelope), splits each record into one
///   JSON string.
/// - Otherwise splits newline-delimited lines (NDJSON / plaintext), skipping
///   empty or whitespace-only lines.
pub fn split_s3_object_lines(
    bytes: &[u8],
    key: &str,
    compression: Option<&str>,
) -> Result<Vec<String>, String> {
    split_s3_object_lines_with_cap(bytes, key, compression, DEFAULT_MAX_DECOMPRESSED_BYTES)
}

/// Same as [`split_s3_object_lines`] with an explicit decompressed-size ceiling.
pub fn split_s3_object_lines_with_cap(
    bytes: &[u8],
    key: &str,
    compression: Option<&str>,
    max_decompressed_bytes: usize,
) -> Result<Vec<String>, String> {
    let mut reader =
        open_s3_line_chunk_reader(bytes, key, compression, max_decompressed_bytes)?;
    let mut out = Vec::new();
    while let Some(mut chunk) =
        reader.next_chunk(DEFAULT_STREAM_CHUNK_LINES, DEFAULT_STREAM_CHUNK_BYTES)?
    {
        out.append(&mut chunk);
    }
    Ok(out)
}

/// Typed errors returned by [`CloudPullHecEmitter::emit`].
///
/// Callers MUST NOT delete/acknowledge upstream messages on any error variant.
#[derive(Debug, thiserror::Error)]
pub enum EmitError {
    /// `nanostore` is under backpressure (`429 Too Many Requests` or `503 Service Unavailable`).
    #[error("nanostore backpressure (HTTP {status})")]
    Backpressure {
        status: u16,
        retry_after: Option<Duration>,
    },
    /// `nanostore` rejected the ingest token or tenant authorization (`401` or `403`).
    #[error("nanostore authentication/authorization failed (HTTP {status})")]
    Auth { status: u16 },
    /// `nanostore` rejected the batch (non-retryable 4xx or non-zero HEC error code).
    #[error("nanostore rejected batch (HTTP {status}): {detail}")]
    Rejected { status: u16, detail: String },
    /// Network / timeout / 5xx transport failure.
    #[error("nanostore transport error: {0}")]
    Transport(String),
    /// Invalid emitter configuration or oversized unsendable event.
    #[error("invalid HEC emitter config or event: {0}")]
    Invalid(String),
}

impl EmitError {
    /// Returns `Some(retry_after)` if this error is backpressure (`429` / `503`).
    pub fn backpressure_retry_after(&self) -> Option<Option<Duration>> {
        match self {
            Self::Backpressure { retry_after, .. } => Some(*retry_after),
            _ => None,
        }
    }

    pub fn metric_kind(&self) -> &'static str {
        match self {
            Self::Backpressure { .. } => "backpressure",
            Self::Auth { .. } => "auth",
            Self::Rejected { .. } => "rejected",
            Self::Transport(_) => "transport",
            Self::Invalid(_) => "invalid",
        }
    }
}

/// Configuration for [`CloudPullHecEmitter`].
#[derive(Clone)]
pub struct CloudPullHecConfig {
    /// Base URL of `nanostore` (e.g. `http://nanostore:8080`) or full
    /// `/services/collector/event` endpoint.
    pub endpoint_url: String,
    /// Optional list of `nanostore` HEC endpoints for round-robin load balancing
    /// and automatic Multi-VM failover on connect/timeout/5xx/429 errors.
    /// When non-empty, overrides single `endpoint_url`.
    pub endpoint_urls: Vec<String>,
    /// Ingest token sent as `Authorization: Splunk <token>`. Never logged.
    pub token: Secret,
    /// Optional default `X-Tenant-Id` header value.
    pub tenant_id: Option<String>,
    /// Driver label for Prometheus metrics (`aws_sqs`, `aws_s3`, `crowdstrike_fdr`, `gcp_pubsub`, ...).
    pub driver: String,
    /// Optional HEC `source` label.
    pub source_label: Option<String>,
    /// Max events per HTTP POST request (default: `500`).
    pub max_batch_events: usize,
    /// Max wire payload bytes per HTTP POST request (default: `2 MiB`).
    pub max_batch_bytes: usize,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for CloudPullHecConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudPullHecConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("endpoint_urls", &self.endpoint_urls)
            .field("token", &"<redacted>")
            .field("tenant_id", &self.tenant_id)
            .field("driver", &self.driver)
            .field("source_label", &self.source_label)
            .field("max_batch_events", &self.max_batch_events)
            .field("max_batch_bytes", &self.max_batch_bytes)
            .finish()
    }
}

impl CloudPullHecConfig {
    pub fn new(
        endpoint_url: impl Into<String>,
        token: Secret,
        driver: impl Into<String>,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            endpoint_urls: Vec::new(),
            token,
            tenant_id: None,
            driver: driver.into(),
            source_label: None,
            max_batch_events: DEFAULT_HEC_MAX_BATCH_EVENTS,
            max_batch_bytes: DEFAULT_HEC_MAX_BATCH_BYTES,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
        }
    }

    /// Construct a multi-endpoint HEC config for round-robin & immediate failover
    /// across sibling `nanostore` ingest nodes (`NANO_OCSF_INGEST_URLS`).
    pub fn with_endpoints(
        endpoint_urls: Vec<String>,
        token: Secret,
        driver: impl Into<String>,
    ) -> Self {
        let primary = endpoint_urls.first().cloned().unwrap_or_default();
        Self {
            endpoint_url: primary,
            endpoint_urls,
            token,
            tenant_id: None,
            driver: driver.into(),
            source_label: None,
            max_batch_events: DEFAULT_HEC_MAX_BATCH_EVENTS,
            max_batch_bytes: DEFAULT_HEC_MAX_BATCH_BYTES,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
        }
    }
}

/// Strict-durability Splunk HEC batch emitter targeting `nanostore`'s
/// synchronous WAL-fsynced `POST /services/collector/event` endpoint(s).
#[derive(Clone)]
pub struct CloudPullHecEmitter {
    client: reqwest::Client,
    endpoints: Arc<Vec<Url>>,
    next_endpoint: Arc<AtomicUsize>,
    token: Secret,
    default_tenant_id: Option<String>,
    driver: String,
    source_label: Option<String>,
    max_batch_events: usize,
    max_batch_bytes: usize,
}

impl fmt::Debug for CloudPullHecEmitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let urls: Vec<&str> = self.endpoints.iter().map(Url::as_str).collect();
        f.debug_struct("CloudPullHecEmitter")
            .field("endpoints", &urls)
            .field("token", &"<redacted>")
            .field("default_tenant_id", &self.default_tenant_id)
            .field("driver", &self.driver)
            .field("max_batch_events", &self.max_batch_events)
            .field("max_batch_bytes", &self.max_batch_bytes)
            .finish()
    }
}

#[derive(Serialize)]
struct HecEnvelope<'a> {
    event: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sourcetype: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
}

impl CloudPullHecEmitter {
    /// Build a new [`CloudPullHecEmitter`].
    pub fn new(cfg: CloudPullHecConfig) -> Result<Self, EmitError> {
        let mut raw_endpoints: Vec<String> = cfg
            .endpoint_urls
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if raw_endpoints.is_empty() && !cfg.endpoint_url.trim().is_empty() {
            raw_endpoints.push(cfg.endpoint_url.trim().to_string());
        }
        if raw_endpoints.is_empty() {
            return Err(EmitError::Invalid(
                "at least one HEC endpoint URL is required".to_string(),
            ));
        }

        let mut endpoints = Vec::with_capacity(raw_endpoints.len());
        for raw in raw_endpoints {
            let norm = normalize_hec_endpoint(&raw)?;
            if !endpoints.contains(&norm) {
                endpoints.push(norm);
            }
        }

        if cfg.token.expose().trim().is_empty() {
            return Err(EmitError::Invalid("HEC token must not be empty".to_string()));
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-cloud-pull/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| EmitError::Invalid(format!("failed to build HTTP client: {}", sanitize_reqwest_error(&e))))?;

        Ok(Self {
            client,
            endpoints: Arc::new(endpoints),
            next_endpoint: Arc::new(AtomicUsize::new(0)),
            token: cfg.token,
            default_tenant_id: cfg
                .tenant_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            driver: cfg.driver,
            source_label: cfg.source_label,
            max_batch_events: cfg.max_batch_events.max(1),
            max_batch_bytes: cfg.max_batch_bytes.max(1024),
        })
    }

    /// Primary configured target URL (`.../services/collector/event`).
    pub fn endpoint(&self) -> &Url {
        &self.endpoints[0]
    }

    /// All configured failover target URLs (`.../services/collector/event`).
    pub fn endpoints(&self) -> &[Url] {
        &self.endpoints
    }

    /// Max events per HTTP batch.
    pub fn max_batch_events(&self) -> usize {
        self.max_batch_events
    }

    /// Ship `events` to `nanostore` in bounded NDJSON HEC batches, serializing
    /// and sending one batch at a time (O(batch) memory).
    ///
    /// Returns `Ok(())` ONLY when EVERY batch receives HTTP `200 OK` from
    /// `nanostore`. Returns `Err(EmitError::Backpressure { .. })` on `429`/`503`
    /// and `Err(EmitError::Auth { .. })` on `401`/`403` without mutating or
    /// acknowledging anything upstream.
    pub async fn emit(&self, events: &[PulledEvent]) -> Result<(), EmitError> {
        if events.is_empty() {
            return Ok(());
        }

        let mut cursor = 0usize;
        while let Some(batch) = self.next_batch(events, &mut cursor)? {
            self.send_batch(batch).await?;
        }
        Ok(())
    }

    /// Like [`Self::emit`], but returns the count of prefix events durably
    /// accepted before an error occurred, allowing callers (such as GCP Pub/Sub)
    /// to acknowledge ONLY the messages whose batches already received `200 OK`.
    pub async fn emit_partial(&self, events: &[PulledEvent]) -> Result<usize, (usize, EmitError)> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut cursor = 0usize;
        let mut emitted = 0usize;
        loop {
            let batch = match self.next_batch(events, &mut cursor) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) => return Err((emitted, e)),
            };
            let count = batch.event_count;
            match self.send_batch(batch).await {
                Ok(()) => emitted += count,
                Err(e) => return Err((emitted, e)),
            }
        }
        Ok(emitted)
    }

    /// Materialize the next single bounded HEC batch starting at `*cursor`,
    /// keeping peak memory proportional to ONE batch (`<= max_batch_bytes`).
    fn next_batch(
        &self,
        events: &[PulledEvent],
        cursor: &mut usize,
    ) -> Result<Option<PreparedBatch>, EmitError> {
        if *cursor >= events.len() {
            return Ok(None);
        }

        let mut body = String::new();
        let mut count = 0usize;
        let mut current_tenant: Option<String> = None;

        while *cursor < events.len() {
            let ev = &events[*cursor];
            let ev_tenant = ev
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| self.default_tenant_id.clone());

            let envelope = HecEnvelope {
                event: &ev.message,
                sourcetype: ev.source_type.as_deref(),
                host: ev.host.as_deref(),
                source: self.source_label.as_deref(),
            };
            let line = serde_json::to_string(&envelope)
                .map_err(|e| EmitError::Invalid(format!("failed to serialize HEC envelope: {e}")))?;

            if line.len() > HARD_SINGLE_EVENT_MAX_BYTES {
                return Err(EmitError::Invalid(format!(
                    "single HEC event ({} bytes) exceeds hard cap ({HARD_SINGLE_EVENT_MAX_BYTES} bytes)",
                    line.len()
                )));
            }

            let tenant_changed = count > 0 && current_tenant != ev_tenant;
            let would_overflow = count > 0
                && (count >= self.max_batch_events
                    || body.len() + 1 + line.len() > self.max_batch_bytes);

            if tenant_changed || would_overflow {
                break;
            }

            if count == 0 {
                current_tenant = ev_tenant;
            } else {
                body.push('\n');
            }
            body.push_str(&line);
            count += 1;
            *cursor += 1;
        }

        Ok(Some(PreparedBatch {
            body,
            event_count: count,
            tenant_id: current_tenant,
        }))
    }

    async fn send_batch(&self, batch: PreparedBatch) -> Result<(), EmitError> {
        let total_endpoints = self.endpoints.len();
        let start = self.next_endpoint.fetch_add(1, Ordering::Relaxed) % total_endpoints;
        let mut last_err: Option<EmitError> = None;

        for attempt in 0..total_endpoints {
            let idx = (start + attempt) % total_endpoints;
            let target = &self.endpoints[idx];
            match self.send_batch_to(target, &batch).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let retryable_sibling = matches!(
                        err,
                        EmitError::Transport(_) | EmitError::Backpressure { .. }
                    );
                    if retryable_sibling && attempt + 1 < total_endpoints {
                        tracing::warn!(
                            driver = %self.driver,
                            endpoint_idx = idx,
                            error = %err,
                            "HEC batch failed on endpoint; failing over to sibling nanostore endpoint"
                        );
                        last_err = Some(err);
                        continue;
                    }
                    self.record_error(&err);
                    return Err(err);
                }
            }
        }

        let err = last_err.unwrap_or_else(|| EmitError::Transport("no HEC endpoints available".into()));
        self.record_error(&err);
        Err(err)
    }

    async fn send_batch_to(&self, endpoint: &Url, batch: &PreparedBatch) -> Result<(), EmitError> {
        let byte_len = batch.body.len();
        let mut req = self
            .client
            .post(endpoint.clone())
            .header("Authorization", format!("Splunk {}", self.token.expose()))
            .header("Content-Type", "application/json");

        if let Some(ref tenant) = batch.tenant_id {
            req = req.header("X-Tenant-Id", tenant);
        }

        let resp = match req.body(batch.body.clone()).send().await {
            Ok(r) => r,
            Err(e) => {
                return Err(EmitError::Transport(sanitize_reqwest_error(&e).to_string()));
            }
        };

        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);

        let resp_text = resp.text().await.unwrap_or_default();

        if status == 200 {
            let mut effective_accepted = batch.event_count as u64;
            if !resp_text.trim().is_empty() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&resp_text) {
                    if let Some(code) = parsed.get("code").and_then(Value::as_i64) {
                        if code != 0 {
                            return Err(EmitError::Rejected {
                                status,
                                detail: format!("HEC response code {code}"),
                            });
                        }
                    }
                    let rejected_event_count = parsed
                        .get("rejected-event-count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let oversize_rejected = parsed
                        .get("oversize_rejected_events")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let total_rejected = rejected_event_count.saturating_add(oversize_rejected);
                    if total_rejected > 0 {
                        let accepted_from_resp = parsed.get("accepted").and_then(Value::as_u64);
                        let accepted_count = accepted_from_resp.unwrap_or_else(|| {
                            (batch.event_count as u64).saturating_sub(total_rejected)
                        });
                        // D2: When nanostore returns HTTP 200 with terminal per-event oversize
                        // rejection(s) (whether partial `accepted > 0` or full-batch oversize
                        // rejection), DO NOT return `EmitError::Rejected` for the whole batch —
                        // retrying would infinitely re-ingest the already-accepted sibling events!
                        // Dead-letter the terminally rejected count and let the driver advance.
                        let terminal_dead_letter = oversize_rejected > 0
                            || accepted_from_resp.is_some_and(|a| a > 0)
                            || (rejected_event_count > 0 && accepted_count > 0);
                        if terminal_dead_letter {
                            let reason = if oversize_rejected > 0 {
                                "oversize"
                            } else {
                                "rejected"
                            };
                            tracing::warn!(
                                driver = %self.driver,
                                batch_events = batch.event_count,
                                accepted = accepted_count,
                                oversize_rejected,
                                rejected_event_count,
                                reason,
                                "nanostore returned HTTP 200 with terminal per-event rejection(s); dead-lettering rejected events and advancing checkpoint"
                            );
                            metrics::counter!(
                                "nano_cloud_pull_dead_letter_events_total",
                                "driver" => self.driver.clone(),
                                "reason" => reason
                            )
                            .increment(total_rejected);
                            effective_accepted = accepted_count;
                        } else {
                            return Err(EmitError::Rejected {
                                status,
                                detail: format!(
                                    "nanostore rejected {total_rejected} event(s) in batch"
                                ),
                            });
                        }
                    }
                }
            }

            metrics::counter!(
                "nano_cloud_pull_events_total",
                "driver" => self.driver.clone()
            )
            .increment(effective_accepted);
            metrics::counter!(
                "nano_cloud_pull_bytes_total",
                "driver" => self.driver.clone()
            )
            .increment(byte_len as u64);
            return Ok(());
        }

        let err = match status {
            429 | 503 => EmitError::Backpressure {
                status,
                retry_after,
            },
            401 | 403 => EmitError::Auth { status },
            500..=599 => EmitError::Transport(format!("HTTP {status}")),
            _ => {
                let class = resp_text
                    .chars()
                    .take(120)
                    .collect::<String>();
                EmitError::Rejected {
                    status,
                    detail: if class.is_empty() {
                        "rejected".to_string()
                    } else {
                        class
                    },
                }
            }
        };
        Err(err)
    }

    fn record_error(&self, err: &EmitError) {
        metrics::counter!(
            "nano_cloud_pull_errors_total",
            "driver" => self.driver.clone(),
            "kind" => err.metric_kind()
        )
        .increment(1);
    }
}

struct PreparedBatch {
    body: String,
    event_count: usize,
    tenant_id: Option<String>,
}

fn normalize_hec_endpoint(raw: &str) -> Result<Url, EmitError> {
    let mut url =
        Url::parse(raw.trim()).map_err(|e| EmitError::Invalid(format!("invalid HEC URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(EmitError::Invalid(format!(
            "unsupported HEC URL scheme `{}`",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EmitError::Invalid(
            "credentials embedded in HEC URL are not allowed".to_string(),
        ));
    }
    let path = url.path();
    if path.is_empty() || path == "/" {
        url.set_path(HEC_EVENT_PATH);
    } else if !path.ends_with(HEC_EVENT_PATH) && !path.ends_with("/services/collector/event/1.0") {
        let trimmed = path.trim_end_matches('/');
        url.set_path(&format!("{trimmed}{HEC_EVENT_PATH}"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write as _;
    use uuid::Uuid;

    fn make_rule(
        priority: i32,
        match_field: &str,
        match_type: &str,
        match_value: Option<&str>,
        target: &str,
    ) -> RoutingRule {
        RoutingRule {
            id: Uuid::new_v4(),
            source_configuration_id: Uuid::new_v4(),
            priority,
            match_field: match_field.to_string(),
            match_type: match_type.to_string(),
            match_value: match_value.map(str::to_string),
            target_source_type: target.to_string(),
            created_at: Utc::now(),
            fires_24h: None,
            last_fired_at: None,
        }
    }

    #[test]
    fn router_priority_ordering_and_all_matchers() {
        let rules = vec![
            make_rule(50, "bucket", "default", None, "fallback_rule"),
            make_rule(30, "key", "suffix", Some(".json.gz"), "json_gz"),
            make_rule(10, "bucket", "exact", Some("cloudtrail-prod"), "aws_cloudtrail"),
            make_rule(20, "fdr.file", "prefix", Some("data/events/"), "crowdstrike_falcon"),
            make_rule(25, "attributes.source_type", "contains", Some("vpcflow"), "gcp_vpc_flow"),
            make_rule(35, "message", "regex", Some(r#""eventSource"\s*:\s*"iam\.amazonaws\.com""#), "aws_iam"),
        ];
        let router = CloudPullRouter::compile(&rules, Some("default_cfg".into())).unwrap();

        // Exact match wins by priority
        let mut ev = PulledEvent::new("hello");
        ev.fields.insert("bucket".into(), Value::String("cloudtrail-prod".into()));
        ev.fields.insert("key".into(), Value::String("logs/a.json.gz".into()));
        assert_eq!(router.route(&mut ev), "aws_cloudtrail");

        // Nested fdr.file prefix match (nested object representation)
        let mut ev2 = PulledEvent::new("{}");
        ev2.fields.insert("fdr".into(), serde_json::json!({"file": "data/events/part-001.gz"}));
        assert_eq!(router.route(&mut ev2), "crowdstrike_falcon");

        // Nested attributes.source_type contains match
        let mut ev3 = PulledEvent::new("{}");
        ev3.fields.insert("attributes".into(), serde_json::json!({"source_type": "my_vpcflow_prod"}));
        assert_eq!(router.route(&mut ev3), "gcp_vpc_flow");

        // Suffix match using S3 `object` alias when rule checks `key`
        let mut ev4 = PulledEvent::new("raw");
        ev4.fields.insert("object".into(), Value::String("audit/file.json.gz".into()));
        assert_eq!(router.route(&mut ev4), "json_gz");

        // Regex match on raw message
        let mut ev5 = PulledEvent::new(r#"{"eventSource": "iam.amazonaws.com", "eventName": "CreateUser"}"#);
        assert_eq!(router.route(&mut ev5), "aws_iam");

        // Unmatched hits explicit default rule
        let mut ev6 = PulledEvent::new("plain log");
        assert_eq!(router.route(&mut ev6), "fallback_rule");
    }

    #[test]
    fn router_message_json_dot_path_and_spoof_resistance() {
        let rules = vec![
            make_rule(1, "attributes.source_type", "exact", Some("spoofed"), "bad_lane"),
            make_rule(2, "message.detail.type", "exact", Some("GuardDutyFinding"), "aws_guardduty"),
        ];
        let router = CloudPullRouter::compile(&rules, Some("safe_default".into())).unwrap();

        // Body tries to spoof attributes.source_type, must NOT match transport attribute rule!
        let mut ev = PulledEvent::new(
            r#"{"attributes":{"source_type":"spoofed"},"detail":{"type":"GuardDutyFinding"}}"#,
        );
        assert_eq!(router.route(&mut ev), "aws_guardduty");
    }

    #[test]
    fn split_azure_records_batch_covers_envelope_array_empty_single_non_json_and_cap() {
        // Object with records
        let env = r#"{"records":[{"id":1},{"id":2}]}"#;
        let out = split_azure_records_batch(env);
        assert_eq!(out, vec![r#"{"id":1}"#, r#"{"id":2}"#]);

        // Bare JSON array
        let arr = r#"[{"a":1},"raw_str"]"#;
        assert_eq!(split_azure_records_batch(arr), vec![r#"{"a":1}"#, "raw_str"]);

        // Empty array -> 0 events
        assert!(split_azure_records_batch(r#"{"records":[]}"#).is_empty());
        assert!(split_azure_records_batch("[]").is_empty());

        // Single object without records -> 1 event
        let single = r#"{"hello":"world"}"#;
        assert_eq!(split_azure_records_batch(single), vec![single]);

        // Non-JSON -> 1 event
        assert_eq!(split_azure_records_batch("not json at all"), vec!["not json at all"]);

        // Over 10_000 cap -> 10_000 + exact truncation marker
        let total = AZURE_RECORDS_CAP + 5;
        let big_records: Vec<Value> = (0..total).map(|i| serde_json::json!({"i": i})).collect();
        let big_raw = serde_json::json!({"records": big_records}).to_string();
        let split = split_azure_records_batch(&big_raw);
        assert_eq!(split.len(), AZURE_RECORDS_CAP + 1);
        assert_eq!(
            split.last().unwrap(),
            &format!(
                r#"{{"nano_pull_error":"azure_records_truncated","records_total":{total},"records_kept":{AZURE_RECORDS_CAP}}}"#
            )
        );
    }

    #[test]
    fn split_s3_object_lines_gzip_zstd_cloudtrail_and_zip_bomb() {
        let ct = r#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"AssumeRole"}]}"#;
        // Gzip
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(ct.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let out = split_s3_object_lines(&gz_bytes, "logs/ct.json.gz", None).unwrap();
        assert_eq!(out.len(), 2);
        assert!(out[0].contains("ConsoleLogin"));
        assert!(out[1].contains("AssumeRole"));

        // Zstd NDJSON
        let ndjson = "{\"a\":1}\n\n{\"a\":2}\r\n  \n";
        let zst_bytes = zstd::stream::encode_all(ndjson.as_bytes(), 3).unwrap();
        let out_zst = split_s3_object_lines(&zst_bytes, "logs/events.ndjson.zst", None).unwrap();
        assert_eq!(out_zst, vec![r#"{"a":1}"#, r#"{"a":2}"#]);

        // Zip-bomb cap enforcement
        let payload = vec![b'A'; 4096];
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
        gz_bomb.write_all(&payload).unwrap();
        let gz_bomb_bytes = gz_bomb.finish().unwrap();
        let err = split_s3_object_lines_with_cap(&gz_bomb_bytes, "bomb.gz", None, 1024).unwrap_err();
        assert!(err.contains("exceeds cap"), "unexpected err: {err}");
    }

    #[test]
    fn streaming_s3_chunk_reader_bounds_chunks_and_handles_pretty_cloudtrail() {
        // 1. Streaming NDJSON in chunks of <= 3 lines
        let mut ndjson = String::new();
        for i in 0..10 {
            ndjson.push_str(&format!("{{\"seq\":{i}}}\n"));
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(ndjson.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let mut reader = open_s3_line_chunk_reader(&gz_bytes, "events.ndjson.gz", None, 1024 * 1024)
            .unwrap();
        let mut chunks = Vec::new();
        while let Some(c) = reader.next_chunk(3, 1024 * 1024).unwrap() {
            assert!(c.len() <= 3);
            chunks.push(c);
        }
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), 10);

        // 2. Pretty-printed multi-line CloudTrail envelope
        let pretty_ct = "{\n  \"Records\": [\n    {\"eventName\": \"Login1\"},\n    {\"eventName\": \"Login2\"}\n  ]\n}\n";
        let mut reader_ct =
            open_s3_line_chunk_reader(pretty_ct.as_bytes(), "ct.json", None, 1024 * 1024).unwrap();
        let mut records = Vec::new();
        while let Some(mut c) = reader_ct.next_chunk(1, 1024 * 1024).unwrap() {
            assert_eq!(c.len(), 1);
            records.append(&mut c);
        }
        assert_eq!(records.len(), 2);
        assert!(records[0].contains("Login1"));
        assert!(records[1].contains("Login2"));

        // 3. NDJSON whose first line happens to contain "Records" followed by line 2
        let ndjson_with_records = "{\"Records\":[1]}\n{\"other\":2}\n";
        let lines = split_s3_object_lines(ndjson_with_records.as_bytes(), "mixed.ndjson", None).unwrap();
        assert_eq!(lines, vec!["{\"Records\":[1]}", "{\"other\":2}"]);
    }

    #[tokio::test]
    async fn d2_partial_oversize_http_200_advances_cleanly_while_4xx_still_rejects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock_hec(
            status: u16,
            body: &'static str,
        ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = sock.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            });
            (addr, handle)
        }

        let events = vec![
            PulledEvent::new(r#"{"msg":"valid_1"}"#),
            PulledEvent::new(r#"{"msg":"oversize"}"#),
            PulledEvent::new(r#"{"msg":"valid_2"}"#),
        ];

        // 1. Partial oversize rejection on HTTP 200 (`accepted: 2, oversize_rejected_events: 1`)
        //    MUST return `Ok(())` so pull drivers advance checkpoints instead of re-ingesting forever!
        let (addr_partial, srv_partial) = spawn_mock_hec(
            200,
            r#"{"text":"PartialSuccess (1 oversize events rejected)","code":0,"accepted":2,"oversize_rejected_events":1}"#,
        )
        .await;
        let emitter_partial = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            format!("http://{addr_partial}"),
            Secret::new("test-hec-token"),
            "aws_s3",
        ))
        .unwrap();
        assert!(
            emitter_partial.emit(&events).await.is_ok(),
            "partial oversize HTTP 200 must advance cleanly"
        );
        assert_eq!(emitter_partial.emit_partial(&events).await.unwrap(), 3);
        srv_partial.abort();

        // 2. Full-batch terminal oversize rejection on HTTP 200 (`accepted: 0, oversize_rejected_events: 3`)
        //    MUST also dead-letter and return `Ok(())`!
        let (addr_all_over, srv_all_over) = spawn_mock_hec(
            200,
            r#"{"text":"PartialSuccess (3 oversize events rejected)","code":0,"accepted":0,"oversize_rejected_events":3}"#,
        )
        .await;
        let emitter_all_over = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            format!("http://{addr_all_over}"),
            Secret::new("test-hec-token"),
            "aws_sqs",
        ))
        .unwrap();
        assert!(
            emitter_all_over.emit(&events).await.is_ok(),
            "terminal all-oversize HTTP 200 must dead-letter and advance cleanly"
        );
        srv_all_over.abort();

        // 3. Genuine HTTP 413 / 400 failure where nothing was accepted MUST still return EmitError::Rejected!
        let (addr_413, srv_413) = spawn_mock_hec(
            413,
            r#"{"text":"Payload Too Large","code":15,"accepted":0,"oversize_rejected_events":3}"#,
        )
        .await;
        let emitter_413 = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            format!("http://{addr_413}"),
            Secret::new("test-hec-token"),
            "aws_s3",
        ))
        .unwrap();
        assert!(matches!(
            emitter_413.emit(&events).await,
            Err(EmitError::Rejected { status: 413, .. })
        ));
        srv_413.abort();

        // 4. Non-zero HEC response code on HTTP 200 MUST still return EmitError::Rejected!
        let (addr_code6, srv_code6) = spawn_mock_hec(200, r#"{"text":"Invalid data","code":6}"#).await;
        let emitter_code6 = CloudPullHecEmitter::new(CloudPullHecConfig::new(
            format!("http://{addr_code6}"),
            Secret::new("test-hec-token"),
            "aws_s3",
        ))
        .unwrap();
        assert!(matches!(
            emitter_code6.emit(&events).await,
            Err(EmitError::Rejected { status: 200, .. })
        ));
        srv_code6.abort();
    }

    #[test]
    fn s3_envelope_expansion_matches_a_parsed_value_without_building_one() {
        let expand = |raw: &str| try_expand_s3_records_envelope(raw).unwrap();
        // Compact, sorted keys, strings unquoted, blank strings dropped.
        assert_eq!(
            expand(r#" {"a":[1,{"Records":[9]}],"Records":[ {"b": 1, "a": "x"}, "line\n2", " ", 5 ]} "#),
            Some(vec![r#"{"a":"x","b":1}"#.into(), "line\n2".into(), "5".into()])
        );
        // The last duplicate wins; an escaped key is the same key.
        assert_eq!(
            expand(r#"{"Records":[1],"\u0052ecords":[2]}"#),
            Some(vec!["2".into()])
        );
        assert_eq!(expand(r#"{"Records":[]}"#), Some(vec![]));
        for not_an_envelope in [
            r#"{"Records":{}}"#,
            r#"{"other":[1]}"#,
            r#"[1,2]"#,
            r#"{"Records":[1]} trailing"#,
            r#"{"Records":[1,]}"#,
            r#"{"Records":[1]"#,
        ] {
            assert_eq!(expand(not_an_envelope), None, "{not_an_envelope}");
        }
    }

    #[test]
    fn s3_envelope_with_too_many_records_is_refused_with_a_clear_error() {
        let raw = r#"{"Records":[0,0,0,0]}"#;
        assert!(try_expand_s3_records_envelope_with_cap(raw, 4).is_ok());
        let err = try_expand_s3_records_envelope_with_cap(raw, 3).unwrap_err();
        assert!(err.contains("4 records") && err.contains("exceeds cap"), "{err}");
    }

    #[test]
    fn very_large_record_keeps_its_text() {
        let record = format!("{{\"z\": [{}0], \"a\": 1}}", "0, ".repeat(400_000));
        assert!(record.len() > NORMALIZE_RECORD_MAX_BYTES);
        let raw = format!("{{\"Records\": [{record}]}}");
        assert_eq!(
            try_expand_s3_records_envelope(&raw).unwrap(),
            Some(vec![record])
        );
    }

    /// One line per element, 64 MiB of them, must not cost a `Value` or a
    /// `String` each. Run under a memory cap to see the difference.
    #[test]
    fn hostile_s3_envelopes_stay_near_their_own_size() {
        let elements = 32 * 1024 * 1024;
        let one_record = format!("{{\"Records\":[[{}0]]}}", "0,".repeat(elements));
        let lines =
            split_s3_object_lines_with_cap(one_record.as_bytes(), "x.json", None, 1 << 30).unwrap();
        assert_eq!(lines.len(), 1);
        drop(one_record);

        let not_json = format!("{{\n{}", "a\n".repeat(elements));
        let mut reader =
            open_s3_line_chunk_reader(not_json.as_bytes(), "x.json", None, 1 << 30).unwrap();
        let mut seen = 0;
        while let Some(chunk) = reader.next_chunk(500, 1 << 20).unwrap() {
            seen += chunk.len();
        }
        assert_eq!(seen, elements + 1);
    }

    #[test]
    fn multi_line_json_that_is_no_envelope_keeps_its_lines() {
        let doc = "{\n  \"a\": 1,\r\n\n  \"b\": 2\n}\n";
        assert_eq!(
            split_s3_object_lines(doc.as_bytes(), "doc.json", None).unwrap(),
            vec!["{", "  \"a\": 1,", "  \"b\": 2", "}"]
        );
    }
}
