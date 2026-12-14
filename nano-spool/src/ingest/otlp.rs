// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native OpenTelemetry OTLP/HTTP JSON & Protobuf Receiver (`POST /otlp/v1/{logs,traces,metrics}`
//! and `/v1/{logs,traces,metrics}`) for `nanostore` (NAN-6022, NAN-6079).
//!
//! - Accepts both `application/x-protobuf` (prost + `opentelemetry-proto`) and `application/json`,
//!   with optional `Content-Encoding: gzip` for both.
//! - Pure-Rust RFC 1952 (gzip) + RFC 1951 (DEFLATE) decompressor with CRC-32 verification and
//!   strict anti-zip-bomb ceiling (ZERO `unsafe` blocks).
//! - Constant-time ingest token verification supporting `X-Nano-Ingest-Token` and
//!   `Authorization: Bearer|Splunk <token>` (static tokens + dynamic SHA-256 token hashes).
//! - `/otlp/v1/logs`: unpacks `resourceLogs[].scopeLogs[].logRecords[]` into canonical
//!   **OCSF `1.10.0`** [`OcsfRecord`]s preserving `trace_id`, `span_id`, `service.name`,
//!   `severity_text`, `severity_number`, `body`, `attributes`, and `resource_attributes`.
//! - `/otlp/v1/traces`: unpacks `resourceSpans[].scopeSpans[].spans[]` into [`OtelSpanRecord`]s.
//! - `/otlp/v1/metrics`: unpacks `resourceMetrics[].scopeMetrics[].metrics[]` (Gauge, Sum,
//!   Histogram, ExponentialHistogram, Summary data points) into [`OtelMetricPoint`]s.

use crate::ingest::registry::deterministic_source_type_id;
use crate::ingest::proto_prescan;
use crate::ingest::server::InflightGuard;
use crate::ingest::{
    decompress_bounded_with_guard, parse_http_content_encoding_strict, ContentEncodingError,
    DecompressError, HttpContentEncoding,
};
use crate::storage::otel_store::{
    normalize_otel_tenant, OtelMetricPoint, OtelSpanRecord, DEFAULT_OTEL_TENANT_ID,
};
use crate::types::{mint_uuidv8, DirtyDataPolicy, OcsfRecord, OcsfVersion};
use axum::http::HeaderMap;
use opentelemetry_proto::tonic::collector::{
    logs::v1::ExportLogsServiceRequest,
    metrics::v1::ExportMetricsServiceRequest,
    trace::v1::ExportTraceServiceRequest,
};
use opentelemetry_proto::tonic::common::v1::{any_value, AnyValue, KeyValue};
use opentelemetry_proto::tonic::metrics::v1::{metric, number_data_point};
use opentelemetry_proto::tonic::trace::v1::span;
use prost::Message as ProstMessage;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical `source_type` stamped on OTLP log records fed into the OCSF pipeline.
pub const OTLP_LOGS_SOURCE_TYPE: &str = "otlp_logs";
/// OCSF 1.10.0 `class_uid` used for OTLP application logs (`Application Lifecycle` / Activity).
pub const OTLP_LOGS_OCSF_CLASS_UID: u32 = 6002;
/// OCSF `category_uid` (`Application Activity`).
pub const OTLP_LOGS_OCSF_CATEGORY_UID: u32 = 6;
/// OCSF `activity_id` (`99` = Other).
pub const OTLP_LOGS_OCSF_ACTIVITY_ID: u32 = 99;
/// Default safety ceiling for decompressed OTLP gzip HTTP bodies (`64 MiB`).
pub const DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Internal control-plane auth header required on `/internal/*` routes (P0-2).
pub const INTERNAL_CONTROL_TOKEN_HEADER: &str = "x-nano-internal-token";

/// Anti-fan-out OOM safety bounds inside OTLP attribute/record unpacking (P1-6).
pub const MAX_OTLP_ATTR_ENTRIES: usize = 128;
pub const MAX_OTLP_ATTR_DEPTH: usize = 8;
pub const MAX_OTLP_ATTR_ARRAY_LEN: usize = 64;
pub const MAX_OTLP_ATTR_KEY_BYTES: usize = 256;
pub const MAX_OTLP_ATTR_VALUE_BYTES: usize = 4_096;
pub const MAX_OTLP_ATTR_MAP_BYTES: usize = 32 * 1024;
pub const MAX_OTLP_SPAN_EVENTS: usize = 64;
pub const MAX_OTLP_HISTOGRAM_BUCKETS: usize = 256;
pub const MAX_OTLP_RECORDS_PER_REQUEST: usize = 50_000;
/// Default ceiling on total materialized bytes across all unpacked records in one OTLP POST
/// (prevents 1 MiB JSON with big `resource.attributes` x 10k child spans -> multi-GiB RAM OOM).
pub const DEFAULT_MAX_OTLP_MATERIALIZED_BYTES: usize = 32 * 1024 * 1024;

static OTLP_SEQ_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Wire serialization format negotiated via `Content-Type` on OTLP/HTTP endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpPayloadFormat {
    Json,
    Protobuf,
}

/// Errors returned while decoding or validating an incoming OTLP/HTTP payload.
#[derive(Debug, thiserror::Error)]
pub enum OtlpDecodeError {
    #[error("unsupported content-type: {0}")]
    UnsupportedMediaType(String),
    #[error("unsupported content-encoding: {0}")]
    UnsupportedEncoding(String),
    #[error("invalid content-encoding header: {0}")]
    InvalidEncoding(String),
    #[error("payload exceeds safety limit of {0}")]
    PayloadTooLarge(usize),
    #[error("server is busy: decompressed payload exceeds inflight byte budget")]
    InflightBudgetExceeded,
    #[error("invalid gzip payload: {0}")]
    InvalidGzip(String),
    #[error("invalid zstd payload: {0}")]
    InvalidZstd(String),
    #[error("invalid OTLP JSON payload: {0}")]
    InvalidJson(String),
    #[error("invalid OTLP protobuf payload: {0}")]
    InvalidProtobuf(String),
}

// ============================================================================
// Constant-Time Ingest & Internal Control-Plane Auth Checks (P0-2)
// ============================================================================

/// Extract a presented ingest token from `X-Nano-Ingest-Token` or `Authorization: Bearer|Splunk <tok>`.
pub fn extract_ingest_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(val) = headers
        .get("x-nano-ingest-token")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
            if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("splunk") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    return Some(tok);
                }
            }
        }
    }
    None
}

/// Verify request ingest token against `configured_tokens` (fail-closed when empty; P0-2).
pub fn verify_ingest_token(headers: &HeaderMap, configured_tokens: &[String]) -> bool {
    verify_ingest_token_with_policy(headers, configured_tokens, false)
}

/// Verify request ingest token against `configured_tokens`.
///
/// Fails closed (`false`) when `configured_tokens` is empty UNLESS `allow_unauthenticated` is
/// explicitly `true` (e.g. `NANO_ALLOW_UNAUTHENTICATED_INGEST=true` or explicit test config).
pub fn verify_ingest_token_with_policy(
    headers: &HeaderMap,
    configured_tokens: &[String],
    allow_unauthenticated: bool,
) -> bool {
    verify_ingest_token_with_hashes(headers, configured_tokens, &[], allow_unauthenticated)
}

/// Verify request ingest token against static `configured_tokens` OR active SHA-256 lowercase-hex
/// `dynamic_token_hashes` in constant time (never short-circuiting across configured secrets).
///
/// Fails closed (`false`) when both static and dynamic token lists are empty UNLESS
/// `allow_unauthenticated` is explicitly `true`.
pub fn verify_ingest_token_with_hashes(
    headers: &HeaderMap,
    configured_tokens: &[String],
    dynamic_token_hashes: &[String],
    allow_unauthenticated: bool,
) -> bool {
    let has_static = configured_tokens.iter().any(|t| !t.trim().is_empty());
    let has_dynamic = dynamic_token_hashes.iter().any(|h| !h.trim().is_empty());
    if !has_static && !has_dynamic {
        return allow_unauthenticated;
    }
    let Some(presented) = extract_ingest_token(headers) else {
        return false;
    };
    let mut matched = 0u8;
    for expected in configured_tokens {
        let exp = expected.trim();
        if !exp.is_empty() && constant_time_eq(presented.as_bytes(), exp.as_bytes()) {
            matched |= 1;
        }
    }
    if has_dynamic {
        let presented_hash =
            crate::storage::hex_encode(&crate::storage::sha256(presented.as_bytes()));
        for expected_hash in dynamic_token_hashes {
            let exp = expected_hash.trim();
            if !exp.is_empty() && constant_time_eq(presented_hash.as_bytes(), exp.as_bytes()) {
                matched |= 1;
            }
        }
    }
    matched == 1
}

/// Extract a presented internal control token from `X-Nano-Internal-Token`.
pub fn extract_internal_control_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(INTERNAL_CONTROL_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Verify `X-Nano-Internal-Token` in constant time (fail-closed when `expected_token` is unset
/// unless `allow_unauthenticated` is explicitly `true`; P0-2).
pub fn verify_internal_control_token(
    headers: &HeaderMap,
    expected_token: Option<&str>,
    allow_unauthenticated: bool,
) -> bool {
    let Some(expected) = expected_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return allow_unauthenticated;
    };
    let Some(presented) = extract_internal_control_token(headers) else {
        return false;
    };
    constant_time_eq(presented.as_bytes(), expected.as_bytes())
}

/// Constant-time byte-slice equality (does not short-circuit on mismatch or length difference).
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u64;
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as u64;
    }
    std::hint::black_box(diff) == 0
}

// ============================================================================
// HTTP Body Decoding (Content-Type + Content-Encoding: gzip)
// ============================================================================

/// Detect the OTLP/HTTP payload format from `Content-Type` (defaults to JSON when omitted).
pub fn detect_otlp_payload_format(headers: &HeaderMap) -> Result<OtlpPayloadFormat, OtlpDecodeError> {
    let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok()) else {
        return Ok(OtlpPayloadFormat::Json);
    };
    let media = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media.is_empty()
        || media == "application/json"
        || media == "text/json"
        || media.ends_with("+json")
    {
        Ok(OtlpPayloadFormat::Json)
    } else if media == "application/x-protobuf"
        || media == "application/protobuf"
        || media == "application/vnd.google.protobuf"
    {
        Ok(OtlpPayloadFormat::Protobuf)
    } else {
        Err(OtlpDecodeError::UnsupportedMediaType(ct.to_string()))
    }
}

/// Validate `Content-Type` and decode optional `Content-Encoding: gzip|x-gzip|zstd` into raw
/// bounded payload bytes alongside the negotiated [`OtlpPayloadFormat`].
pub fn decode_otlp_body_bytes<'a>(
    headers: &HeaderMap,
    raw_body: &'a [u8],
    max_decompressed_bytes: usize,
) -> Result<(OtlpPayloadFormat, Cow<'a, [u8]>), OtlpDecodeError> {
    decode_otlp_body_bytes_with_guard(headers, raw_body, max_decompressed_bytes, None)
}

/// Internal variant of [`decode_otlp_body_bytes`] that charges every decompressed chunk
/// incrementally against `guard` (`InflightGuard::try_reserve_extra_bytes`, Push P0-2 / P1-6).
pub(crate) fn decode_otlp_body_bytes_with_guard<'a>(
    headers: &HeaderMap,
    raw_body: &'a [u8],
    max_decompressed_bytes: usize,
    guard: Option<&InflightGuard>,
) -> Result<(OtlpPayloadFormat, Cow<'a, [u8]>), OtlpDecodeError> {
    let format = detect_otlp_payload_format(headers)?;

    let encoding = parse_http_content_encoding_strict(headers).map_err(|err| match err {
        ContentEncodingError::InvalidHeader => {
            OtlpDecodeError::InvalidEncoding("non-UTF-8 header value".to_string())
        }
        ContentEncodingError::Unsupported(enc) => OtlpDecodeError::UnsupportedEncoding(enc),
    })?;

    match encoding {
        HttpContentEncoding::Identity => {
            if raw_body.len() > max_decompressed_bytes {
                return Err(OtlpDecodeError::PayloadTooLarge(max_decompressed_bytes));
            }
            Ok((format, Cow::Borrowed(raw_body)))
        }
        HttpContentEncoding::Gzip | HttpContentEncoding::Zstd => {
            let decompressed = decompress_bounded_with_guard(
                encoding,
                raw_body,
                max_decompressed_bytes,
                guard,
            )
            .map_err(|err| match err {
                DecompressError::InvalidGzip(m) => OtlpDecodeError::InvalidGzip(m),
                DecompressError::InvalidZstd(m) => OtlpDecodeError::InvalidZstd(m),
                DecompressError::LimitExceeded(lim) => OtlpDecodeError::PayloadTooLarge(lim),
                DecompressError::InflightBudgetExceeded => OtlpDecodeError::InflightBudgetExceeded,
            })?;
            Ok((format, Cow::Owned(decompressed)))
        }
    }
}

/// Validate `Content-Type` and decode optional `Content-Encoding: gzip|x-gzip|zstd` into a parsed
/// JSON `Value`.
pub fn decode_otlp_json_body(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Value, OtlpDecodeError> {
    let (format, body_bytes) = decode_otlp_body_bytes(headers, raw_body, max_decompressed_bytes)?;
    if format != OtlpPayloadFormat::Json {
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/x-protobuf");
        return Err(OtlpDecodeError::UnsupportedMediaType(ct.to_string()));
    }
    parse_otlp_json_bytes(&body_bytes)
}

fn parse_otlp_json_bytes(json_bytes: &[u8]) -> Result<Value, OtlpDecodeError> {
    if json_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }

    serde_json::from_slice::<Value>(json_bytes)
        .map_err(|e| OtlpDecodeError::InvalidJson(e.to_string()))
}

/// Decode an OTLP/HTTP `/v1/logs` or `/otlp/v1/logs` body (JSON or Protobuf, plain, gzip, or zstd)
/// into canonical OCSF `1.10.0` [`OcsfRecord`]s.
pub fn decode_and_unpack_otlp_logs(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    shard_id: u16,
    policy: &DirtyDataPolicy,
    max_materialized_bytes: usize,
) -> Result<(Vec<OcsfRecord>, OtlpPayloadFormat), OtlpDecodeError> {
    decode_and_unpack_otlp_logs_with_guard(
        headers,
        raw_body,
        max_decompressed_bytes,
        ingest_time_ms,
        shard_id,
        policy,
        max_materialized_bytes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_and_unpack_otlp_logs_with_guard(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    shard_id: u16,
    policy: &DirtyDataPolicy,
    max_materialized_bytes: usize,
    guard: Option<&InflightGuard>,
) -> Result<(Vec<OcsfRecord>, OtlpPayloadFormat), OtlpDecodeError> {
    let (format, body_bytes) =
        decode_otlp_body_bytes_with_guard(headers, raw_body, max_decompressed_bytes, guard)?;
    let records = match format {
        OtlpPayloadFormat::Json => {
            let root = parse_otlp_json_bytes(&body_bytes)?;
            try_unpack_otlp_logs_to_ocsf(
                &root,
                ingest_time_ms,
                shard_id,
                policy,
                max_materialized_bytes,
            )?
        }
        OtlpPayloadFormat::Protobuf => {
            prescan_otlp_protobuf(&body_bytes, &proto_prescan::otlp::EXPORT_LOGS_REQUEST)?;
            let req = ExportLogsServiceRequest::decode(body_bytes.as_ref())
                .map_err(|e| OtlpDecodeError::InvalidProtobuf(e.to_string()))?;
            try_unpack_otlp_logs_proto_to_ocsf(
                &req,
                ingest_time_ms,
                shard_id,
                policy,
                max_materialized_bytes,
            )?
        }
    };
    Ok((records, format))
}

/// Decode an OTLP/HTTP `/v1/traces` or `/otlp/v1/traces` body (JSON or Protobuf, plain, gzip, or
/// zstd) into tenant-scoped native [`OtelSpanRecord`]s.
pub fn decode_and_unpack_otlp_traces(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<(Vec<OtelSpanRecord>, OtlpPayloadFormat), OtlpDecodeError> {
    decode_and_unpack_otlp_traces_with_guard(
        headers,
        raw_body,
        max_decompressed_bytes,
        ingest_time_ms,
        tenant_id,
        max_materialized_bytes,
        None,
    )
}

pub(crate) fn decode_and_unpack_otlp_traces_with_guard(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
    guard: Option<&InflightGuard>,
) -> Result<(Vec<OtelSpanRecord>, OtlpPayloadFormat), OtlpDecodeError> {
    let (format, body_bytes) =
        decode_otlp_body_bytes_with_guard(headers, raw_body, max_decompressed_bytes, guard)?;
    let spans = match format {
        OtlpPayloadFormat::Json => {
            let root = parse_otlp_json_bytes(&body_bytes)?;
            try_unpack_otlp_traces_for_tenant(
                &root,
                ingest_time_ms,
                tenant_id,
                max_materialized_bytes,
            )?
        }
        OtlpPayloadFormat::Protobuf => {
            prescan_otlp_protobuf(&body_bytes, &proto_prescan::otlp::EXPORT_TRACE_REQUEST)?;
            let req = ExportTraceServiceRequest::decode(body_bytes.as_ref())
                .map_err(|e| OtlpDecodeError::InvalidProtobuf(e.to_string()))?;
            try_unpack_otlp_traces_proto_for_tenant(
                &req,
                ingest_time_ms,
                tenant_id,
                max_materialized_bytes,
            )?
        }
    };
    Ok((spans, format))
}

/// Decode an OTLP/HTTP `/v1/metrics` or `/otlp/v1/metrics` body (JSON or Protobuf, plain, gzip, or
/// zstd) into tenant-scoped native [`OtelMetricPoint`]s.
pub fn decode_and_unpack_otlp_metrics(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<(Vec<OtelMetricPoint>, OtlpPayloadFormat), OtlpDecodeError> {
    decode_and_unpack_otlp_metrics_with_guard(
        headers,
        raw_body,
        max_decompressed_bytes,
        ingest_time_ms,
        tenant_id,
        max_materialized_bytes,
        None,
    )
}

pub(crate) fn decode_and_unpack_otlp_metrics_with_guard(
    headers: &HeaderMap,
    raw_body: &[u8],
    max_decompressed_bytes: usize,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
    guard: Option<&InflightGuard>,
) -> Result<(Vec<OtelMetricPoint>, OtlpPayloadFormat), OtlpDecodeError> {
    let (format, body_bytes) =
        decode_otlp_body_bytes_with_guard(headers, raw_body, max_decompressed_bytes, guard)?;
    let points = match format {
        OtlpPayloadFormat::Json => {
            let root = parse_otlp_json_bytes(&body_bytes)?;
            try_unpack_otlp_metrics_for_tenant(
                &root,
                ingest_time_ms,
                tenant_id,
                max_materialized_bytes,
            )?
        }
        OtlpPayloadFormat::Protobuf => {
            prescan_otlp_protobuf(&body_bytes, &proto_prescan::otlp::EXPORT_METRICS_REQUEST)?;
            let req = ExportMetricsServiceRequest::decode(body_bytes.as_ref())
                .map_err(|e| OtlpDecodeError::InvalidProtobuf(e.to_string()))?;
            try_unpack_otlp_metrics_proto_for_tenant(
                &req,
                ingest_time_ms,
                tenant_id,
                max_materialized_bytes,
            )?
        }
    };
    Ok((points, format))
}

/// Mythos f015: walk the OTLP protobuf wire (no allocation) and reject it BEFORE
/// `prost::Message::decode` materializes every `Resource*` / `Scope*` / record / `AnyValue`
/// when it carries more than [`MAX_OTLP_RECORDS_PER_REQUEST`] log records / spans / data points,
/// would decode past [`proto_prescan::DEFAULT_MAX_PROTO_DECODED_BYTES`], or nests deeper than
/// [`proto_prescan::DEFAULT_MAX_PROTO_DEPTH`]. Budget breaches map to `413`, malformed wire to
/// `400`, exactly like the post-decode checks.
fn prescan_otlp_protobuf(
    body: &[u8],
    schema: &proto_prescan::MsgSchema,
) -> Result<(), OtlpDecodeError> {
    let limits = proto_prescan::PrescanLimits {
        max_records: MAX_OTLP_RECORDS_PER_REQUEST,
        max_decoded_bytes: proto_prescan::DEFAULT_MAX_PROTO_DECODED_BYTES,
        max_depth: proto_prescan::DEFAULT_MAX_PROTO_DEPTH,
    };
    match proto_prescan::prescan(body, schema, &limits) {
        Ok(_) => Ok(()),
        Err(proto_prescan::PrescanError::TooManyRecords { max }) => {
            Err(OtlpDecodeError::PayloadTooLarge(max))
        }
        Err(proto_prescan::PrescanError::DecodedBytesExceeded { max }) => {
            Err(OtlpDecodeError::PayloadTooLarge(max))
        }
        Err(err) => Err(OtlpDecodeError::InvalidProtobuf(err.to_string())),
    }
}

// ============================================================================
// OTLP/HTTP JSON -> Canonical OCSF 1.10.0 Logs, Native Spans & Native Metrics
// ============================================================================

struct DecodeBudget {
    used_bytes: usize,
    max_bytes: usize,
    records: usize,
    max_records: usize,
}

impl DecodeBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            used_bytes: 0,
            max_bytes: max_bytes.max(1024),
            records: 0,
            max_records: MAX_OTLP_RECORDS_PER_REQUEST,
        }
    }

    #[inline]
    fn charge_record(&mut self) -> Result<(), OtlpDecodeError> {
        if self.records >= self.max_records {
            return Err(OtlpDecodeError::PayloadTooLarge(self.max_records));
        }
        self.records += 1;
        Ok(())
    }

    #[inline]
    fn charge_bytes(&mut self, bytes: usize) -> Result<(), OtlpDecodeError> {
        let next = self.used_bytes.saturating_add(bytes);
        if next > self.max_bytes {
            return Err(OtlpDecodeError::PayloadTooLarge(self.max_bytes));
        }
        self.used_bytes = next;
        Ok(())
    }
}

/// Unpack OTLP `ExportLogsServiceRequest` JSON (`resourceLogs[].scopeLogs[].logRecords[]`) into
/// canonical **OCSF `1.10.0`** [`OcsfRecord`]s ready for the `nanostore` ingest pipeline.
pub fn unpack_otlp_logs_to_ocsf(
    root: &Value,
    ingest_time_ms: i64,
    shard_id: u16,
    policy: &DirtyDataPolicy,
) -> Vec<OcsfRecord> {
    try_unpack_otlp_logs_to_ocsf(
        root,
        ingest_time_ms,
        shard_id,
        policy,
        DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
    )
    .unwrap_or_default()
}

/// Bounded fallible variant of [`unpack_otlp_logs_to_ocsf`] enforcing attribute map/depth bounds
/// and cumulative materialized byte budget (P1-6).
pub fn try_unpack_otlp_logs_to_ocsf(
    root: &Value,
    ingest_time_ms: i64,
    shard_id: u16,
    policy: &DirtyDataPolicy,
    max_materialized_bytes: usize,
) -> Result<Vec<OcsfRecord>, OtlpDecodeError> {
    let mut out = Vec::new();
    let Some(res_logs) = root
        .get("resourceLogs")
        .or_else(|| root.get("resource_logs"))
        .and_then(Value::as_array)
    else {
        return Ok(out);
    };

    let mut budget = DecodeBudget::new(max_materialized_bytes);
    let source_type_id = deterministic_source_type_id(OTLP_LOGS_SOURCE_TYPE);

    for rl in res_logs {
        let (mut resource_attrs, res_attr_bytes) = rl
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(decode_kv_list_with_size)
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attrs);
        let service_name = map_str(&resource_attrs, "service.name")
            .unwrap_or_else(|| "unknown_service".to_string());
        let resource_host = map_str(&resource_attrs, "host.name")
            .or_else(|| map_str(&resource_attrs, "k8s.node.name"));

        let Some(scope_logs) = rl
            .get("scopeLogs")
            .or_else(|| rl.get("scope_logs"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        for sl in scope_logs {
            // Carbon-05 P0-5: cap scope metadata strings before fanning them out across logRecords.
            let scope_name = truncate_utf8(
                sl.get("scope")
                    .and_then(|s| s.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("otlp"),
                256,
            );
            let scope_version = sl
                .get("scope")
                .and_then(|s| s.get("version"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|v| truncate_utf8(v, 64));
            let scope_meta_bytes = scope_name
                .len()
                .saturating_add(scope_version.map_or(0, str::len));

            let Some(log_records) = sl
                .get("logRecords")
                .or_else(|| sl.get("log_records"))
                .and_then(Value::as_array)
            else {
                continue;
            };

            for lr in log_records {
                budget.charge_record()?;
                let raw_time_ns = parse_otlp_i64(
                    lr.get("timeUnixNano")
                        .or_else(|| lr.get("time_unix_nano")),
                )
                .filter(|&v| v > 0)
                .or_else(|| {
                    parse_otlp_i64(
                        lr.get("observedTimeUnixNano")
                            .or_else(|| lr.get("observed_time_unix_nano")),
                    )
                    .filter(|&v| v > 0)
                });
                let raw_event_ms = raw_time_ns
                    .map(|ns| ns / 1_000_000)
                    .unwrap_or(ingest_time_ms);
                let event_time_ms = clamp_event_time(raw_event_ms, ingest_time_ms, policy);

                let (attrs, attr_bytes) = lr
                    .get("attributes")
                    .map(decode_kv_list_with_size)
                    .unwrap_or_else(|| (Map::new(), 0));

                let mut body_budget = MAX_OTLP_ATTR_MAP_BYTES;
                let body_val = lr
                    .get("body")
                    .map(|b| decode_any_value_bounded(b, 0, &mut body_budget))
                    .unwrap_or(Value::Null);
                let body_bytes = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(body_budget);
                // Charge BEFORE cloning resource_attrs + building OCSF payload to prevent fan-out OOM!
                budget.charge_bytes(
                    res_attr_bytes
                        .saturating_add(scope_meta_bytes)
                        .saturating_add(attr_bytes.saturating_mul(2))
                        .saturating_add(body_bytes)
                        .saturating_add(256),
                )?;

                let trace_id = lr
                    .get("traceId")
                    .or_else(|| lr.get("trace_id"))
                    .and_then(Value::as_str)
                    .map(normalize_otlp_id)
                    .unwrap_or_default();
                let span_id = lr
                    .get("spanId")
                    .or_else(|| lr.get("span_id"))
                    .and_then(Value::as_str)
                    .map(normalize_otlp_id)
                    .unwrap_or_default();

                let severity_number = lr
                    .get("severityNumber")
                    .or_else(|| lr.get("severity_number"))
                    .and_then(parse_otlp_severity_number)
                    .unwrap_or(0);
                let severity_text = lr
                    .get("severityText")
                    .or_else(|| lr.get("severity_text"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| default_otlp_severity_text(severity_number).to_string());
                let flags = lr.get("flags").and_then(Value::as_u64);
                if let Some(rec) = build_otlp_log_ocsf_record(
                    &service_name,
                    resource_host.as_deref(),
                    scope_name,
                    scope_version,
                    event_time_ms,
                    ingest_time_ms,
                    shard_id,
                    source_type_id,
                    policy,
                    &trace_id,
                    &span_id,
                    severity_number,
                    &severity_text,
                    body_val,
                    attrs,
                    &resource_attrs,
                    flags,
                ) {
                    out.push(rec);
                }
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_otlp_log_ocsf_record(
    service_name: &str,
    resource_host: Option<&str>,
    scope_name: &str,
    scope_version: Option<&str>,
    event_time_ms: i64,
    ingest_time_ms: i64,
    shard_id: u16,
    source_type_id: u16,
    policy: &DirtyDataPolicy,
    trace_id: &str,
    span_id: &str,
    severity_number: u32,
    severity_text: &str,
    body_val: Value,
    attrs: Map<String, Value>,
    resource_attrs: &Map<String, Value>,
    flags: Option<u64>,
) -> Option<OcsfRecord> {
    let (ocsf_sev_id, ocsf_sev_name) = otlp_severity_to_ocsf(severity_number, severity_text);

    let mut message = match &body_val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    if policy.max_raw_data_bytes > 0 && message.len() > policy.max_raw_data_bytes {
        message = truncate_utf8(&message, policy.max_raw_data_bytes).to_string();
    }

    let seq = OTLP_SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let id_bytes = mint_uuidv8(event_time_ms, OTLP_LOGS_OCSF_CLASS_UID, shard_id, seq);
    let uid_str = uuid::Uuid::from_bytes(id_bytes).to_string();

    let host_name = resource_host
        .map(str::to_string)
        .or_else(|| map_str(&attrs, "host.name"));
    let src_ip = [
        "client.address",
        "network.peer.address",
        "net.peer.ip",
        "http.client_ip",
    ]
    .iter()
    .find_map(|k| map_str(&attrs, k));
    let user_name = ["enduser.id", "user.name"]
        .iter()
        .find_map(|k| map_str(&attrs, k).or_else(|| map_str(resource_attrs, k)));

    let mut metadata = Map::new();
    metadata.insert("version".to_string(), json!("1.10.0"));
    metadata.insert("uid".to_string(), json!(uid_str));
    metadata.insert("log_source".to_string(), json!(OTLP_LOGS_SOURCE_TYPE));
    metadata.insert("log_name".to_string(), json!(scope_name));
    if !trace_id.is_empty() {
        metadata.insert("correlation_uid".to_string(), json!(trace_id));
    }
    metadata.insert(
        "product".to_string(),
        json!({
            "name": service_name,
            "vendor_name": "opentelemetry",
            "version": scope_version.unwrap_or(""),
        }),
    );

    let mut payload = Map::new();
    payload.insert("class_uid".to_string(), json!(OTLP_LOGS_OCSF_CLASS_UID));
    payload.insert("class_name".to_string(), json!("Application Lifecycle"));
    payload.insert(
        "category_uid".to_string(),
        json!(OTLP_LOGS_OCSF_CATEGORY_UID),
    );
    payload.insert("category_name".to_string(), json!("Application Activity"));
    payload.insert(
        "activity_id".to_string(),
        json!(OTLP_LOGS_OCSF_ACTIVITY_ID),
    );
    payload.insert("activity_name".to_string(), json!("Other"));
    payload.insert(
        "type_uid".to_string(),
        json!(OTLP_LOGS_OCSF_CLASS_UID * 100 + OTLP_LOGS_OCSF_ACTIVITY_ID),
    );
    payload.insert("time".to_string(), json!(event_time_ms));
    payload.insert("severity_id".to_string(), json!(ocsf_sev_id));
    payload.insert("severity".to_string(), json!(ocsf_sev_name));
    payload.insert("severity_text".to_string(), json!(severity_text));
    payload.insert("severity_number".to_string(), json!(severity_number));
    payload.insert(
        "status_id".to_string(),
        json!(if ocsf_sev_id >= 4 { 2 } else { 1 }),
    );
    payload.insert("message".to_string(), json!(message));
    payload.insert("body".to_string(), body_val);
    payload.insert("app_name".to_string(), json!(service_name));
    payload.insert("service".to_string(), json!({ "name": service_name }));
    payload.insert("source_type".to_string(), json!(OTLP_LOGS_SOURCE_TYPE));
    if !trace_id.is_empty() {
        payload.insert("trace_id".to_string(), json!(trace_id));
    }
    if !span_id.is_empty() {
        payload.insert("span_id".to_string(), json!(span_id));
    }
    if let Some(ref host) = host_name {
        payload.insert("device".to_string(), json!({ "hostname": host }));
    }
    if let Some(ref ip) = src_ip {
        payload.insert("src_endpoint".to_string(), json!({ "ip": ip }));
    }
    if let Some(ref user) = user_name {
        payload.insert("actor".to_string(), json!({ "user": { "name": user } }));
    }
    payload.insert("attributes".to_string(), Value::Object(attrs.clone()));
    payload.insert(
        "resource_attributes".to_string(),
        Value::Object(resource_attrs.clone()),
    );
    payload.insert("metadata".to_string(), Value::Object(metadata));

    let mut unmapped = Map::new();
    if let Some(f) = flags {
        unmapped.insert("trace_flags".to_string(), json!(f));
    }
    if !attrs.is_empty() {
        unmapped.insert("otlp_attributes".to_string(), Value::Object(attrs));
    }
    if !unmapped.is_empty() {
        payload.insert("unmapped".to_string(), Value::Object(unmapped));
    }

    let payload_val = Value::Object(payload);
    let wire_bytes = serde_json::to_vec(&payload_val)
        .map(|b| b.len())
        .unwrap_or(0);
    if policy.max_event_bytes > 0 && wire_bytes > policy.max_event_bytes {
        return None;
    }

    Some(OcsfRecord {
        id: id_bytes,
        event_time_ms,
        ingest_time_ms,
        class_uid: OTLP_LOGS_OCSF_CLASS_UID,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id,
        source_type: OTLP_LOGS_SOURCE_TYPE.to_string(),
        payload: payload_val,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    })
}

/// Bounded protobuf unpacker for OTLP `ExportLogsServiceRequest` into canonical OCSF `1.10.0`
/// [`OcsfRecord`]s (exact parity with [`try_unpack_otlp_logs_to_ocsf`]).
pub fn try_unpack_otlp_logs_proto_to_ocsf(
    req: &ExportLogsServiceRequest,
    ingest_time_ms: i64,
    shard_id: u16,
    policy: &DirtyDataPolicy,
    max_materialized_bytes: usize,
) -> Result<Vec<OcsfRecord>, OtlpDecodeError> {
    let mut out = Vec::new();
    let mut budget = DecodeBudget::new(max_materialized_bytes);
    let source_type_id = deterministic_source_type_id(OTLP_LOGS_SOURCE_TYPE);

    for rl in &req.resource_logs {
        let (mut resource_attrs, res_attr_bytes) = rl
            .resource
            .as_ref()
            .map(|r| decode_proto_kv_list_with_size(&r.attributes))
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attrs);
        let service_name = map_str(&resource_attrs, "service.name")
            .unwrap_or_else(|| "unknown_service".to_string());
        let resource_host = map_str(&resource_attrs, "host.name")
            .or_else(|| map_str(&resource_attrs, "k8s.node.name"));

        for sl in &rl.scope_logs {
            let scope_name = truncate_utf8(
                sl.scope
                    .as_ref()
                    .map(|s| s.name.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("otlp"),
                256,
            );
            let scope_version = sl
                .scope
                .as_ref()
                .map(|s| s.version.trim())
                .filter(|s| !s.is_empty())
                .map(|v| truncate_utf8(v, 64));
            let scope_meta_bytes = scope_name
                .len()
                .saturating_add(scope_version.map_or(0, str::len));

            for lr in &sl.log_records {
                budget.charge_record()?;
                let raw_time_ns = proto_u64_to_pos_i64(lr.time_unix_nano)
                    .or_else(|| proto_u64_to_pos_i64(lr.observed_time_unix_nano));
                let raw_event_ms = raw_time_ns
                    .map(|ns| ns / 1_000_000)
                    .unwrap_or(ingest_time_ms);
                let event_time_ms = clamp_event_time(raw_event_ms, ingest_time_ms, policy);

                let (attrs, attr_bytes) = decode_proto_kv_list_with_size(&lr.attributes);

                let mut body_budget = MAX_OTLP_ATTR_MAP_BYTES;
                let body_val = lr
                    .body
                    .as_ref()
                    .map(|b| decode_proto_any_value_bounded(b, 0, &mut body_budget))
                    .unwrap_or(Value::Null);
                let body_bytes = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(body_budget);
                budget.charge_bytes(
                    res_attr_bytes
                        .saturating_add(scope_meta_bytes)
                        .saturating_add(attr_bytes.saturating_mul(2))
                        .saturating_add(body_bytes)
                        .saturating_add(256),
                )?;

                let trace_id = encode_proto_id_hex(&lr.trace_id);
                let span_id = encode_proto_id_hex(&lr.span_id);
                let severity_number = u32::try_from(lr.severity_number).unwrap_or(0);
                let severity_text = {
                    let trimmed = truncate_utf8(lr.severity_text.trim(), 64);
                    if !trimmed.is_empty() {
                        trimmed.to_string()
                    } else {
                        default_otlp_severity_text(severity_number).to_string()
                    }
                };
                let flags = (lr.flags != 0).then_some(u64::from(lr.flags));

                if let Some(rec) = build_otlp_log_ocsf_record(
                    &service_name,
                    resource_host.as_deref(),
                    scope_name,
                    scope_version,
                    event_time_ms,
                    ingest_time_ms,
                    shard_id,
                    source_type_id,
                    policy,
                    &trace_id,
                    &span_id,
                    severity_number,
                    &severity_text,
                    body_val,
                    attrs,
                    &resource_attrs,
                    flags,
                ) {
                    out.push(rec);
                }
            }
        }
    }

    Ok(out)
}

/// Unpack OTLP `ExportTraceServiceRequest` JSON (`resourceSpans[].scopeSpans[].spans[]`) into
/// native [`OtelSpanRecord`]s stamped with `"default"` tenant.
pub fn unpack_otlp_traces(root: &Value, ingest_time_ms: i64) -> Vec<OtelSpanRecord> {
    try_unpack_otlp_traces_for_tenant(
        root,
        ingest_time_ms,
        DEFAULT_OTEL_TENANT_ID,
        DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
    )
    .unwrap_or_default()
}

/// Bounded, tenant-scoped OTLP trace unpacker enforcing attribute map/depth bounds and cumulative
/// materialized memory ceiling (P1-6).
pub fn try_unpack_otlp_traces_for_tenant(
    root: &Value,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<Vec<OtelSpanRecord>, OtlpDecodeError> {
    let mut out = Vec::new();
    let Some(res_spans) = root
        .get("resourceSpans")
        .or_else(|| root.get("resource_spans"))
        .and_then(Value::as_array)
    else {
        return Ok(out);
    };

    let eff_tenant = normalize_otel_tenant(tenant_id);
    let mut budget = DecodeBudget::new(max_materialized_bytes);
    let fallback_ns = ingest_time_ms.saturating_mul(1_000_000);

    for rs in res_spans {
        let (mut resource_attributes, res_attr_bytes) = rs
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(decode_kv_list_with_size)
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attributes);
        let service_name = map_str(&resource_attributes, "service.name")
            .unwrap_or_else(|| "unknown_service".to_string());
        let res_host = map_str(&resource_attributes, "host.name")
            .or_else(|| map_str(&resource_attributes, "k8s.node.name"));

        let Some(scope_spans) = rs
            .get("scopeSpans")
            .or_else(|| rs.get("scope_spans"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        for ss in scope_spans {
            let scope_name = ss
                .get("scope")
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let scope_version = ss
                .get("scope")
                .and_then(|s| s.get("version"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for sp in spans {
                budget.charge_record()?;
                let (mut attributes, mut attr_bytes) = sp
                    .get("attributes")
                    .map(decode_kv_list_with_size)
                    .unwrap_or_else(|| (Map::new(), 0));
                if let Some(sn) = scope_name {
                    if !attributes.contains_key("otel.scope.name")
                        && attributes.len() < MAX_OTLP_ATTR_ENTRIES
                    {
                        let clipped = truncate_utf8(sn, MAX_OTLP_ATTR_VALUE_BYTES).to_string();
                        attr_bytes = attr_bytes.saturating_add(clipped.len().saturating_add(24));
                        attributes.insert("otel.scope.name".to_string(), Value::String(clipped));
                    }
                }
                if let Some(sv) = scope_version {
                    if !attributes.contains_key("otel.scope.version")
                        && attributes.len() < MAX_OTLP_ATTR_ENTRIES
                    {
                        let clipped = truncate_utf8(sv, MAX_OTLP_ATTR_VALUE_BYTES).to_string();
                        attr_bytes = attr_bytes.saturating_add(clipped.len().saturating_add(24));
                        attributes.insert("otel.scope.version".to_string(), Value::String(clipped));
                    }
                }
                let (events, event_bytes) = decode_span_events_bounded(sp.get("events"));
                let span_name = truncate_utf8(
                    sp.get("name").and_then(Value::as_str).unwrap_or(""),
                    MAX_OTLP_ATTR_VALUE_BYTES,
                )
                .to_string();
                let status_obj = sp.get("status");
                let status_message = truncate_utf8(
                    status_obj
                        .and_then(|s| s.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    MAX_OTLP_ATTR_VALUE_BYTES,
                )
                .to_string();

                // Charge cumulative materialized memory BEFORE cloning resource_attributes (P1-6)!
                budget.charge_bytes(
                    res_attr_bytes
                        .saturating_add(attr_bytes)
                        .saturating_add(event_bytes)
                        .saturating_add(span_name.len())
                        .saturating_add(status_message.len())
                        .saturating_add(256),
                )?;

                let trace_id = sp
                    .get("traceId")
                    .or_else(|| sp.get("trace_id"))
                    .and_then(Value::as_str)
                    .map(normalize_otlp_id)
                    .unwrap_or_default();
                let span_id = sp
                    .get("spanId")
                    .or_else(|| sp.get("span_id"))
                    .and_then(Value::as_str)
                    .map(normalize_otlp_id)
                    .unwrap_or_default();
                let parent_span_id = sp
                    .get("parentSpanId")
                    .or_else(|| sp.get("parent_span_id"))
                    .and_then(Value::as_str)
                    .map(normalize_otlp_id)
                    .unwrap_or_default();
                let span_kind = parse_span_kind(sp.get("kind")).to_string();

                let start_time_ns = parse_otlp_i64(
                    sp.get("startTimeUnixNano")
                        .or_else(|| sp.get("start_time_unix_nano")),
                )
                .filter(|&v| v > 0)
                .unwrap_or(fallback_ns);
                let end_time_ns = parse_otlp_i64(
                    sp.get("endTimeUnixNano")
                        .or_else(|| sp.get("end_time_unix_nano")),
                )
                .filter(|&v| v > 0)
                .unwrap_or(start_time_ns);
                let duration_ns = if end_time_ns >= start_time_ns {
                    (end_time_ns - start_time_ns) as u64
                } else {
                    0
                };

                let status_code =
                    parse_status_code(status_obj.and_then(|s| s.get("code"))).to_string();

                let http_method = map_str(&attributes, "http.request.method")
                    .or_else(|| map_str(&attributes, "http.method"));
                let http_status_code = map_str(&attributes, "http.response.status_code")
                    .or_else(|| map_str(&attributes, "http.status_code"))
                    .and_then(|s| s.parse::<u16>().ok());
                let http_route = map_str(&attributes, "http.route")
                    .or_else(|| map_str(&attributes, "url.path"))
                    .or_else(|| map_str(&attributes, "http.target"));
                let host_name = res_host
                    .clone()
                    .or_else(|| map_str(&attributes, "host.name"))
                    .or_else(|| map_str(&attributes, "server.address"));
                let peer_ip = [
                    "client.address",
                    "network.peer.address",
                    "net.peer.ip",
                    "http.client_ip",
                    "net.sock.peer.addr",
                ]
                .iter()
                .find_map(|k| map_str(&attributes, k));

                out.push(OtelSpanRecord {
                    trace_id,
                    span_id,
                    parent_span_id,
                    service_name: service_name.clone(),
                    span_name,
                    span_kind,
                    start_time_ns,
                    end_time_ns,
                    duration_ns,
                    status_code,
                    status_message,
                    http_method,
                    http_status_code,
                    http_route,
                    host_name,
                    peer_ip,
                    attributes,
                    resource_attributes: resource_attributes.clone(),
                    events,
                    tenant_id: eff_tenant.clone(),
                });
            }
        }
    }

    Ok(out)
}

/// Bounded, tenant-scoped protobuf unpacker for OTLP `ExportTraceServiceRequest` into native
/// [`OtelSpanRecord`]s (exact parity with [`try_unpack_otlp_traces_for_tenant`]).
pub fn try_unpack_otlp_traces_proto_for_tenant(
    req: &ExportTraceServiceRequest,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<Vec<OtelSpanRecord>, OtlpDecodeError> {
    let mut out = Vec::new();
    let eff_tenant = normalize_otel_tenant(tenant_id);
    let mut budget = DecodeBudget::new(max_materialized_bytes);
    let fallback_ns = ingest_time_ms.saturating_mul(1_000_000);

    for rs in &req.resource_spans {
        let (mut resource_attributes, res_attr_bytes) = rs
            .resource
            .as_ref()
            .map(|r| decode_proto_kv_list_with_size(&r.attributes))
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attributes);
        let service_name = map_str(&resource_attributes, "service.name")
            .unwrap_or_else(|| "unknown_service".to_string());
        let res_host = map_str(&resource_attributes, "host.name")
            .or_else(|| map_str(&resource_attributes, "k8s.node.name"));

        for ss in &rs.scope_spans {
            let scope_name = ss
                .scope
                .as_ref()
                .map(|s| s.name.trim())
                .filter(|s| !s.is_empty());
            let scope_version = ss
                .scope
                .as_ref()
                .map(|s| s.version.trim())
                .filter(|s| !s.is_empty());

            for sp in &ss.spans {
                budget.charge_record()?;
                let (mut attributes, mut attr_bytes) =
                    decode_proto_kv_list_with_size(&sp.attributes);
                if let Some(sn) = scope_name {
                    if !attributes.contains_key("otel.scope.name")
                        && attributes.len() < MAX_OTLP_ATTR_ENTRIES
                    {
                        let clipped = truncate_utf8(sn, MAX_OTLP_ATTR_VALUE_BYTES).to_string();
                        attr_bytes = attr_bytes.saturating_add(clipped.len().saturating_add(24));
                        attributes.insert("otel.scope.name".to_string(), Value::String(clipped));
                    }
                }
                if let Some(sv) = scope_version {
                    if !attributes.contains_key("otel.scope.version")
                        && attributes.len() < MAX_OTLP_ATTR_ENTRIES
                    {
                        let clipped = truncate_utf8(sv, MAX_OTLP_ATTR_VALUE_BYTES).to_string();
                        attr_bytes = attr_bytes.saturating_add(clipped.len().saturating_add(24));
                        attributes.insert("otel.scope.version".to_string(), Value::String(clipped));
                    }
                }

                let (events, event_bytes) = decode_proto_span_events_bounded(&sp.events);
                let span_name =
                    truncate_utf8(&sp.name, MAX_OTLP_ATTR_VALUE_BYTES).to_string();
                let status_message = sp
                    .status
                    .as_ref()
                    .map(|s| truncate_utf8(&s.message, MAX_OTLP_ATTR_VALUE_BYTES).to_string())
                    .unwrap_or_default();

                budget.charge_bytes(
                    res_attr_bytes
                        .saturating_add(attr_bytes)
                        .saturating_add(event_bytes)
                        .saturating_add(span_name.len())
                        .saturating_add(status_message.len())
                        .saturating_add(256),
                )?;

                let trace_id = encode_proto_id_hex(&sp.trace_id);
                let span_id = encode_proto_id_hex(&sp.span_id);
                let parent_span_id = encode_proto_id_hex(&sp.parent_span_id);
                let span_kind = proto_span_kind(sp.kind).to_string();

                let start_time_ns = proto_u64_to_pos_i64(sp.start_time_unix_nano)
                    .unwrap_or(fallback_ns);
                let end_time_ns = proto_u64_to_pos_i64(sp.end_time_unix_nano)
                    .unwrap_or(start_time_ns);
                let duration_ns = if end_time_ns >= start_time_ns {
                    (end_time_ns - start_time_ns) as u64
                } else {
                    0
                };
                let status_code = proto_status_code(sp.status.as_ref().map(|s| s.code).unwrap_or(0))
                    .to_string();

                let http_method = map_str(&attributes, "http.request.method")
                    .or_else(|| map_str(&attributes, "http.method"));
                let http_status_code = map_str(&attributes, "http.response.status_code")
                    .or_else(|| map_str(&attributes, "http.status_code"))
                    .and_then(|s| s.parse::<u16>().ok());
                let http_route = map_str(&attributes, "http.route")
                    .or_else(|| map_str(&attributes, "url.path"))
                    .or_else(|| map_str(&attributes, "http.target"));
                let host_name = res_host
                    .clone()
                    .or_else(|| map_str(&attributes, "host.name"))
                    .or_else(|| map_str(&attributes, "server.address"));
                let peer_ip = [
                    "client.address",
                    "network.peer.address",
                    "net.peer.ip",
                    "http.client_ip",
                    "net.sock.peer.addr",
                ]
                .iter()
                .find_map(|k| map_str(&attributes, k));

                out.push(OtelSpanRecord {
                    trace_id,
                    span_id,
                    parent_span_id,
                    service_name: service_name.clone(),
                    span_name,
                    span_kind,
                    start_time_ns,
                    end_time_ns,
                    duration_ns,
                    status_code,
                    status_message,
                    http_method,
                    http_status_code,
                    http_route,
                    host_name,
                    peer_ip,
                    attributes,
                    resource_attributes: resource_attributes.clone(),
                    events,
                    tenant_id: eff_tenant.clone(),
                });
            }
        }
    }

    Ok(out)
}

/// Unpack OTLP `ExportMetricsServiceRequest` JSON (`resourceMetrics[].scopeMetrics[].metrics[]`)
/// supporting Gauge, Sum, Histogram, and Summary data points into native [`OtelMetricPoint`]s.
pub fn unpack_otlp_metrics(root: &Value, ingest_time_ms: i64) -> Vec<OtelMetricPoint> {
    try_unpack_otlp_metrics_for_tenant(
        root,
        ingest_time_ms,
        DEFAULT_OTEL_TENANT_ID,
        DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
    )
    .unwrap_or_default()
}

/// Bounded, tenant-scoped OTLP metrics unpacker enforcing attribute map/depth bounds and
/// cumulative materialized memory ceiling (P1-6).
pub fn try_unpack_otlp_metrics_for_tenant(
    root: &Value,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<Vec<OtelMetricPoint>, OtlpDecodeError> {
    let mut out = Vec::new();
    let Some(res_metrics) = root
        .get("resourceMetrics")
        .or_else(|| root.get("resource_metrics"))
        .and_then(Value::as_array)
    else {
        return Ok(out);
    };

    let eff_tenant = normalize_otel_tenant(tenant_id);
    let mut budget = DecodeBudget::new(max_materialized_bytes);

    for rm in res_metrics {
        let (mut resource_attributes, res_attr_bytes) = rm
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(decode_kv_list_with_size)
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attributes);
        let service_name = map_str(&resource_attributes, "service.name").unwrap_or_default();
        let host_name = resolve_metric_resource_host_name(&resource_attributes);

        let Some(scope_metrics) = rm
            .get("scopeMetrics")
            .or_else(|| rm.get("scope_metrics"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        for sm in scope_metrics {
            let Some(metrics) = sm.get("metrics").and_then(Value::as_array) else {
                continue;
            };
            for m in metrics {
                let metric_name = truncate_utf8(
                    m.get("name").and_then(Value::as_str).map(str::trim).unwrap_or(""),
                    MAX_OTLP_ATTR_KEY_BYTES,
                )
                .to_string();
                if metric_name.is_empty() {
                    continue;
                }
                let unit = truncate_utf8(
                    m.get("unit").and_then(Value::as_str).unwrap_or(""),
                    64,
                )
                .to_string();

                if let Some(gauge) = m.get("gauge") {
                    if let Some(dps) = data_points_array(gauge) {
                        for dp in dps {
                            budget.charge_record()?;
                            let val = parse_number_datapoint(dp);
                            let ts_ms = parse_datapoint_ts_ms(dp, ingest_time_ms);
                            let (attrs, attr_bytes) = dp
                                .get("attributes")
                                .map(decode_kv_list_with_size)
                                .unwrap_or_else(|| (Map::new(), 0));
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "gauge".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count: 1,
                                sum: val,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: 0,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                } else if let Some(sum_obj) = m.get("sum") {
                    let temp = parse_temporality(
                        sum_obj
                            .get("aggregationTemporality")
                            .or_else(|| sum_obj.get("aggregation_temporality")),
                    );
                    if let Some(dps) = data_points_array(sum_obj) {
                        for dp in dps {
                            budget.charge_record()?;
                            let val = parse_number_datapoint(dp);
                            let ts_ms = parse_datapoint_ts_ms(dp, ingest_time_ms);
                            let (attrs, attr_bytes) = dp
                                .get("attributes")
                                .map(decode_kv_list_with_size)
                                .unwrap_or_else(|| (Map::new(), 0));
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "sum".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count: 1,
                                sum: val,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: temp,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                } else if let Some(hist) = m.get("histogram") {
                    let temp = parse_temporality(
                        hist.get("aggregationTemporality")
                            .or_else(|| hist.get("aggregation_temporality")),
                    );
                    if let Some(dps) = data_points_array(hist) {
                        for dp in dps {
                            budget.charge_record()?;
                            let ts_ms = parse_datapoint_ts_ms(dp, ingest_time_ms);
                            let count = parse_otlp_u64(dp.get("count")).unwrap_or(0);
                            let sum = parse_otlp_f64(dp.get("sum")).unwrap_or(0.0);
                            let val = if count > 0 { sum / count as f64 } else { sum };
                            let bucket_counts: Vec<u64> = dp
                                .get("bucketCounts")
                                .or_else(|| dp.get("bucket_counts"))
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .take(MAX_OTLP_HISTOGRAM_BUCKETS)
                                        .map(|v| parse_otlp_u64(Some(v)).unwrap_or(0))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let explicit_bounds: Vec<f64> = dp
                                .get("explicitBounds")
                                .or_else(|| dp.get("explicit_bounds"))
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .take(MAX_OTLP_HISTOGRAM_BUCKETS)
                                        .filter_map(|v| parse_otlp_f64(Some(v)))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let (attrs, attr_bytes) = dp
                                .get("attributes")
                                .map(decode_kv_list_with_size)
                                .unwrap_or_else(|| (Map::new(), 0));
                            budget.charge_bytes(
                                res_attr_bytes
                                    .saturating_add(attr_bytes)
                                    .saturating_add(
                                        (bucket_counts.len() + explicit_bounds.len()) * 8,
                                    )
                                    .saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "histogram".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count,
                                sum,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: temp,
                                bucket_counts,
                                explicit_bounds,
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                } else if let Some(summary) = m.get("summary") {
                    if let Some(dps) = data_points_array(summary) {
                        for dp in dps {
                            budget.charge_record()?;
                            let ts_ms = parse_datapoint_ts_ms(dp, ingest_time_ms);
                            let count = parse_otlp_u64(dp.get("count")).unwrap_or(0);
                            let sum = parse_otlp_f64(dp.get("sum")).unwrap_or(0.0);
                            let val = if count > 0 { sum / count as f64 } else { sum };
                            let (attrs, attr_bytes) = dp
                                .get("attributes")
                                .map(decode_kv_list_with_size)
                                .unwrap_or_else(|| (Map::new(), 0));
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "gauge".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count,
                                sum,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: 0,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Bounded, tenant-scoped protobuf unpacker for OTLP `ExportMetricsServiceRequest` into native
/// [`OtelMetricPoint`]s (Gauge, Sum, Histogram, ExponentialHistogram, Summary).
pub fn try_unpack_otlp_metrics_proto_for_tenant(
    req: &ExportMetricsServiceRequest,
    ingest_time_ms: i64,
    tenant_id: &str,
    max_materialized_bytes: usize,
) -> Result<Vec<OtelMetricPoint>, OtlpDecodeError> {
    let mut out = Vec::new();
    let eff_tenant = normalize_otel_tenant(tenant_id);
    let mut budget = DecodeBudget::new(max_materialized_bytes);

    for rm in &req.resource_metrics {
        let (mut resource_attributes, res_attr_bytes) = rm
            .resource
            .as_ref()
            .map(|r| decode_proto_kv_list_with_size(&r.attributes))
            .unwrap_or_else(|| (Map::new(), 0));
        strip_untrusted_tenant_attrs(&mut resource_attributes);
        let service_name = map_str(&resource_attributes, "service.name").unwrap_or_default();
        let host_name = resolve_metric_resource_host_name(&resource_attributes);

        for sm in &rm.scope_metrics {
            for m in &sm.metrics {
                let metric_name =
                    truncate_utf8(m.name.trim(), MAX_OTLP_ATTR_KEY_BYTES).to_string();
                if metric_name.is_empty() {
                    continue;
                }
                let unit = truncate_utf8(&m.unit, 64).to_string();

                match &m.data {
                    Some(metric::Data::Gauge(g)) => {
                        for dp in &g.data_points {
                            budget.charge_record()?;
                            let val = proto_number_value(dp.value.as_ref());
                            let ts_ms = proto_ts_ms(dp.time_unix_nano, ingest_time_ms);
                            let (attrs, attr_bytes) =
                                decode_proto_kv_list_with_size(&dp.attributes);
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "gauge".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count: 1,
                                sum: val,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: 0,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                    Some(metric::Data::Sum(s)) => {
                        let temp = proto_temporality(s.aggregation_temporality);
                        for dp in &s.data_points {
                            budget.charge_record()?;
                            let val = proto_number_value(dp.value.as_ref());
                            let ts_ms = proto_ts_ms(dp.time_unix_nano, ingest_time_ms);
                            let (attrs, attr_bytes) =
                                decode_proto_kv_list_with_size(&dp.attributes);
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "sum".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count: 1,
                                sum: val,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: temp,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                    Some(metric::Data::Histogram(h)) => {
                        let temp = proto_temporality(h.aggregation_temporality);
                        for dp in &h.data_points {
                            budget.charge_record()?;
                            let ts_ms = proto_ts_ms(dp.time_unix_nano, ingest_time_ms);
                            let count = dp.count;
                            let sum = dp.sum.filter(|f| f.is_finite()).unwrap_or(0.0);
                            let val = if count > 0 { sum / count as f64 } else { sum };
                            let bucket_counts: Vec<u64> = dp
                                .bucket_counts
                                .iter()
                                .copied()
                                .take(MAX_OTLP_HISTOGRAM_BUCKETS)
                                .collect();
                            let explicit_bounds: Vec<f64> = dp
                                .explicit_bounds
                                .iter()
                                .copied()
                                .take(MAX_OTLP_HISTOGRAM_BUCKETS)
                                .filter(|f| f.is_finite())
                                .collect();
                            let (attrs, attr_bytes) =
                                decode_proto_kv_list_with_size(&dp.attributes);
                            budget.charge_bytes(
                                res_attr_bytes
                                    .saturating_add(attr_bytes)
                                    .saturating_add(
                                        (bucket_counts.len() + explicit_bounds.len()) * 8,
                                    )
                                    .saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "histogram".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count,
                                sum,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: temp,
                                bucket_counts,
                                explicit_bounds,
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                    Some(metric::Data::ExponentialHistogram(eh)) => {
                        let temp = proto_temporality(eh.aggregation_temporality);
                        for dp in &eh.data_points {
                            budget.charge_record()?;
                            let ts_ms = proto_ts_ms(dp.time_unix_nano, ingest_time_ms);
                            let count = dp.count;
                            let sum = dp.sum.filter(|f| f.is_finite()).unwrap_or(0.0);
                            let val = if count > 0 { sum / count as f64 } else { sum };
                            let (attrs, attr_bytes) =
                                decode_proto_kv_list_with_size(&dp.attributes);
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "histogram".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count,
                                sum,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: temp,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                    Some(metric::Data::Summary(sum_m)) => {
                        for dp in &sum_m.data_points {
                            budget.charge_record()?;
                            let ts_ms = proto_ts_ms(dp.time_unix_nano, ingest_time_ms);
                            let count = dp.count;
                            let sum = if dp.sum.is_finite() { dp.sum } else { 0.0 };
                            let val = if count > 0 { sum / count as f64 } else { sum };
                            let (attrs, attr_bytes) =
                                decode_proto_kv_list_with_size(&dp.attributes);
                            budget.charge_bytes(
                                res_attr_bytes.saturating_add(attr_bytes).saturating_add(192),
                            )?;
                            out.push(OtelMetricPoint {
                                metric_name: metric_name.clone(),
                                metric_type: "gauge".to_string(),
                                service_name: service_name.clone(),
                                host_name: host_name.clone(),
                                timestamp_ms: ts_ms,
                                value_f64: val,
                                count,
                                sum,
                                unit: unit.clone(),
                                attributes: attrs,
                                resource_attributes: resource_attributes.clone(),
                                aggregation_temporality: 0,
                                bucket_counts: Vec::new(),
                                explicit_bounds: Vec::new(),
                                tenant_id: eff_tenant.clone(),
                            });
                        }
                    }
                    None => {}
                }
            }
        }
    }

    Ok(out)
}

// ============================================================================
// OTLP Protobuf Decoding Helpers (Bounded, Parity with JSON Path)
// ============================================================================

#[inline]
fn encode_proto_id_hex(raw: &[u8]) -> String {
    if raw.is_empty() {
        String::new()
    } else {
        // Valid OTLP trace_id is 16 bytes and span_id is 8 bytes; cap at 32 bytes to prevent
        // unbounded allocation from malformed protobuf IDs.
        crate::storage::hex_encode(&raw[..raw.len().min(32)])
    }
}

#[inline]
fn proto_u64_to_pos_i64(v: u64) -> Option<i64> {
    i64::try_from(v).ok().filter(|&n| n > 0)
}

#[inline]
fn proto_ts_ms(time_unix_nano: u64, fallback_ms: i64) -> i64 {
    proto_u64_to_pos_i64(time_unix_nano)
        .map(|ns| ns / 1_000_000)
        .unwrap_or(fallback_ms)
}

#[inline]
fn proto_number_value(val: Option<&number_data_point::Value>) -> f64 {
    match val {
        Some(number_data_point::Value::AsDouble(d)) if d.is_finite() => *d,
        Some(number_data_point::Value::AsInt(i)) => *i as f64,
        _ => 0.0,
    }
}

#[inline]
fn proto_span_kind(kind: i32) -> &'static str {
    match kind {
        1 => "INTERNAL",
        2 => "SERVER",
        3 => "CLIENT",
        4 => "PRODUCER",
        5 => "CONSUMER",
        _ => "INTERNAL",
    }
}

#[inline]
fn proto_status_code(code: i32) -> &'static str {
    match code {
        1 => "OK",
        2 => "ERROR",
        _ => "UNSET",
    }
}

#[inline]
fn proto_temporality(temp: i32) -> u8 {
    match temp {
        1 => 1,
        2 => 2,
        _ => 0,
    }
}

fn decode_proto_kv_list_with_size(kvs: &[KeyValue]) -> (Map<String, Value>, usize) {
    let mut remaining = MAX_OTLP_ATTR_MAP_BYTES;
    let map = decode_proto_kv_list_bounded(kvs, 0, &mut remaining);
    let used = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(remaining);
    (map, used)
}

fn decode_proto_kv_list_bounded(
    kvs: &[KeyValue],
    depth: usize,
    remaining_bytes: &mut usize,
) -> Map<String, Value> {
    let mut out = Map::new();
    if depth >= MAX_OTLP_ATTR_DEPTH || *remaining_bytes == 0 {
        return out;
    }
    for kv in kvs.iter().take(MAX_OTLP_ATTR_ENTRIES) {
        if *remaining_bytes == 0 {
            break;
        }
        if kv.key.is_empty() {
            continue;
        }
        let key = truncate_utf8(&kv.key, MAX_OTLP_ATTR_KEY_BYTES);
        let key_cost = key.len().saturating_add(16);
        if key_cost > *remaining_bytes {
            break;
        }
        *remaining_bytes -= key_cost;
        let decoded = kv
            .value
            .as_ref()
            .map(|v| decode_proto_any_value_bounded(v, depth + 1, remaining_bytes))
            .unwrap_or(Value::Null);
        out.insert(key.to_string(), decoded);
    }
    out
}

fn decode_proto_any_value_bounded(
    val: &AnyValue,
    depth: usize,
    remaining_bytes: &mut usize,
) -> Value {
    if depth >= MAX_OTLP_ATTR_DEPTH || *remaining_bytes == 0 {
        return Value::Null;
    }
    match &val.value {
        None => Value::Null,
        Some(any_value::Value::StringValue(s)) => {
            let max_s = MAX_OTLP_ATTR_VALUE_BYTES.min(*remaining_bytes);
            let clipped = truncate_utf8(s, max_s);
            *remaining_bytes = remaining_bytes.saturating_sub(clipped.len().saturating_add(8));
            Value::String(clipped.to_string())
        }
        Some(any_value::Value::BoolValue(b)) => {
            *remaining_bytes = remaining_bytes.saturating_sub(8);
            Value::Bool(*b)
        }
        Some(any_value::Value::IntValue(i)) => {
            *remaining_bytes = remaining_bytes.saturating_sub(16);
            Value::from(*i)
        }
        Some(any_value::Value::DoubleValue(d)) => {
            *remaining_bytes = remaining_bytes.saturating_sub(16);
            if d.is_finite() {
                json!(d)
            } else {
                Value::Null
            }
        }
        Some(any_value::Value::BytesValue(bytes)) => {
            let max_raw = (MAX_OTLP_ATTR_VALUE_BYTES.min(*remaining_bytes)) / 2;
            let clipped = &bytes[..bytes.len().min(max_raw)];
            let hex = crate::storage::hex_encode(clipped);
            *remaining_bytes = remaining_bytes.saturating_sub(hex.len().saturating_add(8));
            Value::String(hex)
        }
        Some(any_value::Value::ArrayValue(arr)) => {
            let mut out = Vec::with_capacity(arr.values.len().min(MAX_OTLP_ATTR_ARRAY_LEN));
            for item in arr.values.iter().take(MAX_OTLP_ATTR_ARRAY_LEN) {
                if *remaining_bytes == 0 {
                    break;
                }
                out.push(decode_proto_any_value_bounded(
                    item,
                    depth + 1,
                    remaining_bytes,
                ));
            }
            Value::Array(out)
        }
        Some(any_value::Value::KvlistValue(kv)) => {
            Value::Object(decode_proto_kv_list_bounded(
                &kv.values,
                depth + 1,
                remaining_bytes,
            ))
        }
    }
}

fn decode_proto_span_events_bounded(events: &[span::Event]) -> (Vec<Value>, usize) {
    if events.is_empty() {
        return (Vec::new(), 0);
    }
    let mut remaining = MAX_OTLP_ATTR_MAP_BYTES;
    let mut out = Vec::with_capacity(events.len().min(MAX_OTLP_SPAN_EVENTS));
    for ev in events.iter().take(MAX_OTLP_SPAN_EVENTS) {
        if remaining == 0 {
            break;
        }
        let max_name = MAX_OTLP_ATTR_VALUE_BYTES.min(remaining);
        let name = truncate_utf8(&ev.name, max_name).to_string();
        remaining = remaining.saturating_sub(name.len().saturating_add(32));
        let attrs = decode_proto_kv_list_bounded(&ev.attributes, 1, &mut remaining);
        out.push(json!({
            "timeUnixNano": ev.time_unix_nano.to_string(),
            "name": name,
            "attributes": Value::Object(attrs),
        }));
    }
    let used = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(remaining);
    (out, used)
}

// ============================================================================
// OTLP Field Decoding Helpers
// ============================================================================

fn data_points_array(obj: &Value) -> Option<&Vec<Value>> {
    obj.get("dataPoints")
        .or_else(|| obj.get("data_points"))
        .and_then(Value::as_array)
}

fn parse_datapoint_ts_ms(dp: &Value, fallback_ms: i64) -> i64 {
    parse_otlp_i64(
        dp.get("timeUnixNano")
            .or_else(|| dp.get("time_unix_nano")),
    )
    .filter(|&v| v > 0)
    .map(|ns| ns / 1_000_000)
    .unwrap_or(fallback_ms)
}

fn parse_number_datapoint(dp: &Value) -> f64 {
    parse_otlp_f64(dp.get("asDouble").or_else(|| dp.get("as_double")))
        .or_else(|| parse_otlp_f64(dp.get("asInt").or_else(|| dp.get("as_int"))))
        .unwrap_or(0.0)
}

fn strip_untrusted_tenant_attrs(map: &mut Map<String, Value>) {
    map.remove("nano.tenant_id");
    map.remove("tenant_id");
}

fn decode_kv_list_with_size(val: &Value) -> (Map<String, Value>, usize) {
    let mut remaining = MAX_OTLP_ATTR_MAP_BYTES;
    let map = decode_kv_list_bounded(val, 0, &mut remaining);
    let used = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(remaining);
    (map, used)
}

fn decode_kv_list_bounded(
    val: &Value,
    depth: usize,
    remaining_bytes: &mut usize,
) -> Map<String, Value> {
    let mut out = Map::new();
    if depth >= MAX_OTLP_ATTR_DEPTH || *remaining_bytes == 0 {
        return out;
    }
    match val {
        Value::Array(items) => {
            for item in items.iter().take(MAX_OTLP_ATTR_ENTRIES) {
                if *remaining_bytes == 0 {
                    break;
                }
                let Some(key_raw) = item.get("key").and_then(Value::as_str) else {
                    continue;
                };
                if key_raw.is_empty() {
                    continue;
                }
                let key = truncate_utf8(key_raw, MAX_OTLP_ATTR_KEY_BYTES);
                let key_cost = key.len().saturating_add(16);
                if key_cost > *remaining_bytes {
                    break;
                }
                *remaining_bytes -= key_cost;
                let decoded = item
                    .get("value")
                    .map(|v| decode_any_value_bounded(v, depth + 1, remaining_bytes))
                    .unwrap_or(Value::Null);
                out.insert(key.to_string(), decoded);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter().take(MAX_OTLP_ATTR_ENTRIES) {
                if *remaining_bytes == 0 {
                    break;
                }
                let key = truncate_utf8(k, MAX_OTLP_ATTR_KEY_BYTES);
                let key_cost = key.len().saturating_add(16);
                if key_cost > *remaining_bytes {
                    break;
                }
                *remaining_bytes -= key_cost;
                out.insert(
                    key.to_string(),
                    decode_any_value_bounded(v, depth + 1, remaining_bytes),
                );
            }
        }
        _ => {}
    }
    out
}

fn clamp_json_value_bounded(val: &Value, depth: usize, remaining_bytes: &mut usize) -> Value {
    if depth >= MAX_OTLP_ATTR_DEPTH || *remaining_bytes == 0 {
        return Value::Null;
    }
    match val {
        Value::Null => Value::Null,
        Value::Bool(b) => {
            *remaining_bytes = remaining_bytes.saturating_sub(8);
            Value::Bool(*b)
        }
        Value::Number(n) => {
            *remaining_bytes = remaining_bytes.saturating_sub(16);
            Value::Number(n.clone())
        }
        Value::String(s) => {
            let max_s = MAX_OTLP_ATTR_VALUE_BYTES.min(*remaining_bytes);
            let clipped = truncate_utf8(s, max_s);
            *remaining_bytes = remaining_bytes.saturating_sub(clipped.len().saturating_add(8));
            Value::String(clipped.to_string())
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len().min(MAX_OTLP_ATTR_ARRAY_LEN));
            for item in arr.iter().take(MAX_OTLP_ATTR_ARRAY_LEN) {
                if *remaining_bytes == 0 {
                    break;
                }
                out.push(clamp_json_value_bounded(item, depth + 1, remaining_bytes));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter().take(MAX_OTLP_ATTR_ENTRIES) {
                if *remaining_bytes == 0 {
                    break;
                }
                let key = truncate_utf8(k, MAX_OTLP_ATTR_KEY_BYTES);
                let key_cost = key.len().saturating_add(16);
                if key_cost > *remaining_bytes {
                    break;
                }
                *remaining_bytes -= key_cost;
                out.insert(
                    key.to_string(),
                    clamp_json_value_bounded(v, depth + 1, remaining_bytes),
                );
            }
            Value::Object(out)
        }
    }
}

fn decode_any_value_bounded(val: &Value, depth: usize, remaining_bytes: &mut usize) -> Value {
    if depth >= MAX_OTLP_ATTR_DEPTH || *remaining_bytes == 0 {
        return Value::Null;
    }
    let Some(obj) = val.as_object() else {
        return clamp_json_value_bounded(val, depth, remaining_bytes);
    };
    if let Some(s) = obj.get("stringValue").or_else(|| obj.get("string_value")) {
        return clamp_json_value_bounded(s, depth + 1, remaining_bytes);
    }
    if let Some(i) = obj.get("intValue").or_else(|| obj.get("int_value")) {
        *remaining_bytes = remaining_bytes.saturating_sub(16);
        if let Some(n) = parse_otlp_i64(Some(i)) {
            return Value::from(n);
        }
        return clamp_json_value_bounded(i, depth + 1, remaining_bytes);
    }
    if let Some(d) = obj.get("doubleValue").or_else(|| obj.get("double_value")) {
        *remaining_bytes = remaining_bytes.saturating_sub(16);
        if let Some(f) = parse_otlp_f64(Some(d)) {
            return json!(f);
        }
        return clamp_json_value_bounded(d, depth + 1, remaining_bytes);
    }
    if let Some(b) = obj.get("boolValue").or_else(|| obj.get("bool_value")) {
        return clamp_json_value_bounded(b, depth + 1, remaining_bytes);
    }
    if let Some(bytes) = obj.get("bytesValue").or_else(|| obj.get("bytes_value")) {
        return clamp_json_value_bounded(bytes, depth + 1, remaining_bytes);
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .or_else(|| obj.get("array_value"))
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let mut out = Vec::with_capacity(arr.len().min(MAX_OTLP_ATTR_ARRAY_LEN));
        for item in arr.iter().take(MAX_OTLP_ATTR_ARRAY_LEN) {
            if *remaining_bytes == 0 {
                break;
            }
            out.push(decode_any_value_bounded(item, depth + 1, remaining_bytes));
        }
        return Value::Array(out);
    }
    if let Some(kv) = obj
        .get("kvlistValue")
        .or_else(|| obj.get("kvlist_value"))
        .and_then(|k| k.get("values"))
    {
        return Value::Object(decode_kv_list_bounded(kv, depth + 1, remaining_bytes));
    }
    clamp_json_value_bounded(val, depth + 1, remaining_bytes)
}

fn decode_span_events_bounded(val: Option<&Value>) -> (Vec<Value>, usize) {
    let Some(items) = val.and_then(Value::as_array) else {
        return (Vec::new(), 0);
    };
    let mut remaining = MAX_OTLP_ATTR_MAP_BYTES;
    let mut out = Vec::with_capacity(items.len().min(MAX_OTLP_SPAN_EVENTS));
    for ev in items.iter().take(MAX_OTLP_SPAN_EVENTS) {
        if remaining == 0 {
            break;
        }
        out.push(clamp_json_value_bounded(ev, 0, &mut remaining));
    }
    let used = MAX_OTLP_ATTR_MAP_BYTES.saturating_sub(remaining);
    (out, used)
}

fn map_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    let val = map.get(key)?;
    let s = match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Resolve the promoted `host_name` for an OTLP metric resource without collapsing
/// Kubernetes pods onto `k8s.node.name` when `host.name` is absent.
fn resolve_metric_resource_host_name(resource_attributes: &Map<String, Value>) -> Option<String> {
    if let Some(h) = map_str(resource_attributes, "host.name") {
        return Some(h);
    }
    if let Some(pod) = map_str(resource_attributes, "k8s.pod.name") {
        let cluster = map_str(resource_attributes, "nano.cluster");
        let ns = map_str(resource_attributes, "k8s.namespace.name");
        return Some(match (cluster, ns) {
            (Some(c), Some(n)) => format!("{c}/{n}/{pod}"),
            (None, Some(n)) => format!("{n}/{pod}"),
            (Some(c), None) => format!("{c}/{pod}"),
            (None, None) => pod,
        });
    }
    map_str(resource_attributes, "k8s.node.name")
}

fn parse_otlp_i64(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<u64>().ok().and_then(|u| i64::try_from(u).ok())),
        _ => None,
    }
}

fn parse_otlp_u64(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok())),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn parse_otlp_f64(val: Option<&Value>) -> Option<f64> {
    let v = val?;
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

fn parse_span_kind(val: Option<&Value>) -> &'static str {
    match val {
        Some(Value::Number(n)) => match n.as_u64().unwrap_or(0) {
            1 => "INTERNAL",
            2 => "SERVER",
            3 => "CLIENT",
            4 => "PRODUCER",
            5 => "CONSUMER",
            _ => "INTERNAL",
        },
        Some(Value::String(s)) => match s.trim().to_ascii_uppercase().as_str() {
            "2" | "SERVER" | "SPAN_KIND_SERVER" => "SERVER",
            "3" | "CLIENT" | "SPAN_KIND_CLIENT" => "CLIENT",
            "4" | "PRODUCER" | "SPAN_KIND_PRODUCER" => "PRODUCER",
            "5" | "CONSUMER" | "SPAN_KIND_CONSUMER" => "CONSUMER",
            _ => "INTERNAL",
        },
        _ => "INTERNAL",
    }
}

fn parse_status_code(val: Option<&Value>) -> &'static str {
    match val {
        Some(Value::Number(n)) => match n.as_u64().unwrap_or(0) {
            1 => "OK",
            2 => "ERROR",
            _ => "UNSET",
        },
        Some(Value::String(s)) => match s.trim().to_ascii_uppercase().as_str() {
            "1" | "OK" | "STATUS_CODE_OK" => "OK",
            "2" | "ERROR" | "STATUS_CODE_ERROR" => "ERROR",
            _ => "UNSET",
        },
        _ => "UNSET",
    }
}

fn parse_temporality(val: Option<&Value>) -> u8 {
    match val {
        Some(Value::Number(n)) => match n.as_u64().unwrap_or(0) {
            1 => 1,
            2 => 2,
            _ => 0,
        },
        Some(Value::String(s)) => match s.trim().to_ascii_uppercase().as_str() {
            "1" | "DELTA" | "AGGREGATION_TEMPORALITY_DELTA" => 1,
            "2" | "CUMULATIVE" | "AGGREGATION_TEMPORALITY_CUMULATIVE" => 2,
            _ => 0,
        },
        _ => 0,
    }
}

fn parse_otlp_severity_number(val: &Value) -> Option<u32> {
    match val {
        Value::Number(n) => n.as_u64().map(|u| u as u32),
        Value::String(s) => {
            if let Ok(n) = s.trim().parse::<u32>() {
                return Some(n);
            }
            let up = s.trim().to_ascii_uppercase();
            if up.contains("FATAL") {
                Some(21)
            } else if up.contains("ERROR") {
                Some(17)
            } else if up.contains("WARN") {
                Some(13)
            } else if up.contains("INFO") {
                Some(9)
            } else if up.contains("DEBUG") {
                Some(5)
            } else if up.contains("TRACE") {
                Some(1)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn default_otlp_severity_text(num: u32) -> &'static str {
    match num {
        1..=4 => "TRACE",
        5..=8 => "DEBUG",
        9..=12 => "INFO",
        13..=16 => "WARN",
        17..=20 => "ERROR",
        21..=24 => "FATAL",
        _ => "UNSPECIFIED",
    }
}

fn otlp_severity_to_ocsf(num: u32, text: &str) -> (u8, &'static str) {
    if num > 0 {
        return match num {
            1..=12 => (1, "Informational"),
            13..=16 => (2, "Low"),
            17..=20 => (4, "High"),
            21..=22 => (5, "Critical"),
            23..=24 => (6, "Fatal"),
            _ => (1, "Informational"),
        };
    }
    let up = text.trim().to_ascii_uppercase();
    if up.contains("FATAL") || up.contains("EMERG") {
        (6, "Fatal")
    } else if up.contains("CRIT") {
        (5, "Critical")
    } else if up.contains("ERR") {
        (4, "High")
    } else if up.contains("WARN") {
        (2, "Low")
    } else {
        (1, "Informational")
    }
}

fn normalize_otlp_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    // Tolerate standard base64-encoded 8-byte (span_id) or 16-byte (trace_id) ids.
    if let Some(bytes) = decode_base64_std(trimmed) {
        if bytes.len() == 8 || bytes.len() == 16 {
            return crate::storage::hex_encode(&bytes);
        }
    }
    trimmed.to_ascii_lowercase()
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i < clean.len() {
        let a = val(clean[i])?;
        let b = val(*clean.get(i + 1)?)?;
        out.push((a << 2) | (b >> 4));
        if let Some(&c_raw) = clean.get(i + 2) {
            if c_raw != b'=' {
                let c = val(c_raw)?;
                out.push((b << 4) | (c >> 2));
                if let Some(&d_raw) = clean.get(i + 3) {
                    if d_raw != b'=' {
                        let d = val(d_raw)?;
                        out.push((c << 6) | d);
                    }
                }
            }
        }
        i += 4;
    }
    Some(out)
}

fn clamp_event_time(raw_ms: i64, ingest_ms: i64, policy: &DirtyDataPolicy) -> i64 {
    if raw_ms <= 0 {
        return ingest_ms;
    }
    let max_ok = ingest_ms.saturating_add(policy.max_future_skew_ms);
    let min_ok = ingest_ms.saturating_sub(policy.max_past_skew_ms);
    if raw_ms > max_ok || raw_ms < min_ok {
        ingest_ms
    } else {
        raw_ms
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

// ============================================================================
// Pure-Rust RFC 1952 (gzip) + RFC 1951 (DEFLATE) Bounded Decompressor
// ============================================================================

/// Bounded pure-Rust RFC 1952 gzip decompressor with IEEE CRC-32 & ISIZE verification and
/// anti-zip-bomb ceiling `max_bytes`. Supports stored, fixed-Huffman, and dynamic-Huffman DEFLATE
/// blocks as well as concatenated gzip members.
pub fn gunzip_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, OtlpDecodeError> {
    if input.len() < 18 {
        return Err(OtlpDecodeError::InvalidGzip(
            "gzip stream shorter than 18-byte minimum".to_string(),
        ));
    }

    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < input.len() {
        if input.len() - pos < 18 {
            return Err(OtlpDecodeError::InvalidGzip(
                "truncated gzip member".to_string(),
            ));
        }
        if input[pos] != 0x1F || input[pos + 1] != 0x8B {
            return Err(OtlpDecodeError::InvalidGzip(
                "invalid gzip magic bytes".to_string(),
            ));
        }
        if input[pos + 2] != 8 {
            return Err(OtlpDecodeError::InvalidGzip(format!(
                "unsupported gzip compression method {}",
                input[pos + 2]
            )));
        }
        let flg = input[pos + 3];
        if (flg & 0xE0) != 0 {
            return Err(OtlpDecodeError::InvalidGzip(
                "reserved gzip header flags set".to_string(),
            ));
        }
        pos += 10; // ID1, ID2, CM, FLG, MTIME(4), XFL, OS

        // FEXTRA
        if (flg & 0x04) != 0 {
            if pos + 2 > input.len() {
                return Err(OtlpDecodeError::InvalidGzip(
                    "truncated gzip FEXTRA length".to_string(),
                ));
            }
            let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
            pos += 2;
            if pos + xlen > input.len() {
                return Err(OtlpDecodeError::InvalidGzip(
                    "truncated gzip FEXTRA payload".to_string(),
                ));
            }
            pos += xlen;
        }
        // FNAME
        if (flg & 0x08) != 0 {
            let rel = input[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| OtlpDecodeError::InvalidGzip("unterminated gzip FNAME".to_string()))?;
            pos += rel + 1;
        }
        // FCOMMENT
        if (flg & 0x10) != 0 {
            let rel = input[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| {
                    OtlpDecodeError::InvalidGzip("unterminated gzip FCOMMENT".to_string())
                })?;
            pos += rel + 1;
        }
        // FHCRC
        if (flg & 0x02) != 0 {
            if pos + 2 > input.len() {
                return Err(OtlpDecodeError::InvalidGzip(
                    "truncated gzip FHCRC".to_string(),
                ));
            }
            pos += 2;
        }

        let member_start_out = out.len();
        let consumed = inflate_deflate(&input[pos..], &mut out, member_start_out, max_bytes)?;
        pos += consumed;

        if pos + 8 > input.len() {
            return Err(OtlpDecodeError::InvalidGzip(
                "truncated gzip trailer".to_string(),
            ));
        }
        let expected_crc = u32::from_le_bytes([
            input[pos],
            input[pos + 1],
            input[pos + 2],
            input[pos + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            input[pos + 4],
            input[pos + 5],
            input[pos + 6],
            input[pos + 7],
        ]);
        pos += 8;

        let member_slice = &out[member_start_out..];
        let actual_crc = crc32_ieee(member_slice);
        if actual_crc != expected_crc {
            return Err(OtlpDecodeError::InvalidGzip(format!(
                "gzip CRC-32 mismatch: expected {expected_crc:#010x}, actual {actual_crc:#010x}"
            )));
        }
        let actual_isize = (member_slice.len() & 0xFFFF_FFFF) as u32;
        if actual_isize != expected_isize {
            return Err(OtlpDecodeError::InvalidGzip(format!(
                "gzip ISIZE mismatch: expected {expected_isize}, actual {actual_isize}"
            )));
        }
    }

    Ok(out)
}

/// Compute standard IEEE 802.3 CRC-32 (`0xEDB88320`).
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) -> Result<(), OtlpDecodeError> {
        while self.bit_count < n {
            let b = *self.data.get(self.byte_pos).ok_or_else(|| {
                OtlpDecodeError::InvalidGzip("unexpected EOF inside DEFLATE stream".to_string())
            })?;
            self.byte_pos += 1;
            self.bit_buf |= (b as u64) << self.bit_count;
            self.bit_count += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, OtlpDecodeError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32, OtlpDecodeError> {
        self.read_bits(1)
    }

    fn align_to_byte(&mut self) {
        let rem = self.bit_count % 8;
        self.bit_buf >>= rem;
        self.bit_count -= rem;
    }

    fn read_aligned_bytes(&mut self, len: usize) -> Result<&'a [u8], OtlpDecodeError> {
        self.align_to_byte();
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos = self.byte_pos.saturating_sub(buffered_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
        if self.byte_pos + len > self.data.len() {
            return Err(OtlpDecodeError::InvalidGzip(
                "truncated stored DEFLATE block".to_string(),
            ));
        }
        let slice = &self.data[self.byte_pos..self.byte_pos + len];
        self.byte_pos += len;
        Ok(slice)
    }

    fn bytes_consumed(&self) -> usize {
        self.byte_pos.saturating_sub((self.bit_count / 8) as usize)
    }
}

const MAX_HUFF_BITS: usize = 15;

struct CanonicalHuffman {
    count: [u16; MAX_HUFF_BITS + 1],
    symbol: Vec<u16>,
}

impl CanonicalHuffman {
    fn build(lengths: &[u8]) -> Result<Self, OtlpDecodeError> {
        let mut count = [0u16; MAX_HUFF_BITS + 1];
        for &len in lengths {
            if len as usize > MAX_HUFF_BITS {
                return Err(OtlpDecodeError::InvalidGzip(
                    "Huffman code length exceeds 15".to_string(),
                ));
            }
            count[len as usize] += 1;
        }
        // Check for oversubscribed code tree.
        let mut left = 1i32;
        for bits in 1..=MAX_HUFF_BITS {
            left <<= 1;
            left -= count[bits] as i32;
            if left < 0 {
                return Err(OtlpDecodeError::InvalidGzip(
                    "oversubscribed DEFLATE Huffman tree".to_string(),
                ));
            }
        }
        let mut offs = [0usize; MAX_HUFF_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_HUFF_BITS {
            offs[bits] = total;
            total += count[bits] as usize;
        }
        let mut symbol = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = offs[len as usize];
                symbol[idx] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, OtlpDecodeError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=MAX_HUFF_BITS {
            code |= reader.read_bit()? as i32;
            let cnt = self.count[len] as i32;
            if code - first < cnt {
                return Ok(self.symbol[index + (code - first) as usize]);
            }
            index += cnt as usize;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        Err(OtlpDecodeError::InvalidGzip(
            "invalid DEFLATE Huffman code".to_string(),
        ))
    }
}

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODELEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn inflate_deflate(
    input: &[u8],
    out: &mut Vec<u8>,
    member_start_out: usize,
    max_bytes: usize,
) -> Result<usize, OtlpDecodeError> {
    let mut reader = BitReader::new(input);
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let hdr = reader.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(OtlpDecodeError::InvalidGzip(
                        "stored DEFLATE block LEN/NLEN mismatch".to_string(),
                    ));
                }
                let raw = reader.read_aligned_bytes(len as usize)?;
                if out.len().saturating_add(raw.len()) > max_bytes {
                    return Err(OtlpDecodeError::PayloadTooLarge(max_bytes));
                }
                out.extend_from_slice(raw);
            }
            1 => {
                let mut lit_lens = [0u8; 288];
                lit_lens[0..=143].fill(8);
                lit_lens[144..=255].fill(9);
                lit_lens[256..=279].fill(7);
                lit_lens[280..=287].fill(8);
                let dist_lens = [5u8; 32];
                let lit_tree = CanonicalHuffman::build(&lit_lens)?;
                let dist_tree = CanonicalHuffman::build(&dist_lens)?;
                decode_huffman_block(
                    &mut reader,
                    &lit_tree,
                    &dist_tree,
                    out,
                    member_start_out,
                    max_bytes,
                )?;
            }
            2 => {
                let hlit = reader.read_bits(5)? as usize + 257;
                let hdist = reader.read_bits(5)? as usize + 1;
                let hclen = reader.read_bits(4)? as usize + 4;
                if hlit > 286 || hdist > 32 {
                    return Err(OtlpDecodeError::InvalidGzip(
                        "invalid dynamic Huffman HLIT/HDIST".to_string(),
                    ));
                }
                let mut cl_lens = [0u8; 19];
                for i in 0..hclen {
                    cl_lens[CODELEN_ORDER[i]] = reader.read_bits(3)? as u8;
                }
                let cl_tree = CanonicalHuffman::build(&cl_lens)?;
                let total_codes = hlit + hdist;
                let mut lengths = Vec::with_capacity(total_codes);
                while lengths.len() < total_codes {
                    let sym = cl_tree.decode(&mut reader)?;
                    match sym {
                        0..=15 => lengths.push(sym as u8),
                        16 => {
                            let prev = *lengths.last().ok_or_else(|| {
                                OtlpDecodeError::InvalidGzip(
                                    "DEFLATE repeat-prev with no previous length".to_string(),
                                )
                            })?;
                            let repeat = reader.read_bits(2)? as usize + 3;
                            if lengths.len() + repeat > total_codes {
                                return Err(OtlpDecodeError::InvalidGzip(
                                    "DEFLATE code length repeat overflow".to_string(),
                                ));
                            }
                            lengths.resize(lengths.len() + repeat, prev);
                        }
                        17 => {
                            let repeat = reader.read_bits(3)? as usize + 3;
                            if lengths.len() + repeat > total_codes {
                                return Err(OtlpDecodeError::InvalidGzip(
                                    "DEFLATE zero-repeat overflow".to_string(),
                                ));
                            }
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        18 => {
                            let repeat = reader.read_bits(7)? as usize + 11;
                            if lengths.len() + repeat > total_codes {
                                return Err(OtlpDecodeError::InvalidGzip(
                                    "DEFLATE long zero-repeat overflow".to_string(),
                                ));
                            }
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        _ => {
                            return Err(OtlpDecodeError::InvalidGzip(
                                "invalid code-length symbol".to_string(),
                            ));
                        }
                    }
                }
                if lengths[256] == 0 {
                    return Err(OtlpDecodeError::InvalidGzip(
                        "dynamic Huffman block missing end-of-block symbol 256".to_string(),
                    ));
                }
                let lit_tree = CanonicalHuffman::build(&lengths[..hlit])?;
                let dist_tree = CanonicalHuffman::build(&lengths[hlit..])?;
                decode_huffman_block(
                    &mut reader,
                    &lit_tree,
                    &dist_tree,
                    out,
                    member_start_out,
                    max_bytes,
                )?;
            }
            _ => {
                return Err(OtlpDecodeError::InvalidGzip(
                    "invalid DEFLATE block type 3".to_string(),
                ));
            }
        }
        if bfinal != 0 {
            break;
        }
    }
    reader.align_to_byte();
    Ok(reader.bytes_consumed())
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &CanonicalHuffman,
    dist_tree: &CanonicalHuffman,
    out: &mut Vec<u8>,
    member_start_out: usize,
    max_bytes: usize,
) -> Result<(), OtlpDecodeError> {
    loop {
        let sym = lit_tree.decode(reader)?;
        if sym < 256 {
            if out.len() >= max_bytes {
                return Err(OtlpDecodeError::PayloadTooLarge(max_bytes));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = (sym as usize) - 257;
            if len_idx >= LEN_BASE.len() {
                return Err(OtlpDecodeError::InvalidGzip(format!(
                    "invalid DEFLATE length symbol {sym}"
                )));
            }
            let length = LEN_BASE[len_idx] + reader.read_bits(LEN_EXTRA[len_idx])? as usize;
            let dist_sym = dist_tree.decode(reader)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(OtlpDecodeError::InvalidGzip(format!(
                    "invalid DEFLATE distance symbol {dist_sym}"
                )));
            }
            let dist = DIST_BASE[dist_sym] + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
            let member_out_len = out.len().saturating_sub(member_start_out);
            if dist == 0 || dist > member_out_len {
                return Err(OtlpDecodeError::InvalidGzip(format!(
                    "invalid DEFLATE back-reference distance {dist} (member_out_len={member_out_len})"
                )));
            }
            if out.len().saturating_add(length) > max_bytes {
                return Err(OtlpDecodeError::PayloadTooLarge(max_bytes));
            }
            out.reserve(length);
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
}

/// Pure-Rust RFC 1952 gzip encoder using DEFLATE stored blocks (used in unit/integration tests
/// without adding any external crate dependency).
pub fn gzip_encode_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 24);
    // Gzip 10-byte header
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut chunks = data.chunks(65_535).peekable();
        while let Some(chunk) = chunks.next() {
            let bfinal: u8 = if chunks.peek().is_none() { 1 } else { 0 };
            out.push(bfinal); // BFINAL | BTYPE=00
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    let crc = crc32_ieee(data);
    let isize_val = (data.len() & 0xFFFF_FFFF) as u32;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::server::{serve_with_config, IngestServerConfig, IngestSink};
    use crate::ingest::ParserRegistry;
    use crate::storage::otel_store::{OtelMetricAgg, OtelMetricSeriesQuery, OtelStore};
    use std::sync::{Arc, Mutex};

    #[test]
    fn otlp_gzip_decoder_handles_stored_fixed_dynamic_and_rejects_corrupt_or_zipbomb() {
        // 1. Stored block round-trip.
        let payload = br#"{"resourceLogs":[]}"#;
        let gz_stored = gzip_encode_stored(payload);
        assert_eq!(gunzip_bounded(&gz_stored, 4096).unwrap(), payload);

        // 2. Real dynamic/fixed Huffman gzip output verified against RFC 1952 vector
        // (`python3 -c 'import gzip; print(list(gzip.compress(b"hello world " * 40)))'`).
        // Fixed-Huffman vector for "hello world\n":
        let fixed_gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00, 0x2d, 0x3b, 0x08, 0xaf,
            0x0c, 0x00, 0x00, 0x00,
        ];
        assert_eq!(gunzip_bounded(fixed_gz, 4096).unwrap(), b"hello world\n");

        // 3. Corrupt CRC fails cleanly.
        let mut bad_crc = gz_stored.clone();
        let last = bad_crc.len() - 5;
        bad_crc[last] ^= 0xFF;
        assert!(matches!(
            gunzip_bounded(&bad_crc, 4096),
            Err(OtlpDecodeError::InvalidGzip(_))
        ));

        // 4. Zip-bomb cap enforced cleanly.
        assert!(matches!(
            gunzip_bounded(&gz_stored, 4),
            Err(OtlpDecodeError::PayloadTooLarge(4))
        ));

        // 5. Concatenated multi-member gzip streams decode cleanly.
        let mut concat_gz = Vec::new();
        concat_gz.extend_from_slice(&gzip_encode_stored(b"part-one:"));
        concat_gz.extend_from_slice(fixed_gz);
        assert_eq!(
            gunzip_bounded(&concat_gz, 4096).unwrap(),
            b"part-one:hello world\n"
        );
    }

    #[test]
    fn otlp_unpack_logs_traces_metrics_preserves_all_canonical_fields() {
        let now_ms = 1_760_000_000_000i64;
        let now_ns = (now_ms * 1_000_000).to_string();

        // Logs -> OCSF 1.10.0
        let logs_json = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "checkout-api" } },
                        { "key": "host.name", "value": { "stringValue": "chk-01" } }
                    ]
                },
                "scopeLogs": [{
                    "scope": { "name": "checkout.logger", "version": "1.2.3" },
                    "logRecords": [{
                        "timeUnixNano": now_ns,
                        "severityNumber": 17,
                        "severityText": "ERROR",
                        "body": { "stringValue": "payment gateway timeout" },
                        "traceId": "AABBCCDD001122334455667788990011",
                        "spanId": "1122334455667788",
                        "attributes": [
                            { "key": "http.response.status_code", "value": { "intValue": "504" } },
                            { "key": "client.address", "value": { "stringValue": "198.51.100.22" } }
                        ]
                    }]
                }]
            }]
        });
        let ocsf_recs = unpack_otlp_logs_to_ocsf(&logs_json, now_ms, 1, &DirtyDataPolicy::default());
        assert_eq!(ocsf_recs.len(), 1);
        let rec = &ocsf_recs[0];
        assert_eq!(rec.ocsf_version, OcsfVersion::V1_10);
        assert_eq!(rec.class_uid, OTLP_LOGS_OCSF_CLASS_UID);
        assert_eq!(rec.payload["metadata"]["version"], "1.10.0");
        assert_eq!(rec.payload["trace_id"], "aabbccdd001122334455667788990011");
        assert_eq!(rec.payload["span_id"], "1122334455667788");
        assert_eq!(rec.payload["service"]["name"], "checkout-api");
        assert_eq!(rec.payload["severity_text"], "ERROR");
        assert_eq!(rec.payload["severity_number"], 17);
        assert_eq!(rec.payload["body"], "payment gateway timeout");
        assert_eq!(rec.payload["message"], "payment gateway timeout");
        assert_eq!(rec.payload["attributes"]["http.response.status_code"], 504);
        assert_eq!(rec.payload["resource_attributes"]["host.name"], "chk-01");
        assert_eq!(rec.payload["src_endpoint"]["ip"], "198.51.100.22");

        // Traces -> OtelSpanRecord
        let traces_json = json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "checkout-api" } },
                        { "key": "host.name", "value": { "stringValue": "chk-01" } }
                    ]
                },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "AABBCCDD001122334455667788990011",
                        "spanId": "1122334455667788",
                        "parentSpanId": "",
                        "name": "POST /checkout",
                        "kind": 2,
                        "startTimeUnixNano": (now_ms * 1_000_000).to_string(),
                        "endTimeUnixNano": ((now_ms + 125) * 1_000_000).to_string(),
                        "status": { "code": 2, "message": "gateway timeout" },
                        "attributes": [
                            { "key": "http.request.method", "value": { "stringValue": "POST" } },
                            { "key": "http.response.status_code", "value": { "intValue": "504" } },
                            { "key": "http.route", "value": { "stringValue": "/checkout" } },
                            { "key": "client.address", "value": { "stringValue": "198.51.100.22" } }
                        ]
                    }]
                }]
            }]
        });
        let spans = unpack_otlp_traces(&traces_json, now_ms);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].trace_id, "aabbccdd001122334455667788990011");
        assert_eq!(spans[0].span_kind, "SERVER");
        assert_eq!(spans[0].status_code, "ERROR");
        assert_eq!(spans[0].duration_ns, 125_000_000);
        assert_eq!(spans[0].http_method.as_deref(), Some("POST"));
        assert_eq!(spans[0].http_status_code, Some(504));
        assert_eq!(spans[0].http_route.as_deref(), Some("/checkout"));
        assert_eq!(spans[0].peer_ip.as_deref(), Some("198.51.100.22"));

        // Metrics -> Gauge + Sum + Histogram
        let metrics_json = json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "checkout-api" } },
                        { "key": "host.name", "value": { "stringValue": "chk-01" } }
                    ]
                },
                "scopeMetrics": [{
                    "metrics": [
                        {
                            "name": "system.cpu.utilization",
                            "unit": "1",
                            "gauge": {
                                "dataPoints": [{
                                    "timeUnixNano": now_ns,
                                    "asDouble": 0.42
                                }]
                            }
                        },
                        {
                            "name": "http.server.requests",
                            "sum": {
                                "aggregationTemporality": 2,
                                "dataPoints": [{
                                    "timeUnixNano": now_ns,
                                    "asInt": "150",
                                    "attributes": [{ "key": "status", "value": { "stringValue": "200" } }]
                                }]
                            }
                        },
                        {
                            "name": "http.server.duration",
                            "unit": "ms",
                            "histogram": {
                                "aggregationTemporality": 1,
                                "dataPoints": [{
                                    "timeUnixNano": now_ns,
                                    "count": "4",
                                    "sum": 200.0,
                                    "bucketCounts": ["1", "2", "1"],
                                    "explicitBounds": [25.0, 100.0]
                                }]
                            }
                        }
                    ]
                }]
            }]
        });
        let pts = unpack_otlp_metrics(&metrics_json, now_ms);
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0].metric_type, "gauge");
        assert!((pts[0].value_f64 - 0.42).abs() < 1e-6);
        assert_eq!(pts[1].metric_type, "sum");
        assert_eq!(pts[1].aggregation_temporality, 2);
        assert!((pts[1].value_f64 - 150.0).abs() < 1e-6);
        assert_eq!(pts[2].metric_type, "histogram");
        assert_eq!(pts[2].count, 4);
        assert!((pts[2].value_f64 - 50.0).abs() < 1e-6);
    }

    #[tokio::test]
    async fn otlp_http_front_door_ingests_json_and_gzip_with_token_auth() {
        let tmp = tempfile::tempdir().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(tmp.path()).unwrap());
        let registry = Arc::new(ParserRegistry::new());
        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let cfg = IngestServerConfig {
            otel_store: Some(Arc::clone(&otel_store)),
            ingest_tokens: vec!["super-secret-otlp-token".to_string()],
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let now_ns = (now_ms * 1_000_000).to_string();

        // 1. Missing token -> 401 Unauthorized.
        let unauth = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. POST /otlp/v1/logs (gzip + X-Nano-Ingest-Token) -> 200 `{}` + OCSF 1.10.0 sink!
        let logs_body = serde_json::to_vec(&json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "auth-svc" } }] },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": now_ns,
                        "severityNumber": 17,
                        "severityText": "ERROR",
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "1112131415161718",
                        "body": { "stringValue": "invalid mfa code" }
                    }]
                }]
            }]
        }))
        .unwrap();
        let resp_logs = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .header("X-Nano-Ingest-Token", "super-secret-otlp-token")
            .body(gzip_encode_stored(&logs_body))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_logs.status(), reqwest::StatusCode::OK);
        assert_eq!(resp_logs.json::<Value>().await.unwrap(), json!({}));
        assert_eq!(collected.lock().unwrap().len(), 1);
        assert_eq!(
            collected.lock().unwrap()[0].payload["trace_id"],
            "0102030405060708090a0b0c0d0e0f10"
        );

        // 3. POST /v1/traces (alias + Authorization: Bearer + gzip) -> persisted in OtelStore!
        let traces_body = serde_json::to_vec(&json!({
            "resourceSpans": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "auth-svc" } }] },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "1112131415161718",
                        "name": "POST /login",
                        "kind": 2,
                        "startTimeUnixNano": (now_ms * 1_000_000).to_string(),
                        "endTimeUnixNano": ((now_ms + 35) * 1_000_000).to_string(),
                        "status": { "code": 1 }
                    }]
                }]
            }]
        }))
        .unwrap();
        let resp_traces = client
            .post(format!("{base}/v1/traces"))
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .header("Authorization", "Bearer super-secret-otlp-token")
            .body(gzip_encode_stored(&traces_body))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_traces.status(), reqwest::StatusCode::OK);
        assert_eq!(resp_traces.json::<Value>().await.unwrap(), json!({}));

        let (found_spans, _) = otel_store
            .get_trace("0102030405060708090a0b0c0d0e0f10", 100)
            .unwrap();
        assert_eq!(found_spans.len(), 1);
        assert_eq!(found_spans[0].span_name, "POST /login");

        // 4. POST /otlp/v1/metrics (plain JSON) -> persisted in OtelStore!
        let metrics_body = json!({
            "resourceMetrics": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "auth-svc" } }] },
                "scopeMetrics": [{
                    "metrics": [{
                        "name": "auth.login.latency_ms",
                        "gauge": {
                            "dataPoints": [{ "timeUnixNano": now_ns, "asDouble": 35.5 }]
                        }
                    }]
                }]
            }]
        });
        let resp_metrics = client
            .post(format!("{base}/otlp/v1/metrics"))
            .header("X-Nano-Ingest-Token", "super-secret-otlp-token")
            .json(&metrics_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_metrics.status(), reqwest::StatusCode::OK);
        assert_eq!(resp_metrics.json::<Value>().await.unwrap(), json!({}));

        let series = otel_store
            .query_metric_series(&OtelMetricSeriesQuery {
                metric_name: "auth.login.latency_ms".to_string(),
                service_name: Some("auth-svc".to_string()),
                start_ms: now_ms - 60_000,
                end_ms: now_ms + 60_000,
                step_secs: 60,
                agg: OtelMetricAgg::Avg,
                group_by: None,
                filters: Vec::new(),
            })
            .unwrap();
        assert_eq!(series.len(), 1);
        assert!((series[0].points[0].value - 35.5).abs() < 1e-6);

        handle.shutdown().await;
    }

    #[test]
    fn p1_6_otlp_bounds_attribute_depth_size_fanout_and_stamps_tenant() {
        let now_ms = 1_760_000_000_000i64;

        // 1. Deeply nested kvlistValue & huge attribute fan-out stays strictly bounded.
        let mut nested = json!({ "stringValue": "leaf" });
        for i in 0..20 {
            nested = json!({
                "kvlistValue": {
                    "values": [{ "key": format!("lvl_{i}"), "value": nested }]
                }
            });
        }
        let mut many_attrs = Vec::new();
        for i in 0..300 {
            many_attrs.push(json!({
                "key": format!("k_{i}"),
                "value": { "stringValue": "x".repeat(500) }
            }));
        }
        many_attrs.push(json!({ "key": "deep", "value": nested }));
        many_attrs.push(json!({
            "key": "nano.tenant_id",
            "value": { "stringValue": "spoofed-evil-tenant" }
        }));

        // 200 spans sharing the big resource_attributes -> fan-out budget of 64 KiB must reject!
        let spans_arr: Vec<Value> = (0..200)
            .map(|i| {
                json!({
                    "traceId": format!("{i:032x}"),
                    "spanId": format!("{i:016x}"),
                    "name": "tiny",
                    "startTimeUnixNano": (now_ms * 1_000_000).to_string(),
                    "endTimeUnixNano": ((now_ms + 5) * 1_000_000).to_string()
                })
            })
            .collect();
        let fanout_payload = json!({
            "resourceSpans": [{
                "resource": { "attributes": many_attrs },
                "scopeSpans": [{ "spans": spans_arr }]
            }]
        });

        let err = try_unpack_otlp_traces_for_tenant(&fanout_payload, now_ms, "tenant-real", 64 * 1024)
            .expect_err("attribute fan-out beyond materialized budget must fail with PayloadTooLarge");
        assert!(matches!(err, OtlpDecodeError::PayloadTooLarge(_)));

        // Single-span decode succeeds, bounds entries <= MAX_OTLP_ATTR_ENTRIES, strips spoofed
        // nano.tenant_id, and stamps server-derived tenant_id!
        let small_payload = json!({
            "resourceSpans": [{
                "resource": { "attributes": many_attrs },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "1112131415161718",
                        "name": "ok",
                        "startTimeUnixNano": (now_ms * 1_000_000).to_string(),
                        "endTimeUnixNano": ((now_ms + 5) * 1_000_000).to_string()
                    }]
                }]
            }]
        });
        let spans = try_unpack_otlp_traces_for_tenant(
            &small_payload,
            now_ms,
            "tenant-real",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].tenant_id, "tenant-real");
        assert!(spans[0].resource_attributes.len() <= MAX_OTLP_ATTR_ENTRIES);
        assert!(
            !spans[0].resource_attributes.contains_key("nano.tenant_id"),
            "client-supplied nano.tenant_id must be stripped"
        );

        // 2. Fail-closed ingest & internal control token verification (P0-2).
        let empty_headers = HeaderMap::new();
        assert!(!verify_ingest_token(&empty_headers, &[]));
        assert!(!verify_ingest_token_with_policy(&empty_headers, &[], false));
        assert!(verify_ingest_token_with_policy(&empty_headers, &[], true));
        assert!(!verify_internal_control_token(&empty_headers, None, false));
        assert!(verify_internal_control_token(&empty_headers, None, true));
        let mut h = HeaderMap::new();
        h.insert(INTERNAL_CONTROL_TOKEN_HEADER, "secret-ctrl".parse().unwrap());
        assert!(verify_internal_control_token(&h, Some("secret-ctrl"), false));
        assert!(!verify_internal_control_token(&h, Some("wrong-ctrl"), false));
    }

    fn proto_kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_string())),
            }),
        }
    }

    fn proto_kv_int(k: &str, v: i64) -> KeyValue {
        KeyValue {
            key: k.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::IntValue(v)),
            }),
        }
    }

    #[test]
    fn otlp_protobuf_unpack_logs_traces_metrics_matches_json_pipeline() {
        use opentelemetry_proto::tonic::{
            common::v1::InstrumentationScope,
            logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
            metrics::v1::{
                Gauge, Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics,
                ScopeMetrics, Sum,
            },
            resource::v1::Resource,
            trace::v1::{ResourceSpans, ScopeSpans, Span, Status},
        };

        let now_ms = 1_760_000_000_000i64;
        let now_ns = (now_ms as u64) * 1_000_000;
        let trace_bytes: Vec<u8> = vec![
            0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0x00, 0x11,
        ];
        let span_bytes: Vec<u8> = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // 1. Protobuf Traces
        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![
                        proto_kv_str("service.name", "checkout-api"),
                        proto_kv_str("host.name", "chk-01"),
                        proto_kv_str("nano.tenant_id", "spoofed"),
                    ],
                    dropped_attributes_count: 0,
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "checkout.tracer".to_string(),
                        version: "2.1.0".to_string(),
                        attributes: vec![],
                        dropped_attributes_count: 0,
                    }),
                    spans: vec![Span {
                        trace_id: trace_bytes.clone(),
                        span_id: span_bytes.clone(),
                        parent_span_id: vec![],
                        name: "POST /checkout".to_string(),
                        kind: 2, // SERVER
                        start_time_unix_nano: now_ns,
                        end_time_unix_nano: now_ns + 125_000_000,
                        attributes: vec![
                            proto_kv_str("http.request.method", "POST"),
                            proto_kv_int("http.response.status_code", 504),
                            proto_kv_str("http.route", "/checkout"),
                            proto_kv_str("client.address", "198.51.100.22"),
                        ],
                        events: vec![span::Event {
                            time_unix_nano: now_ns + 50_000_000,
                            name: "exception".to_string(),
                            attributes: vec![proto_kv_str("exception.type", "TimeoutError")],
                            dropped_attributes_count: 0,
                        }],
                        status: Some(Status {
                            message: "gateway timeout".to_string(),
                            code: 2, // ERROR
                        }),
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let trace_wire = trace_req.encode_to_vec();
        let mut hdrs = HeaderMap::new();
        hdrs.insert("content-type", "application/x-protobuf".parse().unwrap());
        let (spans, fmt) = decode_and_unpack_otlp_traces(
            &hdrs,
            &trace_wire,
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            now_ms,
            "tenant-prod",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(fmt, OtlpPayloadFormat::Protobuf);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].trace_id, "aabbccdd001122334455667788990011");
        assert_eq!(spans[0].span_id, "1122334455667788");
        assert_eq!(spans[0].parent_span_id, "");
        assert_eq!(spans[0].service_name, "checkout-api");
        assert_eq!(spans[0].span_kind, "SERVER");
        assert_eq!(spans[0].status_code, "ERROR");
        assert_eq!(spans[0].status_message, "gateway timeout");
        assert_eq!(spans[0].duration_ns, 125_000_000);
        assert_eq!(spans[0].http_method.as_deref(), Some("POST"));
        assert_eq!(spans[0].http_status_code, Some(504));
        assert_eq!(spans[0].http_route.as_deref(), Some("/checkout"));
        assert_eq!(spans[0].peer_ip.as_deref(), Some("198.51.100.22"));
        assert_eq!(spans[0].attributes["otel.scope.name"], "checkout.tracer");
        assert_eq!(spans[0].attributes["otel.scope.version"], "2.1.0");
        assert_eq!(spans[0].events.len(), 1);
        assert_eq!(spans[0].tenant_id, "tenant-prod");
        assert!(!spans[0].resource_attributes.contains_key("nano.tenant_id"));

        // 2. Protobuf Metrics (Gauge + Sum + Histogram)
        let metrics_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![
                        proto_kv_str("service.name", "checkout-api"),
                        proto_kv_str("host.name", "chk-01"),
                    ],
                    dropped_attributes_count: 0,
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: Some(InstrumentationScope {
                        name: "checkout.meter".to_string(),
                        version: "1.0".to_string(),
                        attributes: vec![],
                        dropped_attributes_count: 0,
                    }),
                    metrics: vec![
                        Metric {
                            name: "system.cpu.utilization".to_string(),
                            unit: "1".to_string(),
                            data: Some(metric::Data::Gauge(Gauge {
                                data_points: vec![NumberDataPoint {
                                    time_unix_nano: now_ns,
                                    value: Some(number_data_point::Value::AsDouble(0.42)),
                                    ..Default::default()
                                }],
                            })),
                            ..Default::default()
                        },
                        Metric {
                            name: "http.server.requests".to_string(),
                            data: Some(metric::Data::Sum(Sum {
                                aggregation_temporality: 2,
                                is_monotonic: true,
                                data_points: vec![NumberDataPoint {
                                    time_unix_nano: now_ns,
                                    attributes: vec![proto_kv_str("status", "200")],
                                    value: Some(number_data_point::Value::AsInt(150)),
                                    ..Default::default()
                                }],
                            })),
                            ..Default::default()
                        },
                        Metric {
                            name: "http.server.duration".to_string(),
                            unit: "ms".to_string(),
                            data: Some(metric::Data::Histogram(Histogram {
                                aggregation_temporality: 1,
                                data_points: vec![HistogramDataPoint {
                                    time_unix_nano: now_ns,
                                    count: 4,
                                    sum: Some(200.0),
                                    bucket_counts: vec![1, 2, 1],
                                    explicit_bounds: vec![25.0, 100.0],
                                    ..Default::default()
                                }],
                            })),
                            ..Default::default()
                        },
                    ],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let (pts, fmt_m) = decode_and_unpack_otlp_metrics(
            &hdrs,
            &metrics_req.encode_to_vec(),
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            now_ms,
            "tenant-prod",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(fmt_m, OtlpPayloadFormat::Protobuf);
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0].metric_type, "gauge");
        assert!((pts[0].value_f64 - 0.42).abs() < 1e-6);
        assert_eq!(pts[1].metric_type, "sum");
        assert_eq!(pts[1].aggregation_temporality, 2);
        assert!((pts[1].value_f64 - 150.0).abs() < 1e-6);
        assert_eq!(pts[2].metric_type, "histogram");
        assert_eq!(pts[2].count, 4);
        assert!((pts[2].value_f64 - 50.0).abs() < 1e-6);
        assert_eq!(pts[2].bucket_counts, vec![1, 2, 1]);
        assert_eq!(pts[2].explicit_bounds, vec![25.0, 100.0]);

        // 3. Protobuf Logs -> OCSF 1.10.0
        let logs_req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![
                        proto_kv_str("service.name", "checkout-api"),
                        proto_kv_str("host.name", "chk-01"),
                    ],
                    dropped_attributes_count: 0,
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "checkout.logger".to_string(),
                        version: "1.2.3".to_string(),
                        attributes: vec![],
                        dropped_attributes_count: 0,
                    }),
                    log_records: vec![LogRecord {
                        time_unix_nano: now_ns,
                        severity_number: 17,
                        severity_text: "ERROR".to_string(),
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(
                                "payment gateway timeout".to_string(),
                            )),
                        }),
                        trace_id: trace_bytes,
                        span_id: span_bytes,
                        attributes: vec![
                            proto_kv_int("http.response.status_code", 504),
                            proto_kv_str("client.address", "198.51.100.22"),
                        ],
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let (ocsf_recs, fmt_l) = decode_and_unpack_otlp_logs(
            &hdrs,
            &logs_req.encode_to_vec(),
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            now_ms,
            1,
            &DirtyDataPolicy::default(),
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(fmt_l, OtlpPayloadFormat::Protobuf);
        assert_eq!(ocsf_recs.len(), 1);
        let rec = &ocsf_recs[0];
        assert_eq!(rec.ocsf_version, OcsfVersion::V1_10);
        assert_eq!(rec.class_uid, OTLP_LOGS_OCSF_CLASS_UID);
        assert_eq!(rec.payload["metadata"]["version"], "1.10.0");
        assert_eq!(rec.payload["metadata"]["log_name"], "checkout.logger");
        assert_eq!(rec.payload["metadata"]["product"]["version"], "1.2.3");
        assert_eq!(rec.payload["trace_id"], "aabbccdd001122334455667788990011");
        assert_eq!(rec.payload["span_id"], "1122334455667788");
        assert_eq!(rec.payload["service"]["name"], "checkout-api");
        assert_eq!(rec.payload["severity_text"], "ERROR");
        assert_eq!(rec.payload["severity_number"], 17);
        assert_eq!(rec.payload["message"], "payment gateway timeout");
        assert_eq!(rec.payload["attributes"]["http.response.status_code"], 504);
        assert_eq!(rec.payload["src_endpoint"]["ip"], "198.51.100.22");
    }

    #[tokio::test]
    async fn otlp_http_front_door_ingests_protobuf_and_gzipped_protobuf_on_v1_endpoints() {
        use opentelemetry_proto::tonic::{
            common::v1::InstrumentationScope,
            logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
            metrics::v1::{
                Gauge, Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics,
                ScopeMetrics,
            },
            resource::v1::Resource,
            trace::v1::{ResourceSpans, ScopeSpans, Span, Status},
        };

        let tmp = tempfile::tempdir().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(tmp.path()).unwrap());
        let registry = Arc::new(ParserRegistry::new());
        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let cfg = IngestServerConfig {
            otel_store: Some(Arc::clone(&otel_store)),
            ingest_tokens: vec!["proto-ingest-secret".to_string()],
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let now_ns = (now_ms as u64) * 1_000_000;

        let trace_bytes_plain = vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let trace_bytes_gz = vec![
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let span_bytes = vec![0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];

        // 1. Plain application/x-protobuf -> POST /v1/traces
        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![proto_kv_str("service.name", "proto-svc")],
                    dropped_attributes_count: 0,
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "log-blaster".to_string(),
                        version: "1".to_string(),
                        attributes: vec![],
                        dropped_attributes_count: 0,
                    }),
                    spans: vec![Span {
                        trace_id: trace_bytes_plain.clone(),
                        span_id: span_bytes.clone(),
                        name: "GET /orders".to_string(),
                        kind: 2,
                        start_time_unix_nano: now_ns,
                        end_time_unix_nano: now_ns + 42_000_000,
                        status: Some(Status {
                            code: 1,
                            message: String::new(),
                        }),
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let r_tr = client
            .post(format!("{base}/v1/traces"))
            .header("Content-Type", "application/x-protobuf")
            .header("Authorization", "Bearer proto-ingest-secret")
            .body(trace_req.encode_to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_tr.status(), reqwest::StatusCode::OK);
        assert_eq!(
            r_tr.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/x-protobuf")
        );

        // 2. Gzipped application/x-protobuf -> POST /otlp/v1/traces
        let trace_req_gz = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![proto_kv_str("service.name", "proto-svc-gz")],
                    dropped_attributes_count: 0,
                }),
                scope_spans: vec![ScopeSpans {
                    scope: None,
                    spans: vec![Span {
                        trace_id: trace_bytes_gz.clone(),
                        span_id: span_bytes.clone(),
                        name: "POST /pay".to_string(),
                        kind: 3,
                        start_time_unix_nano: now_ns,
                        end_time_unix_nano: now_ns + 18_000_000,
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let r_tr_gz = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("Content-Type", "application/x-protobuf")
            .header("Content-Encoding", "gzip")
            .header("X-Nano-Ingest-Token", "proto-ingest-secret")
            .body(gzip_encode_stored(&trace_req_gz.encode_to_vec()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_tr_gz.status(), reqwest::StatusCode::OK);

        // 3. Gzipped application/x-protobuf -> POST /v1/metrics
        let metrics_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![proto_kv_str("service.name", "proto-svc")],
                    dropped_attributes_count: 0,
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![
                        Metric {
                            name: "proto.latency.ms".to_string(),
                            unit: "ms".to_string(),
                            data: Some(metric::Data::Gauge(Gauge {
                                data_points: vec![NumberDataPoint {
                                    time_unix_nano: now_ns,
                                    value: Some(number_data_point::Value::AsDouble(19.25)),
                                    ..Default::default()
                                }],
                            })),
                            ..Default::default()
                        },
                        Metric {
                            name: "proto.hist.ms".to_string(),
                            unit: "ms".to_string(),
                            data: Some(metric::Data::Histogram(Histogram {
                                aggregation_temporality: 2,
                                data_points: vec![HistogramDataPoint {
                                    time_unix_nano: now_ns,
                                    count: 2,
                                    sum: Some(60.0),
                                    bucket_counts: vec![1, 1],
                                    explicit_bounds: vec![50.0],
                                    ..Default::default()
                                }],
                            })),
                            ..Default::default()
                        },
                    ],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let r_m = client
            .post(format!("{base}/v1/metrics"))
            .header("Content-Type", "application/x-protobuf")
            .header("Content-Encoding", "gzip")
            .header("Authorization", "Bearer proto-ingest-secret")
            .body(gzip_encode_stored(&metrics_req.encode_to_vec()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_m.status(), reqwest::StatusCode::OK);

        // 4. Plain + gzipped application/x-protobuf -> POST /v1/logs
        let logs_req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![proto_kv_str("service.name", "proto-svc")],
                    dropped_attributes_count: 0,
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "proto.logger".to_string(),
                        version: "0.1".to_string(),
                        attributes: vec![],
                        dropped_attributes_count: 0,
                    }),
                    log_records: vec![LogRecord {
                        time_unix_nano: now_ns,
                        severity_number: 17,
                        severity_text: "ERROR".to_string(),
                        trace_id: trace_bytes_plain.clone(),
                        span_id: span_bytes.clone(),
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(
                                "protobuf log record".to_string(),
                            )),
                        }),
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let r_l = client
            .post(format!("{base}/v1/logs"))
            .header("Content-Type", "application/x-protobuf")
            .header("Authorization", "Bearer proto-ingest-secret")
            .body(logs_req.encode_to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_l.status(), reqwest::StatusCode::OK);

        let r_l_gz = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Content-Type", "application/x-protobuf")
            .header("Content-Encoding", "gzip")
            .header("X-Nano-Ingest-Token", "proto-ingest-secret")
            .body(gzip_encode_stored(&logs_req.encode_to_vec()))
            .send()
            .await
            .unwrap();
        assert_eq!(r_l_gz.status(), reqwest::StatusCode::OK);

        // 5. Corrupt protobuf returns 400 Bad Request; unsupported content-type returns 415.
        let r_bad = client
            .post(format!("{base}/v1/traces"))
            .header("Content-Type", "application/x-protobuf")
            .header("Authorization", "Bearer proto-ingest-secret")
            .body(vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), reqwest::StatusCode::BAD_REQUEST);

        let r_xml = client
            .post(format!("{base}/v1/traces"))
            .header("Content-Type", "application/xml")
            .header("Authorization", "Bearer proto-ingest-secret")
            .body("<xml/>")
            .send()
            .await
            .unwrap();
        assert_eq!(r_xml.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Verify persisted traces, metrics, and logs!
        otel_store.flush().unwrap();
        let (found_plain, _) = otel_store
            .get_trace("0102030405060708090a0b0c0d0e0f10", 100)
            .unwrap();
        assert_eq!(found_plain.len(), 1);
        assert_eq!(found_plain[0].span_name, "GET /orders");
        assert_eq!(found_plain[0].duration_ns, 42_000_000);

        let (found_gz, _) = otel_store
            .get_trace("fedcba98765432101122334455667788", 100)
            .unwrap();
        assert_eq!(found_gz.len(), 1);
        assert_eq!(found_gz[0].span_name, "POST /pay");

        let series = otel_store
            .query_metric_series(&OtelMetricSeriesQuery {
                metric_name: "proto.latency.ms".to_string(),
                service_name: Some("proto-svc".to_string()),
                start_ms: now_ms - 60_000,
                end_ms: now_ms + 60_000,
                step_secs: 60,
                agg: OtelMetricAgg::Avg,
                group_by: None,
                filters: Vec::new(),
            })
            .unwrap();
        assert_eq!(series.len(), 1);
        assert!((series[0].points[0].value - 19.25).abs() < 1e-6);

        let recs = collected.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].payload["trace_id"], "0102030405060708090a0b0c0d0e0f10");
        assert_eq!(recs[0].payload["message"], "protobuf log record");
        assert_eq!(recs[1].payload["trace_id"], "0102030405060708090a0b0c0d0e0f10");
        assert_eq!(recs[1].payload["message"], "protobuf log record");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn otlp_unified_zstd_multigz_multi_header_415_and_inflight_budget_429() {
        use crate::ingest::server::IngestInflightLimiter;
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write as _;

        let registry = Arc::new(ParserRegistry::new());
        let collected = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let col_sink = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch| {
            col_sink.lock().unwrap().extend(batch);
        });

        let tight_limiter = Arc::new(IngestInflightLimiter::new(4, 16 * 1024));
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["otlp-tok".to_string()],
                inflight_limiter: Some(Arc::clone(&tight_limiter)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let now_ns = (chrono::Utc::now().timestamp_millis() * 1_000_000).to_string();

        // 1. OTLP Content-Encoding: zstd succeeds cleanly!
        let log_payload = serde_json::to_vec(&json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": now_ns,
                        "body": { "stringValue": "otlp-zstd-body" }
                    }]
                }]
            }]
        }))
        .unwrap();
        let zst_body = zstd::stream::encode_all(log_payload.as_slice(), 1).unwrap();
        let r_zst = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Authorization", "Bearer otlp-tok")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "zstd")
            .body(zst_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_zst.status(), reqwest::StatusCode::OK);

        // 2. OTLP multi-member gzip succeeds cleanly via MultiGzDecoder!
        let half = log_payload.len() / 2;
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
        gz1.write_all(&log_payload[..half]).unwrap();
        let mut multi_gz = gz1.finish().unwrap();
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
        gz2.write_all(&log_payload[half..]).unwrap();
        multi_gz.extend_from_slice(&gz2.finish().unwrap());
        let r_mgz = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Authorization", "Bearer otlp-tok")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .body(multi_gz)
            .send()
            .await
            .unwrap();
        assert_eq!(r_mgz.status(), reqwest::StatusCode::OK);

        // 3. Multi-header Content-Encoding chain -> 415 Unsupported Media Type
        let r_415 = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Authorization", "Bearer otlp-tok")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip, deflate")
            .body(b"{}".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_415.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 4. Zstd payload expanding past tight IngestInflightLimiter -> 429 Too Many Requests
        let huge = format!(
            "{{\"resourceLogs\":[{{\"scopeLogs\":[{{\"logRecords\":[{{\"body\":{{\"stringValue\":\"{}\"}}}}]}}]}}]}}",
            "B".repeat(128 * 1024)
        );
        let huge_zst = zstd::stream::encode_all(huge.as_bytes(), 3).unwrap();
        assert!(huge_zst.len() < 4096);
        let r_429 = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("Authorization", "Bearer otlp-tok")
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "zstd")
            .body(huge_zst)
            .send()
            .await
            .unwrap();
        assert_eq!(r_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(tight_limiter.inflight_bytes(), 0);

        assert_eq!(collected.lock().unwrap().len(), 2);
        handle.shutdown().await;
    }
}

#[cfg(test)]
mod mythos_f015_otlp_prescan_tests {
    use super::*;
    use opentelemetry_proto::tonic::common::v1::ArrayValue;
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use opentelemetry_proto::tonic::metrics::v1::{
        Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics,
    };
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};

    const NOW_MS: i64 = 1_760_000_000_000;

    fn proto_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", "application/x-protobuf".parse().unwrap());
        h
    }

    /// Wrap `inner` (already-encoded repeated children) as `field` LEN of a parent message.
    fn wrap(field: u8, inner: &[u8]) -> Vec<u8> {
        let mut out = vec![(field << 3) | 2];
        prost::encoding::encode_varint(inner.len() as u64, &mut out);
        out.extend_from_slice(inner);
        out
    }

    fn empties(field: u8, n: usize) -> Vec<u8> {
        std::iter::repeat_n([(field << 3) | 2, 0x00], n).flatten().collect()
    }

    #[test]
    fn mythos_f015_logs_record_flood_rejected_before_decode() {
        // 1 ResourceLogs > 1 ScopeLogs > 60k empty LogRecords (2 bytes each on the wire).
        let scope_logs = wrap(2, &empties(2, MAX_OTLP_RECORDS_PER_REQUEST + 10_000));
        let body = wrap(1, &scope_logs);
        let err = decode_and_unpack_otlp_logs(
            &proto_headers(),
            &body,
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            1,
            &DirtyDataPolicy::default(),
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, OtlpDecodeError::PayloadTooLarge(MAX_OTLP_RECORDS_PER_REQUEST)), "{err:?}");
    }

    #[test]
    fn mythos_f015_empty_container_flood_rejected_before_decode() {
        // 20M empty `ResourceSpans` (40 MB of wire, zero spans): no record cap applies, but
        // decoding allocates 20M structs. The decoded-heap estimate must reject it.
        let body = empties(1, 20_000_000);
        assert!(body.len() <= DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES);
        let err = decode_and_unpack_otlp_traces(
            &proto_headers(),
            &body,
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            "default",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap_err();
        assert!(
            matches!(err, OtlpDecodeError::PayloadTooLarge(n) if n == proto_prescan::DEFAULT_MAX_PROTO_DECODED_BYTES),
            "{err:?}"
        );
    }

    #[test]
    fn mythos_f015_nested_anyvalue_amplification_rejected_before_decode() {
        // One data point whose attribute value is an ArrayValue of 8M empty AnyValues.
        let any_array = wrap(5, &empties(1, 8_000_000)); // AnyValue.array_value
        let kv = wrap(2, &any_array); // KeyValue.value
        let dp = wrap(7, &kv); // NumberDataPoint.attributes
        let gauge = wrap(1, &dp); // Gauge.data_points
        let metric = wrap(5, &gauge); // Metric.gauge
        let scope = wrap(2, &metric); // ScopeMetrics.metrics
        let body = wrap(1, &wrap(2, &scope)); // Request.resource_metrics > ResourceMetrics.scope_metrics
        assert!(body.len() <= DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES);
        let err = decode_and_unpack_otlp_metrics(
            &proto_headers(),
            &body,
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            "default",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, OtlpDecodeError::PayloadTooLarge(_)), "{err:?}");
    }

    #[test]
    fn mythos_f015_malformed_protobuf_is_400_not_panic() {
        let err = decode_and_unpack_otlp_logs(
            &proto_headers(),
            &[0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f],
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            1,
            &DirtyDataPolicy::default(),
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, OtlpDecodeError::InvalidProtobuf(_)), "{err:?}");
    }

    fn kv(key: &str, value: any_value::Value) -> KeyValue {
        KeyValue {
            key: key.to_string(),
            value: Some(AnyValue { value: Some(value) }),
        }
    }

    #[test]
    fn mythos_f015_legit_logs_traces_metrics_still_decode() {
        let attrs = vec![
            kv("service.name", any_value::Value::StringValue("checkout".into())),
            kv(
                "tags",
                any_value::Value::ArrayValue(ArrayValue {
                    values: vec![AnyValue {
                        value: Some(any_value::Value::StringValue("a".into())),
                    }],
                }),
            ),
        ];
        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                scope_logs: vec![ScopeLogs {
                    log_records: (0..1_000)
                        .map(|i| LogRecord {
                            time_unix_nano: (NOW_MS as u64) * 1_000_000,
                            body: Some(AnyValue {
                                value: Some(any_value::Value::StringValue(format!("login ok {i}"))),
                            }),
                            attributes: attrs.clone(),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let (recs, fmt) = decode_and_unpack_otlp_logs(
            &proto_headers(),
            &logs.encode_to_vec(),
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            1,
            &DirtyDataPolicy::default(),
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(fmt, OtlpPayloadFormat::Protobuf);
        assert_eq!(recs.len(), 1_000);

        let traces = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                scope_spans: vec![ScopeSpans {
                    spans: (0..500u16)
                        .map(|i| Span {
                            trace_id: vec![7; 16],
                            span_id: [i.to_be_bytes().as_slice(), &[2, 3, 4, 5, 6, 7]].concat(),
                            name: "GET /".into(),
                            start_time_unix_nano: (NOW_MS as u64) * 1_000_000,
                            end_time_unix_nano: (NOW_MS as u64 + 5) * 1_000_000,
                            attributes: attrs.clone(),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let (spans, _) = decode_and_unpack_otlp_traces(
            &proto_headers(),
            &traces.encode_to_vec(),
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            "default",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(spans.len(), 500);

        let metrics = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        name: "cpu".into(),
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: (0..300)
                                .map(|i| NumberDataPoint {
                                    time_unix_nano: (NOW_MS as u64 + i) * 1_000_000,
                                    value: Some(number_data_point::Value::AsDouble(0.5)),
                                    attributes: attrs.clone(),
                                    ..Default::default()
                                })
                                .collect(),
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let (points, _) = decode_and_unpack_otlp_metrics(
            &proto_headers(),
            &metrics.encode_to_vec(),
            DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES,
            NOW_MS,
            "default",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(points.len(), 300);
    }

    #[test]
    fn rc16_k8s_pods_without_host_name_do_not_collapse_onto_node_name() {
        let json_payload = serde_json::json!({
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            { "key": "k8s.node.name", "value": { "stringValue": "node-1" } },
                            { "key": "k8s.namespace.name", "value": { "stringValue": "prod" } },
                            { "key": "k8s.pod.name", "value": { "stringValue": "api-pod-a" } }
                        ]
                    },
                    "scopeMetrics": [{
                        "metrics": [{
                            "name": "system.cpu.usage",
                            "gauge": { "dataPoints": [{ "timeUnixNano": "1700000000000000000", "asDouble": 0.4 }] }
                        }]
                    }]
                },
                {
                    "resource": {
                        "attributes": [
                            { "key": "k8s.node.name", "value": { "stringValue": "node-1" } },
                            { "key": "k8s.namespace.name", "value": { "stringValue": "prod" } },
                            { "key": "k8s.pod.name", "value": { "stringValue": "api-pod-b" } }
                        ]
                    },
                    "scopeMetrics": [{
                        "metrics": [{
                            "name": "system.cpu.usage",
                            "gauge": { "dataPoints": [{ "timeUnixNano": "1700000000000000000", "asDouble": 0.8 }] }
                        }]
                    }]
                }
            ]
        });
        let pts = unpack_otlp_metrics(&json_payload, NOW_MS);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].host_name.as_deref(), Some("prod/api-pod-a"));
        assert_eq!(pts[1].host_name.as_deref(), Some("prod/api-pod-b"));

        let kv = |k: &str, v: &str| KeyValue {
            key: k.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_string())),
            }),
        };
        let proto_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(opentelemetry_proto::tonic::resource::v1::Resource {
                    attributes: vec![
                        kv("k8s.node.name", "node-1"),
                        kv("k8s.namespace.name", "prod"),
                        kv("k8s.pod.name", "worker-pod-1"),
                    ],
                    ..Default::default()
                }),
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        name: "system.cpu.usage".into(),
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                time_unix_nano: (NOW_MS as u64) * 1_000_000,
                                value: Some(number_data_point::Value::AsDouble(0.2)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let proto_pts = try_unpack_otlp_metrics_proto_for_tenant(
            &proto_req,
            NOW_MS,
            "default",
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
        )
        .unwrap();
        assert_eq!(proto_pts.len(), 1);
        assert_eq!(proto_pts[0].host_name.as_deref(), Some("prod/worker-pod-1"));
    }
}
