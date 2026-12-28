//! HTTP send functions for the ingestion transports log-blaster supports.
//!
//! Three wire formats:
//!
//! - **Vector** (`Transport::Vector`) — Vector's `http` source: the raw
//!   records one per line (NDJSON for JSON sources, `text/plain` otherwise),
//!   `X-Source-Type` header per group, Bearer auth. Events are grouped by
//!   `source_type` because the header is per-request.
//! - **HEC** (`Transport::Hec`) — Splunk HEC `/services/collector/event`:
//!   line-delimited JSON envelopes with `sourcetype` in-band, Splunk auth
//!   (`Authorization: Splunk <token>`). No grouping — each envelope carries
//!   its own sourcetype, which the OOTB `hec_normalize` transform maps to
//!   `source_type`.
//! - **Tenzir** (`Transport::Tenzir`) — a Tenzir `accept_http` source: NDJSON
//!   body of the raw `Event` shape (`{message, timestamp, source_type}`).
//!   Source identity is in-band so there is no grouping, and the local-rig
//!   listener carries no auth. The receiving TQL pipeline parses the raw
//!   payloads to OCSF and writes directly into ClickHouse — see
//!   `tools/log-blaster/tenzir/` (NAN-1402).

use anyhow::Result;
use bytes::Bytes;
use chrono::DateTime;
use reqwest::Client;
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::time::Duration as TokioDuration;
use tracing::warn;

use crate::event::Event;

/// Compute the per-attempt retry backoff for HTTP/HEC send loops.
///
/// Exponential (`base × 2^(attempt-1)`) with both `attempt` and the
/// multiplier saturating so any caller passing a large `max_retries`
/// can't overflow into a multi-day sleep. NAN-953. Capped at ~128s
/// (2^8 × 500ms) — sufficient to ride out a transient outage without
/// pinning the runtime if a caller picks a pathological value.
fn retry_backoff(attempt: u32) -> TokioDuration {
    // `attempt` is the 1-indexed retry number (attempt=1 → first retry).
    // We clamp the exponent at 8 so 500ms × 2^8 = 128_000ms is the
    // absolute ceiling regardless of the caller's `max_retries`.
    let exp = (attempt.saturating_sub(1)).min(8);
    let millis = 500u64.saturating_mul(2u64.saturating_pow(exp));
    TokioDuration::from_millis(millis)
}

/// Where to send events. Built once at startup; passed by reference through
/// the send call chain so the wire format never gets re-derived per call.
#[derive(Debug, Clone)]
pub enum Transport {
    /// Vector HTTP source. `url` already includes any path suffix (e.g.
    /// `/ingest` for dev stacks); we POST directly to it.
    Vector {
        url: String,
        token: Option<String>,
    },
    /// Splunk HEC. `url` includes the `/services/collector/event` suffix —
    /// callers (log-blaster's CLI parsing) are responsible for appending
    /// it, mirroring the dev-mode `/ingest` convention for Vector.
    ///
    /// `channel` is a per-process UUID sent as the
    /// `X-Splunk-Request-Channel` header on every POST. Required when the
    /// receiving HEC source has `acknowledgements.enabled = true` (which
    /// nano's OOTB `02-hec-source.toml` does — NAN-919). We don't poll
    /// `/services/collector/ack`: Splunk's spec lets senders skip ack
    /// polling, the channel just has to be present.
    Hec {
        url: String,
        token: Option<String>,
        channel: String,
    },
    /// Tenzir `accept_http` source. The body is NDJSON of the raw `Event`
    /// shape — `{message, timestamp, source_type}` — i.e. the pre-parse
    /// payloads, with feed identity in-band. The TQL side routes on
    /// `source_type`, parses `message`, and maps to OCSF (NAN-1402). The
    /// listener is a local validation rig, so there is no auth token.
    Tenzir { url: String },
    /// OTLP/HTTP JSON to Vector's `opentelemetry` receiver (NAN-1533). The
    /// realistic producer path: per-record OTLP/JSON is wrapped in the OTLP
    /// export envelope (`resourceSpans`/`resourceMetrics`/`resourceLogs`) and
    /// POSTed to `<base_url>/v1/{traces,metrics,logs}` with
    /// protobuf (`application/x-protobuf`). `base_url` is the receiver root (no
    /// `/v1/...` suffix — the signal-specific path is appended per send).
    /// Default `http://localhost:4318`. Open-core/local OTLP has no shared-token
    /// gate (auth terminates at the LB); managed deploys token-gate the receiver
    /// (FRO-518) and `abort` unauthenticated exports, so `token` carries the
    /// Bearer when one is configured (sent as `Authorization: Bearer <token>`).
    OtlpHttp {
        base_url: String,
        token: Option<String>,
    },
    /// Vector-INDEPENDENT direct OTLP path (NAN-1533) — mirrors Tenzir/Cribl
    /// direct producers. Each per-record OTLP/JSON is INSERTed as one
    /// `{event, timestamp, source_type}` row into the Null staging table
    /// (`otel_spans_raw` / `otel_metrics_raw` / the UDM `logs` lane) via the
    /// ClickHouse HTTP interface (`INSERT ... FORMAT JSONEachRow`, basic auth).
    /// Deterministically exercises the derivation MVs regardless of Vector's
    /// experimental OTLP decode. Default `http://localhost:8123` with the
    /// docker-compose dev creds.
    OtlpClickHouse {
        url: String,
        user: String,
        password: String,
    },
}

/// The three OTLP signal kinds log-blaster can emit. Selects the receiver path
/// (`/v1/<signal>`), the export-envelope key, and the ClickHouse target table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtlpSignal {
    Traces,
    Metrics,
    Logs,
}

impl OtlpSignal {
    /// OTLP/HTTP path suffix (appended to `OtlpHttp::base_url`).
    fn http_path(&self) -> &'static str {
        match self {
            OtlpSignal::Traces => "/v1/traces",
            OtlpSignal::Metrics => "/v1/metrics",
            OtlpSignal::Logs => "/v1/logs",
        }
    }

    /// The `source_type` stamped on the raw-table row (matches the Vector
    /// `*_prep` transforms in `config/vector/03-otlp-source.toml`).
    fn source_type(&self) -> &'static str {
        match self {
            OtlpSignal::Traces => "otlp_trace",
            OtlpSignal::Metrics => "otlp_metric",
            OtlpSignal::Logs => "otlp_log",
        }
    }
}

impl Transport {
    /// Build an HEC transport with a fresh per-process channel UUID. The
    /// channel is required by Splunk HEC sources with ACK enabled (see
    /// `Transport::Hec` docs); callers don't need to think about it.
    /// Uses uuid v7 (the workspace's enabled feature) — Splunk just wants a
    /// well-formed UUID, the version is irrelevant on the wire.
    pub fn new_hec(url: String, token: Option<String>) -> Self {
        let channel = uuid::Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)).to_string();
        Self::Hec {
            url,
            token,
            channel,
        }
    }

    fn url(&self) -> &str {
        match self {
            Transport::Vector { url, .. } => url,
            Transport::Hec { url, .. } => url,
            Transport::Tenzir { url } => url,
            Transport::OtlpHttp { base_url, .. } => base_url,
            Transport::OtlpClickHouse { url, .. } => url,
        }
    }

    fn token(&self) -> Option<&str> {
        match self {
            Transport::Vector { token, .. } => token.as_deref(),
            Transport::Hec { token, .. } => token.as_deref(),
            Transport::Tenzir { .. } => None,
            // OTLP receiver auth terminates at the LB; ClickHouse uses basic auth.
            Transport::OtlpHttp { token, .. } => token.as_deref(),
            Transport::OtlpClickHouse { .. } => None,
        }
    }

    /// Short human label for log lines.
    pub fn kind(&self) -> &'static str {
        match self {
            Transport::Vector { .. } => "vector",
            Transport::Hec { .. } => "hec",
            Transport::Tenzir { .. } => "tenzir",
            Transport::OtlpHttp { .. } => "otlp-http",
            Transport::OtlpClickHouse { .. } => "otlp-clickhouse",
        }
    }

    /// Whether this transport requires each HTTP POST to contain events of a
    /// single `source_type` (`Transport::Vector` sends `X-Source-Type` per
    /// request and binds ingest tokens per source). `Hec` and `Tenzir` carry
    /// `source_type` in-band per record so mixed batches ship in a single POST.
    pub fn requires_per_source_batching(&self) -> bool {
        matches!(self, Transport::Vector { .. })
    }

    /// Fast pre-send wire-byte estimate for pacing the very first batch before
    /// receiver ACKs populate the exact observed bytes-per-event ratio.
    pub fn estimate_batch_wire_bytes(&self, events: &[Event]) -> u64 {
        match self {
            Transport::Vector { .. } => events
                .iter()
                .map(|e| e.message.len() as u64 + 1)
                .sum::<u64>()
                .saturating_sub(u64::from(!events.is_empty())),
            Transport::Hec { .. } => events
                .iter()
                .map(|e| (e.message.len() + e.source_type.len() + 64) as u64)
                .sum(),
            Transport::Tenzir { .. } => events
                .iter()
                .map(|e| (e.message.len() + e.source_type.len() + e.timestamp.len() + 64) as u64)
                .sum(),
            Transport::OtlpHttp { .. } | Transport::OtlpClickHouse { .. } => {
                events.iter().map(|e| e.message.len() as u64).sum()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// OTLP transports (NAN-1533)
// ---------------------------------------------------------------------------
//
// Both OTLP transports ship the SAME per-record OTLP/JSON shape produced by
// `event_core::otlp` (one span / data point / log record per Value). They
// differ only in framing:
//   * OtlpHttp        — wrap N records in the OTLP export envelope and POST to
//                       the receiver's /v1/<signal> endpoint (Vector decodes).
//   * OtlpClickHouse  — INSERT one {event, timestamp, source_type} row per
//                       record into the Null staging table (MV derives columns).

/// ClickHouse target table for a direct-OTLP signal. Traces and metrics ride
/// their own raw lanes; logs ride the UDM `logs` lane. Database-qualified.
fn otlp_ch_target(signal: OtlpSignal) -> &'static str {
    match signal {
        OtlpSignal::Traces => "nanosiem.otel_spans_raw",
        OtlpSignal::Metrics => "nanosiem.otel_metrics_raw",
        // OTLP LogRecords are logs — they ride the existing UDM logs lane
        // (clickhouse/141_logs_otel_correlation.sql). We map the record into a
        // minimal logs row in `ch_logs_row` rather than the raw `event` blob.
        OtlpSignal::Logs => "nanosiem.logs",
    }
}

/// Build the OTLP/HTTP export envelope for a batch of per-record JSON values.
/// Wraps records in the single-resource/single-scope envelope the OTLP spec
/// uses: `resourceSpans[].scopeSpans[].spans[]` (and the metrics/logs analogues).
/// One envelope per POST is valid OTLP — the receiver flattens it back out.
/// NAN-1575: reshape a FLAT log-blaster metric record into the standard OTLP
/// `Metric` the proto expects. Our generators emit flat points
/// (`{name, unit, type, timeUnixNano, asInt|asDouble | count/sum/bucketCounts/
/// explicitBounds, attributes}`) tailored to the direct-CH MV, but proto
/// `Metric` nests a single data oneof (`gauge`/`sum`/`histogram`) each with a
/// `dataPoints[]`. Without this, `from_value` yields a `Metric` with name/unit
/// but NO data points (the flat fields aren't proto Metric fields → dropped).
/// `resource` must already be stripped by the caller. Returns the input
/// unchanged for an unrecognized/absent `type` (fail-open).
fn flat_metric_to_otlp(rec: serde_json::Value) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut obj = match rec {
        Value::Object(o) => o,
        other => return other,
    };
    let kind = match obj.get("type").and_then(Value::as_str) {
        Some(k) => k.to_string(),
        None => return Value::Object(obj),
    };
    let name = obj.remove("name").unwrap_or(Value::Null);
    let unit = obj.remove("unit").unwrap_or(Value::Null);
    obj.remove("type");
    // `opentelemetry-proto` 0.27 `with-serde` decodes `HistogramDataPoint.bucketCounts`
    // (repeated u64) as JSON NUMBERS, but the generator emits the OTLP/JSON string
    // form. A string there fails the flattened decode and the whole metric is swept
    // to `data: None`. Coerce to numbers. (`count` is already a number; `asInt`/
    // `timeUnixNano` are strings which the proto's u64 deserializers accept.)
    if let Some(Value::Array(arr)) = obj.get_mut("bucketCounts") {
        for v in arr.iter_mut() {
            if let Some(n) = v.as_str().and_then(|s| s.parse::<u64>().ok()) {
                *v = Value::from(n);
            }
        }
    }
    // Whatever remains (timeUnixNano, asInt/asDouble or count/sum/bucketCounts/
    // explicitBounds, attributes) is the single data point.
    let datapoint = Value::Object(obj);
    let data = match kind.as_str() {
        "gauge" => json!({ "gauge": { "dataPoints": [datapoint] } }),
        // CUMULATIVE (2) monotonic counter.
        "sum" => json!({ "sum": {
            "dataPoints": [datapoint],
            "aggregationTemporality": 2,
            "isMonotonic": true,
        }}),
        "histogram" => json!({ "histogram": {
            "dataPoints": [datapoint],
            "aggregationTemporality": 2,
        }}),
        _ => return datapoint,
    };
    let mut out = Map::new();
    out.insert("name".to_string(), name);
    out.insert("unit".to_string(), unit);
    if let Value::Object(d) = data {
        out.extend(d);
    }
    Value::Object(out)
}

fn otlp_envelope(signal: OtlpSignal, records: &[serde_json::Value]) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let (resource_key, scope_key, records_key) = match signal {
        OtlpSignal::Traces => ("resourceSpans", "scopeSpans", "spans"),
        OtlpSignal::Metrics => ("resourceMetrics", "scopeMetrics", "metrics"),
        OtlpSignal::Logs => ("resourceLogs", "scopeLogs", "logRecords"),
    };
    // NAN-1575: in OTLP the `resource` lives at the `resourceX[]` level — the
    // span/metric/log-record proto messages have NO `resource` field. Our
    // generators embed `resource` (with `service.name`) ON each record, which
    // the direct-CH path reads from the `event` blob, but the proto/HTTP export
    // would silently drop it. Lift each record's `resource` up to its own
    // resourceX entry (one per record; receivers flatten) so the wire carries
    // service.name and Vector's `.resources` populates.
    let scope = json!({ "name": "log-blaster", "version": "1" });
    let entries: Vec<Value> = records
        .iter()
        .map(|rec| {
            let mut rec = rec.clone();
            let resource = rec
                .as_object_mut()
                .and_then(|o| o.remove("resource"))
                .unwrap_or_else(|| json!({}));
            // NAN-1575: flat metric points -> nested OTLP Metric (gauge/sum/
            // histogram + dataPoints) so the proto carries data, not just name.
            if signal == OtlpSignal::Metrics {
                rec = flat_metric_to_otlp(rec);
            }
            let mut scope_entry = Map::new();
            scope_entry.insert("scope".to_string(), scope.clone());
            scope_entry.insert(records_key.to_string(), json!([rec]));
            let mut entry = Map::new();
            entry.insert("resource".to_string(), resource);
            entry.insert(scope_key.to_string(), Value::Array(vec![Value::Object(scope_entry)]));
            Value::Object(entry)
        })
        .collect();
    let mut top = Map::new();
    top.insert(resource_key.to_string(), Value::Array(entries));
    Value::Object(top)
}

/// Ship a batch of per-record OTLP/JSON values for one signal over the
/// configured OTLP transport, with per-attempt retry. No-op on an empty batch.
pub async fn send_otlp_with_retry(
    client: &Client,
    transport: &Transport,
    signal: OtlpSignal,
    records: &[serde_json::Value],
    max_retries: u32,
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let mut last_err = None;
    for attempt in 0..=max_retries {
        if attempt > 0 {
            let backoff = retry_backoff(attempt);
            warn!(
                "[{}] Retry {}/{} after {:?}",
                transport.kind(),
                attempt,
                max_retries,
                backoff
            );
            tokio::time::sleep(backoff).await;
        }
        let res = match transport {
            Transport::OtlpHttp { .. } => {
                send_otlp_http(client, transport, signal, records).await
            }
            Transport::OtlpClickHouse { .. } => {
                send_otlp_clickhouse(client, transport, signal, records).await
            }
            other => {
                return Err(anyhow::anyhow!(
                    "send_otlp_with_retry called on non-OTLP transport: {}",
                    other.kind()
                ));
            }
        };
        match res {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap())
}

/// NAN-1575: assemble the OTLP metrics export request from individually-decoded
/// metrics. `serde_json` decodes the doubly-nested `#[serde(flatten)]` oneof
/// (`Metric.data` -> `NumberDataPoint.value`) for a metric at the TOP level, but
/// NOT when the metric is an array element inside the full envelope — the array
/// buffering defeats the inner flatten and `data` comes back `None`. So decode
/// each flat metric record standalone and build the ResourceMetrics tree from
/// proto structs. (Logs/traces only have a single flatten level, so they decode
/// fine straight from the envelope.)
fn build_metrics_request(
    records: &[serde_json::Value],
) -> Result<opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest> {
    use anyhow::Context;
    use opentelemetry_proto::tonic::{
        collector::metrics::v1::ExportMetricsServiceRequest,
        common::v1::InstrumentationScope,
        metrics::v1::{Metric, ResourceMetrics, ScopeMetrics},
        resource::v1::Resource,
    };

    let scope = InstrumentationScope {
        name: "log-blaster".to_string(),
        version: "1".to_string(),
        attributes: vec![],
        dropped_attributes_count: 0,
    };
    let mut resource_metrics = Vec::with_capacity(records.len());
    for rec in records {
        let mut rec = rec.clone();
        let resource_json = rec.as_object_mut().and_then(|o| o.remove("resource"));
        let metric_json = flat_metric_to_otlp(rec);
        // Top-level decode — the flatten oneofs resolve here.
        let metric: Metric = serde_json::from_str(&serde_json::to_string(&metric_json)?)
            .context("decode OTLP metric")?;
        let resource: Option<Resource> = match resource_json {
            Some(r) => Some(
                serde_json::from_str(&serde_json::to_string(&r)?).context("decode OTLP resource")?,
            ),
            None => None,
        };
        resource_metrics.push(ResourceMetrics {
            resource,
            scope_metrics: vec![ScopeMetrics {
                scope: Some(scope.clone()),
                metrics: vec![metric],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        });
    }
    Ok(ExportMetricsServiceRequest { resource_metrics })
}

/// OTLP/HTTP protobuf to Vector's `opentelemetry` receiver.
///
/// NAN-1575: Vector's `opentelemetry` source only accepts
/// `application/x-protobuf` — POSTing `application/json` is rejected with
/// `Rejection(InvalidHeader { name: "content-type" })` and the batch is
/// silently dropped. `with-serde` maps our OTLP/JSON envelope (camelCase fields,
/// hex trace/span ids, string-encoded u64 nanos) onto the proto export request;
/// prost encodes the wire bytes the receiver decodes.
async fn send_otlp_http(
    client: &Client,
    transport: &Transport,
    signal: OtlpSignal,
    records: &[serde_json::Value],
) -> Result<()> {
    use anyhow::Context;
    use opentelemetry_proto::tonic::collector::{
        logs::v1::ExportLogsServiceRequest, trace::v1::ExportTraceServiceRequest,
    };
    use prost::Message;

    let base = transport.url().trim_end_matches('/');
    let url = format!("{base}{}", signal.http_path());
    // Logs/traces: deserialize via the STRING/byte path (`from_slice`), NOT
    // `from_value` — serde_json's `from_value` mis-handles `#[serde(flatten)]`
    // oneofs (drops them to `None`). The streaming deserializer decodes the
    // single-flatten-level logs/traces correctly. Metrics have a doubly-nested
    // flatten that fails inside the envelope array, so they're assembled from
    // individually-decoded metrics in `build_metrics_request`.
    let body: Vec<u8> = match signal {
        OtlpSignal::Logs => {
            let json = serde_json::to_vec(&otlp_envelope(signal, records))
                .context("serialize OTLP logs envelope")?;
            serde_json::from_slice::<ExportLogsServiceRequest>(&json)
                .context("build OTLP logs export protobuf")?
                .encode_to_vec()
        }
        OtlpSignal::Traces => {
            let json = serde_json::to_vec(&otlp_envelope(signal, records))
                .context("serialize OTLP traces envelope")?;
            serde_json::from_slice::<ExportTraceServiceRequest>(&json)
                .context("build OTLP traces export protobuf")?
                .encode_to_vec()
        }
        OtlpSignal::Metrics => build_metrics_request(records)?.encode_to_vec(),
    };
    let mut req = client
        .post(url)
        .header("Content-Type", "application/x-protobuf")
        .body(body);
    // Managed deploys token-gate the OTLP receiver (FRO-518) and `abort`
    // unauthenticated exports — which a logs-style sink silently accepts (HTTP
    // 200) while dropping every record. Attach the Bearer when a token is
    // configured; open-core/local OTLP has no gate and ignores it.
    if let Some(tok) = transport.token() {
        req = req.bearer_auth(tok);
    }
    req.send().await?.error_for_status()?;
    Ok(())
}

/// Render the JSONEachRow body for the direct-OTLP ClickHouse path.
///
/// Traces/metrics write the per-record OTLP JSON verbatim into the single
/// `event` column (the MV derives the rest). Logs write a minimal UDM `logs`
/// row instead — the logs lane is a wide UDM table, not a raw `event` blob, so
/// we promote body -> message, severity, and trace_id/span_id (lowercased to
/// match the `lower(col)` correlation convention) directly.
fn otlp_ch_body(signal: OtlpSignal, records: &[serde_json::Value]) -> String {
    let now = chrono::Utc::now();
    match signal {
        OtlpSignal::Traces | OtlpSignal::Metrics => records
            .iter()
            .map(|rec| {
                // One {event, source_type} row. `event` is the OTLP JSON as a
                // STRING (the MV's JSONExtract* reads it); timestamp is left to
                // the raw table's DEFAULT (derived from start/timeUnixNano).
                serde_json::json!({
                    "event": serde_json::to_string(rec).unwrap(),
                    "source_type": signal.source_type(),
                })
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n"),
        OtlpSignal::Logs => records
            .iter()
            .map(|rec| ch_logs_row(rec, now).to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Map one OTLP LogRecord JSON into a minimal UDM `logs` row (JSONEachRow).
fn ch_logs_row(rec: &serde_json::Value, now: chrono::DateTime<chrono::Utc>) -> serde_json::Value {
    // OTLP body is `{stringValue: "..."}`; fall back to the whole record.
    let message = rec["body"]["stringValue"]
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| rec.to_string());
    let sev_text = rec["severityText"].as_str().unwrap_or("INFO").to_lowercase();
    let trace_id = rec["traceId"].as_str().unwrap_or("").to_lowercase();
    let span_id = rec["spanId"].as_str().unwrap_or("").to_lowercase();

    // Pull the entity-overlay semconv attrs the same way the UDM parse would.
    let attr = |key: &str| -> String {
        rec["attributes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|kv| kv["key"] == key))
            .and_then(|kv| kv["value"]["stringValue"].as_str())
            .unwrap_or("")
            .to_string()
    };

    serde_json::json!({
        "timestamp": now.format("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        "message": message,
        "source_type": "otlp_log",
        "source": "otlp",
        "severity": sev_text,
        "trace_id": trace_id,
        "span_id": span_id,
        "src_ip": attr("client.address").to_lowercase(),
        "user": attr("enduser.id"),
        "src_host": attr("host.name"),
        "url": attr("url.path"),
    })
}

/// Direct INSERT into the ClickHouse Null staging table (or logs lane) via the
/// HTTP interface, JSONEachRow body + basic auth.
async fn send_otlp_clickhouse(
    client: &Client,
    transport: &Transport,
    signal: OtlpSignal,
    records: &[serde_json::Value],
) -> Result<()> {
    let (url, user, password) = match transport {
        Transport::OtlpClickHouse {
            url,
            user,
            password,
        } => (url, user, password),
        other => {
            return Err(anyhow::anyhow!(
                "send_otlp_clickhouse called on {} transport",
                other.kind()
            ))
        }
    };

    let table = otlp_ch_target(signal);
    let body = otlp_ch_body(signal, records);
    // The column list mirrors the JSONEachRow keys we emit. For traces/metrics
    // that is (event, source_type); for logs it is the promoted UDM subset.
    // The query rides as a URL `?query=` param (ClickHouse HTTP interface); the
    // JSONEachRow rows are the POST body.
    // The query is a fixed-shape statement (`INSERT INTO <table> FORMAT
    // JSONEachRow`) — only spaces need escaping for the URL `?query=` param;
    // table names are ASCII identifiers with dots. Avoids pulling in a urlencode
    // crate for a single space-replace.
    let query = format!("INSERT INTO {table} FORMAT JSONEachRow");
    let endpoint = format!(
        "{}/?query={}",
        url.trim_end_matches('/'),
        query.replace(' ', "%20")
    );

    client
        .post(endpoint)
        .basic_auth(user, Some(password))
        .header("Content-Type", "application/x-ndjson")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// One correlated security-signal UDM log row for the combo-join lane
/// (NAN-1566). Shaped as an auth FAILURE so the spans<->logs correlation is a
/// meaningful security pivot: `auth_result=failure` + a `user` + an `src_ip`,
/// optionally carrying the `trace_id` of a just-emitted span.
///
/// `trace_id` is lowercased to match the `lower(col)` correlation convention and
/// the lowercase-hex span ids the otel_spans MV writes; an empty `trace_id`
/// yields a normal (uncorrelated) row.
#[derive(Debug, Clone)]
pub struct ComboLogRow {
    pub trace_id: String,
    pub user: String,
    pub src_ip: String,
    pub failure: bool,
}

/// INSERT a batch of combo-join security-signal log rows DIRECTLY into
/// `nanosiem.logs` via the ClickHouse HTTP interface (JSONEachRow + basic auth).
///
/// combo-join uses the direct-CH path (mirroring `send_otlp_clickhouse`) on
/// PURPOSE: `logs.trace_id` is a first-class UDM column, but the demo
/// source-type parsers don't carry `trace_id` through the Vector pipeline, so a
/// pipeline send would silently drop it. Writing the row straight to `logs`
/// makes the spans<->logs trace_id overlap deterministic for validation. CH
/// fills every other column from its DEFAULTs.
pub async fn insert_combo_log_rows(
    client: &Client,
    transport: &Transport,
    rows: &[ComboLogRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let (url, user_cred, password) = match transport {
        Transport::OtlpClickHouse {
            url,
            user,
            password,
        } => (url, user, password),
        other => {
            return Err(anyhow::anyhow!(
                "insert_combo_log_rows requires the OtlpClickHouse transport, got {}",
                other.kind()
            ))
        }
    };

    let now = chrono::Utc::now();
    let ts = now.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
    let body: String = rows
        .iter()
        .map(|r| {
            let (action, auth_result, status, severity, msg) = if r.failure {
                (
                    "auth_failure",
                    "failure",
                    "failure",
                    "high",
                    format!(
                        "authentication failure for user {} from {}",
                        r.user, r.src_ip
                    ),
                )
            } else {
                (
                    "auth_success",
                    "success",
                    "success",
                    "info",
                    format!("authentication success for user {} from {}", r.user, r.src_ip),
                )
            };
            serde_json::json!({
                "timestamp": ts,
                "message": msg,
                "source_type": "combo_join_auth",
                "source": "combo-join",
                "trace_id": r.trace_id.to_lowercase(),
                // Lowercase src_ip to match the ingest-lowercased raw-column
                // convention for IP equality (CLAUDE.md ClickHouse notes).
                "src_ip": r.src_ip.to_lowercase(),
                "user": r.user,
                "auth_type": "password",
                "auth_result": auth_result,
                "action": action,
                "result": auth_result,
                "status": status,
                "severity": severity,
                "category": "authentication",
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");

    let query = "INSERT INTO nanosiem.logs FORMAT JSONEachRow";
    let endpoint = format!(
        "{}/?query={}",
        url.trim_end_matches('/'),
        query.replace(' ', "%20")
    );
    client
        .post(endpoint)
        .basic_auth(user_cred, Some(password))
        .header("Content-Type", "application/x-ndjson")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Send a batch of pre-shaped JSON records as NDJSON under a fixed
/// `X-Source-Type` (e.g. `nano_enrich` for enrichment-lane records, NAN-1154).
/// Unlike `send_event`, the records aren't `Event`s — they're arbitrary
/// serializable payloads (e.g. identity seed records). Vector transport only.
pub async fn send_json_records<T: serde::Serialize>(
    client: &Client,
    transport: &Transport,
    source_type: &str,
    records: &[T],
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let body: String = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let mut req = client
        .post(transport.url())
        .header("Content-Type", "application/x-ndjson")
        .header("X-Source-Type", source_type)
        .body(body);
    if let Some(t) = transport.token() {
        req = req.bearer_auth(t);
    }
    req.send().await?.error_for_status()?;
    Ok(())
}

/// Send a single event over the configured transport.
pub async fn send_event(client: &Client, transport: &Transport, event: &Event) -> Result<()> {
    match transport {
        Transport::Vector { .. } => send_event_vector(client, transport, event).await,
        Transport::Hec { .. } => send_event_hec(client, transport, event).await,
        Transport::Tenzir { .. } => send_tenzir_batch(client, transport, &[event]).await,
        // OTLP transports carry OTLP/JSON records, not raw `Event`s — callers
        // use `send_otlp_with_retry`. Reaching here is a wiring bug.
        Transport::OtlpHttp { .. } | Transport::OtlpClickHouse { .. } => Err(anyhow::anyhow!(
            "send_event called on OTLP transport ({}); use send_otlp_with_retry",
            transport.kind()
        )),
    }
}

/// Outcome of a batched send with exact HTTP wire payload byte counts.
#[derive(Debug)]
pub struct BatchSendOutcome {
    /// Exact UTF-8 byte length of HTTP request bodies accepted by the receiver.
    pub wire_bytes_ok: u64,
    /// Exact UTF-8 byte length of HTTP request bodies that failed after retries.
    pub wire_bytes_failed: u64,
    /// `Ok(())` when every group in the batch succeeded, else the last error.
    pub result: Result<()>,
}

/// Send a batch with per-group retry. Vector groups by source_type; HEC and
/// Tenzir send a single line-delimited stream (source identity is in-band).
pub async fn send_batch_with_retry(
    client: &Client,
    transport: &Transport,
    events: &[Event],
    max_retries: u32,
) -> Result<()> {
    send_batch_with_retry_bytes(client, transport, events, max_retries)
        .await
        .result
}

/// Send a batch with per-group retry and return exact HTTP wire bytes sent/failed.
///
/// Serialises each request body once and reuses it across retry attempts so
/// retries never double-allocate and wire byte totals match the exact HTTP body
/// length placed on the wire.
pub async fn send_batch_with_retry_bytes(
    client: &Client,
    transport: &Transport,
    events: &[Event],
    max_retries: u32,
) -> BatchSendOutcome {
    if events.is_empty() {
        return BatchSendOutcome {
            wire_bytes_ok: 0,
            wire_bytes_failed: 0,
            result: Ok(()),
        };
    }
    match transport {
        Transport::Vector { .. } => {
            send_batch_vector_with_retry_bytes(client, transport, events, max_retries).await
        }
        Transport::Hec { .. } => {
            send_batch_hec_with_retry_bytes(client, transport, events, max_retries).await
        }
        Transport::Tenzir { .. } => {
            send_batch_tenzir_with_retry_bytes(client, transport, events, max_retries).await
        }
        Transport::OtlpHttp { .. } | Transport::OtlpClickHouse { .. } => BatchSendOutcome {
            wire_bytes_ok: 0,
            wire_bytes_failed: 0,
            result: Err(anyhow::anyhow!(
                "send_batch_with_retry called on OTLP transport ({}); use send_otlp_with_retry",
                transport.kind()
            )),
        },
    }
}

// ---------------------------------------------------------------------------
// Vector transport (raw records: NDJSON or text/plain + X-Source-Type + Bearer)
// ---------------------------------------------------------------------------

async fn send_event_vector(client: &Client, transport: &Transport, event: &Event) -> Result<()> {
    send_ndjson_group(client, transport, &event.source_type, &[event]).await
}

/// HTTP-lane request body: the RAW records, one per line, never the
/// `{message, timestamp, source_type}` generator envelope.
///
/// The `/ingest` lane keeps a JSON record whole as `.message` and does not
/// unwrap a `message` field (d068580ea, "preserve JSON records"), so parsers
/// see exactly what is on the line. Sending the envelope made every OCSF
/// parser read the wrapper and fall back (activity 99 / Base Event). The
/// source is identified by the bound ingest token (or `X-Source-Type`).
///
/// A group whose every record is a JSON object goes as NDJSON; anything else
/// (Apache access lines) goes as `text/plain`, one line per event. Embedded
/// newlines would split a record under the lane's newline framing, so they
/// are flattened to spaces (generators emit compact single-line records).
pub(crate) fn vector_raw_body(events: &[&Event]) -> (&'static str, String) {
    let all_json = !events.is_empty()
        && events.iter().all(|e| {
            // Shape check, not a full parse: blast mode sends ~50k records/s.
            let m = e.message.trim();
            m.starts_with('{') && m.ends_with('}')
        });
    let body = events
        .iter()
        .map(|e| {
            if e.message.contains(['\n', '\r']) {
                e.message.replace(['\n', '\r'], " ")
            } else {
                e.message.clone()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let content_type = if all_json {
        "application/x-ndjson"
    } else {
        "text/plain"
    };
    (content_type, body)
}

/// Shared zero-copy retry helper for pre-serialized HTTP payloads.
///
/// Converts `body` into a reference-counted [`Bytes`] buffer once so attempt 0
/// and every retry share the same backing allocation with O(1) clones, and
/// counts `wire_bytes` once per logical batch regardless of retry count.
async fn send_body_with_retry_bytes<F, Fut>(
    label: &str,
    body: String,
    max_retries: u32,
    mut send_once: F,
) -> BatchSendOutcome
where
    F: FnMut(Bytes) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let body = Bytes::from(body);
    let wire_bytes = body.len() as u64;
    let mut last_err = None;
    for attempt in 0..=max_retries {
        if attempt > 0 {
            let backoff = retry_backoff(attempt);
            warn!(
                "[{}] Retry {}/{} after {:?}",
                label, attempt, max_retries, backoff
            );
            tokio::time::sleep(backoff).await;
        }
        match send_once(body.clone()).await {
            Ok(()) => {
                return BatchSendOutcome {
                    wire_bytes_ok: wire_bytes,
                    wire_bytes_failed: 0,
                    result: Ok(()),
                };
            }
            Err(e) => last_err = Some(e),
        }
    }
    BatchSendOutcome {
        wire_bytes_ok: 0,
        wire_bytes_failed: wire_bytes,
        result: Err(last_err.expect("attempt 0 always executes")),
    }
}

async fn send_ndjson_body(
    client: &Client,
    transport: &Transport,
    source_type: &str,
    content_type: &'static str,
    body: Bytes,
) -> Result<()> {
    let mut req = client
        .post(transport.url())
        .header("Content-Type", content_type)
        .header("X-Source-Type", source_type)
        .body(body);

    if let Some(t) = transport.token() {
        req = req.bearer_auth(t);
    }
    req.send().await?.error_for_status()?;
    Ok(())
}

async fn send_ndjson_group(
    client: &Client,
    transport: &Transport,
    source_type: &str,
    events: &[&Event],
) -> Result<()> {
    let (content_type, body) = vector_raw_body(events);
    send_ndjson_body(client, transport, source_type, content_type, Bytes::from(body)).await
}

async fn send_ndjson_group_with_retry_bytes(
    client: &Client,
    transport: &Transport,
    source_type: &str,
    events: &[&Event],
    max_retries: u32,
) -> BatchSendOutcome {
    let (content_type, body) = vector_raw_body(events);
    send_body_with_retry_bytes(source_type, body, max_retries, |payload| {
        send_ndjson_body(client, transport, source_type, content_type, payload)
    })
    .await
}

// ---------------------------------------------------------------------------
// Per-source batch accumulator (prevents 16x HTTP POST fragmentation)
// ---------------------------------------------------------------------------

/// A homogeneous (or in-band mixed) batch popped from [`SourceBatcher`], ready
/// to ship as a single HTTP POST.
#[derive(Debug)]
pub struct ReadyBatch<M = ()> {
    /// Set to `Some(source_type)` when grouping per source (`Transport::Vector`),
    /// or `None` when accumulating mixed-source batches (`Hec`/`Tenzir`).
    pub source_type: Option<String>,
    pub events: Vec<Event>,
    /// Caller metadata attached to events inside this exact batch (e.g.
    /// backfill needle `(slot, NeedleRecord)` pairs bound to the `aws_cloudtrail`
    /// POST that carries those needles).
    pub meta: Vec<M>,
}

struct AccumulatorBucket<M> {
    events: Vec<Event>,
    meta: Vec<M>,
    created_at: Instant,
    sim_utc_day: Option<i64>,
}

/// Accumulates events into full `batch_size` per-`source_type` HTTP batches so
/// multi-source workloads (e.g. 16-source `--realistic-baselines` or
/// `--payload-profile enterprise`) emit full `--batch-size` POSTs per source
/// instead of fragmenting every mixed batch into 16 tiny 20–170 event POSTs.
///
/// For in-band transports (`Transport::Hec`, `Transport::Tenzir`), pass
/// `group_by_source = false` (or use [`Self::for_transport`]) so mixed-source
/// events ship together in single full-size HTTP POSTs.
pub struct SourceBatcher<M = ()> {
    batch_size: usize,
    group_by_source: bool,
    buckets: HashMap<String, AccumulatorBucket<M>>,
    /// Deterministic insertion order for `drain_expired` / `drain_all`.
    order: Vec<String>,
    pending_events: usize,
}

impl<M> SourceBatcher<M> {
    /// Create a batch accumulator targeting `batch_size` events per flushed batch.
    pub fn new(batch_size: usize, group_by_source: bool) -> Self {
        Self {
            batch_size: batch_size.max(1),
            group_by_source,
            buckets: HashMap::new(),
            order: Vec::new(),
            pending_events: 0,
        }
    }

    /// Create a batch accumulator configured automatically for `transport`:
    /// groups per `source_type` on `Transport::Vector`, and keeps mixed batches
    /// together on `Transport::Hec` / `Transport::Tenzir`.
    pub fn for_transport(batch_size: usize, transport: &Transport) -> Self {
        Self::new(batch_size, transport.requires_per_source_batching())
    }

    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    pub fn pending_events(&self) -> usize {
        self.pending_events
    }

    pub fn is_empty(&self) -> bool {
        self.pending_events == 0
    }

    /// Push one event (and optional associated metadata). Returns a full
    /// `batch_size` [`ReadyBatch`] immediately when that source's bucket fills.
    pub fn push(&mut self, event: Event, meta: Option<M>, now: Instant) -> Option<ReadyBatch<M>> {
        let key = if self.group_by_source {
            event.source_type.clone()
        } else {
            String::new()
        };
        self.push_inner(key, event, meta, None, now)
    }

    /// Push one event belonging to simulated UTC day `sim_utc_day` (used by
    /// chronological backfill). Whenever any buffered bucket holds events from
    /// a different simulated UTC day, **every** such bucket across all sources
    /// is flushed first so low-weight sources never smear earlier UTC days into
    /// later backfill segments and no HTTP POST crosses a UTC day boundary.
    pub fn push_with_sim_day(
        &mut self,
        event: Event,
        meta: Option<M>,
        sim_utc_day: i64,
        now: Instant,
    ) -> Vec<ReadyBatch<M>> {
        let key = if self.group_by_source {
            event.source_type.clone()
        } else {
            String::new()
        };
        let mut flushed = self.drain_other_sim_days(sim_utc_day);
        if let Some(batch) = self.push_inner(key, event, meta, Some(sim_utc_day), now) {
            flushed.push(batch);
        }
        flushed
    }

    /// Flush every non-empty bucket whose `sim_utc_day` differs from
    /// `current_sim_utc_day` (preserving deterministic insertion order).
    pub fn drain_other_sim_days(&mut self, current_sim_utc_day: i64) -> Vec<ReadyBatch<M>> {
        let stale_keys: Vec<String> = self
            .order
            .iter()
            .filter(|k| {
                self.buckets.get(*k).is_some_and(|b| {
                    !b.events.is_empty()
                        && b.sim_utc_day.is_some_and(|d| d != current_sim_utc_day)
                })
            })
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(stale_keys.len());
        for key in stale_keys {
            if let Some(batch) = self.take_bucket(&key) {
                out.push(batch);
            }
        }
        out
    }

    fn push_inner(
        &mut self,
        key: String,
        event: Event,
        meta: Option<M>,
        sim_utc_day: Option<i64>,
        now: Instant,
    ) -> Option<ReadyBatch<M>> {
        if !self.buckets.contains_key(&key) {
            self.order.push(key.clone());
            self.buckets.insert(
                key.clone(),
                AccumulatorBucket {
                    events: Vec::with_capacity(self.batch_size),
                    meta: Vec::new(),
                    created_at: now,
                    sim_utc_day,
                },
            );
        }
        let bucket = self
            .buckets
            .get_mut(&key)
            .expect("bucket inserted above");
        bucket.events.push(event);
        if let Some(m) = meta {
            bucket.meta.push(m);
        }
        self.pending_events += 1;
        if bucket.events.len() >= self.batch_size {
            self.take_bucket(&key)
        } else {
            None
        }
    }

    /// Earliest wall-clock instant at which any currently buffered bucket will
    /// reach `max_age` (or `None` when no events are buffered or addition overflows).
    pub fn next_expiry(&self, max_age: Duration) -> Option<Instant> {
        self.buckets
            .values()
            .filter(|b| !b.events.is_empty())
            .filter_map(|b| b.created_at.checked_add(max_age))
            .min()
    }

    /// Flush every non-empty bucket whose oldest buffered event has waited at
    /// least `max_age`, preventing low-weight sources from stalling under low EPS.
    pub fn drain_expired(&mut self, now: Instant, max_age: Duration) -> Vec<ReadyBatch<M>> {
        let expired_keys: Vec<String> = self
            .order
            .iter()
            .filter(|k| {
                self.buckets
                    .get(*k)
                    .is_some_and(|b| !b.events.is_empty() && now.saturating_duration_since(b.created_at) >= max_age)
            })
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(batch) = self.take_bucket(&key) {
                out.push(batch);
            }
        }
        out
    }

    /// Flush every remaining partial bucket cleanly (end-of-blast or shutdown).
    pub fn drain_all(&mut self) -> Vec<ReadyBatch<M>> {
        let keys = std::mem::take(&mut self.order);
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(bucket) = self.buckets.remove(&key) {
                if !bucket.events.is_empty() {
                    self.pending_events = self.pending_events.saturating_sub(bucket.events.len());
                    out.push(ReadyBatch {
                        source_type: if self.group_by_source { Some(key) } else { None },
                        events: bucket.events,
                        meta: bucket.meta,
                    });
                }
            }
        }
        self.buckets.clear();
        self.pending_events = 0;
        out
    }

    fn take_bucket(&mut self, key: &str) -> Option<ReadyBatch<M>> {
        let bucket = self.buckets.remove(key)?;
        self.order.retain(|k| k != key);
        self.pending_events = self.pending_events.saturating_sub(bucket.events.len());
        if bucket.events.is_empty() {
            return None;
        }
        Some(ReadyBatch {
            source_type: if self.group_by_source {
                Some(key.to_string())
            } else {
                None
            },
            events: bucket.events,
            meta: bucket.meta,
        })
    }
}

async fn send_batch_vector_with_retry_bytes(
    client: &Client,
    transport: &Transport,
    events: &[Event],
    max_retries: u32,
) -> BatchSendOutcome {
    let Some(first) = events.first() else {
        return BatchSendOutcome {
            wire_bytes_ok: 0,
            wire_bytes_failed: 0,
            result: Ok(()),
        };
    };
    // Fast path: when events were pre-accumulated per `source_type` (the common
    // path via `SourceBatcher`), skip HashMap regrouping and emit one single
    // HTTP POST directly.
    let first_source = first.source_type.as_str();
    if events.iter().all(|e| e.source_type == first_source) {
        let refs: Vec<&Event> = events.iter().collect();
        return send_ndjson_group_with_retry_bytes(
            client,
            transport,
            first_source,
            &refs,
            max_retries,
        )
        .await;
    }

    let mut order: Vec<&str> = Vec::new();
    let mut grouped: HashMap<&str, Vec<&Event>> = HashMap::new();
    for event in events {
        grouped
            .entry(event.source_type.as_str())
            .or_insert_with(|| {
                order.push(event.source_type.as_str());
                Vec::new()
            })
            .push(event);
    }

    let mut wire_bytes_ok = 0u64;
    let mut wire_bytes_failed = 0u64;
    let mut last_err = None;
    for source_type in order {
        let group = &grouped[source_type];
        let outcome =
            send_ndjson_group_with_retry_bytes(client, transport, source_type, group, max_retries)
                .await;
        wire_bytes_ok += outcome.wire_bytes_ok;
        wire_bytes_failed += outcome.wire_bytes_failed;
        if let Err(e) = outcome.result {
            last_err = Some(e);
        }
    }
    BatchSendOutcome {
        wire_bytes_ok,
        wire_bytes_failed,
        result: match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        },
    }
}

// ---------------------------------------------------------------------------
// HEC transport (line-delimited JSON envelopes + Splunk auth)
// ---------------------------------------------------------------------------

/// HEC wire envelope. Mirrors Splunk's documented schema for the
/// `/services/collector/event` endpoint. The OOTB `hec_normalize` transform
/// (`config/vector/02-hec-source.toml`) reads `.sourcetype` and `.event`,
/// then writes `.source_type` and `.message` for the rest of the pipeline.
#[derive(Debug, Serialize)]
struct HecEnvelope<'a> {
    /// Epoch seconds (float). Vector accepts both seconds and milliseconds;
    /// we always emit seconds-as-float to match Splunk's own forwarders.
    time: f64,
    sourcetype: &'a str,
    /// The raw log payload. We pass the message as a string — hec_normalize
    /// handles the `is_string(.event)` branch and lifts it into `.message`.
    event: &'a str,
}

impl<'a> HecEnvelope<'a> {
    fn from_event(event: &'a Event) -> Self {
        Self {
            time: event_epoch_seconds(event),
            sourcetype: &event.source_type,
            event: &event.message,
        }
    }
}

/// Parse the event's ISO-8601 timestamp into epoch seconds. Falls back to
/// 0.0 on malformed input — Vector's splunk_hec source will then stamp the
/// arrival time, which is fine for a load-generator. We don't want to bail
/// on a single bad parse.
fn event_epoch_seconds(event: &Event) -> f64 {
    DateTime::parse_from_rfc3339(&event.timestamp)
        .map(|t| t.timestamp() as f64 + (t.timestamp_subsec_micros() as f64 / 1_000_000.0))
        .unwrap_or(0.0)
}

/// Serialise events as a line-delimited HEC envelope stream. Splunk's HEC
/// accepts either newline-separated or whitespace-separated JSON objects;
/// Vector's `splunk_hec` source accepts both. We use newlines for log
/// readability when debugging with `curl -v`.
fn hec_body(events: &[&Event]) -> String {
    events
        .iter()
        .map(|e| serde_json::to_string(&HecEnvelope::from_event(e)).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Returns the HEC channel UUID for ack-required sources. Panics if called
/// on a non-HEC transport — `send_event` dispatches on the variant before
/// calling these helpers, so the variant is known here.
fn hec_channel(transport: &Transport) -> &str {
    match transport {
        Transport::Hec { channel, .. } => channel,
        Transport::Vector { .. } => unreachable!("hec_channel called on Vector transport"),
        Transport::Tenzir { .. } => unreachable!("hec_channel called on Tenzir transport"),
        Transport::OtlpHttp { .. } | Transport::OtlpClickHouse { .. } => {
            unreachable!("hec_channel called on OTLP transport")
        }
    }
}

async fn send_event_hec(client: &Client, transport: &Transport, event: &Event) -> Result<()> {
    let body = serde_json::to_string(&HecEnvelope::from_event(event)).unwrap();
    send_hec_body(client, transport, Bytes::from(body)).await
}

async fn send_hec_body(client: &Client, transport: &Transport, body: Bytes) -> Result<()> {
    let mut req = client
        .post(transport.url())
        .header("Content-Type", "application/json")
        .header("X-Splunk-Request-Channel", hec_channel(transport))
        .body(body);
    if let Some(t) = transport.token() {
        req = req.header("Authorization", format!("Splunk {t}"));
    }
    req.send().await?.error_for_status()?;
    Ok(())
}

async fn send_batch_hec_with_retry_bytes(
    client: &Client,
    transport: &Transport,
    events: &[Event],
    max_retries: u32,
) -> BatchSendOutcome {
    let refs: Vec<&Event> = events.iter().collect();
    let body = hec_body(&refs);
    send_body_with_retry_bytes("hec", body, max_retries, |payload| {
        send_hec_body(client, transport, payload)
    })
    .await
}

// ---------------------------------------------------------------------------
// Tenzir transport (raw-Event NDJSON to an `accept_http` source, no auth)
// ---------------------------------------------------------------------------

/// Serialise events as NDJSON of the raw `Event` wire shape. Tenzir's
/// `read_ndjson` parses one envelope per line; the TQL router reads
/// `source_type` in-band, so unlike the Vector transport no per-source
/// grouping is needed.
fn tenzir_body(events: &[&Event]) -> String {
    events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

async fn send_tenzir_body(client: &Client, transport: &Transport, body: Bytes) -> Result<()> {
    client
        .post(transport.url())
        .header("Content-Type", "application/x-ndjson")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn send_tenzir_batch(
    client: &Client,
    transport: &Transport,
    events: &[&Event],
) -> Result<()> {
    let body = tenzir_body(events);
    send_tenzir_body(client, transport, Bytes::from(body)).await
}

async fn send_batch_tenzir_with_retry_bytes(
    client: &Client,
    transport: &Transport,
    events: &[Event],
    max_retries: u32,
) -> BatchSendOutcome {
    let refs: Vec<&Event> = events.iter().collect();
    let body = tenzir_body(&refs);
    send_body_with_retry_bytes("tenzir", body, max_retries, |payload| {
        send_tenzir_body(client, transport, payload)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_event(source_type: &str, message: &str, timestamp: &str) -> Event {
        Event {
            message: message.to_string(),
            timestamp: timestamp.to_string(),
            source_type: source_type.to_string(),
            display_label: String::new(),
        }
    }

    /// HEC envelope must carry `time`, `sourcetype`, `event` exactly —
    /// hec_normalize reads `.sourcetype` and `.event`, then routing rules
    /// match on the resulting `source_type`.
    #[test]
    fn hec_envelope_shape() {
        let event = fake_event(
            "windows_sysmon",
            r#"{"EventID":1}"#,
            "2026-05-20T11:30:00.250000Z",
        );
        let env = HecEnvelope::from_event(&event);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();

        assert_eq!(json["sourcetype"], "windows_sysmon");
        assert_eq!(json["event"], r#"{"EventID":1}"#);
        // 2026-05-20T11:30:00.25Z → 1779276600.25 epoch seconds.
        let t = json["time"].as_f64().expect("time must be number");
        assert!(
            (t - 1779276600.25).abs() < 0.01,
            "expected ~1779276600.25, got {t}",
        );
    }

    /// Batch body is newline-delimited JSON objects (NOT a JSON array,
    /// NOT comma-separated). Vector's splunk_hec source parses this stream.
    #[test]
    fn hec_body_is_newline_delimited_envelopes() {
        let a = fake_event("sysmon", "msg-a", "2026-05-20T11:30:00Z");
        let b = fake_event("apache_http_server", "msg-b", "2026-05-20T11:30:01Z");
        let refs: Vec<&Event> = vec![&a, &b];
        let body = hec_body(&refs);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 lines, got: {body}");
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["sourcetype"], "sysmon");
        assert_eq!(second["sourcetype"], "apache_http_server");
        // No JSON-array wrapping.
        assert!(!body.starts_with('['), "body must not be wrapped in []: {body}");
    }

    /// Malformed timestamp must not panic — fall back to 0.0 so the HEC
    /// source stamps arrival time. log-blaster runs for hours; a single
    /// bad parse can't bring it down.
    #[test]
    fn hec_envelope_falls_back_on_bad_timestamp() {
        let event = fake_event("sysmon", "msg", "not-a-timestamp");
        let env = HecEnvelope::from_event(&event);
        assert_eq!(env.time, 0.0);
    }

    #[test]
    fn transport_kind_label() {
        let v = Transport::Vector {
            url: "http://x".into(),
            token: None,
        };
        let h = Transport::Hec {
            url: "http://x:8088/services/collector/event".into(),
            token: None,
            channel: "00000000-0000-0000-0000-000000000000".into(),
        };
        let t = Transport::Tenzir {
            url: "http://x:9095".into(),
        };
        assert_eq!(v.kind(), "vector");
        assert_eq!(h.kind(), "hec");
        assert_eq!(t.kind(), "tenzir");
    }

    /// NAN-1402: the Tenzir body is NDJSON of the RAW Event shape — the TQL
    /// router reads `.message` (pre-parse payload), `.timestamp`, and
    /// `.source_type` in-band. No envelope rewrap, no JSON-array wrapping.
    #[test]
    fn tenzir_body_is_raw_event_ndjson() {
        let a = fake_event(
            "windows_sysmon",
            r#"{"event_id":1}"#,
            "2026-06-11T11:30:00Z",
        );
        let b = fake_event(
            "apache_access",
            r#"203.0.113.7 - - [11/Jun/2026:11:30:01 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8.5.0""#,
            "2026-06-11T11:30:01Z",
        );
        let refs: Vec<&Event> = vec![&a, &b];
        let body = tenzir_body(&refs);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 lines, got: {body}");
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["source_type"], "windows_sysmon");
        assert_eq!(first["message"], r#"{"event_id":1}"#);
        assert_eq!(second["source_type"], "apache_access");
        assert!(
            second["message"].as_str().unwrap().contains("GET / HTTP/1.1"),
            "raw apache line must survive verbatim: {body}"
        );
        assert!(!body.starts_with('['), "body must not be wrapped in []: {body}");
    }

    /// NAN-919: HEC sources with `acknowledgements.enabled = true` (nano's
    /// OOTB `02-hec-source.toml`) reject POSTs without the channel header
    /// with 400. The helper must extract the channel; missing it would be
    /// a programmer error since `send_event` dispatches on the variant.
    #[test]
    fn hec_channel_extracts_the_uuid() {
        let h = Transport::Hec {
            url: "http://x".into(),
            token: None,
            channel: "deadbeef-0000-0000-0000-000000000000".into(),
        };
        assert_eq!(hec_channel(&h), "deadbeef-0000-0000-0000-000000000000");
    }

    // ----------------------------------------------------------------------
    // NAN-953: retry_backoff must cap at ~128s so a caller passing a large
    // `max_retries` can't overflow into a multi-day sleep. The function is
    // pub(crate) so any future caller in this file inherits the cap.
    // ----------------------------------------------------------------------

    #[test]
    fn retry_backoff_first_attempt_is_500ms() {
        // attempt=1 → 500 × 2^0 = 500ms (unchanged from pre-NAN-953).
        assert_eq!(retry_backoff(1), TokioDuration::from_millis(500));
    }

    #[test]
    fn retry_backoff_second_attempt_is_1000ms() {
        // attempt=2 → 500 × 2^1 = 1000ms.
        assert_eq!(retry_backoff(2), TokioDuration::from_millis(1000));
    }

    #[test]
    fn retry_backoff_third_attempt_is_2000ms() {
        // attempt=3 → 500 × 2^2 = 2000ms (this is what current callers
        // see — they pass max_retries=3).
        assert_eq!(retry_backoff(3), TokioDuration::from_millis(2000));
    }

    #[test]
    fn retry_backoff_caps_at_128s_at_attempt_9() {
        // attempt=9 → exp clamped at 8 → 500 × 256 = 128_000ms.
        assert_eq!(retry_backoff(9), TokioDuration::from_millis(128_000));
    }

    #[test]
    fn retry_backoff_stays_capped_for_pathological_attempt() {
        // Pre-NAN-953 attempt=53 would have produced 2^52 × 500 ≈ 71 years
        // and attempt=64 would panic on `pow` overflow. Both must clamp.
        assert_eq!(retry_backoff(53), TokioDuration::from_millis(128_000));
        assert_eq!(retry_backoff(64), TokioDuration::from_millis(128_000));
        assert_eq!(retry_backoff(u32::MAX), TokioDuration::from_millis(128_000));
    }

    #[test]
    fn retry_backoff_handles_zero_attempt_gracefully() {
        // 0-attempt isn't expected (callers gate on `attempt > 0`) but
        // saturating_sub(1) yields 0, so 500 × 2^0 = 500ms — same as
        // attempt=1. No panic.
        assert_eq!(retry_backoff(0), TokioDuration::from_millis(500));
    }

    #[test]
    #[should_panic(expected = "hec_channel called on Vector transport")]
    fn hec_channel_panics_on_vector_transport() {
        let v = Transport::Vector {
            url: "http://x".into(),
            token: None,
        };
        let _ = hec_channel(&v);
    }

    /// Realistic post-generator OTLP/JSON log record: hex trace/span ids,
    /// string-encoded `timeUnixNano`, an embedded per-record `resource` with
    /// `service.name` (the shape `gen_log` produces).
    fn sample_log_record() -> serde_json::Value {
        serde_json::json!({
            "timeUnixNano": "1700000000000000000",
            "observedTimeUnixNano": "1700000000000000000",
            "severityNumber": 9,
            "severityText": "INFO",
            "body": { "stringValue": "handled request (/api/x)" },
            "traceId": "5b8efff798038103d269b633813fc60c",
            "spanId": "eee19b7ec3c1b174",
            "attributes": [{ "key": "url.path", "value": { "stringValue": "/api/x" } }],
            "resource": { "attributes": [
                { "key": "service.name", "value": { "stringValue": "frontend" } }
            ] }
        })
    }

    /// NAN-1575: the proto LogRecord has no `resource` field — resource lives at
    /// the resourceLogs[] level. `otlp_envelope` must lift the per-record
    /// `resource` up there (and strip it from the record) or service.name is
    /// dropped on the proto/HTTP export.
    #[test]
    fn otlp_envelope_lifts_resource_to_resource_level() {
        let env = otlp_envelope(OtlpSignal::Logs, &[sample_log_record()]);
        let rl = &env["resourceLogs"][0];
        assert_eq!(
            rl["resource"]["attributes"][0]["key"], "service.name",
            "resource must be lifted to the resourceLogs[] entry"
        );
        let lr = &rl["scopeLogs"][0]["logRecords"][0];
        assert!(
            lr.get("resource").is_none(),
            "the per-record `resource` must be stripped after lifting"
        );
        assert_eq!(lr["severityText"], "INFO");
    }

    /// NAN-1575: the load-bearing conversion — our OTLP/JSON envelope must
    /// deserialize into the proto export request via `with-serde` (honoring hex
    /// trace/span ids + string-encoded u64 nanos) and prost-encode to non-empty
    /// bytes. A regression here = `--otlp` silently drops every batch again.
    #[test]
    fn otlp_logs_envelope_round_trips_to_protobuf() {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
        use prost::Message;

        let env = otlp_envelope(OtlpSignal::Logs, &[sample_log_record()]);
        let json = serde_json::to_vec(&env).unwrap();
        let req: ExportLogsServiceRequest =
            serde_json::from_slice(&json).expect("OTLP/JSON envelope must parse into the proto");
        let bytes = req.encode_to_vec();
        assert!(!bytes.is_empty(), "encoded protobuf must be non-empty");

        assert_eq!(req.resource_logs.len(), 1);
        let rl = &req.resource_logs[0];
        // service.name survived at the resource level.
        let res = rl.resource.as_ref().expect("resource present");
        assert!(res.attributes.iter().any(|kv| kv.key == "service.name"));
        let lr = &rl.scope_logs[0].log_records[0];
        assert_eq!(lr.severity_number, 9, "INFO severity number");
        assert_eq!(lr.severity_text, "INFO");
        // hex trace id decoded to the 16 raw bytes.
        assert_eq!(lr.trace_id.len(), 16, "hex traceId -> 16 bytes");
        assert_eq!(lr.span_id.len(), 8, "hex spanId -> 8 bytes");
    }

    /// NAN-1575: flat metric records must reshape into proto `Metric`s that
    /// actually carry data points (gauge/sum/histogram), not name-only shells.
    /// Guards the from_value path for the metrics signal (the bug codex caught).
    #[test]
    fn otlp_metrics_envelope_round_trips_with_datapoints() {
        use opentelemetry_proto::tonic::metrics::v1::metric::Data;
        use prost::Message;
        use serde_json::json;

        let gauge = json!({ "name": "inflight", "unit": "1", "type": "gauge",
            "timeUnixNano": "1", "asDouble": 3.0, "attributes": [],
            "resource": { "attributes": [
                { "key": "service.name", "value": { "stringValue": "checkout" } }] } });
        let sum = json!({ "name": "requests", "unit": "1", "type": "sum",
            "timeUnixNano": "1", "asInt": "42", "attributes": [], "resource": { "attributes": [] } });
        let hist = json!({ "name": "latency", "unit": "ms", "type": "histogram",
            "timeUnixNano": "1", "count": 3, "sum": 12.0,
            "bucketCounts": ["1", "2"], "explicitBounds": [5.0],
            "attributes": [], "resource": { "attributes": [] } });

        let req = build_metrics_request(&[gauge, sum, hist]).expect("build metrics request");
        let metrics: Vec<_> = req
            .resource_metrics
            .iter()
            .flat_map(|rm| rm.scope_metrics.iter().flat_map(|sm| sm.metrics.iter()))
            .collect();
        assert_eq!(metrics.len(), 3, "one proto Metric per flat record");
        for m in &metrics {
            match m.data.as_ref().expect("metric carries a data oneof") {
                Data::Gauge(g) => assert_eq!(g.data_points.len(), 1, "gauge data point"),
                Data::Sum(s) => {
                    assert_eq!(s.data_points.len(), 1, "sum data point");
                    assert!(s.is_monotonic, "counter is monotonic");
                }
                Data::Histogram(h) => assert_eq!(h.data_points.len(), 1, "histogram data point"),
                other => panic!("unexpected metric data oneof: {other:?}"),
            }
        }
        assert!(!req.encode_to_vec().is_empty());
    }

    #[tokio::test]
    async fn send_batch_with_retry_bytes_reports_exact_wire_bytes_across_transports_and_retries() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_scripted(
            statuses: Vec<&'static str>,
        ) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
            let bodies_srv = bodies.clone();
            tokio::spawn(async move {
                for status_line in statuses {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let body = loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            break Vec::new();
                        };
                        if n == 0 {
                            break Vec::new();
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            let content_len: usize = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            let body_start = pos + 4;
                            while buf.len() < body_start + content_len {
                                let Ok(m) = sock.read(&mut chunk).await else {
                                    break;
                                };
                                if m == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..m]);
                            }
                            break buf[body_start..body_start + content_len].to_vec();
                        }
                    };
                    bodies_srv.lock().unwrap().push(body);
                    let resp =
                        format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
            (format!("http://{addr}/ingest"), bodies)
        }

        let events = vec![
            fake_event(
                "windows_sysmon",
                r#"{"EventID":1,"msg":"alpha"}"#,
                "2026-11-15T12:00:00.000Z",
            ),
            fake_event(
                "windows_sysmon",
                r#"{"EventID":3,"msg":"beta"}"#,
                "2026-11-15T12:00:01.000Z",
            ),
        ];
        let refs: Vec<&Event> = events.iter().collect();
        let expected_vector_body = vector_raw_body(&refs).1;
        let expected_vector_bytes = expected_vector_body.len() as u64;
        let expected_hec_bytes = hec_body(&refs).len() as u64;
        let expected_tenzir_bytes = tenzir_body(&refs).len() as u64;

        let client = Client::new();

        // Vector 200 OK — verify exact body & byte count
        let (ok_url, ok_bodies) = spawn_scripted(vec!["HTTP/1.1 200 OK"]).await;
        let out_ok = send_batch_with_retry_bytes(
            &client,
            &Transport::Vector {
                url: ok_url,
                token: None,
            },
            &events,
            0,
        )
        .await;
        assert!(out_ok.result.is_ok());
        assert_eq!(out_ok.wire_bytes_ok, expected_vector_bytes);
        assert_eq!(out_ok.wire_bytes_failed, 0);
        assert_eq!(ok_bodies.lock().unwrap()[0], expected_vector_body.as_bytes());

        // Vector 500 -> 200 retry — body reused identically, wire_bytes_ok counted ONCE
        let (retry_url, retry_bodies) =
            spawn_scripted(vec!["HTTP/1.1 500 Internal Server Error", "HTTP/1.1 200 OK"]).await;
        let out_retry = send_batch_with_retry_bytes(
            &client,
            &Transport::Vector {
                url: retry_url,
                token: None,
            },
            &events,
            1,
        )
        .await;
        assert!(out_retry.result.is_ok());
        assert_eq!(out_retry.wire_bytes_ok, expected_vector_bytes);
        assert_eq!(out_retry.wire_bytes_failed, 0);
        {
            let got = retry_bodies.lock().unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!(got[0], expected_vector_body.as_bytes());
            assert_eq!(got[1], expected_vector_body.as_bytes());
        }

        // Vector multi-group partial failure (group 1 OK, group 2 500)
        let mixed = vec![
            fake_event("windows_sysmon", r#"{"a":1}"#, "2026-11-15T12:00:00.000Z"),
            fake_event("aws_cloudtrail", r#"{"b":22}"#, "2026-11-15T12:00:01.000Z"),
        ];
        let (partial_url, _) =
            spawn_scripted(vec!["HTTP/1.1 200 OK", "HTTP/1.1 500 Internal Server Error"]).await;
        let out_partial = send_batch_with_retry_bytes(
            &client,
            &Transport::Vector {
                url: partial_url,
                token: None,
            },
            &mixed,
            0,
        )
        .await;
        assert!(out_partial.result.is_err());
        assert_eq!(out_partial.wire_bytes_ok, r#"{"a":1}"#.len() as u64);
        assert_eq!(out_partial.wire_bytes_failed, r#"{"b":22}"#.len() as u64);

        // HEC 500 error
        let (err_url, _) = spawn_scripted(vec!["HTTP/1.1 500 Internal Server Error"]).await;
        let out_err = send_batch_with_retry_bytes(
            &client,
            &Transport::new_hec(err_url, None),
            &events,
            0,
        )
        .await;
        assert!(out_err.result.is_err());
        assert_eq!(out_err.wire_bytes_ok, 0);
        assert_eq!(out_err.wire_bytes_failed, expected_hec_bytes);

        // Tenzir 200 OK
        let (tz_url, tz_bodies) = spawn_scripted(vec!["HTTP/1.1 200 OK"]).await;
        let out_tz =
            send_batch_with_retry_bytes(&client, &Transport::Tenzir { url: tz_url }, &events, 0)
                .await;
        assert!(out_tz.result.is_ok());
        assert_eq!(out_tz.wire_bytes_ok, expected_tenzir_bytes);
        assert_eq!(out_tz.wire_bytes_failed, 0);
        assert_eq!(tz_bodies.lock().unwrap()[0].len() as u64, expected_tenzir_bytes);
    }

    #[test]
    fn source_batcher_emits_full_per_source_batches_and_drains_tails_cleanly() {
        let sources = [
            "cloudflare",
            "windows_sysmon",
            "crowdstrike_falcon",
            "fortinet",
            "aws_cloudtrail",
            "windows_event",
            "okta",
            "azure_signin",
            "kubernetes_audit",
            "linux_sysmon",
            "aws_vpc_flow",
            "cisco_umbrella",
            "github_audit",
            "conduit_proxy",
            "aws_s3_access",
            "linux_auditd",
        ];
        let batch_size = 50;
        let total_events = 1_627;
        let mut batcher: SourceBatcher<usize> = SourceBatcher::new(batch_size, true);
        let t0 = Instant::now();

        let mut full_batches = Vec::new();
        for i in 0..total_events {
            let src = sources[i % sources.len()];
            let ev = fake_event(src, &format!(r#"{{"seq":{i}}}"#), "2026-12-27T12:00:00Z");
            if let Some(ready) = batcher.push(ev, Some(i), t0) {
                full_batches.push(ready);
            }
        }

        // Every intermediate flush must be exact `batch_size` and 100% homogeneous
        assert!(!full_batches.is_empty());
        for b in &full_batches {
            assert_eq!(b.events.len(), batch_size);
            assert_eq!(b.meta.len(), batch_size);
            let src = b.source_type.as_deref().expect("grouped mode sets source_type");
            assert!(b.events.iter().all(|e| e.source_type == src));
        }

        // Remaining partial tails drain cleanly with zero dropped events
        let tails = batcher.drain_all();
        assert!(batcher.is_empty());
        assert_eq!(batcher.pending_events(), 0);
        assert_eq!(tails.len(), sources.len());
        for b in &tails {
            assert!(b.events.len() < batch_size && !b.events.is_empty());
            let src = b.source_type.as_deref().unwrap();
            assert!(b.events.iter().all(|e| e.source_type == src));
        }

        let delivered: usize = full_batches
            .iter()
            .chain(tails.iter())
            .map(|b| b.events.len())
            .sum();
        assert_eq!(delivered, total_events, "zero events may be dropped");
    }

    #[test]
    fn source_batcher_drains_expired_low_rate_buckets_without_dropping() {
        let mut batcher: SourceBatcher<()> = SourceBatcher::new(100, true);
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(3);
        let t2 = t0 + Duration::from_secs(6);

        assert!(batcher.next_expiry(Duration::from_secs(5)).is_none());
        assert!(batcher
            .push(fake_event("okta", r#"{"a":1}"#, "2026-12-27T12:00:00Z"), None, t0)
            .is_none());
        assert!(batcher
            .push(fake_event("fortinet", "k=v", "2026-12-27T12:00:03Z"), None, t1)
            .is_none());
        assert_eq!(
            batcher.next_expiry(Duration::from_secs(5)),
            Some(t0 + Duration::from_secs(5))
        );

        // At t2 = t0 + 6s with max_age = 5s: `okta` (age 6s) expires, `fortinet` (age 3s) stays buffered.
        let expired = batcher.drain_expired(t2, Duration::from_secs(5));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].source_type.as_deref(), Some("okta"));
        assert_eq!(expired[0].events.len(), 1);
        assert_eq!(batcher.pending_events(), 1);
        assert_eq!(
            batcher.next_expiry(Duration::from_secs(5)),
            Some(t1 + Duration::from_secs(5))
        );

        let rest = batcher.drain_all();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].source_type.as_deref(), Some("fortinet"));
        assert!(batcher.is_empty());
    }

    #[test]
    fn source_batcher_sim_day_flushes_at_utc_day_boundary_and_mixed_mode_groups_together() {
        let mut day_batcher: SourceBatcher<u32> = SourceBatcher::new(100, true);
        let t0 = Instant::now();
        let day_a = 20_800;
        let day_b = 20_801;

        // Buffer two distinct sources on day_a, then push a THIRD source on day_b:
        // ALL day_a buckets across every source must flush immediately so low-weight
        // sources never bleed earlier UTC days into later segments.
        assert!(day_batcher
            .push_with_sim_day(
                fake_event("aws_cloudtrail", r#"{"d":"a"}"#, "2026-12-10T23:59:59Z"),
                Some(1),
                day_a,
                t0,
            )
            .is_empty());
        assert!(day_batcher
            .push_with_sim_day(
                fake_event("okta", r#"{"d":"a"}"#, "2026-12-10T23:59:59Z"),
                None,
                day_a,
                t0,
            )
            .is_empty());
        let flushed = day_batcher.push_with_sim_day(
            fake_event("fortinet", "d=b", "2026-12-11T00:00:00Z"),
            Some(2),
            day_b,
            t0,
        );
        assert_eq!(flushed.len(), 2, "both day_a sources must flush on day_b transition");
        assert_eq!(flushed[0].source_type.as_deref(), Some("aws_cloudtrail"));
        assert_eq!(flushed[0].meta, vec![1]);
        assert_eq!(flushed[1].source_type.as_deref(), Some("okta"));

        // A catch-up needle from day_a arriving while day_b is buffered must flush
        // day_b first, then itself flush when the next day_b event arrives — zero
        // cross-day mixing in any single batch.
        let flushed_b = day_batcher.push_with_sim_day(
            fake_event("aws_cloudtrail", r#"{"needle":"catchup"}"#, "2026-12-10T00:00:00Z"),
            Some(99),
            day_a,
            t0,
        );
        assert_eq!(flushed_b.len(), 1);
        assert_eq!(flushed_b[0].source_type.as_deref(), Some("fortinet"));
        assert_eq!(flushed_b[0].meta, vec![2]);

        let flushed_catchup = day_batcher.push_with_sim_day(
            fake_event("windows_sysmon", r#"{"d":"b2"}"#, "2026-12-11T00:00:01Z"),
            None,
            day_b,
            t0,
        );
        assert_eq!(flushed_catchup.len(), 1);
        assert_eq!(flushed_catchup[0].source_type.as_deref(), Some("aws_cloudtrail"));
        assert_eq!(flushed_catchup[0].meta, vec![99]);

        let rem = day_batcher.drain_all();
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].source_type.as_deref(), Some("windows_sysmon"));

        // In-band mode (HEC/Tenzir): mixed sources pack into a single full batch
        let hec = Transport::new_hec("http://localhost:8088".into(), None);
        let mut mixed: SourceBatcher<()> = SourceBatcher::for_transport(3, &hec);
        assert!(mixed
            .push(fake_event("okta", r#"{"a":1}"#, "2026-12-27T12:00:00Z"), None, t0)
            .is_none());
        assert!(mixed
            .push(fake_event("fortinet", "k=v", "2026-12-27T12:00:00Z"), None, t0)
            .is_none());
        let ready = mixed
            .push(
                fake_event("crowdstrike_falcon", r#"{"c":3}"#, "2026-12-27T12:00:00Z"),
                None,
                t0,
            )
            .expect("3rd event fills mixed batch");
        assert!(ready.source_type.is_none());
        assert_eq!(ready.events.len(), 3);
        assert!(mixed.is_empty());
    }
}

#[cfg(test)]
#[path = "http_vector_body_tests.rs"]
mod vector_body_tests;
