// SPDX-License-Identifier: AGPL-3.0-or-later

//! Storage-agnostic endpoint transport trait, drain/status DTOs, and findings delivery
//! chunking/retry/truncation helpers for [`super::NanoSignalEngine`] (NAN-6143).
//!
//! Concrete `nano-spool` HTTP implementations live in `nanosiem-search/src/nano_ocsf/signals.rs`;
//! `nanosiem-rules` depends ONLY on this neutral trait boundary.

use std::collections::VecDeque;

use anyhow::Result;
use futures::future::BoxFuture;
use serde_json::Value;

use super::evaluator::Tier0SignalRecord;

/// One page of real-time Tier-0 signals drained from an ingest endpoint.
#[derive(Debug, Clone, Default)]
pub struct Tier0DrainPage {
    pub boot_id: String,
    pub signals: Vec<Tier0SignalRecord>,
    pub next_seq: u64,
    pub latest_seq: u64,
    pub oldest_seq: Option<u64>,
    pub dropped_total: u64,
    pub max_evicted_seq: u64,
    pub signals_throttled: bool,
    pub signals_suppressed_total: u64,
    pub throttled_rules: Vec<String>,
}

/// Flood-breaker telemetry returned by an endpoint's status route (`A4.6`).
#[derive(Debug, Clone, Default)]
pub struct Tier0BreakerStatus {
    pub active_throttled_rules: usize,
    pub signals_suppressed_total: u64,
    pub throttled_rules: Vec<String>,
}

/// Status snapshot returned by an ingest endpoint (`GET /internal/detections/tier0/status`).
#[derive(Debug, Clone, Default)]
pub struct Tier0EndpointStatus {
    pub breaker: Option<Tier0BreakerStatus>,
}

/// Storage-agnostic transport boundary between [`super::NanoSignalEngine`] and an ingest node
/// serving Tier-0 real-time signals and accepting OCSF `class_uid = 2004` findings.
pub trait NanoSignalEndpointTransport: Send + Sync {
    /// Canonical base URL identifying this endpoint (used for watermark keys and health alerts).
    fn endpoint_url(&self) -> &str;

    /// Returns `true` when `needle` (trimmed, no trailing slash) matches either this endpoint's
    /// base URL or its `/ingest` URL.
    fn matches_url(&self, needle: &str) -> bool {
        self.endpoint_url().trim().trim_end_matches('/') == needle
    }

    /// Clear any cached rule-sync fingerprint for this endpoint (called on boot-id reset or
    /// explicit rule cache invalidation).
    fn invalidate_rules_sync_cache(&self) {}

    /// Drain up to `limit` Tier-0 signals strictly after `since_seq`.
    fn drain_signals(&self, since_seq: u64, limit: usize) -> BoxFuture<'_, Result<Tier0DrainPage>>;

    /// Query best-effort endpoint flood-breaker telemetry (`A4.6`).
    fn status(&self) -> BoxFuture<'_, Result<Tier0EndpointStatus>>;

    /// Deliver a batch of OCSF `1.10.0` `class_uid = 2004` findings to the `signals` stream.
    fn ingest_findings_2004<'a>(
        &'a self,
        tenant_hdr: Option<&'a str>,
        findings: &'a [Value],
    ) -> BoxFuture<'a, Result<()>>;
}

#[derive(Default)]
pub(crate) struct PendingFindingsRetryQueue {
    pub(crate) entries: VecDeque<(Option<String>, Value, usize)>,
    pub(crate) total_bytes: usize,
}

/// Iteratively estimate the resident heap + inline byte footprint of one queued retry finding.
pub(crate) fn estimate_retry_finding_bytes(tenant_hdr: &Option<String>, root: &Value) -> usize {
    let mut total = 64usize.saturating_add(tenant_hdr.as_ref().map_or(0, String::len));
    let mut stack: Vec<&Value> = Vec::with_capacity(16);
    stack.push(root);
    while let Some(v) = stack.pop() {
        total = total.saturating_add(std::mem::size_of::<Value>());
        match v {
            Value::String(s) => {
                total = total.saturating_add(s.len());
            }
            Value::Array(arr) => {
                total = total.saturating_add(
                    arr.capacity()
                        .saturating_mul(std::mem::size_of::<Value>()),
                );
                for item in arr {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (k, val) in map {
                    total = total.saturating_add(48usize.saturating_add(k.len()));
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
    total
}

pub(crate) fn is_http_413_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("returned HTTP 413") || msg.contains("413 Payload Too Large")
}

/// Extract a minimum retry delay (ms) when ingest returns an in-flight `409 Conflict`
/// (`"still being written"`) or an explicit `[retry_after=Ns]` hint from the transport client.
pub fn retry_floor_ms_for_ingest_error(err: &anyhow::Error) -> Option<u64> {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let retry_after_ms = msg.find("[retry_after=").and_then(|start| {
        let rest = &msg[start + "[retry_after=".len()..];
        let end = rest.find("s]")?;
        rest[..end]
            .trim()
            .parse::<u64>()
            .ok()
            .map(|secs| secs.clamp(1, 5).saturating_mul(1_000))
    });
    let is_inflight_409 = (lower.contains("returned http 409") || lower.contains("409 conflict"))
        && (retry_after_ms.is_some() || lower.contains("still being written"));
    if is_inflight_409 {
        Some(retry_after_ms.unwrap_or(1_000).clamp(1_000, 5_000))
    } else {
        retry_after_ms
    }
}

pub fn findings_retry_delay_ms(
    attempt: usize,
    base_backoff_ms: u64,
    floor_override_ms: Option<u64>,
) -> u64 {
    if attempt == 0 || base_backoff_ms == 0 {
        return 0;
    }
    let shift = (attempt - 1).min(4) as u32;
    let exp_ms = base_backoff_ms.saturating_mul(1u64 << shift);
    match floor_override_ms {
        Some(floor_ms) => exp_ms.max(floor_ms).min(5_000),
        None => exp_ms,
    }
}

pub fn chunk_findings_by_count_and_bytes(
    items: Vec<(Option<i64>, Value)>,
    max_items: usize,
    max_bytes: usize,
) -> VecDeque<(Vec<(Option<i64>, Value)>, bool)> {
    let mut chunks = VecDeque::new();
    let mut cur: Vec<(Option<i64>, Value)> = Vec::new();
    let mut cur_bytes: usize = 2; // JSON array `[]`

    for (id, finding) in items {
        let item_bytes = serde_json::to_vec(&finding).map(|v| v.len()).unwrap_or(0);
        let sep = usize::from(!cur.is_empty());
        if !cur.is_empty()
            && (cur.len() >= max_items || cur_bytes.saturating_add(item_bytes + sep) > max_bytes)
        {
            chunks.push_back((std::mem::take(&mut cur), false));
            cur_bytes = 2;
        }
        cur_bytes = cur_bytes.saturating_add(item_bytes + usize::from(!cur.is_empty()));
        cur.push((id, finding));
    }
    if !cur.is_empty() {
        chunks.push_back((cur, false));
    }
    chunks
}

/// Individual OCSF `class_uid = 2004` outbox item carrying its own per-item
/// `verified_gdpr_generation` (`R2-03`) so scrubbing/dropping one chunk after a tenant GDPR
/// generation advance can NEVER authorize a different stale chunk for the same tenant!
#[derive(Debug, Clone)]
pub struct OutboxChunkItem {
    pub outbox_id: Option<i64>,
    pub dedup_key: Option<String>,
    pub finding: Value,
    pub verified_gdpr_generation: Option<u64>,
}

#[inline]
pub(crate) fn finding_event_time_ms(finding: &Value) -> i64 {
    finding
        .get("time")
        .and_then(Value::as_i64)
        .or_else(|| finding.get("event_time_ms").and_then(Value::as_i64))
        .or_else(|| {
            finding
                .get("unmapped")
                .and_then(|u| u.get("event_time_ms"))
                .and_then(Value::as_i64)
        })
        .unwrap_or(0)
}

/// Chunk class 2004 findings for HTTP delivery while guaranteeing per-finding idempotency keys
/// for durable outbox items (`P1-05`) and preserving per-item `verified_gdpr_generation` (`R2-03`).
///
/// Any item backed by a durable PostgreSQL outbox row (`outbox_id.is_some()`) or carrying a
/// deterministic `dedup_key` is emitted in its own 1-item chunk so transport ingest computes a
/// per-finding deterministic `Idempotency-Key` that NEVER changes when new rows arrive and regroup
/// after a crash (preventing double-ingestion of `A` when `A + B` retry together!).
/// Unkeyed in-memory items still batch up to `(max_items, max_bytes)`.
pub fn chunk_outbox_items_with_per_finding_idempotency(
    items: Vec<OutboxChunkItem>,
    max_items: usize,
    max_bytes: usize,
) -> VecDeque<(Vec<OutboxChunkItem>, bool)> {
    let mut chunks = VecDeque::new();
    let mut cur: Vec<OutboxChunkItem> = Vec::new();
    let mut cur_bytes: usize = 2; // JSON array `[]`

    for item in items {
        if item.outbox_id.is_some() || item.dedup_key.is_some() {
            if !cur.is_empty() {
                chunks.push_back((std::mem::take(&mut cur), false));
                cur_bytes = 2;
            }
            chunks.push_back((vec![item], false));
            continue;
        }
        let item_bytes = serde_json::to_vec(&item.finding)
            .map(|v| v.len())
            .unwrap_or(0);
        let sep = usize::from(!cur.is_empty());
        if !cur.is_empty()
            && (cur.len() >= max_items || cur_bytes.saturating_add(item_bytes + sep) > max_bytes)
        {
            chunks.push_back((std::mem::take(&mut cur), false));
            cur_bytes = 2;
        }
        cur_bytes = cur_bytes.saturating_add(item_bytes + usize::from(!cur.is_empty()));
        cur.push(item);
    }
    if !cur.is_empty() {
        chunks.push_back((cur, false));
    }
    chunks
}

fn truncate_str_to_bytes(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

pub(crate) fn truncate_oversize_finding(finding: &mut Value, target_max_bytes: usize) -> bool {
    let before_len = serde_json::to_vec(finding).map(|v| v.len()).unwrap_or(0);
    let Some(obj) = finding.as_object_mut() else {
        return false;
    };
    const HEAVY_FIELDS: &[&str] = &[
        "raw_data",
        "evidences",
        "observables",
        "resources",
        "unmapped",
        "enrichments",
        "attacks",
        "malware",
    ];
    for key in HEAVY_FIELDS {
        obj.remove(*key);
    }
    obj.insert("_nano_truncated".to_string(), Value::Bool(true));
    obj.insert(
        "_nano_original_bytes".to_string(),
        Value::from(before_len as u64),
    );

    let after_heavy = serde_json::to_vec(&Value::Object(obj.clone()))
        .map(|v| v.len())
        .unwrap_or(before_len);
    if after_heavy > target_max_bytes.saturating_sub(256) || after_heavy >= before_len {
        const KEEP_CORE: &[&str] = &[
            "class_uid",
            "time",
            "severity_id",
            "activity_id",
            "category_uid",
            "type_uid",
            "status_id",
            "message",
            "metadata",
            "finding_info",
            "_nano_truncated",
            "_nano_original_bytes",
        ];
        obj.retain(|k, _| KEEP_CORE.contains(&k.as_str()));
        for val in obj.values_mut() {
            match val {
                Value::String(s) => truncate_str_to_bytes(s, 1024),
                Value::Object(sub) => {
                    for sv in sub.values_mut() {
                        if let Value::String(s) = sv {
                            truncate_str_to_bytes(s, 1024);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let after_len = serde_json::to_vec(finding).map(|v| v.len()).unwrap_or(before_len);
    after_len < before_len
}
