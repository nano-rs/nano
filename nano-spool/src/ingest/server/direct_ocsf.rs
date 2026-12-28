// SPDX-License-Identifier: AGPL-3.0-or-later

//! `POST /v1/direct-ocsf` (NAN-6137): finished OCSF events from a pipeline that already parsed
//! them (Tenzir, Cribl Stream). No VRL parser and no parser forging runs here.
//!
//! The token decides everything: only a `direct_ocsf` token opens this door, and its stored policy
//! says whether tenant pipelines and local enrichment run. Headers and event fields choose neither,
//! nor the tenant. An internal control token adds no trust on this route. Accepted events then take
//! the same path as every other event ([`finalize_batch`]: quota, WAL, detections, live store).

use super::*;
use axum::extract::{FromRequest, Request};
use serde::de::IgnoredAny;
use std::sync::atomic::AtomicI64;

pub(super) const PATH: &str = "/v1/direct-ocsf";

/// Source of an event whose token, request and `metadata.log_source` all name none.
const FALLBACK_SOURCE_TYPE: &str = "direct_ocsf";
const SOURCE_TYPE_HEADER: &str = "x-nano-source-type";
/// Opt-in batch validation policy (`partial` default, or `strict` to reject the whole batch before
/// writing when any event fails validation).
const BATCH_POLICY_HEADER: &str = "x-nano-batch-policy";
/// Response header emitted whenever one or more events in the batch were rejected, including on
/// HTTP 200 partial-success responses and deduplicated retries of partial batches.
const REJECTED_EVENTS_HEADER: &str = "x-nano-rejected-events";
/// Longest source name taken from a header or an event (aligned 1:1 with
/// `source_scopes::MAX_SOURCE_TYPE_LEN = 100` / `canonicalize_strict_source_name`).
const MAX_SOURCE_BYTES: usize =
    crate::storage::behavior_sequence_signals::MAX_SOURCE_NAME_BYTES;
/// Rejected events described in the response. `rejected` counts all of them.
const MAX_REPORTED_ERRORS: usize = 20;

/// Controls how a batch containing both valid and invalid events is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchPolicy {
    /// Default: store valid events and report rejected events in the body and
    /// `X-Nano-Rejected-Events` header (returns 200 when at least one event is valid).
    Partial,
    /// Atomic all-or-nothing validation: if any event fails structural validation, reject the entire
    /// batch (400/413) before writing, running pipelines, charging quota, or committing idempotency.
    Strict,
}

impl BatchPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Strict => "strict",
        }
    }
}

fn parse_batch_policy(headers: &HeaderMap) -> Result<BatchPolicy, &'static str> {
    let mut values = headers.get_all(BATCH_POLICY_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(BatchPolicy::Partial);
    };
    if values.next().is_some() {
        return Err("Duplicate X-Nano-Batch-Policy header");
    }
    let raw = first
        .to_str()
        .map_err(|_| "Invalid X-Nano-Batch-Policy header: expected 'partial' or 'strict'")?
        .trim();
    if raw.eq_ignore_ascii_case("partial") {
        Ok(BatchPolicy::Partial)
    } else if raw.eq_ignore_ascii_case("strict") {
        Ok(BatchPolicy::Strict)
    } else {
        Err("Invalid X-Nano-Batch-Policy header: expected 'partial' or 'strict'")
    }
}

fn build_direct_ocsf_response(
    status: StatusCode,
    body: DirectOcsfResponse,
) -> axum::response::Response {
    let rejected = body.rejected;
    let mut resp = (status, Json(body)).into_response();
    if rejected > 0 {
        if let Ok(val) = axum::http::HeaderValue::from_str(&rejected.to_string()) {
            resp.headers_mut().insert(REJECTED_EVENTS_HEADER, val);
        }
    }
    resp
}

/// Top-level names nano sets itself. Search rows and detection signals keep a value the event
/// already carries, so a sender's `tenant_id`, `source_type`, or `deviation` would be shown as
/// nano's own. They are moved under `unmapped`, where nothing is lost and nothing trusts them.
const RESERVED_KEYS: [&str; 10] = [
    "id",
    "_id",
    "tenant_id",
    "source_type",
    "source_type_id",
    "event_time_ms",
    "ingest_time_ms",
    "ocsf_version",
    "_ocsf_json",
    "deviation",
];

/// Minimum interval between rejected-batch warning logs so a steadily broken sender cannot flood
/// the ingest node's logs while still alerting immediately on the first rejection.
const REJECT_WARN_INTERVAL_MS: i64 = 10_000;

#[derive(Debug, Default)]
pub(super) struct Metrics {
    requests: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    last_reject_warn_ms: AtomicI64,
    suppressed_reject_warns: AtomicU64,
}

impl Metrics {
    /// Rate-limits rejected-batch warning emission to at most once per [`REJECT_WARN_INTERVAL_MS`].
    /// Returns `Some(suppressed_since_last_warn)` when the caller should log now, or `None` when
    /// suppressed.
    fn should_log_reject_warn(&self, now_ms: i64) -> Option<u64> {
        let mut last = self.last_reject_warn_ms.load(Ordering::Relaxed);
        loop {
            if last != 0 && now_ms.saturating_sub(last) < REJECT_WARN_INTERVAL_MS {
                self.suppressed_reject_warns.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.last_reject_warn_ms.compare_exchange_weak(
                last,
                now_ms.max(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(self.suppressed_reject_warns.swap(0, Ordering::AcqRel)),
                Err(cur) => last = cur,
            }
        }
    }

    pub(super) fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP nano_ingest_direct_ocsf_requests_total Authorized requests to POST /v1/direct-ocsf.\n\
             # TYPE nano_ingest_direct_ocsf_requests_total counter\n\
             nano_ingest_direct_ocsf_requests_total {}\n\
             # HELP nano_ingest_direct_ocsf_accepted_events_total Events stored through POST /v1/direct-ocsf.\n\
             # TYPE nano_ingest_direct_ocsf_accepted_events_total counter\n\
             nano_ingest_direct_ocsf_accepted_events_total {}\n\
             # HELP nano_ingest_direct_ocsf_rejected_events_total Events refused by POST /v1/direct-ocsf because they are not valid OCSF or are too large.\n\
             # TYPE nano_ingest_direct_ocsf_rejected_events_total counter\n\
             nano_ingest_direct_ocsf_rejected_events_total {}",
            self.requests.load(Ordering::Relaxed),
            self.accepted.load(Ordering::Relaxed),
            self.rejected.load(Ordering::Relaxed),
        );
    }
}

/// The usual ingest response plus what was refused.
#[derive(Debug, Serialize)]
struct DirectOcsfResponse {
    #[serde(flatten)]
    base: IngestResponse,
    rejected: usize,
    /// The first [`MAX_REPORTED_ERRORS`] refused events.
    errors: Vec<EventError>,
    /// Present (`"unknown_legacy_partial"`) ONLY when deduplicating against a legacy idempotency
    /// record that predates bounded partial-outcome persistence (`P2-03`).
    #[serde(skip_serializing_if = "Option::is_none")]
    disposition: Option<&'static str>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct EventError {
    /// Position in the request, from 0. Blank NDJSON lines are not counted.
    index: usize,
    error: Reject,
}

/// Why one event was refused. Never carries event content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reject {
    TooLarge,
    InvalidJson,
    NotAnObject,
    InvalidClassUid,
    InvalidTime,
}

impl Reject {
    fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::InvalidJson => "invalid_json",
            Self::NotAnObject => "not_an_object",
            Self::InvalidClassUid => "invalid_class_uid",
            Self::InvalidTime => "invalid_time",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "too_large" => Some(Self::TooLarge),
            "invalid_json" => Some(Self::InvalidJson),
            "not_an_object" => Some(Self::NotAnObject),
            "invalid_class_uid" => Some(Self::InvalidClassUid),
            "invalid_time" => Some(Self::InvalidTime),
            _ => None,
        }
    }
}

const DIRECT_OCSF_IDEM_KIND: &str = "direct_ocsf";

fn settle_direct_ocsf_outcome(
    batch: &BatchOutcome,
) -> Option<(usize, Option<crate::ingest::shared_state::IdemOutcome>)> {
    let BatchFinalOutcome::Response((status, json)) = &batch.outcome else {
        return None;
    };
    if *status != StatusCode::OK {
        return None;
    }
    let resp = &json.0;
    let errors = batch
        .errors
        .iter()
        .take(MAX_REPORTED_ERRORS)
        .map(|e| crate::ingest::shared_state::IdemEventError {
            index: e.index,
            error: e.error.as_str().to_string(),
        })
        .collect();
    let outcome = crate::ingest::shared_state::IdemOutcome {
        version: crate::ingest::shared_state::IDEM_OUTCOME_VERSION,
        kind: DIRECT_OCSF_IDEM_KIND.to_string(),
        accepted: resp.accepted,
        rejected: batch.rejected,
        malformed_events: resp.malformed_events,
        oversize_rejected_events: resp.oversize_rejected_events,
        pipeline_dropped_events: resp.pipeline_dropped_events,
        unknown_quarantined: resp.unknown_quarantined,
        errors,
        body_sha256: None,
        claim_id: None,
    };
    Some((resp.accepted, Some(outcome)))
}

fn deduplicated_direct_ocsf_response(
    original_accepted: usize,
    outcome: Option<crate::ingest::shared_state::IdemOutcome>,
    expected_body_sha256: &str,
) -> axum::response::Response {
    if let Some(out) = outcome.filter(|o| {
        o.kind == DIRECT_OCSF_IDEM_KIND
            && o.body_sha256.as_deref() == Some(expected_body_sha256)
    }) {
        let text = if out.rejected > 0 {
            format!("PartialSuccess ({} events rejected)", out.rejected)
        } else {
            "Success".to_string()
        };
        let errors = out
            .errors
            .into_iter()
            .take(MAX_REPORTED_ERRORS)
            .filter_map(|e| {
                Reject::parse(&e.error).map(|error| EventError {
                    index: e.index,
                    error,
                })
            })
            .collect();
        let body = DirectOcsfResponse {
            base: IngestResponse {
                text,
                code: 0,
                accepted: 0,
                unknown_quarantined: out.unknown_quarantined,
                malformed_events: out.malformed_events,
                oversize_rejected_events: out.oversize_rejected_events,
                pipeline_dropped_events: out.pipeline_dropped_events,
                deduplicated: true,
                original_accepted: Some(out.accepted),
            },
            rejected: out.rejected,
            errors,
            disposition: None,
        };
        return build_direct_ocsf_response(StatusCode::OK, body);
    }
    let body = DirectOcsfResponse {
        base: IngestResponse {
            text: "Success".to_string(),
            code: 0,
            accepted: 0,
            unknown_quarantined: 0,
            malformed_events: 0,
            oversize_rejected_events: 0,
            pipeline_dropped_events: 0,
            deduplicated: true,
            original_accepted: Some(original_accepted),
        },
        rejected: 0,
        errors: Vec::new(),
        disposition: Some("unknown_legacy_partial"),
    };
    build_direct_ocsf_response(StatusCode::OK, body)
}

fn plain_response(status: StatusCode, text: &str, code: u32) -> axum::response::Response {
    (status, Json(IngestResponse::standard(text, code, 0, 0, 0, 0))).into_response()
}

/// Extract and strictly validate the sender-declared source header (`x-nano-source-type`,
/// falling back to raw untrimmed `x-source-type` / `x-splunk-sourcetype`) BEFORE any
/// trimming (`Fable P0-2`).
fn resolve_header_source(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(SOURCE_TYPE_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .or_else(|| extract_raw_source_hint_header(headers));
    sanitize_untrusted_source_hint(
        raw.and_then(crate::storage::behavior_sequence_signals::canonicalize_strict_source_name)
            .filter(|s| s.len() <= MAX_SOURCE_BYTES),
        false,
    )
}

pub(super) async fn handle(State(state): State<ServerState>, req: Request) -> axum::response::Response {
    // Authorize on the headers alone, before the body is read.
    let headers = req.headers().clone();
    let Some(auth) = state.authenticate_ingest(&headers) else {
        return ingest_unauthorized_response().into_response();
    };
    let policy = match &auth.principal {
        IngestPrincipal::DynamicToken { policy, .. } if policy.mode == IngestMode::DirectOcsf => *policy,
        // Open test/dev mode has no token to carry the permission.
        IngestPrincipal::Unauthenticated => return ingest_unauthorized_response().into_response(),
        IngestPrincipal::DynamicToken { .. } | IngestPrincipal::StaticKey => {
            return plain_response(
                StatusCode::FORBIDDEN,
                "Forbidden: this token's ingest_mode is not direct_ocsf",
                4,
            );
        }
    };
    // P0-34: Distinguish intentionally unbound tokens (`None`) from tokens with an
    // invalid configured `bound_source_type` (`Some(raw)` failing strict validation).
    // NEVER collapse an invalid authoritative binding to `None`!
    let bound_source = match auth.bound_source_type() {
        None => None,
        Some(raw) => {
            let Some(canon) =
                crate::storage::behavior_sequence_signals::canonicalize_strict_source_name(raw)
                    .filter(|s| {
                        s.len() <= MAX_SOURCE_BYTES
                            && !crate::storage::behavior_sequence_signals::ocsf_outcome::is_reserved_source_name(s)
                    })
            else {
                tracing::warn!(
                    credential_id = ?auth.credential_id(),
                    "rejecting direct-OCSF request: token has invalid authoritative source_type binding"
                );
                return plain_response(
                    StatusCode::FORBIDDEN,
                    "Forbidden: this token's authoritative source_type binding is invalid",
                    4,
                );
            };
            Some(canon)
        }
    };
    if extract_replay_header(&headers) {
        return replay_forbidden_response().into_response();
    }
    let Ok(tenant_id) = state.resolve_ingest_tenant(&headers, &auth, false) else {
        return tenant_forbidden_response().into_response();
    };
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    let batch_dedup_prefix = match extract_batch_dedup_prefix_header(&headers) {
        Ok(p) => p,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    let batch_policy = match parse_batch_policy(&headers) {
        Ok(p) => p,
        Err(msg) => return plain_response(StatusCode::BAD_REQUEST, msg, 6),
    };
    let content_encoding = match parse_http_content_encoding(&headers) {
        Ok(enc) => enc,
        Err(resp) => return resp.into_response(),
    };
    let body = match Bytes::from_request(req, &state).await {
        Ok(b) => b,
        Err(rejection) => return rejection.into_response(),
    };
    state.direct_ocsf_metrics.requests.fetch_add(1, Ordering::Relaxed);

    // From here on, the same admission order as `/ingest`.
    let body_sha256 = sha256_hex(&body);
    let idem_ticket = match idem_start_detailed(
        &state.idempotency_cache,
        &tenant_id,
        idempotency_key.as_deref(),
        &body,
    ) {
        Ok(t) => t,
        Err(IdemDetailedDecision::Duplicate { accepted, outcome }) => {
            return deduplicated_direct_ocsf_response(accepted, outcome, &body_sha256);
        }
        Err(d) => {
            return idempotency_conflict_response(matches!(d, IdemDetailedDecision::InFlight));
        }
    };
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return tenant_quota_exceeded_response();
    }
    if matches!(content_encoding, HttpContentEncoding::Identity)
        && looks_like_ndjson(&body)
        && !state.tenant_quota.events_could_fit(&tenant_id, bytecount_newlines(&body))
    {
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return tenant_quota_exceeded_response();
    }
    let Some(guard) = state.acquire_for_logs(&tenant_id, body.len(), &headers).await else {
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return backpressure_response().into_response();
    };

    let header_source = resolve_header_source(&headers);
    let worker = state.clone();
    let quota_tenant = tenant_id.clone();
    let res = spawn_blocking_settling_with_outcome(
        idem_ticket,
        settle_direct_ocsf_outcome,
        move || {
            let guard = guard;
            let body = match decode_http_ingest_body(content_encoding, body, Some(&guard)) {
                Ok(b) => b,
                Err(resp) => {
                    let outcome = BatchFinalOutcome::undecodable(resp);
                    return BatchOutcome { outcome, rejected: 0, errors: Vec::new() };
                }
            };
            process_batch(
                &worker,
                &tenant_id,
                bound_source.as_deref(),
                header_source.as_deref(),
                policy,
                batch_policy,
                batch_dedup_prefix.as_deref(),
                &body,
            )
        },
    )
    .await;

    let batch = match res {
        Ok(batch) => batch,
        Err(e) => {
            tracing::error!(error = %e, "direct-OCSF ingest worker failed");
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Ingest worker failed", 8);
        }
    };
    let (status, Json(base)) = match batch.outcome {
        BatchFinalOutcome::Response(resp) => resp,
        BatchFinalOutcome::TenantQuotaExceeded => {
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            return tenant_quota_exceeded_response();
        }
        BatchFinalOutcome::RefusedRefundBytes(resp) => {
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            resp
        }
    };
    state.direct_ocsf_metrics.accepted.fetch_add(base.accepted as u64, Ordering::Relaxed);
    state.direct_ocsf_metrics.rejected.fetch_add(batch.rejected as u64, Ordering::Relaxed);
    if batch.rejected > 0 {
        if let Some(suppressed) = state.direct_ocsf_metrics.should_log_reject_warn(now_ms()) {
            tracing::warn!(
                tenant_id = %quota_tenant,
                accepted = base.accepted,
                rejected = batch.rejected,
                batch_policy = batch_policy.as_str(),
                first_error = batch.errors.first().map(|e| e.error.as_str()).unwrap_or("unknown"),
                suppressed_since_last_warn = suppressed,
                "direct-OCSF batch had rejected events"
            );
        }
    }
    let body = DirectOcsfResponse {
        base,
        rejected: batch.rejected,
        errors: batch.errors,
        disposition: None,
    };
    build_direct_ocsf_response(status, body)
}

struct BatchOutcome {
    outcome: BatchFinalOutcome,
    rejected: usize,
    errors: Vec<EventError>,
}

impl BatchOutcome {
    /// The request as a whole was refused: no event was judged or stored.
    fn refused(resp: (StatusCode, Json<IngestResponse>)) -> Self {
        Self { outcome: BatchFinalOutcome::Response(resp), rejected: 0, errors: Vec::new() }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_batch(
    state: &ServerState,
    tenant_id: &str,
    bound_source: Option<&str>,
    header_source: Option<&str>,
    policy: IngestTokenPolicy,
    batch_policy: BatchPolicy,
    batch_dedup_prefix: Option<&str>,
    body: &[u8],
) -> BatchOutcome {
    let registry = state.registry.as_ref();
    let events = match split_events(body, state.max_records_per_request) {
        Ok(events) => events,
        Err(SplitError::TooMany) => {
            return BatchOutcome::refused(max_records_exceeded_response(state.max_records_per_request));
        }
        Err(SplitError::InvalidArray) => {
            return BatchOutcome::refused((
                StatusCode::BAD_REQUEST,
                Json(IngestResponse::standard("Invalid JSON array; nothing was stored", 6, 0, 0, 0, 0)),
            ));
        }
    };

    let ingest_time_ms = now_ms();
    let max_event_bytes = registry.dirty_data_policy().max_event_bytes;

    // Phase 1: structurally validate every event without mutating `total_events` /
    // `direct_ocsf_events` or running tenant pipelines (`oversize_rejected_events` is still
    // recorded for oversize items), so `BatchPolicy::Strict` and all-invalid batches fail cleanly
    // before writing or invoking pipelines.
    let mut parsed = Vec::with_capacity(events.len());
    let mut errors = Vec::new();
    let mut had_valid = false;
    let (mut rejected, mut oversize) = (0usize, 0usize);
    for (index, raw) in events.into_iter().enumerate() {
        match parse_event(raw, max_event_bytes) {
            Ok(event) => {
                had_valid = true;
                if !(batch_policy == BatchPolicy::Strict && rejected > 0) {
                    parsed.push(event);
                }
            }
            Err(error) => {
                rejected += 1;
                if batch_policy == BatchPolicy::Strict && !parsed.is_empty() {
                    parsed.clear();
                }
                if error == Reject::TooLarge {
                    oversize += 1;
                    registry.record_oversize_rejected();
                }
                if errors.len() < MAX_REPORTED_ERRORS {
                    errors.push(EventError { index, error });
                }
            }
        }
    }

    if rejected > 0 && (batch_policy == BatchPolicy::Strict || !had_valid) {
        let status = if oversize == rejected { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST };
        let text = if batch_policy == BatchPolicy::Strict && had_valid {
            let noun = if rejected == 1 { "event" } else { "events" };
            format!("Strict batch rejected ({rejected} {noun} rejected; nothing was stored)")
        } else {
            format!("No valid OCSF events ({rejected} rejected)")
        };
        let resp = IngestResponse::standard(
            text,
            6,
            0,
            0,
            rejected - oversize,
            oversize,
        );
        // Keep admitted wire bytes charged against tenant byte quota (CPU/RAM were spent parsing
        // the request body), while never consuming event quota or committing `Idempotency-Key`
        // (`settle_direct_ocsf_outcome` skips non-200 responses).
        return BatchOutcome {
            outcome: BatchFinalOutcome::Response((status, Json(resp))),
            rejected,
            errors,
        };
    }

    // Phase 2: materialize records and optionally apply tenant pipelines.
    let mut records = Vec::with_capacity(parsed.len());
    let (mut dropped, mut quarantined) = (0usize, 0usize);
    for event in parsed {
        let source = resolve_source(bound_source, header_source, &event.payload);
        let mut rec = registry.accept_direct_ocsf(
            tenant_id,
            source,
            event.class_uid,
            event.payload,
            event.raw,
            ingest_time_ms,
            state.shard_id,
        );
        if !policy.skip_pipelines {
            // The bound source must be final before it selects the pipeline.
            if let Some(bound) = bound_source {
                pin_records_to_bound_source(std::slice::from_mut(&mut rec), registry, bound);
            }
            let pre_pipeline_id = rec.id;
            rec = match registry.apply_tenant_pipeline_to_record(tenant_id, rec, state.shard_id) {
                PipelineParseOutcome::Record(rec) => rec,
                PipelineParseOutcome::Dropped => {
                    dropped += 1;
                    continue;
                }
            };
            if rec.id != pre_pipeline_id && is_pipeline_quarantined_record(&rec) {
                quarantined += 1;
            }
        }
        records.push(rec);
    }

    let enricher = if policy.skip_enrichment { None } else { state.enricher.as_deref() };
    let mut outcome = finalize_batch_direct_ocsf(
        registry,
        state.sink.as_ref(),
        state.fallible_sink.as_ref(),
        &state.sink_error_events,
        enricher,
        &state.enrichment_grant,
        &state.tier0_engine,
        &state.tier0_ring,
        &state.tier0_breaker,
        &state.tenant_quota,
        tenant_id,
        bound_source,
        true,
        batch_dedup_prefix,
        &[],
        state.shard_id,
        records,
        quarantined,
        0,
        0,
    )
    .with_pipeline_dropped(dropped);
    match &mut outcome {
        BatchFinalOutcome::Response((StatusCode::OK, Json(resp))) => {
            resp.malformed_events = rejected - oversize;
            resp.oversize_rejected_events = oversize;
            if rejected > 0 {
                resp.text = format!("PartialSuccess ({rejected} events rejected)");
            }
            BatchOutcome { outcome, rejected, errors }
        }
        // Nothing was stored and the sender retries the whole request, so report no per-event result.
        _ => BatchOutcome { outcome, rejected: 0, errors: Vec::new() },
    }
}

/// Parse and strictly validate a `/v1/direct-ocsf` payload arriving via
/// `POST /internal/wal/ingest-batch`.
///
/// Reuses `split_events`, `parse_event`, `resolve_source`, `registry.accept_direct_ocsf`, and
/// tenant pipeline evaluation without touching sinks so malformed poison batches fail cleanly with
/// HTTP 400 (or 413 on oversize/too-many-events) before anything is written or flushed.
pub(super) fn parse_wal_direct_ocsf_records(
    registry: &ParserRegistry,
    tenant_id: &str,
    header_source: Option<&str>,
    body: &[u8],
    ingest_time_ms: i64,
    shard_id: u16,
    max_records_per_request: usize,
) -> Result<Vec<OcsfRecord>, (StatusCode, String)> {
    let safe_header_source = sanitize_untrusted_source_hint(
        header_source
            .and_then(crate::storage::behavior_sequence_signals::canonicalize_strict_source_name)
            .filter(|s| s.len() <= MAX_SOURCE_BYTES),
        false,
    );
    let events = match split_events(body, max_records_per_request) {
        Ok(events) => events,
        Err(SplitError::TooMany) => {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "direct-ocsf WAL batch exceeds max_records_per_request limit of {max_records_per_request}"
                ),
            ));
        }
        Err(SplitError::InvalidArray) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid direct-ocsf JSON array".to_string(),
            ));
        }
    };
    let max_event_bytes = registry.dirty_data_policy().max_event_bytes;
    let mut parsed = Vec::with_capacity(events.len());
    for (index, raw) in events.into_iter().enumerate() {
        match parse_event(raw, max_event_bytes) {
            Ok(ev) => parsed.push(ev),
            Err(Reject::TooLarge) => {
                registry.record_oversize_rejected();
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("direct-ocsf event at index {index} exceeds max_event_bytes"),
                ));
            }
            Err(err) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invalid direct-ocsf event at index {index}: {}",
                        err.as_str()
                    ),
                ));
            }
        }
    }
    let mut records = Vec::with_capacity(parsed.len());
    for event in parsed {
        let source = resolve_source(None, safe_header_source.as_deref(), &event.payload);
        let rec = registry.accept_direct_ocsf(
            tenant_id,
            source,
            event.class_uid,
            event.payload,
            event.raw,
            ingest_time_ms,
            shard_id,
        );
        match registry.apply_tenant_pipeline_to_record(tenant_id, rec, shard_id) {
            PipelineParseOutcome::Record(rec) => records.push(rec),
            PipelineParseOutcome::Dropped => {}
        }
    }
    Ok(records)
}

/// Token binding, then request header, then the event's own `metadata.log_source`.
/// Validates raw `metadata.log_source` BEFORE trimming using `canonicalize_strict_source_name`
/// (rejecting raw control chars, commas, and >100-byte raw values; `Fable P0-2`).
fn resolve_source(bound: Option<&str>, header: Option<&str>, payload: &JsonValue) -> String {
    bound
        .map(str::to_owned)
        .or_else(|| header.map(str::to_owned))
        .or_else(|| {
            payload
                .pointer("/metadata/log_source")
                .and_then(JsonValue::as_str)
                .and_then(
                    crate::storage::behavior_sequence_signals::canonicalize_strict_source_name,
                )
                .filter(|s| s.len() <= MAX_SOURCE_BYTES)
                .filter(|s| !is_privileged_internal_source_type(s))
        })
        .unwrap_or_else(|| FALLBACK_SOURCE_TYPE.to_string())
}

#[derive(Debug)]
struct DirectEvent<'a> {
    class_uid: u32,
    payload: JsonValue,
    raw: &'a str,
}

/// The structural check every event must pass: a JSON object within the size limit, with an OCSF
/// `class_uid` and a usable `time`.
fn parse_event(raw: &[u8], max_event_bytes: usize) -> Result<DirectEvent<'_>, Reject> {
    if max_event_bytes > 0 && raw.len() > max_event_bytes {
        return Err(Reject::TooLarge);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| Reject::InvalidJson)?;
    let mut payload: JsonValue = serde_json::from_str(raw).map_err(|_| Reject::InvalidJson)?;
    let obj = payload.as_object_mut().ok_or(Reject::NotAnObject)?;
    // `try_from`, not `as`: 4294969300 must not wrap around to 2004.
    let class_uid = obj
        .get("class_uid")
        .and_then(JsonValue::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| is_ocsf_class(*n))
        .ok_or(Reject::InvalidClassUid)?;
    if !obj.get("time").is_some_and(is_valid_time) {
        return Err(Reject::InvalidTime);
    }
    move_reserved_keys(obj);
    Ok(DirectEvent { class_uid, payload, raw })
}

/// True only when `apply_tenant_pipeline_to_record` genuinely failed and emitted a fail-closed
/// pipeline-failure quarantine record, so legitimate OCSF Base Events (`class_uid == 0`) — even
/// those carrying a vendor `unmapped._fingerprint` — are never falsely flagged as quarantined.
fn is_pipeline_quarantined_record(rec: &OcsfRecord) -> bool {
    is_quarantined_record(rec)
        && rec
            .payload
            .pointer("/unmapped/_fingerprint")
            .and_then(JsonValue::as_str)
            .is_some_and(|fp| fp.starts_with("pipefail:"))
        && rec
            .payload
            .pointer("/unmapped/_vrl_error")
            .and_then(JsonValue::as_str)
            .is_some()
        && rec
            .payload
            .pointer("/unmapped/_pipeline")
            .and_then(JsonValue::as_str)
            .is_some()
}

/// OCSF Base Event (`0`), core schema classes (`1001..=8099`), and Windows extension classes
/// (`201001..=208099`, e.g. 201001 Registry Key Activity). Each class and day becomes its own
/// segment, so an id outside the schema's shape would let one sender create them at will; Base
/// Event (`0`) adds a single constant segment key with zero cardinality risk.
///
/// Strictly rejects `DEVIATION_CLASS_UID` (`2099`): behavioral deviations are synthesized
/// exclusively by `nano-spool`'s internal behavior ledger and MUST NOT be forged over external
/// ingest doors.
fn is_ocsf_class(class_uid: u32) -> bool {
    if class_uid == crate::storage::behavior_ledger::DEVIATION_CLASS_UID {
        return false;
    }
    class_uid == 0
        || (matches!(class_uid / 100_000, 0 | 2)
            && (1..=8).contains(&(class_uid % 100_000 / 1_000))
            && (1..=99).contains(&(class_uid % 1_000)))
}

/// Epoch seconds (2000 to 2100) or milliseconds (2000 to 2286), or RFC 3339 in the latter range.
/// Microseconds, nanoseconds and stray numbers fall outside both. A timestamp string without an
/// offset is refused: its zone would be a guess.
fn is_valid_time(time: &JsonValue) -> bool {
    const SECS: std::ops::RangeInclusive<f64> = 946_684_800.0..=4_102_444_800.0;
    const MILLIS: std::ops::Range<f64> = 946_684_800_000.0..10_000_000_000_000.0;
    match time {
        JsonValue::Number(n) => {
            n.as_f64().is_some_and(|t| SECS.contains(&t) || MILLIS.contains(&t))
        }
        JsonValue::String(s) => chrono::DateTime::parse_from_rfc3339(s.trim())
            .is_ok_and(|t| MILLIS.contains(&(t.timestamp_millis() as f64))),
        _ => false,
    }
}

fn move_reserved_keys(obj: &mut serde_json::Map<String, JsonValue>) {
    let reserved: Vec<String> = obj
        .keys()
        .filter(|k| RESERVED_KEYS.iter().any(|r| r.eq_ignore_ascii_case(k)))
        .cloned()
        .collect();
    if reserved.is_empty() {
        return;
    }
    if !matches!(obj.get("unmapped"), Some(JsonValue::Object(_))) {
        let mut map = serde_json::Map::new();
        if let Some(prev) = obj.remove("unmapped").filter(|v| !v.is_null()) {
            map.insert("_raw_unmapped".to_string(), prev);
        }
        obj.insert("unmapped".to_string(), JsonValue::Object(map));
    }
    for key in reserved {
        let value = obj.remove(&key);
        if let (Some(value), Some(JsonValue::Object(unmapped))) = (value, obj.get_mut("unmapped")) {
            unmapped.entry(key).or_insert(value);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SplitError {
    TooMany,
    /// Not one well-formed JSON array. Refused whole: a cut-off body is retried, and storing its
    /// first half would duplicate those events.
    InvalidArray,
}

/// The raw bytes of each event: the elements of a JSON array, else the non-blank lines. Events are
/// located without being materialized, so the size and count limits apply before any is parsed.
fn split_events(body: &[u8], max_events: usize) -> Result<Vec<&[u8]>, SplitError> {
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body).trim_ascii();
    let mut events = Vec::new();
    let mut push = |event| {
        if events.len() >= max_events {
            return Err(SplitError::TooMany);
        }
        events.push(event);
        Ok(())
    };
    let Some(mut rest) = body.strip_prefix(b"[") else {
        for line in body.split(|&b| b == b'\n').map(|l| l.trim_ascii()).filter(|l| !l.is_empty()) {
            push(line)?;
        }
        return Ok(events);
    };
    rest = rest.trim_ascii_start();
    if rest == b"]" {
        return Ok(events);
    }
    loop {
        let mut value = serde_json::Deserializer::from_slice(rest).into_iter::<IgnoredAny>();
        if !matches!(value.next(), Some(Ok(_))) {
            return Err(SplitError::InvalidArray);
        }
        let (event, tail) = rest.split_at(value.byte_offset());
        push(event.trim_ascii())?;
        match tail.trim_ascii_start().split_first() {
            Some((b',', tail)) => rest = tail,
            Some((b']', [])) => return Ok(events),
            _ => return Err(SplitError::InvalidArray),
        }
    }
}

#[cfg(test)]
#[path = "direct_ocsf_tests.rs"]
mod tests;

#[cfg(test)]
mod p2_03_tests {
    use super::*;
    use crate::ingest::shared_state::{IDEM_OUTCOME_VERSION, IdemEventError, IdemOutcome};

    #[tokio::test]
    async fn astra_r2_p2_03_mismatched_outcome_body_sha256_falls_back_to_unknown_legacy_partial() {
        let stale = IdemOutcome {
            version: IDEM_OUTCOME_VERSION,
            kind: DIRECT_OCSF_IDEM_KIND.to_string(),
            accepted: 7,
            rejected: 3,
            malformed_events: 0,
            oversize_rejected_events: 0,
            pipeline_dropped_events: 0,
            unknown_quarantined: 0,
            errors: vec![IdemEventError {
                index: 1,
                error: "invalid_json".to_string(),
            }],
            body_sha256: Some("aaaa".to_string()),
            claim_id: Some("claim-1".to_string()),
        };

        // 1. Mismatched `body_sha256` MUST NOT replay stale `rejected=3`/`errors`, and must emit
        //    `disposition = "unknown_legacy_partial"`!
        let resp = deduplicated_direct_ocsf_response(2, Some(stale.clone()), "bbbb");
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["deduplicated"], true);
        assert_eq!(val["original_accepted"], 2);
        assert_eq!(val["rejected"], 0);
        assert_eq!(val["disposition"], "unknown_legacy_partial");

        // 2. Missing `body_sha256` (legacy payload) MUST also emit `unknown_legacy_partial`.
        let mut legacy = stale.clone();
        legacy.body_sha256 = None;
        let resp_leg = deduplicated_direct_ocsf_response(2, Some(legacy), "aaaa");
        let bytes_leg = axum::body::to_bytes(resp_leg.into_body(), 1024 * 1024).await.unwrap();
        let val_leg: serde_json::Value = serde_json::from_slice(&bytes_leg).unwrap();
        assert_eq!(val_leg["disposition"], "unknown_legacy_partial");

        // 3. Exact matching `body_sha256` replays exact partial outcome cleanly!
        let resp_ok = deduplicated_direct_ocsf_response(2, Some(stale), "aaaa");
        let bytes_ok = axum::body::to_bytes(resp_ok.into_body(), 1024 * 1024).await.unwrap();
        let val_ok: serde_json::Value = serde_json::from_slice(&bytes_ok).unwrap();
        assert_eq!(val_ok["original_accepted"], 7);
        assert_eq!(val_ok["rejected"], 3);
        assert!(val_ok.get("disposition").is_none());
    }
}

#[cfg(test)]
mod idempotency_tests {
    use super::*;
    use serde_json::json;

    const DIRECT_TOKEN: &str = "direct-idem-test-token";
    const TENANT: &str = "acme";

    fn direct_token() -> DynamicIngestToken {
        DynamicIngestToken {
            id: "direct-idem".to_string(),
            token_hash: sha256_hex(DIRECT_TOKEN.as_bytes()),
            tenant_id: Some(TENANT.to_string()),
            enabled: true,
            ingest_mode: IngestMode::DirectOcsf,
            ..Default::default()
        }
    }

    fn sample_event(marker: &str) -> String {
        json!({
            "class_uid": 4001,
            "category_uid": 4,
            "activity_id": 6,
            "time": 1_795_000_000_000i64,
            "metadata": { "version": "1.10.0", "log_source": "edge_fw" },
            "message": marker,
        })
        .to_string()
    }

    async fn start_direct_server(sink: FallibleIngestSink) -> IngestServerHandle {
        let tokens = Arc::new(DynamicIngestTokenStore::new());
        tokens.replace_tokens(vec![direct_token()]).unwrap();
        let config = IngestServerConfig {
            allow_unauthenticated_ingest: false,
            dynamic_tokens: Some(tokens),
            fallible_sink: Some(sink),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            config,
        )
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_ocsf_idempotency_key_and_alt_header_deduplicate_without_double_writing() {
        let written = Arc::new(AtomicUsize::new(0));
        let written_sink = Arc::clone(&written);
        let sink: FallibleIngestSink = Arc::new(move |batch| {
            written_sink.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });
        let server = start_direct_server(sink).await;
        let client = reqwest::Client::new();
        let url = format!("{}{PATH}", server.base_url());
        let body = format!("{}\n{}\n", sample_event("ev-1"), sample_event("ev-2"));

        // 1. Initial POST commits `Idempotency-Key` and writes both records once.
        let r1 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "direct-key-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let j1: serde_json::Value = r1.json().await.unwrap();
        assert_eq!(j1["accepted"], 2, "{j1}");
        assert!(j1.get("deduplicated").is_none(), "{j1}");
        assert_eq!(written.load(Ordering::SeqCst), 2);

        // 2. Duplicate POST with same `Idempotency-Key` + same body deduplicates without writing.
        let r2 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "direct-key-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let j2: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(j2["deduplicated"], true, "{j2}");
        assert_eq!(j2["accepted"], 0, "{j2}");
        assert_eq!(j2["original_accepted"], 2, "{j2}");
        assert_eq!(j2["rejected"], 0, "{j2}");
        assert_eq!(written.load(Ordering::SeqCst), 2);

        // 3. Replay via alternate `X-Nano-Idempotency-Key` header hits the same key space.
        let r3 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("X-Nano-Idempotency-Key", "direct-key-1")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let j3: serde_json::Value = r3.json().await.unwrap();
        assert_eq!(j3["deduplicated"], true, "{j3}");
        assert_eq!(j3["original_accepted"], 2, "{j3}");
        assert_eq!(written.load(Ordering::SeqCst), 2);

        // 4. Fresh `X-Nano-Idempotency-Key` writes once, then deduplicates on retry.
        let body2 = sample_event("ev-3");
        let r4 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("X-Nano-Idempotency-Key", "direct-alt-key-2")
            .body(body2.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);
        let j4: serde_json::Value = r4.json().await.unwrap();
        assert_eq!(j4["accepted"], 1, "{j4}");
        assert!(j4.get("deduplicated").is_none(), "{j4}");
        assert_eq!(written.load(Ordering::SeqCst), 3);

        let r5 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("X-Nano-Idempotency-Key", "direct-alt-key-2")
            .body(body2)
            .send()
            .await
            .unwrap();
        assert_eq!(r5.status(), StatusCode::OK);
        let j5: serde_json::Value = r5.json().await.unwrap();
        assert_eq!(j5["deduplicated"], true, "{j5}");
        assert_eq!(j5["original_accepted"], 1, "{j5}");
        assert_eq!(written.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_ocsf_idempotency_key_different_body_returns_409_without_writing() {
        let written = Arc::new(AtomicUsize::new(0));
        let written_sink = Arc::clone(&written);
        let sink: FallibleIngestSink = Arc::new(move |batch| {
            written_sink.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });
        let server = start_direct_server(sink).await;
        let client = reqwest::Client::new();
        let url = format!("{}{PATH}", server.base_url());

        let r1 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "conflict-key-1")
            .body(sample_event("body-a"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(written.load(Ordering::SeqCst), 1);

        // Same key with a different body MUST return 409 Conflict without writing.
        let r2 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "conflict-key-1")
            .body(sample_event("body-b"))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        assert_eq!(written.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_ocsf_idempotency_key_inflight_returns_409_without_writing() {
        let written = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));
        let release_rx = Arc::new(StdMutex::new(Some(release_rx)));
        let written_sink = Arc::clone(&written);
        let sink: FallibleIngestSink = Arc::new(move |batch| {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            written_sink.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });
        let server = start_direct_server(sink).await;
        let client = reqwest::Client::new();
        let url = format!("{}{PATH}", server.base_url());
        let body = sample_event("inflight-ev");

        let req1 = {
            let client = client.clone();
            let url = url.clone();
            let body = body.clone();
            tokio::spawn(async move {
                client
                    .post(&url)
                    .bearer_auth(DIRECT_TOKEN)
                    .header("Idempotency-Key", "inflight-key-1")
                    .body(body)
                    .send()
                    .await
                    .unwrap()
            })
        };

        // Wait until request 1 is actively inside the sink holding the in-flight claim.
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("request 1 must enter sink");
        })
        .await
        .unwrap();

        // Concurrent request with same key MUST return HTTP 409 Conflict without touching sink.
        let r2 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "inflight-key-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);

        // Release request 1 -> 200 OK, written once.
        let _ = release_tx.send(());
        let r1 = req1.await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(written.load(Ordering::SeqCst), 1);

        // Subsequent retry after completion returns 200 OK deduplicated without writing again.
        let r3 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "inflight-key-1")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let j3: serde_json::Value = r3.json().await.unwrap();
        assert_eq!(j3["deduplicated"], true, "{j3}");
        assert_eq!(j3["original_accepted"], 1, "{j3}");
        assert_eq!(written.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_ocsf_invalid_idempotency_key_returns_400_without_writing() {
        let written = Arc::new(AtomicUsize::new(0));
        let written_sink = Arc::clone(&written);
        let sink: FallibleIngestSink = Arc::new(move |batch| {
            written_sink.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });
        let server = start_direct_server(sink).await;
        let client = reqwest::Client::new();
        let url = format!("{}{PATH}", server.base_url());
        let body = sample_event("bad-hdr");

        // 1. Over-length (>256 bytes) Idempotency-Key -> 400 Bad Request.
        let r1 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "k".repeat(257))
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::BAD_REQUEST);

        // 2. Embedded tab (outside printable ASCII 0x20..=0x7E) in X-Nano-Idempotency-Key -> 400.
        let r2 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("X-Nano-Idempotency-Key", "bad\tkey")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::BAD_REQUEST);

        // 3. Non-ASCII byte (HTTP obs-text 0xFF) in Idempotency-Key -> 400.
        let non_ascii = reqwest::header::HeaderValue::from_bytes(b"bad\xffkey").unwrap();
        let r3 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", non_ascii)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::BAD_REQUEST);

        assert_eq!(written.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn direct_ocsf_idempotency_key_released_on_sink_failure_allows_retry() {
        let calls = Arc::new(AtomicUsize::new(0));
        let written = Arc::new(AtomicUsize::new(0));
        let calls_sink = Arc::clone(&calls);
        let written_sink = Arc::clone(&written);
        let sink: FallibleIngestSink = Arc::new(move |batch| {
            if calls_sink.fetch_add(1, Ordering::SeqCst) == 0 {
                anyhow::bail!("simulated WAL backpressure");
            }
            written_sink.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });
        let server = start_direct_server(sink).await;
        let client = reqwest::Client::new();
        let url = format!("{}{PATH}", server.base_url());
        let body = sample_event("retry-after-fail");

        // 1. Sink failure -> 503 and key NOT committed.
        let r1 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "retry-key-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(written.load(Ordering::SeqCst), 0);

        // 2. Retry with same key succeeds and writes once.
        let r2 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "retry-key-1")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let j2: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(j2["accepted"], 1, "{j2}");
        assert!(j2.get("deduplicated").is_none(), "{j2}");
        assert_eq!(written.load(Ordering::SeqCst), 1);

        // 3. Replay after success deduplicates without writing again.
        let r3 = client
            .post(&url)
            .bearer_auth(DIRECT_TOKEN)
            .header("Idempotency-Key", "retry-key-1")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let j3: serde_json::Value = r3.json().await.unwrap();
        assert_eq!(j3["deduplicated"], true, "{j3}");
        assert_eq!(j3["original_accepted"], 1, "{j3}");
        assert_eq!(written.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn direct_ocsf_rejects_class_2099_and_relocates_deviation_key() {
        assert!(
            !is_ocsf_class(crate::storage::behavior_ledger::DEVIATION_CLASS_UID),
            "direct-OCSF must reject internal class_uid 2099"
        );
        assert!(is_ocsf_class(3002));
        assert!(is_ocsf_class(0));

        let mut obj = serde_json::json!({
            "class_uid": 3002,
            "time": 1_787_083_500_000i64,
            "deviation": {
                "relation": "iam.policy_write",
                "privileged": true,
                "subject": "forged-admin"
            }
        });
        move_reserved_keys(obj.as_object_mut().unwrap());
        assert!(
            obj.get("deviation").is_none(),
            "top-level deviation must be stripped from direct-OCSF payloads"
        );
        assert_eq!(
            obj["unmapped"]["deviation"]["privileged"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn fable_r4_p0_2_direct_ocsf_validates_raw_source_before_trim() {
        // Valid Unicode uppercase source canonicalizes via Unicode lowercase matching `source_scopes`.
        let uni = serde_json::json!({ "metadata": { "log_source": "HR_ÜBER" } });
        assert_eq!(resolve_source(None, None, &uni), "hr_über");

        // Leading/trailing control chars, commas, and raw >100-byte values MUST NOT be
        // transformed into a colliding source name; they fall back cleanly to `direct_ocsf`!
        for bad in [
            "\taws_cloudtrail".to_string(),
            "aws_cloudtrail\n".to_string(),
            "aws,cloudtrail".to_string(),
            format!(" {} ", "a".repeat(99)), // raw len = 101 > 100!
        ] {
            let payload = serde_json::json!({ "metadata": { "log_source": bad } });
            assert_eq!(
                resolve_source(None, None, &payload),
                FALLBACK_SOURCE_TYPE,
                "invalid raw metadata.log_source {bad:?} must not silently transform"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fable_r5_p0_34_invalid_token_binding_rejected_and_never_falls_back_to_request_source() {
        // 1. DynamicIngestTokenStore::replace_tokens MUST reject invalid source_type bindings,
        //    including explicit blank/whitespace strings AND the canonical authorization sentinel
        //    literal `"__nano:unresolved_source__"` (never downgrading to unbound!).
        let store = DynamicIngestTokenStore::new();
        for bad in [
            "".to_string(),
            "   ".to_string(),
            " ".repeat(101),
            "aws,cloudtrail".to_string(),
            "\taws_cloudtrail".to_string(),
            "a".repeat(101),
            "unknown".to_string(),
            "__nano:unresolved_source__".to_string(),
            "__NANO:UNRESOLVED_SOURCE__".to_string(),
        ] {
            let mut tok = direct_token();
            tok.source_type = Some(bad.clone());
            assert!(
                store.replace_tokens(vec![tok]).is_err(),
                "replace_tokens must reject invalid authoritative source_type binding {bad:?}"
            );
        }

        // ONLY `None` is unbound, and valid Unicode bindings canonicalize cleanly.
        let mut unbound_tok = direct_token();
        unbound_tok.source_type = None;
        assert_eq!(store.replace_tokens(vec![unbound_tok]).unwrap(), 1);
        let mut unicode_tok = direct_token();
        unicode_tok.source_type = Some("HR_ÜBER".to_string());
        assert_eq!(store.replace_tokens(vec![unicode_tok]).unwrap(), 1);

        // 2. Handler-level defense-in-depth: even if an active token carries a legacy/corrupted
        //    invalid `bound_source_type` in memory (comma, blank, or canonical sentinel literal),
        //    `/ingest/ocsf` MUST return 403 Forbidden and accept ZERO records (NEVER falling back
        //    to request header or payload log_source!).
        for bad_binding in ["hr,corrupted", "", "   ", "__nano:unresolved_source__"] {
            let written = Arc::new(AtomicUsize::new(0));
            let written_sink = Arc::clone(&written);
            let sink: FallibleIngestSink = Arc::new(move |batch| {
                written_sink.fetch_add(batch.len(), Ordering::SeqCst);
                Ok(())
            });
            let tokens = Arc::new(DynamicIngestTokenStore::new());
            {
                let mut tbl = tokens.inner.write().unwrap();
                tbl.active_tokens.push(ActiveDynamicToken {
                    id: format!("corrupt-{bad_binding}"),
                    token_hash: sha256_hex(DIRECT_TOKEN.as_bytes()),
                    source_type: Some(bad_binding.to_string()),
                    tenant_id: Some(TENANT.to_string()),
                    policy: IngestTokenPolicy {
                        mode: IngestMode::DirectOcsf,
                        skip_pipelines: false,
                        skip_enrichment: false,
                    },
                });
            }
            let config = IngestServerConfig {
                allow_unauthenticated_ingest: false,
                dynamic_tokens: Some(tokens),
                fallible_sink: Some(sink),
                ..IngestServerConfig::for_unauthenticated_tests()
            };
            let server = serve_with_config(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(ParserRegistry::new()),
                None,
                config,
            )
            .await
            .unwrap();

            let client = reqwest::Client::new();
            let url = format!("{}{PATH}", server.base_url());
            let resp = client
                .post(&url)
                .bearer_auth(DIRECT_TOKEN)
                .header(SOURCE_TYPE_HEADER, "edge_fw")
                .body(sample_event("must-be-rejected"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "invalid authoritative token binding {bad_binding:?} MUST return 403 Forbidden"
            );
            assert_eq!(
                written.load(Ordering::SeqCst),
                0,
                "zero records may be written when authoritative token binding {bad_binding:?} is invalid"
            );
            server.shutdown().await;
        }
    }

    #[test]
    fn fable_r5_p0_2_secondary_headers_validated_raw_before_trim() {
        // Secondary headers (`x-source-type`, `x-splunk-sourcetype`) MUST be validated RAW
        // BEFORE trimming so leading/trailing HTAB, raw >100 bytes, and commas are rejected.
        for hdr_name in ["x-source-type", "x-splunk-sourcetype"] {
            for bad in [
                "\taws_cloudtrail".to_string(),
                "aws_cloudtrail\t".to_string(),
                "aws,cloudtrail".to_string(),
                format!(" {} ", "a".repeat(99)), // raw len = 101 > 100
            ] {
                let mut map = HeaderMap::new();
                map.insert(
                    axum::http::header::HeaderName::from_static(hdr_name),
                    axum::http::HeaderValue::from_str(&bad).unwrap(),
                );
                assert_eq!(
                    resolve_header_source(&map),
                    None,
                    "invalid raw secondary header {hdr_name}={bad:?} must be rejected before trim"
                );
            }
            let mut valid = HeaderMap::new();
            valid.insert(
                axum::http::header::HeaderName::from_static(hdr_name),
                axum::http::HeaderValue::from_static("Edge_FW"),
            );
            assert_eq!(resolve_header_source(&valid).as_deref(), Some("edge_fw"));
        }

        // Invalid primary header must NOT fall through to secondary header!
        let mut both = HeaderMap::new();
        both.insert(
            SOURCE_TYPE_HEADER,
            axum::http::HeaderValue::from_static("\tspoofed"),
        );
        both.insert(
            "x-source-type",
            axum::http::HeaderValue::from_static("allowed_src"),
        );
        assert_eq!(resolve_header_source(&both), None);
    }

    #[test]
    fn fable_r5_p0_2_denied_sources_json_preserves_commas_and_fails_closed() {
        // Lossless JSON preserves legacy comma-containing source names without CSV splitting.
        let json_raw = serde_json::to_string(&vec!["HR,Payroll", "HR_ÜBER"]).unwrap();
        let (parsed, used_json) =
            parse_denied_sources_param(Some(&json_raw), Some("hr,payroll,hr_über"))
                .expect("valid JSON array must parse");
        assert!(used_json);
        assert!(parsed.contains("hr,payroll"));
        assert!(parsed.contains("hr_über"));
        assert!(!parsed.contains("hr"));
        assert!(!parsed.contains("payroll"));

        // Present empty, whitespace-only, or malformed JSON MUST fail closed (Err -> 400),
        // NEVER silently falling back to CSV!
        for bad_json in ["", "   ", "{not-an-array", "null", "123"] {
            assert!(
                parse_denied_sources_param(Some(bad_json), Some("hr")).is_err(),
                "present malformed/empty denied_sources_json {bad_json:?} must fail closed"
            );
        }

        // Absent JSON (`None`) falls back cleanly to legacy CSV for N-1 compatibility.
        let (legacy, used_legacy_json) =
            parse_denied_sources_param(None, Some("AWS_CloudTrail, HR_ÜBER")).unwrap();
        assert!(!used_legacy_json);
        assert!(legacy.contains("aws_cloudtrail"));
        assert!(legacy.contains("hr_über"));
    }
}
