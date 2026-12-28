//! Public-benchmark plumbing (`benchmarks/public/`).
//!
//! * [`Router`]: nano v2 binds every ingest token to ONE log source, so a
//!   mixed-source blast needs one token per `source_type`. `--tokens-file`
//!   maps each source type to its token; events are grouped by source type
//!   and each group is posted with its own bearer token.
//! * Markers: with `--run-id` and a `bench_marker` entry in the tokens file,
//!   every batch also carries one sequenced marker record. The collector
//!   counts them in ClickHouse; `count() == uniqExact(seq) == markers_sent`
//!   proves every accepted batch landed exactly once.
//! * [`RunSummary`]: what the sender saw, written as JSON at exit so the
//!   results step never scrapes logs.
//! * [`run_output_mode`]: offline, single-threaded generation to an NDJSON
//!   file on a simulated clock. With `--seed` the file is byte-for-byte
//!   reproducible; this is how the published sample day is made.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use parking_lot::Mutex;
use reqwest::Client;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::time::{Duration as TokioDuration, Instant as TokioInstant};

use event_core::entity::WorldState;
use event_core::event::Event;
use event_core::generators::{
    generate_attack_needle, LateralChainGenerator, PayloadProfile, RealisticBaselineConfig,
    ATTACK_SCENARIO_COUNT,
};
use event_core::http::{send_batch_with_retry_bytes, Transport};

/// `--tokens-file` key (and record `source_type`) for marker records. Bind it
/// to a JSON log source (e.g. the first-party `json_generic` parser).
pub const MARKER_SOURCE: &str = "bench_marker";

/// Source type emitted for daily backfill needles (`--needle-id`).
pub const NEEDLE_SOURCE: &str = "aws_cloudtrail";

/// Per-source-type transports. Falls back to the default transport for any
/// source type the tokens file does not name.
pub struct Router {
    default: Transport,
    by_source: HashMap<String, Transport>,
}

/// Outcome of one routed send, split by what the counters care about.
#[derive(Default, Debug, Clone, Copy)]
pub struct SendOutcome {
    pub events_ok: u64,
    pub events_failed: u64,
    pub wire_bytes_ok: u64,
    pub wire_bytes_failed: u64,
    pub markers_ok: u64,
    pub markers_failed: u64,
    pub cloudtrail_failed: bool,
}

impl Router {
    /// `url` is the resolved ingest URL; `tokens_file` is a JSON object
    /// `{ "<source_type>": "<ingest token>", ... }`. Token values are never
    /// logged.
    pub fn new(url: &str, default: Transport, tokens_file: Option<&Path>) -> Result<Self> {
        let mut by_source = HashMap::new();
        if let Some(path) = tokens_file {
            if !matches!(default, Transport::Vector { .. }) {
                bail!("--tokens-file only applies to the Vector HTTP lane (not --hec/--tenzir)");
            }
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read --tokens-file {}", path.display()))?;
            let map: HashMap<String, String> =
                serde_json::from_str(&raw).context("--tokens-file must be a JSON object of strings")?;
            for (source_type, token) in map {
                if token.trim().is_empty() {
                    bail!("--tokens-file: empty token for {source_type}");
                }
                by_source.insert(
                    source_type,
                    Transport::Vector {
                        url: url.to_string(),
                        token: Some(token),
                    },
                );
            }
            let mut names: Vec<&String> = by_source.keys().collect();
            names.sort();
            tracing::info!("Per-source ingest tokens loaded for: {:?}", names);
        }
        Ok(Self { default, by_source })
    }

    pub fn has_marker_lane(&self) -> bool {
        self.by_source.contains_key(MARKER_SOURCE)
    }

    fn transport_for(&self, source_type: &str) -> &Transport {
        self.by_source.get(source_type).unwrap_or(&self.default)
    }

    /// Route and POST `events`.
    ///
    /// Fast paths avoid unnecessary regrouping and HTTP POST fragmentation:
    /// 1. In-band transports (`Transport::Hec`, `Transport::Tenzir`) with no
    ///    per-source tokens send the entire mixed batch in ONE HTTP POST.
    /// 2. Homogeneous batches (all events sharing one `source_type`, as emitted
    ///    by [`event_core::http::SourceBatcher`]) skip `HashMap` grouping and
    ///    issue ONE HTTP POST with that source's bound token.
    /// 3. Mixed batches on `Transport::Vector` (e.g. multi-source attack needles
    ///    or a data batch plus a `bench_marker` record) fall back to per-source
    ///    grouping in stable order; a failed group never aborts the others.
    pub async fn send(&self, client: &Client, events: Vec<Event>, retries: u32) -> SendOutcome {
        if events.is_empty() {
            return SendOutcome::default();
        }

        // Fast path 1: HEC / Tenzir carry `source_type` in-band and reject
        // `--tokens-file`, so all non-marker mixed events ship in ONE HTTP POST
        // while any `bench_marker` events are posted separately (keeping marker
        // counts and wire-byte accounting identical to Vector mode).
        if self.by_source.is_empty() && !self.default.requires_per_source_batching() {
            let has_marker = events.iter().any(|e| e.source_type == MARKER_SOURCE);
            let (data_events, marker_events) = if has_marker {
                events
                    .into_iter()
                    .partition(|e| e.source_type != MARKER_SOURCE)
            } else {
                (events, Vec::new())
            };
            let mut out = SendOutcome::default();
            if !data_events.is_empty() {
                let n = data_events.len() as u64;
                let outcome =
                    send_batch_with_retry_bytes(client, &self.default, &data_events, retries).await;
                out.wire_bytes_ok += outcome.wire_bytes_ok;
                out.wire_bytes_failed += outcome.wire_bytes_failed;
                match outcome.result {
                    Ok(()) => out.events_ok += n,
                    Err(e) => {
                        tracing::error!(
                            "send {} x{} failed after retries: {:#}",
                            self.default.kind(),
                            n,
                            e
                        );
                        out.events_failed += n;
                        if data_events.iter().any(|ev| ev.source_type == NEEDLE_SOURCE) {
                            out.cloudtrail_failed = true;
                        }
                    }
                }
            }
            if !marker_events.is_empty() {
                let n = marker_events.len() as u64;
                let outcome =
                    send_batch_with_retry_bytes(client, &self.default, &marker_events, retries)
                        .await;
                match outcome.result {
                    Ok(()) => out.markers_ok += n,
                    Err(e) => {
                        tracing::error!(
                            "send {} {} x{} failed after retries: {:#}",
                            self.default.kind(),
                            MARKER_SOURCE,
                            n,
                            e
                        );
                        out.markers_failed += n;
                    }
                }
            }
            return out;
        }

        // Fast path 2: homogeneous single-source batch (common path with
        // `SourceBatcher`) — zero HashMap/Vec regrouping, 1 HTTP POST.
        let first_source = events[0].source_type.as_str();
        if events.iter().all(|e| e.source_type == first_source) {
            let n = events.len() as u64;
            let marker = first_source == MARKER_SOURCE;
            let outcome = send_batch_with_retry_bytes(
                client,
                self.transport_for(first_source),
                &events,
                retries,
            )
            .await;
            let mut out = SendOutcome::default();
            if !marker {
                out.wire_bytes_ok = outcome.wire_bytes_ok;
                out.wire_bytes_failed = outcome.wire_bytes_failed;
            }
            match outcome.result {
                Ok(()) if marker => out.markers_ok = n,
                Ok(()) => out.events_ok = n,
                Err(e) => {
                    tracing::error!("send {} x{} failed after retries: {:#}", first_source, n, e);
                    if marker {
                        out.markers_failed = n;
                    } else {
                        out.events_failed = n;
                        if first_source == NEEDLE_SOURCE {
                            out.cloudtrail_failed = true;
                        }
                    }
                }
            }
            return out;
        }

        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<Event>> = HashMap::new();
        for e in events {
            match groups.get_mut(&e.source_type) {
                Some(g) => g.push(e),
                None => {
                    order.push(e.source_type.clone());
                    groups.insert(e.source_type.clone(), vec![e]);
                }
            }
        }
        let mut out = SendOutcome::default();
        for key in &order {
            let key = key.as_str();
            let group = &groups[key];
            let n = group.len() as u64;
            let marker = key == MARKER_SOURCE;
            let outcome =
                send_batch_with_retry_bytes(client, self.transport_for(key), group, retries).await;
            if !marker {
                out.wire_bytes_ok += outcome.wire_bytes_ok;
                out.wire_bytes_failed += outcome.wire_bytes_failed;
            }
            match outcome.result {
                Ok(()) if marker => out.markers_ok += n,
                Ok(()) => out.events_ok += n,
                Err(e) => {
                    tracing::error!("send {} x{} failed after retries: {:#}", key, n, e);
                    if marker {
                        out.markers_failed += n;
                    } else {
                        out.events_failed += n;
                        if key == NEEDLE_SOURCE {
                            out.cloudtrail_failed = true;
                        }
                    }
                }
            }
        }
        out
    }
}

/// One marker record. The raw line is a JSON object so a JSON parser keeps
/// it whole as `message`; the collector extracts `nanobench_seq` from it.
pub fn marker_event(run_id: &str, worker: usize, seq: u64, ts: DateTime<Utc>) -> Event {
    let message = serde_json::json!({
        "nanobench_run": run_id,
        "nanobench_worker": worker,
        "nanobench_seq": seq,
        "message": format!("nanobench marker run={run_id} seq={seq}"),
        "timestamp": ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
    .to_string();
    Event {
        message,
        timestamp: ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        source_type: MARKER_SOURCE.to_string(),
        display_label: format!("marker {seq}"),
    }
}

/// Deterministic searchable needle planted once per simulated UTC day during
/// historical backfill (`--needle-id`), persisted in [`RunSummary`] so
/// hot/cold tier benchmarks can assert exact recall across every day.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NeedleRecord {
    pub day: String,
    pub timestamp: String,
    pub token: String,
    pub user: String,
    pub src_ip: String,
}

/// Build one realistic `aws_cloudtrail` needle event whose `eventTime`,
/// `userIdentity.userName`, `sourceIPAddress`, and `requestParameters` carry
/// deterministic per-day identifiers for structured OCSF (`actor.user.name`,
/// `src_endpoint.ip`) and full-text needle benchmarks.
///
/// Allocates `sourceIPAddress` from RFC 2544 benchmarking space (`198.19.x.y`,
/// `y` in `1..=254`, 65,024 unique IPs ≈ 178 years) keyed on the **absolute**
/// UTC day so it never collides with `CloudTrailGenerator`, `ApacheGenerator`,
/// `WorldState`, or disjoint multi-pod backfill shards.
pub fn needle_event(needle_id: &str, ts: DateTime<Utc>) -> (Event, NeedleRecord) {
    const NEEDLE_IP_BASE_DAY: i64 = 20_000; // 2024-10-04 UTC
    const NEEDLE_IP_SPACE: i64 = 256 * 254; // 198.19.0.1 .. 198.19.255.254
    let utc_day = ts.timestamp().div_euclid(86_400);
    let ip_idx = (utc_day - NEEDLE_IP_BASE_DAY).rem_euclid(NEEDLE_IP_SPACE) as u32;
    let hi = ip_idx / 254;
    let lo = (ip_idx % 254) + 1;

    let day = ts.format("%Y-%m-%d").to_string();
    let token = format!("{needle_id}-day-{day}");
    let user = token.clone();
    let src_ip = format!("198.19.{hi}.{lo}");
    // Match millisecond precision between `eventTime` (parsed by
    // `aws_cloudtrail/parser.yaml` via `%+` to epoch ms) and `NeedleRecord.timestamp`.
    let ts_millis = ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let request_id = format!("needle-req-{needle_id}-{day}");
    let event_id = format!("needle-evt-{needle_id}-{day}");

    let payload = serde_json::json!({
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": format!("AIDA{ip_idx:016}"),
            "arn": format!("arn:aws:iam::123456789012:user/{user}"),
            "accountId": "123456789012",
            "userName": user,
        },
        "eventTime": ts_millis,
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "awsRegion": "us-central-1",
        "sourceIPAddress": src_ip,
        "userAgent": format!("nano-needle/{token}"),
        "requestParameters": {
            "roleArn": "arn:aws:iam::123456789012:role/nano-bench-audit",
            "roleSessionName": token,
        },
        "responseElements": null,
        "requestID": request_id,
        "eventID": event_id,
        "readOnly": false,
        "eventType": "AwsApiCall",
        "managementEvent": true,
        "recipientAccountId": "123456789012",
        "eventCategory": "Management",
        "nano_needle_id": token,
        "_nanosiem": {
            "accountAlias": "nano-bench",
            "cloudService": "sts",
            "changeType": "auth",
            "resourceName": "nano-bench-audit",
            "resourceType": "role",
            "mfaAuthenticated": true,
            "callerType": "IAMUser",
            "callerName": user,
            "status": "Success",
        },
    });

    let record = NeedleRecord {
        day,
        timestamp: ts_millis.clone(),
        token: token.clone(),
        user,
        src_ip,
    };
    let event = Event {
        message: payload.to_string(),
        timestamp: ts_millis,
        source_type: NEEDLE_SOURCE.to_string(),
        display_label: format!("[needle] {token}"),
    };
    (event, record)
}

/// Decimal bytes per second for `--target-tb-per-day` (1 TB = 1e12 bytes) or
/// `--target-mbps` (1 MB = 1e6 bytes). Validates both input and computed rate
/// are finite and `>= 1.0` B/s so deadline pacing can never overflow `Duration`.
pub fn resolve_target_bytes_per_sec(
    target_tb_per_day: Option<f64>,
    target_mbps: Option<f64>,
) -> Result<Option<f64>> {
    let bps = if let Some(tb) = target_tb_per_day {
        if !tb.is_finite() || tb <= 0.0 {
            bail!("--target-tb-per-day must be finite and > 0 (got {tb})");
        }
        tb * 1_000_000_000_000.0 / 86_400.0
    } else if let Some(mbps) = target_mbps {
        if !mbps.is_finite() || mbps <= 0.0 {
            bail!("--target-mbps must be finite and > 0 (got {mbps})");
        }
        mbps * 1_000_000.0
    } else {
        return Ok(None);
    };
    if !bps.is_finite() || bps < 1.0 {
        bail!("computed wire rate ({bps} B/s) must be finite and >= 1 B/s");
    }
    Ok(Some(bps))
}

/// Clamp batch size in wire-rate mode so each worker fires at least ~1 batch/s
/// instead of multi-second megabyte bursts at low target rates or high thread
/// counts. Uses `bytes_per_event` (e.g. 500 B for `standard`, 1,600 B for
/// `enterprise`).
pub fn resolve_wire_batch_size(
    requested: usize,
    per_thread_bps: f64,
    bytes_per_event: f64,
) -> usize {
    let bpe = if bytes_per_event.is_finite() && bytes_per_event > 0.0 {
        bytes_per_event
    } else {
        500.0
    };
    let max_for_1s = (per_thread_bps / bpe).floor();
    let cap = if !max_for_1s.is_finite() || max_for_1s >= usize::MAX as f64 {
        usize::MAX
    } else {
        (max_for_1s as usize).max(1)
    };
    requested.max(1).min(cap)
}

/// Clamp per-source batcher target size on multi-source Vector runs when
/// `per_thread_eps / active_sources` cannot organically fill `effective_batch_size`
/// within 2 seconds (well below the 5s `DEFAULT_BATCH_MAX_AGE` wall). This keeps
/// high-rate blasts emitting full `--batch-size` POSTs while preventing moderate-EPS
/// runs from synchronizing every bucket onto a 5-second expiry thundering herd.
///
/// In-band transports (`requires_per_source_batching == false`), single-source
/// mixes, and uncapped (`per_thread_eps == None`) blasts return `effective_batch_size`
/// unchanged.
pub fn resolve_per_source_batch_size(
    effective_batch_size: usize,
    per_thread_eps: Option<f64>,
    active_sources: usize,
    requires_per_source_batching: bool,
) -> usize {
    const TARGET_FILL_WINDOW_SECS: f64 = 2.0;
    let base = effective_batch_size.max(1);
    if !requires_per_source_batching || active_sources <= 1 {
        return base;
    }
    let Some(eps) = per_thread_eps else {
        return base;
    };
    if !eps.is_finite() || eps <= 0.0 {
        return base;
    }
    let avg_per_source_eps = eps / active_sources as f64;
    let max_for_window = (avg_per_source_eps * TARGET_FILL_WINDOW_SECS).floor();
    let cap = if !max_for_window.is_finite() || max_for_window >= usize::MAX as f64 {
        usize::MAX
    } else {
        (max_for_window as usize).max(1)
    };
    base.min(cap).max(1)
}

/// Per-worker panic-proof deadline pacer for wire-byte throughput targets.
pub struct WirePacer {
    per_thread_bps: f64,
    next_deadline: TokioInstant,
}

impl WirePacer {
    /// Upper bound on a single inter-batch sleep so pathological inputs cannot
    /// overflow `Instant` addition.
    const MAX_BATCH_SLEEP: TokioDuration = TokioDuration::from_secs(60);
    const MAX_LAG: TokioDuration = TokioDuration::from_secs(1);

    pub fn new(per_thread_bps: f64, start: TokioInstant) -> Self {
        Self {
            per_thread_bps: per_thread_bps.max(1.0),
            next_deadline: start,
        }
    }

    /// Advance the deadline for a batch of `paced_bytes` and return the instant
    /// to sleep until (if ahead of `now`). Caps catch-up debt to 1 second so
    /// downstream stalls never trigger unbounded bursts.
    pub fn advance(&mut self, paced_bytes: f64, now: TokioInstant) -> Option<TokioInstant> {
        let secs = (paced_bytes / self.per_thread_bps).max(0.0);
        let batch_dur = TokioDuration::try_from_secs_f64(secs)
            .unwrap_or(Self::MAX_BATCH_SLEEP)
            .min(Self::MAX_BATCH_SLEEP);
        self.next_deadline = self
            .next_deadline
            .checked_add(batch_dur)
            .unwrap_or(now + batch_dur);
        if self.next_deadline > now {
            Some(self.next_deadline)
        } else {
            let floor = now.checked_sub(Self::MAX_LAG).unwrap_or(now);
            if self.next_deadline < floor {
                self.next_deadline = floor;
            }
            None
        }
    }
}

/// Chronological timestamp coordinator for historical backfill in `--blast` mode.
///
/// Advances event timestamps monotonically across the half-open window
/// `[start, end)` (clamping final timestamps to `end - 1ms` when `span > 1ms`
/// so adjacent midnight-aligned multi-pod shards never overlap on boundary days).
/// Segments flushed during ingest remain tightly scoped to their UTC day and
/// cold-tier cleanly by `max_event_time_ms`.
pub struct BackfillSchedule {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    last_ts: DateTime<Utc>,
    effective_span_ms: i64,
    start_utc_day: i64,
    total_events: Option<u64>,
    total_duration_secs: Option<f64>,
    dispatched_events: AtomicU64,
    needle_id: Option<String>,
    day_needle_planted: Vec<AtomicBool>,
    next_unplanted_slot: AtomicUsize,
    recorded_needles: Mutex<Vec<NeedleRecord>>,
}

impl BackfillSchedule {
    /// Maximum span supported for per-day needle slot tracking (10 years).
    pub const MAX_BACKFILL_DAYS: i64 = 3660;

    pub fn new(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        total_events: Option<u64>,
        total_duration_secs: Option<f64>,
        needle_id: Option<String>,
    ) -> Result<Self> {
        let span_ms = (end - start).num_milliseconds();
        if span_ms <= 0 {
            bail!(
                "backfill end ({}) must be strictly after start ({})",
                end.to_rfc3339(),
                start.to_rfc3339()
            );
        }
        if total_events.is_none() && total_duration_secs.is_none() {
            bail!(
                "backfill mode requires either --backfill-events or --duration/--duration-secs \
                 so simulated timestamps span a finite run"
            );
        }
        if let Some(n) = total_events {
            if n == 0 {
                bail!("--backfill-events must be > 0");
            }
        }
        if let Some(secs) = total_duration_secs {
            if !secs.is_finite() || secs <= 0.0 {
                bail!("backfill duration must be finite and > 0");
            }
        }
        let last_ts = if span_ms > 1 {
            end - ChronoDuration::milliseconds(1)
        } else {
            start
        };
        let effective_span_ms = (last_ts - start).num_milliseconds().max(0);
        let start_utc_day = start.timestamp().div_euclid(86_400);
        let end_utc_day = last_ts.timestamp().div_euclid(86_400);
        let day_slots = end_utc_day - start_utc_day + 1;
        if day_slots > Self::MAX_BACKFILL_DAYS {
            bail!(
                "backfill span ({day_slots} UTC days) exceeds maximum supported {} days",
                Self::MAX_BACKFILL_DAYS
            );
        }
        let day_needle_planted = if needle_id.is_some() {
            (0..day_slots).map(|_| AtomicBool::new(false)).collect()
        } else {
            Vec::new()
        };
        let initial_next = if needle_id.is_some() { 0 } else { usize::MAX };
        Ok(Self {
            start,
            end,
            last_ts,
            effective_span_ms,
            start_utc_day,
            total_events,
            total_duration_secs,
            dispatched_events: AtomicU64::new(0),
            needle_id,
            day_needle_planted,
            next_unplanted_slot: AtomicUsize::new(initial_next),
            recorded_needles: Mutex::new(Vec::new()),
        })
    }

    pub fn start(&self) -> DateTime<Utc> {
        self.start
    }

    pub fn end(&self) -> DateTime<Utc> {
        self.end
    }

    pub fn is_event_bounded(&self) -> bool {
        self.total_events.is_some()
    }

    pub fn is_exhausted(&self) -> bool {
        match self.total_events {
            Some(total) => self.dispatched_events.load(Ordering::Relaxed) >= total,
            None => false,
        }
    }

    /// Atomically claim the next slice of events when `--backfill-events` is set.
    /// Returns `None` once all target events have been claimed (or if `requested == 0`).
    pub fn claim_event_batch(&self, requested: usize) -> Option<(u64, usize)> {
        if requested == 0 {
            return None;
        }
        let total = self.total_events?;
        let req = requested as u64;
        let mut cur = self.dispatched_events.load(Ordering::Relaxed);
        loop {
            if cur >= total {
                return None;
            }
            let take = (total - cur).min(req);
            match self.dispatched_events.compare_exchange_weak(
                cur,
                cur + take,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((cur, take as usize)),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Compute the simulated timestamp for an event index in an event-bounded backfill.
    pub fn timestamp_for_index(&self, idx: u64) -> DateTime<Utc> {
        let total = self.total_events.unwrap_or(1);
        let frac = if total <= 1 {
            0.0
        } else {
            (idx as f64 / (total - 1) as f64).clamp(0.0, 1.0)
        };
        self.timestamp_for_fraction(frac)
    }

    /// Compute the simulated timestamp from wall-clock elapsed seconds in a
    /// duration-bounded backfill.
    pub fn timestamp_for_elapsed(&self, elapsed_secs: f64) -> DateTime<Utc> {
        let dur = self.total_duration_secs.unwrap_or(1.0);
        let frac = (elapsed_secs / dur).clamp(0.0, 1.0);
        self.timestamp_for_fraction(frac)
    }

    fn timestamp_for_fraction(&self, frac: f64) -> DateTime<Utc> {
        let offset_ms = (frac * self.effective_span_ms as f64).round() as i64;
        self.start + ChronoDuration::milliseconds(offset_ms.clamp(0, self.effective_span_ms))
    }

    /// Claim any unplanted deterministic needle(s) for UTC days up to and
    /// including `ts`'s day. Catching up skipped slots ensures duration-bounded
    /// ramps never drop a day's needle during brief stalls.
    ///
    /// Callers MUST invoke [`Self::confirm_needles`] once the `aws_cloudtrail`
    /// batch is accepted by the receiver, or [`Self::unclaim_needle_slots`] on
    /// send failure so failed needles are never reported as landed.
    pub fn claim_due_needles(&self, ts: DateTime<Utc>) -> Vec<(usize, Event, NeedleRecord)> {
        let Some(needle_id) = self.needle_id.as_deref() else {
            return Vec::new();
        };
        let utc_day = ts.timestamp().div_euclid(86_400);
        let Ok(target_slot) = usize::try_from(utc_day - self.start_utc_day) else {
            return Vec::new();
        };
        if self.day_needle_planted.is_empty() {
            return Vec::new();
        }
        let target_slot = target_slot.min(self.day_needle_planted.len() - 1);
        // Fast-path single relaxed load avoids per-event scanning on 99.999% of events.
        let cursor = self.next_unplanted_slot.load(Ordering::Acquire);
        if cursor > target_slot {
            return Vec::new();
        }
        let mut out = Vec::new();
        for slot in cursor..=target_slot {
            let flag = &self.day_needle_planted[slot];
            if !flag.load(Ordering::Relaxed) && !flag.swap(true, Ordering::AcqRel) {
                let needle_ts = if slot == target_slot {
                    ts.clamp(self.start, self.last_ts)
                } else {
                    let day_epoch = (self.start_utc_day + slot as i64) * 86_400;
                    DateTime::from_timestamp(day_epoch, 0)
                        .unwrap_or(self.start)
                        .clamp(self.start, self.last_ts)
                };
                let (ev, rec) = needle_event(needle_id, needle_ts);
                out.push((slot, ev, rec));
            }
        }
        self.next_unplanted_slot
            .fetch_max(target_slot + 1, Ordering::Release);
        out
    }

    /// Record needles whose `aws_cloudtrail` batch was accepted by the receiver.
    pub fn confirm_needles(&self, records: Vec<NeedleRecord>) {
        if !records.is_empty() {
            self.recorded_needles.lock().extend(records);
        }
    }

    /// Release claimed needle day slots when the `aws_cloudtrail` batch failed
    /// so no phantom needle enters [`RunSummary`] and later batches may retry.
    pub fn unclaim_needle_slots(&self, slots: &[usize]) {
        if let Some(&min_slot) = slots.iter().min() {
            for &slot in slots {
                if let Some(flag) = self.day_needle_planted.get(slot) {
                    flag.store(false, Ordering::Release);
                }
            }
            self.next_unplanted_slot
                .fetch_min(min_slot, Ordering::Release);
        }
    }

    /// Return all confirmed needle records sorted chronologically by UTC day.
    pub fn needles(&self) -> Vec<NeedleRecord> {
        let mut out = self.recorded_needles.lock().clone();
        out.sort_by(|a, b| a.day.cmp(&b.day));
        out
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Sender-side view of a run, written by `--summary-json`.
#[derive(Debug, Serialize, Default)]
pub struct RunSummary {
    pub tool: &'static str,
    pub version: &'static str,
    pub run_id: Option<String>,
    pub seed: Option<u64>,
    pub mode: &'static str,
    pub target_eps: u32,
    pub threads: usize,
    pub batch_size: usize,
    pub assets: usize,
    pub started_at: String,
    pub ended_at: String,
    pub elapsed_secs: f64,
    pub events_sent: u64,
    pub events_failed: u64,
    pub wire_bytes_sent: u64,
    pub wire_bytes_failed: u64,
    pub markers_sent: u64,
    pub markers_failed: u64,
    pub achieved_eps: f64,
    pub achieved_mbps: f64,
    pub projected_tb_per_day: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_tb_per_day: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backfill_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backfill_end: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub needles: Vec<NeedleRecord>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub attack_needles_injected: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_profile: Option<&'static str>,
}

impl RunSummary {
    pub fn write(&self, path: Option<&Path>) -> Result<()> {
        let json = serde_json::to_string(self)?;
        // One greppable line on stdout as well, for the run log.
        println!("BENCH_SUMMARY {json}");
        if let Some(p) = path {
            std::fs::write(p, format!("{}\n", serde_json::to_string_pretty(self)?))
                .with_context(|| format!("write --summary-json {}", p.display()))?;
        }
        Ok(())
    }
}

/// Optional extensions for `--output` mode (realistic baselines, attack needles, payload profile).
#[derive(Debug, Clone, Copy, Default)]
pub struct OutputModeOptions {
    pub realistic: Option<RealisticBaselineConfig>,
    pub inject_attacks: bool,
    pub payload_profile: PayloadProfile,
}

/// Offline generation: `events` records on a simulated clock starting at
/// `start`, spaced `1/eps` seconds apart, with a lateral-movement chain every
/// `chain_interval_secs` of simulated time. Single-threaded on purpose: with a
/// seed set, the output is byte-for-byte reproducible.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn run_output_mode(
    world: &WorldState,
    path: &Path,
    events: u64,
    eps: u32,
    start: DateTime<Utc>,
    chain_interval_secs: u64,
    chain_max_hops: usize,
) -> Result<u64> {
    let (written, _) = run_output_mode_with_options(
        world,
        path,
        events,
        eps,
        start,
        chain_interval_secs,
        chain_max_hops,
        OutputModeOptions::default(),
    )?;
    Ok(written)
}

/// Offline generation with optional realistic 8-source enterprise baseline
/// telemetry and deterministic correlated attack needle injection.
#[allow(clippy::too_many_arguments)]
pub fn run_output_mode_with_options(
    world: &WorldState,
    path: &Path,
    events: u64,
    eps: u32,
    start: DateTime<Utc>,
    chain_interval_secs: u64,
    chain_max_hops: usize,
    opts: OutputModeOptions,
) -> Result<(u64, u64)> {
    if event_core::rng::seed().is_none() {
        tracing::warn!("--output without --seed: the file will not be reproducible");
    }
    let eps = eps.max(1) as i64;
    let file = std::fs::File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = BufWriter::with_capacity(1 << 20, file);

    let gens = crate::EventGenerators::new();
    let chain_gen = LateralChainGenerator::new();
    let mut rng = event_core::rng::stream_rng(1);
    let mut chain_rng = event_core::rng::stream_rng(1_000);
    let mut attack_rng = event_core::rng::stream_rng(2_000);

    let mix = if opts.payload_profile == PayloadProfile::Enterprise {
        crate::spike::ENTERPRISE_HEAVY_MIX
    } else if opts.realistic.is_some() {
        crate::spike::REALISTIC_BASELINES_MIX
    } else {
        crate::spike::DEFAULT_MIX
    };

    let ws_count = world.workstation_count.max(1).min(world.entities().len().max(1));
    let chain_every = (chain_interval_secs as i64).saturating_mul(eps).max(0) as u64;
    let mut chain_cursor = 0usize;
    let mut written = 0u64;
    let mut attacks_injected = 0u64;

    // Emit one full 13-scenario correlated attack cycle across 87%..=99% of the
    // simulated timeline so multi-day baseline maturation completes first.
    let attack_indices: [u64; ATTACK_SCENARIO_COUNT] =
        if opts.inject_attacks && events >= ATTACK_SCENARIO_COUNT as u64 {
            std::array::from_fn(|slot| {
                if events >= 100 {
                    let start_pct = (100usize).saturating_sub(ATTACK_SCENARIO_COUNT) as u64;
                    (events * (start_pct + slot as u64)) / 100
                } else {
                    events - (ATTACK_SCENARIO_COUNT as u64) + (slot as u64)
                }
            })
        } else {
            [u64::MAX; ATTACK_SCENARIO_COUNT]
        };
    let mut next_attack_slot = 0usize;

    for i in 0..events {
        let ts = start + ChronoDuration::nanoseconds((i as i64).saturating_mul(1_000_000_000) / eps);
        let entity = world.random_entity();
        let ev = crate::generate_event(
            ts,
            entity,
            world.entities(),
            &gens,
            &mix,
            opts.realistic,
            opts.payload_profile,
            &mut rng,
        );
        serde_json::to_writer(&mut out, &ev)?;
        out.write_all(b"\n")?;
        written += 1;

        if chain_every > 0 && i > 0 && i % chain_every == 0 {
            let seed_idx = chain_cursor % ws_count;
            chain_cursor = chain_cursor.wrapping_add(1);
            for ev in chain_gen.emit_chain(world, seed_idx, chain_max_hops, ts, &mut chain_rng) {
                serde_json::to_writer(&mut out, &ev)?;
                out.write_all(b"\n")?;
                written += 1;
            }
        }

        while next_attack_slot < attack_indices.len() && i == attack_indices[next_attack_slot] {
            let ents = world.entities();
            let target_entity = crate::pick_attack_target(next_attack_slot, ents);
            let (_name, attack_evs) = generate_attack_needle(
                next_attack_slot as u64,
                ts,
                target_entity,
                &gens.cloudflare,
                &gens.okta,
                &gens.linux_sysmon,
                &mut attack_rng,
            );
            for ev in attack_evs {
                serde_json::to_writer(&mut out, &ev)?;
                out.write_all(b"\n")?;
                written += 1;
            }
            attacks_injected += 1;
            next_attack_slot += 1;
        }
    }
    out.flush()?;
    Ok((written, attacks_injected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(dir: &Path, name: &str) -> Vec<u8> {
        // One generation per process in real use; here, restart the thread's
        // stream so both dumps start from the same RNG state.
        event_core::rng::reseed_thread(0);
        let world = WorldState::new(60);
        let path = dir.join(name);
        let start = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let n = run_output_mode(&world, &path, 3_000, 500, start, 2, 3).unwrap();
        assert!(n >= 3_000);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn seeded_output_is_byte_reproducible() {
        event_core::rng::set_seed(20261114);
        let dir = std::env::temp_dir().join(format!("lb-seed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dump(&dir, "a.ndjson");
        let b = dump(&dir, "b.ndjson");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(a, b, "same seed must produce identical bytes");
        // Lateral chains (every 2 simulated seconds) are interleaved.
        assert!(a.len() > 1_000_000);
    }

    #[test]
    fn realistic_baselines_output_emits_all_16_sources_and_13_attack_needles_deterministically() {
        event_core::rng::set_seed(20261223);
        let dir = std::env::temp_dir().join(format!("lb-real-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let start = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let opts = OutputModeOptions {
            realistic: Some(RealisticBaselineConfig {
                oom_stress_rate: 0.20,
            }),
            inject_attacks: true,
            payload_profile: PayloadProfile::Standard,
        };

        let gen_once = |name: &str| {
            event_core::rng::reseed_thread(0);
            let world = WorldState::new(40);
            let path = dir.join(name);
            let (written, attacks) =
                run_output_mode_with_options(&world, &path, 2_000, 10, start, 0, 0, opts).unwrap();
            assert_eq!(attacks, ATTACK_SCENARIO_COUNT as u64);
            assert!(written > 2_000);
            std::fs::read(path).unwrap()
        };

        let a = gen_once("a.ndjson");
        let b = gen_once("b.ndjson");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(a, b, "seeded realistic output must be byte-reproducible");

        let mut sources = std::collections::HashSet::new();
        let text = String::from_utf8(a).unwrap();
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            sources.insert(v["source_type"].as_str().unwrap().to_string());
        }
        for expected in [
            "cloudflare",
            "windows_sysmon",
            "linux_sysmon",
            "aws_cloudtrail",
            "aws_vpc_flow",
            "cisco_umbrella",
            "kubernetes_audit",
            "okta",
            "windows_event",
            "azure_signin",
            "github_audit",
            "conduit_proxy",
            "aws_s3_access",
            "apache_access",
            "microsoft_365",
            "linux_auditd",
        ] {
            assert!(
                sources.contains(expected),
                "missing expected realistic source_type `{expected}`; saw {:?}",
                sources
            );
        }
        // Scenarios 0..=5 markers
        assert!(text.contains("/uploads/shell.aspx"));
        assert!(text.contains(".oastify.com"));
        assert!(text.contains("CreateAccessKey"));
        assert!(text.contains("user.authentication.auth_via_mfa"));
        assert!(text.contains("10.0.76.44"));
        assert!(text.contains("cdn-telemetry-sync-8a4f.xyz"));
        // Scenarios 6..=12 markers
        assert!(text.contains("kafka-uat-ec2-role"));
        assert!(text.contains("/admin/config/encrypted-creds"));
        assert!(text.contains("local_password"));
        assert!(text.contains("ZZ_admin"));
        assert!(text.contains("kali-ai-agent"));
        assert!(text.contains("/var/run/secrets/kubernetes.io/serviceaccount/token"));
        assert!(text.contains("clusterrolebindings"));
        assert!(text.contains("0x17"));
        assert!(text.contains("Domain Admins"));
        assert!(text.contains("personal_access_token.create"));
        assert!(text.contains(".github/workflows/release.yml"));
        assert!(text.contains("mshta.exe"));
        assert!(text.contains("ntds.dit"));
        assert!(text.contains("svc_legacy_archive"));
    }

    #[test]
    fn marker_is_a_json_record_with_its_sequence() {
        let ts = Utc::now();
        let m = marker_event("r1", 3, 42, ts);
        assert_eq!(m.source_type, MARKER_SOURCE);
        let v: serde_json::Value = serde_json::from_str(&m.message).unwrap();
        assert_eq!(v["nanobench_seq"], 42);
        assert_eq!(v["nanobench_run"], "r1");
    }

    #[test]
    fn backfill_schedule_is_monotonic_half_open_and_confirms_or_unclaims_needles() {
        let start = DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let end = DateTime::parse_from_rfc3339("2026-11-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sched = BackfillSchedule::new(
            start,
            end,
            Some(100),
            None,
            Some("coldbench".to_string()),
        )
        .unwrap();

        // claim_event_batch(0) must never loop
        assert!(sched.claim_event_batch(0).is_none());

        let mut prev = start - ChronoDuration::seconds(1);
        let mut total_claimed = 0usize;
        let mut needle_events = Vec::new();
        while let Some((first_idx, count)) = sched.claim_event_batch(17) {
            total_claimed += count;
            for offset in 0..count {
                let ts = sched.timestamp_for_index(first_idx + offset as u64);
                assert!(ts >= prev, "timestamps must advance monotonically");
                assert!(ts >= start && ts < end, "half-open [start, end)");
                prev = ts;
                for (slot, ev, rec) in sched.claim_due_needles(ts) {
                    // Simulate one failed send on day 0 -> unclaim -> verify not recorded yet, then confirm
                    if slot == 0 && needle_events.is_empty() {
                        sched.unclaim_needle_slots(&[slot]);
                        assert!(sched.needles().is_empty());
                        let retried = sched.claim_due_needles(ts);
                        assert_eq!(retried.len(), 1);
                        let (_, retry_ev, retry_rec) = retried.into_iter().next().unwrap();
                        sched.confirm_needles(vec![retry_rec]);
                        needle_events.push(retry_ev);
                    } else {
                        sched.confirm_needles(vec![rec]);
                        needle_events.push(ev);
                    }
                }
            }
        }
        assert!(sched.is_exhausted());
        assert_eq!(total_claimed, 100);
        assert_eq!(sched.timestamp_for_index(0), start);
        assert_eq!(
            sched.timestamp_for_index(99),
            end - ChronoDuration::milliseconds(1)
        );

        // Half-open [Nov 10 00:00Z, Nov 15 00:00Z) -> exactly 5 days: Nov 10..=14
        let needles = sched.needles();
        assert_eq!(needles.len(), 5);
        assert_eq!(needle_events.len(), 5);
        assert_eq!(needles[0].day, "2026-11-10");
        assert_eq!(needles[4].day, "2026-11-14");
        assert!(needles[0].src_ip.starts_with("198.19."));
        assert_ne!(needles[0].src_ip, needles[4].src_ip);

        // Adjacent shard [Nov 15 00:00Z, Nov 20 00:00Z) has zero day or IP overlap
        let shard2_end = DateTime::parse_from_rfc3339("2026-11-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (_, shard2_rec) = needle_event("coldbench", end);
        assert_eq!(shard2_rec.day, "2026-11-15");
        assert!(needles.iter().all(|n| n.src_ip != shard2_rec.src_ip));
        assert!(shard2_end > end);

        // Verify CloudTrail OCSF payload carries exact ms-matching eventTime + needle user/IP
        let payload: serde_json::Value = serde_json::from_str(&needle_events[0].message).unwrap();
        assert_eq!(needle_events[0].source_type, NEEDLE_SOURCE);
        assert_eq!(payload["eventTime"], needles[0].timestamp);
        assert_eq!(payload["userIdentity"]["userName"], "coldbench-day-2026-11-10");
        assert_eq!(payload["sourceIPAddress"], needles[0].src_ip);
        assert_eq!(payload["requestID"], "needle-req-coldbench-2026-11-10");
        assert_eq!(payload["nano_needle_id"], "coldbench-day-2026-11-10");
    }

    #[test]
    fn backfill_duration_mode_catches_up_skipped_days_and_rejects_invalid_configs() {
        let t0 = DateTime::parse_from_rfc3339("2026-11-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let t1 = DateTime::parse_from_rfc3339("2026-11-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(BackfillSchedule::new(t1, t0, Some(10), None, None).is_err());
        assert!(BackfillSchedule::new(t0, t0, Some(10), None, None).is_err());
        assert!(BackfillSchedule::new(t0, t1, None, None, None).is_err());
        assert!(BackfillSchedule::new(t0, t1, Some(0), None, None).is_err());

        // Jump straight to day 3 -> must catch up days 0, 1, 2, 3 cleanly!
        let dur_sched =
            BackfillSchedule::new(t0, t1, None, Some(60.0), Some("dur".to_string())).unwrap();
        let ts_day3 = dur_sched.timestamp_for_elapsed(45.0);
        let due = dur_sched.claim_due_needles(ts_day3);
        assert_eq!(due.len(), 4);
        let recs: Vec<NeedleRecord> = due.into_iter().map(|(_, _, r)| r).collect();
        dur_sched.confirm_needles(recs);
        assert_eq!(dur_sched.needles()[0].day, "2026-11-15");
        assert_eq!(dur_sched.needles()[3].day, "2026-11-18");
    }

    #[test]
    fn target_bytes_per_sec_wire_batch_size_and_pacer_handle_extremes_without_panic() {
        let bps = resolve_target_bytes_per_sec(Some(10.0), None)
            .unwrap()
            .unwrap();
        assert!((bps - 115_740_740.74).abs() < 1.0);
        assert!(resolve_target_bytes_per_sec(Some(1e305), None).is_err());
        assert!(resolve_target_bytes_per_sec(Some(1e-300), None).is_err());
        assert!(resolve_target_bytes_per_sec(Some(f64::NAN), None).is_err());
        assert!(resolve_target_bytes_per_sec(None, Some(0.0)).is_err());

        // Low wire rate clamps batch size so threads don't fire multi-second megabyte bursts
        assert_eq!(resolve_wire_batch_size(1000, 125_000.0, 500.0), 250);
        assert_eq!(resolve_wire_batch_size(1000, 100.0, 500.0), 1);
        assert_eq!(resolve_wire_batch_size(1000, 20_000_000.0, 500.0), 1000);
        // Enterprise ~1,600 B/event profile sizes wire batches ~3.2x tighter at moderate MB/s
        assert_eq!(resolve_wire_batch_size(1000, 320_000.0, 1_600.0), 200);
        assert_eq!(resolve_wire_batch_size(1000, 20_000_000.0, 1_600.0), 1000);

        // Per-source batch scaling: high EPS preserves full batch_size; moderate EPS
        // scales smoothly so buckets flush organically instead of hitting 5s expiry walls;
        // HEC/Tenzir (requires_per_source_batching=false) never downscales.
        assert_eq!(resolve_per_source_batch_size(500, Some(12_500.0), 10, true), 500);
        assert_eq!(resolve_per_source_batch_size(500, Some(125.0), 10, true), 25);
        assert_eq!(resolve_per_source_batch_size(500, Some(125.0), 10, false), 500);
        assert_eq!(resolve_per_source_batch_size(500, None, 10, true), 500);

        let t0 = TokioInstant::now();
        let mut pacer = WirePacer::new(1_000_000.0, t0);
        let d1 = pacer.advance(500_000.0, t0).expect("must pace 0.5s ahead");
        assert_eq!(d1.duration_since(t0), TokioDuration::from_millis(500));
        // Pathological huge bytes caps at MAX_BATCH_SLEEP without panicking
        let d2 = pacer.advance(f64::INFINITY, t0).expect("must cap safely");
        assert!(d2.duration_since(t0) <= TokioDuration::from_secs(61));
    }
}
