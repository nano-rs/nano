// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live `axum 0.8` HTTP Front Door compatible with `log-blaster` transports:
//! - `POST /ingest` (`log-blaster --vector`: JSON array, NDJSON `{message, timestamp, source_type}`,
//!   bare JSON lines, or `text/plain` lines with optional `X-Source-Type` header)
//! - `POST /services/collector/event` (`log-blaster --hec`: Splunk HEC NDJSON `{event, sourcetype, time, host}`)
//! - `POST /services/collector/raw` (Splunk HEC raw)
//! - `POST /` (`log-blaster --tenzir`: raw NDJSON `{message, timestamp, source_type}`)
//! - `GET /health` & `GET /stats`
//!
//! Hardened production behavior:
//! - CPU-bound VRL parsing & sink flushing are offloaded from Tokio async I/O threads via
//!   `tokio::task::spawn_blocking`, gated by a bounded concurrency + byte-budget semaphore
//!   that immediately returns HTTP `429 Too Many Requests` (Splunk HEC code `9`) under overload
//!   while keeping `/health` and `/stats` responsive.
//! - Splunk HEC partial-batch recovery: malformed lines after event 0 are quarantined (never
//!   silently dropped!) and parsing continues through all subsequent valid HEC envelopes.
//! - Tenant routing is bound to `DynamicIngestToken::tenant_id` (or `X-Tenant-Id` strictly for
//!   internal-control-authenticated callers).

use crate::detection::{
    is_nano_replay_record, RuleLoadReport, Tier0BreakerHealthSummary, Tier0DetectionEngine,
    Tier0RuleFloodBreaker, Tier0RuleSpec, Tier0RuleSyncRequest, Tier0SignalRingBuffer,
    Tier0SignalsResponse, Tier0StatusResponse, DEFAULT_TIER0_DRAIN_LIMIT, MAX_TIER0_DRAIN_LIMIT,
    OCSF_CLASS_DETECTION_FINDING,
};
use crate::ingest::enrich::{sha256_hex, EnrichmentGrant, IngestEnricher};
use crate::ingest::fdr_lookups::{
    parse_fdr_lookups_payload, FdrLookupsIngestHandler, FdrLookupsIngestResponse,
    MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES,
};
use crate::ingest::shared_state::{IdemClaim, QuotaCharge, QuotaLimits, SharedIngestState};
use crate::ingest::fingerprint::{
    coalesce_multiline_text_events, inspect_json_line_envelope_flags, split_json_batch_envelope,
    structural_fingerprint, QuarantinedEntrySummary, DEFAULT_TENANT_ID,
};
use crate::ingest::forge_bridge::{
    auto_parsers_dir_for_data_dir, sanitized_parser_name, sanitized_parser_name_from_yaml,
    validate_parser_yaml, AutoForgedParserStatus, ForgeAutoSynthesizer, ForgeHotSwapResult,
};
use crate::ingest::forge_control::{
    ForgeControlLedger, ForgeControlStatus, StaleWrite, FORGE_REVISION_HEADER,
};
use crate::ingest::pipeline_control::{pipeline_internal_router, PipelineControlStore};
use crate::ingest::otlp::{
    constant_time_eq, decode_and_unpack_otlp_logs_with_guard,
    decode_and_unpack_otlp_metrics_with_guard, decode_and_unpack_otlp_traces_with_guard,
    extract_ingest_token, verify_internal_control_token, OtlpDecodeError, OtlpPayloadFormat,
    DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES, DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
};
use crate::ingest::registry::{
    OversizeEventError, ParseBatchContext, ParserDriftSnapshot, ParserRegistry,
    PipelineParseOutcome, RegistryStats,
};
use crate::ingest::vector_v2::{
    VectorNativeCaUpdateError, VectorNativeLiveHandle, VectorNativeStatusSnapshot, VectorV2Metrics,
};
use crate::ingest::{
    commit_pending_tier0, decompress_bounded_with_guard, parse_http_content_encoding_strict,
    pre_evaluate_tier0_for_post_wal_emit, stamp_batch_authoritative_tenant, ContentEncodingError,
    DecompressError, HttpContentEncoding,
};
use crate::storage::buffer_budget::{BufferReservation, IngestBufferBudget};
use crate::storage::live_store::DiskPressureStatus;
use crate::storage::otel_store::OtelStore;
use crate::types::OcsfRecord;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use ocsf_forge::backend::AutoBackend;
use ocsf_forge::cegis::{ForgeConfig, ForgeEngine};
use ocsf_forge::types::FeedProfile;
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::TlsAcceptor;

mod direct_ocsf;

/// Maximum single HTTP request body size (64 MiB for high-rate `log-blaster --blast` batches).
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum HTTP request body size on `/internal/*` control-plane routes (6 MiB; NAN-6205 —
/// gives headroom for JSON-escaped 2 MiB `parser_yaml` + 2 MiB samples).
pub const MAX_INTERNAL_CONTROL_BODY_BYTES: usize = 6 * 1024 * 1024;
/// Maximum HTTP request body size on `PUT /internal/baseline/definitions` (16 MiB so multi-tenant
/// dynamic baseline definition pushes never hit the 6 MiB default internal JSON cap; P1-20).
pub const MAX_INTERNAL_BASELINE_DEFINITIONS_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum HTTP request body size on `POST /internal/wal/ingest-batch` (20 MiB to accept up to
/// 16 MiB base64-encoded Durable Object WAL flush envelopes).
pub const MAX_INTERNAL_WAL_INGEST_BODY_BYTES: usize = 20 * 1024 * 1024;
/// Maximum raw byte length of a single sample submitted to `/internal/parsers/forge/*` (128 KiB; NAN-6205).
pub const MAX_FORGE_SAMPLE_BYTES: usize = 128 * 1024;
/// Maximum cumulative byte length across all samples in one `/internal/parsers/forge/*` request (2 MiB; NAN-6205).
pub const MAX_FORGE_TOTAL_SAMPLE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum byte length of a `parser.yaml` / `existing_yaml` payload submitted to `/internal/parsers/forge/*` (2 MiB; NAN-6205).
pub const MAX_FORGE_PARSER_YAML_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum concurrent forge synthesis/repair/promote jobs guarded by Semaphore (P0-2).
pub const DEFAULT_MAX_CONCURRENT_FORGE_JOBS: usize = 2;
/// R2 bug 1: longest a `/internal/parsers/forge/promote` call waits for a promote permit
/// before answering 429. Promotes are a local re-verify + hot-swap (seconds, no LLM), so the
/// API's reconcile pass and an interactive promote / repair of the same tenant queue briefly
/// instead of one of them failing. Kept well under the API's 20 s fast-proxy timeout.
pub const FORGE_PROMOTE_PERMIT_WAIT: Duration = Duration::from_secs(10);
/// R2 bug 1: most promote calls that may wait for a permit at once (all tenants). Beyond it a
/// promote is refused at once with 429, so queued waiters stay bounded.
pub const MAX_FORGE_PROMOTE_WAITERS: usize = 32;
/// Default max aggregate in-flight request bytes across concurrent workers (256 MiB).
pub const DEFAULT_MAX_INFLIGHT_BYTES: usize = 256 * 1024 * 1024;

/// Cgroup-scaled default concurrent HTTP/Vector ingest batch permit ceiling when
/// `NANO_INGEST_MAX_INFLIGHT_BATCHES` is unset (`effective_cpus * 4`, clamped `32..=96`).
///
/// Using cgroup-aware effective CPUs instead of raw host `available_parallelism() * 16` (`256`)
/// prevents 18× blocking-pool CPU oversubscription and retry-churn goodput collapse under
/// single-pod overload, while the `32` floor preserves concurrency for WAL group-commit fsync wait
/// on 4-vCPU default pods and `56–96` saturates `4+ TB/day/pod` on 14–24 vCPU pods (`rc.14`).
pub fn default_max_inflight_batches_for_cpus(effective_cpus: usize) -> usize {
    effective_cpus.saturating_mul(4).clamp(32, 96)
}

/// Resolve the default concurrent batch permit ceiling from `nano_budget::RuntimeResourceBudget`.
pub fn default_max_inflight_batches_for_host() -> usize {
    nano_budget::RuntimeResourceBudget::detect().ingest_max_inflight_batches()
}

/// Resolve the default aggregate in-flight HTTP/Vector request byte budget from
/// `nano_budget::RuntimeResourceBudget` (`64 MiB..2 GiB`).
pub fn default_max_inflight_bytes_for_host() -> usize {
    nano_budget::RuntimeResourceBudget::detect().ingest_max_inflight_bytes()
}

/// Resolve the default HTTP ingest idempotency deduplication key capacity from
/// `nano_budget::RuntimeResourceBudget` (`65_536..2_097_152`).
pub fn default_idempotency_max_keys_for_host() -> usize {
    nano_budget::RuntimeResourceBudget::detect().ingest_idempotency_max_keys()
}
/// Default maximum records parsed in a single HTTP ingest request (C4 DoS bound; env:
/// `NANO_INGEST_MAX_RECORDS_PER_REQUEST`).
pub const DEFAULT_MAX_RECORDS_PER_REQUEST: usize = 50_000;
/// Default maximum concurrent TCP connections accepted by the HTTP ingest listener (C4; env:
/// `NANO_INGEST_MAX_CONNECTIONS`).
pub const DEFAULT_MAX_HTTP_CONNECTIONS: usize = 2048;
/// Default HTTP ingest request read + processing timeout in seconds (C4; env:
/// `NANO_INGEST_REQUEST_TIMEOUT_SECS`).
pub const DEFAULT_HTTP_REQUEST_TIMEOUT_SECS: u64 = 30;
/// Subdirectory under `--out-dir` (`data_dir`) where control-plane state (`dynamic_tokens.json`,
/// `tier0_rules.json`) is persisted atomically across ingest restarts (A4.4).
pub const CONTROL_STATE_SUBDIR: &str = "control_state";
/// Persisted dynamic ingest token hash descriptors filename (written with mode `0600`).
pub const DYNAMIC_TOKENS_STATE_FILE: &str = "dynamic_tokens.json";
/// Persisted Tier-0 real-time detection rule specs filename.
pub const TIER0_RULES_STATE_FILE: &str = "tier0_rules.json";
/// Persisted dynamic baseline definitions & built-in relation toggles filename.
pub const BASELINE_DEFINITIONS_STATE_FILE: &str = "baseline_definitions.json";
/// Admin-scope token env var and header (Wave 6B, R3-a3-10).
pub const INTERNAL_ADMIN_TOKEN_ENV: &str = "NANO_INTERNAL_ADMIN_TOKEN";
pub const INTERNAL_ADMIN_TOKEN_HEADER: &str = "X-Nano-Internal-Admin-Token";
/// Persisted per-source device-clock zones (`PUT /internal/sources/timezones`, round 3 a6-16).
pub const SOURCE_TIMEZONES_STATE_FILE: &str = "source_timezones.json";
/// HTTP header marking replayed/backfilled batches (`X-Nano-Replay: true`), stamping
/// `unmapped._nano_replay = true` on every ingested OCSF record for safe downstream dedup.
pub const NANO_REPLAY_HEADER: &str = "x-nano-replay";
/// Standard HTTP header carrying a per-request idempotency key (`Idempotency-Key`, D3).
pub const NANO_IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// Alternate nano-scoped HTTP header carrying a per-request idempotency key (`X-Nano-Idempotency-Key`, D3).
pub const NANO_ALT_IDEMPOTENCY_KEY_HEADER: &str = "x-nano-idempotency-key";
/// Optional batch-level dedup prefix header for authenticated ingest shippers (`X-Nano-Batch-Dedup-Prefix`, D3).
pub const NANO_BATCH_DEDUP_PREFIX_HEADER: &str = "x-nano-batch-dedup-prefix";
/// Maximum byte length of a validated `Idempotency-Key` / per-record `idempotency_key` (printable ASCII).
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;
/// Maximum byte length of a validated `X-Nano-Batch-Dedup-Prefix` header (printable ASCII).
pub const MAX_BATCH_DEDUP_PREFIX_BYTES: usize = 128;
/// Default TTL for HTTP ingest idempotency keys (`15 minutes`; env `NANO_INGEST_IDEMPOTENCY_TTL_SECS`).
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 900;
/// Default max tracked keys in [`IdempotencyCache`] (`65_536`; env `NANO_INGEST_IDEMPOTENCY_MAX_KEYS`).
pub const DEFAULT_IDEMPOTENCY_MAX_KEYS: usize = 65_536;
/// Default per-tenant token bucket burst duration in seconds (env `NANO_INGEST_TENANT_BURST_SECS`, clamped `1..=60`).
pub const DEFAULT_TENANT_BURST_SECS: u64 = 5;
/// Maximum allowed per-tenant burst duration in seconds.
pub const MAX_TENANT_BURST_SECS: u64 = 60;
/// Bounded map size for per-tenant token buckets to prevent memory exhaustion on spoofed tenants.
const MAX_QUOTA_TRACKED_TENANTS: usize = 4_096;
/// Bounded cardinality cap for `tenant_id` labels on `nano_ingest_tenant_quota_rejected_total`.
const MAX_PROMETHEUS_QUOTA_TENANT_LABELS: usize = 256;
/// TLS handshake timeout on native HTTPS ingest connections (D9).
const DEFAULT_HTTP_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Pluggable downstream batch sink (e.g. OCSF-Seg v1 writer + Tier-0 rule matcher).
pub type IngestSink = Arc<dyn Fn(Vec<OcsfRecord>) + Send + Sync>;

/// Fallible downstream batch sink (e.g. WAL / storage write with backpressure).
/// Returning `Err(_)` causes the HTTP ingest endpoint to fail with HTTP `503 Service Unavailable`
/// instead of returning `200 OK` on write failure.
pub type FallibleIngestSink = Arc<dyn Fn(Vec<OcsfRecord>) -> anyhow::Result<()> + Send + Sync>;

/// Lock-free O(1) downstream memory/buffer backpressure probe checked BEFORE reading,
/// decompressing, or parsing HTTP ingest bodies (`rc.14`) so overloaded pods shed excess
/// external traffic with HTTP `429 Too Many Requests` + `Retry-After: 1` without burning CPU
/// on doomed batches (while preserving `+25%` control-plane headroom for callers presenting
/// a valid `X-Nano-Internal-Token`).
pub type SinkBackpressureProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// Optional callback appended to `GET /metrics` Prometheus text exposition output
/// (allows `main.rs` to append storage, WAL, and OTel metrics).
pub type MetricsProvider = Arc<dyn Fn() -> String + Send + Sync>;

fn default_reparse_newest_first() -> bool {
    true
}

fn default_reparse_gc_grace_secs() -> u64 {
    30
}

/// Request body for `POST /internal/storage/reparse` (`NEW-P0-9`, `W10-A2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReparseHttpRequest {
    /// Optional exact (case-sensitive) `tenant_id` filter for strict multi-tenant isolation.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Optional case-insensitive `source_type` filter (e.g. `"unknown"` or `"okta_auth"`).
    #[serde(default)]
    pub source_type: Option<String>,
    /// Optional OCSF `class_uid` filter (defaults to `Some(0)` when neither `class_uid` nor
    /// `source_type` is specified).
    #[serde(default)]
    pub class_uid: Option<u32>,
    /// Optional inclusive lower time bound (Unix epoch ms).
    #[serde(default)]
    pub since_ms: Option<i64>,
    /// Optional inclusive upper time bound (Unix epoch ms).
    #[serde(default)]
    pub until_ms: Option<i64>,
    /// Optional cap on reparsed rows (or matching rows scanned in `dry_run`) per invocation.
    #[serde(default)]
    pub max_rows: Option<u64>,
    /// Optional cap on matching segments processed per invocation (for slow-lane chunked pacing).
    #[serde(default)]
    pub max_segments: Option<usize>,
    /// Sort candidate matching segments newest-first before applying `max_segments`/`max_rows`
    /// (defaults to `true` on HTTP so recent onboarding data is reparsed first).
    #[serde(default = "default_reparse_newest_first")]
    pub newest_first: bool,
    /// When `true`, flush any buffered memtable rows to `.seg` files before running reparse.
    #[serde(default)]
    pub flush_first: bool,
    /// When `true`, evaluate parsers and report counts without writing `.seg` files or mutating manifest.
    #[serde(default)]
    pub dry_run: bool,
    /// Tombstone GC grace period in seconds for replaced `.seg` files (defaults to `30` when
    /// omitted so live readers stay safe; explicit `0` still triggers immediate unlink).
    #[serde(default = "default_reparse_gc_grace_secs")]
    pub gc_grace_secs: u64,
}

impl Default for ReparseHttpRequest {
    fn default() -> Self {
        Self {
            tenant_id: None,
            source_type: None,
            class_uid: None,
            since_ms: None,
            until_ms: None,
            max_rows: None,
            max_segments: None,
            newest_first: default_reparse_newest_first(),
            flush_first: false,
            dry_run: false,
            gc_grace_secs: default_reparse_gc_grace_secs(),
        }
    }
}

/// Pluggable live in-place storage reparse callback mounted at `POST /internal/storage/reparse`
/// behind `NANO_INTERNAL_CONTROL_TOKEN` (`NEW-P0-9`, `W10-A2`).
pub type ReparseHandler =
    Arc<dyn Fn(ReparseHttpRequest) -> anyhow::Result<serde_json::Value> + Send + Sync>;

/// Request body for `PUT /internal/storage/retention`: update active engine retention TTL in days.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicyUpdateRequest {
    pub retention_days: u32,
}

/// Request body for `POST /internal/storage/retention/run`: trigger immediate hot + cold TTL eviction.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RetentionRunHttpRequest {
    #[serde(default)]
    pub retention_days: Option<u32>,
}

/// Pluggable runtime retention policy update callback mounted at `PUT /internal/storage/retention`
/// behind `NANO_INTERNAL_CONTROL_TOKEN`.
pub type RetentionUpdateHandler =
    Arc<dyn Fn(u32) -> anyhow::Result<serde_json::Value> + Send + Sync>;

/// Pluggable immediate retention execution callback mounted at `POST /internal/storage/retention/run`
/// behind `NANO_INTERNAL_CONTROL_TOKEN`.
pub type RetentionRunHandler =
    Arc<dyn Fn(Option<u32>) -> anyhow::Result<serde_json::Value> + Send + Sync>;

/// Synchronous force-flush callback mounted for `POST /internal/wal/ingest-batch` so Durable
/// Object WAL flush requests only receive HTTP 200 OK AFTER newly ingested events are sealed,
/// uploaded + HEAD-verified in object storage (R2/S3/RustFS), and registered in the segment catalog.
pub type WalFlushNowHandler = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<crate::storage::MultiVmFlushReport, String>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

/// O(1) lock-free probe returning the flusher's current monotonic segment commit generation
/// (`MultiVmIngestFlusher::commit_generation`), captured before pushing new WAL batches so
/// `POST /internal/wal/ingest-batch` can verify segments already committed by a racing background
/// flusher without returning false `wal_flush_unverified` errors or duplicating events.
pub type WalCommitGenProbe = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Request envelope for `POST /internal/wal/ingest-batch` sent by the Cloudflare Durable Object
/// WAL flusher to commit buffered ingest batches into `nano-spool` + object storage + catalog.
#[derive(Debug, Clone, Deserialize)]
pub struct WalIngestBatchRequest {
    pub enclave_id: String,
    #[serde(default)]
    pub slug: Option<String>,
    pub batches: Vec<WalIngestBatchItem>,
}

/// One buffered ingest batch inside [`WalIngestBatchRequest`].
#[derive(Debug, Clone, Deserialize)]
pub struct WalIngestBatchItem {
    pub seq: u64,
    pub batch_id: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub content_encoding: Option<String>,
    #[serde(default)]
    pub source_type: Option<String>,
    #[serde(alias = "payload_b64")]
    pub payload_base64: String,
}

/// Verified durability commit acknowledgement returned by `POST /internal/wal/ingest-batch`
/// strictly AFTER object-store upload + segment catalog registration succeed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalIngestBatchResponse {
    pub committed: bool,
    pub segment_id: String,
    pub acked_seqs: Vec<u64>,
    pub r2_key: String,
    pub sha256: String,
    pub events_committed: usize,
    pub event_count: usize,
    pub bytes_written: u64,
    pub segments: Vec<crate::storage::FlushedSegmentReceipt>,
}

/// Request body for `POST /internal/storage/gdpr/erase` (R2 B1): one physical right-to-erasure
/// request for one tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdprEraseHttpRequest {
    pub tenant_id: String,
    #[serde(default)]
    pub subject_values: Vec<String>,
    /// Lowercase hex SHA-256 digests of subject identifiers, normalized as
    /// [`crate::storage::live_store::gdpr_subject_hash`] does. With `subject_lengths` they are
    /// also found inside text, so a caller can erase without ever sending the plaintext.
    #[serde(default)]
    pub subject_hashes: Vec<String>,
    /// Byte lengths of the normalized subjects behind `subject_hashes` (round 3 #7).
    #[serde(default)]
    pub subject_lengths: Vec<usize>,
    /// Caller's request id; a retry with the same id replaces its rule instead of adding one.
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub mode: crate::storage::live_store::GdprErasureMode,
}

/// Physical GDPR erasure callback mounted at `POST /internal/storage/gdpr/erase` behind
/// `NANO_INTERNAL_CONTROL_TOKEN`. Returns the purge report; `"complete": false` when any copy
/// of the subject could not be erased.
pub type GdprEraseHandler =
    Arc<dyn Fn(GdprEraseHttpRequest) -> anyhow::Result<serde_json::Value> + Send + Sync>;

/// Pluggable live enrichment reload callback mounted at `POST /internal/enrichment/reload`
/// behind `NANO_INTERNAL_CONTROL_TOKEN` (D30-7). Triggers an immediate object-store sync +
/// hot-swap into [`IngestEnricher`] and returns JSON status `{ reloaded, ipinfo_loaded, ioc_count, generation }`.
pub type EnrichmentReloadHandler = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

/// Storage write-path health check: `Some(reason)` when not healthy (R2 H-1).
pub type StorageHealthProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Point-in-time proactive headroom telemetry for a `nano/spool` node, surfaced on
/// `GET /health` (backward-compatible additive fields) and `GET /metrics`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SpoolHeadroomSnapshot {
    #[serde(default)]
    pub active_segments_total: u64,
    #[serde(default)]
    pub l0_segments: u64,
    #[serde(default)]
    pub l1_segments: u64,
    #[serde(default)]
    pub l2_segments: u64,
    #[serde(default)]
    pub tombstoned_segments: u64,
    #[serde(default)]
    pub compaction_pending_segments: u64,
    #[serde(default)]
    pub process_rss_bytes: Option<u64>,
    #[serde(default)]
    pub cgroup_memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_current_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_working_set_bytes: Option<u64>,
    #[serde(default)]
    pub scratch_used_bytes: Option<u64>,
    #[serde(default)]
    pub scratch_cap_bytes: Option<u64>,
    #[serde(default)]
    pub data_dir_disk_usage_fraction: Option<f64>,
    #[serde(default)]
    pub data_dir_total_bytes: Option<u64>,
    #[serde(default)]
    pub data_dir_used_bytes: Option<u64>,
}

/// Optional custom callback supplying [`SpoolHeadroomSnapshot`] for `GET /health` & `GET /metrics`.
pub type SpoolHeadroomProvider = Arc<dyn Fn() -> SpoolHeadroomSnapshot + Send + Sync>;

/// Alias for [`RegistryStats`] serialized by `GET /stats`.
pub type IngestStatsSnapshot = RegistryStats;

/// Hard safety cap on dynamically loaded ingest tokens accepted by `POST /internal/ingest/tokens`.
pub const MAX_DYNAMIC_INGEST_TOKENS: usize = 10_000;

/// Which ingest door a dynamic token opens (NAN-6137). A descriptor without the field (an older
/// API, or a token file persisted by an older node) is `Standard`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestMode {
    /// Parsed, run through pipelines and enriched. Refused on `POST /v1/direct-ocsf`.
    #[default]
    Standard,
    /// Also accepted on `POST /v1/direct-ocsf`.
    DirectOcsf,
}

/// What an authenticated token may do beyond standard ingest. Only the token decides this, never
/// a request header. The default is the least privileged policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct IngestTokenPolicy {
    mode: IngestMode,
    skip_enrichment: bool,
    skip_pipelines: bool,
}

impl IngestTokenPolicy {
    /// A `direct_ocsf` token skips both steps unless told otherwise; a `standard` token can
    /// never skip either.
    fn resolve(tok: &DynamicIngestToken) -> Result<Self, &'static str> {
        let direct = tok.ingest_mode == IngestMode::DirectOcsf;
        if !direct && (tok.skip_enrichment == Some(true) || tok.skip_pipelines == Some(true)) {
            return Err("skip_enrichment and skip_pipelines need ingest_mode \"direct_ocsf\"");
        }
        Ok(Self {
            mode: tok.ingest_mode,
            skip_enrichment: tok.skip_enrichment.unwrap_or(direct),
            skip_pipelines: tok.skip_pipelines.unwrap_or(direct),
        })
    }
}

/// Single dynamic ingest token descriptor pushed via `POST /internal/ingest/tokens` (NAN-6079, NAN-6089).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicIngestToken {
    pub id: String,
    /// Lowercase 64-character SHA-256 hex digest of the raw bearer/ingest token.
    pub token_hash: String,
    #[serde(default)]
    pub source_type: Option<String>,
    /// Authoritative tenant bound to this token. When `Some(t)`, ingest requests using this token
    /// are strictly confined to tenant `t` and mismatching `X-Tenant-Id` headers are rejected (403).
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub ingest_mode: IngestMode,
    /// `direct_ocsf` only. Unset = skip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_enrichment: Option<bool>,
    /// `direct_ocsf` only. Unset = skip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_pipelines: Option<bool>,
}

/// Request body for `POST /internal/ingest/tokens`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicIngestTokensRequest {
    pub tokens: Vec<DynamicIngestToken>,
}

/// Response body for `POST /internal/ingest/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicIngestTokensResponse {
    pub loaded: usize,
}

/// Request body for `POST /internal/ingest/pause`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestPauseRequest {
    pub paused: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `POST /internal/ingest/pause`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestPauseResponse {
    pub paused: bool,
    pub reason: Option<String>,
}

/// Response body for `GET /internal/ingest/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestControlStatusResponse {
    pub paused: bool,
    pub reason: Option<String>,
    pub dynamic_tokens_loaded: usize,
    pub syslog_udp: Option<String>,
    pub syslog_tcp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_native_addr: Option<String>,
}

/// Test-only legacy entry kept so white-box tests in sibling submodules (e.g. `direct_ocsf.rs`)
/// that push corrupted in-memory bindings directly into `tbl.active_tokens` continue to work
/// untouched while production auth uses the O(1) `active_by_digest` map (`NAN-6235`).
#[cfg(test)]
#[derive(Debug, Clone)]
struct ActiveDynamicToken {
    id: String,
    token_hash: String,
    source_type: Option<String>,
    tenant_id: Option<String>,
    policy: IngestTokenPolicy,
}

/// Pre-merged SHA-256 digest index entry for O(1) dynamic token lookup (`NAN-6235`).
/// Keeps raw 32-byte digest for constant-time verification on candidate match.
#[derive(Debug, Clone)]
struct IndexedDynamicToken {
    digest: [u8; 32],
    credential_id: Option<String>,
    source_type: Option<String>,
    tenant_id: Option<String>,
    policy: IngestTokenPolicy,
}

#[inline]
fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

/// Request-extension wrapper storing the caller verified by `require_ingest_auth_and_pressure`
/// so downstream handlers reuse it without running a second SHA-256 + lock lookup (`NAN-6235`).
/// `is_otlp` prevents an OTLP edge assertion from ever being accepted on a non-OTLP handler.
#[derive(Debug, Clone)]
struct VerifiedIngestCaller {
    caller: AuthenticatedIngestCaller,
    is_otlp: bool,
}

/// Authenticated principal classification for HTTP ingest requests (`NAN-6089`, Push P2-1, NAN-4907).
#[derive(Debug, Clone, PartialEq, Eq)]
enum IngestPrincipal {
    /// Authenticated via a static `NANO_INGEST_TOKEN` / `NANO_INGEST_TOKENS` secret.
    StaticKey,
    /// Authenticated via a dynamically loaded SHA-256 token descriptor.
    DynamicToken {
        credential_id: Option<String>,
        bound_tenant_id: Option<String>,
        bound_source_type: Option<String>,
        policy: IngestTokenPolicy,
    },
    /// Explicitly permitted unauthenticated local/test caller (`allow_unauthenticated_ingest`).
    Unauthenticated,
}

/// Result of authenticating an ingest HTTP caller against static and dynamic tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthenticatedIngestCaller {
    principal: IngestPrincipal,
}

impl AuthenticatedIngestCaller {
    /// True when the caller authenticated via an explicit static or dynamic ingest token
    /// (excluding unauthenticated local/test mode).
    #[inline]
    fn has_valid_ingest_token(&self) -> bool {
        matches!(
            self.principal,
            IngestPrincipal::StaticKey | IngestPrincipal::DynamicToken { .. }
        )
    }

    /// Credential identifier for dynamic token usage accounting (`GET /metrics`).
    #[inline]
    fn credential_id(&self) -> Option<&str> {
        match &self.principal {
            IngestPrincipal::DynamicToken {
                credential_id: Some(id),
                ..
            } => Some(id.as_str()),
            _ => None,
        }
    }

    /// Authoritative `source_type` / `metadata.log_source` bound to a per-source dynamic ingest
    /// token (`NAN-4907`). When `Some(src)`, every event sent with this token lands under `src`
    /// regardless of any sender-declared `X-Source-Type` header, `?sourcetype=`, or envelope field.
    #[inline]
    fn bound_source_type(&self) -> Option<&str> {
        match &self.principal {
            IngestPrincipal::DynamicToken {
                bound_source_type: Some(s),
                ..
            } => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct DynamicTokenTable {
    tokens: Vec<DynamicIngestToken>,
    /// Total count of active (`enabled == true`) tokens loaded (matches legacy `active_tokens.len()`).
    active_count: usize,
    /// O(1) lookup table keyed by raw 32-byte SHA-256 digest (`NAN-6235`).
    active_by_digest: HashMap<[u8; 32], IndexedDynamicToken>,
    /// Test-only direct-injection compatibility bucket (`direct_ocsf.rs` white-box tests).
    #[cfg(test)]
    active_tokens: Vec<ActiveDynamicToken>,
    usage_counters: std::collections::BTreeMap<String, Arc<AtomicU64>>,
    /// Unflushed per-credential request deltas and latest accepted timestamp (epoch ms)
    /// flushed periodically to PostgreSQL `ingest_tokens` by Multi-VM HPA pods.
    usage_deltas: std::collections::BTreeMap<
        String,
        (Arc<AtomicU64>, Arc<std::sync::atomic::AtomicI64>),
    >,
}

/// In-memory dynamically reloaded ingest token store (`Arc<RwLock<...>>`) storing validated
/// SHA-256 hex token digests for constant-time ingest authentication (NAN-6079, NAN-6089).
#[derive(Debug, Default)]
pub struct DynamicIngestTokenStore {
    inner: RwLock<DynamicTokenTable>,
}

impl DynamicIngestTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace all dynamically loaded tokens atomically after validating every 64-hex SHA-256
    /// `token_hash`. Returns the number of active (`enabled == true`) tokens loaded.
    pub fn replace_tokens(&self, incoming: Vec<DynamicIngestToken>) -> Result<usize, String> {
        if incoming.len() > MAX_DYNAMIC_INGEST_TOKENS {
            return Err(format!(
                "too many dynamic ingest tokens ({}); max is {MAX_DYNAMIC_INGEST_TOKENS}",
                incoming.len()
            ));
        }
        let mut validated = Vec::with_capacity(incoming.len());
        let mut active_ids_vec: Vec<String> = Vec::new();
        let mut loaded = 0usize;
        let mut active_by_digest: HashMap<[u8; 32], IndexedDynamicToken> = HashMap::new();
        let mut seen_active: HashMap<String, (Option<String>, Option<String>, IngestTokenPolicy)> =
            HashMap::new();
        for (idx, mut tok) in incoming.into_iter().enumerate() {
            let trimmed_hash = tok.token_hash.trim();
            if trimmed_hash.len() != 64 || !trimmed_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "tokens[{idx}] (id={:?}) has invalid token_hash: expected 64-char hex sha256",
                    tok.id
                ));
            }
            let normalized_hash = trimmed_hash.to_ascii_lowercase();
            tok.token_hash = normalized_hash.clone();
            // P0-34: `None` is the ONLY unbound token state. Any explicit `Some(raw)`
            // (including empty or whitespace-only strings) MUST pass strict validation
            // without commas, control characters, >100 bytes, or reserved sentinels!
            tok.source_type = match tok.source_type.as_deref() {
                None => None,
                Some(raw) => {
                    let Some(canon) =
                        crate::storage::behavior_sequence_signals::canonicalize_strict_source_name(
                            raw,
                        )
                        .filter(|s| {
                            !crate::storage::behavior_sequence_signals::ocsf_outcome::is_reserved_source_name(s)
                        })
                    else {
                        return Err(format!(
                            "tokens[{idx}] (id={:?}) has invalid source_type binding: must be non-empty, <= 100 UTF-8 bytes without commas, control characters, or reserved sentinels",
                            tok.id
                        ));
                    };
                    Some(canon)
                }
            };
            tok.tenant_id = tok
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let policy = IngestTokenPolicy::resolve(&tok)
                .map_err(|e| format!("tokens[{idx}] (id={:?}): {e}", tok.id))?;
            if tok.enabled {
                let binding = (tok.tenant_id.clone(), tok.source_type.clone(), policy);
                if let Some(prev) = seen_active.get(&normalized_hash) {
                    if prev != &binding {
                        return Err(format!(
                            "tokens[{idx}] (id={:?}) duplicates an active token_hash with a conflicting tenant_id, source_type or ingest policy",
                            tok.id
                        ));
                    }
                } else {
                    seen_active.insert(normalized_hash.clone(), binding);
                }
                let clean_id = tok.id.trim().to_string();
                let digest = decode_sha256_hex(&normalized_hash)
                    .expect("validated 64-char hex sha256 must decode");
                active_by_digest
                    .entry(digest)
                    .and_modify(|existing| {
                        if existing.credential_id.is_none() && !clean_id.is_empty() {
                            existing.credential_id = Some(clean_id.clone());
                        }
                    })
                    .or_insert_with(|| IndexedDynamicToken {
                        digest,
                        credential_id: (!clean_id.is_empty()).then(|| clean_id.clone()),
                        source_type: tok.source_type.clone(),
                        tenant_id: tok.tenant_id.clone(),
                        policy,
                    });
                loaded += 1;
                if !clean_id.is_empty() {
                    active_ids_vec.push(clean_id);
                }
            }
            validated.push(tok);
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for id in &active_ids_vec {
            guard
                .usage_counters
                .entry(id.clone())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)));
            guard.usage_deltas.entry(id.clone()).or_insert_with(|| {
                (
                    Arc::new(AtomicU64::new(0)),
                    Arc::new(std::sync::atomic::AtomicI64::new(0)),
                )
            });
        }
        let active_ids: std::collections::HashSet<&str> =
            active_ids_vec.iter().map(String::as_str).collect();
        if guard.usage_counters.len() > MAX_DYNAMIC_INGEST_TOKENS * 2 {
            guard.usage_counters.retain(|id, count| {
                active_ids.contains(id.as_str()) || count.load(Ordering::Relaxed) > 0
            });
        }
        if guard.usage_deltas.len() > MAX_DYNAMIC_INGEST_TOKENS * 2 {
            guard.usage_deltas.retain(|id, (delta, _)| {
                active_ids.contains(id.as_str()) || delta.load(Ordering::Relaxed) > 0
            });
        }
        guard.tokens = validated;
        guard.active_count = loaded;
        guard.active_by_digest = active_by_digest;
        #[cfg(test)]
        guard.active_tokens.clear();
        Ok(loaded)
    }

    /// Increment the accepted-request counter and unflushed PG delta for a dynamic credential ID.
    pub fn record_credential_request(&self, credential_id: &str) {
        let trimmed = credential_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let (Some(counter), Some((delta, last_ms))) = (
                guard.usage_counters.get(trimmed),
                guard.usage_deltas.get(trimmed),
            ) {
                counter.fetch_add(1, Ordering::Relaxed);
                // Publish `last_ms` with Release BEFORE incrementing `delta` with Release so
                // `take_usage_deltas` (AcqRel swap + Acquire load) never observes `last_ms == 0`
                // on a token's very first request.
                last_ms.fetch_max(now_ms, Ordering::Release);
                delta.fetch_add(1, Ordering::Release);
                return;
            }
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.usage_counters.len() < MAX_DYNAMIC_INGEST_TOKENS * 4 {
            guard
                .usage_counters
                .entry(trimmed.to_string())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .fetch_add(1, Ordering::Relaxed);
            let (delta, last_ms) = guard
                .usage_deltas
                .entry(trimmed.to_string())
                .or_insert_with(|| {
                    (
                        Arc::new(AtomicU64::new(0)),
                        Arc::new(std::sync::atomic::AtomicI64::new(0)),
                    )
                });
            last_ms.fetch_max(now_ms, Ordering::Release);
            delta.fetch_add(1, Ordering::Release);
        }
    }

    /// Atomically drain all non-zero unflushed per-credential request deltas `(id, delta, last_used_ms)`
    /// for periodic PostgreSQL persistence by Multi-VM HPA ingest pods.
    pub fn take_usage_deltas(&self) -> Vec<(String, u64, i64)> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (id, (delta, last_ms)) in &guard.usage_deltas {
            let count = delta.swap(0, Ordering::AcqRel);
            if count > 0 {
                let ts = last_ms.load(Ordering::Acquire);
                out.push((id.clone(), count, ts));
            }
        }
        out
    }

    /// Restore unflushed usage deltas back into the in-memory store after a transient PG flush
    /// error so zero accepted requests are lost across retries.
    pub fn restore_usage_deltas(&self, deltas: &[(String, u64, i64)]) {
        if deltas.is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for (id, count, ts_ms) in deltas {
            if *count == 0 || id.trim().is_empty() {
                continue;
            }
            if guard.usage_deltas.len() >= MAX_DYNAMIC_INGEST_TOKENS * 4
                && !guard.usage_deltas.contains_key(id)
            {
                continue;
            }
            let (delta, last_ms) = guard.usage_deltas.entry(id.clone()).or_insert_with(|| {
                (
                    Arc::new(AtomicU64::new(0)),
                    Arc::new(std::sync::atomic::AtomicI64::new(0)),
                )
            });
            delta.fetch_add(*count, Ordering::Relaxed);
            last_ms.fetch_max(*ts_ms, Ordering::Relaxed);
        }
    }

    /// Render per-credential request counts in Prometheus exposition format compatible with
    /// `nanosiem_core::ingest_tokens::parse_credential_request_counts`.
    pub fn render_prometheus_usage(&self, out: &mut String) {
        let snapshot: Vec<(String, u64)> = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            guard
                .usage_counters
                .iter()
                .filter_map(|(id, count)| {
                    let v = count.load(Ordering::Relaxed);
                    (v > 0).then(|| (id.clone(), v))
                })
                .collect()
        };
        if snapshot.is_empty() {
            return;
        }
        let _ = writeln!(
            out,
            "# HELP nanosiem_vector_hashed_token_requests_total Total HTTP ingest requests authenticated by each dynamic ingest token.\n\
             # TYPE nanosiem_vector_hashed_token_requests_total counter"
        );
        for (id, count) in snapshot {
            let _ = writeln!(
                out,
                "nanosiem_vector_hashed_token_requests_total{{credential_id=\"{}\"}} {}",
                prom_label(&id),
                count
            );
        }
    }

    /// Count of active (`enabled == true`) dynamically loaded tokens.
    pub fn active_count(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        #[cfg(test)]
        {
            guard.active_count + guard.active_tokens.len()
        }
        #[cfg(not(test))]
        {
            guard.active_count
        }
    }

    /// Snapshot of all currently loaded token descriptors (for diagnostics/tests).
    pub fn list_tokens(&self) -> Vec<DynamicIngestToken> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tokens
            .clone()
    }

    /// Authenticate HTTP ingest auth headers in constant time against static tokens AND active
    /// dynamic SHA-256 hashes, returning the matched dynamic token's authoritative `tenant_id`
    /// when bound.
    fn authenticate_headers(
        &self,
        headers: &HeaderMap,
        static_tokens: &[String],
        allow_unauthenticated: bool,
    ) -> Option<AuthenticatedIngestCaller> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let has_static = static_tokens.iter().any(|t| !t.trim().is_empty());
        #[cfg(test)]
        let has_dynamic = !guard.active_by_digest.is_empty() || !guard.active_tokens.is_empty();
        #[cfg(not(test))]
        let has_dynamic = !guard.active_by_digest.is_empty();
        if !has_static && !has_dynamic {
            return allow_unauthenticated.then_some(AuthenticatedIngestCaller {
                principal: IngestPrincipal::Unauthenticated,
            });
        }
        let presented = extract_ingest_token(headers)?;

        let mut static_matched = 0u8;
        for expected in static_tokens {
            let exp = expected.trim();
            if !exp.is_empty() && constant_time_eq(presented.as_bytes(), exp.as_bytes()) {
                static_matched |= 1;
            }
        }

        let mut dynamic_matched = 0u8;
        let mut credential_id: Option<String> = None;
        let mut bound_tenant_id: Option<String> = None;
        let mut bound_source_type: Option<String> = None;
        // Entries sharing a hash carry the same policy (`replace_tokens`).
        let mut policy = IngestTokenPolicy::default();
        if has_dynamic {
            let presented_digest = crate::storage::sha256(presented.as_bytes());
            if let Some(tok) = guard.active_by_digest.get(&presented_digest) {
                if constant_time_eq(&presented_digest, &tok.digest) {
                    dynamic_matched = 1;
                    policy = tok.policy;
                    credential_id = tok.credential_id.clone();
                    bound_tenant_id = tok.tenant_id.clone();
                    bound_source_type = tok.source_type.clone();
                }
            }
            #[cfg(test)]
            if dynamic_matched == 0 && !guard.active_tokens.is_empty() {
                let presented_hash = crate::storage::hex_encode(&presented_digest);
                for tok in &guard.active_tokens {
                    if constant_time_eq(presented_hash.as_bytes(), tok.token_hash.as_bytes()) {
                        dynamic_matched |= 1;
                        policy = tok.policy;
                        if credential_id.is_none() && !tok.id.is_empty() {
                            credential_id = Some(tok.id.clone());
                        }
                        if bound_tenant_id.is_none() {
                            bound_tenant_id = tok.tenant_id.clone();
                        }
                        if bound_source_type.is_none() {
                            bound_source_type = tok.source_type.clone();
                        }
                    }
                }
            }
        }

        if dynamic_matched == 1
            && (bound_tenant_id.is_some() || bound_source_type.is_some() || static_matched == 0)
        {
            Some(AuthenticatedIngestCaller {
                principal: IngestPrincipal::DynamicToken {
                    credential_id,
                    bound_tenant_id,
                    bound_source_type,
                    policy,
                },
            })
        } else if static_matched == 1 {
            Some(AuthenticatedIngestCaller {
                principal: IngestPrincipal::StaticKey,
            })
        } else {
            None
        }
    }

    /// Verify HTTP ingest auth headers against static tokens OR active dynamic SHA-256 hashes.
    pub fn verify_headers(
        &self,
        headers: &HeaderMap,
        static_tokens: &[String],
        allow_unauthenticated: bool,
    ) -> bool {
        self.authenticate_headers(headers, static_tokens, allow_unauthenticated)
            .is_some()
    }
}

/// Atomic ingestion pause & startup-hydration admission gate shared across HTTP ingest routes
/// and native Syslog UDP/TCP/TLS listeners (NAN-6079, P1-27).
#[derive(Debug)]
pub struct IngestPauseGate {
    paused: AtomicBool,
    reason: RwLock<Option<String>>,
    /// Explicit startup admission gate: `true` in standalone/single-node mode (`new()` /
    /// `Default`), `false` via [`Self::new_awaiting_startup_hydration`] when PostgreSQL
    /// control-plane sync is active so starting multi-VM pods cannot accept direct per-ordinal
    /// writes before the initial control-plane snapshot (including persisted ingestion pause) is
    /// installed.
    startup_hydrated: AtomicBool,
}

impl Default for IngestPauseGate {
    fn default() -> Self {
        Self::new()
    }
}

impl IngestPauseGate {
    pub fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            reason: RwLock::new(None),
            startup_hydrated: AtomicBool::new(true),
        }
    }

    /// Construct a gate whose startup admission barrier starts CLOSED (`startup_hydrated = false`)
    /// until [`Self::mark_startup_hydrated`] is called after the first complete control-plane
    /// snapshot (including persisted `system_settings.ingestion_paused`) is installed.
    pub fn new_awaiting_startup_hydration() -> Self {
        Self {
            paused: AtomicBool::new(false),
            reason: RwLock::new(None),
            startup_hydrated: AtomicBool::new(false),
        }
    }

    /// Lock-free fast-path pause check (reflects operator pause state only).
    #[inline]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// Lock-free startup hydration gate check (`true` once initial control-plane snapshot is
    /// installed, or unconditionally in standalone/single-node mode).
    #[inline]
    pub fn is_startup_hydrated(&self) -> bool {
        self.startup_hydrated.load(Ordering::Acquire)
    }

    /// Open the startup admission gate after installing the initial control-plane snapshot.
    #[inline]
    pub fn mark_startup_hydrated(&self) {
        self.startup_hydrated.store(true, Ordering::Release);
    }

    /// Atomically update pause state and optional reason.
    pub fn set_paused(&self, paused: bool, reason: Option<String>) -> (bool, Option<String>) {
        let cleaned = reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if paused {
            {
                let mut g = self.reason.write().unwrap_or_else(|e| e.into_inner());
                *g = cleaned.clone();
            }
            self.paused.store(true, Ordering::Release);
        } else {
            self.paused.store(false, Ordering::Release);
            let mut g = self.reason.write().unwrap_or_else(|e| e.into_inner());
            *g = cleaned.clone();
        }
        (paused, cleaned)
    }

    /// Read current `(paused, reason)` snapshot.
    pub fn status(&self) -> (bool, Option<String>) {
        let paused = self.paused.load(Ordering::Acquire);
        let reason = self
            .reason
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        (paused, reason)
    }
}

/// Canonical control-state persistence directory under a node's data dir (`<data_dir>/control_state`; A4.4).
pub fn control_state_dir_for_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(CONTROL_STATE_SUBDIR)
}

static CONTROL_STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically write `bytes` to `path` via a unique sibling temp file + `fsync` + `rename`.
/// When `mode_0600` is true on Unix, the temp file is created directly with `0600` permissions
/// before writing any data (zero window of world-readable permissions).
fn write_control_state_atomic(path: &Path, bytes: &[u8], mode_0600: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "control state path has no parent directory",
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let seq = CONTROL_STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if mode_0600 { 0o600 } else { 0o644 });
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Atomically persist normalized dynamic ingest token descriptors (SHA-256 hashes only, mode
/// `0600`) to `<control_state_dir>/dynamic_tokens.json` (A4.4).
pub fn persist_dynamic_tokens_atomic(
    control_state_dir: &Path,
    tokens: &[DynamicIngestToken],
) -> anyhow::Result<PathBuf> {
    let path = control_state_dir.join(DYNAMIC_TOKENS_STATE_FILE);
    let payload = DynamicIngestTokensRequest {
        tokens: tokens.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;
    write_control_state_atomic(&path, &bytes, true)?;
    Ok(path)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PersistedDynamicTokens {
    Wrapped(DynamicIngestTokensRequest),
    Bare(Vec<DynamicIngestToken>),
}

/// Reload persisted dynamic ingest token hashes from `<control_state_dir>/dynamic_tokens.json`
/// into `store` on startup before binding listeners so restarts never cause `401` outages (A4.4).
pub fn load_persisted_dynamic_tokens(
    control_state_dir: &Path,
    store: &DynamicIngestTokenStore,
) -> anyhow::Result<usize> {
    let path = control_state_dir.join(DYNAMIC_TOKENS_STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let parsed: PersistedDynamicTokens = serde_json::from_slice(&raw)?;
    let tokens = match parsed {
        PersistedDynamicTokens::Wrapped(req) => req.tokens,
        PersistedDynamicTokens::Bare(list) => list,
    };
    store
        .replace_tokens(tokens)
        .map_err(|e| anyhow::anyhow!("invalid persisted dynamic tokens in {}: {e}", path.display()))
}

/// Atomically persist Tier-0 real-time detection rule specs to `<control_state_dir>/tier0_rules.json` (A4.4).
pub fn persist_tier0_rules_atomic(
    control_state_dir: &Path,
    rules: &[Tier0RuleSpec],
) -> anyhow::Result<PathBuf> {
    let path = control_state_dir.join(TIER0_RULES_STATE_FILE);
    let payload = Tier0RuleSyncRequest {
        rules: rules.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;
    write_control_state_atomic(&path, &bytes, false)?;
    Ok(path)
}

/// Reload persisted Tier-0 real-time detection rules from `<control_state_dir>/tier0_rules.json`
/// into `engine` on startup before binding listeners so restarts never open a blind window (A4.4).
pub fn load_persisted_tier0_rules(
    control_state_dir: &Path,
    engine: &Tier0DetectionEngine,
) -> anyhow::Result<Option<RuleLoadReport>> {
    let path = control_state_dir.join(TIER0_RULES_STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parsed: Tier0RulesPayload = serde_json::from_slice(&raw)?;
    let report = engine.hot_swap_rules(parsed.into_rules())?;
    Ok(Some(report))
}

/// Atomically persist dynamic baseline definitions & built-in toggles to
/// `<control_state_dir>/baseline_definitions.json` so restarts never lose custom definitions.
pub fn persist_baseline_definitions_atomic(
    control_state_dir: &Path,
    payload: &crate::storage::behavior_definitions::SpoolBaselineDefinitionsPayload,
) -> anyhow::Result<PathBuf> {
    let path = control_state_dir.join(BASELINE_DEFINITIONS_STATE_FILE);
    let bytes = serde_json::to_vec_pretty(payload)?;
    if std::fs::read(&path).is_ok_and(|cur| cur == bytes) {
        return Ok(path);
    }
    write_control_state_atomic(&path, &bytes, false)?;
    Ok(path)
}

/// Reload persisted dynamic baseline definitions from
/// `<control_state_dir>/baseline_definitions.json` into `ledger` on startup before binding
/// listeners. Returns `Ok(None)` when no persisted file exists.
pub fn load_persisted_baseline_definitions(
    control_state_dir: &Path,
    ledger: &crate::storage::behavior_ledger::BehaviorLedgerHandle,
) -> anyhow::Result<Option<crate::storage::behavior_definitions::BaselineDefinitionsSyncResponse>> {
    let path = control_state_dir.join(BASELINE_DEFINITIONS_STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parsed: serde_json::Value = serde_json::from_slice(&raw)?;
    let (compiled, report) =
        crate::storage::behavior_definitions::CompiledBaselineDefinitions::compile_lenient_from_json_value(
            parsed,
        )
        .map_err(|err| {
            anyhow::anyhow!(
                "invalid persisted baseline definitions in {}: {err}",
                path.display()
            )
        })?;
    let report = ledger.replace_baseline_definitions_compiled(compiled, report);
    Ok(Some(report))
}

/// Atomically persist the pushed source-type -> zone map to
/// `<control_state_dir>/source_timezones.json` (round 3 a6-16), so a restart applies the zones
/// before the API's next push instead of reading device-local times as UTC until then.
pub fn persist_source_timezones_atomic(
    control_state_dir: &Path,
    specs: &HashMap<String, String>,
) -> anyhow::Result<PathBuf> {
    let path = control_state_dir.join(SOURCE_TIMEZONES_STATE_FILE);
    let sorted: std::collections::BTreeMap<&String, &String> = specs.iter().collect();
    let bytes = serde_json::to_vec_pretty(&serde_json::json!({ "version": 1, "timezones": sorted }))?;
    // The API pushes every 30 s; rewrite (and fsync) only when the map changed.
    if std::fs::read(&path).is_ok_and(|cur| cur == bytes) {
        return Ok(path);
    }
    write_control_state_atomic(&path, &bytes, false)?;
    Ok(path)
}

/// Reload `<control_state_dir>/source_timezones.json` into `registry` (round 3 a6-16).
/// `Ok(0)` when there is no file. A file with an unrecognized zone is refused whole (the same
/// all-or-nothing rule as the PUT).
pub fn load_persisted_source_timezones(
    control_state_dir: &Path,
    registry: &ParserRegistry,
) -> anyhow::Result<usize> {
    let path = control_state_dir.join(SOURCE_TIMEZONES_STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    #[derive(Deserialize)]
    struct Persisted {
        #[serde(default)]
        timezones: HashMap<String, String>,
    }
    let parsed: Persisted = serde_json::from_slice(&raw)?;
    registry.set_source_timezones(&parsed.timezones).map_err(|bad| {
        anyhow::anyhow!("unrecognized zone(s) in {}: {bad:?}", path.display())
    })
}

/// Configuration for the Auto-OCSF HTTP front door's bounded backpressure, enrichment & live forge.
#[derive(Clone)]
pub struct IngestServerConfig {
    pub shard_id: u16,
    /// Maximum concurrent in-flight parse batches before returning HTTP 429 Too Many Requests.
    pub max_inflight_batches: usize,
    /// Maximum concurrent in-flight HTTP payload bytes before returning HTTP 429.
    pub max_inflight_bytes: usize,
    /// Maximum single HTTP request body size in bytes on ingest endpoints.
    pub max_body_bytes: usize,
    /// Maximum number of parsed records allowed in a single HTTP ingest request (C4; default
    /// `50_000`; env: `NANO_INGEST_MAX_RECORDS_PER_REQUEST`).
    pub max_records_per_request: usize,
    /// Maximum concurrent TCP connections accepted by the HTTP server (C4; default `2048`;
    /// env: `NANO_INGEST_MAX_CONNECTIONS`).
    pub max_connections: usize,
    /// Per-request read + processing timeout on HTTP ingest endpoints (C4; default `30s`;
    /// env: `NANO_INGEST_REQUEST_TIMEOUT_SECS`).
    pub request_timeout: Duration,
    /// Maximum single HTTP request body size in bytes on `/internal/*` control routes (default 2 MiB; P0-2).
    pub max_internal_body_bytes: usize,
    /// Maximum concurrent forge synthesis/repair/promote jobs (default 2; P0-2).
    pub max_concurrent_forge_jobs: usize,
    /// Optional Day-1 ingest enricher (IPinfo Lite + `BinaryFuse8` IOC matcher).
    pub enricher: Option<Arc<IngestEnricher>>,
    /// Tenant entitlement grant enforced at ingest only (`NAN-4168`).
    pub enrichment_grant: EnrichmentGrant,
    /// Optional immediate enrichment feed reload callback mounted at `POST /internal/enrichment/reload` (D30-7).
    pub enrichment_reload_handler: Option<EnrichmentReloadHandler>,
    /// Optional CrowdStrike FDR lookup (`aidmaster` / `managedassets` / `userinfo`) ingestion
    /// callback mounted at `POST /internal/entity-directory/fdr-lookups`.
    pub fdr_lookups_handler: Option<FdrLookupsIngestHandler>,
    /// Optional Continuous Behavior Ledger handle mounted at `/internal/baseline/{entity,routes,learn-only}`.
    pub behavior_ledger: Option<Arc<crate::storage::behavior_ledger::BehaviorLedgerHandle>>,
    /// Optional directory for persisting & reloading auto-forged `*/parser.yaml` files across
    /// restarts (defaults to `NANO_OCSF_AUTO_PARSERS_DIR` or `<NANO_OCSF_DATA_DIR>/auto_parsers`).
    pub auto_parsers_dir: Option<PathBuf>,
    /// Optional directory for atomically persisting & reloading `dynamic_tokens.json` and
    /// `tier0_rules.json` across ingest restarts (A4.4; defaults to `NANO_OCSF_CONTROL_STATE_DIR`
    /// or `<NANO_OCSF_DATA_DIR>/control_state`).
    pub control_state_dir: Option<PathBuf>,
    /// Optional custom [`ForgeAutoSynthesizer`] instance (defaults to `AutoBackend::from_env()`).
    pub forge: Option<Arc<ForgeAutoSynthesizer>>,
    /// Optional native OpenTelemetry storage engine (`<data_dir>/otel/{spans,metrics}`).
    /// When `None`, auto-opens `<NANO_OCSF_DATA_DIR>/otel` if `NANO_OCSF_DATA_DIR` is set.
    pub otel_store: Option<Arc<OtelStore>>,
    /// Accepted ingest auth tokens checked via `X-Nano-Ingest-Token` or
    /// `Authorization: Bearer|Splunk <token>`. Fails closed (HTTP 401) when empty unless
    /// `allow_unauthenticated_ingest` is explicitly `true` (P0-2).
    pub ingest_tokens: Vec<String>,
    /// Explicit opt-out permitting unauthenticated ingest when `ingest_tokens` is empty
    /// (env: `NANO_ALLOW_UNAUTHENTICATED_INGEST=true`; default `false`).
    pub allow_unauthenticated_ingest: bool,
    /// Shared secret required in `X-Nano-Internal-Token` on all `/internal/*` control routes
    /// (env: `NANO_INTERNAL_CONTROL_TOKEN`). Fails closed (HTTP 401) when unset unless
    /// `allow_unauthenticated_internal` is explicitly `true` (P0-2).
    pub internal_control_token: Option<String>,
    /// Optional dedicated narrow-scope secret accepted ONLY on
    /// `POST /internal/entity-directory/fdr-lookups` (env: `NANO_FDR_LOOKUPS_TOKEN`; P1-12).
    /// When set, Vector / connector pods only need this narrow token instead of the full
    /// `NANO_INTERNAL_CONTROL_TOKEN`. Falls back to `internal_control_token` for compatibility.
    pub fdr_lookups_token: Option<String>,
    /// Admin-scope secret for destructive control routes, presented in
    /// `X-Nano-Internal-Admin-Token` (env: `NANO_INTERNAL_ADMIN_TOKEN`). Wave 6B (R3-a3-10):
    /// `POST /internal/storage/gdpr/erase` takes only this token, not the control token every
    /// internal pod holds; unset, the route refuses (fail closed).
    pub internal_admin_token: Option<String>,
    /// Explicit opt-out permitting unauthenticated `/internal/*` requests when
    /// `internal_control_token` is unset (env: `NANO_ALLOW_UNAUTHENTICATED_INTERNAL=true`; default `false`).
    pub allow_unauthenticated_internal: bool,
    /// Explicit opt-in permitting static `NANO_INGEST_TOKEN` callers to supply `X-Tenant-Id`
    /// without internal-control auth (env: `NANO_ALLOW_STATIC_KEY_TENANT_HEADER=true`; default `false`; P2-1).
    pub allow_static_key_tenant_header: bool,
    /// Optional shared disk-pressure monitor enforced on ingest & `/otlp/v1/*` routes (P0-8).
    pub disk_pressure: Option<Arc<DiskPressureStatus>>,
    /// Optional lock-free `ArcSwap` Tier-0 real-time detection engine (`NAN-6027`).
    /// When `None`, a fresh empty engine is created and exposed via `/internal/detections/tier0/*`.
    pub tier0_engine: Option<Arc<Tier0DetectionEngine>>,
    /// Optional bounded in-memory ring buffer for Tier-0 real-time signals (`NAN-6027`).
    /// When `None`, a default 16,384-slot ring buffer is created.
    pub tier0_ring: Option<Arc<Tier0SignalRingBuffer>>,
    /// Optional per-`(tenant, rule)` Tier-0 signal flood circuit breaker (`NAN-6091`).
    /// When `None`, initialized from env (`NANO_TIER0_MAX_SIGNALS_PER_RULE_PER_MIN`, `NANO_TIER0_MAX_TRACKED_RULES`).
    pub tier0_breaker: Option<Arc<Tier0RuleFloodBreaker>>,
    /// Optional custom Prometheus metrics callback appended to `GET /metrics` output.
    pub metrics_provider: Option<MetricsProvider>,
    /// Optional storage health check for `/readyz` and `/health` (R2 H-1 / A8.1). Returns
    /// `Some(reason)` while the write path is failing (flusher unhealthy, WAL unwritable).
    pub storage_health_provider: Option<StorageHealthProvider>,
    /// Optional fatal liveness check for `/livez` (Fable P1 #3). Returns `Some(reason)` ONLY when
    /// the process is wedged in a state that requires a clean restart (e.g. failed flushes dropped
    /// from the in-memory retry queue whose committed WAL batches can only become queryable via
    /// boot WAL recovery), while keeping `/livez = 200` during ordinary retryable flush failures.
    pub liveness_health_provider: Option<StorageHealthProvider>,
    /// Optional fallible downstream sink returning `Err(_)` on WAL write/backpressure failure,
    /// causing ingest endpoints to return HTTP `503 Service Unavailable` instead of `200 OK`.
    pub fallible_sink: Option<FallibleIngestSink>,
    /// Optional O(1) lock-free probe returning `true` when the downstream flusher buffer is
    /// already at capacity (e.g. `MultiVmIngestFlusher::is_memory_backpressured`), allowing
    /// middleware to fail-fast with HTTP `429` + `Retry-After: 1` before reading/parsing bodies.
    pub sink_backpressure_probe: Option<SinkBackpressureProbe>,
    /// Optional live in-place storage reparse handler mounted at `POST /internal/storage/reparse`
    /// behind `NANO_INTERNAL_CONTROL_TOKEN` (`NEW-P0-9`, `W10-A2`).
    pub reparse_handler: Option<ReparseHandler>,
    /// Optional physical GDPR erasure handler mounted at `POST /internal/storage/gdpr/erase`
    /// behind `NANO_INTERNAL_CONTROL_TOKEN` (R2 B1).
    pub gdpr_erase_handler: Option<GdprEraseHandler>,
    /// Optional live retention policy update handler mounted at `PUT /internal/storage/retention`
    /// behind `NANO_INTERNAL_CONTROL_TOKEN`.
    pub retention_update_handler: Option<RetentionUpdateHandler>,
    /// Optional immediate retention run handler mounted at `POST /internal/storage/retention/run`
    /// behind `NANO_INTERNAL_CONTROL_TOKEN`.
    pub retention_run_handler: Option<RetentionRunHandler>,
    /// Optional synchronous force-flush callback mounted at `POST /internal/wal/ingest-batch`
    /// (wired in Multi-VM `NodeRole::Ingest` to `MultiVmIngestFlusher::flush_ready(true)`).
    /// Fails closed with HTTP 503 when unset so DO-WAL batches are never acknowledged without
    /// verified durable object-store + catalog commit.
    pub wal_flush_handler: Option<WalFlushNowHandler>,
    /// Optional O(1) commit generation probe paired with `wal_flush_handler` (wired in Multi-VM
    /// `NodeRole::Ingest` to `MultiVmIngestFlusher::commit_generation`). When unset, falls back
    /// to the last commit generation observed by [`WalBatchLedger`].
    pub wal_commit_gen_probe: Option<WalCommitGenProbe>,
    /// Optional pinned enclave ID enforced fail-closed (HTTP 403) on
    /// `POST /internal/wal/ingest-batch` (falls back to `NANO_ENCLAVE_ID` env var when `None`).
    pub wal_enclave_id: Option<String>,
    /// Optional cold-tier object key prefix combined with flushed segment keys on
    /// `POST /internal/wal/ingest-batch` (falls back to `NANO_COLD_TIER_PREFIX` env var when `None`).
    pub wal_cold_tier_prefix: Option<String>,
    /// Optional shared dynamic ingest token store updated by `POST /internal/ingest/tokens` (NAN-6079).
    pub dynamic_tokens: Option<Arc<DynamicIngestTokenStore>>,
    /// Optional shared atomic ingestion pause gate controlled by `POST /internal/ingest/pause` (NAN-6079).
    pub pause_gate: Option<Arc<IngestPauseGate>>,
    /// Optional bound UDP syslog address reported by `GET /internal/ingest/status` (NAN-6079).
    pub syslog_udp_addr: Option<String>,
    /// Optional bound TCP syslog address reported by `GET /internal/ingest/status` (NAN-6079).
    pub syslog_tcp_addr: Option<String>,
    /// Optional shared concurrency & inflight-byte limiter shared across HTTP & Vector v2 (NAN-6103).
    pub inflight_limiter: Option<Arc<IngestInflightLimiter>>,
    /// Optional shared Vector v2 gRPC/mTLS metrics exposed on `/metrics` & `/stats` (NAN-6103).
    pub vector_native_metrics: Option<Arc<VectorV2Metrics>>,
    /// R2 D12 / D13 (Wave 6C): live counters of this node's syslog listeners, exported on
    /// `/metrics` (they were only reachable through the listener handle).
    pub syslog_metrics: Vec<Arc<crate::ingest::syslog::SyslogMetrics>>,
    /// Optional bound Vector v2 gRPC/mTLS listen address reported on `/internal/ingest/status` (NAN-6103).
    pub vector_native_addr: Option<String>,
    /// Optional shared live Vector v2 mTLS control handle for `GET /internal/vector-native/status`
    /// and `POST /internal/vector-native/client-ca` hot-swap.
    pub vector_native_live: Option<Arc<VectorNativeLiveHandle>>,
    /// TTL for HTTP ingest `Idempotency-Key` deduplication cache (D3; default `900s` / 15m;
    /// env: `NANO_INGEST_IDEMPOTENCY_TTL_SECS`).
    pub idempotency_ttl: Duration,
    /// Maximum entries tracked in the bounded LRU [`IdempotencyCache`] (D3; default `65_536`;
    /// env: `NANO_INGEST_IDEMPOTENCY_MAX_KEYS`).
    pub idempotency_max_keys: usize,
    /// Idempotency keys and tenant quota shared across ingest replicas (round 3 #4). `None`
    /// keeps them per replica (single node). `main` sets it from `NANO_INGEST_SHARED_STATE_URL`.
    pub shared_state: Option<Arc<dyn SharedIngestState>>,
    /// R3-a2-8: use this tenant quota limiter instead of building one from the limits above,
    /// so the native Vector v2 listener charges the same per-tenant quota.
    pub tenant_quota: Option<Arc<TenantQuotaLimiter>>,
    /// Per-tenant sustained event-per-second quota (D6; default `0` = unlimited;
    /// env: `NANO_INGEST_TENANT_MAX_EPS`).
    pub tenant_max_eps: u64,
    /// Per-tenant sustained wire byte-per-second quota (D6; default `0` = unlimited;
    /// env: `NANO_INGEST_TENANT_MAX_BYTES_PER_SEC`).
    pub tenant_max_bytes_per_sec: u64,
    /// Per-tenant token bucket burst window in seconds (D6; default `5`, clamped `1..=60`;
    /// env: `NANO_INGEST_TENANT_BURST_SECS`).
    pub tenant_burst_secs: u64,
    /// Optional PEM certificate chain path enabling native HTTPS on the HTTP ingest listener
    /// (D9; env: `NANO_INGEST_TLS_CERT_FILE`). Must be paired with `tls_key_path` (fail-closed).
    pub tls_cert_path: Option<PathBuf>,
    /// Optional PEM private key path enabling native HTTPS on the HTTP ingest listener
    /// (D9; env: `NANO_INGEST_TLS_KEY_FILE`). Must be paired with `tls_cert_path` (fail-closed).
    pub tls_key_path: Option<PathBuf>,
    /// Round 3 #6: require client certificates issued by this CA (mTLS; env:
    /// `NANO_INGEST_TLS_CLIENT_CA_FILE`, falling back to `NANO_INTERNAL_TLS_CLIENT_CA_FILE`
    /// in `serve`). Needs `tls_cert_path` / `tls_key_path`.
    pub tls_client_ca_path: Option<PathBuf>,
    /// Round 3 #6: refuse to serve plain HTTP on a non-loopback address
    /// (`NANO_INTERNAL_TLS_REQUIRED`, applied by `serve`). When false, such a bind only warns.
    pub require_tls: bool,
    /// R3-a1-1: OTLP edge signing key (env `NANO_OTLP_EDGE_KEY`). The nginx front door checks
    /// an OTLP sender's credential with nano-api, strips `Authorization`, and forwards a signed
    /// identity assertion instead; with this key the OTLP handlers accept it.
    pub otlp_edge_key: Option<String>,
    /// Optional explicit `nano/spool` data directory for proactive headroom telemetry on
    /// `GET /health` and `GET /metrics` (defaults to `NANO_OCSF_DATA_DIR` or parent of
    /// `control_state_dir` / `auto_parsers_dir`).
    pub headroom_data_dir: Option<PathBuf>,
    /// Optional explicit scratch/spill directory measured against `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE`
    /// for proactive headroom telemetry (defaults to `NANO_OCSF_SCRATCH_DIR` / `NANO_CACHE_DIR`).
    pub headroom_scratch_dir: Option<PathBuf>,
    /// Optional custom headroom telemetry provider overriding filesystem/procfs sampling.
    pub headroom_provider: Option<SpoolHeadroomProvider>,
    /// Optional shared PG control-plane hydration gate for Multi-VM HPA `--role ingest` pods:
    /// when `Some(flag)`, `/readyz` returns `503` until `flag.load(Acquire) == true`.
    pub control_plane_hydrated: Option<Arc<AtomicBool>>,
    /// Optional shared graceful-shutdown drain flag: flipped `true` on `SIGTERM` so `/readyz`
    /// returns `503` immediately and new long-running `/internal/storage/{reparse,gdpr}` calls
    /// fail fast with `503`.
    pub draining: Option<Arc<AtomicBool>>,
    /// Optional shared [`PipelineControlStore`] so PG control-plane hydration and HTTP
    /// `/internal/parsers/pipeline/*` routes share one revision ledger & lock map.
    pub pipeline_control: Option<Arc<PipelineControlStore>>,
    /// Optional shared [`ForgeControlLedger`] so PG control-plane hydration and HTTP
    /// `/internal/parsers/forge/*` routes share one revision ledger & lock map.
    pub forge_control: Option<Arc<ForgeControlLedger>>,
    /// Optional shared TCP connection-rejection counter (`NEW-P1-10`) so an upgradeable boot
    /// listener and the upgraded HTTP router report the exact same
    /// `nanostore_ingest_rejected_connections_total` counter across router swaps.
    pub rejected_connections: Option<Arc<AtomicU64>>,
    /// Optional bounded in-memory hot-tail `.seg` chunk ring served at
    /// `GET /internal/hot-tail/chunks` (`NAN-6224`; `None` when `NANO_HOT_TAIL_ENABLED=false`).
    pub hot_tail_ring: Option<Arc<crate::storage::hot_tail::HotTailRing>>,
}

impl std::fmt::Debug for IngestServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestServerConfig")
            .field("shard_id", &self.shard_id)
            .field("max_inflight_batches", &self.max_inflight_batches)
            .field("max_inflight_bytes", &self.max_inflight_bytes)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_records_per_request", &self.max_records_per_request)
            .field("max_connections", &self.max_connections)
            .field("request_timeout", &self.request_timeout)
            .field("max_internal_body_bytes", &self.max_internal_body_bytes)
            .field("max_concurrent_forge_jobs", &self.max_concurrent_forge_jobs)
            .field("has_enricher", &self.enricher.is_some())
            .field("enrichment_grant", &self.enrichment_grant)
            .field(
                "has_enrichment_reload_handler",
                &self.enrichment_reload_handler.is_some(),
            )
            .field("has_fdr_lookups_handler", &self.fdr_lookups_handler.is_some())
            .field("has_behavior_ledger", &self.behavior_ledger.is_some())
            .field("has_hot_tail_ring", &self.hot_tail_ring.is_some())
            .field("auto_parsers_dir", &self.auto_parsers_dir)
            .field("control_state_dir", &self.control_state_dir)
            .field("has_forge", &self.forge.is_some())
            .field("has_otel_store", &self.otel_store.is_some())
            .field("ingest_token_count", &self.ingest_tokens.len())
            .field(
                "allow_unauthenticated_ingest",
                &self.allow_unauthenticated_ingest,
            )
            .field(
                "has_internal_control_token",
                &self.internal_control_token.is_some(),
            )
            .field("has_fdr_lookups_token", &self.fdr_lookups_token.is_some())
            .field(
                "allow_unauthenticated_internal",
                &self.allow_unauthenticated_internal,
            )
            .field(
                "allow_static_key_tenant_header",
                &self.allow_static_key_tenant_header,
            )
            .field("has_disk_pressure", &self.disk_pressure.is_some())
            .field(
                "has_sink_backpressure_probe",
                &self.sink_backpressure_probe.is_some(),
            )
            .field("has_tier0_engine", &self.tier0_engine.is_some())
            .field("has_tier0_ring", &self.tier0_ring.is_some())
            .field("has_tier0_breaker", &self.tier0_breaker.is_some())
            .field("has_metrics_provider", &self.metrics_provider.is_some())
            .field(
                "has_storage_health_provider",
                &self.storage_health_provider.is_some(),
            )
            .field(
                "has_liveness_health_provider",
                &self.liveness_health_provider.is_some(),
            )
            .field("has_fallible_sink", &self.fallible_sink.is_some())
            .field("has_reparse_handler", &self.reparse_handler.is_some())
            .field(
                "has_retention_update_handler",
                &self.retention_update_handler.is_some(),
            )
            .field(
                "has_retention_run_handler",
                &self.retention_run_handler.is_some(),
            )
            .field("has_wal_flush_handler", &self.wal_flush_handler.is_some())
            .field(
                "has_wal_commit_gen_probe",
                &self.wal_commit_gen_probe.is_some(),
            )
            .field("wal_enclave_id", &self.wal_enclave_id)
            .field("wal_cold_tier_prefix", &self.wal_cold_tier_prefix)
            .field("has_dynamic_tokens", &self.dynamic_tokens.is_some())
            .field("has_pause_gate", &self.pause_gate.is_some())
            .field("syslog_udp_addr", &self.syslog_udp_addr)
            .field("syslog_tcp_addr", &self.syslog_tcp_addr)
            .field("has_inflight_limiter", &self.inflight_limiter.is_some())
            .field(
                "has_vector_native_metrics",
                &self.vector_native_metrics.is_some(),
            )
            .field("vector_native_addr", &self.vector_native_addr)
            .field("has_vector_native_live", &self.vector_native_live.is_some())
            .field("idempotency_ttl", &self.idempotency_ttl)
            .field("idempotency_max_keys", &self.idempotency_max_keys)
            .field(
                "shared_state",
                &self.shared_state.as_ref().map(|s| s.backend()),
            )
            .field("tenant_max_eps", &self.tenant_max_eps)
            .field("tenant_max_bytes_per_sec", &self.tenant_max_bytes_per_sec)
            .field("tenant_burst_secs", &self.tenant_burst_secs)
            .field("has_tls_cert", &self.tls_cert_path.is_some())
            .field("has_tls_key", &self.tls_key_path.is_some())
            .field("has_headroom_data_dir", &self.headroom_data_dir.is_some())
            .field("has_headroom_scratch_dir", &self.headroom_scratch_dir.is_some())
            .field("has_rejected_connections", &self.rejected_connections.is_some())
            .field("has_headroom_provider", &self.headroom_provider.is_some())
            .field(
                "has_control_plane_hydrated",
                &self.control_plane_hydrated.is_some(),
            )
            .field("has_draining_flag", &self.draining.is_some())
            .finish()
    }
}

fn env_flag_enabled(var: &str) -> bool {
    std::env::var(var)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Environment variable naming the narrow-scope token accepted ONLY on
/// `POST /internal/entity-directory/fdr-lookups` (P1-12).
pub const FDR_LOOKUPS_TOKEN_ENV: &str = "NANO_FDR_LOOKUPS_TOKEN";

fn default_internal_control_token_from_env() -> Option<String> {
    std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn default_fdr_lookups_token_from_env() -> Option<String> {
    std::env::var(FDR_LOOKUPS_TOKEN_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn default_otel_store_from_env() -> Option<Arc<OtelStore>> {
    let data_dir = std::env::var("NANO_OCSF_DATA_DIR").ok()?;
    let trimmed = data_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cfg = crate::storage::otel_store::OtelStoreConfig::from_env();
    match OtelStore::open_under_data_dir_with_config(trimmed, cfg) {
        Ok(store) => Some(Arc::new(store)),
        Err(err) => {
            tracing::warn!(
                data_dir = trimmed,
                error = %err,
                "Failed to auto-open OtelStore under NANO_OCSF_DATA_DIR"
            );
            None
        }
    }
}

fn default_ingest_tokens_from_env() -> Vec<String> {
    let mut tokens = Vec::new();
    for var in ["NANO_INGEST_TOKEN", "NANO_INGEST_TOKENS"] {
        if let Ok(raw) = std::env::var(var) {
            for part in raw.split(',') {
                let t = part.trim();
                if !t.is_empty() && !tokens.iter().any(|x| x == t) {
                    tokens.push(t.to_string());
                }
            }
        }
    }
    tokens
}

fn default_auto_parsers_dir_from_env() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("NANO_OCSF_AUTO_PARSERS_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(data_dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return Some(auto_parsers_dir_for_data_dir(std::path::Path::new(trimmed)));
        }
    }
    None
}

fn default_control_state_dir_from_env() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("NANO_OCSF_CONTROL_STATE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(data_dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return Some(control_state_dir_for_data_dir(Path::new(trimmed)));
        }
    }
    None
}

fn env_usize_or(var: &str, default: usize) -> usize {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn env_u64_or(var: &str, default: u64) -> u64 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn env_path_opt(var: &str) -> Option<PathBuf> {
    std::env::var(var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

impl Default for IngestServerConfig {
    fn default() -> Self {
        Self {
            shard_id: 0,
            max_inflight_batches: env_usize_or(
                "NANO_INGEST_MAX_INFLIGHT_BATCHES",
                default_max_inflight_batches_for_host(),
            ),
            max_inflight_bytes: env_usize_or(
                "NANO_INGEST_MAX_INFLIGHT_BYTES",
                default_max_inflight_bytes_for_host(),
            ),
            max_body_bytes: MAX_BODY_BYTES,
            max_records_per_request: env_usize_or(
                "NANO_INGEST_MAX_RECORDS_PER_REQUEST",
                DEFAULT_MAX_RECORDS_PER_REQUEST,
            ),
            max_connections: env_usize_or(
                "NANO_INGEST_MAX_CONNECTIONS",
                DEFAULT_MAX_HTTP_CONNECTIONS,
            ),
            request_timeout: Duration::from_secs(env_u64_or(
                "NANO_INGEST_REQUEST_TIMEOUT_SECS",
                DEFAULT_HTTP_REQUEST_TIMEOUT_SECS,
            )),
            max_internal_body_bytes: MAX_INTERNAL_CONTROL_BODY_BYTES,
            max_concurrent_forge_jobs: DEFAULT_MAX_CONCURRENT_FORGE_JOBS,
            enricher: None,
            enrichment_grant: EnrichmentGrant::all_enabled(),
            enrichment_reload_handler: None,
            fdr_lookups_handler: None,
            behavior_ledger: None,
            auto_parsers_dir: default_auto_parsers_dir_from_env(),
            control_state_dir: default_control_state_dir_from_env(),
            forge: None,
            otel_store: default_otel_store_from_env(),
            ingest_tokens: default_ingest_tokens_from_env(),
            allow_unauthenticated_ingest: env_flag_enabled("NANO_ALLOW_UNAUTHENTICATED_INGEST"),
            internal_control_token: default_internal_control_token_from_env(),
            fdr_lookups_token: default_fdr_lookups_token_from_env(),
            internal_admin_token: std::env::var(INTERNAL_ADMIN_TOKEN_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            allow_unauthenticated_internal: env_flag_enabled("NANO_ALLOW_UNAUTHENTICATED_INTERNAL"),
            allow_static_key_tenant_header: env_flag_enabled(
                "NANO_ALLOW_STATIC_KEY_TENANT_HEADER",
            ),
            disk_pressure: None,
            tier0_engine: None,
            tier0_ring: None,
            tier0_breaker: None,
            metrics_provider: None,
            storage_health_provider: None,
            liveness_health_provider: None,
            fallible_sink: None,
            sink_backpressure_probe: None,
            reparse_handler: None,
            gdpr_erase_handler: None,
            retention_update_handler: None,
            retention_run_handler: None,
            wal_flush_handler: None,
            wal_commit_gen_probe: None,
            wal_enclave_id: None,
            wal_cold_tier_prefix: None,
            dynamic_tokens: None,
            pause_gate: None,
            syslog_udp_addr: None,
            syslog_tcp_addr: None,
            inflight_limiter: None,
            vector_native_metrics: None,
            syslog_metrics: Vec::new(),
            vector_native_addr: None,
            vector_native_live: None,
            idempotency_ttl: Duration::from_secs(env_u64_or(
                "NANO_INGEST_IDEMPOTENCY_TTL_SECS",
                DEFAULT_IDEMPOTENCY_TTL_SECS,
            )),
            idempotency_max_keys: env_usize_or(
                "NANO_INGEST_IDEMPOTENCY_MAX_KEYS",
                default_idempotency_max_keys_for_host(),
            ),
            shared_state: None,
            tenant_quota: None,
            tenant_max_eps: env_u64_or("NANO_INGEST_TENANT_MAX_EPS", 0),
            tenant_max_bytes_per_sec: env_u64_or("NANO_INGEST_TENANT_MAX_BYTES_PER_SEC", 0),
            tenant_burst_secs: env_u64_or(
                "NANO_INGEST_TENANT_BURST_SECS",
                DEFAULT_TENANT_BURST_SECS,
            )
            .clamp(1, MAX_TENANT_BURST_SECS),
            tls_cert_path: env_path_opt("NANO_INGEST_TLS_CERT_FILE"),
            tls_key_path: env_path_opt("NANO_INGEST_TLS_KEY_FILE"),
            tls_client_ca_path: env_path_opt("NANO_INGEST_TLS_CLIENT_CA_FILE"),
            require_tls: false,
            otlp_edge_key: std::env::var("NANO_OTLP_EDGE_KEY").ok().filter(|k| !k.trim().is_empty()),
            headroom_data_dir: env_path_opt("NANO_OCSF_DATA_DIR"),
            // Never fall back to NANO_CACHE_DIR here: warm cold-tier Parquet cache is NOT
            // DuckDB spill and must not be counted against DuckDB spill ceilings.
            headroom_scratch_dir: env_path_opt("NANO_OCSF_SCRATCH_DIR"),
            headroom_provider: None,
            control_plane_hydrated: None,
            draining: None,
            pipeline_control: None,
            forge_control: None,
            rejected_connections: None,
            hot_tail_ring: None,
        }
    }
}

impl IngestServerConfig {
    /// Explicit local-test/dev configuration with unauthenticated ingest & internal routes enabled
    /// (keeps [`Default::default`] strictly fail-closed in production).
    pub fn for_unauthenticated_tests() -> Self {
        Self {
            ingest_tokens: Vec::new(),
            allow_unauthenticated_ingest: true,
            internal_control_token: None,
            fdr_lookups_token: None,
            internal_admin_token: None,
            allow_unauthenticated_internal: true,
            control_state_dir: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_client_ca_path: None,
            headroom_data_dir: None,
            headroom_scratch_dir: None,
            headroom_provider: None,
            ..Self::default()
        }
    }
}

/// Response body returned by ingest POST endpoints (Splunk HEC-compatible fields included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResponse {
    pub text: String,
    pub code: u32,
    pub accepted: usize,
    pub unknown_quarantined: usize,
    /// Number of malformed/corrupt framing lines quarantined (e.g. mid-batch bad HEC JSON).
    #[serde(default)]
    pub malformed_events: usize,
    /// Number of individual events rejected because they exceeded `max_event_bytes`.
    #[serde(default)]
    pub oversize_rejected_events: usize,
    /// Number of events intentionally dropped by an active pipeline `filter` or `sample` step.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pipeline_dropped_events: usize,
    /// True when the request was short-circuited by `Idempotency-Key` deduplication (D3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deduplicated: bool,
    /// Number of records accepted by the original request when `deduplicated == true` (D3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_accepted: Option<usize>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl IngestResponse {
    fn standard(
        text: impl Into<String>,
        code: u32,
        accepted: usize,
        unknown_quarantined: usize,
        malformed_events: usize,
        oversize_rejected_events: usize,
    ) -> Self {
        Self {
            text: text.into(),
            code,
            accepted,
            unknown_quarantined,
            malformed_events,
            oversize_rejected_events,
            pipeline_dropped_events: 0,
            deduplicated: false,
            original_accepted: None,
        }
    }
}

/// Response body returned by `GET /health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub ready: bool,
    pub ingestion_paused: bool,
    pub disk_backpressured: bool,
    pub disk_emergency_paused: bool,
    pub wal_cap_exceeded: bool,
    pub parsers_loaded: usize,
    pub hot_reload_gen: u64,
    #[serde(default)]
    pub tier0_breaker: Tier0BreakerHealthSummary,
    /// Total active segments in `nano/spool` (`l0 + l1 + l2`). Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_segments_total: Option<u64>,
    /// Active L0 segments in `nano/spool`. Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l0_segments: Option<u64>,
    /// Active L1 segments in `nano/spool`. Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l1_segments: Option<u64>,
    /// Active L2 segments in `nano/spool`. Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2_segments: Option<u64>,
    /// Tombstoned segments awaiting deferred GC unlink (`manifest.pending_delete`). Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstoned_segments: Option<u64>,
    /// Segments currently eligible for L0->L1 or L1->L2 compaction (backlog/pending count). Included only for telemetry-authorized callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_pending_segments: Option<u64>,
    /// Current process resident set size (bytes) read from `/proc/self/status` `VmRSS` on Linux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    /// Container cgroup memory limit (bytes) from cgroup v2 `memory.max` or v1 fallback (`None` when unlimited or on macOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_limit_bytes: Option<u64>,
    /// Container cgroup raw memory usage (bytes) from `memory.current` / `memory.usage_in_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_current_bytes: Option<u64>,
    /// Container working-set memory (bytes) computed as `memory.current - inactive_file` from cgroup `memory.stat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_memory_working_set_bytes: Option<u64>,
    /// Current DuckDB spill occupancy in bytes (restricted to DuckDB spill subdirectories).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_used_bytes: Option<u64>,
    /// Configured DuckDB scratch/spill cap in bytes (`NANO_OCSF_DUCKDB_MAX_TEMP_SIZE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_cap_bytes: Option<u64>,
    /// NVMe data directory disk utilization fraction in `0.0..=1.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir_disk_usage_fraction: Option<f64>,
    /// NVMe data directory filesystem total capacity in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir_total_bytes: Option<u64>,
    /// NVMe data directory filesystem used bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir_used_bytes: Option<u64>,
}

/// Response body returned by `GET /livez` (process liveness probe; A8.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivezResponse {
    pub status: String,
    /// Set when the process requires a clean restart (e.g. dropped failed flushes stranded in WAL
    /// until boot WAL recovery; Fable P1 #3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Response body returned by `GET /readyz` (load-balancer / orchestrator readiness probe; A8.1).
/// Returns HTTP `503 Service Unavailable` when control-plane hydration is incomplete, shutdown
/// drain is active, ingestion is paused, storage is unhealthy, or disk backpressure is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyzResponse {
    pub status: String,
    pub ready: bool,
    pub ingestion_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub disk_backpressured: bool,
    pub disk_emergency_paused: bool,
    pub wal_cap_exceeded: bool,
    pub parsers_loaded: usize,
    /// Set when the storage write path is failing (R2 H-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_unhealthy: Option<String>,
    /// True once Multi-VM PG control-plane boot hydration has completed (always true in single-VM).
    #[serde(default = "default_true")]
    pub control_plane_hydrated: bool,
    /// True once `SIGTERM` graceful shutdown drain has begun.
    #[serde(default)]
    pub draining: bool,
}

/// Request body for `POST /internal/parsers/forge/profile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileRequest {
    pub samples: Vec<String>,
}

/// Response body for `POST /internal/parsers/forge/profile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeProfileResponse {
    pub ocsf_version: String,
    pub profile: FeedProfile,
}

/// Request body for `POST /internal/parsers/forge/synth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeSynthRequest {
    pub samples: Vec<String>,
    #[serde(default)]
    pub source_hint: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// When true, atomically persist + `ArcSwap` hot-swap live ONLY if all 5 Gates pass.
    #[serde(default)]
    pub promote: bool,
    /// Optional provider override (`offline` | `auto` | `ollama` | `openai` | `anthropic` | `gemini`).
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional CEGIS max-rounds override.
    #[serde(default)]
    pub max_rounds: Option<usize>,
}

/// Request body for `POST /internal/parsers/forge/validate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeValidateRequest {
    pub parser_yaml: String,
    #[serde(default)]
    pub samples: Vec<String>,
    #[serde(default)]
    pub min_entity_coverage: Option<f64>,
}

/// Request body for `POST /internal/parsers/forge/repair`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeRepairRequest {
    #[serde(default)]
    pub existing_yaml: Option<String>,
    #[serde(default)]
    pub parser_name: Option<String>,
    #[serde(default)]
    pub drifted_samples: Vec<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// When true, atomically hot-swap + persist v2 ONLY if golden regression + 5-Gate pass.
    #[serde(default)]
    pub promote: bool,
    /// Explicitly authorize platform-global built-in parser replacement (`tenant_scope: None`).
    /// Defaults to `false` (`NEW-P0-1`): global replacement is ONLY permitted when BOTH
    /// `allow_global_builtin_override == true` AND `tenant_id` is `None`/global.
    #[serde(default)]
    pub allow_global_builtin_override: bool,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub max_rounds: Option<usize>,
    /// Bypass per-parser blocked-repair cooldown (intended only for explicit interactive operator retries).
    #[serde(default)]
    pub force: bool,
}

/// Request body for `POST /internal/parsers/forge/promote` (P1-3).
///
/// Accepts pre-verified `parser_yaml` (e.g. synthesized/repaired by `nanosiem-api` via meloD) and
/// re-verifies all 5 Gates + golden samples + safe VRL + built-in collision guards before
/// tenant-scoped persistence and `< 1 ms` ArcSwap hot-swap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgePromoteRequest {
    pub parser_yaml: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub source_hint: Option<String>,
    #[serde(default)]
    pub fingerprints: Vec<String>,
    #[serde(default)]
    pub samples: Vec<String>,
    #[serde(default)]
    pub backend_used: Option<String>,
    /// Explicitly authorize platform-global built-in parser replacement (`tenant_scope: None`).
    /// Defaults to `false` (`NEW-P0-1`, `W10-P1-1`): global replacement is ONLY permitted when BOTH
    /// `allow_global_builtin_override == true` AND `tenant_id` is `None`/global.
    #[serde(default)]
    pub allow_global_builtin_override: bool,
    /// True when promoting a golden-regression-verified repair (authorizing tenant-scoped
    /// built-in overrides in `by_tenant_*`, or global built-in replacement when combined with
    /// `allow_global_builtin_override == true && tenant_id.is_none()`).
    #[serde(default)]
    pub is_repair: bool,
    /// FABLE wave 1: the Postgres revision (`forged_parsers.current_revision`) being pushed.
    /// When present, a promote LOWER than this node's active revision for the parser, or lower
    /// than its delete tombstone, is refused with 409. Absent = legacy unconditional promote.
    #[serde(default)]
    pub revision: Option<u64>,
    /// Compare-and-set: allow `revision` to be lower than the active revision only when the
    /// active revision equals this value (the API compensating a promotion it aborted).
    #[serde(default)]
    pub replaces_revision: Option<u64>,
    /// FABLE wave 3: let this compare-and-set lift a delete tombstone newer than `revision`
    /// (it must also name a `replaces_revision` at or above the tombstone). Only the API
    /// reconciler's ghost heal sets it, after checking Postgres never committed the blocking
    /// revision; a compensation never does, so it cannot reinstall a parser another API
    /// replica deleted. Additive and default-false: older API releases never send it.
    #[serde(default)]
    pub lift_tombstone: bool,
    /// FABLE wave 3: install the parser DISABLED (its Postgres row is disabled). The node
    /// promotes and then disables it under the same per-parser key lock, before answering, and
    /// reports `installed_disabled: true`; if the disable fails it answers 500 (the parser is
    /// then reported unsynced rather than silently left active). Additive and default-false: an
    /// older node ignores it and never reports `installed_disabled`, so the API falls back to a
    /// separate disable for that node.
    #[serde(default)]
    pub install_disabled: bool,
    /// P1-09: When `true`, treat `fingerprint` + `fingerprints` (+ embedded goldens in
    /// `parser_yaml`) as the complete authoritative binding set for this revision instead of
    /// unioning prior tracked fingerprints on warm replicas (used by rollback, reconciliation,
    /// and CAS compensation). Additive and default-false for N-1 compatibility.
    #[serde(default)]
    pub replace_fingerprints: bool,
    /// Privileged raw-VRL opt-in allowing hand-written VRL without declarative `ir:` when
    /// authorized by an unrestricted platform-global admin at the API boundary (or hydrated from
    /// a Postgres row persisted with `allow_raw_vrl = true`). Defaults to `false`.
    #[serde(default)]
    pub allow_raw_vrl: bool,
}

/// Response body for `GET /internal/parsers/forge/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeStatusResponse {
    pub active_backend: String,
    pub ocsf_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_parsers_dir: Option<String>,
    pub registry_generation: u64,
    pub total_parsers_loaded: usize,
    pub quarantined_fingerprints: usize,
    pub quarantined_events: u64,
    #[serde(default)]
    pub quarantined_entries: Vec<QuarantinedEntrySummary>,
    pub auto_forged_parsers: Vec<AutoForgedParserStatus>,
    pub drift_telemetry: Vec<ParserDriftSnapshot>,
    #[serde(default)]
    pub forge_profiles_loaded: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_profiles_revision: Option<String>,
    /// Control-plane revisions and delete tombstones this node enforces (FABLE wave 1).
    #[serde(default)]
    pub forge_control: Vec<ForgeControlStatus>,
}

/// Request body for `POST /internal/parsers/forge/profiles/reload` (`NAN-6107`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForgeProfilesReloadRequest {
    #[serde(default)]
    pub profiles_dir: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub remote_profiles: Vec<ocsf_forge::profiles::ForgeProfileSpec>,
}

/// Request body for `PATCH /internal/parsers/forge/{name}/status` (`NAN-6098`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeParserStatusUpdateRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub disabled: Option<bool>,
    /// FABLE wave 2: the Postgres revision (`forged_parsers.current_revision`) of the row
    /// whose status is being pushed. An enable or disable older than this node's active
    /// revision or its delete tombstone is refused with 409. Absent = legacy, unguarded.
    #[serde(default)]
    pub revision: Option<u64>,
}

/// Request body for `POST /internal/parsers/forge/{name}/rollback` (`NAN-6098`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeParserRollbackRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub target_version: u64,
    /// FABLE wave 2: the control-plane revision the rolled-back parser becomes. Checked and
    /// recorded exactly like a promote's `revision`. Absent = legacy, unguarded rollback.
    #[serde(default)]
    pub revision: Option<u64>,
    /// Compare-and-set, as for a promote: lets `revision` be lower than the active revision
    /// only when the active revision equals this value.
    #[serde(default)]
    pub replaces_revision: Option<u64>,
}

/// Upper bounds (in microseconds) and Prometheus `le` labels for ingest latency histogram (`NEW-P2-3`).
const INGEST_LATENCY_BUCKETS_US: [(u64, &str); 12] = [
    (1_000, "0.001"),
    (5_000, "0.005"),
    (10_000, "0.01"),
    (25_000, "0.025"),
    (50_000, "0.05"),
    (100_000, "0.1"),
    (250_000, "0.25"),
    (500_000, "0.5"),
    (1_000_000, "1"),
    (2_500_000, "2.5"),
    (5_000_000, "5"),
    (10_000_000, "10"),
];

/// Lock-free atomic Prometheus histogram tracking HTTP ingest request durations (`NEW-P2-3`).
struct IngestLatencyHistogram {
    bucket_counts: [AtomicU64; INGEST_LATENCY_BUCKETS_US.len()],
    overflow_count: AtomicU64,
    sum_us: AtomicU64,
    count: AtomicU64,
}

impl Default for IngestLatencyHistogram {
    fn default() -> Self {
        Self {
            bucket_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            overflow_count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }
}

impl IngestLatencyHistogram {
    #[inline]
    fn observe(&self, elapsed: Duration) {
        let us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        for (idx, &(bound_us, _)) in INGEST_LATENCY_BUCKETS_US.iter().enumerate() {
            if us <= bound_us {
                self.bucket_counts[idx].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.overflow_count.fetch_add(1, Ordering::Relaxed);
    }

    fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP nanostore_ingest_request_duration_seconds HTTP ingest request duration in seconds.\n\
             # TYPE nanostore_ingest_request_duration_seconds histogram"
        );
        let mut cumulative = 0u64;
        for (idx, &(_, label)) in INGEST_LATENCY_BUCKETS_US.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.bucket_counts[idx].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "nanostore_ingest_request_duration_seconds_bucket{{le=\"{label}\"}} {cumulative}"
            );
        }
        let overflow = self.overflow_count.load(Ordering::Relaxed);
        let total = cumulative
            .saturating_add(overflow)
            .max(self.count.load(Ordering::Relaxed));
        let sum_secs = self.sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(
            out,
            "nanostore_ingest_request_duration_seconds_bucket{{le=\"+Inf\"}} {total}\n\
             nanostore_ingest_request_duration_seconds_sum {sum_secs:.6}\n\
             nanostore_ingest_request_duration_seconds_count {total}"
        );
    }
}

/// Shared bounded concurrency + aggregate in-flight byte limiter shared across HTTP ingest routes
/// and the native Vector v2 gRPC/mTLS listener (NAN-6103).
#[derive(Debug)]
pub struct IngestInflightLimiter {
    batch_permits: Arc<Semaphore>,
    inflight_bytes: Arc<AtomicUsize>,
    max_inflight_bytes: usize,
    max_batches: usize,
    /// Permits held per tenant (round 3 #9, R2 D6): one tenant may not take the last quarter of
    /// the pool, so another tenant always finds a permit.
    per_tenant: Arc<StdMutex<HashMap<String, usize>>>,
    /// R3-a5-3 / a5-4 (Wave 6B: carved out of the configured caps, never added on top). A
    /// quarter of the permits (at least one when the pool has two or more) and a quarter of the
    /// byte budget are kept for tenants with nothing in flight: a tenant that already holds a
    /// permit may take another only while that much stays free. The per-tenant cap alone
    /// protected a quiet tenant from ONE noisy tenant; two still took everything. The pool and
    /// byte budget stay hard ceilings for the total in flight.
    reserve_permits: usize,
    reserve_bytes: usize,
    /// Wakeup notifier fired on `InflightGuard::drop` for bounded short admission queueing (`FP-2`).
    notify: Arc<tokio::sync::Notify>,
    /// Bounded waiter slots capping buffered HTTP bodies waiting for admission under overload (Opus `M7`).
    waiter_permits: Arc<Semaphore>,
    /// Cached admission wait duration parsed once from `NANO_INGEST_ADMISSION_WAIT_MS` (Opus `M7`).
    admission_wait: Duration,
    /// The log flusher's in-memory buffer, which log requests reserve from before they are parsed.
    sink_buffer: Option<Arc<IngestBufferBudget>>,
}

impl IngestInflightLimiter {
    pub fn new(max_inflight_batches: usize, max_inflight_bytes: usize) -> Self {
        let max_batches = max_inflight_batches.max(1);
        let max_bytes = max_inflight_bytes.max(1024);
        let max_waiters = max_batches.clamp(8, 64);
        let admission_wait = Duration::from_millis(env_u64_or("NANO_INGEST_ADMISSION_WAIT_MS", 100));
        Self {
            batch_permits: Arc::new(Semaphore::new(max_batches)),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            max_inflight_bytes: max_bytes,
            max_batches,
            per_tenant: Arc::new(StdMutex::new(HashMap::new())),
            reserve_permits: if max_batches < 2 { 0 } else { (max_batches / 4).max(1) },
            reserve_bytes: max_bytes / 4,
            notify: Arc::new(tokio::sync::Notify::new()),
            waiter_permits: Arc::new(Semaphore::new(max_waiters)),
            admission_wait,
            sink_buffer: None,
        }
    }

    /// Make log requests reserve room in the flusher's buffer (NAN-6178).
    pub fn with_sink_buffer(mut self, budget: Arc<IngestBufferBudget>) -> Self {
        self.sink_buffer = Some(budget);
        self
    }

    /// Reserve buffer room for the `wire_bytes` of log events `guard`'s request is about to parse.
    /// The guard holds it, and grows it as a compressed body expands. `false` = refuse with 429.
    pub(crate) fn reserve_sink_buffer(&self, guard: &mut InflightGuard, wire_bytes: usize, privileged: bool) -> bool {
        let Some(budget) = &self.sink_buffer else {
            return true;
        };
        guard.sink_buffer = budget.try_reserve(wire_bytes, privileged);
        guard.sink_buffer.is_some()
    }

    pub fn admission_wait(&self) -> Duration {
        self.admission_wait
    }

    /// Permits of the pool kept for tenants with nothing in flight (R3-a5-3). 0 for a pool of
    /// one: its single permit goes to whoever asks first.
    pub fn idle_tenant_reserve(&self) -> usize {
        self.reserve_permits
    }

    /// Bytes of the budget kept for tenants with nothing in flight.
    pub fn idle_tenant_reserve_bytes(&self) -> usize {
        self.reserve_bytes
    }

    /// Permits currently in flight (all tenants).
    pub fn inflight_permits(&self) -> usize {
        self.max_batches - self.batch_permits.available_permits()
    }

    /// True when ALL bounded waiter slots are occupied AND `tenant_id` cannot acquire a batch
    /// permit right now (either all batch permits are occupied, OR `tenant_id` is already busy
    /// and has hit `per_tenant_cap()` or the idle-tenant `reserve_permits` floor).
    ///
    /// Preserves BOTH idle-tenant fairness (`held == 0` stays `false` while `avail > 0`) AND
    /// short WAL-sync burst queueing (while `waiter_permits > 0`), while fast-rejecting deep
    /// single-tenant or multi-tenant overload storms BEFORE reading/decompressing HTTP bodies (`rc.14`).
    #[inline]
    pub fn is_saturated_for_tenant(&self, tenant_id: &str) -> bool {
        if self.waiter_permits.available_permits() > 0 {
            return false;
        }
        let avail = self.batch_permits.available_permits();
        if avail == 0 {
            return true;
        }
        let held = self
            .per_tenant
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        held > 0 && (held >= self.per_tenant_cap() || avail <= self.reserve_permits)
    }

    /// Configured permit ceiling.
    pub fn max_batches(&self) -> usize {
        self.max_batches
    }

    /// Most permits one tenant may hold: the pool minus the idle-tenant reserve (all of a pool
    /// of one).
    pub fn per_tenant_cap(&self) -> usize {
        (self.max_batches - self.reserve_permits).max(1)
    }

    /// [`Self::try_acquire`] charged to `tenant_id`, refused once the tenant holds its cap. A
    /// tenant that already has something in flight may take a permit only while the
    /// idle-tenant reserve (permits and bytes) stays free; a tenant with nothing in flight may
    /// use any free permit and the whole byte budget. Totals never exceed the configured pool
    /// and byte budget.
    pub fn try_acquire_for(&self, tenant_id: &str, body_len: usize) -> Option<InflightGuard> {
        let mut m = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
        let held = m.get(tenant_id).copied().unwrap_or(0);
        if held >= self.per_tenant_cap() {
            return None;
        }
        let busy = held > 0;
        if busy && self.batch_permits.available_permits() < 1 + self.reserve_permits {
            return None;
        }
        let byte_ceiling = if busy {
            self.max_inflight_bytes - self.reserve_bytes
        } else {
            self.max_inflight_bytes
        };
        let mut g = self.try_acquire_within(body_len, byte_ceiling)?;
        *m.entry(tenant_id.to_string()).or_insert(0) += 1;
        g.tenant = Some((Arc::clone(&self.per_tenant), tenant_id.to_string()));
        Some(g)
    }

    /// Current aggregate in-flight wire + decompressed bytes reserved across all active batches.
    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    /// Configured aggregate in-flight byte ceiling.
    pub fn max_inflight_bytes(&self) -> usize {
        self.max_inflight_bytes
    }

    /// Try to reserve a batch permit and `body_len` bytes of in-flight memory budget.
    pub fn try_acquire(&self, body_len: usize) -> Option<InflightGuard> {
        self.try_acquire_within(body_len, self.max_inflight_bytes)
    }

    /// A permit and `body_len` bytes, keeping the total at or under `byte_ceiling` (at most the
    /// configured budget). A single body larger than the whole budget is admitted only when
    /// nothing else is in flight (unchanged; the server sizes the budget to at least one
    /// maximum body).
    fn try_acquire_within(&self, body_len: usize, byte_ceiling: usize) -> Option<InflightGuard> {
        let permit = self.batch_permits.clone().try_acquire_owned().ok()?;
        // Compare-and-swap so the published total never goes over the ceiling, not even for
        // the instant a refused request would add and take back its bytes.
        let mut cur = self.inflight_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(body_len);
            if cur > 0 && next > byte_ceiling {
                drop(permit);
                return None;
            }
            match self.inflight_bytes.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        Some(InflightGuard {
            permit: Some(permit),
            inflight_bytes: Arc::clone(&self.inflight_bytes),
            max_inflight_bytes: byte_ceiling,
            reserved_bytes: AtomicUsize::new(body_len),
            tenant: None,
            notify: Arc::clone(&self.notify),
            sink_buffer: None,
        })
    }

    /// Bounded short-wait variant of [`Self::try_acquire_for`] (`FP-2`, Opus `M7`): absorbs
    /// transient WAL group-commit `sync_data()` bursts instead of instant-rejecting with HTTP 429
    /// while CPU is idle, while strictly capping concurrent queued waiters via `waiter_permits` so
    /// already-buffered HTTP bodies cannot grow memory unboundedly under sustained overload.
    pub async fn acquire_for_with_timeout(
        &self,
        tenant_id: &str,
        body_len: usize,
        max_wait: Duration,
    ) -> Option<InflightGuard> {
        if let Some(g) = self.try_acquire_for(tenant_id, body_len) {
            return Some(g);
        }
        if max_wait.is_zero() {
            return None;
        }
        let Ok(_waiter_slot) = self.waiter_permits.try_acquire() else {
            return None;
        };
        let deadline = Instant::now() + max_wait;
        loop {
            let notified = self.notify.notified();
            if let Some(g) = self.try_acquire_for(tenant_id, body_len) {
                return Some(g);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }
}

fn release_tenant_permit(map: &StdMutex<HashMap<String, usize>>, tenant_id: &str) {
    let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(held) = m.get_mut(tenant_id) {
        *held = held.saturating_sub(1);
        if *held == 0 {
            m.remove(tenant_id);
        }
    }
}

/// RAII permit releasing concurrency & inflight-byte budget on drop.
pub struct InflightGuard {
    permit: Option<OwnedSemaphorePermit>,
    inflight_bytes: Arc<AtomicUsize>,
    max_inflight_bytes: usize,
    reserved_bytes: AtomicUsize,
    tenant: Option<(Arc<StdMutex<HashMap<String, usize>>>, String)>,
    notify: Arc<tokio::sync::Notify>,
    sink_buffer: Option<BufferReservation>,
}

impl InflightGuard {
    /// Incrementally reserve `extra` additional bytes (e.g. decompressed chunks or streamed wire
    /// frames) against `max_inflight_bytes` (Push P0-2). Returns `false` immediately without
    /// modifying accounting if reserving `extra` would exceed `max_inflight_bytes`, or if the
    /// flusher's buffer has no room for it (log requests).
    pub fn try_reserve_extra_bytes(&self, extra: usize) -> bool {
        if extra == 0 {
            return true;
        }
        if self.sink_buffer.as_ref().is_some_and(|r| !r.try_grow(extra)) {
            return false;
        }
        let mut cur = self.inflight_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(extra) else {
                return false;
            };
            if next > self.max_inflight_bytes {
                return false;
            }
            match self.inflight_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved_bytes.fetch_add(extra, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Total wire + decompressed bytes currently charged to this guard.
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes.load(Ordering::Relaxed)
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Some((map, tenant)) = self.tenant.take() {
            release_tenant_permit(&map, &tenant);
        }
        let reserved = self.reserved_bytes.load(Ordering::Relaxed);
        if reserved > 0 {
            self.inflight_bytes.fetch_sub(reserved, Ordering::AcqRel);
        }
        self.sink_buffer = None;
        // Release semaphore permit BEFORE notifying waiters so awakened requests see it immediately.
        let _ = self.permit.take();
        self.notify.notify_waiters();
    }
}

/// Entry stored inside [`IdempotencyCache`] after a request succeeds durably (D3).
#[derive(Debug, Clone)]
struct IdempotencyEntry {
    original_accepted: usize,
    outcome: Option<crate::ingest::shared_state::IdemOutcome>,
    expires_at: Instant,
    seq: u64,
    /// SHA-256 of the request body; `None` for entries recorded without one (`commit`).
    body_sha256: Option<String>,
}

#[derive(Debug, Default)]
struct IdempotencyCacheInner {
    entries: HashMap<(String, String), IdempotencyEntry>,
    lru: BTreeMap<u64, (String, String)>,
    /// Per-tenant recency (seq -> key) so a full cache evicts from the tenant holding the most
    /// keys, not globally oldest-first (R2 D-2: tenant A's key flood evicted tenant B's key and
    /// B's retry was stored twice).
    tenant_lru: HashMap<String, BTreeMap<u64, String>>,
    next_seq: u64,
    /// R3-a2-3: keys this replica is writing right now `(tenant, key) -> body hash`, so a
    /// concurrent same-key request gets 409 in progress even without shared state (single node)
    /// or while it is unavailable. Bounded by the in-flight request limit.
    pending: HashMap<(String, String), String>,
}

impl IdempotencyCacheInner {
    fn remove_key(&mut self, composite: &(String, String)) {
        if let Some(prev) = self.entries.remove(composite) {
            self.lru.remove(&prev.seq);
            if let Some(t) = self.tenant_lru.get_mut(&composite.0) {
                t.remove(&prev.seq);
                if t.is_empty() {
                    self.tenant_lru.remove(&composite.0);
                }
            }
        }
    }

    fn insert_key(&mut self, composite: (String, String), entry: IdempotencyEntry) {
        self.lru.insert(entry.seq, composite.clone());
        self.tenant_lru
            .entry(composite.0.clone())
            .or_default()
            .insert(entry.seq, composite.1.clone());
        self.entries.insert(composite, entry);
    }

    /// Evict the oldest key of the tenant with the most keys.
    fn evict_one_fair(&mut self) -> bool {
        let Some(tenant) = self
            .tenant_lru
            .iter()
            .max_by_key(|(_, m)| m.len())
            .map(|(t, _)| t.clone())
        else {
            return false;
        };
        let Some(key) = self
            .tenant_lru
            .get(&tenant)
            .and_then(|m| m.iter().next().map(|(_, k)| k.clone()))
        else {
            return false;
        };
        self.remove_key(&(tenant, key));
        true
    }
}

/// Bounded per-tenant TTL LRU cache for HTTP ingest `Idempotency-Key` / `X-Nano-Idempotency-Key`
/// deduplication (D3). Keys are committed ONLY after the downstream sink succeeds.
#[derive(Debug)]
pub struct IdempotencyCache {
    max_keys: usize,
    ttl: Duration,
    inner: StdMutex<IdempotencyCacheInner>,
    deduplicated_total: AtomicU64,
    /// Cluster-wide state shared with the other ingest replicas (round 3 #4).
    shared: Option<Arc<dyn SharedIngestState>>,
    shared_errors_total: AtomicU64,
    conflicts_total: AtomicU64,
}

/// What to do with a request carrying an `Idempotency-Key` (round 3 #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemDecision {
    /// Write it. `shared_claim` says a shared claim is held and must be completed or released.
    Proceed { shared_claim: bool },
    /// Already written with the same body: answer with the original accepted count.
    Duplicate(usize),
    /// Same key, different body (HTTP 409).
    Conflict,
    /// Same key and body, still being written on another replica (HTTP 409, retry).
    InFlight,
}

/// Detailed idempotency decision preserving bounded versioned partial outcomes (`P2-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemDetailedDecision {
    Proceed { shared_claim: bool },
    Duplicate {
        accepted: usize,
        outcome: Option<crate::ingest::shared_state::IdemOutcome>,
    },
    Conflict,
    InFlight,
}

impl IdemDetailedDecision {
    fn into_basic(self) -> IdemDecision {
        match self {
            Self::Proceed { shared_claim } => IdemDecision::Proceed { shared_claim },
            Self::Duplicate { accepted, .. } => IdemDecision::Duplicate(accepted),
            Self::Conflict => IdemDecision::Conflict,
            Self::InFlight => IdemDecision::InFlight,
        }
    }
}

/// A request's hold on its `Idempotency-Key` while it writes. [`IdemTicket::complete`] records
/// the result; dropping it without that (refused, failed, cancelled) releases a shared claim so
/// a retry can write.
pub struct IdemTicket {
    cache: Arc<IdempotencyCache>,
    tenant_id: String,
    key: String,
    body_sha256: String,
    shared_claim: bool,
    done: bool,
    /// Stops the shared-claim heartbeat when the ticket is settled or dropped (R3-a2-5).
    _heartbeat: Option<tokio::sync::oneshot::Sender<()>>,
}

impl IdemTicket {
    pub fn complete(mut self, accepted: usize) {
        self.done = true;
        self.cache.finish(&self.tenant_id, &self.key, &self.body_sha256, Some(accepted), self.shared_claim);
    }

    pub fn complete_with_outcome(
        mut self,
        accepted: usize,
        outcome: Option<crate::ingest::shared_state::IdemOutcome>,
    ) {
        self.done = true;
        self.cache.finish_with_outcome(
            &self.tenant_id,
            &self.key,
            &self.body_sha256,
            Some((accepted, outcome)),
            self.shared_claim,
        );
    }
}

impl Drop for IdemTicket {
    fn drop(&mut self) {
        if !self.done {
            self.cache.finish(&self.tenant_id, &self.key, &self.body_sha256, None, self.shared_claim);
        }
    }
}

/// Start idempotency for a request: `Ok(None)` without a key, `Ok(Some(ticket))` to write,
/// `Err(decision)` to answer now (duplicate or conflict).
fn idem_start(
    cache: &Arc<IdempotencyCache>,
    tenant_id: &str,
    key: Option<&str>,
    body: &[u8],
) -> Result<Option<IdemTicket>, IdemDecision> {
    idem_start_detailed(cache, tenant_id, key, body).map_err(IdemDetailedDecision::into_basic)
}

/// Detailed variant of [`idem_start`] returning any stored bounded [`IdemOutcome`] on duplicates (`P2-03`).
fn idem_start_detailed(
    cache: &Arc<IdempotencyCache>,
    tenant_id: &str,
    key: Option<&str>,
    body: &[u8],
) -> Result<Option<IdemTicket>, IdemDetailedDecision> {
    let Some(key) = key else { return Ok(None) };
    let body_sha256 = sha256_hex(body);
    match cache.claim_detailed(tenant_id, key, &body_sha256) {
        IdemDetailedDecision::Proceed { shared_claim } => Ok(Some(IdemTicket {
            cache: Arc::clone(cache),
            tenant_id: tenant_id.to_string(),
            key: key.to_string(),
            body_sha256,
            shared_claim,
            done: false,
            _heartbeat: if shared_claim { spawn_idem_heartbeat(cache, tenant_id, key) } else { None },
        })),
        other => Err(other),
    }
}

/// R3-a2-5: while a request holds a shared claim, refresh its heartbeat so another replica
/// never takes over a slow (not dead) writer. Ends when the ticket is settled or dropped.
fn spawn_idem_heartbeat(
    cache: &Arc<IdempotencyCache>,
    tenant_id: &str,
    key: &str,
) -> Option<tokio::sync::oneshot::Sender<()>> {
    let shared = cache.shared.clone()?;
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let (tenant_id, key) = (tenant_id.to_string(), key.to_string());
    handle.spawn(async move {
        let every = Duration::from_millis(crate::ingest::shared_state::HEARTBEAT_EVERY_MS);
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = tokio::time::sleep(every) => {
                    let (s, t, k) = (Arc::clone(&shared), tenant_id.clone(), key.clone());
                    let _ = tokio::task::spawn_blocking(move || s.idem_heartbeat(&t, &k)).await;
                }
            }
        }
    });
    Some(tx)
}

/// Run an ingest write on the blocking pool and settle its idempotency ticket there, from the
/// write's own outcome (R3-a2-2). A request timeout or client cancel drops the handler future
/// but not this task, so the claim stays held until the write really finished: completed when
/// `settle` returns the accepted count, released when it returns `None` (refused or failed
/// before anything was stored) or the task panics.
async fn spawn_blocking_settling<T, F, S>(
    ticket: Option<IdemTicket>,
    settle: S,
    write: F,
) -> Result<T, tokio::task::JoinError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    S: FnOnce(&T) -> Option<usize> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let out = write();
        if let Some(t) = ticket {
            if let Some(n) = settle(&out) {
                t.complete(n);
            }
        }
        out
    })
    .await
}

/// Detailed variant of [`spawn_blocking_settling`] persisting a bounded [`IdemOutcome`] (`P2-03`).
async fn spawn_blocking_settling_with_outcome<T, F, S>(
    ticket: Option<IdemTicket>,
    settle: S,
    write: F,
) -> Result<T, tokio::task::JoinError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    S: FnOnce(&T) -> Option<(usize, Option<crate::ingest::shared_state::IdemOutcome>)> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let out = write();
        if let Some(t) = ticket {
            if let Some((n, outcome)) = settle(&out) {
                t.complete_with_outcome(n, outcome);
            }
        }
        out
    })
    .await
}

fn settle_batch_outcome(o: &BatchFinalOutcome) -> Option<usize> {
    match o {
        BatchFinalOutcome::Response((status, json)) if *status == StatusCode::OK => Some(json.0.accepted),
        _ => None,
    }
}

impl IdempotencyCache {
    pub fn new(max_keys: usize, ttl: Duration) -> Self {
        Self::with_shared(max_keys, ttl, None)
    }

    pub fn with_shared(
        max_keys: usize,
        ttl: Duration,
        shared: Option<Arc<dyn SharedIngestState>>,
    ) -> Self {
        Self {
            max_keys,
            ttl,
            inner: StdMutex::new(IdempotencyCacheInner::default()),
            deduplicated_total: AtomicU64::new(0),
            shared,
            shared_errors_total: AtomicU64::new(0),
            conflicts_total: AtomicU64::new(0),
        }
    }

    fn enabled(&self) -> bool {
        self.max_keys > 0 && !self.ttl.is_zero()
    }

    /// Decide a request with `(tenant_id, key)` and body hash: shared state when configured (a
    /// backend error falls back to this replica's cache), else this replica's cache.
    pub fn claim(&self, tenant_id: &str, key: &str, body_sha256: &str) -> IdemDecision {
        self.claim_detailed(tenant_id, key, body_sha256).into_basic()
    }

    /// Detailed variant of [`Self::claim`] returning any persisted bounded [`IdemOutcome`] (`P2-03`).
    pub fn claim_detailed(
        &self,
        tenant_id: &str,
        key: &str,
        body_sha256: &str,
    ) -> IdemDetailedDecision {
        if !self.enabled() {
            return IdemDetailedDecision::Proceed { shared_claim: false };
        }
        // R3-a2-3: a request with the same key already writing on this replica answers first,
        // with or without shared state.
        let composite = (tenant_id.to_string(), key.to_string());
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = guard.pending.get(&composite) {
                if h != body_sha256 {
                    self.conflicts_total.fetch_add(1, Ordering::Relaxed);
                    return IdemDetailedDecision::Conflict;
                }
                return IdemDetailedDecision::InFlight;
            }
            guard.pending.insert(composite.clone(), body_sha256.to_string());
        }
        let decision = self.claim_after_local_detailed(tenant_id, key, body_sha256);
        if !matches!(decision, IdemDetailedDecision::Proceed { .. }) {
            self.clear_pending(&composite);
        }
        decision
    }

    fn clear_pending(&self, composite: &(String, String)) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending.remove(composite);
    }

    fn claim_after_local_detailed(
        &self,
        tenant_id: &str,
        key: &str,
        body_sha256: &str,
    ) -> IdemDetailedDecision {
        if let Some(shared) = &self.shared {
            let _ = std::marker::PhantomData::<IdemClaim>;
            match shared.idem_claim_detailed(tenant_id, key, body_sha256, self.ttl) {
                Ok(crate::ingest::shared_state::IdemClaimDetailed::Fresh) => {
                    return IdemDetailedDecision::Proceed { shared_claim: true };
                }
                Ok(crate::ingest::shared_state::IdemClaimDetailed::Duplicate { accepted, outcome }) => {
                    self.deduplicated_total.fetch_add(1, Ordering::Relaxed);
                    return IdemDetailedDecision::Duplicate { accepted, outcome };
                }
                Ok(crate::ingest::shared_state::IdemClaimDetailed::Conflict) => {
                    self.conflicts_total.fetch_add(1, Ordering::Relaxed);
                    return IdemDetailedDecision::Conflict;
                }
                Ok(crate::ingest::shared_state::IdemClaimDetailed::InFlight) => {
                    return IdemDetailedDecision::InFlight;
                }
                Err(err) => {
                    self.shared_errors_total.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, "shared idempotency state unavailable; using this replica's cache");
                }
            }
        }
        let now = Instant::now();
        let composite = (tenant_id.to_string(), key.to_string());
        let existing = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.entries.get(&composite).cloned()
        };
        if let Some(entry) = existing.filter(|e| e.expires_at > now) {
            if entry.body_sha256.as_deref().is_some_and(|h| h != body_sha256) {
                self.conflicts_total.fetch_add(1, Ordering::Relaxed);
                return IdemDetailedDecision::Conflict;
            }
        }
        match self.lookup_detailed(tenant_id, key) {
            Some((accepted, outcome)) => IdemDetailedDecision::Duplicate { accepted, outcome },
            None => IdemDetailedDecision::Proceed { shared_claim: false },
        }
    }

    /// After [`IdemDecision::Proceed`]: `Some(accepted)` when the write succeeded (recorded here
    /// and in shared state), `None` when it did not (a shared claim is released).
    pub fn finish(
        &self,
        tenant_id: &str,
        key: &str,
        body_sha256: &str,
        accepted: Option<usize>,
        shared_claim: bool,
    ) {
        self.finish_with_outcome(
            tenant_id,
            key,
            body_sha256,
            accepted.map(|n| (n, None)),
            shared_claim,
        );
    }

    /// Detailed variant of [`Self::finish`] persisting a bounded [`IdemOutcome`] (`P2-03`).
    pub fn finish_with_outcome(
        &self,
        tenant_id: &str,
        key: &str,
        body_sha256: &str,
        result: Option<(usize, Option<crate::ingest::shared_state::IdemOutcome>)>,
        shared_claim: bool,
    ) {
        if !self.enabled() {
            return;
        }
        let bounded_result = result.map(|(n, outcome)| {
            let clean = outcome
                .map(|o| o.with_owner(Some(body_sha256.to_string()), None))
                .and_then(|o| o.encode_bounded())
                .and_then(|raw| crate::ingest::shared_state::IdemOutcome::decode(&raw));
            (n, clean)
        });
        if let Some((n, ref outcome)) = bounded_result {
            self.commit_with_hash_and_outcome(
                tenant_id,
                key,
                n,
                Some(body_sha256.to_string()),
                outcome.clone(),
            );
        }
        // Clear this replica's in-flight mark last, after the result is recorded locally and
        // in shared state, so a retry in between sees "in progress", never "fresh".
        struct ClearPending<'a>(&'a IdempotencyCache, (String, String));
        impl Drop for ClearPending<'_> {
            fn drop(&mut self) {
                self.0.clear_pending(&self.1);
            }
        }
        let _clear = ClearPending(self, (tenant_id.to_string(), key.to_string()));
        if shared_claim {
            if let Some(shared) = &self.shared {
                let res = match &bounded_result {
                    Some((n, outcome)) => shared.idem_complete_with_outcome(
                        tenant_id,
                        key,
                        *n,
                        outcome.as_ref(),
                        self.ttl,
                    ),
                    None => shared.idem_release(tenant_id, key),
                };
                if let Err(err) = res {
                    self.shared_errors_total.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, "could not update shared idempotency state");
                }
            }
        }
    }

    pub fn shared_errors_total(&self) -> u64 {
        self.shared_errors_total.load(Ordering::Relaxed)
    }

    pub fn conflicts_total(&self) -> u64 {
        self.conflicts_total.load(Ordering::Relaxed)
    }

    /// Look up `(tenant_id, key)`. If present and unexpired, refreshes LRU recency, increments
    /// `nano_ingest_idempotency_deduplicated_total`, and returns `Some(original_accepted)`.
    pub fn lookup(&self, tenant_id: &str, key: &str) -> Option<usize> {
        self.lookup_detailed(tenant_id, key).map(|(n, _)| n)
    }

    fn lookup_detailed(
        &self,
        tenant_id: &str,
        key: &str,
    ) -> Option<(usize, Option<crate::ingest::shared_state::IdemOutcome>)> {
        if self.max_keys == 0 || self.ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        let composite = (tenant_id.to_string(), key.to_string());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let existing = guard.entries.get(&composite).cloned();
        match existing {
            Some(entry) if entry.expires_at > now => {
                guard.remove_key(&composite);
                guard.next_seq = guard.next_seq.wrapping_add(1);
                let new_seq = guard.next_seq;
                let out = (entry.original_accepted, entry.outcome.clone());
                guard.insert_key(
                    composite,
                    IdempotencyEntry {
                        seq: new_seq,
                        ..entry
                    },
                );
                self.deduplicated_total.fetch_add(1, Ordering::Relaxed);
                Some(out)
            }
            Some(_expired) => {
                guard.remove_key(&composite);
                None
            }
            None => None,
        }
    }

    /// Record a committed `(tenant_id, key)` after downstream sink success (`200 OK`).
    pub fn commit(&self, tenant_id: &str, key: &str, original_accepted: usize) {
        self.commit_with_hash_and_outcome(tenant_id, key, original_accepted, None, None);
    }

    fn commit_with_hash_and_outcome(
        &self,
        tenant_id: &str,
        key: &str,
        original_accepted: usize,
        body_sha256: Option<String>,
        outcome: Option<crate::ingest::shared_state::IdemOutcome>,
    ) {
        if self.max_keys == 0 || self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let expires_at = now + self.ttl;
        let composite = (tenant_id.to_string(), key.to_string());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Lazily prune expired entries from the oldest end of the LRU index (bounded step).
        for _ in 0..8 {
            let Some((&oldest_seq, oldest_key)) = guard.lru.iter().next() else {
                break;
            };
            let is_expired = guard
                .entries
                .get(oldest_key)
                .is_none_or(|e| e.expires_at <= now);
            if is_expired {
                let k = guard.lru.get(&oldest_seq).cloned();
                if let Some(k) = k {
                    guard.remove_key(&k);
                }
                guard.lru.remove(&oldest_seq);
            } else {
                break;
            }
        }

        guard.remove_key(&composite);
        guard.next_seq = guard.next_seq.wrapping_add(1);
        let seq = guard.next_seq;
        guard.insert_key(
            composite,
            IdempotencyEntry {
                original_accepted,
                outcome,
                expires_at,
                seq,
                body_sha256,
            },
        );

        while guard.entries.len() > self.max_keys {
            if !guard.evict_one_fair() {
                break;
            }
        }
    }

    /// Total HTTP ingest requests short-circuited by idempotency deduplication.
    pub fn deduplicated_total(&self) -> u64 {
        self.deduplicated_total.load(Ordering::Relaxed)
    }

    /// Current live key count in the cache.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone)]
struct TenantBucket {
    eps_tokens: f64,
    bytes_tokens: f64,
    last_refill: Instant,
}

#[derive(Debug, Default)]
struct TenantQuotaInner {
    buckets: HashMap<String, TenantBucket>,
    rejected_by_tenant: BTreeMap<String, u64>,
    rejected_overflow: u64,
}

/// Lightweight per-tenant token bucket enforcing sustained EPS and wire bytes/sec quotas with
/// configurable burst window and fair tenant isolation (D6).
///
/// One noisy tenant exhausting its own bucket returns HTTP `429 Too Many Requests` (`Retry-After: 1`)
/// without starving sibling tenants.
#[derive(Debug)]
pub struct TenantQuotaLimiter {
    max_eps: u64,
    max_bytes_per_sec: u64,
    burst_secs: u64,
    inner: StdMutex<TenantQuotaInner>,
    /// Cluster-wide sliding-window quota shared with the other replicas (round 3 #4).
    shared: Option<Arc<dyn SharedIngestState>>,
    shared_errors_total: AtomicU64,
}

impl TenantQuotaLimiter {
    pub fn new(max_eps: u64, max_bytes_per_sec: u64, burst_secs: u64) -> Self {
        Self::with_shared(max_eps, max_bytes_per_sec, burst_secs, None)
    }

    pub fn with_shared(
        max_eps: u64,
        max_bytes_per_sec: u64,
        burst_secs: u64,
        shared: Option<Arc<dyn SharedIngestState>>,
    ) -> Self {
        Self {
            max_eps,
            max_bytes_per_sec,
            burst_secs: burst_secs.clamp(1, MAX_TENANT_BURST_SECS),
            inner: StdMutex::new(TenantQuotaInner::default()),
            shared,
            shared_errors_total: AtomicU64::new(0),
        }
    }

    pub fn shared_errors_total(&self) -> u64 {
        self.shared_errors_total.load(Ordering::Relaxed)
    }

    fn shared_limits(&self) -> QuotaLimits {
        QuotaLimits {
            max_eps: self.max_eps,
            max_bytes_per_sec: self.max_bytes_per_sec,
            burst_secs: self.burst_secs,
        }
    }

    /// Charge the shared quota. `None` when unconfigured or unavailable (use the local bucket).
    fn shared_charge(&self, tenant_id: &str, charge: QuotaCharge) -> Option<bool> {
        let shared = self.shared.as_ref()?;
        match shared.quota_charge(tenant_id, self.shared_limits(), charge) {
            Ok(allowed) => {
                if !allowed {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    Self::record_rejection(&mut guard, tenant_id);
                }
                Some(allowed)
            }
            Err(err) => {
                self.shared_errors_total.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %err, "shared tenant quota unavailable; using this replica's bucket");
                None
            }
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.max_eps > 0 || self.max_bytes_per_sec > 0
    }

    #[inline]
    fn eps_capacity(&self) -> f64 {
        (self.max_eps.saturating_mul(self.burst_secs)) as f64
    }

    #[inline]
    fn bytes_capacity(&self) -> f64 {
        (self.max_bytes_per_sec.saturating_mul(self.burst_secs)) as f64
    }

    fn refill_and_get<'a>(
        &self,
        guard: &'a mut TenantQuotaInner,
        tenant_id: &str,
        now: Instant,
    ) -> &'a mut TenantBucket {
        if !guard.buckets.contains_key(tenant_id) && guard.buckets.len() >= MAX_QUOTA_TRACKED_TENANTS
        {
            // R2 D-7 (quota reset): evict the bucket holding the most tokens after refill. A full
            // bucket carries no state, so evicting it changes nothing; evicting an exhausted one
            // (the old oldest-first rule) handed a throttled tenant a fresh burst.
            let eps_cap = self.eps_capacity();
            let bytes_cap = self.bytes_capacity();
            let (eps_rate, bytes_rate) = (self.max_eps as f64, self.max_bytes_per_sec as f64);
            let fullness = |b: &TenantBucket| -> f64 {
                let el = now.saturating_duration_since(b.last_refill).as_secs_f64();
                let e = if eps_cap > 0.0 {
                    ((b.eps_tokens + el * eps_rate).min(eps_cap)) / eps_cap
                } else {
                    1.0
                };
                let y = if bytes_cap > 0.0 {
                    ((b.bytes_tokens + el * bytes_rate).min(bytes_cap)) / bytes_cap
                } else {
                    1.0
                };
                e.min(y)
            };
            if let Some(victim) = guard
                .buckets
                .iter()
                .max_by(|a, b| fullness(a.1).total_cmp(&fullness(b.1)))
                .map(|(k, _)| k.clone())
            {
                guard.buckets.remove(&victim);
            }
        }
        let eps_cap = self.eps_capacity();
        let bytes_cap = self.bytes_capacity();
        let bucket = guard
            .buckets
            .entry(tenant_id.to_string())
            .or_insert_with(|| TenantBucket {
                eps_tokens: eps_cap,
                bytes_tokens: bytes_cap,
                last_refill: now,
            });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            if self.max_eps > 0 {
                bucket.eps_tokens =
                    (bucket.eps_tokens + elapsed * (self.max_eps as f64)).min(eps_cap);
            }
            if self.max_bytes_per_sec > 0 {
                bucket.bytes_tokens = (bucket.bytes_tokens
                    + elapsed * (self.max_bytes_per_sec as f64))
                    .min(bytes_cap);
            }
            bucket.last_refill = now;
        }
        bucket
    }

    fn record_rejection(guard: &mut TenantQuotaInner, tenant_id: &str) {
        if let Some(cnt) = guard.rejected_by_tenant.get_mut(tenant_id) {
            *cnt = cnt.saturating_add(1);
        } else if guard.rejected_by_tenant.len() < MAX_PROMETHEUS_QUOTA_TENANT_LABELS {
            guard.rejected_by_tenant.insert(tenant_id.to_string(), 1);
        } else {
            guard.rejected_overflow = guard.rejected_overflow.saturating_add(1);
        }
    }

    /// Enforce per-tenant wire-byte quota BEFORE parsing (`true` = allowed).
    pub fn try_consume_bytes(&self, tenant_id: &str, bytes: usize) -> bool {
        if self.max_bytes_per_sec == 0 || bytes == 0 {
            return true;
        }
        let charge = QuotaCharge { events: 0, bytes: bytes as u64, need_event_headroom: false };
        if let Some(allowed) = self.shared_charge(tenant_id, charge) {
            return allowed;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cost = bytes as f64;
        let allowed = {
            let cap = self.bytes_capacity();
            let bucket = self.refill_and_get(&mut guard, tenant_id, now);
            // R2 D-7: a request larger than the whole burst is admitted once the bucket is full
            // and paid back as debt; before, it was rejected forever and looped pull sources.
            if bucket.bytes_tokens >= cost || (cost > cap && bucket.bytes_tokens >= cap) {
                bucket.bytes_tokens -= cost;
                true
            } else {
                false
            }
        };
        if !allowed {
            Self::record_rejection(&mut guard, tenant_id);
        }
        allowed
    }

    /// Atomically check event headroom (at least one event) and charge `bytes`; `false` changes
    /// nothing (R2 review P2-10).
    pub fn try_admit_bytes(&self, tenant_id: &str, bytes: usize) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let charge = QuotaCharge {
            events: 0,
            bytes: if self.max_bytes_per_sec > 0 { bytes as u64 } else { 0 },
            need_event_headroom: true,
        };
        if let Some(allowed) = self.shared_charge(tenant_id, charge) {
            return allowed;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cost = bytes as f64;
        let bytes_cap = self.bytes_capacity();
        let allowed = {
            let bucket = self.refill_and_get(&mut guard, tenant_id, now);
            let events_ok = self.max_eps == 0 || bucket.eps_tokens >= 1.0;
            let bytes_ok = self.max_bytes_per_sec == 0
                || bytes == 0
                || bucket.bytes_tokens >= cost
                || (cost > bytes_cap && bucket.bytes_tokens >= bytes_cap);
            if events_ok && bytes_ok {
                if self.max_bytes_per_sec > 0 {
                    bucket.bytes_tokens -= cost;
                }
                true
            } else {
                false
            }
        };
        if !allowed {
            Self::record_rejection(&mut guard, tenant_id);
        }
        allowed
    }

    /// Round 3 #9 (R2 D6): would `events` fit the tenant's bucket right now (same rule as
    /// [`Self::try_consume_events`], nothing charged)? Lets `/ingest` refuse an over-quota batch
    /// before taking a permit and parsing it. Shared state answers at charge time instead.
    pub fn events_could_fit(&self, tenant_id: &str, events: usize) -> bool {
        if self.max_eps == 0 || events == 0 || self.shared.is_some() {
            return true;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.eps_capacity();
        let bucket = self.refill_and_get(&mut guard, tenant_id, now);
        let cost = events as f64;
        let fits = bucket.eps_tokens >= cost || (cost > cap && bucket.eps_tokens >= cap);
        if !fits {
            Self::record_rejection(&mut guard, tenant_id);
        }
        fits
    }

    /// Return a byte charge for a request refused later on its event count (R2 review P2-10).
    pub fn refund_bytes(&self, tenant_id: &str, bytes: usize) {
        if self.max_bytes_per_sec == 0 || bytes == 0 {
            return;
        }
        if let Some(shared) = &self.shared {
            if shared.quota_refund_bytes(tenant_id, self.shared_limits(), bytes as u64).is_ok() {
                return;
            }
            self.shared_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.bytes_capacity();
        if let Some(b) = guard.buckets.get_mut(tenant_id) {
            b.bytes_tokens = (b.bytes_tokens + bytes as f64).min(cap);
        }
    }

    /// Pre-parse fast check ensuring the tenant still has headroom for at least 1 event.
    pub fn has_event_headroom(&self, tenant_id: &str) -> bool {
        if self.max_eps == 0 {
            return true;
        }
        let charge = QuotaCharge { events: 0, bytes: 0, need_event_headroom: true };
        if let Some(allowed) = self.shared_charge(tenant_id, charge) {
            return allowed;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let allowed = {
            let bucket = self.refill_and_get(&mut guard, tenant_id, now);
            bucket.eps_tokens >= 1.0
        };
        if !allowed {
            Self::record_rejection(&mut guard, tenant_id);
        }
        allowed
    }

    /// Enforce per-tenant EPS quota BEFORE pushing `events` into the downstream sink (`true` = allowed).
    pub fn try_consume_events(&self, tenant_id: &str, events: usize) -> bool {
        if self.max_eps == 0 || events == 0 {
            return true;
        }
        let charge = QuotaCharge { events: events as u64, bytes: 0, need_event_headroom: false };
        if let Some(allowed) = self.shared_charge(tenant_id, charge) {
            return allowed;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cost = events as f64;
        let allowed = {
            let cap = self.eps_capacity();
            let bucket = self.refill_and_get(&mut guard, tenant_id, now);
            // R2 D-7: see try_consume_bytes; an oversized batch is admitted on a full bucket.
            if bucket.eps_tokens >= cost || (cost > cap && bucket.eps_tokens >= cap) {
                bucket.eps_tokens -= cost;
                true
            } else {
                false
            }
        };
        if !allowed {
            Self::record_rejection(&mut guard, tenant_id);
        }
        allowed
    }

    /// Render bounded-cardinality `nano_ingest_tenant_quota_rejected_total{tenant_id=...}` lines.
    pub fn render_prometheus(&self, out: &mut String) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(
            out,
            "# HELP nano_ingest_tenant_quota_rejected_total Total HTTP ingest requests rejected by per-tenant EPS or byte quotas.\n\
             # TYPE nano_ingest_tenant_quota_rejected_total counter"
        );
        for (tenant, count) in &guard.rejected_by_tenant {
            let escaped = escape_prom_label(tenant);
            let _ = writeln!(
                out,
                "nano_ingest_tenant_quota_rejected_total{{tenant_id=\"{escaped}\"}} {count}"
            );
        }
        if guard.rejected_overflow > 0 {
            let _ = writeln!(
                out,
                "nano_ingest_tenant_quota_rejected_total{{tenant_id=\"__other__\"}} {}",
                guard.rejected_overflow
            );
        }
    }
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push('_'),
            c => out.push(c),
        }
    }
    out
}

/// Load a PEM certificate chain and private key and build a `tokio_rustls::TlsAcceptor`
/// for native HTTPS on the HTTP ingest listener (D9; strictly fail-closed on invalid/empty files).
pub fn build_http_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to read HTTP TLS certificate file {}: {e}",
            cert_path.display()
        )
    })?;
    if cert_bytes.is_empty() {
        anyhow::bail!(
            "HTTP TLS certificate file {} is empty (fail-closed)",
            cert_path.display()
        );
    }
    let key_bytes = std::fs::read(key_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to read HTTP TLS private key file {}: {e}",
            key_path.display()
        )
    })?;
    if key_bytes.is_empty() {
        anyhow::bail!(
            "HTTP TLS private key file {} is empty (fail-closed)",
            key_path.display()
        );
    }

    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = item.map_err(|e| {
            anyhow::anyhow!(
                "invalid PEM certificate in {}: {e}",
                cert_path.display()
            )
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        anyhow::bail!(
            "HTTP TLS certificate file {} contains 0 valid PEM certificates",
            cert_path.display()
        );
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        anyhow::anyhow!(
            "invalid PEM private key in {} (expected PKCS#8, RSA, or SEC1 EC key): {e}",
            key_path.display()
        )
    })?;

    let provider = crate::internal_tls::crypto_provider();
    let mut cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("configure safe TLS protocol versions for HTTP ingest: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("configure HTTP ingest TLS cert/key: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[derive(Clone)]
pub(crate) struct ServerState {
    pub(crate) registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    fallible_sink: Option<FallibleIngestSink>,
    sink_backpressure_probe: Option<SinkBackpressureProbe>,
    backpressure_fast_rejected: Arc<AtomicU64>,
    metrics_provider: Option<MetricsProvider>,
    storage_health_provider: Option<StorageHealthProvider>,
    liveness_health_provider: Option<StorageHealthProvider>,
    reparse_handler: Option<ReparseHandler>,
    gdpr_erase_handler: Option<GdprEraseHandler>,
    retention_update_handler: Option<RetentionUpdateHandler>,
    retention_run_handler: Option<RetentionRunHandler>,
    wal_flush_handler: Option<WalFlushNowHandler>,
    wal_commit_gen_probe: Option<WalCommitGenProbe>,
    wal_enclave_id: Option<String>,
    wal_cold_tier_prefix: Option<String>,
    wal_batch_ledger: Arc<WalBatchLedger>,
    wal_flush_mutex: Arc<tokio::sync::Mutex<()>>,
    reparse_permits: Arc<Semaphore>,
    ingest_latency: Arc<IngestLatencyHistogram>,
    sink_error_events: Arc<AtomicU64>,
    enricher: Option<Arc<IngestEnricher>>,
    enrichment_grant: EnrichmentGrant,
    enrichment_reload_handler: Option<EnrichmentReloadHandler>,
    fdr_lookups_handler: Option<FdrLookupsIngestHandler>,
    behavior_ledger: Arc<crate::storage::behavior_ledger::BehaviorLedgerHandle>,
    behavior_ledger_configured: bool,
    forge: Arc<ForgeAutoSynthesizer>,
    pub(crate) auto_parsers_dir: Option<PathBuf>,
    /// FABLE wave 1 (scenario A): Postgres revisions + delete tombstones per forged parser,
    /// so a stale push from another API replica cannot overwrite a newer revision or bring a
    /// deleted parser back.
    forge_control: Arc<ForgeControlLedger>,
    /// Revision ledger & per-key lock manager for tenant-scoped Nano Pipe VRL overrides.
    pub(crate) pipeline_control: Arc<PipelineControlStore>,
    control_state_dir: Option<PathBuf>,
    control_state_lock: Arc<StdMutex<()>>,
    otel_store: Option<Arc<OtelStore>>,
    ingest_tokens: Arc<Vec<String>>,
    dynamic_tokens: Arc<DynamicIngestTokenStore>,
    pause_gate: Arc<IngestPauseGate>,
    syslog_udp_addr: Option<String>,
    syslog_tcp_addr: Option<String>,
    vector_native_addr: Option<String>,
    vector_native_metrics: Option<Arc<VectorV2Metrics>>,
    vector_native_live: Option<Arc<VectorNativeLiveHandle>>,
    syslog_metrics: Arc<Vec<Arc<crate::ingest::syslog::SyslogMetrics>>>,
    allow_unauthenticated_ingest: bool,
    internal_control_token: Option<String>,
    fdr_lookups_token: Option<String>,
    internal_admin_token: Option<String>,
    allow_unauthenticated_internal: bool,
    allow_static_key_tenant_header: bool,
    disk_pressure: Option<Arc<DiskPressureStatus>>,
    tier0_engine: Arc<Tier0DetectionEngine>,
    tier0_ring: Arc<Tier0SignalRingBuffer>,
    tier0_breaker: Arc<Tier0RuleFloodBreaker>,
    max_body_bytes: usize,
    max_records_per_request: usize,
    request_timeout: Duration,
    rejected_connections: Arc<AtomicU64>,
    shard_id: u16,
    inflight_limiter: Arc<IngestInflightLimiter>,
    /// R1/R2 C4 (Wave 6C): bytes reserved for request bodies BEFORE they are read, in KiB
    /// permits. Handlers take `Bytes`, so axum buffers the whole body before the per-tenant
    /// limiter runs; without this, every open connection could hold `max_body_bytes`.
    body_buffer_budget: Arc<Semaphore>,
    body_buffer_budget_kib: usize,
    body_buffer_refused: Arc<AtomicU64>,
    forge_permits: Arc<IngestInflightLimiter>,
    /// R2 bug 1: promotes (local re-verify + hot-swap) have their own pool, apart from the
    /// LLM synth / repair permits, so a long synthesis never makes a promote fail. Same size and
    /// per-tenant share as `forge_permits`; a promote may wait up to
    /// [`FORGE_PROMOTE_PERMIT_WAIT`] for one.
    forge_promote_permits: Arc<IngestInflightLimiter>,
    forge_promote_waiters: Arc<AtomicUsize>,
    idempotency_cache: Arc<IdempotencyCache>,
    tenant_quota: Arc<TenantQuotaLimiter>,
    direct_ocsf_metrics: Arc<direct_ocsf::Metrics>,
    /// R3-a1-1: `NANO_OTLP_EDGE_KEY`, the key the nginx front door's OTLP identity assertions
    /// are signed with (see [`verify_otlp_edge_assertion`]).
    otlp_edge_key: Option<String>,
    /// Resolved `nano/spool` data directory for proactive headroom telemetry.
    headroom_data_dir: Option<PathBuf>,
    /// Resolved scratch/spill directory for proactive headroom telemetry.
    headroom_scratch_dir: Option<PathBuf>,
    /// Optional custom headroom provider overriding filesystem/procfs sampling.
    headroom_provider: Option<SpoolHeadroomProvider>,
    /// Optional PG control-plane boot hydration readiness gate (Multi-VM HPA).
    control_plane_hydrated: Option<Arc<AtomicBool>>,
    /// Optional graceful-shutdown drain flag flipped on `SIGTERM`.
    draining: Option<Arc<AtomicBool>>,
    /// Short-TTL cache coalescing concurrent `/health` and `/metrics` headroom filesystem probes.
    headroom_cache: Arc<tokio::sync::Mutex<Option<(Instant, SpoolHeadroomSnapshot)>>>,
    /// Optional bounded in-memory hot-tail `.seg` chunk ring (`NAN-6224`).
    hot_tail_ring: Option<Arc<crate::storage::hot_tail::HotTailRing>>,
}

impl ServerState {
    #[inline]
    fn authenticate_ingest(&self, headers: &HeaderMap) -> Option<AuthenticatedIngestCaller> {
        self.dynamic_tokens.authenticate_headers(
            headers,
            &self.ingest_tokens,
            self.allow_unauthenticated_ingest,
        )
    }

    /// Authenticate an OTLP request: an ingest token, or (R3-a1-1) a valid identity assertion
    /// from the nginx front door, which bound the credential to its source route.
    fn authenticate_otlp(&self, headers: &HeaderMap) -> Option<AuthenticatedIngestCaller> {
        if let Some(auth) = self.authenticate_ingest(headers) {
            return Some(auth);
        }
        let key = self.otlp_edge_key.as_deref()?;
        let route = verify_otlp_edge_assertion(key, headers, chrono::Utc::now().timestamp())?;
        let credential_id = headers
            .get("x-nano-credential-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Some(AuthenticatedIngestCaller {
            principal: IngestPrincipal::DynamicToken {
                credential_id,
                bound_tenant_id: None,
                bound_source_type: (!route.is_empty()).then_some(route),
                policy: IngestTokenPolicy::default(),
            },
        })
    }

    /// Resolve the authoritative tenant scope for an authenticated ingest request (NAN-6089, P2-1):
    ///
    /// 1. If authenticated via a tenant-bound [`DynamicIngestToken`] (`bound_tenant_id = Some(t)`),
    ///    ALWAYS enforce `t` and fail closed (`Err(())` -> HTTP `403 Forbidden`) when a caller
    ///    passes a mismatching `X-Tenant-Id` header attempting cross-tenant spoofing.
    /// 2. If authenticated via [`IngestPrincipal::StaticKey`], default to `NANO_ENCLAVE_ID` ->
    ///    `NANO_TENANT_ID` -> [`DEFAULT_TENANT_ID`] unless either explicit internal-control token
    ///    auth succeeded OR `NANO_ALLOW_STATIC_KEY_TENANT_HEADER=true` (`allow_static_key_tenant_header`).
    /// 3. Otherwise (unscoped dynamic or explicit unauthenticated test mode), honor `X-Tenant-Id`
    ///    ONLY when `trusted_internal` (`authorize_internal`) succeeded.
    fn resolve_ingest_tenant(
        &self,
        headers: &HeaderMap,
        auth: &AuthenticatedIngestCaller,
        trusted_internal: bool,
    ) -> Result<String, ()> {
        match &auth.principal {
            IngestPrincipal::DynamicToken {
                bound_tenant_id: Some(bound),
                ..
            } => {
                for raw_val in headers.get_all("x-tenant-id") {
                    let Ok(val_str) = raw_val.to_str() else {
                        return Err(());
                    };
                    let trimmed = val_str.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(bound.as_str()) {
                        return Err(());
                    }
                }
                Ok(bound.trim().to_ascii_lowercase())
            }
            IngestPrincipal::StaticKey => {
                let explicit_internal = self.internal_control_token.is_some() && trusted_internal;
                Ok(extract_tenant_header(
                    headers,
                    explicit_internal || self.allow_static_key_tenant_header,
                ))
            }
            IngestPrincipal::DynamicToken {
                bound_tenant_id: None,
                ..
            }
            | IngestPrincipal::Unauthenticated => Ok(extract_tenant_header(headers, trusted_internal)),
        }
    }

    #[inline]
    fn is_ingestion_paused(&self) -> bool {
        self.pause_gate.is_paused()
    }

    #[inline]
    pub(crate) fn static_key_ignores_tenant_header(&self) -> bool {
        !self.ingest_tokens.is_empty() && !self.allow_static_key_tenant_header
    }

    #[inline]
    pub(crate) fn authorize_internal(&self, headers: &HeaderMap) -> bool {
        verify_internal_control_token(
            headers,
            self.internal_control_token.as_deref(),
            self.allow_unauthenticated_internal,
        )
    }

    /// Fail-closed internal control auth for `POST /internal/wal/ingest-batch`:
    /// accepts `X-Nano-Internal-Token` (via [`Self::authorize_internal`]) OR
    /// `Authorization: Bearer <NANO_INTERNAL_CONTROL_TOKEN>` in constant time.
    /// Fails closed whenever `internal_control_token` is unset unless
    /// `allow_unauthenticated_internal` is explicitly `true`.
    #[inline]
    fn authorize_wal_internal(&self, headers: &HeaderMap) -> bool {
        if self.authorize_internal(headers) {
            return true;
        }
        let Some(expected) = self.internal_control_token.as_deref() else {
            return false;
        };
        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let trimmed = auth.trim();
            if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
                if scheme.eq_ignore_ascii_case("bearer") {
                    let tok = rest.trim();
                    if !tok.is_empty() && constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Narrow-scope auth for `POST /internal/entity-directory/fdr-lookups` (P1-12):
    /// accepts dedicated `NANO_FDR_LOOKUPS_TOKEN` OR falls back to `NANO_INTERNAL_CONTROL_TOKEN`.
    /// Fails closed when neither is configured unless `allow_unauthenticated_internal` is true.
    /// Holding ONLY `NANO_FDR_LOOKUPS_TOKEN` never authorizes any other `/internal/*` route!
    #[inline]
    pub(crate) fn authorize_fdr_lookups(&self, headers: &HeaderMap) -> bool {
        if self.fdr_lookups_token.is_none() && self.internal_control_token.is_none() {
            return self.allow_unauthenticated_internal;
        }
        if let Some(expected) = self.fdr_lookups_token.as_deref() {
            if verify_internal_control_token(headers, Some(expected), false) {
                return true;
            }
        }
        if let Some(expected) = self.internal_control_token.as_deref() {
            if verify_internal_control_token(headers, Some(expected), false) {
                return true;
            }
        }
        false
    }

    /// True ONLY when the caller presented an explicit valid internal control token header
    /// (ignoring `allow_unauthenticated_internal` so test servers still exercise external
    /// backpressure paths while production internal control-plane writers keep `+25%` headroom).
    #[inline]
    fn has_explicit_internal_token(&self, headers: &HeaderMap) -> bool {
        verify_internal_control_token(headers, self.internal_control_token.as_deref(), false)
    }

    /// True when the downstream ingest flusher has reached its in-memory buffer ceiling.
    #[inline]
    fn is_sink_backpressured(&self) -> bool {
        self.sink_backpressure_probe.as_ref().is_some_and(|p| p())
    }

    /// Accept either the internal control token (`X-Nano-Internal-Token` or
    /// `X-Nano-Internal-Control-Token` matching `NANO_INTERNAL_CONTROL_TOKEN`) OR the internal
    /// admin token (`X-Nano-Internal-Admin-Token` matching `NANO_INTERNAL_ADMIN_TOKEN`).
    /// Strictly fail-closed when neither token is configured unless `allow_unauthenticated_internal`.
    fn authorize_internal_control_or_admin(&self, headers: &HeaderMap) -> bool {
        if self.internal_control_token.is_none() && self.internal_admin_token.is_none() {
            return self.allow_unauthenticated_internal;
        }
        if let Some(expected) = self.internal_control_token.as_deref() {
            if verify_internal_control_token(headers, Some(expected), false) {
                return true;
            }
            if let Some(alt) = headers
                .get("x-nano-internal-control-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if constant_time_eq(alt.as_bytes(), expected.as_bytes()) {
                    return true;
                }
            }
        }
        if let Some(expected_admin) = self.internal_admin_token.as_deref() {
            if let Some(presented) = headers
                .get(INTERNAL_ADMIN_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if constant_time_eq(presented.as_bytes(), expected_admin.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }

    /// Wave 6B (R3-a3-10): admin scope for `POST /internal/storage/gdpr/erase`. The control
    /// token is not enough; a caller must present `X-Nano-Internal-Admin-Token` matching
    /// `NANO_INTERNAL_ADMIN_TOKEN`. An older API that sends only the control token gets 403
    /// with `admin_scope_required`, so the mismatch is visible in its job errors.
    fn authorize_internal_admin(&self, headers: &HeaderMap) -> std::result::Result<(), (StatusCode, Json<JsonValue>)> {
        let Some(expected) = self.internal_admin_token.as_deref() else {
            if self.allow_unauthenticated_internal && self.internal_control_token.is_none() {
                return Ok(());
            }
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "admin_token_not_configured",
                    "message": format!("this route needs {INTERNAL_ADMIN_TOKEN_ENV} on this node and the same value in {INTERNAL_ADMIN_TOKEN_HEADER} from the caller; the internal control token is not accepted"),
                })),
            ));
        };
        let presented = headers
            .get(INTERNAL_ADMIN_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if !presented.is_empty() && crate::ingest::otlp::constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            return Ok(());
        }
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "admin_scope_required",
                "message": format!("present the admin token in {INTERNAL_ADMIN_TOKEN_HEADER} (the control token alone is not accepted on this route)"),
            })),
        ))
    }

    /// Gate `/stats` & `/metrics` behind `NANO_INTERNAL_CONTROL_TOKEN` (Carbon-05 P2-11:
    /// fail closed when `allow_unauthenticated_internal` is false and no token is configured;
    /// Carbon-40 P1-3: also accept `Authorization: Bearer <internal_control_token>` for Prometheus).
    #[inline]
    fn authorize_telemetry(&self, headers: &HeaderMap) -> bool {
        if self.allow_unauthenticated_internal {
            return true;
        }
        let Some(expected) = self.internal_control_token.as_deref() else {
            return false;
        };
        if verify_internal_control_token(headers, Some(expected), false) {
            return true;
        }
        if let Some(bearer) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .map(str::trim)
        {
            return constant_time_eq(bearer.as_bytes(), expected.as_bytes());
        }
        false
    }

    #[inline]
    fn is_disk_backpressured(&self) -> bool {
        self.disk_pressure
            .as_ref()
            .is_some_and(|dp| dp.is_ingest_backpressured())
    }

    #[cfg(test)]
    fn try_acquire(&self, tenant_id: &str, body_len: usize) -> Option<InflightGuard> {
        self.inflight_limiter.try_acquire_for(tenant_id, body_len)
    }

    async fn acquire_for(&self, tenant_id: &str, body_len: usize) -> Option<InflightGuard> {
        self.inflight_limiter
            .acquire_for_with_timeout(tenant_id, body_len, self.inflight_limiter.admission_wait())
            .await
    }

    /// [`Self::acquire_for`] for requests whose events go to the log flusher: also reserves their
    /// room in its buffer, so a batch that cannot be kept is refused before it is parsed.
    async fn acquire_for_logs(&self, tenant_id: &str, body_len: usize, headers: &HeaderMap) -> Option<InflightGuard> {
        let mut guard = self.acquire_for(tenant_id, body_len).await?;
        let privileged = self.has_explicit_internal_token(headers);
        self.inflight_limiter
            .reserve_sink_buffer(&mut guard, body_len, privileged)
            .then_some(guard)
    }
}

/// Audience the front door's OTLP assertions are minted for (nanosiem-core
/// `ingest_tokens::otlp_identity_assertion`).
const OTLP_EDGE_ASSERTION_AUDIENCE: &str = "vector-otlp-logs";
/// Longest remaining lifetime accepted on an assertion (the minting side uses 120 s).
const OTLP_EDGE_ASSERTION_MAX_TTL_SECS: i64 = 300;

/// R3-a1-1: verify `X-Nano-Identity-Assertion: <expires>.<hex HMAC-SHA256>` over
/// `nanosiem.otlp-identity.v2|vector-otlp-logs|<X-Nano-Credential-Id>|<X-Nano-Source-Route>|<expires>`
/// keyed by `NANO_OTLP_EDGE_KEY`, exactly as Vector's OTLP lane does. Returns the source route
/// on success; `None` when any header is missing, the MAC differs (constant-time compare), or the
/// assertion is expired or claims an implausibly long lifetime.
pub(crate) fn verify_otlp_edge_assertion(key: &str, headers: &HeaderMap, now_secs: i64) -> Option<String> {
    use hmac::{KeyInit, Mac};
    let one = |name: &str| -> Option<String> {
        let mut vals = headers.get_all(name).iter();
        let v = vals.next()?.to_str().ok()?.trim().to_string();
        if vals.next().is_some() {
            return None;
        }
        Some(v)
    };
    let credential = one("x-nano-credential-id")?;
    let route = one("x-nano-source-route").unwrap_or_default();
    let assertion = one("x-nano-identity-assertion")?;
    let (expires_s, mac_hex) = assertion.split_once('.')?;
    let expires: i64 = expires_s.parse().ok()?;
    if credential.is_empty() || expires < now_secs || expires > now_secs + OTLP_EDGE_ASSERTION_MAX_TTL_SECS {
        return None;
    }
    let mac_bytes = (0..mac_hex.len())
        .step_by(2)
        .map(|i| mac_hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect::<Option<Vec<u8>>>()?;
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key.as_bytes()).ok()?;
    mac.update(
        format!("nanosiem.otlp-identity.v2|{OTLP_EDGE_ASSERTION_AUDIENCE}|{credential}|{route}|{expires}").as_bytes(),
    );
    mac.verify_slice(&mac_bytes).ok()?;
    Some(route)
}

fn ingest_unauthorized_response() -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(IngestResponse::standard("Invalid token", 4, 0, 0, 0, 0)),
    )
}

fn disk_backpressure_response() -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(IngestResponse::standard(
            "Ingest paused due to disk pressure",
            9,
            0,
            0,
            0,
            0,
        )),
    )
}

fn backpressure_response() -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(IngestResponse::standard("Server is busy", 9, 0, 0, 0, 0)),
    )
}

fn tenant_quota_exceeded_response() -> axum::response::Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, "1")],
        Json(IngestResponse::standard(
            "Tenant ingest quota exceeded",
            9,
            0,
            0,
            0,
            0,
        )),
    )
        .into_response()
}

fn otlp_tenant_quota_exceeded_response() -> axum::response::Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, "1")],
        Json(serde_json::json!({
            "code": 8,
            "message": "Tenant ingest quota exceeded",
        })),
    )
        .into_response()
}

/// HTTP 409 for an `Idempotency-Key` reused with a different body, or still being written
/// (round 3 #4).
fn idempotency_conflict_response(in_flight: bool) -> axum::response::Response {
    let message = if in_flight {
        "A request with this Idempotency-Key is still being written; retry shortly"
    } else {
        "This Idempotency-Key was already used with a different request body"
    };
    let mut resp = (
        StatusCode::CONFLICT,
        Json(serde_json::json!({ "text": message, "code": 409, "accepted": 0 })),
    )
        .into_response();
    if in_flight {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from_static("1"));
    }
    resp
}

/// Default most (class, UTC day) buckets one ingest request may span (round 3 #9).
pub const DEFAULT_MAX_BUCKETS_PER_REQUEST: usize = 256;

/// `NANO_INGEST_MAX_BUCKETS_PER_REQUEST` (`0` disables).
pub(crate) fn max_buckets_per_request() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("NANO_INGEST_MAX_BUCKETS_PER_REQUEST")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_MAX_BUCKETS_PER_REQUEST)
    })
}

pub(crate) fn distinct_class_day_buckets(records: &[OcsfRecord]) -> usize {
    records
        .iter()
        .map(|r| (r.class_uid, r.event_time_ms.div_euclid(86_400_000)))
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// R3-a2-6: for a stream with no request to refuse (syslog), keep the records of the first
/// `max` (class, UTC day) buckets in arrival order and drop the rest. Returns how many were
/// dropped.
pub(crate) fn drop_records_past_bucket_cap(records: &mut Vec<OcsfRecord>, max: usize) -> usize {
    if max == 0 || records.len() <= max {
        return 0;
    }
    let mut seen = std::collections::HashSet::new();
    let before = records.len();
    records.retain(|r| {
        let b = (r.class_uid, r.event_time_ms.div_euclid(86_400_000));
        if seen.contains(&b) {
            return true;
        }
        if seen.len() < max {
            seen.insert(b);
            return true;
        }
        false
    });
    before - records.len()
}

/// Wave 4B: the line count is an event estimate only for NDJSON. A pretty-printed JSON object
/// or array spans many lines but is one batch (`{` or `[` alone on the first line), and plain
/// text formats are not one event per line either, so they skip the pre-parse estimate.
fn looks_like_ndjson(body: &[u8]) -> bool {
    // R3-a2-9: a UTF-8 byte order mark before the first object hid NDJSON from the estimate.
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    body.split(|&b| b == b'\n')
        .map(|l| l.trim_ascii())
        .find(|l| !l.is_empty())
        .is_some_and(|l| l.len() >= 2 && l[0] == b'{' && l[l.len() - 1] == b'}')
}

/// Upper bound on the events in an NDJSON body: its non-blank lines. Never more than the
/// parser will accept, so the pre-parse quota check cannot refuse a batch that would fit.
fn bytecount_newlines(body: &[u8]) -> usize {
    body.split(|&b| b == b'\n')
        .filter(|line| line.iter().any(|b| !b.is_ascii_whitespace()))
        .count()
}

fn deduplicated_ingest_response(original_accepted: usize) -> axum::response::Response {
    (
        StatusCode::OK,
        Json(IngestResponse {
            text: "Success".to_string(),
            code: 0,
            accepted: 0,
            unknown_quarantined: 0,
            malformed_events: 0,
            oversize_rejected_events: 0,
            pipeline_dropped_events: 0,
            deduplicated: true,
            original_accepted: Some(original_accepted),
        }),
    )
        .into_response()
}

fn deduplicated_otlp_response(original_accepted: usize) -> axum::response::Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "accepted": 0,
            "deduplicated": true,
            "original_accepted": original_accepted,
            "code": 0,
            "text": "Success",
        })),
    )
        .into_response()
}

fn bad_idempotency_header_response(msg: &str) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(IngestResponse::standard(msg, 6, 0, 0, 0, 0)),
    )
        .into_response()
}

fn otlp_bad_idempotency_header_response(msg: &str) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "code": 400,
            "message": msg,
        })),
    )
        .into_response()
}

fn sink_backpressure_response(err: &anyhow::Error) -> (StatusCode, Json<IngestResponse>) {
    let msg = err.to_string();
    if msg.starts_with("OVERLOADED:") {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(IngestResponse::standard(
                "Server is busy",
                9,
                0,
                0,
                0,
                0,
            )),
        );
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(IngestResponse::standard(
            format!("Ingest sink backpressure/write failed: {err}"),
            9,
            0,
            0,
            0,
            0,
        )),
    )
}

fn replay_forbidden_response() -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::FORBIDDEN,
        Json(IngestResponse::standard(
            "Forbidden: X-Nano-Replay requires valid X-Nano-Internal-Token",
            4,
            0,
            0,
            0,
            0,
        )),
    )
}

fn otlp_replay_forbidden_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "code": 7,
            "message": "Forbidden: X-Nano-Replay requires valid X-Nano-Internal-Token",
        })),
    )
}

fn tenant_forbidden_response() -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::FORBIDDEN,
        Json(IngestResponse::standard(
            "Forbidden: X-Tenant-Id does not match token tenant scope",
            4,
            0,
            0,
            0,
            0,
        )),
    )
}

fn otlp_tenant_forbidden_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "code": 7,
            "message": "Forbidden: X-Tenant-Id does not match token tenant scope",
        })),
    )
}

/// Body of `PUT /internal/sources/timezones` (round 3 #13): the full source_type -> zone map
/// from `log_sources.timezone` (IANA name or fixed offset). Replaces the previous map.
#[derive(Debug, Deserialize)]
struct SourceTimezonesRequest {
    #[serde(default)]
    timezones: HashMap<String, String>,
}

/// `PUT /internal/sources/timezones`: apply the API's per-source device-clock zones so zone-less
/// timestamps from those sources are stored in true UTC. All-or-nothing: 422 lists any zone
/// this node does not recognize and leaves the current map in place.
async fn handle_put_source_timezones(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<SourceTimezonesRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if req.timezones.len() > 10_000 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "at most 10000 source timezones" })),
        );
    }
    match state.registry.set_source_timezones(&req.timezones) {
        Ok(applied) => {
            // Round 3 a6-16: keep the map across restarts. A write failure is logged and
            // reported; the zones are applied in memory either way.
            let mut persisted = None;
            if let Some(dir) = state.control_state_dir.clone() {
                let registry = Arc::clone(&state.registry);
                persisted = Some(
                    match tokio::task::spawn_blocking(move || {
                        // Read and write under one lock so concurrent PUTs cannot leave an
                        // older map on disk than in memory.
                        static PERSIST: std::sync::Mutex<()> = std::sync::Mutex::new(());
                        let _g = PERSIST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        persist_source_timezones_atomic(&dir, &registry.source_timezone_specs())
                    })
                    .await
                    {
                        Ok(Ok(_)) => true,
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "failed to persist source timezones");
                            false
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "source timezone persist task failed");
                            false
                        }
                    },
                );
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({ "applied": applied, "persisted": persisted })),
            )
        }
        Err(bad) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": "unrecognized timezone",
                "rejected": bad.iter().map(|(st, tz)| serde_json::json!({ "source_type": st, "timezone": tz })).collect::<Vec<_>>(),
            })),
        ),
    }
}

/// `GET /internal/sources/timezones?source_type=x`: the zone in effect for one source type.
async fn handle_get_source_timezones(
    State(state): State<ServerState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let st = q.get("source_type").map(String::as_str).unwrap_or("");
    let tz = state.registry.source_timezone(st).map(|t| format!("{t:?}"));
    (StatusCode::OK, Json(serde_json::json!({ "source_type": st, "timezone": tz })))
}

pub(crate) fn internal_unauthorized_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "Unauthorized: invalid or missing X-Nano-Internal-Token"
        })),
    )
}

fn ingest_paused_response(reason: Option<String>) -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "ingestion paused",
            "reason": reason,
        })),
    )
        .into_response()
}

fn ingest_startup_not_hydrated_response(is_otlp: bool) -> axum::response::Response {
    let mut resp = if is_otlp {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "code": 14,
                "message": "ingestion unavailable: awaiting initial control-plane hydration",
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "ingestion unavailable: awaiting initial control-plane hydration",
                "reason": "startup_control_plane_hydration_pending",
            })),
        )
            .into_response()
    };
    resp.headers_mut().insert(
        header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    resp
}

/// OTLP routes answer in OTLP's error shape and also accept the front door's identity assertion.
/// `/v1/direct-ocsf` shares the `/v1/` prefix but is not OTLP: only an ingest token opens it.
fn is_otlp_path(path: &str) -> bool {
    path.starts_with("/otlp/") || (path.starts_with("/v1/") && path != direct_ocsf::PATH)
}

fn is_otlp_traces_or_metrics_path(path: &str) -> bool {
    matches!(
        path,
        "/otlp/v1/traces" | "/otlp/v1/metrics" | "/v1/traces" | "/v1/metrics"
    )
}

async fn require_ingest_auth_and_pressure(
    State(state): State<ServerState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path();
    let is_otlp = is_otlp_path(path);
    let is_otlp_traces_or_metrics = is_otlp_traces_or_metrics_path(path);
    // R3-a1-1: OTLP paths also accept the front door's signed identity assertion.
    let caller = if is_otlp {
        state.authenticate_otlp(req.headers())
    } else {
        state.authenticate_ingest(req.headers())
    };
    let Some(caller) = caller else {
        return if is_otlp {
            otlp_unauthorized_response().into_response()
        } else {
            ingest_unauthorized_response().into_response()
        };
    };
    // P1-27: Fail closed on direct per-ordinal data writes until initial control-plane
    // hydration (including persisted PG ingestion pause state) has completed.
    let startup_hydrated = state.pause_gate.is_startup_hydrated()
        && state
            .control_plane_hydrated
            .as_ref()
            .is_none_or(|flag| flag.load(Ordering::Acquire));
    if !startup_hydrated {
        return ingest_startup_not_hydrated_response(is_otlp);
    }
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return if is_otlp {
            otlp_disk_backpressure_response().into_response()
        } else {
            disk_backpressure_response().into_response()
        };
    }
    // rc.14: Fast-reject external traffic BEFORE reading/decompressing/parsing HTTP bodies when
    // either the downstream OCSF log flusher buffer is already at capacity (skipped for OTLP
    // traces/metrics which write to `otel_store`, not the log flusher) OR this tenant's active +
    // waiter permits are saturated — eliminating retry-churn goodput collapse under single-pod
    // oversubscription while preserving idle-tenant reserve permits and `+25%` emergency headroom
    // for explicit `X-Nano-Internal-Token` control-plane callers (`audit` / `signals`).
    let explicit_internal = state.has_explicit_internal_token(req.headers());
    if !explicit_internal {
        if let Ok(tenant_id) = state.resolve_ingest_tenant(req.headers(), &caller, false) {
            let log_sink_bp = !is_otlp_traces_or_metrics && state.is_sink_backpressured();
            let permits_saturated = state.inflight_limiter.is_saturated_for_tenant(&tenant_id);
            if log_sink_bp || permits_saturated {
                state
                    .backpressure_fast_rejected
                    .fetch_add(1, Ordering::Relaxed);
                let mut resp = if is_otlp {
                    otlp_backpressure_response().into_response()
                } else {
                    backpressure_response().into_response()
                };
                resp.headers_mut().insert(
                    header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("1"),
                );
                return resp;
            }
        }
    }
    // R1/R2 C4 (Wave 6C): reserve the body's bytes before axum reads it. A body with a
    // Content-Length reserves that (capped at the body limit); a chunked body reserves the body
    // limit. Refused (429, retryable) when the budget is used up; held until the response.
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok());
    let reserve_kib = body_reservation_kib(declared, state.max_body_bytes, state.body_buffer_budget_kib);
    let Ok(_body_permit) = Arc::clone(&state.body_buffer_budget).try_acquire_many_owned(reserve_kib) else {
        state.body_buffer_refused.fetch_add(1, Ordering::Relaxed);
        let mut resp = if is_otlp {
            otlp_backpressure_response().into_response()
        } else {
            backpressure_response().into_response()
        };
        resp.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
        return resp;
    };
    if let Some(cred_id) = caller.credential_id() {
        state.dynamic_tokens.record_credential_request(cred_id);
    }
    // NAN-6235: pass the already-verified caller to the downstream handler via request extensions
    // so handlers avoid a second SHA-256 + RwLock token check per HTTP POST.
    req.extensions_mut()
        .insert(VerifiedIngestCaller { caller, is_otlp });
    let started = Instant::now();
    let mut resp = next.run(req).await;
    if resp.status() == StatusCode::TOO_MANY_REQUESTS
        && !resp.headers().contains_key(header::RETRY_AFTER)
    {
        resp.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    state.ingest_latency.observe(started.elapsed());
    resp
}

/// Escape a Prometheus label value.
fn prom_label(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// Linux: per-network-namespace UDP counters from `/proc/net/snmp` (`Udp:` header and value
/// lines). In a container that is the container's own namespace.
fn read_proc_net_snmp_udp() -> Option<std::collections::HashMap<String, u64>> {
    let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut udp = text.lines().filter(|l| l.starts_with("Udp:"));
    let names: Vec<&str> = udp.next()?.split_whitespace().skip(1).collect();
    let vals: Vec<u64> = udp.next()?.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    Some(names.into_iter().map(str::to_string).zip(vals).collect())
}

/// R2 D7 / D12 / D13 (Wave 6C): per-parser event counts, slow-VRL guard counters, the syslog
/// listeners' receive and drop counters, and the kernel's UDP receive-buffer drops.
fn render_wave6c_ingest_metrics(
    out: &mut String,
    state: &ServerState,
    stats: &crate::ingest::registry::RegistryStats,
) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "# HELP nano_ingest_parser_events_total Events parsed per parser (VRL success).\n# TYPE nano_ingest_parser_events_total counter");
    for (parser, n) in &stats.per_parser_counts {
        let _ = writeln!(out, "nano_ingest_parser_events_total{{parser=\"{}\"}} {n}", prom_label(parser));
    }
    let _ = writeln!(
        out,
        "# HELP nano_ingest_vrl_slow_events_total Events whose parser VRL ran longer than NANO_OCSF_VRL_SLOW_EVENT_MS.\n\
         # TYPE nano_ingest_vrl_slow_events_total counter\n\
         nano_ingest_vrl_slow_events_total {}\n\
         # HELP nano_ingest_vrl_breaker_skipped_events_total Events kept raw in quarantine because their parser's slow-VRL breaker was open.\n\
         # TYPE nano_ingest_vrl_breaker_skipped_events_total counter\n\
         nano_ingest_vrl_breaker_skipped_events_total {}\n\
         # HELP nano_ingest_vrl_breaker_trips_total Times a parser's slow-VRL breaker opened.\n\
         # TYPE nano_ingest_vrl_breaker_trips_total counter\n\
         nano_ingest_vrl_breaker_trips_total {}",
        stats.vrl_slow_events, stats.vrl_breaker_skipped_events, stats.vrl_breaker_trips
    );
    if !state.syslog_metrics.is_empty() {
        let mut sum = crate::ingest::syslog::SyslogMetricsSnapshot::default();
        for m in state.syslog_metrics.iter() {
            let s = m.snapshot();
            sum.udp_received += s.udp_received;
            sum.tcp_received += s.tcp_received;
            sum.accepted_events += s.accepted_events;
            sum.dropped_paused += s.dropped_paused;
            sum.dropped_backpressure += s.dropped_backpressure;
            sum.dropped_oversize += s.dropped_oversize;
            sum.sink_errors += s.sink_errors;
            sum.dropped_bucket_cap += s.dropped_bucket_cap;
        }
        let _ = writeln!(
            out,
            "# HELP nano_syslog_received_total Syslog datagrams (udp) or frames (tcp) received.\n\
             # TYPE nano_syslog_received_total counter\n\
             nano_syslog_received_total{{transport=\"udp\"}} {}\n\
             nano_syslog_received_total{{transport=\"tcp\"}} {}\n\
             # HELP nano_syslog_accepted_events_total Syslog events handed to storage.\n\
             # TYPE nano_syslog_accepted_events_total counter\n\
             nano_syslog_accepted_events_total {}\n\
             # HELP nano_syslog_dropped_total Syslog messages dropped by nanostore, by reason.\n\
             # TYPE nano_syslog_dropped_total counter\n\
             nano_syslog_dropped_total{{reason=\"paused\"}} {}\n\
             nano_syslog_dropped_total{{reason=\"backpressure\"}} {}\n\
             nano_syslog_dropped_total{{reason=\"oversize\"}} {}\n\
             nano_syslog_dropped_total{{reason=\"bucket_cap\"}} {}\n\
             # HELP nano_syslog_sink_errors_total Syslog batches the storage sink refused.\n\
             # TYPE nano_syslog_sink_errors_total counter\n\
             nano_syslog_sink_errors_total {}",
            sum.udp_received,
            sum.tcp_received,
            sum.accepted_events,
            sum.dropped_paused,
            sum.dropped_backpressure,
            sum.dropped_oversize,
            sum.dropped_bucket_cap,
            sum.sink_errors,
        );
    }
    if let Some(udp) = read_proc_net_snmp_udp() {
        let get = |k: &str| udp.get(k).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "# HELP nano_udp_kernel_rcvbuf_errors_total UDP datagrams the kernel dropped because a socket receive buffer was full (this network namespace).\n\
             # TYPE nano_udp_kernel_rcvbuf_errors_total counter\n\
             nano_udp_kernel_rcvbuf_errors_total {}\n\
             # HELP nano_udp_kernel_in_errors_total UDP datagrams the kernel could not deliver (this network namespace).\n\
             # TYPE nano_udp_kernel_in_errors_total counter\n\
             nano_udp_kernel_in_errors_total {}",
            get("RcvbufErrors"),
            get("InErrors")
        );
    }
}

/// KiB to reserve for a request body before it is read (C4): the declared length, or the body
/// limit when none is declared, never more than the body limit or the whole budget, at least 1.
fn body_reservation_kib(declared: Option<usize>, max_body_bytes: usize, budget_kib: usize) -> u32 {
    let bytes = declared.unwrap_or(max_body_bytes).min(max_body_bytes);
    let kib = bytes.div_ceil(1024).clamp(1, budget_kib.max(1));
    u32::try_from(kib).unwrap_or(u32::MAX)
}

fn ingest_request_timeout_response(is_otlp: bool, timeout: Duration) -> axum::response::Response {
    if is_otlp {
        (
            StatusCode::REQUEST_TIMEOUT,
            Json(serde_json::json!({
                "code": 4,
                "message": format!("Ingest request timed out after {}ms", timeout.as_millis()),
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::REQUEST_TIMEOUT,
            Json(IngestResponse::standard(
                format!("Request Timeout after {}ms", timeout.as_millis()),
                9,
                0,
                0,
                0,
                0,
            )),
        )
            .into_response()
    }
}

fn max_records_exceeded_response(max_records: usize) -> (StatusCode, Json<IngestResponse>) {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(IngestResponse::standard(
            format!(
                "Payload Too Large: request exceeds max_records_per_request limit of {max_records}"
            ),
            15,
            0,
            0,
            0,
            0,
        )),
    )
}

async fn enforce_ingest_request_timeout(
    State(state): State<ServerState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_otlp = is_otlp_path(req.uri().path());
    let timeout = state.request_timeout;
    let mut resp = match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            tracing::warn!(
                timeout_ms = timeout.as_millis() as u64,
                is_otlp,
                "HTTP ingest request exceeded read/processing timeout; returning 408"
            );
            ingest_request_timeout_response(is_otlp, timeout)
        }
    };
    if state
        .draining
        .as_ref()
        .is_some_and(|d| d.load(Ordering::Acquire))
    {
        // Ask upstream keepalive pools (e.g. Nginx edge `keepalive 32`) to close and rotate to
        // a healthy replica during preStop/SIGTERM draining without triggering 502s on POST.
        resp.headers_mut().insert(
            axum::http::header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// TCP stream wrapper holding an active connection semaphore permit and enforcing a Slowloris
/// header read timeout while HTTP request headers (`\r\n\r\n`) are still incomplete (C4).
struct PermitTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    header_read_timeout: Duration,
    requests_seen: bool,
    bytes_since_write: usize,
    header_end_state: u8,
    header_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl PermitTcpStream {
    fn new(inner: TcpStream, permit: OwnedSemaphorePermit, header_read_timeout: Duration) -> Self {
        Self {
            inner,
            _permit: permit,
            header_read_timeout: header_read_timeout.max(Duration::from_millis(50)),
            requests_seen: false,
            bytes_since_write: 0,
            header_end_state: 0,
            header_deadline: None,
        }
    }

    #[inline]
    fn advance_header_scan(&mut self, bytes: &[u8]) {
        if self.header_end_state >= 4 || bytes.is_empty() {
            return;
        }
        let was_idle_keepalive = self.requests_seen && self.bytes_since_write == 0;
        self.bytes_since_write = self.bytes_since_write.saturating_add(bytes.len());
        if was_idle_keepalive {
            // Client started sending a new request on a keep-alive connection: switch from the
            // generous keep-alive idle timer to the tighter header read timeout.
            self.header_deadline = None;
        }
        for &b in bytes {
            self.header_end_state = match (self.header_end_state, b) {
                (0, b'\r') => 1,
                (1, b'\n') => 2,
                (2, b'\r') => 3,
                (3, b'\n') => {
                    self.header_deadline = None;
                    4
                }
                (_, b'\r') => 1,
                _ => 0,
            };
            if self.header_end_state == 4 {
                break;
            }
        }
    }
}

impl AsyncRead for PermitTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    let newly_read = &buf.filled()[before..after];
                    self.advance_header_scan(newly_read);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.header_end_state < 4 {
                    let timeout = if self.requests_seen && self.bytes_since_write == 0 {
                        self.header_read_timeout.max(Duration::from_secs(60))
                    } else {
                        self.header_read_timeout
                    };
                    let deadline = self
                        .header_deadline
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "HTTP connection header read timeout",
                        )));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for PermitTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.requests_seen = true;
            self.bytes_since_write = 0;
            self.header_end_state = 0;
            self.header_deadline = None;
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Semaphore-bounded `axum::serve::Listener` capping concurrent TCP connections (C4).
struct BoundedTcpListener {
    inner: TcpListener,
    permits: Arc<Semaphore>,
    max_connections: usize,
    header_read_timeout: Duration,
    rejected_connections: Arc<AtomicU64>,
}

impl BoundedTcpListener {
    fn new(
        inner: TcpListener,
        max_connections: usize,
        header_read_timeout: Duration,
        rejected_connections: Arc<AtomicU64>,
    ) -> Self {
        let cap = max_connections.max(1);
        Self {
            inner,
            permits: Arc::new(Semaphore::new(cap)),
            max_connections: cap,
            header_read_timeout,
            rejected_connections,
        }
    }
}

impl axum::serve::Listener for BoundedTcpListener {
    type Io = PermitTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, peer) = match self.inner.accept().await {
                Ok(tup) => tup,
                Err(err) => {
                    tracing::warn!(error = %err, "HTTP ingest TCP accept error; retrying");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            match self.permits.clone().try_acquire_owned() {
                Ok(permit) => {
                    let _ = stream.set_nodelay(true);
                    return (
                        PermitTcpStream::new(stream, permit, self.header_read_timeout),
                        peer,
                    );
                }
                Err(_) => {
                    let total = self.rejected_connections.fetch_add(1, Ordering::Relaxed) + 1;
                    if total == 1 || total % 100 == 0 {
                        tracing::warn!(
                            peer = %peer,
                            rejected_total = total,
                            max_connections = self.max_connections,
                            "HTTP ingest TCP connection cap reached; dropping excess connection"
                        );
                    }
                    drop(stream);
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Raw TCP stream carrying a bounded connection semaphore permit for TLS transport (D9).
/// Unlike [`PermitTcpStream`], does not inspect encrypted TLS ciphertext for HTTP `\r\n\r\n`.
pub(crate) struct PermitRawTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for PermitRawTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PermitRawTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// R3-a6-3: a TLS connection that sends nothing (after the handshake, or between requests)
/// is closed, so idle sockets cannot hold every connection permit. Works for HTTP/1 and HTTP/2
/// alike: any byte read or written resets the timer.
pub(crate) struct IdleTimeoutStream<S> {
    inner: S,
    first: Duration,
    keepalive: Duration,
    active: bool,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

/// Time a new TLS connection has to send its first request bytes.
const TLS_FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle time allowed on a TLS connection between requests.
const TLS_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

impl<S> IdleTimeoutStream<S> {
    fn new(inner: S, first: Duration) -> Self {
        Self {
            inner,
            first: first.max(Duration::from_millis(50)),
            keepalive: TLS_KEEPALIVE_IDLE_TIMEOUT,
            active: false,
            deadline: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.deadline = None;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                let timeout = if self.active { self.keepalive } else { self.first };
                let deadline = self
                    .deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TLS connection idle timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.active = true;
            self.deadline = None;
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Semaphore-bounded native HTTPS `axum::serve::Listener` using `tokio-rustls` (D9).
/// Runs TLS handshakes concurrently in bounded spawned tasks with a strict handshake timeout so
/// slow clients can never head-of-line block the accept loop.
pub(crate) struct BoundedTlsListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(IdleTimeoutStream<ServerTlsStream<PermitRawTcpStream>>, SocketAddr)>,
    accept_task: JoinHandle<()>,
}

impl BoundedTlsListener {
    pub(crate) fn new(
        inner: TcpListener,
        acceptor: TlsAcceptor,
        max_connections: usize,
        rejected_connections: Arc<AtomicU64>,
    ) -> std::io::Result<Self> {
        Self::with_first_bytes_timeout(inner, acceptor, max_connections, rejected_connections, TLS_FIRST_BYTES_TIMEOUT)
    }

    /// [`Self::new`] with the time a connection has to send its first request bytes after the
    /// handshake (the ingest listener passes its request timeout, like the plain listener).
    pub(crate) fn with_first_bytes_timeout(
        inner: TcpListener,
        acceptor: TlsAcceptor,
        max_connections: usize,
        rejected_connections: Arc<AtomicU64>,
        first_bytes_timeout: Duration,
    ) -> std::io::Result<Self> {
        let local_addr = inner.local_addr()?;
        let cap = max_connections.max(1);
        let permits = Arc::new(Semaphore::new(cap));
        let (tx, rx) = mpsc::channel(cap.clamp(16, 512));
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, peer) = match inner.accept().await {
                    Ok(tup) => tup,
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTP TLS ingest TCP accept error; retrying");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let _ = stream.set_nodelay(true);
                        let acc = acceptor.clone();
                        let tx_conn = tx.clone();
                        tokio::spawn(async move {
                            let raw_stream = PermitRawTcpStream {
                                inner: stream,
                                _permit: permit,
                            };
                            match tokio::time::timeout(
                                DEFAULT_HTTP_TLS_HANDSHAKE_TIMEOUT,
                                acc.accept(raw_stream),
                            )
                            .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    let _ = tx_conn
                                        .send((IdleTimeoutStream::new(tls_stream, first_bytes_timeout), peer))
                                        .await;
                                }
                                Ok(Err(err)) => {
                                    tracing::debug!(
                                        %peer,
                                        error = %err,
                                        "HTTP ingest TLS handshake failed"
                                    );
                                }
                                Err(_) => {
                                    tracing::debug!(%peer, "HTTP ingest TLS handshake timed out");
                                }
                            }
                        });
                    }
                    Err(_) => {
                        let total = rejected_connections.fetch_add(1, Ordering::Relaxed) + 1;
                        if total == 1 || total % 100 == 0 {
                            tracing::warn!(
                                peer = %peer,
                                rejected_total = total,
                                max_connections = cap,
                                "HTTP TLS ingest TCP connection cap reached; dropping excess connection"
                            );
                        }
                        drop(stream);
                    }
                }
            }
        });
        Ok(Self {
            local_addr,
            rx,
            accept_task,
        })
    }
}

impl Drop for BoundedTlsListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl axum::serve::Listener for BoundedTlsListener {
    type Io = IdleTimeoutStream<ServerTlsStream<PermitRawTcpStream>>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

async fn require_internal_control_auth(
    State(state): State<ServerState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_internal(req.headers()) {
        return internal_unauthorized_response().into_response();
    }
    next.run(req).await
}

async fn require_internal_wal_auth(
    State(state): State<ServerState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_wal_internal(req.headers()) {
        return internal_unauthorized_response().into_response();
    }
    next.run(req).await
}

async fn require_fdr_lookups_auth(
    State(state): State<ServerState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_fdr_lookups(req.headers()) {
        return internal_unauthorized_response().into_response();
    }
    next.run(req).await
}

async fn require_internal_control_or_admin_auth(
    State(state): State<ServerState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_internal_control_or_admin(req.headers()) {
        return internal_unauthorized_response().into_response();
    }
    next.run(req).await
}

/// Running local HTTP/HTTPS server handle with bound ephemeral address and graceful shutdown.
pub struct IngestServerHandle {
    pub addr: SocketAddr,
    tls_enabled: bool,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
    otel_flusher_stop: Option<watch::Sender<bool>>,
    otel_flusher_join: Option<JoinHandle<()>>,
    otel_store: Option<Arc<OtelStore>>,
}

impl IngestServerHandle {
    /// Base URL, e.g. `http://127.0.0.1:54321` (or `https://...` when TLS is configured).
    pub fn base_url(&self) -> String {
        if self.tls_enabled {
            format!("https://{}", self.addr)
        } else {
            format!("http://{}", self.addr)
        }
    }

    /// True when the listener is serving native HTTPS via `tokio-rustls`.
    pub fn is_tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    /// Gracefully shut down the HTTP front door (bounded by `http_drain_timeout` so hung
    /// `/internal/*` connections cannot starve WAL flush before `SIGKILL`), stop OTel
    /// background maintenance, and flush any remaining buffered OTel spans/metrics to disk
    /// (with bounded retry for object-store replication).
    pub async fn shutdown_with_timeout(mut self, http_drain_timeout: Duration) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let drain_budget = http_drain_timeout.max(Duration::from_secs(1));
        if tokio::time::timeout(drain_budget, &mut self.join)
            .await
            .is_err()
        {
            tracing::warn!(
                timeout_secs = drain_budget.as_secs(),
                "HTTP graceful drain exceeded shutdown budget; aborting remaining connections to preserve WAL flush time"
            );
            self.join.abort();
        }
        if let Some(stop_tx) = self.otel_flusher_stop.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(flusher_join) = self.otel_flusher_join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(10), flusher_join).await;
        }
        if let Some(store) = self.otel_store.take() {
            if !store.is_read_only() {
                let otel_flush = tokio::task::spawn_blocking(move || {
                    for attempt in 1..=3u32 {
                        match store.flush() {
                            Ok(_) => break,
                            Err(err) if attempt < 3 => {
                                tracing::warn!(
                                    attempt,
                                    error = %err,
                                    "OtelStore flush on server shutdown failed; retrying"
                                );
                                std::thread::sleep(Duration::from_millis(250 * u64::from(attempt)));
                            }
                            Err(err) => {
                                tracing::error!(
                                    attempt,
                                    error = %err,
                                    "Final OtelStore flush on server shutdown failed after retries"
                                );
                            }
                        }
                    }
                });
                if tokio::time::timeout(Duration::from_secs(10), otel_flush)
                    .await
                    .is_err()
                {
                    tracing::error!(
                        "Final OtelStore flush on server shutdown exceeded 10s timeout; proceeding to WAL drain"
                    );
                }
            }
        }
    }

    /// Gracefully shut down the HTTP front door, stop OTel background maintenance, and flush any
    /// remaining buffered OTel spans/metrics to disk (bounded at 30s HTTP drain).
    pub async fn shutdown(self) {
        self.shutdown_with_timeout(Duration::from_secs(30)).await;
    }
}

/// Build the `axum::Router` for the Auto-OCSF HTTP Front Door using default backpressure limits.
pub fn build_router(
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    shard_id: u16,
) -> Router {
    let config = IngestServerConfig {
        shard_id,
        ..IngestServerConfig::default()
    };
    build_router_with_config(registry, sink, config)
}

/// Build the `axum::Router` with an optional Day-1 [`IngestEnricher`].
pub fn build_router_with_enricher(
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    enricher: Option<Arc<IngestEnricher>>,
    enrichment_grant: EnrichmentGrant,
    shard_id: u16,
) -> Router {
    let config = IngestServerConfig {
        shard_id,
        enricher,
        enrichment_grant,
        ..IngestServerConfig::default()
    };
    build_router_with_config(registry, sink, config)
}

/// Build the `axum::Router` with explicit [`IngestServerConfig`] backpressure, enrichment & forge settings.
pub fn build_router_with_config(
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    config: IngestServerConfig,
) -> Router {
    let rejected_connections = config
        .rejected_connections
        .clone()
        .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
    build_router_with_config_inner(registry, sink, config, rejected_connections)
}

/// Build the `axum::Router` sharing an explicit listener `rejected_connections` counter
/// (`NEW-P1-10`) so `nanostore_ingest_rejected_connections_total` reflects boot-listener drops
/// seamlessly across router upgrades.
pub fn build_router_with_config_and_rejected(
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    mut config: IngestServerConfig,
    rejected_connections: Arc<AtomicU64>,
) -> Router {
    config.rejected_connections = Some(Arc::clone(&rejected_connections));
    build_router_with_config_inner(registry, sink, config, rejected_connections)
}

fn build_router_with_config_inner(
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    config: IngestServerConfig,
    rejected_connections: Arc<AtomicU64>,
) -> Router {
    let max_batches = config.max_inflight_batches.max(1);
    let max_body = config.max_body_bytes.max(1024);
    let max_records_per_request = config.max_records_per_request.max(1);
    let request_timeout = if config.request_timeout.is_zero() {
        Duration::from_secs(DEFAULT_HTTP_REQUEST_TIMEOUT_SECS)
    } else {
        config.request_timeout
    };
    let max_internal_body = config.max_internal_body_bytes.max(1024);
    let max_forge_jobs = config.max_concurrent_forge_jobs.max(1);
    let forge = config
        .forge
        .unwrap_or_else(|| Arc::new(ForgeAutoSynthesizer::from_env()));
    let auto_parsers_dir = config.auto_parsers_dir;
    let control_state_dir = config.control_state_dir;

    let pipeline_control = config
        .pipeline_control
        .unwrap_or_else(|| Arc::new(PipelineControlStore::new()));

    // Reload any persisted `<auto_parsers_dir>/<tenant>/<parser>/parser.yaml` on startup so forged
    // parsers survive restarts without colliding across tenants or shadowing built-in parsers.
    if let Some(ref dir) = auto_parsers_dir {
        match forge.load_persisted_auto_parsers(&registry, dir) {
            Ok(rep) if rep.total_found > 0 => {
                tracing::info!(
                    dir = %rep.dir,
                    loaded_ok = rep.loaded_ok,
                    total_found = rep.total_found,
                    failures = rep.failures.len(),
                    "Reloaded persisted ocsf-forge auto_parsers on startup"
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "Failed to scan persisted auto_parsers directory on startup"
                );
            }
        }
        // Reload persisted tenant pipelines AFTER built-ins and forged parsers so active
        // Nano Pipe overrides immediately take precedence across restarts.
        match pipeline_control.load_persisted_pipelines(&registry, dir) {
            Ok(rep) if rep.total_found > 0 => {
                tracing::info!(
                    dir = %rep.dir,
                    loaded_ok = rep.loaded_ok,
                    total_found = rep.total_found,
                    failures = rep.failures.len(),
                    "Reloaded persisted tenant pipeline VRL overrides on startup"
                );
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "Failed to scan persisted pipelines directory on startup"
                );
            }
        }
    }

    let tier0_engine = config
        .tier0_engine
        .unwrap_or_else(|| Arc::new(Tier0DetectionEngine::new()));
    let tier0_ring = config
        .tier0_ring
        .unwrap_or_else(|| Arc::new(Tier0SignalRingBuffer::default()));
    let tier0_breaker = config
        .tier0_breaker
        .unwrap_or_else(|| Arc::new(Tier0RuleFloodBreaker::from_env()));
    let dynamic_tokens = config
        .dynamic_tokens
        .unwrap_or_else(|| Arc::new(DynamicIngestTokenStore::new()));
    let pause_gate = config
        .pause_gate
        .unwrap_or_else(|| Arc::new(IngestPauseGate::new()));
    let behavior_ledger_configured = config.behavior_ledger.is_some();
    let behavior_ledger = config.behavior_ledger.unwrap_or_else(|| {
        Arc::new(
            crate::storage::behavior_ledger::BehaviorLedgerHandle::new_in_memory(
                crate::storage::behavior_ledger::BehaviorLedgerConfig::default(),
            ),
        )
    });

    // A4.4: Reload persisted dynamic ingest token hashes, Tier-0 detection rules, source timezones,
    // and dynamic baseline definitions BEFORE returning the router / binding listeners so restarts
    // never open a blind window or 401 outage.
    if let Some(ref cs_dir) = control_state_dir {
        if dynamic_tokens.list_tokens().is_empty() {
            match load_persisted_dynamic_tokens(cs_dir, &dynamic_tokens) {
                Ok(loaded) if loaded > 0 => {
                    tracing::info!(
                        dir = %cs_dir.display(),
                        loaded,
                        "Reloaded persisted dynamic ingest tokens on startup"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        dir = %cs_dir.display(),
                        error = %err,
                        "Failed to reload persisted dynamic ingest tokens on startup"
                    );
                }
            }
        }
        if tier0_engine.rule_count() == 0 {
            match load_persisted_tier0_rules(cs_dir, &tier0_engine) {
                Ok(Some(rep)) => {
                    tracing::info!(
                        dir = %cs_dir.display(),
                        loaded = rep.loaded,
                        skipped_tier1 = rep.skipped_tier1,
                        errors = rep.errors.len(),
                        "Reloaded persisted Tier-0 detection rules on startup"
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        dir = %cs_dir.display(),
                        error = %err,
                        "Failed to reload persisted Tier-0 detection rules on startup"
                    );
                }
            }
        }
        if registry.source_timezone_specs().is_empty() {
            match load_persisted_source_timezones(cs_dir, &registry) {
                Ok(n) if n > 0 => tracing::info!(
                    dir = %cs_dir.display(),
                    loaded = n,
                    "Reloaded persisted source timezones on startup"
                ),
                Ok(_) => {}
                Err(err) => tracing::warn!(
                    dir = %cs_dir.display(),
                    error = %err,
                    "Failed to reload persisted source timezones on startup"
                ),
            }
        }
        if behavior_ledger.baseline_definitions_snapshot().is_empty() {
            match load_persisted_baseline_definitions(cs_dir, &behavior_ledger) {
                Ok(Some(rep)) => tracing::info!(
                    dir = %cs_dir.display(),
                    revision = rep.revision,
                    tenants = rep.tenants,
                    builtin_overrides = rep.builtin_overrides,
                    active_definitions = rep.active_definitions,
                    "Reloaded persisted dynamic baseline definitions on startup"
                ),
                Ok(None) => {}
                Err(err) => tracing::warn!(
                    dir = %cs_dir.display(),
                    error = %err,
                    "Failed to reload persisted dynamic baseline definitions on startup"
                ),
            }
        }
    }

    // C4: the pre-read body budget is the same operator ceiling as the in-flight bytes (never
    // less than one maximum body, so a single largest request can always be read).
    let body_buffer_kib = (config.max_inflight_bytes.max(max_body) / 1024).max(1);
    let inflight_limiter = config.inflight_limiter.unwrap_or_else(|| {
        Arc::new(IngestInflightLimiter::new(
            max_batches,
            config.max_inflight_bytes.max(max_body),
        ))
    });

    let idempotency_cache = Arc::new(IdempotencyCache::with_shared(
        config.idempotency_max_keys,
        config.idempotency_ttl,
        config.shared_state.clone(),
    ));
    let tenant_quota = config.tenant_quota.clone().unwrap_or_else(|| {
        Arc::new(TenantQuotaLimiter::with_shared(
            config.tenant_max_eps,
            config.tenant_max_bytes_per_sec,
            config.tenant_burst_secs,
            config.shared_state.clone(),
        ))
    });

    let headroom_data_dir = config
        .headroom_data_dir
        .or_else(|| {
            control_state_dir.as_deref().and_then(|dir| {
                (dir.file_name().and_then(|n| n.to_str()) == Some(CONTROL_STATE_SUBDIR))
                    .then(|| dir.parent().map(Path::to_path_buf))
                    .flatten()
            })
        })
        .or_else(|| {
            auto_parsers_dir.as_deref().and_then(|dir| {
                (dir.file_name().and_then(|n| n.to_str()) == Some("auto_parsers"))
                    .then(|| dir.parent().map(Path::to_path_buf))
                    .flatten()
            })
        });
    let headroom_scratch_dir = config.headroom_scratch_dir;
    let headroom_provider = config.headroom_provider;

    let state = ServerState {
        registry,
        sink,
        fallible_sink: config.fallible_sink,
        sink_backpressure_probe: config.sink_backpressure_probe,
        backpressure_fast_rejected: Arc::new(AtomicU64::new(0)),
        metrics_provider: config.metrics_provider,
        storage_health_provider: config.storage_health_provider,
        liveness_health_provider: config.liveness_health_provider,
        reparse_handler: config.reparse_handler,
        gdpr_erase_handler: config.gdpr_erase_handler,
        retention_update_handler: config.retention_update_handler,
        retention_run_handler: config.retention_run_handler,
        wal_flush_handler: config.wal_flush_handler,
        wal_commit_gen_probe: config.wal_commit_gen_probe,
        wal_enclave_id: config
            .wal_enclave_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        wal_cold_tier_prefix: config
            .wal_cold_tier_prefix
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        wal_batch_ledger: Arc::new(WalBatchLedger::default()),
        wal_flush_mutex: Arc::new(tokio::sync::Mutex::new(())),
        reparse_permits: Arc::new(Semaphore::new(1)),
        ingest_latency: Arc::new(IngestLatencyHistogram::default()),
        sink_error_events: Arc::new(AtomicU64::new(0)),
        enricher: config.enricher,
        enrichment_grant: config.enrichment_grant,
        enrichment_reload_handler: config.enrichment_reload_handler,
        fdr_lookups_handler: config.fdr_lookups_handler,
        behavior_ledger,
        behavior_ledger_configured,
        forge,
        forge_control: config.forge_control.unwrap_or_else(|| {
            Arc::new(
                auto_parsers_dir
                    .as_deref()
                    .map(ForgeControlLedger::load)
                    .unwrap_or_else(ForgeControlLedger::in_memory),
            )
        }),
        pipeline_control,
        auto_parsers_dir,
        control_state_dir,
        control_state_lock: Arc::new(StdMutex::new(())),
        otel_store: config.otel_store,
        ingest_tokens: Arc::new(config.ingest_tokens),
        dynamic_tokens,
        pause_gate,
        syslog_udp_addr: config.syslog_udp_addr,
        syslog_tcp_addr: config.syslog_tcp_addr,
        vector_native_addr: config.vector_native_addr,
        vector_native_metrics: config.vector_native_metrics,
        vector_native_live: config.vector_native_live,
        syslog_metrics: Arc::new(config.syslog_metrics),
        allow_unauthenticated_ingest: config.allow_unauthenticated_ingest,
        internal_control_token: config
            .internal_control_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
        fdr_lookups_token: config
            .fdr_lookups_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
        internal_admin_token: config
            .internal_admin_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
        allow_unauthenticated_internal: config.allow_unauthenticated_internal,
        allow_static_key_tenant_header: config.allow_static_key_tenant_header,
        disk_pressure: config.disk_pressure,
        tier0_engine,
        tier0_ring,
        tier0_breaker,
        max_body_bytes: max_body,
        max_records_per_request,
        request_timeout,
        rejected_connections,
        shard_id: config.shard_id,
        body_buffer_budget: Arc::new(Semaphore::new(body_buffer_kib)),
        body_buffer_budget_kib: body_buffer_kib,
        body_buffer_refused: Arc::new(AtomicU64::new(0)),
        inflight_limiter,
        forge_permits: Arc::new(IngestInflightLimiter::new(max_forge_jobs, usize::MAX)),
        forge_promote_permits: Arc::new(IngestInflightLimiter::new(max_forge_jobs, usize::MAX)),
        forge_promote_waiters: Arc::new(AtomicUsize::new(0)),
        idempotency_cache,
        tenant_quota,
        direct_ocsf_metrics: Arc::default(),
        otlp_edge_key: config
            .otlp_edge_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty()),
        headroom_data_dir,
        headroom_scratch_dir,
        headroom_provider,
        control_plane_hydrated: config.control_plane_hydrated,
        draining: config.draining,
        headroom_cache: Arc::new(tokio::sync::Mutex::new(None)),
        hot_tail_ring: config.hot_tail_ring,
    };

    let ingest_router = Router::new()
        .route("/", post(handle_generic_ingest))
        .route("/ingest", post(handle_generic_ingest))
        .route("/ingest/", post(handle_generic_ingest))
        .route("/services/collector", post(handle_hec_ingest))
        .route("/services/collector/event", post(handle_hec_ingest))
        .route("/services/collector/event/1.0", post(handle_hec_ingest))
        .route("/services/collector/raw", post(handle_hec_raw))
        .route("/otlp/v1/logs", post(handle_otlp_logs))
        .route("/otlp/v1/traces", post(handle_otlp_traces))
        .route("/otlp/v1/metrics", post(handle_otlp_metrics))
        .route("/v1/logs", post(handle_otlp_logs))
        .route("/v1/traces", post(handle_otlp_traces))
        .route("/v1/metrics", post(handle_otlp_metrics))
        .route(direct_ocsf::PATH, post(direct_ocsf::handle))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_ingest_auth_and_pressure,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            enforce_ingest_request_timeout,
        ))
        .layer(DefaultBodyLimit::max(max_body));

    let probe_router = Router::new()
        .route("/health", get(handle_health))
        .route("/livez", get(handle_livez))
        .route("/readyz", get(handle_readyz))
        .route("/services/collector/health", get(handle_hec_health))
        .route("/services/collector/health/1.0", get(handle_hec_health))
        .route("/stats", get(handle_stats))
        .route("/metrics", get(handle_metrics));

    // Separate router with fail-closed auth BEFORE JSON extraction + strict 2 MiB body cap (P0-2).
    let internal_router = Router::new()
        .route("/internal/drain", post(handle_internal_drain))
        .route("/internal/parsers/forge/profile", post(handle_forge_profile))
        .route("/internal/parsers/forge/synth", post(handle_forge_synth))
        .route("/internal/parsers/forge/validate", post(handle_forge_validate))
        .route("/internal/parsers/forge/repair", post(handle_forge_repair))
        .route("/internal/parsers/forge/promote", post(handle_forge_promote))
        .route("/internal/parsers/forge/status", get(handle_forge_status))
        .route("/internal/parsers/forge/samples", get(handle_forge_samples))
        .route(
            "/internal/parsers/forge/profiles/reload",
            post(handle_forge_profiles_reload),
        )
        .route(
            "/internal/parsers/forge/{name}/status",
            patch(handle_forge_parser_status),
        )
        .route(
            "/internal/parsers/forge/{name}/revisions",
            get(handle_forge_parser_revisions),
        )
        .route(
            "/internal/parsers/forge/{name}/rollback",
            post(handle_forge_parser_rollback),
        )
        .route(
            "/internal/parsers/forge/{name}",
            delete(handle_forge_parser_delete),
        )
        .merge(pipeline_internal_router(state.clone()))
        .route(
            "/internal/detections/tier0/rules",
            put(handle_tier0_put_rules),
        )
        .route(
            "/internal/sources/timezones",
            put(handle_put_source_timezones).get(handle_get_source_timezones),
        )
        .route(
            "/internal/detections/tier0/signals",
            get(handle_tier0_get_signals),
        )
        .route(
            "/internal/detections/tier0/status",
            get(handle_tier0_status),
        )
        .route(
            "/internal/storage/reparse",
            post(handle_internal_storage_reparse),
        )
        .route(
            "/internal/storage/gdpr/erase",
            post(handle_internal_storage_gdpr_erase),
        )
        .route(
            "/internal/storage/retention",
            put(handle_internal_storage_retention_update),
        )
        .route(
            "/internal/storage/retention/run",
            post(handle_internal_storage_retention_run),
        )
        .route(
            "/internal/ingest/tokens",
            post(handle_internal_ingest_tokens),
        )
        .route(
            "/internal/ingest/pause",
            post(handle_internal_ingest_pause),
        )
        .route(
            "/internal/ingest/status",
            get(handle_internal_ingest_status),
        )
        .route(
            "/internal/enrichment/reload",
            post(handle_internal_enrichment_reload),
        )
        .route(
            "/internal/enrichment/lookup/{ip}",
            get(handle_internal_enrichment_lookup_ip),
        )
        .route(
            "/internal/enrichment/lookup",
            post(handle_internal_enrichment_lookup_batch),
        )
        .route(
            "/internal/baseline/entity",
            get(handle_internal_baseline_entity),
        )
        .route(
            "/internal/baseline/routes",
            get(handle_internal_baseline_routes),
        )
        .route(
            "/internal/baseline/learn-only",
            post(handle_internal_baseline_learn_only),
        )
        .route(
            "/internal/baselines/status",
            get(handle_internal_baselines_status),
        )
        .route(
            "/internal/hot-tail/chunks",
            get(handle_internal_hot_tail_chunks),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_internal_control_auth,
        ))
        .layer(DefaultBodyLimit::max(max_internal_body));

    // Dedicated 16 MiB body cap for `/internal/baseline/definitions` so multi-tenant dynamic
    // baseline snapshots never hit the 2 MiB default `/internal/*` JSON cap (P1-20), while
    // keeping identical fail-closed internal control auth!
    let baseline_definitions_internal_router = Router::new()
        .route(
            "/internal/baseline/definitions",
            put(handle_internal_baseline_put_definitions)
                .get(handle_internal_baseline_get_definitions),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_internal_control_auth,
        ))
        .layer(DefaultBodyLimit::max(
            MAX_INTERNAL_BASELINE_DEFINITIONS_BODY_BYTES,
        ));

    // Vector native mTLS control plane accepts either the internal control token OR admin token,
    // failing closed before JSON extraction under the same 2 MiB internal body cap.
    let vector_native_internal_router = Router::new()
        .route(
            "/internal/vector-native/status",
            get(handle_internal_vector_native_status),
        )
        .route(
            "/internal/vector-native/client-ca",
            post(handle_internal_vector_native_client_ca),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_internal_control_or_admin_auth,
        ))
        .layer(DefaultBodyLimit::max(max_internal_body));

    // CrowdStrike FDR lookup snapshots (`aidmaster` / `managedassets` / `userinfo`) arrive as
    // gzipped or raw JSON batches up to `16 MiB` decompressed; protected by fail-closed
    // `require_fdr_lookups_auth` (dedicated narrow-scope `NANO_FDR_LOOKUPS_TOKEN` falling back
    // to `NANO_INTERNAL_CONTROL_TOKEN`) while preserving the strict `2 MiB` cap on other
    // `/internal/*` control routes.
    let fdr_lookups_internal_router = Router::new()
        .route(
            "/internal/entity-directory/fdr-lookups",
            post(handle_internal_entity_directory_fdr_lookups),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_fdr_lookups_auth,
        ))
        .layer(DefaultBodyLimit::max(MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES));

    // Durable Object WAL batch ingest endpoint (`POST /internal/wal/ingest-batch`):
    // accepts up to 20 MiB JSON envelopes (16 MiB base64-encoded batches + envelope overhead)
    // behind fail-closed internal control auth (`Authorization: Bearer` or `X-Nano-Internal-Token`)
    // and only returns 200 OK after verified durable object-store + catalog flush.
    let wal_ingest_internal_router = Router::new()
        .route(
            "/internal/wal/ingest-batch",
            post(handle_internal_wal_ingest_batch),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_internal_wal_auth,
        ))
        .layer(DefaultBodyLimit::max(MAX_INTERNAL_WAL_INGEST_BODY_BYTES));

    ingest_router
        .merge(probe_router)
        .merge(internal_router)
        .merge(baseline_definitions_internal_router)
        .merge(fdr_lookups_internal_router)
        .merge(wal_ingest_internal_router)
        .merge(vector_native_internal_router)
        .with_state(state)
}

/// Bind `addr` (pass `127.0.0.1:0` for an ephemeral port) and spawn the HTTP front door.
pub async fn serve(
    addr: SocketAddr,
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    shard_id: u16,
) -> anyhow::Result<IngestServerHandle> {
    let config = IngestServerConfig {
        shard_id,
        ..IngestServerConfig::default()
    };
    serve_with_config(addr, registry, sink, config).await
}

/// Bind `addr` and spawn the HTTP front door with an optional Day-1 [`IngestEnricher`].
pub async fn serve_with_enricher(
    addr: SocketAddr,
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    enricher: Option<Arc<IngestEnricher>>,
    enrichment_grant: EnrichmentGrant,
    shard_id: u16,
) -> anyhow::Result<IngestServerHandle> {
    let config = IngestServerConfig {
        shard_id,
        enricher,
        enrichment_grant,
        ..IngestServerConfig::default()
    };
    serve_with_config(addr, registry, sink, config).await
}

/// Bind `addr` and spawn the HTTP (or native HTTPS when TLS cert+key are set) front door with
/// explicit [`IngestServerConfig`].
pub async fn serve_with_config(
    addr: SocketAddr,
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    config: IngestServerConfig,
) -> anyhow::Result<IngestServerHandle> {
    // D9: Fail closed BEFORE binding if only one of cert/key is set or files are invalid.
    if config.tls_client_ca_path.is_some() && config.tls_cert_path.is_none() {
        anyhow::bail!(
            "NANO_INGEST_TLS_CLIENT_CA_FILE (mTLS) needs NANO_INGEST_TLS_CERT_FILE and NANO_INGEST_TLS_KEY_FILE (fail-closed)"
        );
    }
    let tls_acceptor = match (config.tls_cert_path.as_ref(), config.tls_key_path.as_ref()) {
        (Some(cert), Some(key)) => Some(match config.tls_client_ca_path.as_deref() {
            Some(ca) => crate::internal_tls::build_tls_acceptor(cert, key, Some(ca))?,
            None => build_http_tls_acceptor(cert, key)?,
        }),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!(
                "Both NANO_INGEST_TLS_CERT_FILE (tls_cert_path) and NANO_INGEST_TLS_KEY_FILE (tls_key_path) must be set when enabling HTTPS (fail-closed)"
            );
        }
        (None, None) => None,
    };
    let tls_enabled = tls_acceptor.is_some();
    if !tls_enabled {
        crate::internal_tls::check_plaintext_bind(addr, config.require_tls, "HTTP ingest")?;
    }

    let otel_store_handle = config.otel_store.clone();
    let max_connections = config.max_connections.max(1);
    let request_timeout = if config.request_timeout.is_zero() {
        Duration::from_secs(DEFAULT_HTTP_REQUEST_TIMEOUT_SECS)
    } else {
        config.request_timeout
    };
    let rejected_connections = config
        .rejected_connections
        .clone()
        .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
    // A4.4: Build router (reloading auto_parsers, dynamic_tokens.json, and tier0_rules.json)
    // BEFORE binding the TCP listener so no traffic arrives before state is loaded!
    let router = build_router_with_config_inner(
        registry,
        sink,
        config,
        Arc::clone(&rejected_connections),
    );
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    // Spawn periodic OTel buffered flusher + compaction + retention + FIFO cap maintenance (P0-8).
    let (otel_flusher_stop, otel_flusher_join) = match otel_store_handle.as_ref() {
        Some(store) if !store.is_read_only() => {
            let bg_store = Arc::clone(store);
            let interval_secs = bg_store.config().flush_interval_secs.max(1);
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Consume initial immediate tick so we wait one full interval before first flush.
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            let s = Arc::clone(&bg_store);
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Err(err) = s.flush_and_maintain() {
                                    tracing::warn!(error = %err, "Periodic OtelStore flush_and_maintain failed");
                                }
                            }).await;
                        }
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            });
            (Some(stop_tx), Some(handle))
        }
        _ => (None, None),
    };

    let join = if let Some(acceptor) = tls_acceptor {
        let bounded_tls_listener = BoundedTlsListener::with_first_bytes_timeout(
            listener,
            acceptor,
            max_connections,
            rejected_connections,
            request_timeout,
        )?;
        tokio::spawn(async move {
            let server = axum::serve(bounded_tls_listener, router).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(e) = server.await {
                tracing::error!("ingest front-door HTTPS server error: {e}");
            }
        })
    } else {
        let bounded_listener = BoundedTcpListener::new(
            listener,
            max_connections,
            request_timeout,
            rejected_connections,
        );
        tokio::spawn(async move {
            let server = axum::serve(bounded_listener, router).with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            });
            if let Err(e) = server.await {
                tracing::error!("ingest front-door server error: {e}");
            }
        })
    };

    Ok(IngestServerHandle {
        addr: bound_addr,
        tls_enabled,
        shutdown_tx: Some(shutdown_tx),
        join,
        otel_flusher_stop,
        otel_flusher_join,
        otel_store: otel_store_handle,
    })
}

async fn handle_livez(State(state): State<ServerState>) -> (StatusCode, Json<LivezResponse>) {
    if let Some(reason) = state.liveness_health_provider.as_ref().and_then(|f| f()) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(LivezResponse {
                status: "unhealthy".to_string(),
                reason: Some(reason),
            }),
        );
    }
    (
        StatusCode::OK,
        Json(LivezResponse {
            status: "alive".to_string(),
            reason: None,
        }),
    )
}

async fn handle_readyz(State(state): State<ServerState>) -> (StatusCode, Json<ReadyzResponse>) {
    let (ingestion_paused, pause_reason) = state.pause_gate.status();
    let disk_emergency_paused = state
        .disk_pressure
        .as_ref()
        .is_some_and(|dp| dp.is_ingest_paused());
    let wal_cap_exceeded = state
        .disk_pressure
        .as_ref()
        .is_some_and(|dp| dp.is_wal_cap_exceeded());
    let disk_backpressured = state.is_disk_backpressured();
    let storage_unhealthy = state
        .storage_health_provider
        .as_ref()
        .and_then(|f| f())
        .or_else(|| state.liveness_health_provider.as_ref().and_then(|f| f()))
        .or_else(|| {
            state.otel_store.as_ref().and_then(|otel| {
                if let Some(err) = otel.wal_health_error() {
                    Some(format!("OTel WAL unhealthy: {err}"))
                } else if !otel.is_recovery_healthy() {
                    let quarantined = otel.quarantined_wal_files().len();
                    Some(format!(
                        "OTel WAL recovery quarantined {quarantined} corrupt WAL file(s); operator inspection required"
                    ))
                } else {
                    None
                }
            })
        });
    let control_plane_hydrated = state
        .control_plane_hydrated
        .as_ref()
        .is_none_or(|flag| flag.load(Ordering::Acquire));
    let draining = state
        .draining
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire));
    let ready = control_plane_hydrated
        && !draining
        && !ingestion_paused
        && !disk_backpressured
        && storage_unhealthy.is_none();
    let status_code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status_code,
        Json(ReadyzResponse {
            status: if ready { "ready" } else { "not_ready" }.to_string(),
            ready,
            ingestion_paused,
            pause_reason,
            disk_backpressured,
            disk_emergency_paused,
            wal_cap_exceeded,
            parsers_loaded: state.registry.parser_count(),
            storage_unhealthy,
            control_plane_hydrated,
            draining,
        }),
    )
}

async fn handle_hec_health(State(state): State<ServerState>) -> (StatusCode, Json<serde_json::Value>) {
    let storage_unhealthy = state
        .storage_health_provider
        .as_ref()
        .and_then(|f| f())
        .or_else(|| state.liveness_health_provider.as_ref().and_then(|f| f()))
        .is_some();
    let disk_backpressured = state.is_disk_backpressured();
    if storage_unhealthy || disk_backpressured {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "text": "HEC is unhealthy", "code": 9 })),
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "text": "HEC is healthy", "code": 17 })),
    )
}

/// Threshold above which a cgroup memory limit is treated as "unlimited" (catches Linux cgroup v1
/// `9223372036854771712` sentinel while admitting all real container limits up to 1 EiB).
const CGROUP_UNLIMITED_THRESHOLD_BYTES: u64 = 1u64 << 60;
/// Short TTL cache coalescing `/health` and `/metrics` headroom filesystem probes.
const HEADROOM_CACHE_TTL: Duration = Duration::from_secs(5);
/// Hard recursion depth bound when measuring scratch/spill directory occupancy.
const HEADROOM_SCRATCH_MAX_DEPTH: usize = 8;
/// Hard visited-entry bound when measuring scratch/spill directory occupancy.
const HEADROOM_SCRATCH_MAX_ENTRIES: usize = 20_000;

/// Parse `VmRSS:` from Linux `/proc/self/status` text into bytes.
pub(crate) fn parse_proc_status_vm_rss_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let val = parts.next()?.parse::<u64>().ok()?;
        let mult: u64 = match parts.next().unwrap_or("kB").to_ascii_lowercase().as_str() {
            "b" => 1,
            "kb" | "kib" => 1024,
            "mb" | "mib" => 1024 * 1024,
            "gb" | "gib" => 1024 * 1024 * 1024,
            _ => 1024,
        };
        return Some(val.saturating_mul(mult));
    }
    None
}

/// Parse Linux cgroup v2 `memory.max` or cgroup v1 `memory.limit_in_bytes` into bytes.
/// Returns `None` when `"max"`, `0`, unparseable, or `>= 1 EiB` (cgroup v1 unlimited sentinel).
pub(crate) fn parse_cgroup_memory_limit_bytes(contents: &str) -> Option<u64> {
    let trimmed = contents.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    if bytes == 0 || bytes >= CGROUP_UNLIMITED_THRESHOLD_BYTES {
        None
    } else {
        Some(bytes)
    }
}

/// Maximum ancestor hops walked from a leaf cgroup up to the cgroup mount root.
const HEADROOM_MAX_CGROUP_ANCESTOR_DEPTH: usize = 32;

fn sanitize_cgroup_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    if trimmed.contains('\0') {
        return None;
    }
    let mut normalized = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Normal(seg) => normalized.push(seg),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(normalized.to_string_lossy().into_owned())
}

/// Parse `/proc/self/cgroup` into `(cgroup_v2_rel_path, cgroup_v1_memory_rel_path)`.
pub(crate) fn parse_proc_cgroup_paths(contents: &str) -> (Option<String>, Option<String>) {
    let mut v2_rel = None;
    let mut v1_rel = None;
    for line in contents.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hier_id), Some(controllers), Some(path_raw)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if hier_id.trim() == "0" && controllers.trim().is_empty() {
            if v2_rel.is_none() {
                v2_rel = sanitize_cgroup_rel_path(path_raw);
            }
        } else if controllers.split(',').any(|c| c.trim() == "memory") && v1_rel.is_none() {
            v1_rel = sanitize_cgroup_rel_path(path_raw);
        }
    }
    (v2_rel, v1_rel)
}

/// Parse reclaimable inactive file cache bytes from Linux cgroup `memory.stat`.
pub(crate) fn parse_cgroup_inactive_file_bytes(contents: &str, is_v2: bool) -> Option<u64> {
    let mut fallback_inactive = None;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if is_v2 {
            if key == "inactive_file" {
                return Some(val);
            }
        } else if key == "total_inactive_file" {
            return Some(val);
        } else if key == "inactive_file" {
            fallback_inactive = Some(val);
        }
    }
    fallback_inactive
}

fn read_cgroup_hierarchy_memory(
    root_dir: &Path,
    rel_path: Option<&str>,
    limit_file: &str,
    current_file: &str,
    is_v2: bool,
) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    let leaf_dir = match rel_path {
        Some(rel) if !rel.is_empty() => {
            let candidate = root_dir.join(rel);
            if candidate.join(limit_file).is_file() {
                candidate
            } else if root_dir.join(limit_file).is_file() {
                root_dir.to_path_buf()
            } else {
                return None;
            }
        }
        _ => {
            if root_dir.join(limit_file).is_file() {
                root_dir.to_path_buf()
            } else {
                return None;
            }
        }
    };

    let mut tightest_limit: Option<u64> = None;
    let mut limiting_dir: Option<PathBuf> = None;
    let mut cursor = leaf_dir.clone();
    for _ in 0..=HEADROOM_MAX_CGROUP_ANCESTOR_DEPTH {
        if let Ok(raw_limit) = std::fs::read_to_string(cursor.join(limit_file)) {
            if let Some(limit) = parse_cgroup_memory_limit_bytes(&raw_limit) {
                if tightest_limit.is_none_or(|prev| limit < prev) {
                    tightest_limit = Some(limit);
                    limiting_dir = Some(cursor.clone());
                }
            }
        }
        if cursor == root_dir {
            break;
        }
        let Some(parent) = cursor.parent() else {
            break;
        };
        if !parent.starts_with(root_dir) {
            break;
        }
        cursor = parent.to_path_buf();
    }

    let stats_dir = limiting_dir.as_deref().unwrap_or(&leaf_dir);
    let current = std::fs::read_to_string(stats_dir.join(current_file))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let inactive_file = std::fs::read_to_string(stats_dir.join("memory.stat"))
        .ok()
        .and_then(|s| parse_cgroup_inactive_file_bytes(&s, is_v2));
    let working_set = match (current, inactive_file) {
        (Some(cur), Some(inact)) => Some(cur.saturating_sub(inact)),
        _ => None,
    };

    Some((tightest_limit, current, working_set))
}

/// Read `(rss_bytes, cgroup_limit_bytes, cgroup_current_bytes, cgroup_working_set_bytes)`
/// by resolving `/proc/self/cgroup` under `cgroup_root` (handles `--cgroupns=host`,
/// systemd slices, pod ancestor caps, and cgroup v1 fallback cleanly).
pub(crate) fn read_process_memory_from_roots(
    proc_status_path: &Path,
    proc_cgroup_path: &Path,
    cgroup_root: &Path,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let rss = std::fs::read_to_string(proc_status_path)
        .ok()
        .and_then(|s| parse_proc_status_vm_rss_bytes(&s));
    let (v2_rel, v1_rel) = std::fs::read_to_string(proc_cgroup_path)
        .ok()
        .map(|s| parse_proc_cgroup_paths(&s))
        .unwrap_or((None, None));
    let (limit, current, working_set) = if let Some(v2) = read_cgroup_hierarchy_memory(
        cgroup_root,
        v2_rel.as_deref(),
        "memory.max",
        "memory.current",
        true,
    ) {
        v2
    } else if let Some(v1) = read_cgroup_hierarchy_memory(
        &cgroup_root.join("memory"),
        v1_rel.as_deref(),
        "memory.limit_in_bytes",
        "memory.usage_in_bytes",
        false,
    ) {
        v1
    } else {
        (None, None, None)
    };
    (rss, limit, current, working_set)
}

/// Read `(process_rss_bytes, cgroup_memory_limit_bytes)` from explicit paths (pure safe Rust,
/// returning `None` cleanly on macOS or unlimited containers).
#[cfg(test)]
pub(crate) fn read_process_memory_from_paths(
    proc_status_path: &Path,
    cgroup_v2_max_path: &Path,
    cgroup_v1_limit_path: &Path,
) -> (Option<u64>, Option<u64>) {
    let rss = std::fs::read_to_string(proc_status_path)
        .ok()
        .and_then(|s| parse_proc_status_vm_rss_bytes(&s));
    let cgroup_limit = match std::fs::read_to_string(cgroup_v2_max_path) {
        Ok(v2_raw) => parse_cgroup_memory_limit_bytes(&v2_raw),
        Err(_) => std::fs::read_to_string(cgroup_v1_limit_path)
            .ok()
            .and_then(|v1_raw| parse_cgroup_memory_limit_bytes(&v1_raw)),
    };
    (rss, cgroup_limit)
}

/// Parse human-readable DuckDB size strings (`"10GB"`, `"4GiB"`, `"512MB"`, `"1.5GB"`, `"1048576"`).
pub(crate) fn parse_duckdb_temp_size_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<u64>() {
        return Some(v);
    }
    let upper = s.to_ascii_uppercase();
    let suffixes: &[(&str, u64)] = &[
        ("TIB", 1024 * 1024 * 1024 * 1024),
        ("TB", 1024 * 1024 * 1024 * 1024),
        ("GIB", 1024 * 1024 * 1024),
        ("GB", 1024 * 1024 * 1024),
        ("G", 1024 * 1024 * 1024),
        ("MIB", 1024 * 1024),
        ("MB", 1024 * 1024),
        ("M", 1024 * 1024),
        ("KIB", 1024),
        ("KB", 1024),
        ("K", 1024),
        ("B", 1),
    ];
    for &(sfx, mult) in suffixes {
        if let Some(num_str) = upper.strip_suffix(sfx) {
            let trimmed = num_str.trim();
            if let Ok(n) = trimmed.parse::<u64>() {
                return Some(n.saturating_mul(mult));
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() && f >= 0.0 {
                    let prod = f * (mult as f64);
                    if prod.is_finite() && prod >= 0.0 {
                        return Some(prod.min(u64::MAX as f64) as u64);
                    }
                }
            }
            return None;
        }
    }
    None
}

/// Returns `true` when `dir_name` is a known DuckDB spill directory rather than warm
/// cold-tier caches (`cold_cache`, `otel_remote`, `nvme_range_cache`) or hot NVMe storage.
fn is_duckdb_spill_subdir_name(name: &str) -> bool {
    if matches!(
        name,
        "cold_cache" | "otel_remote" | "nvme_range_cache" | "search_jobs"
    ) {
        return false;
    }
    matches!(name, "duckdb_spill" | "duckdb_spill_pooled")
        || name.starts_with("exec_")
        || name.starts_with("eng_")
        || name.starts_with("engine_")
        || name.starts_with("federated_")
        || name.starts_with("cold_duckdb_")
        || name.starts_with("heavy_duckdb_")
        || name.starts_with("agentlane_duckdb_")
        || name.starts_with("gear2_")
        || name.starts_with("duckdb_")
        || name.starts_with("cold_")
}

/// Bounded iterative directory byte counter skipping symlinks and hot `.seg` segment files.
pub(crate) fn bounded_dir_used_bytes_skipping_segments(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Option<u64> {
    let meta = std::fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return Some(total);
            }
            let path = entry.path();
            let Ok(m) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                if path.extension().and_then(|e| e.to_str()) == Some("seg") {
                    continue;
                }
                total = total.saturating_add(m.len());
            } else if m.is_dir() && depth < max_depth {
                stack.push((path, depth + 1));
            }
        }
    }
    Some(total)
}

/// Bounded DuckDB spill byte counter scoped strictly to DuckDB spill subdirectories
/// (`duckdb_spill`, `duckdb_spill_pooled`, and managed `exec_*`/`eng_*`/`federated_*`/
/// `cold_*`/`gear2_*` spill dirs), explicitly excluding `.seg` files, `cold_cache`,
/// and `otel_remote` so warm caches and hot segments never trigger false spill alerts.
pub(crate) fn bounded_duckdb_spill_used_bytes(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
) -> Option<u64> {
    let meta = std::fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() {
        return None;
    }
    // If `root` itself is already a dedicated DuckDB spill directory, walk it directly.
    if root
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| matches!(n, "duckdb_spill" | "duckdb_spill_pooled"))
    {
        return bounded_dir_used_bytes_skipping_segments(root, max_depth, max_entries);
    }

    let entries = std::fs::read_dir(root).ok()?;
    let mut total = 0u64;
    let mut remaining_entries = max_entries;
    for entry in entries.flatten() {
        if remaining_entries == 0 {
            break;
        }
        let path = entry.path();
        let Ok(m) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if m.file_type().is_symlink() || !m.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_duckdb_spill_subdir_name(name) {
            continue;
        }
        if let Some(sub_bytes) =
            bounded_dir_used_bytes_skipping_segments(&path, max_depth, remaining_entries)
        {
            total = total.saturating_add(sub_bytes);
        }
        remaining_entries = remaining_entries.saturating_sub(1);
    }
    Some(total)
}

/// Summarize active segment counts by tier, tombstones, and compaction backlog from a `SegmentManifest`.
pub(crate) fn summarize_manifest_headroom(
    manifest: &crate::storage::live_store::SegmentManifest,
    l0_threshold: usize,
    l1_threshold: usize,
) -> (u64, u64, u64, u64, u64, u64) {
    use crate::storage::live_store::{TIER_L1, TIER_L2};
    let mut l0 = 0u64;
    let mut l1 = 0u64;
    let mut l2 = 0u64;
    let mut l0_groups: HashMap<(&str, u32, crate::types::OcsfVersion, i64), u64> = HashMap::new();
    let mut l1_groups: HashMap<(&str, u32, crate::types::OcsfVersion, i64), u64> = HashMap::new();

    for seg in &manifest.segments {
        let utc_day = seg.max_event_time_ms.div_euclid(86_400_000);
        let key = (
            seg.tenant_id.as_str(),
            seg.class_uid,
            seg.ocsf_version,
            utc_day,
        );
        match seg.tier.as_str() {
            TIER_L2 => l2 += 1,
            TIER_L1 => {
                l1 += 1;
                *l1_groups.entry(key).or_insert(0) += 1;
            }
            _ => {
                l0 += 1;
                *l0_groups.entry(key).or_insert(0) += 1;
            }
        }
    }
    let pending_l0: u64 = if l0_threshold >= 2 {
        l0_groups
            .values()
            .copied()
            .filter(|&n| n >= l0_threshold as u64)
            .sum()
    } else {
        0
    };
    let pending_l1: u64 = if l1_threshold >= 2 {
        l1_groups
            .values()
            .copied()
            .filter(|&n| n >= l1_threshold as u64)
            .sum()
    } else {
        0
    };
    let active_total = l0.saturating_add(l1).saturating_add(l2);
    let tombstoned = manifest.pending_delete.len() as u64;
    let compaction_pending = pending_l0.saturating_add(pending_l1);
    (
        active_total,
        l0,
        l1,
        l2,
        tombstoned,
        compaction_pending,
    )
}

fn collect_spool_headroom_snapshot_with_counts(
    segment_counts: (u64, u64, u64, u64, u64, u64),
    data_dir: Option<&Path>,
    scratch_dir: Option<&Path>,
    disk_pressure: Option<&DiskPressureStatus>,
) -> SpoolHeadroomSnapshot {
    use crate::storage::live_store::query_fs_stats;

    let (
        process_rss_bytes,
        cgroup_memory_limit_bytes,
        cgroup_memory_current_bytes,
        cgroup_memory_working_set_bytes,
    ) = read_process_memory_from_roots(
        Path::new("/proc/self/status"),
        Path::new("/proc/self/cgroup"),
        Path::new("/sys/fs/cgroup"),
    );

    let (
        active_segments_total,
        l0_segments,
        l1_segments,
        l2_segments,
        tombstoned_segments,
        compaction_pending_segments,
    ) = segment_counts;

    let scratch_cap_bytes = parse_duckdb_temp_size_bytes(
        &crate::query::gear2_duckdb::default_max_temp_directory_size(),
    )
    .filter(|&b| b > 0);
    let scratch_used_bytes = scratch_dir.and_then(|dir| {
        bounded_duckdb_spill_used_bytes(
            dir,
            HEADROOM_SCRATCH_MAX_DEPTH,
            HEADROOM_SCRATCH_MAX_ENTRIES,
        )
    });

    let (data_dir_total_bytes, data_dir_used_bytes, data_dir_disk_usage_fraction) =
        if let Some(dp) = disk_pressure.map(|d| d.snapshot()).filter(|s| s.fs_total_bytes > 0) {
            let used = dp.fs_total_bytes.saturating_sub(dp.fs_available_bytes);
            let frac = (used as f64 / dp.fs_total_bytes as f64).clamp(0.0, 1.0);
            (Some(dp.fs_total_bytes), Some(used), Some(frac))
        } else if let Some(fs) = data_dir.and_then(query_fs_stats).filter(|s| s.total_bytes > 0) {
            let used = fs.used_bytes();
            let frac = (used as f64 / fs.total_bytes as f64).clamp(0.0, 1.0);
            (Some(fs.total_bytes), Some(used), Some(frac))
        } else {
            (None, None, None)
        };

    SpoolHeadroomSnapshot {
        active_segments_total,
        l0_segments,
        l1_segments,
        l2_segments,
        tombstoned_segments,
        compaction_pending_segments,
        process_rss_bytes,
        cgroup_memory_limit_bytes,
        cgroup_memory_current_bytes,
        cgroup_memory_working_set_bytes,
        scratch_used_bytes,
        scratch_cap_bytes,
        data_dir_disk_usage_fraction,
        data_dir_total_bytes,
        data_dir_used_bytes,
    }
}

/// Collect a [`SpoolHeadroomSnapshot`] directly from an in-memory [`ManifestCoordinator`] snapshot
/// (zero disk manifest reload, excluding quarantined and compaction-skipped segments, and honoring
/// the node's live configured `compact_threshold` / `l2_compact_threshold`).
pub fn collect_spool_headroom_snapshot_from_coordinator(
    coordinator: &crate::storage::live_store::ManifestCoordinator,
    compact_threshold: usize,
    l2_compact_threshold: usize,
    scratch_dir: Option<&Path>,
    disk_pressure: Option<&DiskPressureStatus>,
) -> SpoolHeadroomSnapshot {
    let counts = coordinator.headroom_segment_counts(compact_threshold, l2_compact_threshold);
    collect_spool_headroom_snapshot_with_counts(
        counts,
        Some(coordinator.data_dir()),
        scratch_dir,
        disk_pressure,
    )
}

/// Build a TTL-cached [`SpoolHeadroomProvider`] backed by [`ManifestCoordinator::snapshot`] so
/// `GET /health` and `GET /metrics` never reload `manifest.json` + `manifest.deltas.jsonl` from
/// disk, always exclude quarantined/compaction-skipped segments, and honor live L0/L1 thresholds.
pub fn build_coordinator_headroom_provider(
    coordinator: Arc<crate::storage::live_store::ManifestCoordinator>,
    compact_threshold: usize,
    l2_compact_threshold: usize,
    scratch_dir: Option<PathBuf>,
    disk_pressure: Option<Arc<DiskPressureStatus>>,
) -> SpoolHeadroomProvider {
    let cache: Arc<std::sync::Mutex<Option<(Instant, SpoolHeadroomSnapshot)>>> =
        Arc::new(std::sync::Mutex::new(None));
    Arc::new(move || {
        let counts = coordinator.headroom_segment_counts(compact_threshold, l2_compact_threshold);
        if let Ok(guard) = cache.lock() {
            if let Some((at, ref snap)) = *guard {
                if at.elapsed() < HEADROOM_CACHE_TTL {
                    let mut fresh = snap.clone();
                    fresh.active_segments_total = counts.0;
                    fresh.l0_segments = counts.1;
                    fresh.l1_segments = counts.2;
                    fresh.l2_segments = counts.3;
                    fresh.tombstoned_segments = counts.4;
                    fresh.compaction_pending_segments = counts.5;
                    if let Some(dp) = disk_pressure
                        .as_deref()
                        .map(|d| d.snapshot())
                        .filter(|s| s.fs_total_bytes > 0)
                    {
                        let used = dp.fs_total_bytes.saturating_sub(dp.fs_available_bytes);
                        fresh.data_dir_total_bytes = Some(dp.fs_total_bytes);
                        fresh.data_dir_used_bytes = Some(used);
                        fresh.data_dir_disk_usage_fraction =
                            Some((used as f64 / dp.fs_total_bytes as f64).clamp(0.0, 1.0));
                    }
                    return fresh;
                }
            }
        }
        let snap = collect_spool_headroom_snapshot_with_counts(
            counts,
            Some(coordinator.data_dir()),
            scratch_dir.as_deref(),
            disk_pressure.as_deref(),
        );
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), snap.clone()));
        }
        snap
    })
}

fn collect_spool_headroom_snapshot(
    data_dir: Option<&Path>,
    scratch_dir: Option<&Path>,
    disk_pressure: Option<&DiskPressureStatus>,
) -> SpoolHeadroomSnapshot {
    use crate::storage::live_store::{SegmentManifest, DEFAULT_COMPACT_THRESHOLD};

    let l1_threshold = std::env::var("NANO_OCSF_L2_COMPACT_THRESHOLD")
        .ok()
        .filter(|v| !nano_budget::is_auto_or_empty(v))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or_else(|| {
            nano_budget::RuntimeResourceBudget::detect().compactor_l2_compact_threshold()
        });
    let counts = data_dir
        .and_then(|dir| SegmentManifest::load(dir).ok().flatten())
        .map(|m| summarize_manifest_headroom(&m, DEFAULT_COMPACT_THRESHOLD, l1_threshold))
        .unwrap_or((0, 0, 0, 0, 0, 0));

    collect_spool_headroom_snapshot_with_counts(counts, data_dir, scratch_dir, disk_pressure)
}

impl ServerState {
    async fn headroom_snapshot(&self) -> SpoolHeadroomSnapshot {
        if let Some(ref provider) = self.headroom_provider {
            let provider = Arc::clone(provider);
            return tokio::task::spawn_blocking(move || provider())
                .await
                .unwrap_or_default();
        }
        let mut cache = self.headroom_cache.lock().await;
        if let Some((at, ref snap)) = *cache {
            if at.elapsed() < HEADROOM_CACHE_TTL {
                let mut fresh = snap.clone();
                // Keep lock-free atomic disk-pressure telemetry instantaneously fresh even on cache hit.
                if let Some(dp) = self.disk_pressure.as_ref().map(|d| d.snapshot()).filter(|s| s.fs_total_bytes > 0) {
                    let used = dp.fs_total_bytes.saturating_sub(dp.fs_available_bytes);
                    fresh.data_dir_total_bytes = Some(dp.fs_total_bytes);
                    fresh.data_dir_used_bytes = Some(used);
                    fresh.data_dir_disk_usage_fraction =
                        Some((used as f64 / dp.fs_total_bytes as f64).clamp(0.0, 1.0));
                }
                return fresh;
            }
        }
        let data_dir = self.headroom_data_dir.clone();
        let scratch_dir = self.headroom_scratch_dir.clone();
        let dp = self.disk_pressure.clone();
        let snap = tokio::task::spawn_blocking(move || {
            collect_spool_headroom_snapshot(
                data_dir.as_deref(),
                scratch_dir.as_deref(),
                dp.as_deref(),
            )
        })
        .await
        .unwrap_or_default();
        *cache = Some((Instant::now(), snap.clone()));
        snap
    }
}

fn render_headroom_prometheus(out: &mut String, h: &SpoolHeadroomSnapshot) {
    let _ = writeln!(
        out,
        "# HELP nano_spool_headroom_active_segments Active and tombstoned segment counts by tier in nano/spool.\n\
         # TYPE nano_spool_headroom_active_segments gauge\n\
         nano_spool_headroom_active_segments{{tier=\"total\"}} {}\n\
         nano_spool_headroom_active_segments{{tier=\"l0\"}} {}\n\
         nano_spool_headroom_active_segments{{tier=\"l1\"}} {}\n\
         nano_spool_headroom_active_segments{{tier=\"l2\"}} {}\n\
         nano_spool_headroom_active_segments{{tier=\"tombstoned\"}} {}\n\
         # HELP nano_spool_headroom_compaction_backlog_segments Segments eligible for L0/L1 compaction.\n\
         # TYPE nano_spool_headroom_compaction_backlog_segments gauge\n\
         nano_spool_headroom_compaction_backlog_segments {}",
        h.active_segments_total,
        h.l0_segments,
        h.l1_segments,
        h.l2_segments,
        h.tombstoned_segments,
        h.compaction_pending_segments,
    );
    if let Some(rss) = h.process_rss_bytes {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_process_rss_bytes Process resident set size in bytes.\n\
             # TYPE nano_spool_headroom_process_rss_bytes gauge\n\
             nano_spool_headroom_process_rss_bytes {rss}"
        );
    }
    if let Some(ws) = h.cgroup_memory_working_set_bytes {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_cgroup_memory_working_set_bytes Container cgroup working-set memory (memory.current - inactive_file) in bytes.\n\
             # TYPE nano_spool_headroom_cgroup_memory_working_set_bytes gauge\n\
             nano_spool_headroom_cgroup_memory_working_set_bytes {ws}"
        );
    }
    if let Some(limit) = h.cgroup_memory_limit_bytes {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_cgroup_memory_limit_bytes Container cgroup memory limit in bytes.\n\
             # TYPE nano_spool_headroom_cgroup_memory_limit_bytes gauge\n\
             nano_spool_headroom_cgroup_memory_limit_bytes {limit}"
        );
        let effective_used = match (h.process_rss_bytes, h.cgroup_memory_working_set_bytes) {
            (Some(rss), Some(ws)) => Some(ws.max(rss)),
            (Some(rss), None) => Some(rss),
            (None, Some(ws)) => Some(ws),
            (None, None) => None,
        };
        if let Some(used) = effective_used.filter(|_| limit > 0) {
            let ratio = used as f64 / limit as f64;
            let _ = writeln!(
                out,
                "# HELP nano_spool_headroom_memory_utilization_ratio Effective container working-set (or process RSS) divided by cgroup memory limit.\n\
                 # TYPE nano_spool_headroom_memory_utilization_ratio gauge\n\
                 nano_spool_headroom_memory_utilization_ratio {ratio:.6}"
            );
        }
    }
    if let Some(used) = h.scratch_used_bytes {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_scratch_used_bytes Current DuckDB scratch/spill directory usage in bytes.\n\
             # TYPE nano_spool_headroom_scratch_used_bytes gauge\n\
             nano_spool_headroom_scratch_used_bytes {used}"
        );
    }
    if let Some(cap) = h.scratch_cap_bytes {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_scratch_cap_bytes Configured DuckDB scratch/spill cap in bytes (NANO_OCSF_DUCKDB_MAX_TEMP_SIZE).\n\
             # TYPE nano_spool_headroom_scratch_cap_bytes gauge\n\
             nano_spool_headroom_scratch_cap_bytes {cap}"
        );
    }
    if let Some(frac) = h
        .data_dir_disk_usage_fraction
        .filter(|f| f.is_finite() && *f >= 0.0)
    {
        let _ = writeln!(
            out,
            "# HELP nano_spool_headroom_data_dir_disk_usage_ratio NVMe data directory disk usage fraction (0.0-1.0).\n\
             # TYPE nano_spool_headroom_data_dir_disk_usage_ratio gauge\n\
             nano_spool_headroom_data_dir_disk_usage_ratio {frac:.6}"
        );
    }
}

async fn handle_health(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<HealthResponse>) {
    let ingestion_paused = state.is_ingestion_paused();
    let disk_emergency_paused = state
        .disk_pressure
        .as_ref()
        .is_some_and(|dp| dp.is_ingest_paused());
    let wal_cap_exceeded = state
        .disk_pressure
        .as_ref()
        .is_some_and(|dp| dp.is_wal_cap_exceeded());
    let disk_backpressured = state.is_disk_backpressured();
    let storage_unhealthy = state
        .storage_health_provider
        .as_ref()
        .and_then(|f| f())
        .or_else(|| state.liveness_health_provider.as_ref().and_then(|f| f()))
        .is_some();
    let ready = !ingestion_paused && !disk_backpressured && !storage_unhealthy;
    let (http_status, status_label) = if disk_emergency_paused || disk_backpressured || storage_unhealthy {
        (StatusCode::SERVICE_UNAVAILABLE, "degraded")
    } else if ingestion_paused {
        (StatusCode::OK, "paused")
    } else {
        (StatusCode::OK, "ok")
    };
    // Gate additive headroom telemetry (and its disk/manifest/procfs probes) behind
    // `authorize_telemetry` so public / load-balancer `/health` probes stay O(1) and
    // never expose internal capacity details.
    let headroom = if state.authorize_telemetry(&headers) {
        Some(state.headroom_snapshot().await)
    } else {
        None
    };
    (
        http_status,
        Json(HealthResponse {
            status: status_label,
            ready,
            ingestion_paused,
            disk_backpressured,
            disk_emergency_paused,
            wal_cap_exceeded,
            parsers_loaded: state.registry.parser_count(),
            hot_reload_gen: state.registry.generation(),
            tier0_breaker: state.tier0_breaker.metrics().health_summary(),
            active_segments_total: headroom.as_ref().map(|h| h.active_segments_total),
            l0_segments: headroom.as_ref().map(|h| h.l0_segments),
            l1_segments: headroom.as_ref().map(|h| h.l1_segments),
            l2_segments: headroom.as_ref().map(|h| h.l2_segments),
            tombstoned_segments: headroom.as_ref().map(|h| h.tombstoned_segments),
            compaction_pending_segments: headroom.as_ref().map(|h| h.compaction_pending_segments),
            process_rss_bytes: headroom.as_ref().and_then(|h| h.process_rss_bytes),
            cgroup_memory_limit_bytes: headroom.as_ref().and_then(|h| h.cgroup_memory_limit_bytes),
            cgroup_memory_current_bytes: headroom.as_ref().and_then(|h| h.cgroup_memory_current_bytes),
            cgroup_memory_working_set_bytes: headroom
                .as_ref()
                .and_then(|h| h.cgroup_memory_working_set_bytes),
            scratch_used_bytes: headroom.as_ref().and_then(|h| h.scratch_used_bytes),
            scratch_cap_bytes: headroom.as_ref().and_then(|h| h.scratch_cap_bytes),
            data_dir_disk_usage_fraction: headroom
                .as_ref()
                .and_then(|h| h.data_dir_disk_usage_fraction),
            data_dir_total_bytes: headroom.as_ref().and_then(|h| h.data_dir_total_bytes),
            data_dir_used_bytes: headroom.as_ref().and_then(|h| h.data_dir_used_bytes),
        }),
    )
}

#[derive(Debug, Clone, Serialize)]
struct StatsEndpointResponse {
    #[serde(flatten)]
    registry: RegistryStats,
    vector_native_requests_total: u64,
    vector_native_events_ingested_total: u64,
    vector_native_rejected_total: u64,
}

async fn handle_stats(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_telemetry(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let vn = state
        .vector_native_metrics
        .as_ref()
        .map(|m| m.snapshot())
        .unwrap_or_default();
    Json(StatsEndpointResponse {
        registry: state.registry.stats(),
        vector_native_requests_total: vn.requests_total,
        vector_native_events_ingested_total: vn.events_ingested_total,
        vector_native_rejected_total: vn.rejected_total,
    })
    .into_response()
}

/// `GET /metrics` — Prometheus text exposition format (`text/plain; version=0.0.4`).
async fn handle_metrics(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_telemetry(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let stats = state.registry.stats();
    let tier0_rules_loaded = state.tier0_engine.rule_count();
    let tier0_signals_total = state.tier0_ring.pushed_total();
    let tier0_ring_dropped_total = state.tier0_ring.dropped_total();
    let tier0_breaker_metrics = state.tier0_breaker.metrics();
    let sink_errors_total = state.sink_error_events.load(Ordering::Relaxed);
    let rejected_connections_total = state.rejected_connections.load(Ordering::Relaxed);
    let ingest_paused: u8 = u8::from(state.is_ingestion_paused());
    let dynamic_tokens_loaded = state.dynamic_tokens.active_count();
    let vn = state
        .vector_native_metrics
        .as_ref()
        .map(|m| m.snapshot())
        .unwrap_or_default();
    let idempotency_deduplicated_total = state.idempotency_cache.deduplicated_total();

    let mut out = String::with_capacity(2560);
    let _ = writeln!(
        out,
        "# HELP nanostore_ingest_events_total Total events ingested by the parser registry.\n\
         # TYPE nanostore_ingest_events_total counter\n\
         nanostore_ingest_events_total {}\n\
         # HELP nanostore_ingest_vrl_errors_total Total VRL execution errors during ingest.\n\
         # TYPE nanostore_ingest_vrl_errors_total counter\n\
         nanostore_ingest_vrl_errors_total {}\n\
         # HELP nanostore_ingest_quarantined_total Total unknown/unmatched events routed to quarantine.\n\
         # TYPE nanostore_ingest_quarantined_total counter\n\
         nanostore_ingest_quarantined_total {}\n\
         # HELP nanostore_parsers_loaded Current number of compiled parsers loaded in the registry.\n\
         # TYPE nanostore_parsers_loaded gauge\n\
         nanostore_parsers_loaded {}\n\
         # HELP nanostore_tier0_rules_loaded Current number of active Tier-0 detection rules loaded.\n\
         # TYPE nanostore_tier0_rules_loaded gauge\n\
         nanostore_tier0_rules_loaded {}\n\
         # HELP nanostore_tier0_signals_total Total Tier-0 detection signals emitted.\n\
         # TYPE nanostore_tier0_signals_total counter\n\
         nanostore_tier0_signals_total {}\n\
         # HELP nanostore_tier0_ring_dropped_total Total Tier-0 signals evicted from the ring buffer before drain.\n\
         # TYPE nanostore_tier0_ring_dropped_total counter\n\
         nanostore_tier0_ring_dropped_total {}\n\
         # HELP nano_ocsf_tier0_signals_suppressed_total Total Tier-0 signals soft-throttled by the per-rule flood circuit breaker.\n\
         # TYPE nano_ocsf_tier0_signals_suppressed_total counter\n\
         nano_ocsf_tier0_signals_suppressed_total {}\n\
         # HELP nano_ocsf_tier0_throttled_rules Current number of (tenant, rule) pairs actively soft-throttled by the Tier-0 flood circuit breaker.\n\
         # TYPE nano_ocsf_tier0_throttled_rules gauge\n\
         nano_ocsf_tier0_throttled_rules {}\n\
         # HELP nanostore_ingest_sink_errors_total Total batches rejected due to fallible sink write failure.\n\
         # TYPE nanostore_ingest_sink_errors_total counter\n\
         nanostore_ingest_sink_errors_total {}\n\
         # HELP nanostore_ingest_rejected_connections_total Total HTTP TCP connections dropped because max_connections was reached.\n\
         # TYPE nanostore_ingest_rejected_connections_total counter\n\
         nanostore_ingest_rejected_connections_total {}\n\
         # HELP nanostore_ingest_paused Whether external ingestion is currently paused (1=paused, 0=active).\n\
         # TYPE nanostore_ingest_paused gauge\n\
         nanostore_ingest_paused {}\n\
         # HELP nanostore_ingest_dynamic_tokens_loaded Active dynamic ingest tokens currently loaded.\n\
         # TYPE nanostore_ingest_dynamic_tokens_loaded gauge\n\
         nanostore_ingest_dynamic_tokens_loaded {}\n\
         # HELP vector_native_requests_total Total Vector v2 gRPC requests received on the mTLS listener.\n\
         # TYPE vector_native_requests_total counter\n\
         vector_native_requests_total {}\n\
         # HELP vector_native_events_ingested_total Total events ingested via the Vector v2 gRPC mTLS listener.\n\
         # TYPE vector_native_events_ingested_total counter\n\
         vector_native_events_ingested_total {}\n\
         # HELP vector_native_rejected_total Total Vector v2 gRPC requests or mTLS handshakes rejected.\n\
         # TYPE vector_native_rejected_total counter\n\
         vector_native_rejected_total {}\n\
         # HELP nano_ingest_idempotency_deduplicated_total Total HTTP ingest requests deduplicated by Idempotency-Key.\n\
         # TYPE nano_ingest_idempotency_deduplicated_total counter\n\
         nano_ingest_idempotency_deduplicated_total {}\n\
         # HELP nanostore_ingest_pipeline_dropped_total Total events intentionally dropped by active pipeline filter/sample steps.\n\
         # TYPE nanostore_ingest_pipeline_dropped_total counter\n\
         nanostore_ingest_pipeline_dropped_total {}",
        stats.total_events,
        stats.vrl_error_events,
        stats.unknown_quarantined_events,
        stats.parsers_loaded,
        tier0_rules_loaded,
        tier0_signals_total,
        tier0_ring_dropped_total,
        tier0_breaker_metrics.signals_suppressed_total,
        tier0_breaker_metrics.active_throttled_rules,
        sink_errors_total,
        rejected_connections_total,
        ingest_paused,
        dynamic_tokens_loaded,
        vn.requests_total,
        vn.events_ingested_total,
        vn.rejected_total,
        idempotency_deduplicated_total,
        stats.pipeline_dropped_events,
    );
    state.tenant_quota.render_prometheus(&mut out);
    state.dynamic_tokens.render_prometheus_usage(&mut out);
    render_wave6c_ingest_metrics(&mut out, &state, &stats);
    state.direct_ocsf_metrics.render_prometheus(&mut out);
    let _ = writeln!(
        out,
        "# HELP nanostore_entity_dir_evictions_total Total entity-directory entries evicted due to entity-count or byte-budget caps.\n\
         # TYPE nanostore_entity_dir_evictions_total counter\n\
         nanostore_entity_dir_evictions_total {}\n\
         # HELP nanostore_entity_dir_snapshot_oversize_skips_total Total entity-directory snapshots rejected or skipped for exceeding snapshot size caps.\n\
         # TYPE nanostore_entity_dir_snapshot_oversize_skips_total counter\n\
         nanostore_entity_dir_snapshot_oversize_skips_total {}",
        crate::storage::entity_directory::entity_dir_evictions_total(),
        crate::storage::entity_directory::entity_dir_snapshot_oversize_skips_total(),
    );
    // Wave 6C (C4): request bodies refused before they were read because the body budget was full.
    let body_budget_free_kib = state.body_buffer_budget.available_permits();
    let _ = writeln!(
        out,
        "# HELP nano_ingest_body_budget_refused_total Ingest requests refused before their body was read because the buffered-body byte budget was full.\n\
         # TYPE nano_ingest_body_budget_refused_total counter\n\
         nano_ingest_body_budget_refused_total {}\n\
         # HELP nano_ingest_backpressure_fast_rejected_total Ingest requests shed with HTTP 429 before body read/parse due to downstream buffer or permit saturation.\n\
         # TYPE nano_ingest_backpressure_fast_rejected_total counter\n\
         nano_ingest_backpressure_fast_rejected_total {}\n\
         # HELP nano_ingest_body_budget_in_use_bytes Bytes reserved by request bodies being read or processed.\n\
         # TYPE nano_ingest_body_budget_in_use_bytes gauge\n\
         nano_ingest_body_budget_in_use_bytes {}",
        state.body_buffer_refused.load(Ordering::Relaxed),
        state.backpressure_fast_rejected.load(Ordering::Relaxed),
        state.body_buffer_budget_kib.saturating_sub(body_budget_free_kib).saturating_mul(1024),
    );
    // Round 3 #4: shared idempotency / quota state.
    let _ = writeln!(
        out,
        "# HELP nano_ingest_idempotency_conflicts_total Ingest requests refused because their Idempotency-Key was already used with a different body.\n\
         # TYPE nano_ingest_idempotency_conflicts_total counter\n\
         nano_ingest_idempotency_conflicts_total {}\n\
         # HELP nano_ingest_shared_state_errors_total Shared idempotency or quota calls that failed and fell back to this replica's state.\n\
         # TYPE nano_ingest_shared_state_errors_total counter\n\
         nano_ingest_shared_state_errors_total {}\n\
         # HELP nano_ingest_shared_state_enabled 1 when idempotency and tenant quota are shared across ingest replicas.\n\
         # TYPE nano_ingest_shared_state_enabled gauge\n\
         nano_ingest_shared_state_enabled {}",
        state.idempotency_cache.conflicts_total(),
        state.idempotency_cache.shared_errors_total() + state.tenant_quota.shared_errors_total(),
        u8::from(state.idempotency_cache.shared.is_some()),
    );
    state.ingest_latency.render_prometheus(&mut out);
    if let Some(jm) = crate::sizing::read_jemalloc_stats() {
        let _ = writeln!(
            out,
            "# HELP nano_spool_jemalloc_allocated_bytes Total bytes currently allocated by Rust code via jemalloc.\n\
             # TYPE nano_spool_jemalloc_allocated_bytes gauge\n\
             nano_spool_jemalloc_allocated_bytes {}\n\
             # HELP nano_spool_jemalloc_active_bytes Total bytes in active jemalloc pages.\n\
             # TYPE nano_spool_jemalloc_active_bytes gauge\n\
             nano_spool_jemalloc_active_bytes {}\n\
             # HELP nano_spool_jemalloc_resident_bytes Maximum bytes in physically resident jemalloc data pages.\n\
             # TYPE nano_spool_jemalloc_resident_bytes gauge\n\
             nano_spool_jemalloc_resident_bytes {}\n\
             # HELP nano_spool_jemalloc_mapped_bytes Total bytes in active extents mapped by jemalloc.\n\
             # TYPE nano_spool_jemalloc_mapped_bytes gauge\n\
             nano_spool_jemalloc_mapped_bytes {}\n\
             # HELP nano_spool_jemalloc_retained_bytes Virtual memory bytes retained by jemalloc for future reuse.\n\
             # TYPE nano_spool_jemalloc_retained_bytes gauge\n\
             nano_spool_jemalloc_retained_bytes {}",
            jm.allocated_bytes, jm.active_bytes, jm.resident_bytes, jm.mapped_bytes, jm.retained_bytes,
        );
    }
    let headroom = state.headroom_snapshot().await;
    render_headroom_prometheus(&mut out, &headroom);

    if let Some(ref provider) = state.metrics_provider {
        let extra = provider();
        let trimmed = extra.trim_matches('\n');
        if !trimmed.is_empty() {
            out.push_str(trimmed);
            out.push('\n');
        }
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
        .into_response()
}

// =============================================================================
// Native OpenTelemetry (OTLP/HTTP JSON + Protobuf) Receiver Endpoints (NAN-6022, NAN-6079)
// =============================================================================

fn otlp_error_response(err: OtlpDecodeError) -> (StatusCode, Json<JsonValue>) {
    if matches!(err, OtlpDecodeError::InflightBudgetExceeded) {
        return otlp_backpressure_response();
    }
    let status = match &err {
        OtlpDecodeError::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        OtlpDecodeError::UnsupportedEncoding(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        OtlpDecodeError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        OtlpDecodeError::InflightBudgetExceeded => StatusCode::TOO_MANY_REQUESTS,
        OtlpDecodeError::InvalidEncoding(_)
        | OtlpDecodeError::InvalidGzip(_)
        | OtlpDecodeError::InvalidZstd(_)
        | OtlpDecodeError::InvalidJson(_)
        | OtlpDecodeError::InvalidProtobuf(_) => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(serde_json::json!({
            "code": status.as_u16(),
            "message": err.to_string(),
        })),
    )
}

fn otlp_ok_response(format: OtlpPayloadFormat) -> axum::response::Response {
    match format {
        OtlpPayloadFormat::Protobuf => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-protobuf")],
            Bytes::new(),
        )
            .into_response(),
        OtlpPayloadFormat::Json => (StatusCode::OK, Json(serde_json::json!({}))).into_response(),
    }
}

fn otlp_unauthorized_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "code": 16,
            "message": "Unauthorized: invalid or missing ingest token",
        })),
    )
}

fn otlp_disk_backpressure_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "code": 14,
            "message": "Ingest paused due to disk pressure",
        })),
    )
}

fn otlp_backpressure_response() -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "code": 8,
            "message": "Server is busy",
        })),
    )
}

fn otlp_max_decompressed_bytes(max_body_bytes: usize) -> usize {
    max_body_bytes
        .saturating_mul(8)
        .min(DEFAULT_MAX_OTLP_DECOMPRESSED_BYTES)
        .max(max_body_bytes)
}

/// `POST /otlp/v1/logs` and `POST /v1/logs` — unpacks OTLP logs (JSON or Protobuf, plain or gzip)
/// into canonical OCSF 1.10.0 records and feeds them directly into the `nanostore` OCSF ingest pipeline.
async fn handle_otlp_logs(
    State(state): State<ServerState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .map(|axum::Extension(v)| v.caller)
        .or_else(|| state.authenticate_otlp(&headers))
    else {
        return otlp_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return otlp_disk_backpressure_response().into_response();
    }
    if body.len() > state.max_body_bytes {
        return otlp_error_response(OtlpDecodeError::PayloadTooLarge(state.max_body_bytes))
            .into_response();
    }
    let is_replay = extract_replay_header(&headers);
    let trusted_internal = state.authorize_internal(&headers);
    if is_replay && !trusted_internal {
        return otlp_replay_forbidden_response().into_response();
    }
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return otlp_tenant_forbidden_response().into_response(),
    };
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(msg) => return otlp_bad_idempotency_header_response(msg),
    };
    let batch_dedup_prefix = match extract_batch_dedup_prefix_header(&headers) {
        Ok(p) => p,
        Err(msg) => return otlp_bad_idempotency_header_response(msg),
    };
    // Round 3 #4: claim the key before writing (shared across replicas when configured).
    // Every early return below drops the ticket, which releases the claim.
    let idem_ticket = match idem_start(
        &state.idempotency_cache,
        &tenant_id,
        idempotency_key.as_deref(),
        &body,
    ) {
        Ok(t) => t,
        Err(IdemDecision::Duplicate(orig_accepted)) => return deduplicated_otlp_response(orig_accepted),
        Err(d) => return idempotency_conflict_response(matches!(d, IdemDecision::InFlight)),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return otlp_tenant_quota_exceeded_response();
    }
    let Some(guard) = state.acquire_for_logs(&tenant_id, body.len(), &headers).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return otlp_backpressure_response().into_response();
    };
    let allow_client_dedup = ingest_auth.has_valid_ingest_token() || trusted_internal;
    let ingest_time_ms = now_ms();
    let bound_source_type = ingest_auth.bound_source_type().map(str::to_owned);
    let declared_header_source = extract_source_hint_header(&headers);
    let registry = Arc::clone(&state.registry);
    let policy = state.registry.dirty_data_policy();
    let max_decompressed = otlp_max_decompressed_bytes(state.max_body_bytes);
    let sink = state.sink.clone();
    let fallible_sink = state.fallible_sink.clone();
    let sink_error_events = Arc::clone(&state.sink_error_events);
    let enricher = state.enricher.clone();
    let enrichment_grant = state.enrichment_grant;
    let tier0_engine = Arc::clone(&state.tier0_engine);
    let tier0_ring = Arc::clone(&state.tier0_ring);
    let tier0_breaker = Arc::clone(&state.tier0_breaker);
    let tenant_quota = Arc::clone(&state.tenant_quota);
    let shard_id = state.shard_id;
    let max_records_per_request = state.max_records_per_request;

    enum OtlpLogsError {
        Decode(OtlpDecodeError),
        TooManyRecords(usize),
        TooManyBuckets(usize, usize),
        QuotaExceeded,
        Sink(anyhow::Error),
    }

    let res = spawn_blocking_settling(
        idem_ticket,
        |r: &Result<(OtlpPayloadFormat, usize, usize), OtlpLogsError>| {
            r.as_ref().ok().map(|(_, n, _)| *n)
        },
        move || {
        let guard = guard;
        let (mut records, fmt) = decode_and_unpack_otlp_logs_with_guard(
            &headers,
            &body,
            max_decompressed,
            ingest_time_ms,
            shard_id,
            &policy,
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
            Some(&guard),
        )
        .map_err(|err| {
            if matches!(err, OtlpDecodeError::InflightBudgetExceeded) {
                tenant_quota.refund_bytes(&tenant_id, quota_bytes);
            }
            OtlpLogsError::Decode(err)
        })?;
        if records.len() > max_records_per_request {
            return Err(OtlpLogsError::TooManyRecords(max_records_per_request));
        }
        let mut otlp_pipeline_dropped = 0usize;
        if !records.is_empty() {
            if let Some(ref bound_src) = bound_source_type {
                if let Some(claimed) = normalized_claimed_source_type(
                    Some(bound_src.as_str()),
                    declared_header_source.as_deref(),
                ) {
                    stamp_claimed_source_type(&mut records, claimed, false);
                }
                pin_records_to_bound_source(&mut records, &registry, bound_src);
            }
            let mut filtered = Vec::with_capacity(records.len());
            for r in records {
                match registry.apply_tenant_pipeline_to_record(&tenant_id, r, shard_id) {
                    PipelineParseOutcome::Record(rec) => filtered.push(rec),
                    PipelineParseOutcome::Dropped => otlp_pipeline_dropped += 1,
                }
            }
            records = filtered;
        }
        // R3-a2-6: the same (class, UTC day) fan-out cap as /ingest, before any charge.
        let max_buckets = max_buckets_per_request();
        if max_buckets > 0 {
            let buckets = distinct_class_day_buckets(&records);
            if buckets > max_buckets {
                tenant_quota.refund_bytes(&tenant_id, quota_bytes);
                return Err(OtlpLogsError::TooManyBuckets(buckets, max_buckets));
            }
        }
        let accepted_count = records.len();
        if accepted_count > 0 && !tenant_quota.try_consume_events(&tenant_id, accepted_count) {
            tenant_quota.refund_bytes(&tenant_id, quota_bytes);
            return Err(OtlpLogsError::QuotaExceeded);
        }
        if !records.is_empty() {
            if !trusted_internal {
                strip_untrusted_nano_unmapped_fields(&mut records);
                sanitize_untrusted_privileged_records(
                    &mut records,
                    &registry,
                    bound_source_type.as_deref(),
                    shard_id,
                );
            }
            if allow_client_dedup {
                stamp_client_dedup_keys(
                    &mut records,
                    &tenant_id,
                    batch_dedup_prefix.as_deref(),
                    &[],
                );
            }
            if is_replay {
                stamp_replay_flag(&mut records);
            }
            if let Some(ref enricher) = enricher {
                enricher.enrich_batch_for_tenant(&tenant_id, &mut records, &enrichment_grant);
            }
            // NEW-P1-4 / P0-1 / P0-2:
            // - Stamp authoritative tenant ID before handing to `fallible_sink`/`sink`.
            // - Emit Tier-0 signals strictly AFTER `fallible_sink` succeeds with ZERO full-batch
            //   `records.clone()`!
            match (fallible_sink.as_ref(), sink.as_ref()) {
                (Some(fs), Some(s)) => {
                    stamp_batch_authoritative_tenant(&mut records, &tenant_id);
                    if let Err(err) = fs(records.clone()) {
                        sink_error_events.fetch_add(1, Ordering::Relaxed);
                        return Err(OtlpLogsError::Sink(err));
                    }
                    evaluate_tier0_on_batch(
                        &tier0_engine,
                        &tier0_ring,
                        &tier0_breaker,
                        &tenant_id,
                        &mut records,
                    );
                    s(records);
                }
                (Some(fs), None) => {
                    let pending_tier0 = pre_evaluate_tier0_for_post_wal_emit(
                        &tier0_engine,
                        &tenant_id,
                        &records,
                    );
                    stamp_batch_authoritative_tenant(&mut records, &tenant_id);
                    if let Err(err) = fs(records) {
                        sink_error_events.fetch_add(1, Ordering::Relaxed);
                        return Err(OtlpLogsError::Sink(err));
                    }
                    commit_pending_tier0(pending_tier0, &tier0_ring, &tier0_breaker, &tenant_id);
                }
                (None, Some(s)) => {
                    evaluate_tier0_on_batch(
                        &tier0_engine,
                        &tier0_ring,
                        &tier0_breaker,
                        &tenant_id,
                        &mut records,
                    );
                    stamp_batch_authoritative_tenant(&mut records, &tenant_id);
                    s(records);
                }
                (None, None) => {
                    evaluate_tier0_on_batch(
                        &tier0_engine,
                        &tier0_ring,
                        &tier0_breaker,
                        &tenant_id,
                        &mut records,
                    );
                }
            }
        }
        Ok::<(OtlpPayloadFormat, usize, usize), OtlpLogsError>((
            fmt,
            accepted_count,
            otlp_pipeline_dropped,
        ))
    })
    .await;

    match res {
        Ok(Ok((fmt, _accepted_count, otlp_pipeline_dropped))) => {
            let mut resp = otlp_ok_response(fmt);
            if otlp_pipeline_dropped > 0 {
                if let Ok(val) = axum::http::HeaderValue::from_str(&otlp_pipeline_dropped.to_string()) {
                    resp.headers_mut().insert("x-nano-pipeline-dropped", val);
                }
            }
            resp
        }
        Ok(Err(OtlpLogsError::Decode(err))) => otlp_error_response(err).into_response(),
        Ok(Err(OtlpLogsError::QuotaExceeded)) => otlp_tenant_quota_exceeded_response(),
        Ok(Err(OtlpLogsError::TooManyBuckets(buckets, max_buckets))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "code": 422,
                "message": format!(
                    "This request spans {buckets} (event class, UTC day) buckets; the limit is {max_buckets}. Split backfills by time range."
                ),
            })),
        )
            .into_response(),
        Ok(Err(OtlpLogsError::TooManyRecords(limit))) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "code": 413,
                "message": format!("OTLP logs request exceeds max_records_per_request limit of {limit}"),
            })),
        )
            .into_response(),
        Ok(Err(OtlpLogsError::Sink(err))) => {
            if err.to_string().starts_with("OVERLOADED:") {
                tracing::warn!(error = %err, "OTLP logs ingest buffer cap reached; returning 429");
                return otlp_backpressure_response().into_response();
            }
            tracing::warn!(error = %err, "OTLP logs fallible_sink write failed; returning 503");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "code": 14,
                    "message": format!("Ingest sink backpressure/write failed: {err}"),
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "OTLP logs ingest worker panicked or cancelled");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "code": 13,
                    "message": "OTLP logs ingest worker failed",
                })),
            )
                .into_response()
        }
    }
}

/// `POST /otlp/v1/traces` and `POST /v1/traces` — unpacks bounded tenant-scoped OTLP spans
/// (JSON or Protobuf, plain or gzip) into `OtelStore::buffer_spans` (P0-8, P1-6, NAN-6079).
async fn handle_otlp_traces(
    State(state): State<ServerState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .map(|axum::Extension(v)| v.caller)
        .or_else(|| state.authenticate_otlp(&headers))
    else {
        return otlp_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return otlp_disk_backpressure_response().into_response();
    }
    if body.len() > state.max_body_bytes {
        return otlp_error_response(OtlpDecodeError::PayloadTooLarge(state.max_body_bytes))
            .into_response();
    }
    let trusted_internal = state.authorize_internal(&headers);
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return otlp_tenant_forbidden_response().into_response(),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return otlp_tenant_quota_exceeded_response();
    }
    let Some(otel_store) = state.otel_store.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "code": 14,
                "message": "Native OTel store is not configured",
            })),
        )
            .into_response();
    };
    let Some(guard) = state.acquire_for(&tenant_id, body.len()).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return otlp_backpressure_response().into_response();
    };
    let ingest_time_ms = now_ms();
    let max_decompressed = otlp_max_decompressed_bytes(state.max_body_bytes);
    let tenant_quota = Arc::clone(&state.tenant_quota);

    let res = tokio::task::spawn_blocking(move || {
        let guard = guard;
        let (spans, fmt) = match decode_and_unpack_otlp_traces_with_guard(
            &headers,
            &body,
            max_decompressed,
            ingest_time_ms,
            &tenant_id,
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
            Some(&guard),
        ) {
            Ok(v) => v,
            Err(err) => {
                if matches!(err, OtlpDecodeError::InflightBudgetExceeded) {
                    tenant_quota.refund_bytes(&tenant_id, quota_bytes);
                }
                return Err(otlp_error_response(err).into_response());
            }
        };
        if !spans.is_empty() && !tenant_quota.try_consume_events(&tenant_id, spans.len()) {
            tenant_quota.refund_bytes(&tenant_id, quota_bytes);
            return Err(otlp_tenant_quota_exceeded_response());
        }
        if !spans.is_empty() {
            otel_store.buffer_spans(spans).map_err(|e| {
                tracing::error!(error = %e, "failed to buffer/persist OTLP spans in OtelStore");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "code": 13,
                        "message": "failed to persist OTLP spans",
                    })),
                )
                    .into_response()
            })?;
        }
        Ok(fmt)
    })
    .await;

    match res {
        Ok(Ok(fmt)) => otlp_ok_response(fmt),
        Ok(Err(err_resp)) => err_resp,
        Err(e) => {
            tracing::error!(error = %e, "OTLP traces ingest worker panicked or cancelled");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "code": 13,
                    "message": "OTLP traces ingest worker failed",
                })),
            )
                .into_response()
        }
    }
}

/// `POST /otlp/v1/metrics` and `POST /v1/metrics` — unpacks bounded tenant-scoped OTLP metrics
/// (JSON or Protobuf, plain or gzip) into `OtelStore::buffer_metrics` (P0-8, P1-6, NAN-6079).
async fn handle_otlp_metrics(
    State(state): State<ServerState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .map(|axum::Extension(v)| v.caller)
        .or_else(|| state.authenticate_otlp(&headers))
    else {
        return otlp_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return otlp_disk_backpressure_response().into_response();
    }
    if body.len() > state.max_body_bytes {
        return otlp_error_response(OtlpDecodeError::PayloadTooLarge(state.max_body_bytes))
            .into_response();
    }
    let trusted_internal = state.authorize_internal(&headers);
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return otlp_tenant_forbidden_response().into_response(),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return otlp_tenant_quota_exceeded_response();
    }
    let Some(otel_store) = state.otel_store.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "code": 14,
                "message": "Native OTel store is not configured",
            })),
        )
            .into_response();
    };
    let Some(guard) = state.acquire_for(&tenant_id, body.len()).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return otlp_backpressure_response().into_response();
    };
    let ingest_time_ms = now_ms();
    let max_decompressed = otlp_max_decompressed_bytes(state.max_body_bytes);
    let tenant_quota = Arc::clone(&state.tenant_quota);

    let res = tokio::task::spawn_blocking(move || {
        let guard = guard;
        let (points, fmt) = match decode_and_unpack_otlp_metrics_with_guard(
            &headers,
            &body,
            max_decompressed,
            ingest_time_ms,
            &tenant_id,
            DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
            Some(&guard),
        ) {
            Ok(v) => v,
            Err(err) => {
                if matches!(err, OtlpDecodeError::InflightBudgetExceeded) {
                    tenant_quota.refund_bytes(&tenant_id, quota_bytes);
                }
                return Err(otlp_error_response(err).into_response());
            }
        };
        if !points.is_empty() && !tenant_quota.try_consume_events(&tenant_id, points.len()) {
            tenant_quota.refund_bytes(&tenant_id, quota_bytes);
            return Err(otlp_tenant_quota_exceeded_response());
        }
        if !points.is_empty() {
            otel_store.buffer_metrics(points).map_err(|e| {
                tracing::error!(error = %e, "failed to buffer/persist OTLP metrics in OtelStore");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "code": 13,
                        "message": "failed to persist OTLP metrics",
                    })),
                )
                    .into_response()
            })?;
        }
        Ok(fmt)
    })
    .await;

    match res {
        Ok(Ok(fmt)) => otlp_ok_response(fmt),
        Ok(Err(err_resp)) => err_resp,
        Err(e) => {
            tracing::error!(error = %e, "OTLP metrics ingest worker panicked or cancelled");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "code": 13,
                    "message": "OTLP metrics ingest worker failed",
                })),
            )
                .into_response()
        }
    }
}

// =============================================================================
// Internal Live `ocsf-forge` Control-Plane Endpoints (NAN-6021, P0-2, P1-3)
// =============================================================================

/// Maximum raw log samples accepted per `/internal/parsers/forge/*` control-plane request.
const MAX_FORGE_CONTROL_SAMPLES: usize = 500;
/// Upper bound on CEGIS repair rounds per control-plane request.
const MAX_FORGE_ROUNDS: usize = 8;

fn forge_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<JsonValue>) {
    (status, Json(serde_json::json!({ "error": msg.into() })))
}

fn validate_forge_samples(
    raw_samples: Vec<String>,
    field_name: &str,
) -> Result<Vec<String>, (StatusCode, Json<JsonValue>)> {
    if raw_samples.len() > MAX_FORGE_CONTROL_SAMPLES {
        return Err(forge_err(
            StatusCode::BAD_REQUEST,
            format!(
                "too many {field_name} ({}); max is {MAX_FORGE_CONTROL_SAMPLES}",
                raw_samples.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(raw_samples.len());
    let mut total_bytes = 0usize;
    for (idx, sample) in raw_samples.into_iter().enumerate() {
        let trimmed = sample.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_FORGE_SAMPLE_BYTES {
            return Err(forge_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "{field_name}[{idx}] exceeds per-sample cap of {MAX_FORGE_SAMPLE_BYTES} bytes"
                ),
            ));
        }
        total_bytes = total_bytes.saturating_add(trimmed.len());
        if total_bytes > MAX_FORGE_TOTAL_SAMPLE_BYTES {
            return Err(forge_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "{field_name} total payload exceeds cap of {MAX_FORGE_TOTAL_SAMPLE_BYTES} bytes"
                ),
            ));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

fn build_override_engine(
    provider: Option<&str>,
    max_rounds: Option<usize>,
) -> Result<Option<ForgeEngine>, String> {
    if provider.is_none() && max_rounds.is_none() {
        return Ok(None);
    }
    let prov = provider.unwrap_or("auto");
    let backend = AutoBackend::from_provider(prov, None).map_err(|e| e.to_string())?;
    let mut cfg = ForgeConfig::default();
    if let Some(r) = max_rounds {
        cfg.max_rounds = r.clamp(1, MAX_FORGE_ROUNDS);
    }
    Ok(Some(ForgeEngine::with_backend(cfg, backend)))
}

/// `POST /internal/parsers/forge/profile` — Stage-1 deterministic sample profiler.
async fn handle_forge_profile(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ForgeProfileRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let samples = match validate_forge_samples(req.samples, "samples") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if samples.is_empty() {
        return forge_err(
            StatusCode::BAD_REQUEST,
            "samples must contain at least one non-empty log line",
        );
    }
    let ocsf_version = state.forge.ocsf_version().to_string();
    let res = tokio::task::spawn_blocking(move || ocsf_forge::profiler::profile_samples(&samples))
        .await;
    match res {
        Ok(profile) => (
            StatusCode::OK,
            Json(serde_json::to_value(ForgeProfileResponse {
                ocsf_version,
                profile,
            })
            .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }))),
        ),
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("profile worker failed: {e}"),
        ),
    }
}

/// `POST /internal/parsers/forge/synth` — 5-Gate CEGIS synthesis with optional live ArcSwap promote.
///
/// Guarded by `X-Nano-Internal-Token`, bounded concurrency Semaphore (`max_concurrent_forge_jobs`),
/// 64 KiB/sample & 1 MiB total caps, and offloaded via `spawn_blocking` (P0-2, P1-3).
async fn handle_forge_synth(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ForgeSynthRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let samples = match validate_forge_samples(req.samples, "samples") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if samples.is_empty() {
        return forge_err(
            StatusCode::BAD_REQUEST,
            "samples must contain at least one non-empty log line",
        );
    }


    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| extract_tenant_header(&headers, true));
    // Round 3 #9: forge permits are charged per tenant; one tenant cannot hold the whole pool.
    let Some(forge_permit) = state.forge_permits.try_acquire_for(&tenant_id, 0) else {
        return forge_err(
            StatusCode::TOO_MANY_REQUESTS,
            "forge synthesizer is busy (concurrency limit reached)",
        );
    };
    let fingerprint = req
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| structural_fingerprint(&samples[0]));

    let override_engine = match build_override_engine(req.provider.as_deref(), req.max_rounds) {
        Ok(e) => e,
        Err(err) => return forge_err(StatusCode::BAD_REQUEST, err),
    };

    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let auto_parsers_dir = state.auto_parsers_dir.clone();
    let source_hint = req.source_hint;
    let promote = req.promote;
    let rt_handle = tokio::runtime::Handle::current();

    // Offload CPU-heavy VRL compile/verify/CEGIS synthesis to blocking pool (P1-3).
    let res = tokio::task::spawn_blocking(move || {
        let _permit = forge_permit;
        let artifact = match override_engine {
            Some(engine) => rt_handle.block_on(engine.forge(&samples, source_hint.as_deref())),
            None => rt_handle.block_on(forge.forge_only(&samples, source_hint.as_deref())),
        };
        let artifact = match artifact {
            Ok(a) => a,
            Err(err) => {
                return forge_err(
                    StatusCode::BAD_GATEWAY,
                    format!("forge synthesis failed: {err}"),
                );
            }
        };

        if promote {
            match forge.promote_verified_artifact(
                &registry,
                artifact,
                &tenant_id,
                &fingerprint,
                &samples,
                auto_parsers_dir.as_deref(),
            ) {
                Ok(outcome) => {
                    let status = if outcome.promoted {
                        StatusCode::OK
                    } else {
                        StatusCode::UNPROCESSABLE_ENTITY
                    };
                    (
                        status,
                        Json(
                            serde_json::to_value(&outcome)
                                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
                        ),
                    )
                }
                Err(err) => forge_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("promote failed: {err}"),
                ),
            }
        } else {
            let rejection_reason = if !artifact.verification.passed {
                Some("5-Gate verification did not pass (dry-run synth, not promoted)".to_string())
            } else {
                None
            };
            let dry_run = ForgeHotSwapResult {
                promoted: false,
                parser_name: artifact.parser_name,
                source_type: artifact.source_type,
                ocsf_version: artifact.ocsf_version,
                tenant_id,
                fingerprint,
                backend_used: artifact.backend_used,
                rounds_used: artifact.rounds_used,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                rejection_reason,
                diagnostics: artifact.verification.errors.clone(),
                verification: artifact.verification,
                parser_vrl: artifact.parser_vrl,
                parser_yaml: artifact.parser_yaml,
            };
            (
                StatusCode::OK,
                Json(
                    serde_json::to_value(&dry_run)
                        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
                ),
            )
        }
    })
    .await;

    match res {
        Ok(resp) => resp,
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("forge synth worker failed: {e}"),
        ),
    }
}

/// `POST /internal/parsers/forge/validate` — 5-Gate + golden-sample validation of `parser.yaml`.
async fn handle_forge_validate(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ForgeValidateRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if req.parser_yaml.trim().is_empty() {
        return forge_err(StatusCode::BAD_REQUEST, "parser_yaml must not be empty");
    }
    if req.parser_yaml.len() > MAX_FORGE_PARSER_YAML_BYTES {
        return forge_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("parser_yaml exceeds cap of {MAX_FORGE_PARSER_YAML_BYTES} bytes"),
        );
    }
    let samples = match validate_forge_samples(req.samples, "samples") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let parser_yaml = req.parser_yaml;
    let min_entity_coverage = req.min_entity_coverage;
    let res = tokio::task::spawn_blocking(move || {
        validate_parser_yaml(&parser_yaml, &samples, min_entity_coverage)
    })
    .await;
    match res {
        Ok(Ok(report)) => (
            StatusCode::OK,
            Json(
                serde_json::to_value(&report)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Err(err)) => forge_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("validate worker failed: {e}"),
        ),
    }
}

/// `POST /internal/parsers/forge/repair` — golden-gated schema-drift repair with optional v2 hot-swap.
async fn handle_forge_repair(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ForgeRepairRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if let Some(ref yaml) = req.existing_yaml {
        if yaml.len() > MAX_FORGE_PARSER_YAML_BYTES {
            return forge_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("existing_yaml exceeds cap of {MAX_FORGE_PARSER_YAML_BYTES} bytes"),
            );
        }
    }
    let mut drifted_samples = match validate_forge_samples(req.drifted_samples, "drifted_samples") {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let explicit_tenant = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("x-tenant-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    // NEW-P0-1: Global built-in replacement is ONLY permitted when BOTH
    // `allow_global_builtin_override == true` AND caller scope is global (`tenant_id` is `None`).
    let allow_global_builtin_override =
        req.allow_global_builtin_override && explicit_tenant.is_none();
    let req_tenant = explicit_tenant
        .clone()
        .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());

    // Enforce blocked-repair exponential cooldown (covers BOTH built-in and tracked parsers)
    // unless explicitly overridden with `force: true` by an interactive operator.
    if !req.force {
        if let Some(pname) = req
            .parser_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(rem_secs) = state
                .forge
                .blocked_repair_cooldown_remaining_secs(&req_tenant, pname)
            {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "drift repair for `{pname}` is in blocked-repair cooldown ({rem_secs}s remaining); pass force=true to override"
                        ),
                        "cooldown_remaining_secs": rem_secs,
                        "parser_name": pname,
                        "tenant_id": req_tenant,
                        "promotion_allowed": false,
                        "promoted_v2": false,
                        "v1_kept_live": true,
                    })),
                );
            }
        }
    }

    let tracked = req
        .parser_name
        .as_deref()
        .and_then(|n| state.forge.get_tracked_record_for_tenant(&req_tenant, n));

    let existing_yaml = match req
        .existing_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(y) => y.to_string(),
        None => match tracked.as_ref() {
            Some(rec) => rec.parser_yaml.clone(),
            None => match req.parser_name.as_deref().and_then(|pname| {
                state
                    .forge
                    .resolve_existing_parser_source(
                        Some(&req_tenant),
                        pname,
                        state.auto_parsers_dir.as_deref(),
                    )
                    .ok()
            }) {
                Some(resolved) => resolved.parser_yaml,
                None => {
                    return forge_err(
                        StatusCode::NOT_FOUND,
                        "existing_yaml not provided and parser_name is not a tracked auto-forged or built-in parser",
                    );
                }
            },
        },
    };

    if drifted_samples.is_empty() {
        if let Some(pname) = req.parser_name.as_deref() {
            if let Some(snap) = state.registry.drift_snapshot_for_tenant(&req_tenant, pname) {
                let mut seen = std::collections::HashSet::new();
                for s in snap
                    .unmapped_key_spike_samples
                    .into_iter()
                    .chain(snap.fallback_samples.into_iter())
                {
                    if seen.insert(s.clone()) {
                        drifted_samples.push(s);
                    }
                }
            }
        }
    }
    if drifted_samples.is_empty() {
        return forge_err(
            StatusCode::BAD_REQUEST,
            "drifted_samples is empty and no live drift samples were buffered for parser_name",
        );
    }

    // Round 3 #9: forge permits are charged per tenant; one tenant cannot hold the whole pool.
    let Some(forge_permit) = state.forge_permits.try_acquire_for(&req_tenant, 0) else {
        return forge_err(
            StatusCode::TOO_MANY_REQUESTS,
            "forge synthesizer is busy (concurrency limit reached)",
        );
    };

    let mut existing_fps: Vec<String> = tracked
        .as_ref()
        .map(|t| t.fingerprints.clone())
        .unwrap_or_default();
    if let Some(fp) = req
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !existing_fps.iter().any(|x| x == fp) {
            existing_fps.push(fp.to_string());
        }
    }

    let override_engine = match build_override_engine(req.provider.as_deref(), req.max_rounds) {
        Ok(e) => e,
        Err(err) => return forge_err(StatusCode::BAD_REQUEST, err),
    };

    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let auto_parsers_dir = state.auto_parsers_dir.clone();
    let parser_name = req.parser_name;
    let promote = req.promote;
    let rt_handle = tokio::runtime::Handle::current();

    let res = tokio::task::spawn_blocking(move || {
        let _permit = forge_permit;
        rt_handle.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(170),
                forge.repair_and_maybe_promote_with_options(
                    override_engine.as_ref(),
                    &registry,
                    &existing_yaml,
                    &drifted_samples,
                    explicit_tenant.as_deref(),
                    &existing_fps,
                    parser_name.as_deref(),
                    auto_parsers_dir.as_deref(),
                    promote,
                    allow_global_builtin_override,
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("drift repair timed out after 170s"))?
        })
    })
    .await;

    match res {
        Ok(Ok(outcome)) => {
            let status = if promote && !outcome.promoted_v2 {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::OK
            };
            (
                status,
                Json(
                    serde_json::to_value(&outcome)
                        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
                ),
            )
        }
        Ok(Err(err)) => forge_err(StatusCode::BAD_REQUEST, format!("drift repair failed: {err}")),
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("drift repair worker failed: {e}"),
        ),
    }
}

/// R2 bug 1: take a promote permit for `tenant_id`, waiting up to `max_wait` for one. The
/// limiter's pool and per-tenant share stay hard ceilings; at most
/// [`MAX_FORGE_PROMOTE_WAITERS`] calls wait at once and the rest are refused immediately.
pub async fn acquire_forge_promote_permit(
    limiter: &IngestInflightLimiter,
    waiters: &AtomicUsize,
    tenant_id: &str,
    max_wait: Duration,
) -> Option<InflightGuard> {
    if let Some(g) = limiter.try_acquire_for(tenant_id, 0) {
        return Some(g);
    }
    if waiters.fetch_add(1, Ordering::AcqRel) >= MAX_FORGE_PROMOTE_WAITERS {
        waiters.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    struct Waiting<'a>(&'a AtomicUsize);
    impl Drop for Waiting<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _waiting = Waiting(waiters);
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Some(g) = limiter.try_acquire_for(tenant_id, 0) {
            return Some(g);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
    }
}

/// `POST /internal/parsers/forge/promote` — re-verify & tenant-scoped ArcSwap promote pre-verified
/// `parser.yaml` pushed by an external control plane such as `nanosiem-api` / meloD (P1-3).
async fn handle_forge_promote(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ForgePromoteRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if req.parser_yaml.trim().is_empty() {
        return forge_err(StatusCode::BAD_REQUEST, "parser_yaml must not be empty");
    }
    if req.parser_yaml.len() > MAX_FORGE_PARSER_YAML_BYTES {
        return forge_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("parser_yaml exceeds cap of {MAX_FORGE_PARSER_YAML_BYTES} bytes"),
        );
    }
    let samples = match validate_forge_samples(req.samples, "samples") {
        Ok(v) => v,
        Err(resp) => return resp,
    };


    let explicit_tenant = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("x-tenant-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    // Round 3 #9: promote permits are charged per tenant; one tenant cannot hold the whole
    // pool. R2 bug 1: they are a separate pool from the LLM synth permits, and a promote waits
    // (bounded) for one instead of failing at once.
    let Some(forge_permit) = acquire_forge_promote_permit(
        &state.forge_promote_permits,
        &state.forge_promote_waiters,
        explicit_tenant.as_deref().unwrap_or(""),
        FORGE_PROMOTE_PERMIT_WAIT,
    )
    .await
    else {
        return forge_err(
            StatusCode::TOO_MANY_REQUESTS,
            "forge promote is busy (concurrency limit reached)",
        );
    };
    // W10-P1-1 / NEW-P0-1: Global built-in replacement is ONLY permitted when BOTH
    // `allow_global_builtin_override == true` AND caller scope is global (`tenant_id` is `None`).
    let allow_global_builtin_override =
        req.allow_global_builtin_override && explicit_tenant.is_none();
    let is_repair = req.is_repair;
    let replace_fingerprints = req.replace_fingerprints;
    let allow_raw_vrl = req.allow_raw_vrl;
    let primary_fp = req
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let extra_fps = req.fingerprints;

    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let ledger = Arc::clone(&state.forge_control);
    let auto_parsers_dir = state.auto_parsers_dir.clone();
    let parser_yaml = req.parser_yaml;
    let source_hint = req.source_hint;
    let backend_used = req.backend_used;
    let control_revision = req.revision;
    let replaces_revision = req.replaces_revision;
    let lift_tombstone = req.lift_tombstone;
    let install_disabled = req.install_disabled;

    enum ForgePromoteWorkerOutcome {
        Stale {
            tenant_id: String,
            parser_name: String,
            stale: StaleWrite,
        },
        Unchanged(crate::ingest::forge_bridge::UnchangedPromoteMatch),
        Promoted {
            outcome: ForgeHotSwapResult,
            disabled: Option<std::result::Result<(), String>>,
        },
    }

    let res = tokio::task::spawn_blocking(move || {
        let _permit = forge_permit;
        // Ledger key: the tenant the forge bridge stores the parser under (global scope is
        // `default`) and the sanitized name from the YAML.
        let ledger_tenant = explicit_tenant.clone().unwrap_or_default();
        let ledger_name = sanitized_parser_name_from_yaml(&parser_yaml);
        let key_lock = ledger_name
            .as_deref()
            .map(|n| ledger.lock_key(&ledger_tenant, n));
        let _key_guard = key_lock
            .as_ref()
            .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(name) = ledger_name.as_deref() {
            if let Err(stale) = ledger.check_promote(
                &ledger_tenant,
                name,
                control_revision,
                replaces_revision,
                lift_tombstone,
            ) {
                return Ok(ForgePromoteWorkerOutcome::Stale {
                    tenant_id: ledger_tenant,
                    parser_name: name.to_string(),
                    stale,
                });
            }
            // Fast-path:
            // 1. Idempotent same-revision re-push (`replaces_revision.is_none()`, `!lift_tombstone`,
            //    `active_revision == Some(req_rev)`) whose exact YAML, disabled state, fingerprints,
            //    source_hint, and live ParserRegistry binding are already loaded short-circuits
            //    BEFORE VRL compilation, golden verification, and disk writes.
            // 2. Accepted CAS promote (`replaces_revision.is_some()`, already authorized by
            //    `ledger.check_promote` above) whose already-loaded parser matches `yaml_sha256`
            //    + `disabled` + `fingerprints` + `source_hint`: realign `ForgeControlLedger`
            //    immediately and return `Unchanged` instead of forcing 5-Gate re-verification
            //    that can reject legacy parsers with 422.
            let is_idempotent_same_rev = control_revision.is_some()
                && !lift_tombstone
                && replaces_revision.is_none()
                && !allow_global_builtin_override
                && ledger
                    .get(&ledger_tenant, name)
                    .and_then(|e| e.active_revision)
                    == control_revision;
            let is_accepted_cas_realign = control_revision.is_some()
                && replaces_revision.is_some()
                && !allow_global_builtin_override;
            if is_idempotent_same_rev || is_accepted_cas_realign {
                if let Some(matched) = forge.try_unchanged_promote(
                    &registry,
                    auto_parsers_dir.as_deref(),
                    explicit_tenant.as_deref(),
                    name,
                    &parser_yaml,
                    primary_fp.as_deref(),
                    &extra_fps,
                    source_hint.as_deref(),
                    &samples,
                    install_disabled,
                ) {
                    if is_accepted_cas_realign {
                        let rec_res = if lift_tombstone {
                            ledger.record_promote_lifted(&ledger_tenant, name, control_revision)
                        } else {
                            ledger.record_promote(&ledger_tenant, name, control_revision)
                        };
                        if let Err(err) = rec_res {
                            tracing::error!(
                                tenant_id = %ledger_tenant,
                                parser_name = %name,
                                error = %err,
                                "realigned unchanged forged parser via CAS but could not persist its control revision"
                            );
                        }
                    }
                    return Ok(ForgePromoteWorkerOutcome::Unchanged(matched));
                }
            }
        }
        let outcome = forge.promote_parser_yaml_with_replace_mode_and_raw_vrl(
            &registry,
            &parser_yaml,
            explicit_tenant.as_deref(),
            primary_fp.as_deref(),
            &extra_fps,
            source_hint.as_deref(),
            &samples,
            backend_used.as_deref(),
            auto_parsers_dir.as_deref(),
            allow_global_builtin_override,
            is_repair,
            replace_fingerprints,
            allow_raw_vrl,
        )?;
        if outcome.promoted {
            if let Some(name) = ledger_name.as_deref() {
                // Carbon-11 P1-4: clear superseded delete tombstone when `lift_tombstone` succeeded.
                let rec_res = if lift_tombstone {
                    ledger.record_promote_lifted(&ledger_tenant, name, control_revision)
                } else {
                    ledger.record_promote(&ledger_tenant, name, control_revision)
                };
                if let Err(err) = rec_res {
                    tracing::error!(
                        tenant_id = %ledger_tenant,
                        parser_name = %name,
                        error = %err,
                        "promoted forged parser but could not persist its control revision"
                    );
                }
            }
        }
        // Still under the key lock: no other control write for this parser can land between
        // the install and the disable.
        let disabled = if install_disabled && outcome.promoted {
            Some(
                forge
                    .set_parser_disabled(
                        &registry,
                        auto_parsers_dir.as_deref(),
                        &outcome.tenant_id,
                        &outcome.parser_name,
                        true,
                    )
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            )
        } else {
            None
        };
        Ok::<_, anyhow::Error>(ForgePromoteWorkerOutcome::Promoted { outcome, disabled })
    })
    .await;

    match res {
        Ok(Ok(ForgePromoteWorkerOutcome::Stale {
            tenant_id,
            parser_name,
            stale,
        })) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %parser_name,
                requested_revision = stale.requested_revision,
                active_revision = ?stale.active_revision,
                tombstone_revision = ?stale.tombstone_revision,
                "refused stale forged-parser promote"
            );
            stale_write_response(&tenant_id, &parser_name, "promote", stale)
        }
        Ok(Ok(ForgePromoteWorkerOutcome::Unchanged(matched))) => {
            let mut body = serde_json::json!({
                "promoted": true,
                "unchanged": true,
                "parser_name": matched.parser_name,
                "source_type": matched.source_type,
                "ocsf_version": matched.ocsf_version,
                "tenant_id": matched.tenant_id,
                "fingerprint": matched.fingerprint,
                "backend_used": matched.backend_used,
                "rounds_used": 0,
                "generation": matched.generation,
                "hotswap_us": 0,
                "yaml_sha256": matched.yaml_sha256,
            });
            if let Some(path) = matched.persisted_path {
                body["persisted_path"] = serde_json::json!(path);
            }
            if matched.installed_disabled {
                body["installed_disabled"] = serde_json::json!(true);
            }
            (StatusCode::OK, Json(body))
        }
        Ok(Ok(ForgePromoteWorkerOutcome::Promoted { outcome, disabled })) => {
            let status = if outcome.promoted {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            let mut body = serde_json::to_value(&outcome)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }));
            match disabled {
                None => (status, Json(body)),
                Some(Ok(())) => {
                    body["installed_disabled"] = serde_json::json!(true);
                    (status, Json(body))
                }
                Some(Err(err)) => {
                    tracing::error!(
                        tenant_id = %outcome.tenant_id,
                        parser_name = %outcome.parser_name,
                        error = %err,
                        "promoted a forged parser that must be installed disabled, but could not disable it"
                    );
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({
                            "error": format!(
                                "parser `{}` was installed but could not be disabled: {err}",
                                outcome.parser_name
                            ),
                            "promoted": true,
                            "installed_disabled": false,
                            "parser_name": outcome.parser_name,
                        })),
                    )
                }
            }
        }
        Ok(Err(err)) => forge_err(StatusCode::BAD_REQUEST, format!("promote failed: {err}")),
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("promote worker failed: {e}"),
        ),
    }
}

/// 409 body for a promote or delete the control ledger refused as stale.
fn stale_write_response(
    tenant_id: &str,
    parser_name: &str,
    op: &str,
    stale: StaleWrite,
) -> (StatusCode, Json<JsonValue>) {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": format!(
                "stale forged-parser {op}: revision {} is older than this node's state",
                stale.requested_revision
            ),
            "stale_revision": true,
            "parser_name": parser_name,
            "tenant_id": tenant_id,
            "requested_revision": stale.requested_revision,
            "active_revision": stale.active_revision,
            "tombstone_revision": stale.tombstone_revision,
        })),
    )
}

/// `GET /internal/parsers/forge/status` — active backend, auto-forged parsers, live quarantine & drift telemetry.
async fn handle_forge_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let tenant_filter = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let stats = state.registry.stats();
    let quarantined_entries = state
        .registry
        .quarantine()
        .list_entries_for_tenant(tenant_filter, 256);
    let (quarantined_fingerprints, quarantined_events) = if tenant_filter.is_some() {
        (
            quarantined_entries.len(),
            quarantined_entries.iter().map(|e| e.event_count).sum(),
        )
    } else {
        (
            stats.unknown_quarantine_fingerprints,
            stats.unknown_quarantined_events,
        )
    };
    let active_auto_keys = state.registry.active_tenant_auto_parser_keys();
    let auto_forged_parsers: Vec<AutoForgedParserStatus> = state
        .forge
        .list_tracked_parsers()
        .into_iter()
        .filter(|p| {
            tenant_filter.is_none_or(|t| p.tenant_id.eq_ignore_ascii_case(t))
        })
        .map(|mut p| {
            let loaded = active_auto_keys.contains(&(
                p.tenant_id.trim().to_ascii_lowercase(),
                p.parser_name.to_ascii_lowercase(),
            ));
            p.loaded_in_registry = Some(loaded);
            p
        })
        .collect();
    let drift_telemetry = state
        .registry
        .drift_snapshots_for_tenant(
            tenant_filter,
            crate::ingest::registry::DEFAULT_DRIFT_SNAPSHOT_MAX_RESPONSE_BYTES,
        )
        .into_iter()
        .map(|mut snap| {
            // P0-08: Shared global built-ins (`tenant_scope == None`) MUST ALWAYS emit a strictly
            // numeric/boolean counters-only representation — clear `baseline_unmapped_keys`,
            // `novel_unmapped_keys`, `unmapped_key_spike_samples`, AND `fallback_samples`!
            if snap.tenant_scope.is_none() {
                snap.baseline_unmapped_keys.clear();
                snap.novel_unmapped_keys.clear();
                snap.unmapped_key_spike_samples.clear();
                snap.fallback_samples.clear();
            }
            snap
        })
        .collect();
    let fp_reg = ocsf_forge::profiles::global_profile_registry();
    let tracked_index: HashMap<(&str, String), (Option<&str>, bool)> = auto_forged_parsers
        .iter()
        .map(|p| {
            (
                (p.tenant_id.as_str(), p.parser_name.to_ascii_lowercase()),
                (p.yaml_sha256.as_deref(), p.disabled),
            )
        })
        .collect();
    let mut forge_control = state.forge_control.status(tenant_filter);
    for entry in &mut forge_control {
        let name_lc = entry.parser_name.to_ascii_lowercase();
        let loaded = active_auto_keys.contains(&(entry.tenant_id.clone(), name_lc.clone()));
        entry.loaded_in_registry = Some(loaded);
        if let Some((sha, disabled)) = tracked_index.get(&(entry.tenant_id.as_str(), name_lc)) {
            entry.yaml_sha256 = sha.map(str::to_owned);
            entry.disabled = Some(*disabled);
        }
    }
    let resp = ForgeStatusResponse {
        active_backend: state.forge.backend_name().to_string(),
        ocsf_version: state.forge.ocsf_version().to_string(),
        auto_parsers_dir: state
            .auto_parsers_dir
            .as_ref()
            .map(|p| p.display().to_string()),
        registry_generation: stats.hot_reload_gen,
        total_parsers_loaded: stats.parsers_loaded,
        quarantined_fingerprints,
        quarantined_events,
        quarantined_entries,
        auto_forged_parsers,
        drift_telemetry,
        forge_profiles_loaded: fp_reg.total(),
        forge_profiles_revision: Some(fp_reg.revision().to_string()),
        forge_control,
    };
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(resp)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// Query parameters for `GET /internal/parsers/forge/samples` (`NAN-6207`).
#[derive(Debug, Default, Deserialize)]
struct InternalForgeSamplesQuery {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /internal/parsers/forge/samples` — zero-scan stratified live exemplars from
/// [`SourceShapeCatalog`] (`NAN-6207`), strictly scoped by authenticated `X-Nano-Internal-Token`
/// and explicit `(tenant_id, source_type)`.
async fn handle_forge_samples(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(query): Query<InternalForgeSamplesQuery>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let Some(source_type) = query
        .source_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "source_type query parameter is required" })),
        );
    };
    let mode_raw = query.mode.as_deref().unwrap_or("all");
    let Some(mode) = crate::ingest::shape_catalog::SampleMode::parse(mode_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("invalid mode `{mode_raw}`; expected one of: all, unmatched, drifted")
            })),
        );
    };
    let limit = query.limit.unwrap_or(64).clamp(1, 256);
    let query_tenant = query
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let header_tenant = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let (Some(qt), Some(ht)) = (&query_tenant, &header_tenant) {
        if qt != ht {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "conflicting tenant_id query parameter and X-Tenant-Id header"
                })),
            );
        }
    }
    let tenant_id = query_tenant
        .or(header_tenant)
        .unwrap_or_else(|| resolve_default_http_tenant_id().to_ascii_lowercase());

    let catalog = state.registry.shape_catalog();
    let mut result = catalog.sample_stratified(&tenant_id, source_type, mode, limit);
    // Allow callers passing either `<slug>_ocsf` or `<slug>` to resolve the matching bucket
    // seamlessly when no entry exists under the exact queried name.
    if result.total_shapes_seen == 0 {
        let alt_key = if let Some(stripped) = source_type
            .strip_suffix("_ocsf")
            .or_else(|| source_type.strip_suffix("_OCSF"))
            .filter(|s| !s.is_empty())
        {
            Some(stripped.to_string())
        } else {
            Some(format!("{source_type}_ocsf"))
        };
        if let Some(alt_source) = alt_key {
            let alt = catalog.sample_stratified(&tenant_id, &alt_source, mode, limit);
            if alt.total_shapes_seen > 0 {
                result = alt;
            }
        }
    }

    (
        StatusCode::OK,
        Json(
            serde_json::to_value(result)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `POST /internal/parsers/forge/profiles/reload` — atomically hot-reload dynamic Forge Profiles
/// on this ingest node without restarting (`NAN-6107`).
async fn handle_forge_profiles_reload(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Option<Json<ForgeProfilesReloadRequest>>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let dir = req
        .profiles_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var(ocsf_forge::profiles::ENV_FORGE_PROFILES_DIR)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        })
        .or_else(|| {
            state
                .auto_parsers_dir
                .as_ref()
                .and_then(|p| p.parent().map(|par| par.join("forge-profiles")))
        });

    let remote_specs = req.remote_profiles;
    if !remote_specs.is_empty() {
        if let Some(ref base_dir) = dir {
            let rev = format!("sync-{}", chrono::Utc::now().timestamp_millis());
            if let Err(e) =
                ocsf_forge::profiles::persist_remote_profiles_atomic(base_dir, &remote_specs, &rev)
            {
                tracing::warn!(error = %e, "failed to persist synced forge profiles on ingest node");
            }
        }
    }

    match ocsf_forge::profiles::reload_global_profiles(dir.as_deref(), remote_specs, req.source_url)
    {
        Ok(snap) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "reloaded": true,
                "snapshot": snap,
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "reloaded": false,
                "error": e.to_string(),
            })),
        ),
    }
}

/// `PATCH /internal/parsers/forge/{name}/status` — atomically disable or re-enable a tenant-scoped
/// auto-forged parser (`< 1 ms` ArcSwap) and persist its disabled marker (`NAN-6098`).
async fn handle_forge_parser_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ForgeParserStatusUpdateRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let disabled = match (req.disabled, req.status.as_deref().map(str::trim)) {
        (Some(flag), _) => flag,
        (None, Some(s)) if s.eq_ignore_ascii_case("disabled") => true,
        (None, Some(s)) if s.eq_ignore_ascii_case("active") => false,
        _ => {
            return forge_err(
                StatusCode::BAD_REQUEST,
                "request must specify `disabled` (bool) or `status` (`active` | `disabled`)",
            );
        }
    };
    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| extract_tenant_header(&headers, true));

    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let ledger = Arc::clone(&state.forge_control);
    let auto_dir = state.auto_parsers_dir.clone();
    let control_revision = req.revision;
    let res = tokio::task::spawn_blocking(move || {
        // FABLE wave 2: an enable/disable is ordered against promotes and deletes of the same
        // parser by its Postgres revision. A toggle does not change the parser's content or
        // remove it, so it leaves the ledger as it is: the parser's revision stays the guard.
        let ledger_name = sanitized_parser_name(&name);
        let key_lock = ledger_name.as_deref().map(|n| ledger.lock_key(&tenant_id, n));
        let _key_guard = key_lock
            .as_ref()
            .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(n) = ledger_name.as_deref() {
            if let Err(stale) = ledger.check_status(&tenant_id, n, control_revision) {
                return Err((tenant_id.clone(), n.to_string(), stale));
            }
        }
        Ok(forge.set_parser_disabled(&registry, auto_dir.as_deref(), &tenant_id, &name, disabled))
    })
    .await;

    match res {
        Ok(Err((tenant_id, parser_name, stale))) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %parser_name,
                requested_revision = stale.requested_revision,
                active_revision = ?stale.active_revision,
                tombstone_revision = ?stale.tombstone_revision,
                disabled,
                "refused stale forged-parser status change"
            );
            stale_write_response(&tenant_id, &parser_name, "status change", stale)
        }
        Ok(Ok(Ok(outcome))) => (
            StatusCode::OK,
            Json(
                serde_json::to_value(&outcome)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Ok(Err(err))) => {
            let msg = err.to_string();
            let status = if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            forge_err(status, msg)
        }
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("parser status toggle worker failed: {e}"),
        ),
    }
}

/// `DELETE /internal/parsers/forge/{name}` — atomically unload a tenant-scoped auto-forged parser
/// and delete its active directory while preserving `.revisions/` (`NAN-6098`).
async fn handle_forge_parser_delete(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let tenant_id = extract_tenant_header(&headers, true);
    let control_revision = match headers.get(FORGE_REVISION_HEADER) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
            Some(r) => Some(r),
            None => {
                return forge_err(
                    StatusCode::BAD_REQUEST,
                    format!("{FORGE_REVISION_HEADER} must be an unsigned integer"),
                );
            }
        },
    };
    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let ledger = Arc::clone(&state.forge_control);
    let auto_dir = state.auto_parsers_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ledger_name = sanitized_parser_name(&name);
        let key_lock = ledger_name.as_deref().map(|n| ledger.lock_key(&tenant_id, n));
        let _key_guard = key_lock
            .as_ref()
            .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(n) = ledger_name.as_deref() {
            if let Err(stale) = ledger.check_delete(&tenant_id, n, control_revision) {
                return Err((tenant_id.clone(), n.to_string(), stale));
            }
        }
        let res = forge.delete_parser(&registry, auto_dir.as_deref(), &tenant_id, &name);
        // A revisioned delete leaves a tombstone even when this node never had the parser
        // (it missed the create), so a stale push cannot install it here later.
        if let Some(n) = ledger_name.as_deref() {
            if res.is_ok() || control_revision.is_some() {
                if let Err(err) = ledger.record_delete(&tenant_id, n, control_revision) {
                    tracing::error!(
                        tenant_id = %tenant_id,
                        parser_name = %n,
                        error = %err,
                        "deleted forged parser but could not persist its tombstone"
                    );
                }
            }
        }
        Ok(res)
    })
    .await;

    match res {
        Ok(Err((tenant_id, parser_name, stale))) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %parser_name,
                requested_revision = stale.requested_revision,
                active_revision = ?stale.active_revision,
                "refused stale forged-parser delete"
            );
            stale_write_response(&tenant_id, &parser_name, "delete", stale)
        }
        Ok(Ok(Ok(outcome))) => (
            StatusCode::OK,
            Json(
                serde_json::to_value(&outcome)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Ok(Err(err))) => {
            let msg = format!("delete failed: {err}");
            let status = if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            forge_err(status, msg)
        }
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("parser delete worker failed: {e}"),
        ),
    }
}

/// `GET /internal/parsers/forge/{name}/revisions` — list immutable disk revisions (`NAN-6098`).
async fn handle_forge_parser_revisions(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let Some(auto_dir) = state.auto_parsers_dir.clone() else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "parser_name": name, "revisions": [] })),
        );
    };
    let tenant_id = extract_tenant_header(&headers, true);
    let forge = Arc::clone(&state.forge);
    let parser_name = name.clone();
    let res = tokio::task::spawn_blocking(move || {
        forge.list_parser_revisions(&auto_dir, &tenant_id, &parser_name)
    })
    .await;

    match res {
        Ok(Ok(revisions)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "parser_name": name,
                "revisions": revisions,
            })),
        ),
        Ok(Err(err)) => forge_err(StatusCode::BAD_REQUEST, format!("list revisions failed: {err}")),
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("list revisions worker failed: {e}"),
        ),
    }
}

/// `POST /internal/parsers/forge/{name}/rollback` — atomically roll back to an immutable disk
/// revision (`NAN-6098`).
async fn handle_forge_parser_rollback(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ForgeParserRollbackRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let Some(auto_dir) = state.auto_parsers_dir.clone() else {
        return forge_err(
            StatusCode::BAD_REQUEST,
            "auto_parsers_dir is not configured on this ingest node",
        );
    };
    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| extract_tenant_header(&headers, true));
    let forge = Arc::clone(&state.forge);
    let registry = Arc::clone(&state.registry);
    let ledger = Arc::clone(&state.forge_control);
    let target_version = req.target_version;
    let control_revision = req.revision;
    let replaces_revision = req.replaces_revision;
    let res = tokio::task::spawn_blocking(move || {
        // FABLE wave 2: a rollback installs (older) content as the parser's new state, so it is
        // guarded and recorded exactly like a promote: a stale revision cannot replace a newer
        // one or bring a deleted parser back from its preserved `.revisions/`.
        let ledger_name = sanitized_parser_name(&name);
        let key_lock = ledger_name.as_deref().map(|n| ledger.lock_key(&tenant_id, n));
        let _key_guard = key_lock
            .as_ref()
            .map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(n) = ledger_name.as_deref() {
            // An ingest-local rollback never lifts a delete tombstone.
            if let Err(stale) =
                ledger.check_promote(&tenant_id, n, control_revision, replaces_revision, false)
            {
                return Err((tenant_id.clone(), n.to_string(), stale));
            }
        }
        let res = forge.rollback_parser(&registry, &auto_dir, &tenant_id, &name, target_version);
        if let (Ok(_), Some(n)) = (&res, ledger_name.as_deref()) {
            if let Err(err) = ledger.record_promote(&tenant_id, n, control_revision) {
                tracing::error!(
                    tenant_id = %tenant_id,
                    parser_name = %n,
                    error = %err,
                    "rolled back forged parser but could not persist its control revision"
                );
            }
        }
        Ok(res)
    })
    .await;

    match res {
        Ok(Err((tenant_id, parser_name, stale))) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %parser_name,
                requested_revision = stale.requested_revision,
                active_revision = ?stale.active_revision,
                tombstone_revision = ?stale.tombstone_revision,
                "refused stale forged-parser rollback"
            );
            stale_write_response(&tenant_id, &parser_name, "rollback", stale)
        }
        Ok(Ok(Ok(outcome))) => (
            StatusCode::OK,
            Json(
                serde_json::to_value(&outcome)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Ok(Err(err))) => {
            let msg = err.to_string();
            let status = if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            forge_err(status, msg)
        }
        Err(e) => forge_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("rollback worker failed: {e}"),
        ),
    }
}

// =============================================================================
// Internal Tier-0 Real-Time Detection Control & Signal Ring Endpoints (NAN-6027)
// =============================================================================

/// Accepts either `{ "rules": [...] }` or a bare `[...]` JSON array for ergonomic hot-swaps.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Tier0RulesPayload {
    Wrapped(Tier0RuleSyncRequest),
    Bare(Vec<Tier0RuleSpec>),
}

impl Tier0RulesPayload {
    fn into_rules(self) -> Vec<Tier0RuleSpec> {
        match self {
            Self::Wrapped(req) => req.rules,
            Self::Bare(rules) => rules,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct Tier0SignalsQuery {
    #[serde(default)]
    since_seq: u64,
    #[serde(default)]
    limit: Option<usize>,
    /// Carbon-16 P0-1: optional tenant filter so multi-tenant drainers receive only their own signals.
    #[serde(default)]
    tenant_id: Option<String>,
}

/// `PUT /internal/detections/tier0/rules` — atomically compile & `ArcSwap` Tier-0 rules off the hot path.
async fn handle_tier0_put_rules(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<Tier0RulesPayload>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let engine = Arc::clone(&state.tier0_engine);
    let control_state_dir = state.control_state_dir.clone();
    let persist_lock = Arc::clone(&state.control_state_lock);
    let rules = payload.into_rules();
    let res = tokio::task::spawn_blocking(move || {
        let _guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let rules_to_persist = control_state_dir.as_ref().map(|_| rules.clone());
        let report = engine.hot_swap_rules(rules)?;
        if let (Some(dir), Some(specs)) = (control_state_dir.as_deref(), rules_to_persist.as_deref())
        {
            if let Err(err) = persist_tier0_rules_atomic(dir, specs) {
                tracing::error!(
                    dir = %dir.display(),
                    rules = specs.len(),
                    error = %err,
                    "Failed to persist Tier-0 rules atomically to control_state"
                );
            }
        }
        Ok::<RuleLoadReport, anyhow::Error>(report)
    })
    .await;
    match res {
        Ok(Ok(report)) => (
            StatusCode::OK,
            Json(
                serde_json::to_value::<RuleLoadReport>(report)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("tier0 rule compile worker failed: {err}") })),
        ),
    }
}

/// `GET /internal/detections/tier0/signals?since_seq=...&limit=...` — drain real-time Tier-0 signals.
async fn handle_tier0_get_signals(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(query): Query<Tier0SignalsQuery>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_TIER0_DRAIN_LIMIT)
        .clamp(1, MAX_TIER0_DRAIN_LIMIT);
    // R2 A4.6: drain through the flood breaker so its synthetic warning signal and the
    // throttle flags reach the API on the drain page (the route used plain `drain_since`, so the
    // API only learned of a throttle from the 5 s status poll).
    let mut resp: Tier0SignalsResponse =
        state
            .tier0_ring
            .drain_since_with_breaker(query.since_seq, limit, &state.tier0_breaker);
    if let Some(req_tid) = query
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        resp.signals
            .retain(|sig| sig.tenant_id.eq_ignore_ascii_case(req_tid));
    }
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(resp)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `GET /internal/detections/tier0/status` — live Tier-0 rule index & ring buffer telemetry.
async fn handle_tier0_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let resp: Tier0StatusResponse = state
        .tier0_ring
        .status_with_breaker(&state.tier0_engine, &state.tier0_breaker);
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(resp)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `POST /internal/storage/reparse` — execute live in-place historical `.seg` re-parsing sharing
/// the active `ManifestCoordinator` (protected by `NANO_INTERNAL_CONTROL_TOKEN`; NEW-P0-9, W10-A2).
async fn handle_internal_storage_reparse(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<ReparseHttpRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if state
        .draining
        .as_ref()
        .is_some_and(|d| d.load(Ordering::Acquire))
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "ingest node is draining; retry reparse on an active replica"
            })),
        );
    }
    if let (Some(since), Some(until)) = (req.since_ms, req.until_ms) {
        if since > until {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("since_ms ({since}) cannot be greater than until_ms ({until})")
                })),
            );
        }
    }
    let Some(handler) = state.reparse_handler.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "live storage reparse handler is not configured on this node"
            })),
        );
    };
    let Ok(permit) = state.reparse_permits.clone().try_acquire_owned() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "a live storage reparse job is already in progress"
            })),
        );
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handler(req)
    })
    .await;
    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("storage reparse failed: {err}") })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("storage reparse worker failed: {err}") })),
        ),
    }
}

/// `PUT /internal/storage/retention`: update the live runtime retention TTL (`1..=3650` days),
/// persist `<data_dir>/retention_policy.json`, and update `manifest.json` so restarts and readers
/// immediately observe the active engine policy.
async fn handle_internal_storage_retention_update(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<RetentionPolicyUpdateRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if let Err(err) = crate::storage::live_store::validate_retention_days(req.retention_days) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        );
    }
    let Some(handler) = state.retention_update_handler.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "live storage retention update handler is not configured on this node"
            })),
        );
    };
    let days = req.retention_days;
    let res = tokio::task::spawn_blocking(move || handler(days)).await;
    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("retention update failed: {err}") })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("retention update worker failed: {err}") })),
        ),
    }
}

/// `POST /internal/storage/retention/run`: immediately execute hot NVMe + cold Parquet TTL
/// eviction through the live `ManifestCoordinator` (`manifest.lock` owner).
async fn handle_internal_storage_retention_run(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Option<Json<RetentionRunHttpRequest>>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(days) = req.retention_days {
        if let Err(err) = crate::storage::live_store::validate_retention_days(days) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.to_string() })),
            );
        }
    }
    let Some(handler) = state.retention_run_handler.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "live storage retention run handler is not configured on this node"
            })),
        );
    };
    let override_days = req.retention_days;
    let res = tokio::task::spawn_blocking(move || handler(override_days)).await;
    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("retention run failed: {err}") })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("retention run worker failed: {err}") })),
        ),
    }
}

/// `POST /internal/drain`: flip the node's `draining` flag so `/readyz` returns `503` and
/// HTTP ingest responses carry `Connection: close` during Kubernetes `preStop` BEFORE `SIGTERM`
/// arrives, allowing upstream keepalive pools (e.g. Nginx edge `keepalive 32`) to rotate cleanly.
async fn handle_internal_drain(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if let Some(ref d) = state.draining {
        d.store(true, Ordering::Release);
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "draining": true })),
    )
}

#[derive(Debug, Deserialize)]
struct HotTailChunksQuery {
    #[serde(default)]
    since_seq: u64,
    #[serde(default)]
    wait_ms: u64,
    #[serde(default)]
    known_epoch: Option<String>,
    #[serde(default)]
    known_gdpr_epoch: Option<u64>,
}

/// `GET /internal/hot-tail/chunks?since_seq=<u64>&wait_ms=<u64>&known_epoch=<str>&known_gdpr_epoch=<u64>`
/// (`NAN-6224`): authenticated binary `NHT1` long-poll endpoint streaming immutable `.seg` chunks
/// from this ingest node's bounded [`HotTailRing`] to search pods.
async fn handle_internal_hot_tail_chunks(
    State(state): State<ServerState>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<HotTailChunksQuery>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let Some(ring) = state.hot_tail_ring.clone() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "enabled": false,
                "error": "hot_tail_disabled",
            })),
        )
            .into_response();
    };
    let batch = ring
        .wait_for_poll(
            params.since_seq,
            params.known_epoch.as_deref(),
            params.known_gdpr_epoch,
            params.wait_ms,
        )
        .await;
    match crate::storage::hot_tail::encode_hot_tail_poll_frame(&batch) {
        Ok(frame) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                crate::storage::hot_tail::HOT_TAIL_WIRE_CONTENT_TYPE,
            )],
            frame,
        )
            .into_response(),
        Err(err) => {
            tracing::error!(
                error = %format!("{err:#}"),
                "failed encoding hot-tail NHT1 binary poll frame"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("hot-tail frame encode failed: {err:#}")
                })),
            )
                .into_response()
        }
    }
}

/// `POST /internal/storage/gdpr/erase`: record a physical right-to-erasure rule for one tenant
/// and erase the subject from hot segments, the flush buffer, the WAL, prevalence and the cold
/// tier (R2 B1). Answers 200 only when the erasure completed; 500 with the report otherwise.
async fn handle_internal_storage_gdpr_erase(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<GdprEraseHttpRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if let Err(resp) = state.authorize_internal_admin(&headers) {
        return resp;
    }
    if state
        .draining
        .as_ref()
        .is_some_and(|d| d.load(Ordering::Acquire))
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "ingest node is draining; retry GDPR erasure on an active replica",
                "complete": false,
            })),
        );
    }
    let has_subject = req.subject_values.iter().any(|v| !v.trim().is_empty())
        || req.subject_hashes.iter().any(|v| !v.trim().is_empty());
    if req.tenant_id.trim().is_empty() || !has_subject {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "tenant_id and at least one subject value or hash are required"
            })),
        );
    }
    let Some(handler) = state.gdpr_erase_handler.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "GDPR erasure is not configured on this node (no live data dir)"
            })),
        );
    };
    // Wave 6B (R3-a3-14) + Astra P0-09 + NAN-6224: immediately purge hot-tail in-memory chunks
    // for this tenant (waking search mirrors instantly!), scrub Tier-0 signal ring, unknown-source
    // quarantine samples, AND local forged parser artifacts before the storage pass.
    if let Some(ref ht_ring) = state.hot_tail_ring {
        ht_ring.purge_tenant_for_gdpr(&req.tenant_id);
    }
    let gdpr_rule_for_node = crate::storage::live_store::GdprErasureRule {
        rule_id: String::new(),
        tenant_id: req.tenant_id.trim().to_string(),
        subject_values: req.subject_values.clone(),
        subject_hashes: req.subject_hashes.clone(),
        subject_lengths: req.subject_lengths.clone(),
        created_at_ms: 0,
        mode: req.mode,
        subject_hash_alg: None,
    };
    let scrubber =
        crate::storage::live_store::GdprMemoryScrubber::new(std::slice::from_ref(&gdpr_rule_for_node));
    let (memory_scrubbed, local_parsers_scrubbed, local_parser_scrub_err) = if scrubber.is_empty() {
        ((0usize, 0usize), 0usize, None)
    } else {
        let ring = Arc::clone(&state.tier0_ring);
        let registry = Arc::clone(&state.registry);
        let forge = Arc::clone(&state.forge);
        let auto_dir = state.auto_parsers_dir.clone();
        let tenant_owned = req.tenant_id.trim().to_string();
        match tokio::task::spawn_blocking(move || {
            let signals = ring.scrub_matched_events(&|t, v| scrubber.scrub_json(t, v));
            // `quarantine().scrub_samples(...)` also invokes the registered drift-ring and
            // shape-catalog hook; explicitly invoke `scrub_drift_samples` and
            // `shape_catalog().scrub_with_mutator` too (both idempotent) for clarity.
            let samples = registry
                .quarantine()
                .scrub_samples(&|t, s| scrubber.scrub_text(t, s))
                + registry.scrub_drift_samples(&|t, s| scrubber.scrub_text(t, s))
                + registry
                    .shape_catalog()
                    .scrub_with_mutator(&|t, s| scrubber.scrub_text(t, s));
            let parser_res = forge.scrub_tenant_parser_artifacts_for_gdpr(
                auto_dir.as_deref(),
                &tenant_owned,
                &|s| scrubber.scrub_text(&tenant_owned, s),
            );
            (signals, samples, parser_res)
        })
        .await
        {
            Ok((signals, samples, Ok(p_count))) => ((signals, samples), p_count, None),
            Ok((signals, samples, Err(err))) => (
                (signals, samples),
                0,
                Some(format!("local forged parser GDPR scrub failed: {err:#}")),
            ),
            Err(err) => (
                (0, 0),
                0,
                Some(format!("local GDPR memory/parser scrub task failed: {err}")),
            ),
        }
    };
    // Share the reparse permit: both rewrite segments in place.
    let permit = match state.reparse_permits.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "storage rewrite permits closed" })),
            );
        }
    };
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handler(req)
    })
    .await;
    match res {
        Ok(Ok(mut report)) => {
            let mut extra_errors: Vec<String> = Vec::new();
            if let Some(err) = local_parser_scrub_err {
                extra_errors.push(err);
            }
            // P0-09 Part B (Single-VM / direct-OtelStore fallback): if the storage handler did not
            // already verify native OTel erasure and this node owns an `OtelStore`, physically
            // scrub it here and fail closed on any error or unverified residue.
            let already_scrubbed_otel = report
                .get("otel_native_verified_clean")
                .and_then(JsonValue::as_bool)
                .is_some();
            let mut otel_verified = report
                .get("otel_native_verified_clean")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let mut single_vm_otel_report: Option<serde_json::Value> = None;
            if !already_scrubbed_otel {
                if let Some(otel) = state.otel_store.clone() {
                    let tenant_owned = gdpr_rule_for_node.tenant_id.clone();
                    let rule_cl = gdpr_rule_for_node.clone();
                    match tokio::task::spawn_blocking(move || {
                        otel.gdpr_erase_tenant(&tenant_owned, std::slice::from_ref(&rule_cl))
                    })
                    .await
                    {
                        Ok(Ok(rep)) => {
                            if !rep.verified_clean || !rep.errors.is_empty() {
                                otel_verified = false;
                                for err in &rep.errors {
                                    extra_errors.push(format!("local OTel GDPR erase: {err}"));
                                }
                                if rep.errors.is_empty() {
                                    extra_errors.push(
                                        "local OTel GDPR erase did not verify clean".to_string(),
                                    );
                                }
                            }
                            single_vm_otel_report = serde_json::to_value(&rep).ok();
                        }
                        Ok(Err(err)) => {
                            otel_verified = false;
                            extra_errors.push(format!("local OTel GDPR erase failed: {err:#}"));
                        }
                        Err(err) => {
                            otel_verified = false;
                            extra_errors.push(format!("join local OTel GDPR erase task: {err}"));
                        }
                    }
                }
            }
            if let Some(obj) = report.as_object_mut() {
                obj.insert(
                    "tier0_signals_scrubbed".to_string(),
                    serde_json::json!(memory_scrubbed.0),
                );
                obj.insert(
                    "quarantine_samples_scrubbed".to_string(),
                    serde_json::json!(memory_scrubbed.1),
                );
                obj.insert(
                    "local_forged_parsers_scrubbed".to_string(),
                    serde_json::json!(local_parsers_scrubbed),
                );
                if !already_scrubbed_otel {
                    obj.insert(
                        "otel_native_verified_clean".to_string(),
                        serde_json::json!(otel_verified),
                    );
                    if let Some(rep_val) = single_vm_otel_report {
                        obj.insert("otel_native".to_string(), rep_val);
                    }
                }
                if !extra_errors.is_empty() {
                    obj.insert("complete".to_string(), serde_json::json!(false));
                    obj.insert("error".to_string(), serde_json::json!(extra_errors.join("; ")));
                    if let Some(arr) = obj.get_mut("errors").and_then(JsonValue::as_array_mut) {
                        for e in &extra_errors {
                            arr.push(serde_json::json!(e));
                        }
                    } else {
                        obj.insert("errors".to_string(), serde_json::json!(extra_errors));
                    }
                }
            }
            let complete = report
                .get("complete")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let code = if complete {
                StatusCode::OK
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (code, Json(report))
        }
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "complete": false, "error": format!("GDPR erasure failed: {err:#}") })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "complete": false, "error": format!("GDPR erasure worker failed: {err}") })),
        ),
    }
}

/// `POST /internal/ingest/tokens` — replace the in-memory dynamic ingest token hash table (NAN-6079)
/// and atomically persist normalized SHA-256 hashes (mode `0600`) to `control_state/dynamic_tokens.json` (A4.4).
async fn handle_internal_ingest_tokens(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<DynamicIngestTokensRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let loaded = match state.dynamic_tokens.replace_tokens(req.tokens) {
        Ok(loaded) => loaded,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err })),
            );
        }
    };
    if let Some(dir) = state.control_state_dir.clone() {
        let store = Arc::clone(&state.dynamic_tokens);
        let persist_lock = Arc::clone(&state.control_state_lock);
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
            let snapshot = store.list_tokens();
            if let Err(err) = persist_dynamic_tokens_atomic(&dir, &snapshot) {
                tracing::error!(
                    dir = %dir.display(),
                    tokens = snapshot.len(),
                    error = %err,
                    "Failed to persist dynamic ingest tokens atomically to control_state"
                );
            }
        })
        .await;
    }
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(DynamicIngestTokensResponse { loaded })
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `POST /internal/ingest/pause` — toggle the atomic external ingestion pause gate (NAN-6079).
async fn handle_internal_ingest_pause(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<IngestPauseRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let (paused, reason) = state.pause_gate.set_paused(req.paused, req.reason);
    tracing::info!(paused, reason = ?reason, "Updated external ingestion pause gate");
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(IngestPauseResponse { paused, reason })
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `GET /internal/ingest/status` — report ingestion pause state, dynamic token count, and syslog
/// UDP/TCP listener bind addresses (NAN-6079).
async fn handle_internal_ingest_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let (paused, reason) = state.pause_gate.status();
    let resp = IngestControlStatusResponse {
        paused,
        reason,
        dynamic_tokens_loaded: state.dynamic_tokens.active_count(),
        syslog_udp: state.syslog_udp_addr.clone(),
        syslog_tcp: state.syslog_tcp_addr.clone(),
        vector_native_addr: state.vector_native_addr.clone(),
    };
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(resp)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// Request payload for `POST /internal/vector-native/client-ca`.
#[derive(Debug, Clone, Deserialize)]
pub struct VectorNativeClientCaUpdateRequest {
    pub client_ca_bundle_pem: String,
    /// Optional monotonic PostgreSQL generation fence (`vector_native_ca_generation.gen`).
    /// When present, ingest ignores stale out-of-order pushes (`generation < last_applied`,
    /// or a conflicting bundle at an already-applied non-zero generation).
    #[serde(default)]
    pub generation: Option<u64>,
}

/// `GET /internal/vector-native/status` — report live Vector v2 mTLS listener status,
/// server certificate/CA PEMs, expiry, and active mounted + UI client CA anchor counts.
async fn handle_internal_vector_native_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal_control_or_admin(&headers) {
        return internal_unauthorized_response();
    }
    let snapshot = match state.vector_native_live.as_ref() {
        Some(live) => live.status(),
        None => VectorNativeStatusSnapshot::disabled(),
    };
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(snapshot)
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
        ),
    )
}

/// `POST /internal/vector-native/client-ca` — validate and hot-swap the UI-managed per-sender
/// client CA overlay bundle on the live Vector v2 mTLS listener, persisting it atomically (`0600`)
/// under `<control_state_dir>/vector_native_ui_client_ca.crt` and draining existing persistent
/// HTTP/2 connections via `GOAWAY` when any trusted CA is removed (revocation).
async fn handle_internal_vector_native_client_ca(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<VectorNativeClientCaUpdateRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal_control_or_admin(&headers) {
        return internal_unauthorized_response();
    }
    let Some(live) = state.vector_native_live.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "vector_native_disabled",
                "message": "Vector native mTLS listener is not enabled on this ingest node (set NANO_VECTOR_NATIVE_ADDRESS)",
            })),
        );
    };
    let bundle_pem = req.client_ca_bundle_pem;
    let generation = req.generation;
    match tokio::task::spawn_blocking(move || {
        live.update_ui_client_ca_bundle_with_generation(&bundle_pem, generation)
    })
    .await
    {
        Ok(Ok(result)) => {
            if result.changed {
                tracing::info!(
                    client_ca_count = result.client_ca_count,
                    ui_client_ca_count = result.ui_client_ca_count,
                    persisted = result.persisted,
                    generation = ?generation,
                    "Hot-swapped Vector v2 UI client CA overlay bundle"
                );
            } else {
                tracing::debug!(
                    client_ca_count = result.client_ca_count,
                    ui_client_ca_count = result.ui_client_ca_count,
                    stale_ignored = result.stale_ignored,
                    generation = ?generation,
                    "Vector v2 UI client CA bundle unchanged or stale; skipped acceptor swap"
                );
            }
            (
                StatusCode::OK,
                Json(
                    serde_json::to_value(result)
                        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
                ),
            )
        }
        Ok(Err(VectorNativeCaUpdateError::InvalidBundle(msg))) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_client_ca_bundle",
                "message": msg,
            })),
        ),
        Ok(Err(VectorNativeCaUpdateError::Internal(msg))) => {
            tracing::error!(error = %msg, "Failed updating Vector v2 UI client CA overlay bundle");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "client_ca_update_failed",
                    "message": msg,
                })),
            )
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "Vector v2 client CA update worker task failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "client_ca_update_worker_failed",
                    "message": "Vector native client CA update worker failed",
                })),
            )
        }
    }
}

fn continent_code_for_name(continent: &str) -> Option<&'static str> {
    match continent.trim().to_ascii_lowercase().as_str() {
        "north america" | "na" => Some("NA"),
        "south america" | "sa" => Some("SA"),
        "europe" | "eu" => Some("EU"),
        "asia" | "as" => Some("AS"),
        "africa" | "af" => Some("AF"),
        "oceania" | "oc" => Some("OC"),
        "antarctica" | "an" => Some("AN"),
        _ => None,
    }
}

/// `POST /internal/entity-directory/fdr-lookups` — idempotently ingest CrowdStrike FDR lookup
/// batches (`aidmaster`, `managedassets`, `userinfo`) into the Entity Directory.
///
/// Accepts optional `Content-Encoding: gzip` (or `zstd` / `identity`) with a hard `16 MiB`
/// bounded decompression cap and either a bare JSON array (Vector `http` sink) or a structured
/// `{ batch_id, tenant_id, table, observed_at_ms, records }` envelope.
async fn handle_internal_entity_directory_fdr_lookups(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_fdr_lookups(&headers) {
        return internal_unauthorized_response();
    }
    let encoding = match parse_http_content_encoding_strict(&headers) {
        Ok(enc) => enc,
        Err(ContentEncodingError::InvalidHeader) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid Content-Encoding header" })),
            );
        }
        Err(ContentEncodingError::Unsupported(enc)) => {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(serde_json::json!({
                    "error": format!("unsupported Content-Encoding '{enc}'")
                })),
            );
        }
    };

    let raw_bytes = match decompress_bounded_with_guard(
        encoding,
        &body,
        MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES,
        None,
    ) {
        Ok(b) => b,
        Err(DecompressError::LimitExceeded(limit)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!("decompressed FDR lookups payload exceeded {limit} byte cap")
                })),
            );
        }
        Err(DecompressError::InvalidGzip(msg)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("invalid gzip FDR lookups payload: {msg}")
                })),
            );
        }
        Err(DecompressError::InvalidZstd(msg)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("invalid zstd FDR lookups payload: {msg}")
                })),
            );
        }
        Err(DecompressError::InflightBudgetExceeded) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "in-flight memory budget exceeded" })),
            );
        }
    };

    let header_tenant = headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let now_ms = chrono::Utc::now().timestamp_millis();
    let parsed = match parse_fdr_lookups_payload(&raw_bytes, header_tenant, now_ms) {
        Ok(p) => p,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("invalid FDR lookups payload: {err:#}")
                })),
            );
        }
    };

    let tenant_id = parsed.tenant_id.clone();
    let batch_hash = parsed.batch_hash_16.clone();
    let records_received = parsed.records_received;
    let records_parsed = parsed.records_parsed;
    let sensor_bindings = parsed.sidecar.sensor_bindings.len();
    let ip_intervals = parsed.sidecar.ip_intervals.len();
    let sid_bindings = parsed.sidecar.sid_bindings.len();

    if parsed.sidecar.is_empty() {
        let resp = FdrLookupsIngestResponse {
            status: "ok".to_string(),
            tenant_id,
            batch_hash,
            records_received,
            records_parsed,
            sensor_bindings: 0,
            ip_intervals: 0,
            sid_bindings: 0,
            applied: false,
        };
        return (
            StatusCode::OK,
            Json(serde_json::to_value(resp).unwrap_or_default()),
        );
    }

    let Some(handler) = state.fdr_lookups_handler.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "FDR lookups entity-directory handler is not configured on this node"
            })),
        );
    };

    match handler(parsed).await {
        Ok(applied) => {
            let resp = FdrLookupsIngestResponse {
                status: "ok".to_string(),
                tenant_id,
                batch_hash,
                records_received,
                records_parsed,
                sensor_bindings,
                ip_intervals,
                sid_bindings,
                applied,
            };
            (
                StatusCode::OK,
                Json(serde_json::to_value(resp).unwrap_or_default()),
            )
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                batch_hash = %batch_hash,
                error = %err,
                "POST /internal/entity-directory/fdr-lookups handler failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to ingest FDR lookups batch: {err:#}")
                })),
            )
        }
    }
}

#[inline]
fn is_valid_wal_enclave_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && !id
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b <= 0x20 || b == 0x7f)
}

#[inline]
fn is_json_media_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json"
        || media == "text/json"
        || media == "application/x-ndjson"
        || media == "application/ndjson"
        || media.ends_with("+json")
}

fn parse_wal_content_encoding(raw: Option<&str>) -> Result<HttpContentEncoding, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(HttpContentEncoding::Identity);
    };
    match s.to_ascii_lowercase().as_str() {
        "identity" => Ok(HttpContentEncoding::Identity),
        "gzip" | "x-gzip" => Ok(HttpContentEncoding::Gzip),
        "zstd" => Ok(HttpContentEncoding::Zstd),
        other => Err(format!("unsupported WAL batch content_encoding '{other}'")),
    }
}

fn extract_query_param_from_endpoint(endpoint: &str, keys: &[&str]) -> Option<String> {
    let (_, query) = endpoint.split_once('?')?;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if keys.iter().any(|wanted| k.eq_ignore_ascii_case(wanted)) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_wal_committed_r2_key(
    enclave_id: &str,
    cold_tier_prefix: Option<&str>,
    primary_object_key: &str,
) -> String {
    let required_prefix = format!("enclaves/{enclave_id}/");
    let key = primary_object_key.trim().trim_start_matches('/');
    if key.starts_with(&required_prefix) {
        return key.to_string();
    }
    if let Some(raw_pfx) = cold_tier_prefix {
        let pfx = raw_pfx.trim().trim_matches('/');
        if !pfx.is_empty() {
            let combined = if key.starts_with(&format!("{pfx}/")) {
                key.to_string()
            } else if key.is_empty() {
                pfx.to_string()
            } else {
                format!("{pfx}/{key}")
            };
            if combined.starts_with(&required_prefix) {
                return combined;
            }
        }
    }
    format!("{required_prefix}{key}")
}

fn wal_error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({
            "error": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

/// Default bounded capacity for [`WalBatchLedger`] (`(enclave_id, batch_id)` entries).
const DEFAULT_WAL_BATCH_LEDGER_MAX_ENTRIES: usize = 100_000;
/// Default TTL for `Committed` entries in [`WalBatchLedger`].
/// `PendingCommit` entries NEVER expire via TTL or LRU eviction while in-process so a batch
/// already pushed into the spool buffer / retry queue is NEVER pushed a second time.
const DEFAULT_WAL_BATCH_LEDGER_COMMITTED_TTL: Duration = Duration::from_secs(3600);

/// Immutable verified commit receipt recorded for a durably flushed WAL batch.
#[derive(Debug, Clone)]
pub(crate) struct WalCommitReceipt {
    segment_id: String,
    r2_key: String,
    sha256: String,
    bytes_written: u64,
    segments: Vec<crate::storage::FlushedSegmentReceipt>,
}

#[derive(Debug, Clone)]
enum WalBatchState {
    /// Batch records HAVE been pushed to the sink / `MultiVmIngestFlusher` buffer and MUST NEVER
    /// be pushed a second time. Retries wait for / trigger a flush of the already-buffered copy.
    PendingCommit {
        events: u64,
        payload_sha256: [u8; 32],
        commit_gen_before_push: u64,
    },
    /// Batch records have been durably committed to object storage + segment catalog and acked.
    Committed {
        events: u64,
        receipt: Arc<WalCommitReceipt>,
        payload_sha256: [u8; 32],
        committed_at: Instant,
    },
}

#[derive(Debug, Default)]
struct WalBatchLedgerInner {
    entries: HashMap<(String, String), WalBatchState>,
    /// LRU order over `Committed` entries ONLY (`PendingCommit` entries are never placed here
    /// and are never evicted by cache pressure).
    committed_lru: BTreeMap<u64, (String, String)>,
    next_lru_seq: u64,
    last_observed_commit_gen: u64,
}

impl WalBatchLedgerInner {
    fn purge_expired_committed(&mut self, now: Instant, ttl: Duration) {
        while let Some((&seq, key)) = self.committed_lru.iter().next() {
            let expired = match self.entries.get(key) {
                Some(WalBatchState::Committed { committed_at, .. }) => {
                    now.saturating_duration_since(*committed_at) >= ttl
                }
                _ => true,
            };
            if !expired {
                break;
            }
            if let Some(removed_key) = self.committed_lru.remove(&seq) {
                if matches!(
                    self.entries.get(&removed_key),
                    Some(WalBatchState::Committed { .. })
                ) {
                    self.entries.remove(&removed_key);
                }
            }
        }
    }

    fn ensure_capacity_for_new(&mut self, needed_slots: usize, max_entries: usize) -> bool {
        if needed_slots == 0 {
            return true;
        }
        while self.entries.len().saturating_add(needed_slots) > max_entries {
            let Some((&seq, _)) = self.committed_lru.iter().next() else {
                return false;
            };
            if let Some(evicted_key) = self.committed_lru.remove(&seq) {
                if matches!(
                    self.entries.get(&evicted_key),
                    Some(WalBatchState::Committed { .. })
                ) {
                    self.entries.remove(&evicted_key);
                }
            }
        }
        true
    }
}

/// Durable-in-process per-enclave WAL batch commit ledger tracking `(enclave_id, batch_id)`
/// across `PendingCommit -> Committed` transitions with bounded LRU/TTL eviction for committed
/// entries and strict payload SHA-256 conflict detection (`409 Conflict`).
#[derive(Debug)]
pub(crate) struct WalBatchLedger {
    max_entries: usize,
    committed_ttl: Duration,
    inner: StdMutex<WalBatchLedgerInner>,
}

impl Default for WalBatchLedger {
    fn default() -> Self {
        Self::new(
            DEFAULT_WAL_BATCH_LEDGER_MAX_ENTRIES,
            DEFAULT_WAL_BATCH_LEDGER_COMMITTED_TTL,
        )
    }
}

#[derive(Debug)]
struct PendingWalBatchRef {
    batch_id: String,
    events: u64,
    commit_gen_before_push: u64,
}

#[derive(Debug)]
struct WalBatchClassification {
    already_pending: Vec<PendingWalBatchRef>,
    new_indices: Vec<usize>,
}

#[derive(Debug)]
enum WalLedgerClassifyError {
    Conflict(String),
    Full,
}

impl WalBatchLedger {
    fn new(max_entries: usize, committed_ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            committed_ttl,
            inner: StdMutex::new(WalBatchLedgerInner::default()),
        }
    }

    fn last_observed_commit_gen(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_observed_commit_gen
    }

    /// Classify every unique `(batch_id, payload_sha256)` in one request against the ledger:
    /// - Rejects any `batch_id` whose `payload_sha256` differs from an existing `PendingCommit`
    ///   or `Committed` entry (`409 Conflict`).
    /// - Returns batches already `PendingCommit` (must NOT be pushed to sink again) and indices
    ///   of genuinely new batches.
    /// - Fails closed with `WalLedgerClassifyError::Full` if all `max_entries` slots are occupied
    ///   by active `PendingCommit` entries (never evicts `PendingCommit`).
    fn classify_batches(
        &self,
        enclave_id: &str,
        batches: &[(String, [u8; 32])],
    ) -> Result<WalBatchClassification, WalLedgerClassifyError> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.purge_expired_committed(now, self.committed_ttl);

        let mut already_pending = Vec::new();
        let mut new_indices = Vec::new();
        for (idx, (batch_id, payload_sha256)) in batches.iter().enumerate() {
            let key = (enclave_id.to_string(), batch_id.clone());
            match inner.entries.get(&key) {
                Some(WalBatchState::Committed {
                    events,
                    receipt,
                    payload_sha256: existing_sha,
                    ..
                }) => {
                    if existing_sha != payload_sha256 {
                        return Err(WalLedgerClassifyError::Conflict(format!(
                            "batch_id '{batch_id}' already committed with different payload"
                        )));
                    }
                    tracing::debug!(
                        enclave_id = %enclave_id,
                        batch_id = %batch_id,
                        events = *events,
                        segment_id = %receipt.segment_id,
                        r2_key = %receipt.r2_key,
                        "replayed WAL batch already durably committed; skipping sink push"
                    );
                }
                Some(WalBatchState::PendingCommit {
                    events,
                    payload_sha256: existing_sha,
                    commit_gen_before_push,
                }) => {
                    if existing_sha != payload_sha256 {
                        return Err(WalLedgerClassifyError::Conflict(format!(
                            "batch_id '{batch_id}' already pending commit with different payload"
                        )));
                    }
                    already_pending.push(PendingWalBatchRef {
                        batch_id: batch_id.clone(),
                        events: *events,
                        commit_gen_before_push: *commit_gen_before_push,
                    });
                }
                None => {
                    new_indices.push(idx);
                }
            }
        }

        if !inner.ensure_capacity_for_new(new_indices.len(), self.max_entries) {
            return Err(WalLedgerClassifyError::Full);
        }

        Ok(WalBatchClassification {
            already_pending,
            new_indices,
        })
    }

    /// Record batches whose records have ALREADY been accepted by the downstream sink / flusher
    /// buffer into state `PendingCommit` so retries never push duplicates.
    fn record_pending(
        &self,
        enclave_id: &str,
        items: &[(String, [u8; 32], u64)],
        commit_gen_before_push: u64,
    ) {
        if items.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.purge_expired_committed(now, self.committed_ttl);
        let _ = inner.ensure_capacity_for_new(items.len(), self.max_entries);
        for (batch_id, payload_sha256, events) in items {
            let key = (enclave_id.to_string(), batch_id.clone());
            inner
                .entries
                .entry(key)
                .or_insert(WalBatchState::PendingCommit {
                    events: *events,
                    payload_sha256: *payload_sha256,
                    commit_gen_before_push,
                });
        }
    }

    /// Transition `PendingCommit` batches to `Committed` strictly AFTER durable flush
    /// verification succeeds and record the observed flusher commit generation watermark.
    fn mark_committed(
        &self,
        enclave_id: &str,
        batch_ids: &[String],
        receipt: Arc<WalCommitReceipt>,
        observed_commit_gen: u64,
    ) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_observed_commit_gen = inner.last_observed_commit_gen.max(observed_commit_gen);
        for batch_id in batch_ids {
            let key = (enclave_id.to_string(), batch_id.clone());
            let transition = match inner.entries.get(&key) {
                Some(WalBatchState::PendingCommit {
                    events,
                    payload_sha256,
                    ..
                }) => Some((*events, *payload_sha256)),
                _ => None,
            };
            if let Some((events, payload_sha256)) = transition {
                inner.next_lru_seq = inner.next_lru_seq.saturating_add(1);
                let lru_seq = inner.next_lru_seq;
                inner.entries.insert(
                    key.clone(),
                    WalBatchState::Committed {
                        events,
                        receipt: Arc::clone(&receipt),
                        payload_sha256,
                        committed_at: now,
                    },
                );
                inner.committed_lru.insert(lru_seq, key);
            }
        }
        inner.purge_expired_committed(now, self.committed_ttl);
    }
}

fn build_verified_wal_commit_receipt(
    enclave_id: &str,
    cold_tier_prefix: Option<&str>,
    primary: &crate::storage::FlushedSegmentReceipt,
    segments: Vec<crate::storage::FlushedSegmentReceipt>,
) -> Result<WalCommitReceipt, (StatusCode, &'static str, &'static str)> {
    let seg_id = primary.segment_id.trim().to_string();
    let norm_sha = primary.sha256.trim().to_ascii_lowercase();
    let raw_obj_key = primary.object_key.trim();
    if seg_id.is_empty()
        || raw_obj_key.is_empty()
        || crate::storage::validate_sha256_hex(&norm_sha).is_err()
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "wal_flush_invalid_receipt",
            "flushed segment receipt missing valid segment_id, object_key, or sha256",
        ));
    }
    let r2_key = resolve_wal_committed_r2_key(enclave_id, cold_tier_prefix, raw_obj_key);
    if r2_key
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || r2_key.contains('\\')
        || r2_key.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "wal_flush_invalid_r2_key",
            "resolved r2_key failed path safety validation",
        ));
    }
    let bytes_written = segments
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.bytes));
    Ok(WalCommitReceipt {
        segment_id: seg_id,
        r2_key,
        sha256: norm_sha,
        bytes_written,
        segments,
    })
}

/// Pure parsing + strict validation for one decoded Durable Object WAL batch without touching
/// any sink, so poison batches are rejected with HTTP 400 before anything is written or flushed.
#[allow(clippy::too_many_arguments)]
fn parse_wal_batch_records(
    registry: &ParserRegistry,
    enclave_id: &str,
    endpoint: &str,
    content_type: Option<&str>,
    source_type: Option<&str>,
    body: &[u8],
    ingest_time_ms: i64,
    shard_id: u16,
    max_records_per_request: usize,
    max_body_bytes: usize,
) -> Result<(Vec<OcsfRecord>, bool), (StatusCode, String)> {
    let raw_path = endpoint.split('?').next().unwrap_or("").trim();
    let norm_path = if raw_path.len() > 1 {
        raw_path.trim_end_matches('/')
    } else {
        raw_path
    };
    let explicit_source = sanitize_untrusted_source_hint(
        source_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        false,
    );

    match norm_path {
        "/v1/direct-ocsf" => {
            let records = direct_ocsf::parse_wal_direct_ocsf_records(
                registry,
                enclave_id,
                explicit_source.as_deref(),
                body,
                ingest_time_ms,
                shard_id,
                max_records_per_request,
            )?;
            Ok((records, true))
        }
        "/v1/logs" | "/otlp/v1/logs" => {
            let mut otlp_headers = HeaderMap::new();
            if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
                let val = axum::http::HeaderValue::from_str(ct).map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("invalid content_type header '{ct}'"),
                    )
                })?;
                otlp_headers.insert(header::CONTENT_TYPE, val);
            }
            let policy = registry.dirty_data_policy();
            let max_decompressed = otlp_max_decompressed_bytes(max_body_bytes);
            let (records, _fmt) = decode_and_unpack_otlp_logs_with_guard(
                &otlp_headers,
                body,
                max_decompressed,
                ingest_time_ms,
                shard_id,
                &policy,
                DEFAULT_MAX_OTLP_MATERIALIZED_BYTES,
                None,
            )
            .map_err(|err| {
                let status = match err {
                    OtlpDecodeError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
                    _ => StatusCode::BAD_REQUEST,
                };
                (status, format!("invalid OTLP logs WAL batch: {err}"))
            })?;
            if records.len() > max_records_per_request {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "OTLP logs WAL batch exceeds max_records_per_request limit of {max_records_per_request}"
                    ),
                ));
            }
            let mut filtered = Vec::with_capacity(records.len());
            for r in records {
                match registry.apply_tenant_pipeline_to_record(enclave_id, r, shard_id) {
                    PipelineParseOutcome::Record(rec) => filtered.push(rec),
                    PipelineParseOutcome::Dropped => {}
                }
            }
            Ok((filtered, false))
        }
        "/services/collector"
        | "/services/collector/event"
        | "/services/collector/event/1.0" => {
            if memchr::memchr(0, body).is_some() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid HEC WAL batch: payload contains NUL bytes".to_string(),
                ));
            }
            let text = std::str::from_utf8(body).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid UTF-8 in HEC WAL batch: {e}"),
                )
            })?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok((Vec::new(), false));
            }
            let mut acc = BatchAccumulator::new(
                registry,
                enclave_id,
                explicit_source.as_deref(),
                None,
                ingest_time_ms,
                shard_id,
                false,
                max_records_per_request,
            );
            if trimmed.starts_with('[') {
                let parsed: JsonValue = serde_json::from_str(trimmed).map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("invalid HEC JSON array in WAL batch: {e}"),
                    )
                })?;
                let JsonValue::Array(items) = parsed else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "expected JSON array in HEC WAL batch".to_string(),
                    ));
                };
                if items.len() > acc.max_records_per_request {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "HEC WAL batch exceeds max_records_per_request limit of {}",
                            acc.max_records_per_request
                        ),
                    ));
                }
                acc.reserve_bounded(items.len());
                for item in items {
                    if acc.record_limit_exceeded {
                        break;
                    }
                    acc.ingest_hec_value(item);
                }
            } else {
                let mut stream =
                    serde_json::Deserializer::from_str(trimmed).into_iter::<JsonValue>();
                let mut last_end = 0usize;
                while let Some(res) = stream.next() {
                    if acc.record_limit_exceeded {
                        break;
                    }
                    let val = res.map_err(|e| {
                        (
                            StatusCode::BAD_REQUEST,
                            format!("invalid HEC JSON payload in WAL batch: {e}"),
                        )
                    })?;
                    let cur_end = stream.byte_offset();
                    let item_wire_len = trimmed[last_end..cur_end].trim().len();
                    last_end = cur_end;
                    if acc.max_event_bytes > 0
                        && item_wire_len > acc.max_event_bytes
                        && !is_hec_batch_envelope(&val)
                    {
                        registry.record_oversize_rejected();
                        acc.oversize_rejected += 1;
                        continue;
                    }
                    acc.ingest_hec_value(val);
                }
            }
            if acc.record_limit_exceeded {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "HEC WAL batch exceeds max_records_per_request limit of {}",
                        acc.max_records_per_request
                    ),
                ));
            }
            if acc.records.is_empty() && acc.oversize_rejected > 0 {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "all {} event(s) in HEC WAL batch exceeded max_event_bytes",
                        acc.oversize_rejected
                    ),
                ));
            }
            Ok((acc.records, false))
        }
        "/services/collector/raw" => {
            if memchr::memchr(0, body).is_some() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid raw HEC WAL batch: payload contains NUL bytes".to_string(),
                ));
            }
            let text = std::str::from_utf8(body).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid UTF-8 in raw HEC WAL batch: {e}"),
                )
            })?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok((Vec::new(), false));
            }
            let query_source = sanitize_untrusted_source_hint(
                extract_query_param_from_endpoint(endpoint, &["sourcetype", "source_type"]),
                false,
            );
            let raw_hint = explicit_source.or(query_source);
            let mut acc = BatchAccumulator::new(
                registry,
                enclave_id,
                raw_hint.as_deref(),
                None,
                ingest_time_ms,
                shard_id,
                false,
                max_records_per_request,
            );
            let mut handled_pretty_batch = false;
            if trimmed.starts_with('{')
                && trimmed.ends_with('}')
                && trimmed.contains('\n')
                && (trimmed.contains("\"records\"") || trimmed.contains("\"Records\""))
            {
                if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                    if let Some(items) = split_json_batch_envelope(&obj) {
                        if items.len() > acc.max_records_per_request {
                            return Err((
                                StatusCode::PAYLOAD_TOO_LARGE,
                                format!(
                                    "raw HEC WAL batch exceeds max_records_per_request limit of {}",
                                    acc.max_records_per_request
                                ),
                            ));
                        }
                        acc.reserve_bounded(items.len());
                        for item in items {
                            if acc.record_limit_exceeded {
                                break;
                            }
                            acc.ingest_json_item_with_hint(item, acc.header_hint, None, 1);
                        }
                        handled_pretty_batch = true;
                    }
                }
            }
            if !handled_pretty_batch {
                let require_json = is_json_media_type(content_type);
                for event_text in coalesce_multiline_text_events(trimmed) {
                    if acc.record_limit_exceeded {
                        break;
                    }
                    let ev_trimmed = event_text.trim();
                    if ev_trimmed.is_empty() {
                        continue;
                    }
                    if line_is_malformed_with_utf8(ev_trimmed, false)
                        || (require_json
                            && serde_json::from_str::<serde::de::IgnoredAny>(ev_trimmed).is_err())
                    {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "malformed JSON event in raw HEC WAL batch".to_string(),
                        ));
                    }
                    acc.ingest_raw_str(&event_text, acc.header_hint, None, 0);
                }
            }
            if acc.record_limit_exceeded {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "raw HEC WAL batch exceeds max_records_per_request limit of {}",
                        acc.max_records_per_request
                    ),
                ));
            }
            if acc.records.is_empty() && acc.oversize_rejected > 0 {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "all {} event(s) in raw HEC WAL batch exceeded max_event_bytes",
                        acc.oversize_rejected
                    ),
                ));
            }
            acc.flush_telemetry();
            Ok((acc.records, false))
        }
        "/ingest" | "/" | "" => {
            if memchr::memchr(0, body).is_some() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid ingest WAL batch: payload contains NUL bytes".to_string(),
                ));
            }
            let text = std::str::from_utf8(body).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid UTF-8 in ingest WAL batch: {e}"),
                )
            })?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok((Vec::new(), false));
            }
            let mut acc = BatchAccumulator::new(
                registry,
                enclave_id,
                explicit_source.as_deref(),
                None,
                ingest_time_ms,
                shard_id,
                false,
                max_records_per_request,
            );

            // 1. JSON array body `[...]`
            if trimmed.starts_with('[') {
                let parsed: JsonValue = serde_json::from_str(trimmed).map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("malformed JSON array in ingest WAL batch: {e}"),
                    )
                })?;
                let JsonValue::Array(items) = parsed else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "expected JSON array in ingest WAL batch".to_string(),
                    ));
                };
                if items.len() > acc.max_records_per_request {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "ingest WAL batch exceeds max_records_per_request limit of {}",
                            acc.max_records_per_request
                        ),
                    ));
                }
                acc.reserve_bounded(items.len());
                for item in items {
                    if acc.record_limit_exceeded {
                        break;
                    }
                    acc.ingest_json_item(item, 0);
                }
            } else if trimmed.starts_with('{')
                && trimmed.ends_with('}')
                && trimmed.contains('\n')
                && !trimmed.lines().next().unwrap_or("").trim().ends_with('}')
            {
                // 1b. Pretty-printed single JSON object or batch envelope
                let parsed: JsonValue = serde_json::from_str(trimmed).map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("malformed JSON object in ingest WAL batch: {e}"),
                    )
                })?;
                let JsonValue::Object(obj) = parsed else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "expected JSON object in ingest WAL batch".to_string(),
                    ));
                };
                if let Some(items) = split_json_batch_envelope(&obj) {
                    if items.len() > acc.max_records_per_request {
                        return Err((
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "ingest WAL batch exceeds max_records_per_request limit of {}",
                                acc.max_records_per_request
                            ),
                        ));
                    }
                    acc.reserve_bounded(items.len());
                    for item in items {
                        if acc.record_limit_exceeded {
                            break;
                        }
                        acc.ingest_json_item(item, 1);
                    }
                } else if acc.max_event_bytes > 0 && trimmed.len() > acc.max_event_bytes {
                    registry.record_oversize_rejected();
                    acc.oversize_rejected += 1;
                } else {
                    acc.ingest_json_item(JsonValue::Object(obj), 0);
                }
            } else {
                // 2. NDJSON or plain-text lines (strictly reject malformed JSON lines or
                //    non-JSON lines when `content_type` explicitly declares JSON).
                let require_json = is_json_media_type(content_type);
                for event_text in coalesce_multiline_text_events(trimmed) {
                    if acc.record_limit_exceeded {
                        break;
                    }
                    let ev_trimmed = event_text.trim();
                    if ev_trimmed.is_empty() {
                        continue;
                    }
                    if require_json
                        && serde_json::from_str::<serde::de::IgnoredAny>(ev_trimmed).is_err()
                    {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "malformed JSON payload in ingest WAL batch".to_string(),
                        ));
                    }
                    acc.ingest_line(&event_text);
                    if acc.malformed_count > 0 {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "malformed JSON line in ingest WAL batch".to_string(),
                        ));
                    }
                }
            }

            if acc.record_limit_exceeded {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "ingest WAL batch exceeds max_records_per_request limit of {}",
                        acc.max_records_per_request
                    ),
                ));
            }
            if acc.records.is_empty() && acc.oversize_rejected > 0 {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "all {} event(s) in ingest WAL batch exceeded max_event_bytes",
                        acc.oversize_rejected
                    ),
                ));
            }
            acc.flush_telemetry();
            Ok((acc.records, false))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("unsupported WAL ingest endpoint '{other}'"),
        )),
    }
}

/// `POST /internal/wal/ingest-batch` — durable batch ingest endpoint invoked by the Cloudflare
/// Durable Object WAL flusher after waking an enclave container.
///
/// Guarantees:
/// - Fail-closed internal control auth (`Authorization: Bearer <NANO_INTERNAL_CONTROL_TOKEN>` or
///   `X-Nano-Internal-Token`).
/// - Fail-closed enclave pinning when `NANO_ENCLAVE_ID` (or `wal_enclave_id`) is configured.
/// - Fail-closed 503 if `wal_flush_handler` is unconfigured, flush fails, any segment is queued
///   for retry, or >0 events ingested cannot be verified committed to a durable segment.
/// - Per-enclave durable-in-process [`WalBatchLedger`] tracking `(enclave_id, batch_id)` across
///   `PendingCommit -> Committed` states under `wal_flush_mutex` so failed flushes and concurrent
///   background flushes NEVER re-push buffered records or create duplicate events.
async fn handle_internal_wal_ingest_batch(
    State(state): State<ServerState>,
    headers: HeaderMap,
    payload: std::result::Result<Json<WalIngestBatchRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    // Defense-in-depth auth check (in addition to `require_internal_wal_auth` middleware).
    if !state.authorize_wal_internal(&headers) {
        return internal_unauthorized_response().into_response();
    }

    let Json(req) = match payload {
        Ok(p) => p,
        Err(rej) => {
            let status = if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return wal_error_response(status, "invalid_wal_ingest_request", rej.body_text());
        }
    };

    let enclave_id = req.enclave_id.trim().to_string();
    let expected_enclave_id = state.wal_enclave_id.clone().or_else(|| {
        std::env::var("NANO_ENCLAVE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    if let Some(ref expected) = expected_enclave_id {
        if enclave_id != *expected {
            return wal_error_response(
                StatusCode::FORBIDDEN,
                "enclave_id_mismatch",
                "request enclave_id does not match configured NANO_ENCLAVE_ID",
            );
        }
    }
    for raw_hdr in headers.get_all("x-nano-enclave-id") {
        let Ok(hdr_str) = raw_hdr.to_str() else {
            return wal_error_response(
                StatusCode::FORBIDDEN,
                "enclave_id_mismatch",
                "invalid X-Nano-Enclave-Id header",
            );
        };
        let hdr_trimmed = hdr_str.trim();
        if hdr_trimmed.is_empty()
            || hdr_trimmed != enclave_id
            || expected_enclave_id
                .as_deref()
                .is_some_and(|exp| hdr_trimmed != exp)
        {
            return wal_error_response(
                StatusCode::FORBIDDEN,
                "enclave_id_mismatch",
                "X-Nano-Enclave-Id header does not match enclave_id",
            );
        }
    }
    if !is_valid_wal_enclave_id(&enclave_id) {
        return wal_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_enclave_id",
            "enclave_id must be a non-empty safe identifier",
        );
    }

    if req.batches.is_empty() {
        return wal_error_response(
            StatusCode::BAD_REQUEST,
            "empty_batches",
            "batches must be a non-empty array",
        );
    }

    // Validate batch metadata (non-empty batch_id, unique seq within this request).
    let mut seen_seqs = std::collections::HashSet::with_capacity(req.batches.len());
    let mut acked_seqs = Vec::with_capacity(req.batches.len());
    let mut digest_hasher = crate::storage::Sha256Hasher::new();
    digest_hasher.update(enclave_id.as_bytes());
    for (idx, b) in req.batches.iter().enumerate() {
        let bid = b.batch_id.trim();
        if bid.is_empty() {
            return wal_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_batch_id",
                format!("batch at index {idx} has an empty batch_id"),
            );
        }
        if !seen_seqs.insert(b.seq) {
            return wal_error_response(
                StatusCode::BAD_REQUEST,
                "duplicate_seq",
                format!("duplicate seq {} within request", b.seq),
            );
        }
        acked_seqs.push(b.seq);
        digest_hasher.update(b"\0");
        digest_hasher.update(&b.seq.to_be_bytes());
        digest_hasher.update(b":");
        digest_hasher.update(bid.as_bytes());
    }
    let batch_digest = crate::storage::hex_encode(&digest_hasher.finalize());

    // Fail-closed readiness checks BEFORE decoding or ingesting any events.
    let Some(wal_flush_handler) = state.wal_flush_handler.clone() else {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "wal_flush_unconfigured",
            "durable WAL flush handler is not configured on this node",
        );
    };
    if state
        .draining
        .as_ref()
        .is_some_and(|d| d.load(Ordering::Acquire))
    {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "node_draining",
            "ingest node is draining; retry WAL flush",
        );
    }
    if state.is_ingestion_paused() {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "ingestion_paused",
            "ingestion is currently paused; retry WAL flush",
        );
    }
    if state.is_disk_backpressured() {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "disk_backpressure",
            "local disk pressure active; retry WAL flush",
        );
    }

    // Stateless decode (base64 + bounded decompress + SHA-256 digest + within-request dedup)
    // BEFORE acquiring `wal_flush_mutex` so malformed requests fail fast without queueing.
    struct DecodedWalBatch {
        batch_id: String,
        payload_sha256: [u8; 32],
        endpoint: String,
        content_type: Option<String>,
        source_type: Option<String>,
        body: Vec<u8>,
    }

    let max_decompressed = state
        .max_body_bytes
        .max(MAX_INTERNAL_WAL_INGEST_BODY_BYTES);
    let mut seen_in_req: HashMap<String, [u8; 32]> = HashMap::with_capacity(req.batches.len());
    let mut decoded_batches: Vec<DecodedWalBatch> = Vec::with_capacity(req.batches.len());

    for (idx, batch) in req.batches.iter().enumerate() {
        let batch_id = batch.batch_id.trim();
        let raw_decoded =
            match crate::storage::object_store::base64_decode(&batch.payload_base64) {
                Ok(b) => b,
                Err(err) => {
                    return wal_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_base64",
                        format!("batch {idx} (batch_id={batch_id}) has invalid base64: {err}"),
                    );
                }
            };
        let encoding = match parse_wal_content_encoding(batch.content_encoding.as_deref()) {
            Ok(enc) => enc,
            Err(msg) => {
                return wal_error_response(StatusCode::BAD_REQUEST, "invalid_encoding", msg);
            }
        };
        let decoded_body = match decompress_bounded_with_guard(
            encoding,
            &raw_decoded,
            max_decompressed,
            None,
        ) {
            Ok(b) => b,
            Err(DecompressError::LimitExceeded(limit)) => {
                return wal_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    format!(
                        "decompressed WAL batch {idx} (batch_id={batch_id}) exceeded {limit} bytes"
                    ),
                );
            }
            Err(DecompressError::InvalidGzip(msg)) => {
                return wal_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_gzip",
                    format!("invalid gzip payload in batch {idx}: {msg}"),
                );
            }
            Err(DecompressError::InvalidZstd(msg)) => {
                return wal_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_zstd",
                    format!("invalid zstd payload in batch {idx}: {msg}"),
                );
            }
            Err(DecompressError::InflightBudgetExceeded) => {
                return wal_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "inflight_budget_exceeded",
                    "in-flight memory budget exceeded",
                );
            }
        };

        let payload_sha256 = crate::storage::sha256(&decoded_body);
        if let Some(prev_sha) = seen_in_req.get(batch_id) {
            if prev_sha != &payload_sha256 {
                return wal_error_response(
                    StatusCode::BAD_REQUEST,
                    "conflicting_duplicate_batch_id",
                    format!(
                        "batch_id '{batch_id}' repeated within request with different payload"
                    ),
                );
            }
            // Identical duplicate within the same request envelope: skip re-ingesting.
            continue;
        }
        seen_in_req.insert(batch_id.to_string(), payload_sha256);

        decoded_batches.push(DecodedWalBatch {
            batch_id: batch_id.to_string(),
            payload_sha256,
            endpoint: batch.endpoint.clone(),
            content_type: batch.content_type.clone(),
            source_type: batch.source_type.clone(),
            body: decoded_body,
        });
    }

    // Serialize WAL ledger classification -> sink push -> flush -> commit so concurrent retries
    // wait for the in-flight commit instead of racing or double-ingesting.
    let mut wal_flush_guard = Arc::clone(&state.wal_flush_mutex).lock_owned().await;

    // Re-check node readiness after acquiring `wal_flush_mutex`.
    if state
        .draining
        .as_ref()
        .is_some_and(|d| d.load(Ordering::Acquire))
    {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "node_draining",
            "ingest node is draining; retry WAL flush",
        );
    }
    if state.is_ingestion_paused() {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "ingestion_paused",
            "ingestion is currently paused; retry WAL flush",
        );
    }
    if state.is_disk_backpressured() {
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "disk_backpressure",
            "local disk pressure active; retry WAL flush",
        );
    }

    let ledger_keys: Vec<(String, [u8; 32])> = decoded_batches
        .iter()
        .map(|b| (b.batch_id.clone(), b.payload_sha256))
        .collect();
    let classification = match state
        .wal_batch_ledger
        .classify_batches(&enclave_id, &ledger_keys)
    {
        Ok(c) => c,
        Err(WalLedgerClassifyError::Conflict(msg)) => {
            return wal_error_response(StatusCode::CONFLICT, "idempotency_conflict", msg);
        }
        Err(WalLedgerClassifyError::Full) => {
            return wal_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "wal_ledger_full",
                "in-process WAL pending-commit ledger is at capacity; retry after flushes drain",
            );
        }
    };

    let mut new_batches: Vec<DecodedWalBatch> =
        Vec::with_capacity(classification.new_indices.len());
    let mut decoded_slots: Vec<Option<DecodedWalBatch>> =
        decoded_batches.into_iter().map(Some).collect();
    for idx in classification.new_indices {
        if let Some(item) = decoded_slots[idx].take() {
            new_batches.push(item);
        }
    }

    // Track every batch in this request that is in `PendingCommit` (both previously-pushed
    // batches retrying flush AND newly-pushed batches) so all transition to `Committed` together.
    let mut uncommitted_batch_ids: Vec<String> = Vec::with_capacity(
        classification
            .already_pending
            .len()
            .saturating_add(new_batches.len()),
    );
    let mut events_needing_commit: usize = 0;
    let mut required_commit_gen: u64 = 0;
    for pending in &classification.already_pending {
        uncommitted_batch_ids.push(pending.batch_id.clone());
        let ev = usize::try_from(pending.events).unwrap_or(usize::MAX);
        events_needing_commit = events_needing_commit.saturating_add(ev);
        if pending.events > 0 {
            required_commit_gen = required_commit_gen.max(pending.commit_gen_before_push);
        }
    }

    // Offload CPU-bound parsing & sink push ONLY for genuinely NEW batches (never re-push
    // batches already in `PendingCommit` or `Committed`!).
    if !new_batches.is_empty() {
        let probe_gen = state.wal_commit_gen_probe.as_ref().map(|p| p()).unwrap_or(0);
        let commit_gen_before_push =
            probe_gen.max(state.wal_batch_ledger.last_observed_commit_gen());

        let registry = Arc::clone(&state.registry);
        let sink = state.sink.clone();
        let fallible_sink = state.fallible_sink.clone();
        let sink_error_events = Arc::clone(&state.sink_error_events);
        let enricher = state.enricher.clone();
        let enrichment_grant = state.enrichment_grant;
        let tier0_engine = Arc::clone(&state.tier0_engine);
        let tier0_ring = Arc::clone(&state.tier0_ring);
        let tier0_breaker = Arc::clone(&state.tier0_breaker);
        let wal_batch_ledger = Arc::clone(&state.wal_batch_ledger);
        let shard_id = state.shard_id;
        let max_records_per_request = state.max_records_per_request;
        let max_body_bytes = state.max_body_bytes;
        let tenant_id = enclave_id.clone();
        let ingest_time_ms = now_ms();

        // Move `wal_flush_guard` INTO `spawn_blocking` so even if this HTTP request future is
        // cancelled mid-push, no concurrent retry can observe the ledger until `record_pending`
        // finishes recording the pushed batches!
        let blocking_res = tokio::task::spawn_blocking(move || {
            let guard = wal_flush_guard;
            // Phase 1: strictly parse and validate ALL new batches before touching any sink.
            let mut parsed_batches: Vec<(Vec<OcsfRecord>, bool)> =
                Vec::with_capacity(new_batches.len());
            for item in &new_batches {
                match parse_wal_batch_records(
                    &registry,
                    &tenant_id,
                    &item.endpoint,
                    item.content_type.as_deref(),
                    item.source_type.as_deref(),
                    &item.body,
                    ingest_time_ms,
                    shard_id,
                    max_records_per_request,
                    max_body_bytes,
                ) {
                    Ok(parsed) => parsed_batches.push(parsed),
                    Err(err) => return (guard, Err(err)),
                }
            }

            // Phase 2: sanitize, enrich, stamp authoritative tenant_id, and push into sink.
            let mut pending_items: Vec<(String, [u8; 32], u64)> =
                Vec::with_capacity(new_batches.len());
            let mut all_records = Vec::new();
            for (item, (mut recs, is_direct_ocsf)) in
                new_batches.into_iter().zip(parsed_batches)
            {
                if !recs.is_empty() {
                    strip_untrusted_nano_unmapped_fields(&mut recs);
                    sanitize_untrusted_privileged_records(&mut recs, &registry, None, shard_id);
                    if is_direct_ocsf {
                        stamp_direct_ocsf_flag(&mut recs);
                    }
                    if let Some(ref enr) = enricher {
                        enr.enrich_batch_for_tenant(&tenant_id, &mut recs, &enrichment_grant);
                    }
                }
                pending_items.push((item.batch_id, item.payload_sha256, recs.len() as u64));
                all_records.extend(recs);
            }

            if !all_records.is_empty() {
                match (fallible_sink.as_ref(), sink.as_ref()) {
                    (Some(fs), Some(s)) => {
                        stamp_batch_authoritative_tenant(&mut all_records, &tenant_id);
                        if let Err(err) = fs(all_records.clone()) {
                            sink_error_events.fetch_add(1, Ordering::Relaxed);
                            return (
                                guard,
                                Err((
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    format!("WAL ingest fallible_sink failed: {err}"),
                                )),
                            );
                        }
                        wal_batch_ledger.record_pending(
                            &tenant_id,
                            &pending_items,
                            commit_gen_before_push,
                        );
                        evaluate_tier0_on_batch(
                            &tier0_engine,
                            &tier0_ring,
                            &tier0_breaker,
                            &tenant_id,
                            &mut all_records,
                        );
                        s(all_records);
                    }
                    (Some(fs), None) => {
                        let pending_tier0 = pre_evaluate_tier0_for_post_wal_emit(
                            &tier0_engine,
                            &tenant_id,
                            &all_records,
                        );
                        stamp_batch_authoritative_tenant(&mut all_records, &tenant_id);
                        if let Err(err) = fs(all_records) {
                            sink_error_events.fetch_add(1, Ordering::Relaxed);
                            return (
                                guard,
                                Err((
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    format!("WAL ingest fallible_sink failed: {err}"),
                                )),
                            );
                        }
                        wal_batch_ledger.record_pending(
                            &tenant_id,
                            &pending_items,
                            commit_gen_before_push,
                        );
                        commit_pending_tier0(
                            pending_tier0,
                            &tier0_ring,
                            &tier0_breaker,
                            &tenant_id,
                        );
                    }
                    (None, Some(s)) => {
                        evaluate_tier0_on_batch(
                            &tier0_engine,
                            &tier0_ring,
                            &tier0_breaker,
                            &tenant_id,
                            &mut all_records,
                        );
                        stamp_batch_authoritative_tenant(&mut all_records, &tenant_id);
                        s(all_records);
                        wal_batch_ledger.record_pending(
                            &tenant_id,
                            &pending_items,
                            commit_gen_before_push,
                        );
                    }
                    (None, None) => {
                        evaluate_tier0_on_batch(
                            &tier0_engine,
                            &tier0_ring,
                            &tier0_breaker,
                            &tenant_id,
                            &mut all_records,
                        );
                        wal_batch_ledger.record_pending(
                            &tenant_id,
                            &pending_items,
                            commit_gen_before_push,
                        );
                    }
                }
            } else {
                wal_batch_ledger.record_pending(
                    &tenant_id,
                    &pending_items,
                    commit_gen_before_push,
                );
            }

            (guard, Ok::<Vec<(String, [u8; 32], u64)>, (StatusCode, String)>(pending_items))
        })
        .await;

        let pushed_items = match blocking_res {
            Ok((guard, Ok(items))) => {
                wal_flush_guard = guard;
                items
            }
            Ok((_guard, Err((status, msg)))) => {
                let code = if status == StatusCode::SERVICE_UNAVAILABLE {
                    "wal_sink_unavailable"
                } else if status == StatusCode::PAYLOAD_TOO_LARGE {
                    "payload_too_large"
                } else {
                    "invalid_wal_batch_payload"
                };
                return wal_error_response(status, code, msg);
            }
            Err(err) => {
                tracing::error!(error = %err, "WAL ingest blocking worker failed");
                return wal_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "wal_worker_failed",
                    "WAL ingest worker failed",
                );
            }
        };

        for (bid, _sha, ev_u64) in pushed_items {
            uncommitted_batch_ids.push(bid);
            let ev = usize::try_from(ev_u64).unwrap_or(usize::MAX);
            events_needing_commit = events_needing_commit.saturating_add(ev);
            if ev_u64 > 0 {
                required_commit_gen = required_commit_gen.max(commit_gen_before_push);
            }
        }
    }

    // Keep the exclusive WAL flush guard alive through flush verification and ledger commit.
    let _wal_flush_guard = wal_flush_guard;

    // If all batches were already `Committed` (idempotent replay) or parsed to 0 events,
    // acknowledge cleanly without triggering a spurious flush failure or duplicating events.
    if events_needing_commit == 0 {
        let noop_receipt = WalCommitReceipt {
            segment_id: format!("noop-{batch_digest}"),
            r2_key: format!("enclaves/{enclave_id}/noop/{batch_digest}"),
            sha256: batch_digest,
            bytes_written: 0,
            segments: Vec::new(),
        };
        if !uncommitted_batch_ids.is_empty() {
            state.wal_batch_ledger.mark_committed(
                &enclave_id,
                &uncommitted_batch_ids,
                Arc::new(noop_receipt.clone()),
                0,
            );
        }
        return (
            StatusCode::OK,
            Json(WalIngestBatchResponse {
                committed: true,
                segment_id: noop_receipt.segment_id,
                acked_seqs,
                r2_key: noop_receipt.r2_key,
                sha256: noop_receipt.sha256,
                events_committed: 0,
                event_count: 0,
                bytes_written: noop_receipt.bytes_written,
                segments: noop_receipt.segments,
            }),
        )
            .into_response();
    }

    // Phase 3: Force durable flush to object storage + segment catalog BEFORE acking!
    // On ANY failure, batches remain in `PendingCommit` so retries flush the already-buffered
    // copy instead of pushing duplicate events.
    let report = match (wal_flush_handler)().await {
        Ok(rep) => rep,
        Err(msg) => {
            tracing::warn!(
                enclave_id = %enclave_id,
                events_needing_commit,
                error = %msg,
                "POST /internal/wal/ingest-batch durable flush failed; withholding ack (batches kept PendingCommit)"
            );
            return wal_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "wal_flush_failed",
                format!("durable segment flush failed: {msg}"),
            );
        }
    };

    if report.failed_queued_for_retry > 0 || report.pending_retries_remaining > 0 {
        tracing::warn!(
            enclave_id = %enclave_id,
            failed_queued_for_retry = report.failed_queued_for_retry,
            pending_retries_remaining = report.pending_retries_remaining,
            "POST /internal/wal/ingest-batch flush had failed segments queued for retry; withholding ack (batches kept PendingCommit)"
        );
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "wal_flush_incomplete",
            format!(
                "{} segment(s) failed object-store upload or catalog registration and remain queued for retry",
                report
                    .failed_queued_for_retry
                    .max(report.pending_retries_remaining)
            ),
        );
    }

    let cold_tier_prefix = state.wal_cold_tier_prefix.clone().or_else(|| {
        std::env::var("NANO_COLD_TIER_PREFIX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let verified_receipt = if !report.flushed_segments.is_empty() {
        let primary = report.flushed_segments[0].clone();
        match build_verified_wal_commit_receipt(
            &enclave_id,
            cold_tier_prefix.as_deref(),
            &primary,
            report.flushed_segments,
        ) {
            Ok(receipt) => receipt,
            Err((status, code, msg)) => return wal_error_response(status, code, msg),
        }
    } else if report.pending_rows_remaining == 0 && report.commit_generation > required_commit_gen {
        // The concurrent background flusher already drained and durably committed our pushed
        // rows to object storage + catalog strictly after we pushed them, leaving 0 pending rows
        // and 0 pending retries. Verify and return that real committed receipt instead of a
        // false `wal_flush_unverified` error.
        let Some(bg_receipt) = report.last_committed_receipt else {
            tracing::error!(
                enclave_id = %enclave_id,
                events_needing_commit,
                commit_generation = report.commit_generation,
                "POST /internal/wal/ingest-batch commit generation advanced without a receipt; withholding ack"
            );
            return wal_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "wal_flush_unverified",
                "ingested events were not committed to any durable object-store segment",
            );
        };
        let receipt = match build_verified_wal_commit_receipt(
            &enclave_id,
            cold_tier_prefix.as_deref(),
            &bg_receipt,
            vec![bg_receipt.clone()],
        ) {
            Ok(r) => r,
            Err((status, code, msg)) => return wal_error_response(status, code, msg),
        };
        tracing::info!(
            enclave_id = %enclave_id,
            events_needing_commit,
            segment_id = %receipt.segment_id,
            commit_generation = report.commit_generation,
            "POST /internal/wal/ingest-batch verified durable commit already completed by background flusher"
        );
        receipt
    } else {
        tracing::error!(
            enclave_id = %enclave_id,
            events_needing_commit,
            pending_rows_remaining = report.pending_rows_remaining,
            commit_generation = report.commit_generation,
            required_commit_gen,
            "POST /internal/wal/ingest-batch ingested events but flush produced 0 verified committed segments; withholding ack"
        );
        return wal_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "wal_flush_unverified",
            "ingested events were not committed to any durable object-store segment",
        );
    };

    // Transition all `PendingCommit` batches in this request to `Committed` strictly AFTER
    // verified durable flush succeeds!
    let receipt_arc = Arc::new(verified_receipt);
    state.wal_batch_ledger.mark_committed(
        &enclave_id,
        &uncommitted_batch_ids,
        Arc::clone(&receipt_arc),
        report.commit_generation,
    );

    (
        StatusCode::OK,
        Json(WalIngestBatchResponse {
            committed: true,
            segment_id: receipt_arc.segment_id.clone(),
            acked_seqs,
            r2_key: receipt_arc.r2_key.clone(),
            sha256: receipt_arc.sha256.clone(),
            events_committed: events_needing_commit,
            event_count: events_needing_commit,
            bytes_written: receipt_arc.bytes_written,
            segments: receipt_arc.segments.clone(),
        }),
    )
        .into_response()
}

/// `POST /internal/enrichment/reload` — trigger an immediate object-store sync + hot-swap
/// into `IngestEnricher`, returning `{ reloaded, ipinfo_loaded, ioc_count, generation }` (D30-7).
async fn handle_internal_enrichment_reload(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if let Some(handler) = state.enrichment_reload_handler.clone() {
        match tokio::task::spawn_blocking(move || handler()).await {
            Ok(body) => return (StatusCode::OK, Json(body)),
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "reloaded": false,
                        "error": format!("enrichment reload worker failed: {err}")
                    })),
                );
            }
        }
    }
    let (ipinfo_loaded, ioc_count, generation) = state
        .enricher
        .as_ref()
        .map(|e| (e.ipinfo_loaded(), e.ioc_count(), e.generation()))
        .unwrap_or((false, 0, 0));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "reloaded": false,
            "ipinfo_loaded": ipinfo_loaded,
            "ioc_count": ioc_count,
            "generation": generation,
        })),
    )
}

#[derive(Debug, Deserialize)]
struct BaselineEntityQuery {
    #[serde(default)]
    tenant: Option<String>,
    subject: String,
    #[serde(default)]
    denied_sources: Option<String>,
    /// Lossless JSON array of denied sources (`Fable P0-2`: preserves legacy
    /// comma-containing source names without CSV splitting ambiguity).
    #[serde(default)]
    denied_sources_json: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct BaselineRoutesQuery {
    #[serde(default)]
    tenant: Option<String>,
    host: String,
    #[serde(default)]
    denied_sources: Option<String>,
    #[serde(default)]
    denied_sources_json: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BaselineLearnOnlyRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    parser_version: Option<String>,
    #[serde(default)]
    batch_id: Option<String>,
    records: Vec<JsonValue>,
}

/// Response header confirming that `nano-spool` parsed lossless `denied_sources_json`.
const DENIED_SOURCES_JSON_ACK_HEADER: &str = "x-nano-denied-sources-json";

/// Parse denied source names from internal baseline query parameters (`Fable P0-2`).
///
/// - When `denied_sources_json` is `Some(raw)`: ALWAYS deserializes as a JSON array of
///   strings (failing closed with `Err` -> HTTP `400` for empty, whitespace-only, or
///   malformed JSON; NEVER silently falling back to CSV!). Returns `(set, true)`.
/// - When `denied_sources_json` is `None` (absent): falls back to legacy CSV
///   `denied_sources` for N-1 compatibility. Returns `(set, false)`.
fn parse_denied_sources_param(
    json_raw: Option<&str>,
    csv_raw: Option<&str>,
) -> Result<(std::collections::HashSet<String>, bool), &'static str> {
    if let Some(raw) = json_raw {
        let parsed: Vec<String> =
            serde_json::from_str(raw).map_err(|_| "invalid denied_sources_json parameter")?;
        let set = parsed
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        return Ok((set, true));
    }
    let set = csv_raw
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    Ok((set, false))
}

/// `GET /internal/baseline/entity?tenant=...&subject=...&denied_sources=...`
/// Returns `"Normal for this entity"` + baseline coverage directly from the behavior ledger,
/// skipping any `denied_sources` for zero denied-source leakage.
async fn handle_internal_baseline_entity(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(params): Query<BaselineEntityQuery>,
) -> (StatusCode, HeaderMap, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        let (st, body) = internal_unauthorized_response();
        return (st, HeaderMap::new(), body);
    }
    let subject = params.subject.trim();
    if subject.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            Json(serde_json::json!({ "error": "subject query parameter is required" })),
        );
    }
    let tenant = params
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string();
    let subject = subject.to_string();
    let (denied, used_json) = match parse_denied_sources_param(
        params.denied_sources_json.as_deref(),
        params.denied_sources.as_deref(),
    ) {
        Ok(res) => res,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                HeaderMap::new(),
                Json(serde_json::json!({ "error": msg })),
            );
        }
    };
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let ledger = Arc::clone(&state.behavior_ledger);
    let summary = match tokio::task::spawn_blocking(move || {
        ledger.query_entity(&tenant, &subject, &denied, limit)
    })
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                Json(serde_json::json!({ "error": format!("entity baseline worker join failed: {e}") })),
            );
        }
    };
    let mut resp_headers = HeaderMap::new();
    if used_json {
        resp_headers.insert(
            axum::http::header::HeaderName::from_static(DENIED_SOURCES_JSON_ACK_HEADER),
            axum::http::HeaderValue::from_static("1"),
        );
    }
    match serde_json::to_value(&summary) {
        Ok(val) => (StatusCode::OK, resp_headers, Json(val)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            HeaderMap::new(),
            Json(serde_json::json!({ "error": format!("serialize entity baseline: {e}") })),
        ),
    }
}

/// `GET /internal/baseline/routes?tenant=...&host=...&denied_sources=...`
/// Returns victim-side route baselines + discarded URL-ID HLL stats + SPA catch-all fingerprint,
/// skipping any `denied_sources` for zero denied-source leakage.
async fn handle_internal_baseline_routes(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(params): Query<BaselineRoutesQuery>,
) -> (StatusCode, HeaderMap, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        let (st, body) = internal_unauthorized_response();
        return (st, HeaderMap::new(), body);
    }
    let host = params.host.trim();
    if host.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            Json(serde_json::json!({ "error": "host query parameter is required" })),
        );
    }
    let tenant = params
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string();
    let host = host.to_string();
    let (denied, used_json) = match parse_denied_sources_param(
        params.denied_sources_json.as_deref(),
        params.denied_sources.as_deref(),
    ) {
        Ok(res) => res,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                HeaderMap::new(),
                Json(serde_json::json!({ "error": msg })),
            );
        }
    };
    let ledger = Arc::clone(&state.behavior_ledger);
    let summary = match tokio::task::spawn_blocking(move || {
        ledger.query_routes(&tenant, &host, &denied)
    })
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                HeaderMap::new(),
                Json(serde_json::json!({ "error": format!("host routes worker join failed: {e}") })),
            );
        }
    };
    let mut resp_headers = HeaderMap::new();
    if used_json {
        resp_headers.insert(
            axum::http::header::HeaderName::from_static(DENIED_SOURCES_JSON_ACK_HEADER),
            axum::http::HeaderValue::from_static("1"),
        );
    }
    match serde_json::to_value(&summary) {
        Ok(val) => (StatusCode::OK, resp_headers, Json(val)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            HeaderMap::new(),
            Json(serde_json::json!({ "error": format!("serialize host route baselines: {e}") })),
        ),
    }
}

/// `POST /internal/baseline/learn-only` — learning-only ingest path for 14-day trial connector
/// warm-up: parses/extracts behavioral deltas into the ledger and discards raw `OcsfRecord`s
/// (0 `.seg` storage cost, 0 historical deviations/alerts!).
async fn handle_internal_baseline_learn_only(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<BaselineLearnOnlyRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    if req.records.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "records array must not be empty" })),
        );
    }
    if req.records.len() > state.max_records_per_request {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": format!(
                    "records count {} exceeds max_records_per_request {}",
                    req.records.len(),
                    state.max_records_per_request
                )
            })),
        );
    }
    let tenant = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string();
    let default_src = req
        .source_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("learn_only")
        .to_string();
    let parser_version = req
        .parser_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now_ms = chrono::Utc::now().timestamp_millis();
    let batch_id = req
        .batch_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("learn-only-{now_ms}-{}", req.records.len()));

    let mut ocsf_records = Vec::with_capacity(req.records.len());
    for (idx, mut val) in req.records.into_iter().enumerate() {
        if !val.is_object() {
            continue;
        }
        let class_uid = val
            .get("class_uid")
            .and_then(|v| v.as_u64())
            .and_then(|u| u32::try_from(u).ok())
            .unwrap_or(0);
        if crate::storage::writer::is_prevalence_excluded_class(class_uid) {
            continue;
        }
        let ev_ts = val
            .get("time")
            .and_then(|v| v.as_i64())
            .or_else(|| val.get("event_time_ms").and_then(|v| v.as_i64()))
            .unwrap_or(now_ms);
        let src = val
            .pointer("/metadata/log_source")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| default_src.clone());
        if let Some(ref pv) = parser_version {
            if let Some(obj) = val.as_object_mut() {
                let meta = obj
                    .entry("metadata".to_string())
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(m) = meta.as_object_mut() {
                    m.entry("parser_version".to_string())
                        .or_insert_with(|| JsonValue::String(pv.clone()));
                }
            }
        }
        let wire_bytes = serde_json::to_vec(&val).map(|b| b.len()).unwrap_or(256);
        let id = crate::types::mint_uuidv8(ev_ts, class_uid, state.shard_id, (idx as u64) + 1);
        ocsf_records.push(OcsfRecord {
            id,
            event_time_ms: ev_ts,
            ingest_time_ms: now_ms,
            class_uid,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: crate::ingest::registry::deterministic_source_type_id(&src),
            source_type: src,
            payload: val,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        });
    }

    // Fold directly into behavior ledger and discard `ocsf_records` (0 `.seg` storage!).
    let ledger = Arc::clone(&state.behavior_ledger);
    let res = tokio::task::spawn_blocking(move || {
        ledger.ingest_learn_only(&tenant, &ocsf_records, &batch_id)
    })
    .await;
    match res {
        Ok(Ok(resp)) => match serde_json::to_value(&resp) {
            Ok(v) => (StatusCode::OK, Json(v)),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("serialize learn-only response: {e}") })),
            ),
        },
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("learn-only ingest failed: {e}") })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("learn-only worker join failed: {e}") })),
        ),
    }
}

/// `PUT /internal/baseline/definitions` — strictly validate, compile, atomically `ArcSwap`, and
/// persist dynamic baseline definitions & built-in relation toggles to
/// `<control_state_dir>/baseline_definitions.json`.
async fn handle_internal_baseline_put_definitions(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<crate::storage::behavior_definitions::SpoolBaselineDefinitionsPayload>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let ledger = Arc::clone(&state.behavior_ledger);
    let control_state_dir = state.control_state_dir.clone();
    let persist_lock = Arc::clone(&state.control_state_lock);
    let res = tokio::task::spawn_blocking(move || {
        let _guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let report = ledger.replace_baseline_definitions(payload)?;
        if !report.stale_ignored {
            if let Some(dir) = control_state_dir.as_deref() {
                let current = ledger.current_baseline_definitions_payload();
                if let Err(err) = persist_baseline_definitions_atomic(dir, &current) {
                    tracing::error!(
                        dir = %dir.display(),
                        revision = report.revision,
                        error = %err,
                        "Failed to persist dynamic baseline definitions atomically to control_state"
                    );
                }
            }
        }
        Ok::<
            crate::storage::behavior_definitions::BaselineDefinitionsSyncResponse,
            crate::storage::behavior_definitions::BaselineDefinitionsValidationError,
        >(report)
    })
    .await;
    match res {
        Ok(Ok(report)) => (
            StatusCode::OK,
            Json(
                serde_json::to_value(report)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() })),
            ),
        ),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": err.to_string(),
                "rejected_definitions": err.rejected,
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("baseline definitions compile worker failed: {err}")
            })),
        ),
    }
}

/// `GET /internal/baseline/definitions` — return the current compiled
/// `SpoolBaselineDefinitionsPayload` snapshot.
async fn handle_internal_baseline_get_definitions(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let payload = state.behavior_ledger.current_baseline_definitions_payload();
    match serde_json::to_value(payload) {
        Ok(v) => (StatusCode::OK, Json(v)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("serialize baseline definitions: {e}") })),
        ),
    }
}

/// Tenant-safe aggregate status payload returned by `GET /internal/baselines/status`.
///
/// **Privacy Invariant:** Exposes operational aggregates ONLY — never customer
/// entity names, tenant IDs, behavior edges, or route templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalBaselinesStatusResponse {
    pub ledger_enabled: bool,
    pub checkpoint_age_secs: Option<u64>,
    pub bhr_run_count: usize,
    pub bhd_delta_count: usize,
    pub applied_definitions_revision: Option<u64>,
    pub quota_suppressed_total: Option<u64>,
    pub capacity_evictions_total: Option<u64>,
}

fn count_files_with_extension(dir: &Path, ext: &str) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|entry| {
            let p = entry.path();
            p.is_file() && p.extension().and_then(|e| e.to_str()) == Some(ext)
        })
        .count()
}

fn file_age_secs(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    Some(
        std::time::SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default()
            .as_secs(),
    )
}

fn collect_internal_baselines_status(
    ledger: &crate::storage::behavior_ledger::BehaviorLedgerHandle,
    configured: bool,
) -> InternalBaselinesStatusResponse {
    use crate::storage::behavior_ledger::{
        BEHAVIOR_DELTAS_SUBDIR, BEHAVIOR_LEDGER_CHECKPOINT_FILE_NAME, BEHAVIOR_LEDGER_FILE_NAME,
    };

    let data_dir = ledger.data_dir();
    let disk_index = ledger.disk_index();
    let defs_snap = ledger.baseline_definitions_snapshot();

    let ledger_enabled = configured || data_dir.is_some() || disk_index.is_some();

    let mut checkpoint_age_secs = data_dir.and_then(|dir| {
        file_age_secs(&dir.join(BEHAVIOR_LEDGER_CHECKPOINT_FILE_NAME))
            .or_else(|| file_age_secs(&dir.join(BEHAVIOR_LEDGER_FILE_NAME)))
    });
    if checkpoint_age_secs.is_none() {
        if let Some(ref idx) = disk_index {
            let built_ms = idx.header().built_at_ms;
            if built_ms > 0 {
                let now_ms = chrono::Utc::now().timestamp_millis();
                checkpoint_age_secs = Some(u64::try_from((now_ms - built_ms).max(0)).unwrap_or(0) / 1000);
            }
        }
    }

    let bhr_run_count = data_dir
        .map(|dir| count_files_with_extension(&dir.join("behavior_spill"), "bhr"))
        .unwrap_or(0);
    let bhd_delta_count = data_dir
        .map(|dir| count_files_with_extension(&dir.join(BEHAVIOR_DELTAS_SUBDIR), "bhd"))
        .unwrap_or(0);

    let applied_definitions_revision = if defs_snap.is_loaded() || defs_snap.revision() > 0 {
        Some(defs_snap.revision())
    } else {
        None
    };

    let (quota_suppressed_total, capacity_evictions_total) = ledger.health_counters();

    InternalBaselinesStatusResponse {
        ledger_enabled,
        checkpoint_age_secs,
        bhr_run_count,
        bhd_delta_count,
        applied_definitions_revision,
        quota_suppressed_total: Some(quota_suppressed_total),
        capacity_evictions_total: Some(capacity_evictions_total),
    }
}

/// `GET /internal/baselines/status` — internal-auth-guarded tenant-safe aggregate
/// metrics for SIEM Health continuous-baseline monitoring (Opus P0-7).
async fn handle_internal_baselines_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let ledger = Arc::clone(&state.behavior_ledger);
    let configured = state.behavior_ledger_configured;
    let status = match tokio::task::spawn_blocking(move || {
        collect_internal_baselines_status(&ledger, configured)
    })
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("baselines status worker join failed: {e}") })),
            );
        }
    };
    match serde_json::to_value(&status) {
        Ok(v) => (StatusCode::OK, Json(v)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("serialize baselines status: {e}") })),
        ),
    }
}

/// `GET /internal/enrichment/lookup/{ip}` — O(1) live in-memory MMDB + IOC lookup from
/// `IngestEnricher` without touching disk (D30-7).
async fn handle_internal_enrichment_lookup_ip(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(ip): AxumPath<String>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let trimmed = ip.trim();
    if trimmed.parse::<std::net::IpAddr>().is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Invalid IP address: {trimmed}") })),
        );
    }
    let Some(enricher) = state.enricher.as_ref() else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "ip": trimmed,
                "found": false,
                "ioc_matches": []
            })),
        );
    };
    let geo = enricher.lookup_ip(trimmed);
    let ioc_matches = enricher.lookup_ioc(trimmed);
    let found = geo.is_some() || !ioc_matches.is_empty();
    let (country, country_code, continent, continent_code, asn, as_name, as_domain) = match geo {
        Some(rec) => {
            let cc = (!rec.country.is_empty()).then_some(rec.country.clone());
            let country = cc.clone();
            let cont = (!rec.continent.is_empty()).then_some(rec.continent.clone());
            let cont_code = cont
                .as_deref()
                .and_then(continent_code_for_name)
                .map(str::to_string);
            let asn = (rec.asn > 0).then(|| format!("AS{}", rec.asn));
            let as_name = (!rec.as_name.is_empty()).then_some(rec.as_name);
            let as_domain = (!rec.as_domain.is_empty()).then_some(rec.as_domain);
            (country, cc, cont, cont_code, asn, as_name, as_domain)
        }
        None => (None, None, None, None, None, None, None),
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ip": trimmed,
            "found": found,
            "country": country,
            "country_code": country_code,
            "continent": continent,
            "continent_code": continent_code,
            "asn": asn,
            "as_name": as_name,
            "as_domain": as_domain,
            "ioc_matches": ioc_matches,
        })),
    )
}

#[derive(Debug, Deserialize)]
struct InternalEnrichmentLookupRequest {
    #[serde(default)]
    indicator: Option<String>,
    #[serde(default, alias = "values")]
    indicators: Vec<String>,
    #[serde(default)]
    artifact_type: Option<String>,
}

const MAX_INTERNAL_ENRICHMENT_LOOKUP_BATCH: usize = 500;

/// `POST /internal/enrichment/lookup` — O(1)/O(N) batch live IOC + IP lookup from
/// `IngestEnricher` (accepts either `{ "indicator": "..." }` or `{ "indicators": [...] }`) (D30-7).
async fn handle_internal_enrichment_lookup_batch(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<InternalEnrichmentLookupRequest>,
) -> (StatusCode, Json<JsonValue>) {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response();
    }
    let _ = &req.artifact_type;
    let mut values: Vec<String> = Vec::new();
    if let Some(ind) = req.indicator.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        values.push(ind);
    }
    for v in req.indicators {
        let trimmed = v.trim();
        if !trimmed.is_empty() && !values.iter().any(|existing| existing == trimmed) {
            values.push(trimmed.to_string());
        }
    }
    if values.len() > MAX_INTERNAL_ENRICHMENT_LOOKUP_BATCH {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!(
                    "too many indicators ({}); max is {MAX_INTERNAL_ENRICHMENT_LOOKUP_BATCH}",
                    values.len()
                )
            })),
        );
    }
    let Some(enricher) = state.enricher.as_ref() else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "found": false,
                "matches": [],
                "ip_results": {}
            })),
        );
    };

    let matches = enricher.lookup_iocs(&values);
    let mut ip_results = serde_json::Map::new();
    for val in &values {
        if val.parse::<std::net::IpAddr>().is_ok() {
            if let Some(rec) = enricher.lookup_ip(val) {
                let cc = (!rec.country.is_empty()).then_some(rec.country.clone());
                let cont = (!rec.continent.is_empty()).then_some(rec.continent.clone());
                let cont_code = cont.as_deref().and_then(continent_code_for_name);
                ip_results.insert(
                    val.clone(),
                    serde_json::json!({
                        "country": cc,
                        "country_code": cc,
                        "continent": cont,
                        "continent_code": cont_code,
                        "asn": (rec.asn > 0).then(|| format!("AS{}", rec.asn)),
                        "as_name": (!rec.as_name.is_empty()).then_some(rec.as_name),
                        "as_domain": (!rec.as_domain.is_empty()).then_some(rec.as_domain),
                    }),
                );
            }
        }
    }
    let found = !matches.is_empty() || !ip_results.is_empty();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "found": found,
            "matches": matches,
            "ip_results": ip_results,
        })),
    )
}

/// Non-blocking in-flight Tier-0 rule evaluation invoked on every ingested OCSF record batch.
///
/// Records stamped with `unmapped._nano_replay == true` are skipped to prevent historical
/// migration/backfill alert storms (`NEW-P1-4`), and noisy `(tenant, rule)` pairs are
/// soft-throttled via `tier0_breaker` without impacting sibling rules or tenants (`NAN-6091`).
#[inline]
fn evaluate_tier0_on_batch(
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_id: &str,
    records: &mut [OcsfRecord],
) {
    if records.is_empty() || tier0_engine.rule_count() == 0 || !has_non_replay_record(records) {
        return;
    }
    let allowed = tier0_engine.evaluate_batch_with_breaker(tenant_id, records, tier0_breaker);
    if !allowed.is_empty() {
        let _ = tier0_ring.push_matches(tenant_id, records, &allowed);
    }
}

#[inline]
fn has_non_replay_record(records: &[OcsfRecord]) -> bool {
    records.iter().any(|rec| !is_nano_replay_record(rec))
}

/// `POST /ingest` (`log-blaster --vector`) and `POST /` (`log-blaster --tenzir`).
/// Maximum decompressed HTTP ingest body size for `Content-Encoding: gzip|zstd`
/// (64 MiB zip-bomb protection across `/ingest`, `/services/collector/event`, and
/// `/services/collector/raw`).
const MAX_HTTP_DECOMPRESSED_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Extract and validate all `Content-Encoding` header occurrences for HTTP ingest endpoints
/// (`HttpContentEncoding::Identity` = uncompressed; rejects multi-encoding chains with `415`).
fn parse_http_content_encoding(
    headers: &HeaderMap,
) -> Result<HttpContentEncoding, (StatusCode, Json<IngestResponse>)> {
    parse_http_content_encoding_strict(headers).map_err(|err| match err {
        ContentEncodingError::InvalidHeader => (
            StatusCode::BAD_REQUEST,
            Json(IngestResponse::standard(
                "Invalid Content-Encoding header",
                6,
                0,
                0,
                0,
                0,
            )),
        ),
        ContentEncodingError::Unsupported(other) => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(IngestResponse::standard(
                format!("Unsupported Content-Encoding: {other}"),
                6,
                0,
                0,
                0,
                0,
            )),
        ),
    })
}

/// Decompress a `gzip` (multi-member `MultiGzDecoder`) or `zstd` (`window_log_max(23)`) HTTP
/// ingest body with a hard 64 MiB zip-bomb cap AND incremental chunk charging against `guard`
/// (aborting mid-stream with `429 Too Many Requests` if expansion exceeds `max_inflight_bytes`).
fn decode_http_ingest_body(
    encoding: HttpContentEncoding,
    body: Bytes,
    guard: Option<&InflightGuard>,
) -> Result<Bytes, (StatusCode, Json<IngestResponse>)> {
    if encoding == HttpContentEncoding::Identity {
        return Ok(body);
    }
    decompress_bounded_with_guard(encoding, body.as_ref(), MAX_HTTP_DECOMPRESSED_BODY_BYTES, guard)
        .map(Bytes::from)
        .map_err(|err| match err {
            DecompressError::InvalidGzip(e) => (
                StatusCode::BAD_REQUEST,
                Json(IngestResponse::standard(
                    format!("Invalid gzip request body: {e}"),
                    6,
                    0,
                    0,
                    0,
                    0,
                )),
            ),
            DecompressError::InvalidZstd(e) => (
                StatusCode::BAD_REQUEST,
                Json(IngestResponse::standard(
                    format!("Invalid zstd request body: {e}"),
                    6,
                    0,
                    0,
                    0,
                    0,
                )),
            ),
            DecompressError::LimitExceeded(limit) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(IngestResponse::standard(
                    format!("Decompressed request body exceeds {limit} byte limit"),
                    6,
                    0,
                    0,
                    0,
                    0,
                )),
            ),
            DecompressError::InflightBudgetExceeded => backpressure_response(),
        })
}

enum BatchFinalOutcome {
    Response((StatusCode, Json<IngestResponse>)),
    TenantQuotaExceeded,
    /// Refused before anything was stored or charged in events (e.g. the bucket fan-out cap):
    /// the caller refunds the request's byte charge and sends this response (Wave 4B).
    RefusedRefundBytes((StatusCode, Json<IngestResponse>)),
}

impl BatchFinalOutcome {
    /// `decode_http_ingest_body` refused the body. A 429 means the server had no room to expand
    /// it, so the tenant gets its bytes back, as when the request is refused up front.
    fn undecodable(resp: (StatusCode, Json<IngestResponse>)) -> Self {
        if resp.0 == StatusCode::TOO_MANY_REQUESTS {
            Self::RefusedRefundBytes(resp)
        } else {
            Self::Response(resp)
        }
    }

    fn with_pipeline_dropped(mut self, dropped: usize) -> Self {
        if dropped > 0 {
            match &mut self {
                Self::Response((_, Json(resp))) | Self::RefusedRefundBytes((_, Json(resp))) => {
                    resp.pipeline_dropped_events = dropped;
                }
                Self::TenantQuotaExceeded => {}
            }
        }
        self
    }
}

async fn handle_generic_ingest(
    State(state): State<ServerState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .and_then(|axum::Extension(v)| (!v.is_otlp).then_some(v.caller))
        .or_else(|| state.authenticate_ingest(&headers))
    else {
        return ingest_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return disk_backpressure_response().into_response();
    }
    let is_replay = extract_replay_header(&headers);
    let trusted_internal = state.authorize_internal(&headers);
    if is_replay && !trusted_internal {
        return replay_forbidden_response().into_response();
    }
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return tenant_forbidden_response().into_response(),
    };
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    let batch_dedup_prefix = match extract_batch_dedup_prefix_header(&headers) {
        Ok(p) => p,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    // Round 3 #4: claim the key before writing (shared across replicas when configured).
    // Every early return below drops the ticket, which releases the claim.
    let idem_ticket = match idem_start(
        &state.idempotency_cache,
        &tenant_id,
        idempotency_key.as_deref(),
        &body,
    ) {
        Ok(t) => t,
        Err(IdemDecision::Duplicate(orig_accepted)) => return deduplicated_ingest_response(orig_accepted),
        Err(d) => return idempotency_conflict_response(matches!(d, IdemDecision::InFlight)),
    };
    let content_encoding = match parse_http_content_encoding(&headers) {
        Ok(enc) => enc,
        Err(resp) => return resp.into_response(),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return tenant_quota_exceeded_response();
    }
    // Round 3 #9 (R2 D6): refuse a batch whose newline-counted size cannot fit the tenant's
    // quota before it takes a shared permit and is parsed (uncompressed bodies only).
    if matches!(content_encoding, HttpContentEncoding::Identity)
        && looks_like_ndjson(&body)
        && !state.tenant_quota.events_could_fit(&tenant_id, bytecount_newlines(&body))
    {
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return tenant_quota_exceeded_response();
    }
    let Some(guard) = state.acquire_for_logs(&tenant_id, body.len(), &headers).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return backpressure_response().into_response();
    };
    let allow_client_dedup = ingest_auth.has_valid_ingest_token() || trusted_internal;
    let bound_source_type = ingest_auth.bound_source_type().map(str::to_owned);
    let raw_header_hint = extract_source_hint_header(&headers);
    let ingest_time_ms = now_ms();
    let registry = Arc::clone(&state.registry);
    let sink = state.sink.clone();
    let fallible_sink = state.fallible_sink.clone();
    let sink_error_events = Arc::clone(&state.sink_error_events);
    let enricher = state.enricher.clone();
    let enrichment_grant = state.enrichment_grant;
    let tier0_engine = Arc::clone(&state.tier0_engine);
    let tier0_ring = Arc::clone(&state.tier0_ring);
    let tier0_breaker = Arc::clone(&state.tier0_breaker);
    let tenant_quota = Arc::clone(&state.tenant_quota);
    let shard_id = state.shard_id;
    let max_records_per_request = state.max_records_per_request;

    let quota_tenant = tenant_id.clone();
    let res = spawn_blocking_settling(idem_ticket, settle_batch_outcome, move || {
        let guard = guard;
        let body = match decode_http_ingest_body(content_encoding, body, Some(&guard)) {
            Ok(b) => b,
            Err(resp) => return BatchFinalOutcome::undecodable(resp),
        };
        process_generic_batch(
            &registry,
            sink.as_ref(),
            fallible_sink.as_ref(),
            &sink_error_events,
            enricher.as_deref(),
            &enrichment_grant,
            &tier0_engine,
            &tier0_ring,
            &tier0_breaker,
            &tenant_quota,
            &tenant_id,
            raw_header_hint.as_deref(),
            bound_source_type.as_deref(),
            is_replay,
            trusted_internal,
            allow_client_dedup,
            batch_dedup_prefix.as_deref(),
            &body,
            ingest_time_ms,
            shard_id,
            max_records_per_request,
        )
    })
    .await;

    match res {
        Ok(BatchFinalOutcome::Response((status, json))) => {
            (status, json).into_response()
        }
        Ok(BatchFinalOutcome::TenantQuotaExceeded) => {
            // The batch was refused on events after its bytes were charged: give them back.
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            tenant_quota_exceeded_response()
        }
        Ok(BatchFinalOutcome::RefusedRefundBytes(resp)) => {
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            resp.into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(IngestResponse::standard(
                format!("Ingest worker failed: {e}"),
                8,
                0,
                0,
                0,
                0,
            )),
        )
            .into_response(),
    }
}

/// R2 #60: a generic `/ingest` line is malformed when it is not text (a NUL byte, or raw wire
/// bytes that were not valid UTF-8, which lossy decode turned into U+FFFD) or when it starts like
/// JSON (`{` or `[`) but does not parse as JSON. Valid UTF-8 bodies that legitimately carry
/// literal U+FFFD inside log text (for example GCP `compute.*.patch` audit fingerprints already
/// decoded upstream) are NOT malformed. Plain text lines (syslog, CEF, key=value) are never
/// malformed. The JSON check parses without allocating.
fn line_is_malformed_with_utf8(trimmed: &str, body_had_invalid_utf8: bool) -> bool {
    line_is_not_text(trimmed, body_had_invalid_utf8)
        || ((trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_err())
}

fn line_is_not_text(trimmed: &str, body_had_invalid_utf8: bool) -> bool {
    trimmed.contains('\0') || (body_had_invalid_utf8 && trimmed.contains('\u{FFFD}'))
}

#[cfg(test)]
fn line_is_malformed(trimmed: &str) -> bool {
    line_is_malformed_with_utf8(trimmed, true)
}

/// R2 #60: a request body that holds a NUL byte and in which at least 90% of the events are
/// malformed is binary data, not logs (random bytes split into a few clean ASCII "lines" too):
/// it is refused (400) with nothing stored instead of being quarantined. A batch with more good
/// lines than that is accepted as before, with its malformed lines counted and quarantined.
fn generic_body_is_binary_garbage(body: &[u8], events: usize, malformed: usize) -> bool {
    events > 0
        && malformed.saturating_mul(10) >= events.saturating_mul(9)
        && memchr::memchr(0, body).is_some()
}

/// Maximum recursive nesting depth for JSON batch array envelopes (`{"records": [...]}` / `{"Records": [...]}`).
const MAX_BATCH_ENVELOPE_DEPTH: u8 = 2;

/// Mythos f002: per-request budget on envelope `unmapped` bytes CLONED into fanned-out records
/// (`serialized envelope unmapped bytes x records it is applied to`, summed over every envelope in
/// the request). The per-envelope 16 KiB cap alone still allowed `16 KiB x 50k records = 800 MiB`
/// of clones from one small request; past this budget the envelope `unmapped` is not fanned out
/// (counted as oversize, like an over-cap envelope `unmapped`).
const MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES: usize = 32 * 1024 * 1024;

/// Reserved internal source types that carry elevated platform trust (`detection_finding`,
/// `signals`, `findings` bypass Tier-0 loop guard; `audit` backs `/api/audit`; `synthetics` backs
/// `/api/observability/synthetics`). Untrusted callers (`!trusted_internal`) must NEVER route
/// events under these names (Carbon-05 P0-1 + Carbon-08 P1-2).
#[inline]
fn is_privileged_internal_source_type(source_type: &str) -> bool {
    let trimmed = source_type.trim();
    trimmed.eq_ignore_ascii_case("detection_finding")
        || trimmed.eq_ignore_ascii_case("signals")
        || trimmed.eq_ignore_ascii_case("findings")
        || trimmed.eq_ignore_ascii_case("audit")
        || trimmed.eq_ignore_ascii_case("synthetics")
}

/// Strip privileged internal source-type hints (`detection_finding`, `signals`) when `!trusted_internal`.
#[inline]
fn sanitize_untrusted_source_hint(hint: Option<String>, trusted_internal: bool) -> Option<String> {
    if trusted_internal {
        hint
    } else {
        hint.filter(|h| !is_privileged_internal_source_type(h))
    }
}

struct BatchAccumulator<'a> {
    registry: &'a ParserRegistry,
    parse_batch: ParseBatchContext<'a>,
    header_hint: Option<&'a str>,
    bound_source_type: Option<&'a str>,
    /// NAN-4907 forensic preservation: sender-declared `X-Source-Type` / `?sourcetype=` that
    /// differed from `bound_source_type`, stamped as `unmapped.claimed_source_type`.
    request_claimed_source_type: Option<&'a str>,
    ingest_time_ms: i64,
    shard_id: u16,
    /// C1: Direct OCSF JSON fast path is ONLY enabled when `trusted_internal == true`
    /// (`X-Nano-Internal-Token`), blocking untrusted shippers from spoofing arbitrary `class_uid`
    /// (including `class_uid = 2004` Detection Findings) or `metadata.log_source`.
    allow_direct_ocsf: bool,
    /// C4: Maximum number of records accepted in a single HTTP ingest request.
    max_records_per_request: usize,
    record_limit_exceeded: bool,
    max_event_bytes: usize,
    records: Vec<OcsfRecord>,
    /// Optional validated per-record client `idempotency_key` kept in lockstep with `records` (D3).
    record_idempotency_keys: Vec<Option<String>>,
    unknown_count: usize,
    malformed_count: usize,
    /// True when the raw HTTP body failed strict UTF-8 decoding (`Cow::Owned` from
    /// `String::from_utf8_lossy`), so U+FFFD in a line reflects corrupt wire bytes rather than a
    /// legitimate Unicode replacement character inside valid UTF-8 log content.
    body_had_invalid_utf8: bool,
    oversize_rejected: usize,
    pipeline_dropped: usize,
    /// Running total charged against [`MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES`] (Mythos f002).
    envelope_fanout_bytes: usize,
}

impl<'a> BatchAccumulator<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        registry: &'a ParserRegistry,
        tenant_id: &'a str,
        header_hint: Option<&'a str>,
        bound_source_type: Option<&'a str>,
        ingest_time_ms: i64,
        shard_id: u16,
        allow_direct_ocsf: bool,
        max_records_per_request: usize,
    ) -> Self {
        let parse_batch = registry.start_parse_batch(tenant_id);
        let max_event_bytes = parse_batch.policy().max_event_bytes;
        let effective_header = bound_source_type
            .filter(|s| allow_direct_ocsf || !is_privileged_internal_source_type(s))
            .or_else(|| {
                header_hint.filter(|s| allow_direct_ocsf || !is_privileged_internal_source_type(s))
            });
        let request_claimed_source_type =
            normalized_claimed_source_type(bound_source_type, header_hint);
        Self {
            registry,
            parse_batch,
            header_hint: effective_header,
            bound_source_type,
            request_claimed_source_type,
            ingest_time_ms,
            shard_id,
            allow_direct_ocsf,
            max_records_per_request: max_records_per_request.max(1),
            record_limit_exceeded: false,
            max_event_bytes,
            records: Vec::new(),
            record_idempotency_keys: Vec::new(),
            unknown_count: 0,
            malformed_count: 0,
            body_had_invalid_utf8: false,
            oversize_rejected: 0,
            pipeline_dropped: 0,
            envelope_fanout_bytes: 0,
        }
    }

    /// Mythos f002: apply envelope `unmapped` / `original_event_uid` to the records the envelope
    /// produced (`self.records[start_idx..]`), charging `unmapped_bytes x fanout` against the
    /// per-request [`MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES`] budget. Over budget, the envelope
    /// `unmapped` is not cloned (O(N x M) amplification refused) and the drop is counted.
    fn apply_envelope_metadata_bounded(
        &mut self,
        start_idx: usize,
        env_unmapped: Option<&(serde_json::Map<String, JsonValue>, usize)>,
        env_orig_uid: Option<&str>,
    ) {
        let start_idx = start_idx.min(self.records.len());
        let fanout = self.records.len() - start_idx;
        let mut unmapped = env_unmapped.filter(|(map, _)| !map.is_empty());
        if let Some((_, est_bytes)) = unmapped {
            let next = self
                .envelope_fanout_bytes
                .saturating_add(est_bytes.saturating_mul(fanout));
            if next > MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES {
                self.registry.record_oversize_rejected();
                self.oversize_rejected += 1;
                unmapped = None;
            } else {
                self.envelope_fanout_bytes = next;
            }
        }
        apply_envelope_metadata(
            &mut self.records[start_idx..],
            unmapped.map(|(map, _)| map),
            env_orig_uid,
        );
    }

    #[inline]
    fn reserve_bounded(&mut self, additional: usize) {
        let remaining = self
            .max_records_per_request
            .saturating_sub(self.records.len());
        let to_reserve = additional.min(remaining);
        self.records.reserve(to_reserve);
        self.record_idempotency_keys.reserve(to_reserve);
    }

    #[inline]
    fn check_record_budget(&mut self) -> bool {
        if self.record_limit_exceeded {
            return false;
        }
        if self.records.len() >= self.max_records_per_request {
            self.record_limit_exceeded = true;
            return false;
        }
        true
    }

    #[inline]
    fn push_parsed_with_key(
        &mut self,
        res: Result<Option<OcsfRecord>, OversizeEventError>,
        idempotency_key: Option<String>,
    ) {
        match res {
            Ok(Some(mut rec)) => {
                if let Some(claimed) = self.request_claimed_source_type {
                    stamp_claimed_source_type(std::slice::from_mut(&mut rec), claimed, false);
                }
                if is_quarantined_record(&rec) {
                    self.unknown_count += 1;
                }
                self.records.push(rec);
                self.record_idempotency_keys.push(idempotency_key);
            }
            Ok(None) => {
                // Intentionally dropped by a pipeline `filter` or `sample` step:
                // skip indexing without incrementing unknown/malformed/oversize counters.
                self.pipeline_dropped += 1;
            }
            Err(_) => {
                self.oversize_rejected += 1;
            }
        }
    }

    fn apply_claimed_source_type_range(&mut self, start_idx: usize, declared: Option<&str>) {
        if let Some(claimed) = normalized_claimed_source_type(self.bound_source_type, declared) {
            let start_idx = start_idx.min(self.records.len());
            stamp_claimed_source_type(&mut self.records[start_idx..], claimed, true);
        }
    }

    /// Central HTTP parse gateway used by ALL 11 HTTP ingest parse sites (C1 & C4).
    #[inline]
    fn parse_and_push(&mut self, hint: Option<&str>, raw: &str, env_ts_ms: Option<i64>) {
        self.parse_and_push_with_key(hint, raw, env_ts_ms, None);
    }

    #[inline]
    fn parse_and_push_with_key(
        &mut self,
        hint: Option<&str>,
        raw: &str,
        env_ts_ms: Option<i64>,
        explicit_idem_key: Option<String>,
    ) {
        if !self.check_record_budget() {
            return;
        }
        let safe_hint = if self.allow_direct_ocsf {
            hint
        } else {
            hint.filter(|h| !is_privileged_internal_source_type(h))
        };
        let res = if self.allow_direct_ocsf {
            self.parse_batch.try_parse_raw_with_envelope_time_outcome(
                safe_hint,
                raw,
                env_ts_ms,
                self.ingest_time_ms,
                self.shard_id,
            )
        } else {
            self.parse_batch.try_parse_raw_untrusted_outcome(
                safe_hint,
                raw,
                env_ts_ms,
                self.ingest_time_ms,
                self.shard_id,
            )
        };
        self.push_parsed_with_key(res, explicit_idem_key);
    }

    #[inline]
    fn flush_telemetry(&mut self) {
        self.parse_batch.flush();
    }

    fn apply_record_idem_key_range(&mut self, start_idx: usize, key: Option<&str>) {
        let Some(base) = key else {
            return;
        };
        let count = self.record_idempotency_keys.len().saturating_sub(start_idx);
        for (offset, slot) in self.record_idempotency_keys[start_idx..]
            .iter_mut()
            .enumerate()
        {
            if slot.is_none() {
                if count <= 1 {
                    *slot = Some(base.to_string());
                } else {
                    *slot = Some(format!("{base}:{offset}"));
                }
            }
        }
    }

    fn ingest_raw_str(
        &mut self,
        raw: &str,
        hint: Option<&str>,
        env_ts_ms: Option<i64>,
        depth: u8,
    ) {
        if self.record_limit_exceeded {
            return;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        // Pre-VRL 1 -> N batch splitter for Azure `{"records": [...]}` and AWS `{"Records": [...]}`.
        if depth < MAX_BATCH_ENVELOPE_DEPTH
            && trimmed.starts_with('{')
            && (trimmed.contains("\"records\"") || trimmed.contains("\"Records\""))
        {
            if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                if let Some(items) = split_json_batch_envelope(&obj) {
                    self.reserve_bounded(items.len());
                    for item in items {
                        if self.record_limit_exceeded {
                            break;
                        }
                        self.ingest_json_item_with_hint(item, hint, env_ts_ms, depth + 1);
                    }
                    return;
                }
            }
        }

        if self.max_event_bytes > 0 && raw.len() > self.max_event_bytes {
            self.registry.record_oversize_rejected();
            self.oversize_rejected += 1;
            return;
        }

        // Parse site 1/11
        self.parse_and_push(hint, raw, env_ts_ms);
    }

    fn ingest_line(&mut self, line: &str) {
        if self.record_limit_exceeded {
            return;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        // R2 #60: the line is still kept (quarantined as an unknown event, zero drop), but a
        // line that is not text or claims to be JSON and is not is counted as malformed.
        // The line is parsed at most once here (NAN-6178), and only when a zero-alloc top-level
        // JSON scan confirms a plausible batch envelope, transport envelope, or idempotency key
        // (`NAN-6235`): a batch envelope may be longer than one event is allowed to be, other
        // lines may not.
        let flags = inspect_json_line_envelope_flags(trimmed);
        let oversize = self.max_event_bytes > 0 && line.len() > self.max_event_bytes;
        let parsed = if flags.needs_dom_parse(oversize) {
            match serde_json::from_str::<JsonValue>(trimmed) {
                Ok(JsonValue::Object(obj)) => Some(obj),
                _ => None,
            }
        } else {
            None
        };
        let malformed = if parsed.is_some() {
            line_is_not_text(trimmed, self.body_had_invalid_utf8)
        } else {
            line_is_malformed_with_utf8(trimmed, self.body_had_invalid_utf8)
        };
        if malformed {
            self.malformed_count += 1;
        }
        // 1. Check JSON batch array envelopes (`{"records": [...]}` / `{"Records": [...]}`)
        //    BEFORE enforcing single-event `max_event_bytes` so multi-event batches expand 1 -> N.
        if let Some(items) = parsed
            .as_ref()
            .filter(|_| flags.may_be_batch)
            .and_then(split_json_batch_envelope)
        {
            self.reserve_bounded(items.len());
            for item in items {
                if self.record_limit_exceeded {
                    break;
                }
                self.ingest_json_item(item, 1);
            }
            return;
        }

        if oversize {
            self.registry.record_oversize_rejected();
            self.oversize_rejected += 1;
            return;
        }

        // 2. Inspect for `{message, timestamp, source_type}` transport envelope.
        if let Some(obj) =
            parsed.filter(|_| flags.may_be_transport_envelope || flags.may_have_idempotency_key)
        {
            if flags.may_be_transport_envelope && is_transport_envelope(&obj) {
                self.ingest_envelope_object(obj, self.header_hint, 0);
                return;
            }
            let rec_key = extract_obj_idempotency_key(&obj);
            self.parse_and_push_with_key(self.header_hint, line, None, rec_key);
            return;
        }

        // Parse site 2/11
        self.parse_and_push(self.header_hint, line, None);
    }

    fn ingest_json_item(&mut self, item: JsonValue, depth: u8) {
        self.ingest_json_item_with_hint(item, self.header_hint, None, depth);
    }

    fn ingest_json_item_with_hint(
        &mut self,
        item: JsonValue,
        hint: Option<&str>,
        env_ts_ms: Option<i64>,
        depth: u8,
    ) {
        if self.record_limit_exceeded {
            return;
        }
        match item {
            JsonValue::String(raw) => {
                self.ingest_raw_str(&raw, hint, env_ts_ms, depth);
            }
            JsonValue::Object(obj) => {
                if depth < MAX_BATCH_ENVELOPE_DEPTH {
                    if let Some(items) = split_json_batch_envelope(&obj) {
                        self.reserve_bounded(items.len());
                        for sub in items {
                            if self.record_limit_exceeded {
                                break;
                            }
                            self.ingest_json_item_with_hint(sub, hint, env_ts_ms, depth + 1);
                        }
                        return;
                    }
                }
                if is_transport_envelope(&obj) {
                    self.ingest_envelope_object(obj, hint, depth);
                    return;
                }
                if !self.check_record_budget() {
                    return;
                }
                if check_envelope_oversize(self.registry, &obj).is_err() {
                    self.oversize_rejected += 1;
                    return;
                }
                let rec_key = extract_obj_idempotency_key(&obj);
                let raw = serde_json::to_string(&JsonValue::Object(obj)).unwrap_or_default();
                // Parse site 3/11
                self.parse_and_push_with_key(hint, &raw, env_ts_ms, rec_key);
            }
            other => {
                if !self.check_record_budget() {
                    return;
                }
                let raw = serde_json::to_string(&other).unwrap_or_default();
                if self.max_event_bytes > 0 && raw.len() > self.max_event_bytes {
                    self.registry.record_oversize_rejected();
                    self.oversize_rejected += 1;
                    return;
                }
                // Parse site 4/11
                self.parse_and_push(hint, &raw, env_ts_ms);
            }
        }
    }

    fn ingest_envelope_object(
        &mut self,
        mut obj: serde_json::Map<String, JsonValue>,
        fallback_hint: Option<&str>,
        depth: u8,
    ) {
        if self.record_limit_exceeded {
            return;
        }
        let declared_source = obj
            .get("source_type")
            .or_else(|| obj.get("sourcetype"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let hint = self
            .bound_source_type
            .filter(|s| self.allow_direct_ocsf || !is_privileged_internal_source_type(s))
            .map(str::to_owned)
            .or_else(|| {
                declared_source
                    .as_deref()
                    .filter(|s| self.allow_direct_ocsf || !is_privileged_internal_source_type(s))
                    .map(str::to_owned)
            })
            .or_else(|| fallback_hint.map(str::to_owned));
        let env_ts_ms = obj
            .get("timestamp")
            .or_else(|| obj.get("time"))
            .and_then(parse_envelope_timestamp_ms);
        let env_idem_key = obj
            .remove("idempotency_key")
            .and_then(|v| v.as_str().and_then(|s| validate_printable_ascii_token(s, MAX_IDEMPOTENCY_KEY_BYTES)))
            .or_else(|| extract_obj_idempotency_key(&obj));
        // Carbon-05 P0-3: bound envelope `unmapped` and `original_event_uid` BEFORE batch
        // fan-out so a single multi-MB `unmapped` object cannot amplify quadratically across 50k
        // expanded batch records.
        const MAX_ENVELOPE_UNMAPPED_BYTES: usize = 16 * 1024;
        const MAX_ENVELOPE_ORIG_UID_BYTES: usize = 256;
        let env_unmapped = obj
            .remove("unmapped")
            .and_then(|v| match v {
                JsonValue::Object(map) => {
                    let est_bytes = serde_json::to_vec(&map).map(|b| b.len()).unwrap_or(usize::MAX);
                    if est_bytes <= MAX_ENVELOPE_UNMAPPED_BYTES {
                        Some((map, est_bytes))
                    } else {
                        self.registry.record_oversize_rejected();
                        self.oversize_rejected += 1;
                        None
                    }
                }
                _ => None,
            });
        let env_orig_uid = obj.remove("original_event_uid").and_then(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= MAX_ENVELOPE_ORIG_UID_BYTES)
                .map(str::to_owned)
        });
        let start_idx = self.records.len();

        match obj.remove("message") {
            Some(JsonValue::Object(inner_obj)) if depth < MAX_BATCH_ENVELOPE_DEPTH => {
                if let Some(items) = split_json_batch_envelope(&inner_obj) {
                    self.reserve_bounded(items.len());
                    for sub in items {
                        if self.record_limit_exceeded {
                            break;
                        }
                        self.ingest_json_item_with_hint(
                            sub,
                            hint.as_deref(),
                            env_ts_ms,
                            depth + 1,
                        );
                    }
                    self.apply_envelope_metadata_bounded(start_idx, env_unmapped.as_ref(), env_orig_uid.as_deref());
                    self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
                    self.apply_record_idem_key_range(start_idx, env_idem_key.as_deref());
                    return;
                }
                if !self.check_record_budget() {
                    return;
                }
                let inner_idem = extract_obj_idempotency_key(&inner_obj);
                obj.insert("message".to_string(), JsonValue::Object(inner_obj));
                if check_envelope_oversize(self.registry, &obj).is_err() {
                    self.oversize_rejected += 1;
                    return;
                }
                let raw = obj
                    .remove("message")
                    .map(|v| serde_json::to_string(&v).unwrap_or_default())
                    .unwrap_or_default();
                // Parse site 5/11
                self.parse_and_push_with_key(hint.as_deref(), &raw, env_ts_ms, inner_idem.or_else(|| env_idem_key.clone()));
            }
            Some(JsonValue::String(s)) => {
                // Check for nested batch envelope inside `message` string before rejecting envelope oversize.
                let trimmed = s.trim();
                if depth < MAX_BATCH_ENVELOPE_DEPTH
                    && trimmed.starts_with('{')
                    && (trimmed.contains("\"records\"") || trimmed.contains("\"Records\""))
                {
                    if let Ok(JsonValue::Object(inner_obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                        if let Some(items) = split_json_batch_envelope(&inner_obj) {
                            self.reserve_bounded(items.len());
                            for sub in items {
                                if self.record_limit_exceeded {
                                    break;
                                }
                                self.ingest_json_item_with_hint(
                                    sub,
                                    hint.as_deref(),
                                    env_ts_ms,
                                    depth + 1,
                                );
                            }
                            self.apply_envelope_metadata_bounded(start_idx, env_unmapped.as_ref(), env_orig_uid.as_deref());
                            self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
                            self.apply_record_idem_key_range(start_idx, env_idem_key.as_deref());
                            return;
                        }
                    }
                }
                if !self.check_record_budget() {
                    return;
                }
                obj.insert("message".to_string(), JsonValue::String(s));
                if check_envelope_oversize(self.registry, &obj).is_err() {
                    self.oversize_rejected += 1;
                    return;
                }
                let raw = match obj.remove("message") {
                    Some(JsonValue::String(s)) => s,
                    _ => String::new(),
                };
                // Parse site 6/11
                self.parse_and_push_with_key(hint.as_deref(), &raw, env_ts_ms, env_idem_key.clone());
            }
            Some(other) => {
                if !self.check_record_budget() {
                    return;
                }
                obj.insert("message".to_string(), other);
                if check_envelope_oversize(self.registry, &obj).is_err() {
                    self.oversize_rejected += 1;
                    return;
                }
                let raw = obj
                    .remove("message")
                    .map(|v| serde_json::to_string(&v).unwrap_or_default())
                    .unwrap_or_default();
                // Parse site 7/11
                self.parse_and_push_with_key(hint.as_deref(), &raw, env_ts_ms, env_idem_key.clone());
            }
            None => {
                if !self.check_record_budget() {
                    return;
                }
                if check_envelope_oversize(self.registry, &obj).is_err() {
                    self.oversize_rejected += 1;
                    return;
                }
                // Parse site 8/11
                self.parse_and_push_with_key(hint.as_deref(), "", env_ts_ms, env_idem_key.clone());
            }
        }
        self.apply_envelope_metadata_bounded(
            start_idx,
            env_unmapped.as_ref(),
            env_orig_uid.as_deref(),
        );
        self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
        self.apply_record_idem_key_range(start_idx, env_idem_key.as_deref());
    }

    fn ingest_hec_value(&mut self, val: JsonValue) {
        if self.record_limit_exceeded {
            return;
        }
        let JsonValue::Object(mut obj) = val else {
            let raw = match val {
                JsonValue::String(s) => s,
                other => serde_json::to_string(&other).unwrap_or_default(),
            };
            self.ingest_raw_str(&raw, self.header_hint, None, 0);
            return;
        };

        if !obj.contains_key("event") {
            if let Some(items) = split_json_batch_envelope(&obj) {
                self.reserve_bounded(items.len());
                for item in items {
                    if self.record_limit_exceeded {
                        break;
                    }
                    self.ingest_json_item(item, 1);
                }
                return;
            }
            if !self.check_record_budget() {
                return;
            }
            if check_envelope_oversize(self.registry, &obj).is_err() {
                self.oversize_rejected += 1;
                return;
            }
            let declared_source = obj
                .get("sourcetype")
                .or_else(|| obj.get("source_type"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let start_idx = self.records.len();
            let rec_key = extract_obj_idempotency_key(&obj);
            let raw = serde_json::to_string(&JsonValue::Object(obj)).unwrap_or_default();
            // Parse site 9/11
            self.parse_and_push_with_key(self.header_hint, &raw, None, rec_key);
            self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
            return;
        }

        let declared_source = obj
            .get("sourcetype")
            .or_else(|| obj.get("source_type"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let hint = self
            .bound_source_type
            .filter(|s| self.allow_direct_ocsf || !is_privileged_internal_source_type(s))
            .map(str::to_owned)
            .or_else(|| {
                declared_source
                    .as_deref()
                    .filter(|s| self.allow_direct_ocsf || !is_privileged_internal_source_type(s))
                    .map(str::to_owned)
            })
            .or_else(|| self.header_hint.map(str::to_owned));

        let event_ts_ms = obj.get("time").and_then(parse_hec_time_ms);
        let hec_idem_key = extract_obj_idempotency_key(&obj).or_else(|| {
            obj.get("event")
                .and_then(JsonValue::as_object)
                .and_then(extract_obj_idempotency_key)
        });
        let start_idx = self.records.len();

        // Expand `{"event": {"records": [...]}}` / `{"event": {"Records": [...]}}` before single-event size cap.
        if let Some(JsonValue::Object(ev_obj)) = obj.get("event") {
            if let Some(items) = split_json_batch_envelope(ev_obj) {
                self.reserve_bounded(items.len());
                for item in items {
                    if self.record_limit_exceeded {
                        break;
                    }
                    self.ingest_json_item_with_hint(item, hint.as_deref(), event_ts_ms, 1);
                }
                self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
                self.apply_record_idem_key_range(start_idx, hec_idem_key.as_deref());
                return;
            }
        } else if let Some(JsonValue::String(ev_str)) = obj.get("event") {
            let trimmed = ev_str.trim();
            if trimmed.starts_with('{')
                && (trimmed.contains("\"records\"") || trimmed.contains("\"Records\""))
            {
                if let Ok(JsonValue::Object(ev_obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                    if let Some(items) = split_json_batch_envelope(&ev_obj) {
                        self.reserve_bounded(items.len());
                        for item in items {
                            if self.record_limit_exceeded {
                                break;
                            }
                            self.ingest_json_item_with_hint(
                                item,
                                hint.as_deref(),
                                event_ts_ms,
                                1,
                            );
                        }
                        self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
                        self.apply_record_idem_key_range(start_idx, hec_idem_key.as_deref());
                        return;
                    }
                }
            }
        }

        if !self.check_record_budget() {
            return;
        }
        if check_envelope_oversize(self.registry, &obj).is_err() {
            self.oversize_rejected += 1;
            return;
        }

        let raw = match obj.remove("event") {
            Some(JsonValue::String(s)) => s,
            Some(other) => serde_json::to_string(&other).unwrap_or_default(),
            None => String::new(),
        };

        // Parse site 10/11
        self.parse_and_push_with_key(hint.as_deref(), &raw, event_ts_ms, hec_idem_key);
        self.apply_claimed_source_type_range(start_idx, declared_source.as_deref());
    }
}

#[allow(clippy::too_many_arguments)]
fn process_generic_batch(
    registry: &ParserRegistry,
    sink: Option<&IngestSink>,
    fallible_sink: Option<&FallibleIngestSink>,
    sink_error_events: &AtomicU64,
    enricher: Option<&IngestEnricher>,
    enrichment_grant: &EnrichmentGrant,
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_quota: &TenantQuotaLimiter,
    tenant_id: &str,
    header_hint: Option<&str>,
    bound_source_type: Option<&str>,
    is_replay: bool,
    trusted_internal: bool,
    allow_client_dedup: bool,
    batch_dedup_prefix: Option<&str>,
    body: &Bytes,
    ingest_time_ms: i64,
    shard_id: u16,
    max_records_per_request: usize,
) -> BatchFinalOutcome {
    let text = String::from_utf8_lossy(body);
    let body_had_invalid_utf8 = matches!(text, std::borrow::Cow::Owned(_));
    let trimmed = text.trim();

    if trimmed.is_empty() {
        return BatchFinalOutcome::Response((
            StatusCode::OK,
            Json(IngestResponse::standard("Success", 0, 0, 0, 0, 0)),
        ));
    }

    let mut acc = BatchAccumulator::new(
        registry,
        tenant_id,
        header_hint,
        bound_source_type,
        ingest_time_ms,
        shard_id,
        trusted_internal,
        max_records_per_request,
    );
    acc.body_had_invalid_utf8 = body_had_invalid_utf8;

    // 1. JSON array body: `[ ... ]`
    if trimmed.starts_with('[') {
        if let Ok(JsonValue::Array(items)) = serde_json::from_str::<JsonValue>(trimmed) {
            if items.len() > acc.max_records_per_request {
                return BatchFinalOutcome::Response(max_records_exceeded_response(
                    acc.max_records_per_request,
                ));
            }
            acc.reserve_bounded(items.len());
            for item in items {
                if acc.record_limit_exceeded {
                    break;
                }
                acc.ingest_json_item(item, 0);
            }
            if acc.record_limit_exceeded {
                return BatchFinalOutcome::Response(max_records_exceeded_response(
                    acc.max_records_per_request,
                ));
            }
            acc.flush_telemetry();
            return finalize_batch(
                registry,
                sink,
                fallible_sink,
                sink_error_events,
                enricher,
                enrichment_grant,
                tier0_engine,
                tier0_ring,
                tier0_breaker,
                tenant_quota,
                tenant_id,
                bound_source_type,
                is_replay,
                trusted_internal,
                allow_client_dedup,
                batch_dedup_prefix,
                &acc.record_idempotency_keys,
                shard_id,
                acc.records,
                acc.unknown_count,
                0,
                acc.oversize_rejected,
            )
            .with_pipeline_dropped(acc.pipeline_dropped);
        }
    }

    // 1b. Pretty-printed single multi-line JSON object body: `{ \n ... \n }`
    //     Handles pretty-printed Azure `{"records": [...]}` & AWS CloudTrail `{"Records": [...]}`
    //     batch envelopes BEFORE enforcing single-event `max_event_bytes`.
    if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains('\n') {
        let first_line = trimmed.lines().next().unwrap_or("").trim();
        if !first_line.ends_with('}') {
            if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                if let Some(items) = split_json_batch_envelope(&obj) {
                    if items.len() > acc.max_records_per_request {
                        return BatchFinalOutcome::Response(max_records_exceeded_response(
                            acc.max_records_per_request,
                        ));
                    }
                    acc.reserve_bounded(items.len());
                    for item in items {
                        if acc.record_limit_exceeded {
                            break;
                        }
                        acc.ingest_json_item(item, 1);
                    }
                } else if acc.max_event_bytes > 0 && trimmed.len() > acc.max_event_bytes {
                    registry.record_oversize_rejected();
                    acc.oversize_rejected += 1;
                } else {
                    acc.ingest_json_item(JsonValue::Object(obj), 0);
                }
                if acc.record_limit_exceeded {
                    return BatchFinalOutcome::Response(max_records_exceeded_response(
                        acc.max_records_per_request,
                    ));
                }
                acc.flush_telemetry();
                return finalize_batch(
                    registry,
                    sink,
                    fallible_sink,
                    sink_error_events,
                    enricher,
                    enrichment_grant,
                    tier0_engine,
                    tier0_ring,
                    tier0_breaker,
                    tenant_quota,
                    tenant_id,
                    bound_source_type,
                    is_replay,
                    trusted_internal,
                    allow_client_dedup,
                    batch_dedup_prefix,
                    &acc.record_idempotency_keys,
                    shard_id,
                    acc.records,
                    acc.unknown_count,
                    0,
                    acc.oversize_rejected,
                )
                .with_pipeline_dropped(acc.pipeline_dropped);
            }
        }
    }

    // 2. NDJSON or multiline-coalesced raw text (including single-line JSON batch envelopes).
    let mut events_seen = 0usize;
    for event_text in coalesce_multiline_text_events(trimmed) {
        if acc.record_limit_exceeded {
            break;
        }
        if !event_text.trim().is_empty() {
            events_seen += 1;
        }
        acc.ingest_line(&event_text);
    }
    if acc.record_limit_exceeded {
        return BatchFinalOutcome::Response(max_records_exceeded_response(
            acc.max_records_per_request,
        ));
    }
    if generic_body_is_binary_garbage(body, events_seen, acc.malformed_count) {
        return BatchFinalOutcome::RefusedRefundBytes((
            StatusCode::BAD_REQUEST,
            Json(IngestResponse::standard(
                format!(
                    "Bad Request: the body is binary data, not log lines ({} of {events_seen} events malformed); nothing was stored",
                    acc.malformed_count
                ),
                19,
                0,
                0,
                acc.malformed_count,
                0,
            )),
        ));
    }

    acc.flush_telemetry();
    finalize_batch(
        registry,
        sink,
        fallible_sink,
        sink_error_events,
        enricher,
        enrichment_grant,
        tier0_engine,
        tier0_ring,
        tier0_breaker,
        tenant_quota,
        tenant_id,
        bound_source_type,
        is_replay,
        trusted_internal,
        allow_client_dedup,
        batch_dedup_prefix,
        &acc.record_idempotency_keys,
        shard_id,
        acc.records,
        acc.unknown_count,
        acc.malformed_count,
        acc.oversize_rejected,
    )
    .with_pipeline_dropped(acc.pipeline_dropped)
}

/// `POST /services/collector` and `POST /services/collector/event` (`log-blaster --hec` Splunk HEC).
async fn handle_hec_ingest(
    State(state): State<ServerState>,
    headers: HeaderMap,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .and_then(|axum::Extension(v)| (!v.is_otlp).then_some(v.caller))
        .or_else(|| state.authenticate_ingest(&headers))
    else {
        return ingest_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return disk_backpressure_response().into_response();
    }
    let is_replay = extract_replay_header(&headers);
    let trusted_internal = state.authorize_internal(&headers);
    if is_replay && !trusted_internal {
        return replay_forbidden_response().into_response();
    }
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return tenant_forbidden_response().into_response(),
    };
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    let batch_dedup_prefix = match extract_batch_dedup_prefix_header(&headers) {
        Ok(p) => p,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    // Round 3 #4: claim the key before writing (shared across replicas when configured).
    // Every early return below drops the ticket, which releases the claim.
    let idem_ticket = match idem_start(
        &state.idempotency_cache,
        &tenant_id,
        idempotency_key.as_deref(),
        &body,
    ) {
        Ok(t) => t,
        Err(IdemDecision::Duplicate(orig_accepted)) => return deduplicated_ingest_response(orig_accepted),
        Err(d) => return idempotency_conflict_response(matches!(d, IdemDecision::InFlight)),
    };
    let content_encoding = match parse_http_content_encoding(&headers) {
        Ok(enc) => enc,
        Err(resp) => return resp.into_response(),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return tenant_quota_exceeded_response();
    }
    let Some(guard) = state.acquire_for_logs(&tenant_id, body.len(), &headers).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return backpressure_response().into_response();
    };
    let allow_client_dedup = ingest_auth.has_valid_ingest_token() || trusted_internal;
    let bound_source_type = ingest_auth.bound_source_type().map(str::to_owned);
    let raw_header_hint = extract_source_hint_header(&headers);
    let ingest_time_ms = now_ms();
    let registry = Arc::clone(&state.registry);
    let sink = state.sink.clone();
    let fallible_sink = state.fallible_sink.clone();
    let sink_error_events = Arc::clone(&state.sink_error_events);
    let enricher = state.enricher.clone();
    let enrichment_grant = state.enrichment_grant;
    let tier0_engine = Arc::clone(&state.tier0_engine);
    let tier0_ring = Arc::clone(&state.tier0_ring);
    let tier0_breaker = Arc::clone(&state.tier0_breaker);
    let tenant_quota = Arc::clone(&state.tenant_quota);
    let shard_id = state.shard_id;
    let max_records_per_request = state.max_records_per_request;

    let quota_tenant = tenant_id.clone();
    let res = spawn_blocking_settling(idem_ticket, settle_batch_outcome, move || {
        let guard = guard;
        let body = match decode_http_ingest_body(content_encoding, body, Some(&guard)) {
            Ok(b) => b,
            Err(resp) => return BatchFinalOutcome::undecodable(resp),
        };
        process_hec_batch(
            &registry,
            sink.as_ref(),
            fallible_sink.as_ref(),
            &sink_error_events,
            enricher.as_deref(),
            &enrichment_grant,
            &tier0_engine,
            &tier0_ring,
            &tier0_breaker,
            &tenant_quota,
            &tenant_id,
            raw_header_hint.as_deref(),
            bound_source_type.as_deref(),
            is_replay,
            trusted_internal,
            allow_client_dedup,
            batch_dedup_prefix.as_deref(),
            &body,
            ingest_time_ms,
            shard_id,
            max_records_per_request,
        )
    })
    .await;

    match res {
        Ok(BatchFinalOutcome::Response((status, json))) => {
            (status, json).into_response()
        }
        Ok(BatchFinalOutcome::TenantQuotaExceeded) => {
            // The batch was refused on events after its bytes were charged: give them back.
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            tenant_quota_exceeded_response()
        }
        Ok(BatchFinalOutcome::RefusedRefundBytes(resp)) => {
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            resp.into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(IngestResponse::standard(
                format!("Ingest worker failed: {e}"),
                8,
                0,
                0,
                0,
                0,
            )),
        )
            .into_response(),
    }
}

fn is_hec_batch_envelope(val: &JsonValue) -> bool {
    let JsonValue::Object(obj) = val else {
        return false;
    };
    if !obj.contains_key("event") {
        return split_json_batch_envelope(obj).is_some();
    }
    match obj.get("event") {
        Some(JsonValue::Object(ev_obj)) => split_json_batch_envelope(ev_obj).is_some(),
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            t.starts_with('{')
                && (t.contains("\"records\"") || t.contains("\"Records\""))
                && serde_json::from_str::<JsonValue>(t)
                    .ok()
                    .and_then(|v| v.as_object().and_then(split_json_batch_envelope))
                    .is_some()
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_hec_batch(
    registry: &ParserRegistry,
    sink: Option<&IngestSink>,
    fallible_sink: Option<&FallibleIngestSink>,
    sink_error_events: &AtomicU64,
    enricher: Option<&IngestEnricher>,
    enrichment_grant: &EnrichmentGrant,
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_quota: &TenantQuotaLimiter,
    tenant_id: &str,
    header_hint: Option<&str>,
    bound_source_type: Option<&str>,
    is_replay: bool,
    trusted_internal: bool,
    allow_client_dedup: bool,
    batch_dedup_prefix: Option<&str>,
    body: &Bytes,
    ingest_time_ms: i64,
    shard_id: u16,
    max_records_per_request: usize,
) -> BatchFinalOutcome {
    let text = String::from_utf8_lossy(body);
    let body_had_invalid_utf8 = matches!(text, std::borrow::Cow::Owned(_));
    let trimmed = text.trim();

    if trimmed.is_empty() {
        return BatchFinalOutcome::Response((
            StatusCode::OK,
            Json(IngestResponse::standard("Success", 0, 0, 0, 0, 0)),
        ));
    }

    let mut acc = BatchAccumulator::new(
        registry,
        tenant_id,
        header_hint,
        bound_source_type,
        ingest_time_ms,
        shard_id,
        trusted_internal,
        max_records_per_request,
    );
    acc.body_had_invalid_utf8 = body_had_invalid_utf8;

    // 1. JSON array HEC batch
    if trimmed.starts_with('[') {
        if let Ok(JsonValue::Array(items)) = serde_json::from_str::<JsonValue>(trimmed) {
            if items.len() > acc.max_records_per_request {
                return BatchFinalOutcome::Response(max_records_exceeded_response(
                    acc.max_records_per_request,
                ));
            }
            acc.reserve_bounded(items.len());
            for item in items {
                if acc.record_limit_exceeded {
                    break;
                }
                acc.ingest_hec_value(item);
            }
            if acc.record_limit_exceeded {
                return BatchFinalOutcome::Response(max_records_exceeded_response(
                    acc.max_records_per_request,
                ));
            }
            acc.flush_telemetry();
            return finalize_batch(
                registry,
                sink,
                fallible_sink,
                sink_error_events,
                enricher,
                enrichment_grant,
                tier0_engine,
                tier0_ring,
                tier0_breaker,
                tenant_quota,
                tenant_id,
                bound_source_type,
                is_replay,
                trusted_internal,
                allow_client_dedup,
                batch_dedup_prefix,
                &acc.record_idempotency_keys,
                shard_id,
                acc.records,
                acc.unknown_count,
                0,
                acc.oversize_rejected,
            )
            .with_pipeline_dropped(acc.pipeline_dropped);
        }
    }

    // 2. Streaming NDJSON / whitespace-concatenated HEC envelopes with ZERO-DROP partial recovery!
    let mut base = 0usize;
    while base < trimmed.len() && !acc.record_limit_exceeded {
        while base < trimmed.len() && trimmed.as_bytes()[base].is_ascii_whitespace() {
            base += 1;
        }
        if base >= trimmed.len() {
            break;
        }

        let slice = &trimmed[base..];
        let mut stream = serde_json::Deserializer::from_str(slice).into_iter::<JsonValue>();
        let mut last_ok_end = 0usize;
        let mut hit_err = false;

        while let Some(res) = stream.next() {
            if acc.record_limit_exceeded {
                break;
            }
            match res {
                Ok(val) => {
                    let prev_end = last_ok_end;
                    last_ok_end = stream.byte_offset();
                    let item_wire_len = slice[prev_end..last_ok_end].trim().len();
                    if acc.max_event_bytes > 0
                        && item_wire_len > acc.max_event_bytes
                        && !is_hec_batch_envelope(&val)
                    {
                        registry.record_oversize_rejected();
                        acc.oversize_rejected += 1;
                        continue;
                    }
                    acc.ingest_hec_value(val);
                }
                Err(_) => {
                    hit_err = true;
                    break;
                }
            }
        }

        if acc.record_limit_exceeded || !hit_err {
            break;
        }

        // Recover from malformed JSON at `base + last_ok_end`: quarantine up to next newline.
        let mut bad_start = base + last_ok_end;
        while bad_start < trimmed.len() && trimmed.as_bytes()[bad_start].is_ascii_whitespace() {
            bad_start += 1;
        }
        if bad_start >= trimmed.len() {
            break;
        }
        let (bad_end, next_base) = match trimmed[bad_start..].find('\n') {
            Some(rel_nl) => (bad_start + rel_nl, bad_start + rel_nl + 1),
            None => (trimmed.len(), trimmed.len()),
        };
        let bad_chunk = trimmed[bad_start..bad_end].trim();
        if !bad_chunk.is_empty() {
            if acc.max_event_bytes > 0 && bad_chunk.len() > acc.max_event_bytes {
                registry.record_oversize_rejected();
                acc.oversize_rejected += 1;
            } else {
                acc.malformed_count += 1;
                // Parse site 11/11
                acc.parse_and_push(acc.header_hint, bad_chunk, None);
            }
        }
        debug_assert!(next_base > bad_start);
        base = next_base;
    }

    if acc.record_limit_exceeded {
        return BatchFinalOutcome::Response(max_records_exceeded_response(
            acc.max_records_per_request,
        ));
    }

    acc.flush_telemetry();
    finalize_batch(
        registry,
        sink,
        fallible_sink,
        sink_error_events,
        enricher,
        enrichment_grant,
        tier0_engine,
        tier0_ring,
        tier0_breaker,
        tenant_quota,
        tenant_id,
        bound_source_type,
        is_replay,
        trusted_internal,
        allow_client_dedup,
        batch_dedup_prefix,
        &acc.record_idempotency_keys,
        shard_id,
        acc.records,
        acc.unknown_count,
        acc.malformed_count,
        acc.oversize_rejected,
    )
    .with_pipeline_dropped(acc.pipeline_dropped)
}

/// `POST /services/collector/raw` (Splunk HEC raw endpoint with optional `?sourcetype=...`).
async fn handle_hec_raw(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    verified: Option<axum::Extension<VerifiedIngestCaller>>,
    body: Bytes,
) -> axum::response::Response {
    let Some(ingest_auth) = verified
        .and_then(|axum::Extension(v)| (!v.is_otlp).then_some(v.caller))
        .or_else(|| state.authenticate_ingest(&headers))
    else {
        return ingest_unauthorized_response().into_response();
    };
    if state.is_ingestion_paused() {
        let (_, reason) = state.pause_gate.status();
        return ingest_paused_response(reason);
    }
    if state.is_disk_backpressured() {
        return disk_backpressure_response().into_response();
    }
    let is_replay = extract_replay_header(&headers);
    let trusted_internal = state.authorize_internal(&headers);
    if is_replay && !trusted_internal {
        return replay_forbidden_response().into_response();
    }
    let tenant_id = match state.resolve_ingest_tenant(&headers, &ingest_auth, trusted_internal) {
        Ok(t) => t,
        Err(()) => return tenant_forbidden_response().into_response(),
    };
    let idempotency_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    let batch_dedup_prefix = match extract_batch_dedup_prefix_header(&headers) {
        Ok(p) => p,
        Err(msg) => return bad_idempotency_header_response(msg),
    };
    // Round 3 #4: claim the key before writing (shared across replicas when configured).
    // Every early return below drops the ticket, which releases the claim.
    let idem_ticket = match idem_start(
        &state.idempotency_cache,
        &tenant_id,
        idempotency_key.as_deref(),
        &body,
    ) {
        Ok(t) => t,
        Err(IdemDecision::Duplicate(orig_accepted)) => return deduplicated_ingest_response(orig_accepted),
        Err(d) => return idempotency_conflict_response(matches!(d, IdemDecision::InFlight)),
    };
    let content_encoding = match parse_http_content_encoding(&headers) {
        Ok(enc) => enc,
        Err(resp) => return resp.into_response(),
    };
    // R2 review P2-10: check event headroom and charge bytes in one step, so a request
    // refused here pays nothing.
    let quota_bytes = body.len();
    if !state.tenant_quota.try_admit_bytes(&tenant_id, quota_bytes) {
        return tenant_quota_exceeded_response();
    }
    let Some(guard) = state.acquire_for_logs(&tenant_id, body.len(), &headers).await else {
        // Wave 4B: a request refused for backpressure leaves no byte debt.
        state.tenant_quota.refund_bytes(&tenant_id, quota_bytes);
        return backpressure_response().into_response();
    };
    let allow_client_dedup = ingest_auth.has_valid_ingest_token() || trusted_internal;
    let bound_source_type = ingest_auth.bound_source_type().map(str::to_owned);
    let raw_hint = params
        .get("sourcetype")
        .or_else(|| params.get("source_type"))
        .cloned()
        .or_else(|| extract_source_hint_header(&headers));
    let ingest_time_ms = now_ms();
    let registry = Arc::clone(&state.registry);
    let sink = state.sink.clone();
    let fallible_sink = state.fallible_sink.clone();
    let sink_error_events = Arc::clone(&state.sink_error_events);
    let enricher = state.enricher.clone();
    let enrichment_grant = state.enrichment_grant;
    let tier0_engine = Arc::clone(&state.tier0_engine);
    let tier0_ring = Arc::clone(&state.tier0_ring);
    let tier0_breaker = Arc::clone(&state.tier0_breaker);
    let tenant_quota = Arc::clone(&state.tenant_quota);
    let shard_id = state.shard_id;
    let max_records_per_request = state.max_records_per_request;

    let quota_tenant = tenant_id.clone();
    let res = spawn_blocking_settling(idem_ticket, settle_batch_outcome, move || {
        let guard = guard;
        let body = match decode_http_ingest_body(content_encoding, body, Some(&guard)) {
            Ok(b) => b,
            Err(resp) => return BatchFinalOutcome::undecodable(resp),
        };
        // P1-6: Validate strict UTF-8 on `/services/collector/raw` instead of silently turning
        // undecoded binary (e.g. compressed bytes) into `U+FFFD` quarantine garbage with 200 OK.
        let text = match std::str::from_utf8(&body) {
            Ok(s) => s,
            Err(err) => {
                return BatchFinalOutcome::Response((
                    StatusCode::BAD_REQUEST,
                    Json(IngestResponse::standard(
                        format!("Invalid UTF-8 in raw HEC request body: {err}"),
                        6,
                        0,
                        0,
                        0,
                        0,
                    )),
                ));
            }
        };
        let trimmed = text.trim();
        let mut acc = BatchAccumulator::new(
            &registry,
            &tenant_id,
            raw_hint.as_deref(),
            bound_source_type.as_deref(),
            ingest_time_ms,
            shard_id,
            trusted_internal,
            max_records_per_request,
        );

        let mut handled_pretty_batch = false;
        if trimmed.starts_with('{')
            && trimmed.ends_with('}')
            && trimmed.contains('\n')
            && (trimmed.contains("\"records\"") || trimmed.contains("\"Records\""))
        {
            if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
                if let Some(items) = split_json_batch_envelope(&obj) {
                    if items.len() > acc.max_records_per_request {
                        return BatchFinalOutcome::Response(max_records_exceeded_response(
                            acc.max_records_per_request,
                        ));
                    }
                    acc.reserve_bounded(items.len());
                    for item in items {
                        if acc.record_limit_exceeded {
                            break;
                        }
                        acc.ingest_json_item_with_hint(item, acc.header_hint, None, 1);
                    }
                    handled_pretty_batch = true;
                }
            }
        }
        if !handled_pretty_batch {
            for event_text in coalesce_multiline_text_events(&text) {
                if acc.record_limit_exceeded {
                    break;
                }
                acc.ingest_raw_str(&event_text, acc.header_hint, None, 0);
            }
        }
        if acc.record_limit_exceeded {
            return BatchFinalOutcome::Response(max_records_exceeded_response(
                acc.max_records_per_request,
            ));
        }

        acc.flush_telemetry();
        finalize_batch(
            &registry,
            sink.as_ref(),
            fallible_sink.as_ref(),
            &sink_error_events,
            enricher.as_deref(),
            &enrichment_grant,
            &tier0_engine,
            &tier0_ring,
            &tier0_breaker,
            &tenant_quota,
            &tenant_id,
            bound_source_type.as_deref(),
            is_replay,
            trusted_internal,
            allow_client_dedup,
            batch_dedup_prefix.as_deref(),
            &acc.record_idempotency_keys,
            shard_id,
            acc.records,
            acc.unknown_count,
            0,
            acc.oversize_rejected,
        )
        .with_pipeline_dropped(acc.pipeline_dropped)
    })
    .await;

    match res {
        Ok(BatchFinalOutcome::Response((status, json))) => {
            (status, json).into_response()
        }
        Ok(BatchFinalOutcome::TenantQuotaExceeded) => {
            // The batch was refused on events after its bytes were charged: give them back.
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            tenant_quota_exceeded_response()
        }
        Ok(BatchFinalOutcome::RefusedRefundBytes(resp)) => {
            state.tenant_quota.refund_bytes(&quota_tenant, quota_bytes);
            resp.into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(IngestResponse::standard(
                format!("Ingest worker failed: {e}"),
                8,
                0,
                0,
                0,
                0,
            )),
        )
            .into_response(),
    }
}

#[inline]
fn is_quarantined_record(rec: &OcsfRecord) -> bool {
    rec.class_uid == 0
        && rec
            .payload
            .get("unmapped")
            .and_then(|u| u.get("_fingerprint"))
            .is_some()
}

fn apply_envelope_metadata(
    records: &mut [OcsfRecord],
    env_unmapped: Option<&serde_json::Map<String, JsonValue>>,
    env_orig_uid: Option<&str>,
) {
    if env_unmapped.is_none() && env_orig_uid.is_none() {
        return;
    }
    for rec in records {
        let JsonValue::Object(ref mut payload) = rec.payload else {
            continue;
        };
        if let Some(map) = env_unmapped {
            if !map.is_empty() {
                let needs_object = !matches!(payload.get("unmapped"), Some(JsonValue::Object(_)));
                if needs_object {
                    let prev = payload.remove("unmapped");
                    let mut obj = serde_json::Map::new();
                    if let Some(other) = prev {
                        if !other.is_null() {
                            obj.insert("_raw_unmapped".to_string(), other);
                        }
                    }
                    payload.insert("unmapped".to_string(), JsonValue::Object(obj));
                }
                if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
                    for (k, v) in map {
                        if k.starts_with("_nano_") {
                            unmapped.insert(k.clone(), v.clone());
                        } else {
                            unmapped.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
            }
        }
        if let Some(uid) = env_orig_uid {
            if let Some(JsonValue::Object(ref mut md)) = payload.get_mut("metadata") {
                md.entry("original_event_uid".to_string())
                    .or_insert_with(|| JsonValue::String(uid.to_string()));
            }
        }
    }
}

/// Strip client-supplied `unmapped._nano_*` keys (including `_nano_replay` and `_nano_dedup_key`)
/// on normal (non-internal-control-authenticated) ingest so untrusted/compromised shippers can NEVER
/// pre-seed dedup keys to suppress legitimate logs on compaction or bypass Tier-0 detection (`NEW-P1-4`).
fn strip_untrusted_nano_unmapped_fields(records: &mut [OcsfRecord]) {
    for rec in records {
        if let JsonValue::Object(ref mut payload) = rec.payload {
            if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
                unmapped.retain(|k, _| !k.starts_with("_nano_"));
            }
        }
    }
}

fn stamp_replay_flag(records: &mut [OcsfRecord]) {
    for rec in records {
        if let JsonValue::Object(ref mut payload) = rec.payload {
            let needs_object = !matches!(payload.get("unmapped"), Some(JsonValue::Object(_)));
            if needs_object {
                let prev = payload.remove("unmapped");
                let mut map = serde_json::Map::new();
                if let Some(other) = prev {
                    if !other.is_null() {
                        map.insert("_raw_unmapped".to_string(), other);
                    }
                }
                payload.insert("unmapped".to_string(), JsonValue::Object(map));
            }
            if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
                unmapped.insert("_nano_replay".to_string(), JsonValue::Bool(true));
            }
        }
    }
}

/// Stamp trusted `unmapped._nano_direct_ocsf = true` onto events accepted via `POST /v1/direct-ocsf`.
/// Must run strictly AFTER `strip_untrusted_nano_unmapped_fields` so untrusted shippers on standard
/// routes can never forge it and direct senders can never clear it.
fn stamp_direct_ocsf_flag(records: &mut [OcsfRecord]) {
    for rec in records {
        if let JsonValue::Object(ref mut payload) = rec.payload {
            let needs_object = !matches!(payload.get("unmapped"), Some(JsonValue::Object(_)));
            if needs_object {
                let prev = payload.remove("unmapped");
                let mut map = serde_json::Map::new();
                if let Some(other) = prev {
                    if !other.is_null() {
                        map.insert("_raw_unmapped".to_string(), other);
                    }
                }
                payload.insert("unmapped".to_string(), JsonValue::Object(map));
            }
            if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
                unmapped.insert(
                    crate::types::INTERNAL_DIRECT_OCSF_UNMAPPED_KEY.to_string(),
                    JsonValue::Bool(true),
                );
            }
        }
    }
}

/// Maximum byte length preserved for a sender-declared `claimed_source_type` when overridden by
/// a per-source dynamic ingest token (`NAN-4907`).
const MAX_CLAIMED_SOURCE_TYPE_BYTES: usize = 128;

/// Return the normalized sender-declared source type when a per-source token (`bound_source_type`)
/// overrode a distinct non-empty, non-`"unknown"` sender declaration.
fn normalized_claimed_source_type<'a>(
    bound_source_type: Option<&str>,
    declared: Option<&'a str>,
) -> Option<&'a str> {
    let bound = bound_source_type?.trim();
    if bound.is_empty() {
        return None;
    }
    let claimed = declared?.trim();
    if claimed.is_empty()
        || claimed.eq_ignore_ascii_case("unknown")
        || claimed.eq_ignore_ascii_case(bound)
    {
        return None;
    }
    if claimed.len() <= MAX_CLAIMED_SOURCE_TYPE_BYTES {
        Some(claimed)
    } else {
        let mut end = MAX_CLAIMED_SOURCE_TYPE_BYTES;
        while end > 0 && !claimed.is_char_boundary(end) {
            end -= 1;
        }
        (!claimed[..end].is_empty()).then_some(&claimed[..end])
    }
}

/// NAN-4907 forensic preservation: when a per-source dynamic ingest token overrides a distinct
/// sender-declared `sourcetype` / `source_type` / `X-Source-Type`, record the attempted value
/// under `unmapped.claimed_source_type` while keeping authoritative routing & RBAC strictly
/// pinned to `bound_source_type`.
fn stamp_claimed_source_type(records: &mut [OcsfRecord], claimed: &str, overwrite: bool) {
    for rec in records {
        let JsonValue::Object(ref mut payload) = rec.payload else {
            continue;
        };
        let needs_object = !matches!(payload.get("unmapped"), Some(JsonValue::Object(_)));
        if needs_object {
            let prev = payload.remove("unmapped");
            let mut map = serde_json::Map::new();
            if let Some(other) = prev {
                if !other.is_null() {
                    map.insert("_raw_unmapped".to_string(), other);
                }
            }
            payload.insert("unmapped".to_string(), JsonValue::Object(map));
        }
        if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
            if overwrite {
                unmapped.insert(
                    "claimed_source_type".to_string(),
                    JsonValue::String(claimed.to_string()),
                );
            } else {
                unmapped
                    .entry("claimed_source_type".to_string())
                    .or_insert_with(|| JsonValue::String(claimed.to_string()));
            }
        }
    }
}

/// Enforce `NAN-4907` token-bound source routing: every event authenticated by a per-source
/// dynamic ingest token lands under the token's bound `source_type` / `metadata.log_source`
/// regardless of any sender-declared `sourcetype`, header, or pre-formed OCSF JSON metadata.
fn pin_records_to_bound_source(
    records: &mut [OcsfRecord],
    registry: &ParserRegistry,
    bound_source: &str,
) {
    let trimmed = bound_source.trim();
    if trimmed.is_empty() {
        return;
    }
    let stid = registry.source_type_id(trimmed);
    for rec in records.iter_mut() {
        rec.source_type = trimmed.to_string();
        rec.source_type_id = stid;
        if let JsonValue::Object(ref mut obj) = rec.payload {
            if !matches!(obj.get("metadata"), Some(JsonValue::Object(_))) {
                obj.insert("metadata".to_string(), JsonValue::Object(serde_json::Map::new()));
            }
            if let Some(JsonValue::Object(ref mut md)) = obj.get_mut("metadata") {
                md.insert(
                    "log_source".to_string(),
                    JsonValue::String(trimmed.to_string()),
                );
            }
        }
    }
}

/// C1 defense-in-depth: for any non-internal-control-authenticated HTTP ingest request
/// (`!trusted_internal`), downgrade any record claiming `class_uid == 2004` (`Detection Finding`)
/// to `class_uid = 0` (`Base Event`) and strip privileged internal `source_type` /
/// `metadata.log_source` labels (`detection_finding`, `signals`).
///
/// Guarantees an external ingest-token holder can NEVER forge SIEM Detection Findings or bypass
/// Tier-0 / Tier-1 detections via the `2004` / `detection_finding` / `signals` loop guard.
fn sanitize_untrusted_privileged_records(
    records: &mut [OcsfRecord],
    registry: &ParserRegistry,
    bound_source_type: Option<&str>,
    shard_id: u16,
) {
    let safe_bound = bound_source_type
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_privileged_internal_source_type(s));
    for rec in records.iter_mut() {
        let privileged_src = is_privileged_internal_source_type(&rec.source_type)
            || rec
                .payload
                .pointer("/metadata/log_source")
                .and_then(JsonValue::as_str)
                .is_some_and(is_privileged_internal_source_type)
            || rec
                .payload
                .get("source_type")
                .and_then(JsonValue::as_str)
                .is_some_and(is_privileged_internal_source_type);
        let claimed_2004 = rec.class_uid == OCSF_CLASS_DETECTION_FINDING
            || rec
                .payload
                .get("class_uid")
                .and_then(JsonValue::as_u64)
                == Some(u64::from(OCSF_CLASS_DETECTION_FINDING));
        // Carbon-08 P0-1: preserve legitimate vendor `class_uid = 2004` emitted by compiled
        // non-privileged parsers (e.g. GuardDuty, Suricata, CrowdStrike, Defender, SentinelOne).
        // Direct OCSF spoofing is already blocked by `allow_direct_ocsf = false`; only downgrade
        // `2004` here if the record carries a privileged internal source or lacks valid parser
        // attribution (`source_type_id == 0` / `"unknown"` / empty).
        let unattributed_or_privileged = privileged_src
            || rec.source_type_id == 0
            || rec.source_type.trim().is_empty()
            || rec.source_type.eq_ignore_ascii_case("unknown");
        if claimed_2004 && unattributed_or_privileged {
            let old_uid = uuid::Uuid::from_bytes(rec.id).to_string();
            rec.class_uid = 0;
            let rand62 = rand::random::<u64>() & 0x3FFF_FFFF_FFFF_FFFF;
            rec.id = crate::types::mint_uuidv8(rec.event_time_ms, 0, shard_id, rand62);
            let new_uid = uuid::Uuid::from_bytes(rec.id).to_string();
            if let JsonValue::Object(ref mut obj) = rec.payload {
                obj.insert("class_uid".to_string(), JsonValue::from(0u32));
                obj.insert(
                    "class_name".to_string(),
                    JsonValue::String("Base Event".to_string()),
                );
                obj.insert("category_uid".to_string(), JsonValue::from(0u32));
                obj.insert(
                    "category_name".to_string(),
                    JsonValue::String("Uncategorized".to_string()),
                );
                obj.insert("type_uid".to_string(), JsonValue::from(0u32));
                if let Some(JsonValue::Object(ref mut md)) = obj.get_mut("metadata") {
                    if md.get("uid").and_then(JsonValue::as_str) == Some(old_uid.as_str()) {
                        md.insert("uid".to_string(), JsonValue::String(new_uid));
                    }
                }
                let needs_unmapped = !matches!(obj.get("unmapped"), Some(JsonValue::Object(_)));
                if needs_unmapped {
                    let prev = obj.remove("unmapped");
                    let mut map = serde_json::Map::new();
                    if let Some(other) = prev {
                        if !other.is_null() {
                            map.insert("_raw_unmapped".to_string(), other);
                        }
                    }
                    obj.insert("unmapped".to_string(), JsonValue::Object(map));
                }
                if let Some(JsonValue::Object(ref mut unmapped)) = obj.get_mut("unmapped") {
                    unmapped.insert(
                        "_downgraded_class_uid".to_string(),
                        JsonValue::from(OCSF_CLASS_DETECTION_FINDING),
                    );
                }
            }
        }

        if privileged_src {
            let (safe_src, safe_stid) = match safe_bound {
                Some(b) => (b.to_string(), registry.source_type_id(b)),
                None => ("unknown".to_string(), 0u16),
            };
            rec.source_type = safe_src.clone();
            rec.source_type_id = safe_stid;
            if let JsonValue::Object(ref mut obj) = rec.payload {
                if obj
                    .get("source_type")
                    .and_then(JsonValue::as_str)
                    .is_some_and(is_privileged_internal_source_type)
                {
                    obj.insert("source_type".to_string(), JsonValue::String(safe_src.clone()));
                }
                if !matches!(obj.get("metadata"), Some(JsonValue::Object(_))) {
                    obj.insert(
                        "metadata".to_string(),
                        JsonValue::Object(serde_json::Map::new()),
                    );
                }
                if let Some(JsonValue::Object(ref mut md)) = obj.get_mut("metadata") {
                    md.insert("log_source".to_string(), JsonValue::String(safe_src));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_batch(
    registry: &ParserRegistry,
    sink: Option<&IngestSink>,
    fallible_sink: Option<&FallibleIngestSink>,
    sink_error_events: &AtomicU64,
    enricher: Option<&IngestEnricher>,
    enrichment_grant: &EnrichmentGrant,
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_quota: &TenantQuotaLimiter,
    tenant_id: &str,
    bound_source_type: Option<&str>,
    is_replay: bool,
    trusted_internal: bool,
    allow_client_dedup: bool,
    batch_dedup_prefix: Option<&str>,
    record_idempotency_keys: &[Option<String>],
    shard_id: u16,
    records: Vec<OcsfRecord>,
    unknown_quarantined: usize,
    malformed_events: usize,
    oversize_rejected_events: usize,
) -> BatchFinalOutcome {
    finalize_batch_inner(
        registry,
        sink,
        fallible_sink,
        sink_error_events,
        enricher,
        enrichment_grant,
        tier0_engine,
        tier0_ring,
        tier0_breaker,
        tenant_quota,
        tenant_id,
        bound_source_type,
        is_replay,
        trusted_internal,
        allow_client_dedup,
        false,
        batch_dedup_prefix,
        record_idempotency_keys,
        shard_id,
        records,
        unknown_quarantined,
        malformed_events,
        oversize_rejected_events,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_batch_direct_ocsf(
    registry: &ParserRegistry,
    sink: Option<&IngestSink>,
    fallible_sink: Option<&FallibleIngestSink>,
    sink_error_events: &AtomicU64,
    enricher: Option<&IngestEnricher>,
    enrichment_grant: &EnrichmentGrant,
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_quota: &TenantQuotaLimiter,
    tenant_id: &str,
    bound_source_type: Option<&str>,
    allow_client_dedup: bool,
    batch_dedup_prefix: Option<&str>,
    record_idempotency_keys: &[Option<String>],
    shard_id: u16,
    records: Vec<OcsfRecord>,
    unknown_quarantined: usize,
    malformed_events: usize,
    oversize_rejected_events: usize,
) -> BatchFinalOutcome {
    finalize_batch_inner(
        registry,
        sink,
        fallible_sink,
        sink_error_events,
        enricher,
        enrichment_grant,
        tier0_engine,
        tier0_ring,
        tier0_breaker,
        tenant_quota,
        tenant_id,
        bound_source_type,
        false,
        false,
        allow_client_dedup,
        true,
        batch_dedup_prefix,
        record_idempotency_keys,
        shard_id,
        records,
        unknown_quarantined,
        malformed_events,
        oversize_rejected_events,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_batch_inner(
    registry: &ParserRegistry,
    sink: Option<&IngestSink>,
    fallible_sink: Option<&FallibleIngestSink>,
    sink_error_events: &AtomicU64,
    enricher: Option<&IngestEnricher>,
    enrichment_grant: &EnrichmentGrant,
    tier0_engine: &Tier0DetectionEngine,
    tier0_ring: &Tier0SignalRingBuffer,
    tier0_breaker: &Tier0RuleFloodBreaker,
    tenant_quota: &TenantQuotaLimiter,
    tenant_id: &str,
    bound_source_type: Option<&str>,
    is_replay: bool,
    trusted_internal: bool,
    allow_client_dedup: bool,
    mark_direct_ocsf: bool,
    batch_dedup_prefix: Option<&str>,
    record_idempotency_keys: &[Option<String>],
    shard_id: u16,
    mut records: Vec<OcsfRecord>,
    unknown_quarantined: usize,
    malformed_events: usize,
    oversize_rejected_events: usize,
) -> BatchFinalOutcome {
    let accepted = records.len();
    if accepted == 0 && oversize_rejected_events > 0 {
        return BatchFinalOutcome::Response((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(IngestResponse::standard(
                format!(
                    "Payload Too Large ({oversize_rejected_events} oversize events rejected)"
                ),
                15,
                0,
                unknown_quarantined,
                malformed_events,
                oversize_rejected_events,
            )),
        ));
    }
    // Round 3 #9 (R1 A1.8): one request may not fan out into hundreds of (class, UTC day)
    // buckets; each becomes its own segment and the single flusher works through them while
    // every other tenant's rows wait. Refused whole, before the quota is charged.
    let buckets = distinct_class_day_buckets(&records);
    let max_buckets = max_buckets_per_request();
    if max_buckets > 0 && buckets > max_buckets {
        return BatchFinalOutcome::RefusedRefundBytes((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(IngestResponse::standard(
                format!(
                    "This request spans {buckets} (event class, UTC day) buckets; the limit is {max_buckets}. Split backfills by time range."
                ),
                18,
                0,
                unknown_quarantined,
                malformed_events,
                oversize_rejected_events,
            )),
        ));
    }
    if accepted > 0 && !tenant_quota.try_consume_events(tenant_id, accepted) {
        return BatchFinalOutcome::TenantQuotaExceeded;
    }
    if accepted > 0 {
        if let Some(bound_src) = bound_source_type {
            pin_records_to_bound_source(&mut records, registry, bound_src);
        }
        if !trusted_internal {
            strip_untrusted_nano_unmapped_fields(&mut records);
            sanitize_untrusted_privileged_records(&mut records, registry, bound_source_type, shard_id);
        }
        if mark_direct_ocsf {
            stamp_direct_ocsf_flag(&mut records);
        }
        if allow_client_dedup {
            stamp_client_dedup_keys(
                &mut records,
                tenant_id,
                batch_dedup_prefix,
                record_idempotency_keys,
            );
        }
        if is_replay {
            stamp_replay_flag(&mut records);
        }
        if let Some(enricher) = enricher {
            enricher.enrich_batch_for_tenant(tenant_id, &mut records, enrichment_grant);
        }
        // NEW-P1-4 / P0-1 / P0-2:
        // - Stamp authoritative tenant ID onto EVERY record before handing to `fallible_sink`/`sink`.
        // - Emit Tier-0 signals strictly AFTER `fallible_sink` succeeds with ZERO full-batch
        //   `records.clone()`!
        match (fallible_sink, sink) {
            (Some(fs), Some(s)) => {
                stamp_batch_authoritative_tenant(&mut records, tenant_id);
                if let Err(err) = fs(records.clone()) {
                    sink_error_events.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, accepted, "Ingest fallible_sink failed; returning 503");
                    return BatchFinalOutcome::Response(sink_backpressure_response(&err));
                }
                evaluate_tier0_on_batch(
                    tier0_engine,
                    tier0_ring,
                    tier0_breaker,
                    tenant_id,
                    &mut records,
                );
                s(records);
            }
            (Some(fs), None) => {
                let pending_tier0 =
                    pre_evaluate_tier0_for_post_wal_emit(tier0_engine, tenant_id, &records);
                stamp_batch_authoritative_tenant(&mut records, tenant_id);
                if let Err(err) = fs(records) {
                    sink_error_events.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, accepted, "Ingest fallible_sink failed; returning 503");
                    return BatchFinalOutcome::Response(sink_backpressure_response(&err));
                }
                commit_pending_tier0(pending_tier0, tier0_ring, tier0_breaker, tenant_id);
            }
            (None, Some(s)) => {
                evaluate_tier0_on_batch(
                    tier0_engine,
                    tier0_ring,
                    tier0_breaker,
                    tenant_id,
                    &mut records,
                );
                stamp_batch_authoritative_tenant(&mut records, tenant_id);
                s(records);
            }
            (None, None) => {
                evaluate_tier0_on_batch(
                    tier0_engine,
                    tier0_ring,
                    tier0_breaker,
                    tenant_id,
                    &mut records,
                );
            }
        }
    }
    let text = match (malformed_events > 0, oversize_rejected_events > 0) {
        (true, true) => format!(
            "PartialSuccess ({malformed_events} malformed lines quarantined, {oversize_rejected_events} oversize events rejected)"
        ),
        (true, false) => format!("PartialSuccess ({malformed_events} malformed lines quarantined)"),
        (false, true) => {
            format!("PartialSuccess ({oversize_rejected_events} oversize events rejected)")
        }
        (false, false) => "Success".to_string(),
    };
    BatchFinalOutcome::Response((
        StatusCode::OK,
        Json(IngestResponse::standard(
            text,
            0,
            accepted,
            unknown_quarantined,
            malformed_events,
            oversize_rejected_events,
        )),
    ))
}

/// Envelope keys recognized for `{message, timestamp, source_type}` transport wrappers
/// (e.g. `log-blaster --tenzir`, `log-blaster --vector` JSON envelope, `nano-ch-to-nanostore.py`
/// legacy `--table logs` migration envelopes, or sample wrappers).
/// A JSON object is ONLY unwrapped as a transport envelope if it has `"message"` AND
/// EVERY key in the object belongs to this set — ensuring application logs like
/// `nano_operational` (which carry `level`, `service.name`, `target`) are never stripped!
fn is_transport_envelope(obj: &serde_json::Map<String, JsonValue>) -> bool {
    obj.contains_key("message")
        && obj.keys().all(|k| {
            matches!(
                k.as_str(),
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
}

fn json_strings_len_capped(val: &JsonValue, limit: usize) -> usize {
    fn walk(val: &JsonValue, acc: &mut usize, limit: usize) {
        if *acc > limit {
            return;
        }
        match val {
            JsonValue::String(s) => *acc = acc.saturating_add(s.len()),
            JsonValue::Array(arr) => {
                for item in arr {
                    walk(item, acc, limit);
                    if *acc > limit {
                        return;
                    }
                }
            }
            JsonValue::Object(map) => {
                for (k, v) in map {
                    *acc = acc.saturating_add(k.len());
                    walk(v, acc, limit);
                    if *acc > limit {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
    let mut acc = 0usize;
    walk(val, &mut acc, limit);
    acc
}

fn check_envelope_oversize(
    registry: &ParserRegistry,
    obj: &serde_json::Map<String, JsonValue>,
) -> Result<(), OversizeEventError> {
    let max_event_bytes = registry.dirty_data_policy().max_event_bytes;
    if max_event_bytes == 0 {
        return Ok(());
    }
    let mut total = 0usize;
    for (k, v) in obj {
        total = total.saturating_add(k.len());
        total = total.saturating_add(json_strings_len_capped(v, max_event_bytes));
        if total > max_event_bytes {
            registry.record_oversize_rejected();
            return Err(OversizeEventError {
                event_bytes: total,
                max_event_bytes,
            });
        }
    }
    Ok(())
}

fn parse_hec_time_ms(val: &JsonValue) -> Option<i64> {
    if let Some(f) = val.as_f64() {
        if f <= 0.0 || !f.is_finite() {
            return None;
        }
        // Splunk HEC uses epoch seconds as float (e.g. 1779276600.25), but some senders emit ms.
        return if f < 100_000_000_000.0 {
            Some((f * 1000.0) as i64)
        } else {
            Some(f as i64)
        };
    }
    if let Some(s) = val.as_str() {
        if let Ok(f) = s.parse::<f64>() {
            return parse_hec_time_ms(&JsonValue::from(f));
        }
        return parse_envelope_timestamp_ms(val);
    }
    None
}

fn parse_envelope_timestamp_ms(val: &JsonValue) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        if i <= 0 {
            return None;
        }
        return if i < 100_000_000_000 {
            Some(i * 1000)
        } else {
            Some(i)
        };
    }
    if let Some(s) = val.as_str() {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
            return Some(dt.timestamp_millis());
        }
    }
    None
}

/// Extract the raw untrimmed secondary source-hint header (`x-source-type` or
/// `x-splunk-sourcetype`) so strict callers validate raw bytes BEFORE trimming (`Fable P0-2`).
fn extract_raw_source_hint_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-source-type")
        .or_else(|| headers.get("x-splunk-sourcetype"))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
}

fn extract_source_hint_header(headers: &HeaderMap) -> Option<String> {
    extract_raw_source_hint_header(headers)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_raw_tenant_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

/// Resolve the default HTTP/HEC ingest tenant ID from `NANO_ENCLAVE_ID` -> `NANO_TENANT_ID`
/// (aligned with `syslog::resolve_syslog_tenant_id`, `vector_v2::resolve_vector_native_tenant_id`,
/// and `external_executor::resolve_default_gdpr_tenant_id`), falling back to [`DEFAULT_TENANT_ID`].
pub(crate) fn resolve_default_http_tenant_id() -> String {
    resolve_default_http_tenant_id_from_lookup(|k| std::env::var(k).ok())
}

fn resolve_default_http_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    lookup("NANO_ENCLAVE_ID")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup("NANO_TENANT_ID")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string())
}

/// Extract `X-Tenant-Id` ONLY when `trusted_internal` (`authorize_internal`) succeeded;
/// untrusted callers NEVER override tenant scope and default to `NANO_ENCLAVE_ID` ->
/// `NANO_TENANT_ID` -> [`DEFAULT_TENANT_ID`].
fn extract_tenant_header(headers: &HeaderMap, trusted_internal: bool) -> String {
    extract_tenant_header_with_default(headers, trusted_internal, resolve_default_http_tenant_id)
}

fn extract_tenant_header_with_default<F>(
    headers: &HeaderMap,
    trusted_internal: bool,
    default_tenant: F,
) -> String
where
    F: FnOnce() -> String,
{
    if !trusted_internal {
        return default_tenant();
    }
    extract_raw_tenant_header(headers).unwrap_or_else(default_tenant)
}

fn extract_replay_header(headers: &HeaderMap) -> bool {
    headers
        .get(NANO_REPLAY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Validate a bounded printable ASCII key/prefix (`0x20..=0x7E`, non-empty after trim, `<= max_len`).
fn validate_printable_ascii_token(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

fn extract_obj_idempotency_key(obj: &serde_json::Map<String, JsonValue>) -> Option<String> {
    obj.get("idempotency_key")
        .or_else(|| {
            obj.get("unmapped")
                .and_then(JsonValue::as_object)
                .and_then(|u| u.get("idempotency_key"))
        })
        .and_then(JsonValue::as_str)
        .and_then(|s| validate_printable_ascii_token(s, MAX_IDEMPOTENCY_KEY_BYTES))
}

fn extract_idempotency_key_header(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let Some(val) = headers
        .get(NANO_IDEMPOTENCY_KEY_HEADER)
        .or_else(|| headers.get(NANO_ALT_IDEMPOTENCY_KEY_HEADER))
    else {
        return Ok(None);
    };
    let Ok(s) = val.to_str() else {
        return Err("Invalid Idempotency-Key header: must be printable ASCII (max 256 bytes)");
    };
    if s.trim().is_empty() {
        return Ok(None);
    }
    validate_printable_ascii_token(s, MAX_IDEMPOTENCY_KEY_BYTES)
        .map(Some)
        .ok_or("Invalid Idempotency-Key header: must be printable ASCII (max 256 bytes)")
}

fn extract_batch_dedup_prefix_header(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let Some(val) = headers.get(NANO_BATCH_DEDUP_PREFIX_HEADER) else {
        return Ok(None);
    };
    let Ok(s) = val.to_str() else {
        return Err("Invalid X-Nano-Batch-Dedup-Prefix header: must be printable ASCII (max 128 bytes)");
    };
    if s.trim().is_empty() {
        return Ok(None);
    }
    validate_printable_ascii_token(s, MAX_BATCH_DEDUP_PREFIX_BYTES)
        .map(Some)
        .ok_or("Invalid X-Nano-Batch-Dedup-Prefix header: must be printable ASCII (max 128 bytes)")
}

/// Stamp namespace-isolated `unmapped._nano_dedup_key` (`client:<tenant_id>:<key>`) onto records
/// for authenticated ingest clients using per-record `idempotency_key` or `X-Nano-Batch-Dedup-Prefix`
/// (D3). Never overwrites an existing internal `_nano_dedup_key` (e.g. `ch:...` from internal replay)
/// and guarantees external clients can never forge internal replay namespaces.
fn stamp_client_dedup_keys(
    records: &mut [OcsfRecord],
    tenant_id: &str,
    batch_dedup_prefix: Option<&str>,
    record_idempotency_keys: &[Option<String>],
) {
    for (idx, rec) in records.iter_mut().enumerate() {
        let JsonValue::Object(ref mut payload) = rec.payload else {
            continue;
        };
        let already_has_internal = payload
            .get("unmapped")
            .and_then(JsonValue::as_object)
            .is_some_and(|u| u.contains_key("_nano_dedup_key"));
        if already_has_internal {
            continue;
        }
        let per_record_key = record_idempotency_keys
            .get(idx)
            .and_then(|opt| opt.as_deref())
            .map(str::to_owned)
            .or_else(|| extract_obj_idempotency_key(payload));
        let namespaced = if let Some(k) = per_record_key {
            format!("client:{tenant_id}:{k}")
        } else if let Some(prefix) = batch_dedup_prefix {
            format!("client:{tenant_id}:{prefix}:{idx}")
        } else {
            continue;
        };
        let needs_object = !matches!(payload.get("unmapped"), Some(JsonValue::Object(_)));
        if needs_object {
            let prev = payload.remove("unmapped");
            let mut map = serde_json::Map::new();
            if let Some(other) = prev {
                if !other.is_null() {
                    map.insert("_raw_unmapped".to_string(), other);
                }
            }
            payload.insert("unmapped".to_string(), JsonValue::Object(map));
        }
        if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
            unmapped.insert("_nano_dedup_key".to_string(), JsonValue::String(namespaced));
        }
    }
}

#[inline]
fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{Tier0IngestClient, Tier0RuleSpec};
    use std::sync::Mutex;
    use std::time::Instant;

    /// R3-a2-6 / a2-9: syslog keeps the first buckets of a batch; a BOM does not hide NDJSON.
    #[test]
    fn r3_bucket_cap_drop_and_bom_ndjson() {
        let mk = |class_uid: u32, day: i64| OcsfRecord {
            id: crate::types::mint_uuidv8(day * 86_400_000, class_uid, 1, day as u64),
            event_time_ms: day * 86_400_000 + 5,
            ingest_time_ms: 0,
            class_uid,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "t".into(),
            payload: serde_json::json!({}),
            wire_bytes: 1,
            matched_rule_ids: Vec::new(),
        };
        let mut recs: Vec<OcsfRecord> = (0..10).map(|d| mk(1007, 20_000 + d)).collect();
        recs.push(mk(1007, 20_000)); // same bucket as the first: kept
        assert_eq!(drop_records_past_bucket_cap(&mut recs, 4), 6);
        assert_eq!(recs.len(), 5);
        assert_eq!(distinct_class_day_buckets(&recs), 4);
        assert_eq!(drop_records_past_bucket_cap(&mut recs, 0), 0, "0 disables the cap");
        assert!(looks_like_ndjson(b"\xEF\xBB\xBF{\"a\":1}\n{\"a\":2}\n"));
    }

    #[tokio::test]
    async fn tier0_realtime_endpoints_hot_swap_evaluate_drain_and_prevent_2004_loops() {
        let registry = Arc::new(ParserRegistry::new());
        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |recs| {
            cap_clone.lock().unwrap().extend(recs);
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["test-ingest-tok".to_string()],
                internal_control_token: Some("test-internal-tok".to_string()),
                tier0_ring: Some(Arc::new(Tier0SignalRingBuffer::with_capacity(64))),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = Tier0IngestClient::from_ingest_url(&format!("{}/ingest", handle.base_url()))
            .unwrap()
            .with_ingest_token(Some("test-ingest-tok".to_string()))
            .with_internal_control_token(Some("test-internal-tok".to_string()));

        // 1. Initial status is empty and carries a stable UUIDv4 boot_id
        let st0 = client.status().await.unwrap();
        assert_eq!(st0.rules_loaded, 0);
        assert_eq!(st0.ring_buffered, 0);
        assert_eq!(st0.ring_capacity, 64);
        let parsed_boot = uuid::Uuid::parse_str(&st0.boot_id).expect("boot_id must be valid UUID");
        assert_eq!(parsed_boot.get_version_num(), 4);

        // 2. Hot-swap 2 Tier-0 rules (1 class-scoped + 1 tenant-scoped + 1 Tier-1 skipped)
        let report = client
            .sync_rules(&[
                Tier0RuleSpec {
                    rule_id: 101,
                    rule_uid: "11111111-1111-1111-1111-111111111111".to_string(),
                    name: "Mimikatz Process Execution".to_string(),
                    tenant_id: None,
                    npl_query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
                    class_uid_hint: None,
                    severity: "critical".to_string(),
                    enabled: true,
                },
                Tier0RuleSpec {
                    rule_id: 202,
                    rule_uid: "22222222-2222-2222-2222-222222222222".to_string(),
                    name: "Tenant A Wildcard Keyword".to_string(),
                    tenant_id: Some("tenant-a".to_string()),
                    npl_query: r#"mimikatz"#.to_string(),
                    class_uid_hint: None,
                    severity: "high".to_string(),
                    enabled: true,
                },
                Tier0RuleSpec {
                    rule_id: 303,
                    rule_uid: "33333333-3333-3333-3333-333333333333".to_string(),
                    name: "Stateful Tier-1 Stats".to_string(),
                    tenant_id: None,
                    npl_query: r#"class_uid=3002 status_id=2 | stats count by src_endpoint.ip"#
                        .to_string(),
                    class_uid_hint: None,
                    severity: "medium".to_string(),
                    enabled: true,
                },
            ])
            .await
            .unwrap();
        assert_eq!(report.loaded, 2);
        assert_eq!(report.skipped_tier1, 1);
        assert!(report.errors.is_empty());
        assert_eq!(report.generation, 1);

        // 3. Ingest an OCSF 1.10.0 Process Activity (1007) event and measure < 50ms latency
        let http = reqwest::Client::new();
        let ocsf_event = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "type_uid": 100701,
            "time": now_ms(),
            "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" },
            "device": { "hostname": "wkstn-01" },
            "actor": { "user": { "name": "alice" } },
            "process": { "name": "mimikatz.exe", "cmd_line": "mimikatz.exe sekurlsa::logonpasswords" },
            "src_endpoint": { "ip": "10.0.0.42" },
            "source_type": "windows_sysmon"
        });

        let started = Instant::now();
        let resp = http
            .post(format!("{}/ingest", handle.base_url()))
            .header("x-nano-ingest-token", "test-ingest-tok")
            .header("x-nano-internal-token", "test-internal-tok")
            .header("x-source-type", "windows_sysmon")
            .header("x-tenant-id", "tenant-a")
            .json(&ocsf_event)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let page = client.drain_signals(0, 100).await.unwrap();
        assert_eq!(page.boot_id, st0.boot_id);
        let latency_ms = started.elapsed().as_millis();
        assert!(
            latency_ms < 500,
            "Tier-0 ingest + drain latency unexpectedly high: {latency_ms}ms"
        );
        assert_eq!(page.signals.len(), 2, "tenant-a should match global rule 101 and tenant-a rule 202");
        assert_eq!(page.signals[0].seq, 1);
        assert_eq!(page.signals[1].seq, 2);
        assert_eq!(page.next_seq, 2);
        assert_eq!(page.signals[0].rule_id, 101);
        assert_eq!(page.signals[0].rule_uid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(page.signals[0].source_type, "windows_sysmon");
        assert_eq!(page.signals[0].matched_event["process"]["name"], "mimikatz.exe");

        // Verify matched_rule_ids stamped on persisted record before sink
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].matched_rule_ids, vec![101, 202]);
        }

        // 4. Tenant-b must NOT trigger tenant-a's wildcard rule 202
        let resp_b = http
            .post(format!("{}/ingest", handle.base_url()))
            .header("x-nano-ingest-token", "test-ingest-tok")
            .header("x-nano-internal-token", "test-internal-tok")
            .header("x-source-type", "windows_sysmon")
            .header("x-tenant-id", "tenant-b")
            .json(&ocsf_event)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_b.status(), reqwest::StatusCode::OK);
        let page_b = client.drain_signals(page.next_seq, 100).await.unwrap();
        assert_eq!(page_b.signals.len(), 1);
        assert_eq!(page_b.signals[0].rule_id, 101);
        assert_eq!(page_b.signals[0].tenant_id, "tenant-b");

        // 5. Re-ingesting an OCSF 1.10.0 class_uid=2004 Detection Finding containing "mimikatz"
        //    must NEVER re-trigger even the wildcard rule 202 (signal-on-signal loop guard).
        let finding_2004 = serde_json::json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": now_ms(),
            "metadata": { "version": "1.10.0", "log_source": "detection_finding" },
            "message": "mimikatz detected",
            "source_type": "detection_finding"
        });
        client
            .ingest_ocsf_findings(Some("tenant-a"), &[finding_2004])
            .await
            .unwrap();
        let page_after_finding = client.drain_signals(page_b.next_seq, 100).await.unwrap();
        assert!(
            page_after_finding.signals.is_empty(),
            "class_uid=2004 detection finding must never trigger Tier-0 signals"
        );

        // 6. Verify status endpoint reflects loaded rules, generation, and ring state
        let st1 = client.status().await.unwrap();
        assert_eq!(st1.boot_id, st0.boot_id);
        assert_eq!(st1.rules_loaded, 2);
        assert_eq!(st1.generation, 1);
        assert_eq!(st1.ring_buffered, 3);
        assert_eq!(st1.ring_latest_seq, 3);
        assert_eq!(st1.ring_oldest_seq, Some(1));
        assert_eq!(st1.ring_dropped_total, 0);
        assert!(st1.telemetry.matches_emitted >= 3);

        // 7. Hot-swap to empty rule set -> subsequent ingest produces zero signals
        let cleared = client.sync_rules(&[]).await.unwrap();
        assert_eq!(cleared.loaded, 0);
        assert_eq!(cleared.generation, 2);
        let resp_c = http
            .post(format!("{}/ingest", handle.base_url()))
            .header("x-nano-ingest-token", "test-ingest-tok")
            .header("x-nano-internal-token", "test-internal-tok")
            .header("x-source-type", "windows_sysmon")
            .header("x-tenant-id", "tenant-a")
            .json(&ocsf_event)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_c.status(), reqwest::StatusCode::OK);
        let page_c = client.drain_signals(page_b.next_seq, 100).await.unwrap();
        assert!(page_c.signals.is_empty());

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn p0_2_and_p0_8_fail_closed_auth_internal_body_cap_and_otlp_disk_backpressure() {
        let tmp = tempfile::tempdir().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(tmp.path()).unwrap());
        let dp = Arc::new(DiskPressureStatus::default());
        let registry = Arc::new(ParserRegistry::new());

        // 1. Default config with NO tokens and NO opt-out MUST fail closed (HTTP 401) everywhere!
        let closed_cfg = IngestServerConfig {
            ingest_tokens: Vec::new(),
            allow_unauthenticated_ingest: false,
            internal_control_token: None,
            allow_unauthenticated_internal: false,
            otel_store: Some(Arc::clone(&otel_store)),
            ..IngestServerConfig::default()
        };
        let closed_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            closed_cfg,
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();
        let closed_base = closed_handle.base_url();

        for path in [
            "/",
            "/ingest",
            "/services/collector/event",
            "/services/collector/raw",
            "/otlp/v1/logs",
            "/otlp/v1/traces",
            "/otlp/v1/metrics",
        ] {
            let r = client
                .post(format!("{closed_base}{path}"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "ingest path {path} must fail closed with 401 when tokens are unset"
            );
        }
        for path in [
            "/internal/parsers/forge/status",
            "/internal/detections/tier0/status",
            "/internal/detections/tier0/signals",
        ] {
            let r = client
                .get(format!("{closed_base}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "internal GET {path} must fail closed with 401 when internal token is unset"
            );
        }
        for path in [
            "/internal/parsers/forge/profile",
            "/internal/parsers/forge/synth",
            "/internal/parsers/forge/validate",
            "/internal/parsers/forge/repair",
            "/internal/parsers/forge/promote",
        ] {
            let r = client
                .post(format!("{closed_base}{path}"))
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "internal POST {path} must fail closed with 401"
            );
        }
        let put_r = client
            .put(format!("{closed_base}/internal/detections/tier0/rules"))
            .json(&serde_json::json!({ "rules": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_r.status(), reqwest::StatusCode::UNAUTHORIZED);
        closed_handle.shutdown().await;

        // 2. Authenticated server enforces 2 MiB internal body cap (413), 64 KiB sample cap (413),
        //    and DiskPressureStatus::is_ingest_backpressured() -> HTTP 503 on OTLP & ingest!
        let auth_cfg = IngestServerConfig {
            ingest_tokens: vec!["ing-tok".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("ctrl-tok".to_string()),
            allow_unauthenticated_internal: false,
            otel_store: Some(Arc::clone(&otel_store)),
            disk_pressure: Some(Arc::clone(&dp)),
            ..IngestServerConfig::default()
        };
        let auth_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            auth_cfg,
        )
        .await
        .unwrap();
        let base = auth_handle.base_url();

        // 2a. > 6 MiB internal control body rejected by axum DefaultBodyLimit with HTTP 413!
        let oversized_internal = "x".repeat(MAX_INTERNAL_CONTROL_BODY_BYTES + 1024);
        let r_big = client
            .post(format!("{base}/internal/parsers/forge/profile"))
            .header("x-nano-internal-token", "ctrl-tok")
            .header("content-type", "application/json")
            .body(format!(r#"{{"samples":["{oversized_internal}"]}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(r_big.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        // 2b. Single sample > 128 KiB rejected with HTTP 413 (P1-3 / NAN-6205)!
        let big_sample = "a".repeat(MAX_FORGE_SAMPLE_BYTES + 64);
        let r_sample_cap = client
            .post(format!("{base}/internal/parsers/forge/profile"))
            .header("x-nano-internal-token", "ctrl-tok")
            .json(&serde_json::json!({ "samples": [big_sample] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_sample_cap.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        // 2c. Disk pressure backpressure -> HTTP 503 across /otlp/v1/{logs,traces,metrics} & /ingest (P0-8)!
        assert!(dp.update_wal_bytes(1024, 512));
        for path in [
            "/otlp/v1/logs",
            "/otlp/v1/traces",
            "/otlp/v1/metrics",
            "/ingest",
            "/services/collector/event",
            "/services/collector/raw",
        ] {
            let r = client
                .post(format!("{base}{path}"))
                .header("x-nano-ingest-token", "ing-tok")
                .header("content-type", "application/json")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "path {path} must return 503 when DiskPressureStatus is backpressured"
            );
        }
        assert!(!dp.update_wal_bytes(0, 512));
        let r_ok = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("x-nano-ingest-token", "ing-tok")
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);

        auth_handle.shutdown().await;
    }

    #[tokio::test]
    async fn p0_2_forge_semaphore_returns_429_when_concurrency_limit_reached() {
        struct SlowBlockingBackend {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl ocsf_forge::backend::SynthesizerBackend for SlowBlockingBackend {
            fn name(&self) -> &str {
                "slow-test-backend"
            }
            async fn synthesize(
                &self,
                _req: &ocsf_forge::backend::SynthesisRequest<'_>,
            ) -> anyhow::Result<ocsf_forge::ir::OcsfParserIr> {
                self.entered.notify_one();
                self.release.notified().await;
                anyhow::bail!("cancelled after saturation check")
            }
        }

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let backend = Arc::new(SlowBlockingBackend {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        let forge = Arc::new(ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            backend,
        ));
        let cfg = IngestServerConfig {
            internal_control_token: Some("sem-tok".to_string()),
            max_concurrent_forge_jobs: 1,
            forge: Some(forge),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        let c1 = client.clone();
        let u1 = format!("{base}/internal/parsers/forge/synth");
        let req1 = tokio::spawn(async move {
            c1.post(u1)
                .header("x-nano-internal-token", "sem-tok")
                .json(&serde_json::json!({ "samples": [r#"{"a":1}"#] }))
                .send()
                .await
                .unwrap()
                .status()
        });

        entered.notified().await;

        // Second concurrent forge synth hits the bounded Semaphore -> immediate HTTP 429!
        let r2 = client
            .post(format!("{base}/internal/parsers/forge/synth"))
            .header("x-nano-internal-token", "sem-tok")
            .json(&serde_json::json!({ "samples": [r#"{"b":2}"#] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        release.notify_one();
        let _ = req1.await.unwrap();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn batch_splitter_expands_azure_and_cloudtrail_envelopes_and_coalesces_40_line_stack_traces()
    {
        let (reg, _) = ParserRegistry::load_from_dir(crate::ingest::registry::DEFAULT_PARSERS_DIR)
            .expect("load built-in parsers");
        let registry = Arc::new(reg);

        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |recs| {
            cap_clone.lock().unwrap().extend(recs);
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(sink),
            IngestServerConfig::for_unauthenticated_tests(),
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. AWS CloudTrail S3 `{"Records": [3 events]}` (pretty-printed multi-line JSON!)
        let cloudtrail_batch = serde_json::to_string_pretty(&serde_json::json!({
            "Records": [
                {"eventVersion":"1.08","eventTime":"2026-05-01T12:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.1","userIdentity":{"type":"IAMUser","userName":"alice"}},
                {"eventVersion":"1.08","eventTime":"2026-05-01T12:00:01Z","eventSource":"iam.amazonaws.com","eventName":"AttachUserPolicy","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.2","userIdentity":{"type":"IAMUser","userName":"bob"}},
                {"eventVersion":"1.08","eventTime":"2026-05-01T12:00:02Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.3","userIdentity":{"type":"IAMUser","userName":"carol"}}
            ]
        }))
        .unwrap();
        let r_ct: IngestResponse = client
            .post(format!("{base}/ingest"))
            .body(cloudtrail_batch)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ct.accepted, 3, "CloudTrail Records[0..3] must ALL be emitted");
        assert_eq!(r_ct.unknown_quarantined, 0);

        // 2. Azure EventHub/Entra `{"records": [3 events]}` (single-line JSON)
        let azure_batch = serde_json::json!({
            "records": [
                {"time":"2026-05-01T12:01:00Z","category":"SignInLogs","operationName":"Sign-in activity","resultType":"0","callerIpAddress":"198.51.100.10","properties":{"userPrincipalName":"alice@contoso.com","appDisplayName":"Portal"}},
                {"time":"2026-05-01T12:01:01Z","category":"SignInLogs","operationName":"Sign-in activity","resultType":"50126","callerIpAddress":"198.51.100.11","properties":{"userPrincipalName":"bob@contoso.com","appDisplayName":"Portal"}},
                {"time":"2026-05-01T12:01:02Z","category":"SignInLogs","operationName":"Sign-in activity","resultType":"0","callerIpAddress":"198.51.100.12","properties":{"userPrincipalName":"carol@contoso.com","appDisplayName":"Portal"}}
            ]
        })
        .to_string();
        let r_az: IngestResponse = client
            .post(format!("{base}/ingest"))
            .body(azure_batch)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_az.accepted, 3, "Azure records[0..3] must ALL be emitted");
        assert_eq!(r_az.unknown_quarantined, 0);

        // 3. 40-line Java stack trace + 6-line Python traceback -> coalesced into EXACTLY 2 events!
        let mut multiline = String::from(
            "2026-05-01T12:02:00Z ERROR com.acme.AuthService - Login failed\njava.lang.IllegalStateException: token expired\n",
        );
        for i in 0..35 {
            multiline.push_str(&format!("\tat com.acme.Filter{i}.handle(Filter{i}.java:{})\n", 10 + i));
        }
        multiline.push_str("Caused by: java.io.IOException: connection reset\n");
        multiline.push_str("\tat com.acme.Socket.read(Socket.java:99)\n");
        multiline.push_str("\t... 14 more\n");
        multiline.push_str("2026-05-01T12:02:05Z ERROR worker - Unhandled exception\n");
        multiline.push_str("Traceback (most recent call last):\n");
        multiline.push_str("  File \"/app/worker.py\", line 42, in run\n");
        multiline.push_str("    process_job()\n");
        multiline.push_str("RuntimeError: queue disconnected\n");

        let before = captured.lock().unwrap().len();
        let r_ml: IngestResponse = client
            .post(format!("{base}/services/collector/raw"))
            .body(multiline)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r_ml.accepted, 2,
            "40-line Java trace + 5-line Python traceback must coalesce into 2 events (not 45)"
        );
        let recs = captured.lock().unwrap();
        assert_eq!(recs.len() - before, 2);
        let java_raw = recs[before].payload["raw_data"].as_str().unwrap_or("");
        assert!(java_raw.contains("Filter34.java") && java_raw.contains("Caused by:"));
        let py_raw = recs[before + 1].payload["raw_data"].as_str().unwrap_or("");
        assert!(py_raw.contains("Traceback (most recent call last):") && py_raw.contains("RuntimeError:"));

        handle.shutdown().await;
    }

    #[test]
    fn shipper_unwrapper_produces_50_distinct_fingerprints_and_vendor_pri_syslog_quarantines() {
        use std::collections::HashSet;

        // 1. 50 distinct K8s CRI JSON/text, Docker JSON, Filebeat & Cribl wrapped apps -> 50 distinct fingerprints!
        let mut fps = HashSet::new();
        for i in 0..50usize {
            let inner = format!(
                r#"{{"app_schema_{i}":true,"field_a_{i}":"v","field_b_{i}":{i},"ts":"2026-05-01T12:00:00Z"}}"#
            );
            let wrapped = match i % 4 {
                0 => serde_json::json!({
                    "log": format!("{inner}\n"),
                    "stream": "stdout",
                    "time": "2026-05-01T12:00:00.123456Z"
                })
                .to_string(),
                1 => format!("2026-05-01T12:00:00.123456Z stdout F {inner}"),
                2 => serde_json::json!({
                    "@timestamp": "2026-05-01T12:00:00Z",
                    "host": {"name": format!("node-{i}")},
                    "agent": {"type": "filebeat"},
                    "message": inner
                })
                .to_string(),
                _ => serde_json::json!({
                    "_time": 1777636800,
                    "host": format!("cribl-edge-{i}"),
                    "source": "/var/log/app.log",
                    "_raw": inner
                })
                .to_string(),
            };
            let fp = structural_fingerprint(&wrapped);
            fps.insert(fp);
        }
        assert_eq!(
            fps.len(),
            50,
            "50 distinct apps wrapped in K8s CRI / Docker / Filebeat / Cribl must produce 50 distinct fingerprints"
        );

        // 2. `<PRI>` vendor syslogs without a matching built-in parser must quarantine instead of
        //    being blindly swallowed by generic `syslog_ocsf`!
        let (reg, _) = ParserRegistry::load_from_dir(crate::ingest::registry::DEFAULT_PARSERS_DIR)
            .expect("load built-in parsers");
        let now = chrono::Utc::now().timestamp_millis();

        for vendor_syslog in [
            "<166>May  1 12:00:00 fw-01 %CUSTOMFW-6-100001: Deny tcp src 10.0.0.1 dst 198.51.100.1",
            "<134>May  1 12:00:00 app-01 vendor_app=acme action=drop src_ip=10.1.2.3 dst_ip=198.51.100.4 rule_id=42",
            "<134>CEF:0|UnknownVendor|UnknownFW|1.0|100|Block|5|src=10.0.0.1 dst=198.51.100.1",
            "<14>May  1 12:00:00 fw-01 1,2026/05/01 12:00:00,001801001,UNKNOWN_CSV,end,1,10.1.2.3,198.51.100.1,443,allow",
        ] {
            let rec = reg.parse_raw(None, vendor_syslog, now, 0);
            assert!(
                is_quarantined_record(&rec),
                "unmatched <PRI> vendor syslog must route to quarantine, not generic syslog_ocsf (got source_type={}, class_uid={}): {vendor_syslog}",
                rec.source_type,
                rec.class_uid
            );
        }

        // Genuine generic syslog still parses cleanly through `syslog_ocsf`!
        let generic = reg.parse_raw(
            None,
            "<38>May  1 12:00:00 bastion-01 sshd[1234]: Accepted publickey for alice from 198.51.100.9 port 55123 ssh2",
            now,
            0,
        );
        assert_eq!(generic.source_type, "syslog");
        assert_eq!(generic.payload["metadata"]["log_source"].as_str(), Some("syslog"));
        assert!(!is_quarantined_record(&generic));
    }

    #[tokio::test]
    async fn rfc3164_utc_year_rollover_replay_header_prometheus_metrics_and_fallible_sink_503() {
        let (reg, _) = ParserRegistry::load_from_dir(crate::ingest::registry::DEFAULT_PARSERS_DIR)
            .expect("load built-in parsers");
        let registry = Arc::new(reg);

        // 1. RFC3164 UTC + Dec 31 -> Jan 1 year rollover in `ParserRegistry`
        let jan1_2027_ms = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:05Z")
            .unwrap()
            .timestamp_millis();
        let expected_dec31_2026_ms = chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:58Z")
            .unwrap()
            .timestamp_millis();
        let rollover_rec = registry.parse_raw(
            Some("syslog"),
            "<38>Dec 31 23:59:58 host-01 sshd[42]: Session opened for alice",
            jan1_2027_ms,
            0,
        );
        assert_eq!(
            rollover_rec.event_time_ms, expected_dec31_2026_ms,
            "Dec 31 23:59:58 arriving on Jan 1 2027 must parse as 2026-12-31T23:59:58Z UTC (never +1 year)"
        );

        // 2. X-Nano-Replay: true across /ingest, /services/collector/event, /services/collector/raw, /otlp/v1/logs
        //    + GET /metrics Prometheus exposition format + custom metrics_provider
        //    + fallible_sink returning HTTP 503 on failure!
        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_sink = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cap_sink = Arc::clone(&captured);
        let fail_flag = Arc::clone(&fail_sink);
        let fallible_sink: FallibleIngestSink = Arc::new(move |recs| {
            if fail_flag.load(Ordering::SeqCst) {
                anyhow::bail!("simulated WAL backpressure full");
            }
            cap_sink.lock().unwrap().extend(recs);
            Ok(())
        });

        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![Tier0RuleSpec {
                rule_id: 700,
                rule_uid: "metrics-test-rule".to_string(),
                name: "Test Process Hit".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 process.name="evil.exe""#.to_string(),
                class_uid_hint: None,
                severity: "high".to_string(),
                enabled: true,
            }])
            .unwrap();
        let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(2));

        let custom_provider: MetricsProvider = Arc::new(|| {
            "# HELP nanostore_wal_bytes Custom WAL bytes metric.\n# TYPE nanostore_wal_bytes gauge\nnanostore_wal_bytes 4096\n"
                .to_string()
        });

        let mut cfg = IngestServerConfig::for_unauthenticated_tests();
        cfg.tier0_engine = Some(Arc::clone(&tier0_engine));
        cfg.tier0_ring = Some(Arc::clone(&tier0_ring));
        cfg.fallible_sink = Some(fallible_sink);
        cfg.metrics_provider = Some(custom_provider);

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Ingest 3 matching OCSF events via /ingest with X-Nano-Replay: true (ring capacity=2 -> 1 dropped!)
        let ocsf_evt = serde_json::json!({
            "class_uid": 1007,
            "activity_id": 1,
            "time": chrono::Utc::now().timestamp_millis(),
            "metadata": { "version": "1.10.0" },
            "process": { "name": "evil.exe" }
        });
        let r1 = client
            .post(format!("{base}/ingest"))
            .header(NANO_REPLAY_HEADER, "true")
            .json(&vec![ocsf_evt.clone(), ocsf_evt.clone(), ocsf_evt.clone()])
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::OK);

        // HEC event with X-Nano-Replay: true
        let r2 = client
            .post(format!("{base}/services/collector/event"))
            .header(NANO_REPLAY_HEADER, "true")
            .json(&serde_json::json!({ "event": ocsf_evt }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::OK);

        // HEC raw with X-Nano-Replay: true
        let r3 = client
            .post(format!("{base}/services/collector/raw"))
            .header(NANO_REPLAY_HEADER, "true")
            .body(ocsf_evt.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), reqwest::StatusCode::OK);

        // OTLP logs with X-Nano-Replay: true
        let otlp_body = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "replay-svc" } }] },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": "1777636800000000000",
                        "severityText": "INFO",
                        "body": { "stringValue": "replayed otlp log" }
                    }]
                }]
            }]
        });
        let r4 = client
            .post(format!("{base}/otlp/v1/logs"))
            .header(NANO_REPLAY_HEADER, "true")
            .json(&otlp_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), reqwest::StatusCode::OK);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 6);
            for rec in recs.iter() {
                assert_eq!(
                    rec.payload["unmapped"]["_nano_replay"],
                    JsonValue::Bool(true),
                    "X-Nano-Replay: true must stamp unmapped._nano_replay = true"
                );
            }
        }

        // Now flip fallible_sink to Err -> MUST return HTTP 503 on /ingest, HEC, and OTLP logs (NEVER 200 OK!)
        fail_sink.store(true, Ordering::SeqCst);
        let r_fail_ingest = client
            .post(format!("{base}/ingest"))
            .json(&vec![ocsf_evt.clone()])
            .send()
            .await
            .unwrap();
        assert_eq!(r_fail_ingest.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        let r_fail_hec = client
            .post(format!("{base}/services/collector/event"))
            .json(&serde_json::json!({ "event": ocsf_evt }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_fail_hec.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        let r_fail_otlp = client
            .post(format!("{base}/otlp/v1/logs"))
            .json(&otlp_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_fail_otlp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // GET /metrics must return text/plain; version=0.0.4 with all required + custom metrics!
        let m_resp = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(m_resp.status(), reqwest::StatusCode::OK);
        let ct = m_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.contains("text/plain") && ct.contains("version=0.0.4"),
            "unexpected /metrics content-type: {ct}"
        );
        let body = m_resp.text().await.unwrap();
        for required_metric in [
            "nanostore_ingest_events_total",
            "nanostore_ingest_vrl_errors_total",
            "nanostore_ingest_quarantined_total",
            "nanostore_parsers_loaded",
            "nanostore_tier0_rules_loaded 1",
            "nanostore_tier0_signals_total",
            "nanostore_tier0_ring_dropped_total",
            "nanostore_ingest_sink_errors_total 3",
            "nanostore_ingest_request_duration_seconds_bucket{le=\"+Inf\"}",
            "nanostore_ingest_request_duration_seconds_sum",
            "nanostore_ingest_request_duration_seconds_count",
            "nanostore_wal_bytes 4096",
        ] {
            assert!(
                body.contains(required_metric),
                "/metrics missing `{required_metric}`:\n{body}"
            );
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn new_p1_4_p0_9_p2_3_replay_auth_strip_nano_fields_post_wal_tier0_reparse_and_auth_metrics() {
        let (reg, _) = ParserRegistry::load_from_dir(crate::ingest::registry::resolve_default_parsers_dir())
            .expect("load built-in parsers");
        let registry = Arc::new(reg);

        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_sink = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cap_clone = Arc::clone(&captured);
        let fail_clone = Arc::clone(&fail_sink);
        let fallible_sink: FallibleIngestSink = Arc::new(move |recs| {
            if fail_clone.load(Ordering::SeqCst) {
                anyhow::bail!("simulated WAL ENOSPC");
            }
            cap_clone.lock().unwrap().extend(recs);
            Ok(())
        });

        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![Tier0RuleSpec {
                rule_id: 901,
                rule_uid: "post-wal-rule".to_string(),
                name: "Malicious Binary".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
                class_uid_hint: None,
                severity: "critical".to_string(),
                enabled: true,
            }])
            .unwrap();
        let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(64));

        let reparse_calls = Arc::new(AtomicU64::new(0));
        let rep_calls_clone = Arc::clone(&reparse_calls);
        let reparse_handler: ReparseHandler = Arc::new(move |req| {
            rep_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({
                "ok": true,
                "source_type": req.source_type,
                "class_uid": req.class_uid,
                "dry_run": req.dry_run,
            }))
        });

        let cfg = IngestServerConfig {
            ingest_tokens: vec!["shipper-tok".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("ctrl-secret".to_string()),
            allow_unauthenticated_internal: false,
            tier0_engine: Some(Arc::clone(&tier0_engine)),
            tier0_ring: Some(Arc::clone(&tier0_ring)),
            fallible_sink: Some(fallible_sink),
            reparse_handler: Some(reparse_handler),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Untrusted shipper payload: real Sysmon JSON inside a transport envelope carrying
        // spoofed `unmapped._nano_replay` / `unmapped._nano_dedup_key` (parses via VRL -> 1007
        // without relying on direct-OCSF fast path, which C1 reserves for trusted internal callers).
        let shipper_sysmon_evt = serde_json::json!({
            "source_type": "windows_sysmon",
            "message": r#"{"event_id":1,"record_id":777,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\Temp\\mimikatz.exe","CommandLine":"mimikatz.exe sekurlsa","ProcessId":"4321"}}"#,
            "unmapped": {
                "_nano_replay": true,
                "_nano_dedup_key": "spoofed-key-123",
                "benign_key": "keep_me"
            }
        });

        let malicious_evt = serde_json::json!({
            "class_uid": 1007,
            "activity_id": 1,
            "time": now_ms(),
            "metadata": { "version": "1.10.0" },
            "process": { "name": "mimikatz.exe" },
            "unmapped": {
                "_nano_replay": true,
                "_nano_dedup_key": "spoofed-key-123",
                "benign_key": "keep_me"
            }
        });

        // 1. Regular shipper with ONLY X-Nano-Ingest-Token trying X-Nano-Replay: true -> 403 Forbidden!
        for path in [
            "/ingest",
            "/services/collector/event",
            "/services/collector/raw",
            "/otlp/v1/logs",
        ] {
            let r = client
                .post(format!("{base}{path}"))
                .header("X-Nano-Ingest-Token", "shipper-tok")
                .header(NANO_REPLAY_HEADER, "true")
                .json(&shipper_sysmon_evt)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::FORBIDDEN,
                "X-Nano-Replay: true without X-Nano-Internal-Token on {path} MUST return 403 Forbidden"
            );
        }

        // 2. When fallible_sink fails (HTTP 503), Tier-0 MUST emit ZERO phantom alerts!
        fail_sink.store(true, Ordering::SeqCst);
        let r_503 = client
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", "shipper-tok")
            .json(&shipper_sysmon_evt)
            .send()
            .await
            .unwrap();
        assert_eq!(r_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            tier0_ring.pushed_total(),
            0,
            "HTTP 503 WAL/sink failure MUST emit ZERO phantom Tier-0 alerts"
        );
        assert!(
            tier0_ring.drain_since(0, 100).signals.is_empty(),
            "HTTP 503 WAL/sink failure MUST leave Tier-0 signal ring empty"
        );

        // 3. Normal shipper ingest succeeds (200 OK): untrusted `unmapped._nano_replay` and
        //    `unmapped._nano_dedup_key` MUST be stripped (so Tier-0 DOES fire and dedup cannot be spoofed!).
        fail_sink.store(false, Ordering::SeqCst);
        let r_ok = client
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", "shipper-tok")
            .json(&shipper_sysmon_evt)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            let unmapped = recs[0].payload["unmapped"].as_object().unwrap();
            assert!(
                !unmapped.contains_key("_nano_replay"),
                "untrusted shipper _nano_replay must be stripped"
            );
            assert!(
                !unmapped.contains_key("_nano_dedup_key"),
                "untrusted shipper _nano_dedup_key must be stripped"
            );
            assert_eq!(unmapped.get("benign_key").and_then(JsonValue::as_str), Some("keep_me"));
        }
        assert_eq!(
            tier0_ring.pushed_total(),
            1,
            "Tier-0 MUST fire after fallible_sink succeeds once spoofed _nano_replay is stripped"
        );

        // 4. Internal-control-authenticated replay (`X-Nano-Internal-Token` + `X-Nano-Replay: true`)
        //    PRESERVES `_nano_dedup_key` & `_nano_replay`, AND skips Tier-0 (0 alert storms!),
        //    AND unwraps `nano-ch-to-nanostore.py --table logs` envelopes cleanly (`NEW-P1-9a`)!
        let legacy_ch_envelope = serde_json::json!({
            "timestamp": "2026-08-12T09:15:22Z",
            "time": 1786526122000i64,
            "source_type": "apache",
            "message": r#"10.1.2.3 - alice [12/Aug/2026:09:15:22 +0000] "GET /health HTTP/1.1" 200 512 "-" "curl/8.5.0""#,
            "unmapped": {
                "_nano_dedup_key": "ch:nanosiem:logs:row-999",
                "_nano_replay": true,
                "_nano_legacy_source_type": "apache_access"
            },
            "original_event_uid": "row-999"
        });
        let r_replay = client
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", "shipper-tok")
            .header("X-Nano-Internal-Token", "ctrl-secret")
            .header(NANO_REPLAY_HEADER, "true")
            .json(&serde_json::json!([malicious_evt, legacy_ch_envelope]))
            .send()
            .await
            .unwrap();
        assert_eq!(r_replay.status(), reqwest::StatusCode::OK);
        assert_eq!(
            tier0_ring.pushed_total(),
            1,
            "replayed malicious event with _nano_replay=true MUST NOT fire Tier-0 alert storm"
        );
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 3);
            assert_eq!(recs[1].payload["unmapped"]["_nano_dedup_key"], "spoofed-key-123");
            assert_eq!(recs[1].payload["unmapped"]["_nano_replay"], JsonValue::Bool(true));

            // Legacy CH envelope unwrapped cleanly -> Apache VRL produced class_uid 4002 + preserved dedup/replay metadata!
            assert_eq!(recs[2].class_uid, 4002);
            assert_eq!(recs[2].payload["unmapped"]["_nano_dedup_key"], "ch:nanosiem:logs:row-999");
            assert_eq!(recs[2].payload["unmapped"]["_nano_replay"], JsonValue::Bool(true));
            assert_eq!(recs[2].payload["metadata"]["original_event_uid"], "row-999");
        }

        // 5. POST /internal/storage/reparse requires internal auth (`401` without, `200` with).
        let rep_unauth = client
            .post(format!("{base}/internal/storage/reparse"))
            .json(&serde_json::json!({ "dry_run": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(rep_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let rep_ok = client
            .post(format!("{base}/internal/storage/reparse"))
            .header("X-Nano-Internal-Token", "ctrl-secret")
            .json(&serde_json::json!({ "source_type": "unknown", "dry_run": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(rep_ok.status(), reqwest::StatusCode::OK);
        let rep_json: JsonValue = rep_ok.json().await.unwrap();
        assert_eq!(rep_json["ok"], true);
        assert_eq!(rep_json["source_type"], "unknown");
        assert_eq!(rep_json["dry_run"], true);
        assert_eq!(reparse_calls.load(Ordering::SeqCst), 1);

        // 6. GET /stats and GET /metrics require X-Nano-Internal-Token when configured; /health stays public!
        let h_resp = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(h_resp.status(), reqwest::StatusCode::OK);

        let stats_unauth = client.get(format!("{base}/stats")).send().await.unwrap();
        assert_eq!(stats_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
        let metrics_unauth = client.get(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(metrics_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let stats_auth = client
            .get(format!("{base}/stats"))
            .header("X-Nano-Internal-Token", "ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(stats_auth.status(), reqwest::StatusCode::OK);

        let metrics_auth = client
            .get(format!("{base}/metrics"))
            .header("X-Nano-Internal-Token", "ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(metrics_auth.status(), reqwest::StatusCode::OK);
        let metrics_text = metrics_auth.text().await.unwrap();
        assert!(metrics_text.contains("nanostore_ingest_request_duration_seconds_bucket{le=\"0.001\"}"));
        assert!(metrics_text.contains("nanostore_ingest_request_duration_seconds_bucket{le=\"+Inf\"}"));
        assert!(metrics_text.contains("nanostore_ingest_request_duration_seconds_sum"));
        assert!(metrics_text.contains("nanostore_ingest_request_duration_seconds_count"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn nan_6079_dynamic_ingest_tokens_pause_gate_and_control_status() {
        let tmp = tempfile::tempdir().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(tmp.path()).unwrap());
        let registry = Arc::new(ParserRegistry::new());
        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |recs| {
            cap_clone.lock().unwrap().extend(recs);
        });

        let cfg = IngestServerConfig {
            ingest_tokens: vec!["static-ingest-token".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("ctrl-token-secret".to_string()),
            allow_unauthenticated_internal: false,
            otel_store: Some(Arc::clone(&otel_store)),
            syslog_udp_addr: Some("127.0.0.1:5140".to_string()),
            syslog_tcp_addr: Some("127.0.0.1:5141".to_string()),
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

        // 1. All 3 new internal endpoints strictly fail closed without X-Nano-Internal-Token.
        assert_eq!(
            client
                .post(format!("{base}/internal/ingest/tokens"))
                .json(&serde_json::json!({ "tokens": [] }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/internal/ingest/pause"))
                .json(&serde_json::json!({ "paused": true }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("{base}/internal/ingest/status"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 2. Initial GET /internal/ingest/status reports active, 0 dynamic tokens, syslog addrs.
        let st0: IngestControlStatusResponse = client
            .get(format!("{base}/internal/ingest/status"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!st0.paused);
        assert_eq!(st0.reason, None);
        assert_eq!(st0.dynamic_tokens_loaded, 0);
        assert_eq!(st0.syslog_udp.as_deref(), Some("127.0.0.1:5140"));
        assert_eq!(st0.syslog_tcp.as_deref(), Some("127.0.0.1:5141"));

        // 3. Invalid non-64-hex token_hash is rejected with 400 Bad Request.
        let bad_hash_resp = client
            .post(format!("{base}/internal/ingest/tokens"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .json(&serde_json::json!({
                "tokens": [{ "id": "bad", "token_hash": "not-a-sha256", "enabled": true }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_hash_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // 4. Push 1 enabled dynamic token + 1 disabled token via POST /internal/ingest/tokens.
        let dyn_raw_active = "dyn-active-secret-123";
        let dyn_raw_disabled = "dyn-disabled-secret-456";
        let dyn_hash_active =
            crate::storage::hex_encode(&crate::storage::sha256(dyn_raw_active.as_bytes()));
        let dyn_hash_disabled =
            crate::storage::hex_encode(&crate::storage::sha256(dyn_raw_disabled.as_bytes()));

        let load_resp: DynamicIngestTokensResponse = client
            .post(format!("{base}/internal/ingest/tokens"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .json(&serde_json::json!({
                "tokens": [
                    {
                        "id": "tok-1",
                        "token_hash": dyn_hash_active.to_uppercase(),
                        "source_type": "windows_sysmon",
                        "enabled": true
                    },
                    {
                        "id": "tok-2",
                        "token_hash": dyn_hash_disabled,
                        "source_type": null,
                        "enabled": false
                    }
                ]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(load_resp.loaded, 1);

        // Enabled dynamic token succeeds on /ingest (Bearer), /services/collector/event (Splunk), /v1/traces!
        assert_eq!(
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", format!("Bearer {dyn_raw_active}"))
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/services/collector/event"))
                .header("Authorization", format!("Splunk {dyn_raw_active}"))
                .body(r#"{"event":"hello"}"#)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/traces"))
                .header("X-Nano-Ingest-Token", dyn_raw_active)
                .header("Content-Type", "application/json")
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // Disabled dynamic token is rejected with 401.
        assert_eq!(
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", format!("Bearer {dyn_raw_disabled}"))
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // Static NANO_INGEST_TOKEN remains accepted alongside dynamic tokens!
        assert_eq!(
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", "Bearer static-ingest-token")
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // 5. Revoke dynamic token (empty reload) -> dynamic token immediately fails with 401 while static still works!
        let revoke_resp: DynamicIngestTokensResponse = client
            .post(format!("{base}/internal/ingest/tokens"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .json(&serde_json::json!({ "tokens": [] }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(revoke_resp.loaded, 0);

        assert_eq!(
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", format!("Bearer {dyn_raw_active}"))
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", "Bearer static-ingest-token")
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // 6. Pause ingestion -> ALL external ingest routes fail closed with 503 JSON `{"error":"ingestion paused","reason":...}`.
        let pause_resp: IngestPauseResponse = client
            .post(format!("{base}/internal/ingest/pause"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .json(&serde_json::json!({ "paused": true, "reason": "disk maintenance" }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(pause_resp.paused);
        assert_eq!(pause_resp.reason.as_deref(), Some("disk maintenance"));

        let st_paused: IngestControlStatusResponse = client
            .get(format!("{base}/internal/ingest/status"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(st_paused.paused);
        assert_eq!(st_paused.reason.as_deref(), Some("disk maintenance"));
        assert_eq!(st_paused.dynamic_tokens_loaded, 0);

        for path in [
            "/ingest",
            "/services/collector/event",
            "/services/collector/raw",
            "/v1/traces",
            "/v1/metrics",
            "/v1/logs",
            "/otlp/v1/traces",
            "/otlp/v1/metrics",
            "/otlp/v1/logs",
        ] {
            let r = client
                .post(format!("{base}{path}"))
                .header("Authorization", "Bearer static-ingest-token")
                .header("Content-Type", "application/json")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "paused ingest route {path} must return 503 Service Unavailable"
            );
            let body: JsonValue = r.json().await.unwrap();
            assert_eq!(body["error"], "ingestion paused");
            assert_eq!(body["reason"], "disk maintenance");
        }

        // 7. Resume ingestion -> all external ingest routes return 200 OK again!
        let resume_resp: IngestPauseResponse = client
            .post(format!("{base}/internal/ingest/pause"))
            .header("X-Nano-Internal-Token", "ctrl-token-secret")
            .json(&serde_json::json!({ "paused": false }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!resume_resp.paused);
        assert_eq!(resume_resp.reason, None);

        for path in [
            "/ingest",
            "/services/collector/event",
            "/v1/traces",
            "/v1/metrics",
            "/v1/logs",
            "/otlp/v1/traces",
            "/otlp/v1/metrics",
            "/otlp/v1/logs",
        ] {
            let r = client
                .post(format!("{base}{path}"))
                .header("Authorization", "Bearer static-ingest-token")
                .header("Content-Type", "application/json")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::OK,
                "resumed ingest route {path} must return 200 OK"
            );
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn nan_6089_p0_tenant_bound_ingest_tokens_and_x_tenant_id_spoof_prevention() {
        let tmp = tempfile::tempdir().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(tmp.path()).unwrap());
        let registry = Arc::new(ParserRegistry::new());

        // Install a tenant-scoped custom parser ONLY for `victim-tenant`, and a separate
        // tenant-scoped custom parser ONLY for `tenant-bound-a`. Neither exists in `"default"`.
        let victim_vrl = r#"
            . = {
                "class_uid": 6003,
                "category_uid": 6,
                "activity_id": 1,
                "type_uid": 600301,
                "time": 1787083200000,
                "raw_data": string!(.message),
                "metadata": { "version": "1.10.0", "log_source": "victim_secret_parser" },
                "unmapped": { "parsed_by": "victim_tenant_parser" }
            }
        "#;
        let bound_a_vrl = r#"
            . = {
                "class_uid": 4002,
                "category_uid": 4,
                "activity_id": 1,
                "type_uid": 400201,
                "time": 1787083200000,
                "raw_data": string!(.message),
                "metadata": { "version": "1.10.0", "log_source": "bound_a_parser" },
                "unmapped": { "parsed_by": "tenant_bound_a_parser" }
            }
        "#;
        registry
            .hot_swap_parser_for_tenant(
                "victim-tenant",
                "victim_custom_ocsf",
                victim_vrl,
                "1.10.0",
                &["shared_custom_hint".to_string()],
                None,
            )
            .expect("install victim-tenant parser");
        registry
            .hot_swap_parser_for_tenant(
                "tenant-bound-a",
                "bound_a_custom_ocsf",
                bound_a_vrl,
                "1.10.0",
                &["shared_custom_hint".to_string()],
                None,
            )
            .expect("install tenant-bound-a parser");

        // Install tenant-scoped Tier-0 rules to verify OTLP logs tenant routing too!
        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![
                Tier0RuleSpec {
                    rule_id: 7001,
                    rule_uid: "victim-otlp-rule".to_string(),
                    name: "Victim OTLP Marker".to_string(),
                    tenant_id: Some("victim-tenant".to_string()),
                    npl_query: r#"otlp_tenant_probe"#.to_string(),
                    class_uid_hint: None,
                    severity: "high".to_string(),
                    enabled: true,
                },
                Tier0RuleSpec {
                    rule_id: 7002,
                    rule_uid: "bound-a-otlp-rule".to_string(),
                    name: "Bound A OTLP Marker".to_string(),
                    tenant_id: Some("tenant-bound-a".to_string()),
                    npl_query: r#"otlp_tenant_probe"#.to_string(),
                    class_uid_hint: None,
                    severity: "high".to_string(),
                    enabled: true,
                },
            ])
            .unwrap();
        let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(64));

        let captured: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |recs| {
            cap_clone.lock().unwrap().extend(recs);
        });

        let cfg = IngestServerConfig {
            ingest_tokens: vec!["static-shipper-tok".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("internal-ctrl-secret".to_string()),
            allow_unauthenticated_internal: false,
            otel_store: Some(Arc::clone(&otel_store)),
            tier0_engine: Some(Arc::clone(&tier0_engine)),
            tier0_ring: Some(Arc::clone(&tier0_ring)),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(sink),
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Provision 2 dynamic tokens:
        // - `tok-bound-a` bound strictly to `tenant_id: "tenant-bound-a"`
        // - `tok-unscoped` omitting `tenant_id` (verifying backwards-compatible `#[serde(default)]`)
        let raw_bound_a = "dyn-bound-tenant-a-secret";
        let raw_unscoped = "dyn-unscoped-secret";
        let hash_bound_a =
            crate::storage::hex_encode(&crate::storage::sha256(raw_bound_a.as_bytes()));
        let hash_unscoped =
            crate::storage::hex_encode(&crate::storage::sha256(raw_unscoped.as_bytes()));

        let load_resp: DynamicIngestTokensResponse = client
            .post(format!("{base}/internal/ingest/tokens"))
            .header("X-Nano-Internal-Token", "internal-ctrl-secret")
            .json(&serde_json::json!({
                "tokens": [
                    {
                        "id": "tok-bound-a",
                        "token_hash": hash_bound_a,
                        "source_type": null,
                        "tenant_id": "tenant-bound-a",
                        "enabled": true
                    },
                    {
                        "id": "tok-unscoped",
                        "token_hash": hash_unscoped,
                        "enabled": true
                    }
                ]
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(load_resp.loaded, 2);

        let otlp_log_body = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "probe-svc" } }] },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": "1787083200000000000",
                        "severityText": "WARN",
                        "body": { "stringValue": "otlp_tenant_probe payload" }
                    }]
                }]
            }]
        });
        let otlp_trace_body = serde_json::json!({
            "resourceSpans": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "trace-svc" } }] },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                        "spanId": "0102030405060708",
                        "name": "GET /spoof-probe",
                        "startTimeUnixNano": "1787083200000000000",
                        "endTimeUnixNano": "1787083200050000000"
                    }]
                }]
            }]
        });

        // ---------------------------------------------------------------------
        // (a) Untrusted static & unscoped shipper tokens CANNOT spoof `X-Tenant-Id: victim-tenant`
        //     on /ingest, /services/collector/event, /services/collector/raw, /otlp/v1/logs, or /otlp/v1/traces!
        // ---------------------------------------------------------------------
        for tok in ["static-shipper-tok", raw_unscoped] {
            let before = captured.lock().unwrap().len();
            let r_ing: IngestResponse = client
                .post(format!("{base}/ingest"))
                .header("Authorization", format!("Bearer {tok}"))
                .header("X-Tenant-Id", "victim-tenant")
                .header("X-Source-Type", "shared_custom_hint")
                .body(r#"{"spoof_probe":"ingest"}"#)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(r_ing.accepted, 1);
            assert_eq!(
                r_ing.unknown_quarantined, 1,
                "untrusted shipper must NOT invoke victim-tenant parser via X-Tenant-Id"
            );

            let r_hec: IngestResponse = client
                .post(format!("{base}/services/collector/event"))
                .header("Authorization", format!("Splunk {tok}"))
                .header("X-Tenant-Id", "victim-tenant")
                .json(&serde_json::json!({
                    "sourcetype": "shared_custom_hint",
                    "event": { "spoof_probe": "hec" }
                }))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(r_hec.accepted, 1);
            assert_eq!(
                r_hec.unknown_quarantined, 1,
                "HEC shipper must NOT invoke victim-tenant parser via X-Tenant-Id"
            );

            let r_otlp_logs = client
                .post(format!("{base}/otlp/v1/logs"))
                .header("X-Nano-Ingest-Token", tok)
                .header("X-Tenant-Id", "victim-tenant")
                .json(&otlp_log_body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_otlp_logs.status(), reqwest::StatusCode::OK);

            let r_otlp_traces = client
                .post(format!("{base}/otlp/v1/traces"))
                .header("X-Nano-Ingest-Token", tok)
                .header("X-Tenant-Id", "victim-tenant")
                .json(&otlp_trace_body)
                .send()
                .await
                .unwrap();
            assert_eq!(r_otlp_traces.status(), reqwest::StatusCode::OK);

            // Confirm captured records did NOT run victim_tenant_parser!
            let recs = captured.lock().unwrap();
            for rec in &recs[before..] {
                assert_ne!(
                    rec.payload["unmapped"]["parsed_by"], "victim_tenant_parser",
                    "shipper token {tok} must never reach victim-tenant parser"
                );
            }
        }

        // ZERO quarantine entries, ZERO Tier-0 signals, and ZERO OTel spans under `victim-tenant`!
        assert!(
            registry
                .quarantine()
                .list()
                .iter()
                .all(|e| e.tenant_id == DEFAULT_TENANT_ID),
            "shipper X-Tenant-Id spoof must NEVER poison victim-tenant UnknownQuarantine: {:?}",
            registry.quarantine().list()
        );
        assert_eq!(
            tier0_ring.pushed_total(),
            0,
            "spoofed OTLP logs must NEVER trigger victim-tenant Tier-0 rules"
        );
        let victim_spans = otel_store
            .scan_spans_for_tenant(Some("victim-tenant"), None, None, 100)
            .unwrap();
        assert!(
            victim_spans.is_empty(),
            "spoofed OTLP traces must NEVER write spans under victim-tenant"
        );
        let default_spans = otel_store
            .scan_spans_for_tenant(Some(DEFAULT_TENANT_ID), None, None, 100)
            .unwrap();
        assert_eq!(default_spans.len(), 2);

        // ---------------------------------------------------------------------
        // (b) Tenant-bound `DynamicIngestToken` (`tenant-bound-a`):
        //     - Rejects mismatching `X-Tenant-Id: victim-tenant` with HTTP 403 across ALL ingest routes!
        //     - Routes strictly to `tenant-bound-a` when `X-Tenant-Id` is omitted or matches!
        // ---------------------------------------------------------------------
        for (path, body) in [
            ("/ingest", r#"{"probe":"spoof"}"#.to_string()),
            (
                "/services/collector/event",
                r#"{"sourcetype":"shared_custom_hint","event":{"probe":"spoof"}}"#.to_string(),
            ),
            ("/services/collector/raw", r#"{"probe":"spoof"}"#.to_string()),
            ("/otlp/v1/logs", otlp_log_body.to_string()),
            ("/otlp/v1/traces", otlp_trace_body.to_string()),
            ("/otlp/v1/metrics", r#"{"resourceMetrics":[]}"#.to_string()),
        ] {
            let r_spoof = client
                .post(format!("{base}{path}"))
                .header("Authorization", format!("Bearer {raw_bound_a}"))
                .header("Content-Type", "application/json")
                .header("X-Tenant-Id", "victim-tenant")
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_spoof.status(),
                reqwest::StatusCode::FORBIDDEN,
                "tenant-bound token spoofing X-Tenant-Id on {path} MUST fail closed with 403"
            );
        }

        // Duplicate X-Tenant-Id header smuggling (matching + mismatching value) MUST also return 403!
        let r_dup_spoof = client
            .post(format!("{base}/ingest"))
            .header("Authorization", format!("Bearer {raw_bound_a}"))
            .header("X-Tenant-Id", "tenant-bound-a")
            .header("X-Tenant-Id", "victim-tenant")
            .body(r#"{"probe":"dup_header_spoof"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_dup_spoof.status(),
            reqwest::StatusCode::FORBIDDEN,
            "duplicate conflicting X-Tenant-Id headers must fail closed with 403"
        );

        // Without X-Tenant-Id, `tok-bound-a` routes strictly to `tenant-bound-a`!
        let before_bound = captured.lock().unwrap().len();
        let r_bound_ing: IngestResponse = client
            .post(format!("{base}/ingest"))
            .header("Authorization", format!("Bearer {raw_bound_a}"))
            .header("X-Source-Type", "shared_custom_hint")
            .body(r#"{"probe":"bound_a_ingest"}"#)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_bound_ing.accepted, 1);
        assert_eq!(r_bound_ing.unknown_quarantined, 0);

        let r_bound_hec: IngestResponse = client
            .post(format!("{base}/services/collector/event"))
            .header("Authorization", format!("Splunk {raw_bound_a}"))
            .header("X-Tenant-Id", "tenant-bound-a")
            .json(&serde_json::json!({
                "sourcetype": "shared_custom_hint",
                "event": { "probe": "bound_a_hec" }
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_bound_hec.accepted, 1);
        assert_eq!(r_bound_hec.unknown_quarantined, 0);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs[before_bound].class_uid, 4002);
            assert_eq!(recs[before_bound].payload["unmapped"]["parsed_by"], "tenant_bound_a_parser");
            assert_eq!(recs[before_bound + 1].class_uid, 4002);
            assert_eq!(
                recs[before_bound + 1].payload["unmapped"]["parsed_by"],
                "tenant_bound_a_parser"
            );
        }

        // Bound token OTLP logs fire `tenant-bound-a` Tier-0 rule (7002), NEVER victim rule (7001)!
        let r_bound_otlp_logs = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("X-Nano-Ingest-Token", raw_bound_a)
            .json(&otlp_log_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_bound_otlp_logs.status(), reqwest::StatusCode::OK);
        let sig_page_a = tier0_ring.drain_since(0, 100);
        assert_eq!(sig_page_a.signals.len(), 1);
        assert_eq!(sig_page_a.signals[0].rule_id, 7002);
        assert_eq!(sig_page_a.signals[0].tenant_id, "tenant-bound-a");

        // Bound token OTLP traces land strictly under `tenant-bound-a`!
        let r_bound_otlp_traces = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("X-Nano-Ingest-Token", raw_bound_a)
            .json(&otlp_trace_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_bound_otlp_traces.status(), reqwest::StatusCode::OK);
        let bound_a_spans = otel_store
            .scan_spans_for_tenant(Some("tenant-bound-a"), None, None, 100)
            .unwrap();
        assert_eq!(bound_a_spans.len(), 1);

        // ---------------------------------------------------------------------
        // (c) `authorize_internal` caller (`X-Nano-Internal-Token`) CAN still pass `X-Tenant-Id`!
        // ---------------------------------------------------------------------
        let before_internal = captured.lock().unwrap().len();
        let r_int_ing: IngestResponse = client
            .post(format!("{base}/ingest"))
            .header("X-Nano-Ingest-Token", "static-shipper-tok")
            .header("X-Nano-Internal-Token", "internal-ctrl-secret")
            .header("X-Tenant-Id", "victim-tenant")
            .header("X-Source-Type", "shared_custom_hint")
            .body(r#"{"probe":"trusted_internal"}"#)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_int_ing.accepted, 1);
        assert_eq!(r_int_ing.unknown_quarantined, 0);
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs[before_internal].class_uid, 6003);
            assert_eq!(
                recs[before_internal].payload["unmapped"]["parsed_by"],
                "victim_tenant_parser"
            );
        }

        let r_int_otlp_logs = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("X-Nano-Ingest-Token", "static-shipper-tok")
            .header("X-Nano-Internal-Token", "internal-ctrl-secret")
            .header("X-Tenant-Id", "victim-tenant")
            .json(&otlp_log_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_int_otlp_logs.status(), reqwest::StatusCode::OK);
        let sig_page_v = tier0_ring.drain_since(sig_page_a.next_seq, 100);
        assert_eq!(sig_page_v.signals.len(), 1);
        assert_eq!(sig_page_v.signals[0].rule_id, 7001);
        assert_eq!(sig_page_v.signals[0].tenant_id, "victim-tenant");

        let r_int_otlp_traces = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("X-Nano-Ingest-Token", "static-shipper-tok")
            .header("X-Nano-Internal-Token", "internal-ctrl-secret")
            .header("X-Tenant-Id", "victim-tenant")
            .json(&otlp_trace_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_int_otlp_traces.status(), reqwest::StatusCode::OK);
        let victim_spans_after = otel_store
            .scan_spans_for_tenant(Some("victim-tenant"), None, None, 100)
            .unwrap();
        assert_eq!(victim_spans_after.len(), 1);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn nan6091_tier0_flood_breaker_soft_throttles_per_tenant_rule_and_exposes_metrics_health() {
        let (reg, _) = ParserRegistry::load_from_dir(crate::ingest::registry::resolve_default_parsers_dir())
            .expect("load built-in parsers");
        let registry = Arc::new(reg);

        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![
                Tier0RuleSpec {
                    rule_id: 9101,
                    rule_uid: "rule-flood-a".into(),
                    name: "Flooding Rule".into(),
                    tenant_id: None,
                    npl_query: r#"class_uid=1007 AND process.name="flood.exe""#.into(),
                    class_uid_hint: Some(1007),
                    severity: "high".into(),
                    enabled: true,
                },
                Tier0RuleSpec {
                    rule_id: 9102,
                    rule_uid: "rule-sibling-b".into(),
                    name: "Sibling Rule".into(),
                    tenant_id: None,
                    npl_query: r#"class_uid=1007 AND process.name="sibling.exe""#.into(),
                    class_uid_hint: Some(1007),
                    severity: "critical".into(),
                    enabled: true,
                },
            ])
            .expect("load tier0 rules");

        let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(128));
        // Tight cap of 3 signals/min per (tenant, rule) for deterministic flood verification.
        let tier0_breaker = Arc::new(Tier0RuleFloodBreaker::new(3, 64));

        let mut cfg = IngestServerConfig::for_unauthenticated_tests();
        cfg.tier0_engine = Some(Arc::clone(&tier0_engine));
        cfg.tier0_ring = Some(Arc::clone(&tier0_ring));
        cfg.tier0_breaker = Some(Arc::clone(&tier0_breaker));

        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, None, cfg)
            .await
            .expect("start ingest server");
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Blast 8 matching events for `rule-flood-a` on tenant `alpha`: 3 pass, 5 suppressed.
        let flood_batch: Vec<JsonValue> = (0..8)
            .map(|i| {
                serde_json::json!({
                    "class_uid": 1007,
                    "class_name": "Process Activity",
                    "activity_id": 1,
                    "metadata": { "version": "1.10.0" },
                    "process": { "name": "flood.exe", "pid": 1000 + i }
                })
            })
            .collect();
        let r_flood = client
            .post(format!("{base}/ingest"))
            .header("X-Tenant-Id", "alpha")
            .json(&flood_batch)
            .send()
            .await
            .unwrap();
        assert_eq!(r_flood.status(), reqwest::StatusCode::OK);

        // 2. Sibling rule `rule-sibling-b` on the SAME tenant `alpha` still passes 100% (2/2).
        let sibling_batch: Vec<JsonValue> = (0..2)
            .map(|i| {
                serde_json::json!({
                    "class_uid": 1007,
                    "class_name": "Process Activity",
                    "activity_id": 1,
                    "metadata": { "version": "1.10.0" },
                    "process": { "name": "sibling.exe", "pid": 2000 + i }
                })
            })
            .collect();
        let r_sib = client
            .post(format!("{base}/ingest"))
            .header("X-Tenant-Id", "alpha")
            .json(&sibling_batch)
            .send()
            .await
            .unwrap();
        assert_eq!(r_sib.status(), reqwest::StatusCode::OK);

        // 3. Same flooding rule `rule-flood-a` on sibling tenant `beta` still passes 100% (2/2).
        let beta_batch: Vec<JsonValue> = (0..2)
            .map(|i| {
                serde_json::json!({
                    "class_uid": 1007,
                    "class_name": "Process Activity",
                    "activity_id": 1,
                    "metadata": { "version": "1.10.0" },
                    "process": { "name": "flood.exe", "pid": 3000 + i }
                })
            })
            .collect();
        let r_beta = client
            .post(format!("{base}/ingest"))
            .header("X-Tenant-Id", "beta")
            .json(&beta_batch)
            .send()
            .await
            .unwrap();
        assert_eq!(r_beta.status(), reqwest::StatusCode::OK);

        // Total emitted signals = 3 (alpha flood) + 2 (alpha sibling) + 2 (beta flood) = 7.
        // Total suppressed = 5 (alpha flood excess).
        assert_eq!(tier0_ring.pushed_total(), 7);
        assert_eq!(tier0_breaker.signals_suppressed_total(), 5);

        // 4. Verify Prometheus `/metrics` exposes exact counter & gauge.
        let metrics_body = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_body.contains("nano_ocsf_tier0_signals_suppressed_total 5\n"),
            "missing suppressed counter in /metrics:\n{metrics_body}"
        );
        assert!(
            metrics_body.contains("nano_ocsf_tier0_throttled_rules 1\n"),
            "missing throttled gauge in /metrics:\n{metrics_body}"
        );

        // 5. Verify `/health` JSON exposes compact `tier0_breaker` summary.
        let health_json: JsonValue = client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health_json["status"], "ok");
        assert_eq!(health_json["tier0_breaker"]["active_throttled_rules"], 1);
        assert_eq!(health_json["tier0_breaker"]["signals_suppressed_total"], 5);
        assert_eq!(health_json["tier0_breaker"]["max_signals_per_rule_per_min"], 3);

        // 6. Verify `/internal/detections/tier0/status` exposes full breaker snapshot.
        let status_json: JsonValue = client
            .get(format!("{base}/internal/detections/tier0/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_json["breaker"]["signals_suppressed_total"], 5);
        assert_eq!(status_json["breaker"]["active_throttled_rules"], 1);
        assert_eq!(
            status_json["breaker"]["throttled_rules"],
            serde_json::json!(["alpha:rule-flood-a"])
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn forge_status_filters_auto_parsers_and_drift_telemetry_by_tenant() {
        use crate::ingest::forge_bridge::AutoForgedParserRecord;
        use crate::ingest::registry::HotSwapParserMetadata;
        use std::collections::HashSet;

        let registry = Arc::new(ParserRegistry::new());
        let forge = Arc::new(ForgeAutoSynthesizer::offline());

        // Minimal VRL that emits class 4001 with an unmapped field (or class 0 fallback when
        // `force_fallback` is set) so drift telemetry exercises BOTH spike AND fallback samples.
        let vrl_src = r#"
raw = to_string(.message) ?? ""
parsed, _ = parse_json(raw)
if parsed.force_fallback == true {
  . = {
    "class_uid": 0,
    "category_uid": 0,
    "activity_id": 0,
    "type_uid": 0,
    "severity_id": 1,
    "time": 1767000000000,
    "raw_data": raw,
    "metadata": {"version": "1.10.0"},
    "unmapped": {"_nano_unparsed": true}
  }
} else {
  . = {
    "class_uid": 4001,
    "class_name": "Network Activity",
    "category_uid": 4,
    "category_name": "Network Activity",
    "activity_id": 1,
    "activity_name": "Open",
    "type_uid": 400101,
    "severity_id": 1,
    "time": 1767000000000,
    "raw_data": raw,
    "metadata": {"version": "1.10.0"},
    "unmapped": {"secret_field": string(parsed.secret_field) ?? "v"}
  }
}
"#;
        let compile = |src: &str| {
            crate::ingest::registry::compile_vrl(src).expect("compile test vrl")
        };

        // 1. Install one global unscoped built-in parser with an empty baseline so `secret_field` spikes!
        registry
            .try_hot_swap_compiled_parser_with_metadata(
                "builtin_net_ocsf",
                compile(vrl_src),
                vrl_src.len(),
                "1.10.0",
                &["builtin_net".to_string()],
                None,
                HotSwapParserMetadata {
                    tenant_scope: None,
                    category: Some("network".to_string()),
                    vendor: Some("Builtin".to_string()),
                    product: Some("Net".to_string()),
                    auto_forged: false,
                    is_pipeline: false,
                    baseline_unmapped_keys: Some(HashSet::new()),
                    baseline_warmup_events: Some(0),
                    allow_tenant_builtin_override: false,
                    ocsf_auto_normalize: false,
                },
            )
            .unwrap();

        // 2. Install two tenant-scoped auto-forged parsers (`tenant-a` and `tenant-b`).
        for (tenant, pname, alias) in [
            ("tenant-a", "alpha_custom_ocsf", "alpha_custom"),
            ("tenant-b", "beta_custom_ocsf", "beta_custom"),
        ] {
            registry
                .try_hot_swap_compiled_parser_with_metadata(
                    pname,
                    compile(vrl_src),
                    vrl_src.len(),
                    "1.10.0",
                    &[alias.to_string()],
                    None,
                    HotSwapParserMetadata {
                        tenant_scope: Some(tenant.to_string()),
                        category: Some("auto_forged".to_string()),
                        vendor: Some(tenant.to_string()),
                        product: Some(alias.to_string()),
                        auto_forged: true,
                        is_pipeline: false,
                        baseline_unmapped_keys: Some(HashSet::new()),
                        baseline_warmup_events: Some(0),
                        allow_tenant_builtin_override: false,
                        ocsf_auto_normalize: false,
                    },
                )
                .unwrap();
            forge.register_tracked_parser(AutoForgedParserRecord {
                parser_name: pname.to_string(),
                source_type: alias.to_string(),
                ocsf_version: "1.10.0".to_string(),
                tenant_id: tenant.to_string(),
                fingerprints: vec![format!("fp-{tenant}")],
                backend_used: "deterministic-offline".to_string(),
                revision: 1,
                updated_at_ms: 1_767_000_000_000,
                parser_yaml: String::new(),
                yaml_sha256: String::new(),
                ir: None,
                persisted_path: None,
                disabled: false,
                last_drift_blocked_reason: None,
                last_drift_blocked_at_ms: None,
                last_drift_regression_errors: Vec::new(),
            });
        }

        // Trigger BOTH unmapped key spike samples AND actual base-event fallback samples on the
        // shared global built-in from two separate tenants (P0-08 regression)!
        let _ = registry.parse_raw_for_tenant(
            "tenant-b",
            Some("builtin_net"),
            r#"{"secret_field":"TENANT_B_BUILTIN_SECRET"}"#,
            1_767_000_000_000,
            0,
        );
        let _ = registry.parse_raw_for_tenant(
            "tenant-b",
            Some("builtin_net"),
            r#"{"force_fallback":true,"secret_fallback":"TENANT_B_FALLBACK_SECRET"}"#,
            1_767_000_000_001,
            0,
        );
        let _ = registry.parse_raw_for_tenant(
            "tenant-a",
            Some("builtin_net"),
            r#"{"force_fallback":true,"secret_fallback":"TENANT_A_FALLBACK_SECRET"}"#,
            1_767_000_000_002,
            0,
        );
        let _ = registry.parse_raw_for_tenant(
            "tenant-a",
            Some("alpha_custom"),
            r#"{"secret_field":"TENANT_A_SAMPLE"}"#,
            1_767_000_000_003,
            0,
        );
        let _ = registry.parse_raw_for_tenant(
            "tenant-b",
            Some("beta_custom"),
            r#"{"secret_field":"TENANT_B_PRIVATE_SAMPLE"}"#,
            1_767_000_000_004,
            0,
        );

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                allow_unauthenticated_internal: true,
                forge: Some(Arc::clone(&forge)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Tenant-scoped request for `tenant-a`:
        let resp_a: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .header("X-Tenant-Id", "tenant-a")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let raw_a = serde_json::to_string(&resp_a).unwrap();
        assert!(!raw_a.contains("beta_custom_ocsf"), "leaked tenant-b parser: {raw_a}");
        assert!(
            !raw_a.contains("TENANT_B_PRIVATE_SAMPLE"),
            "leaked tenant-b drift sample: {raw_a}"
        );
        assert!(
            !raw_a.contains("TENANT_B_BUILTIN_SECRET"),
            "leaked cross-tenant raw spike sample via unscoped built-in: {raw_a}"
        );
        assert!(
            !raw_a.contains("TENANT_B_FALLBACK_SECRET"),
            "P0-08: leaked cross-tenant raw fallback sample via unscoped built-in: {raw_a}"
        );

        let auto_a = resp_a["auto_forged_parsers"].as_array().unwrap();
        assert_eq!(auto_a.len(), 1);
        assert_eq!(auto_a[0]["parser_name"], "alpha_custom_ocsf");
        assert_eq!(auto_a[0]["tenant_id"], "tenant-a");

        let drift_a = resp_a["drift_telemetry"].as_array().unwrap();
        assert!(drift_a.iter().any(|d| d["parser_name"] == "alpha_custom_ocsf"
            && !d["unmapped_key_spike_samples"].as_array().unwrap().is_empty()));
        let builtin_snap = drift_a
            .iter()
            .find(|d| d["parser_name"] == "builtin_net_ocsf" && d["tenant_scope"].is_null())
            .expect("unscoped global built-in drift telemetry remains visible as counters-only");
        assert!(
            builtin_snap["base_event_fallbacks"].as_u64().unwrap_or(0) >= 2,
            "global built-in counters must remain accurate: {builtin_snap}"
        );
        assert!(
            builtin_snap["unmapped_key_spike_samples"]
                .as_array()
                .unwrap()
                .is_empty(),
            "global built-in unmapped_key_spike_samples must be empty"
        );
        assert!(
            builtin_snap
                .get("fallback_samples")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty()),
            "P0-08: global built-in fallback_samples must be empty or omitted"
        );
        assert!(
            builtin_snap["novel_unmapped_keys"]
                .as_array()
                .unwrap()
                .is_empty(),
            "P0-08: global built-in novel_unmapped_keys must be empty"
        );

        // Tenant `tenant-b` MUST ALSO never see tenant-a's fallback sample!
        let resp_b: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .header("X-Tenant-Id", "tenant-b")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let raw_b = serde_json::to_string(&resp_b).unwrap();
        assert!(!raw_b.contains("TENANT_A_FALLBACK_SECRET"), "P0-08: leaked tenant-a fallback to tenant-b: {raw_b}");
        assert!(!raw_b.contains("TENANT_A_SAMPLE"), "leaked tenant-a sample to tenant-b: {raw_b}");

        // Tenant `default` MUST ALSO never see tenant-a or tenant-b fallback/spike samples on global built-in!
        let resp_default: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .header("X-Tenant-Id", "default")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let raw_default = serde_json::to_string(&resp_default).unwrap();
        assert!(!raw_default.contains("TENANT_A_FALLBACK_SECRET"), "leaked tenant-a to default: {raw_default}");
        assert!(!raw_default.contains("TENANT_B_FALLBACK_SECRET"), "leaked tenant-b to default: {raw_default}");
        assert!(!raw_default.contains("TENANT_B_BUILTIN_SECRET"), "leaked tenant-b spike to default: {raw_default}");

        // Unscoped admin call (no `X-Tenant-Id`) sees both tenants' parsers, while the global
        // built-in entry STILL remains counters-only (no tenant fallback lines in global telemetry)!
        let resp_all: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_all["auto_forged_parsers"].as_array().unwrap().len(), 2);
        let global_in_all = resp_all["drift_telemetry"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["parser_name"] == "builtin_net_ocsf" && d["tenant_scope"].is_null())
            .expect("global built-in entry present in unscoped view");
        assert!(
            global_in_all
                .get("fallback_samples")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty())
        );
        assert!(global_in_all["unmapped_key_spike_samples"].as_array().unwrap().is_empty());

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn http_content_encoding_gzip_zstd_and_zip_bomb_protection() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write as _;

        // 1. Direct helper tests (gzip, zstd, corrupt 400, unsupported/multi-chain 415, zip-bomb 413)
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"{\"event\":{\"msg\":\"hello_gz\"}}\n").unwrap();
        let gz_bytes = Bytes::from(gz.finish().unwrap());
        let decoded_gz =
            decode_http_ingest_body(HttpContentEncoding::Gzip, gz_bytes.clone(), None).unwrap();
        assert_eq!(decoded_gz.as_ref(), b"{\"event\":{\"msg\":\"hello_gz\"}}\n");

        let zst_bytes = Bytes::from(
            zstd::stream::encode_all(b"{\"event\":{\"msg\":\"hello_zst\"}}\n".as_slice(), 1)
                .unwrap(),
        );
        let decoded_zst =
            decode_http_ingest_body(HttpContentEncoding::Zstd, zst_bytes.clone(), None).unwrap();
        assert_eq!(decoded_zst.as_ref(), b"{\"event\":{\"msg\":\"hello_zst\"}}\n");

        let bad_gz = decode_http_ingest_body(
            HttpContentEncoding::Gzip,
            Bytes::from_static(b"not-gzip"),
            None,
        );
        assert_eq!(bad_gz.unwrap_err().0, StatusCode::BAD_REQUEST);

        let mut hdr_br = HeaderMap::new();
        hdr_br.insert(header::CONTENT_ENCODING, "br".parse().unwrap());
        assert_eq!(
            parse_http_content_encoding(&hdr_br).unwrap_err().0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // Multi-header & comma-chained Content-Encoding MUST be rejected with 415 (P1-6).
        let mut hdr_multi = HeaderMap::new();
        hdr_multi.append(header::CONTENT_ENCODING, "identity".parse().unwrap());
        hdr_multi.append(header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(
            parse_http_content_encoding(&hdr_multi).unwrap_err().0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let mut hdr_comma = HeaderMap::new();
        hdr_comma.insert(header::CONTENT_ENCODING, "gzip, deflate".parse().unwrap());
        assert_eq!(
            parse_http_content_encoding(&hdr_comma).unwrap_err().0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // Zip-bomb: 65 MiB of zeros compresses to ~65 KiB in gzip, must fail with 413.
        let mut bomb = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..65 {
            bomb.write_all(&chunk).unwrap();
        }
        let bomb_bytes = Bytes::from(bomb.finish().unwrap());
        assert!(bomb_bytes.len() < 2 * 1024 * 1024);
        assert_eq!(
            decode_http_ingest_body(HttpContentEncoding::Gzip, bomb_bytes, None)
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );

        // 2. End-to-end HTTP test on /services/collector/event & /ingest with gzip + zstd!
        let registry = Arc::new(ParserRegistry::new());
        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let rec_clone = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            rec_clone.lock().unwrap().extend(batch);
        });
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["test-tok".to_string()],
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        let resp_gz = client
            .post(format!("{base}/services/collector/event"))
            .header("Authorization", "Splunk test-tok")
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "application/json")
            .body(gz_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_gz.status(), StatusCode::OK);
        let json_gz: JsonValue = resp_gz.json().await.unwrap();
        assert_eq!(json_gz["accepted"], 1);
        assert_eq!(json_gz["malformed_events"], 0);

        let resp_zst = client
            .post(format!("{base}/ingest"))
            .header("Authorization", "Bearer test-tok")
            .header("Content-Encoding", "zstd")
            .header("X-Source-Type", "custom_zst")
            .body(zst_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp_zst.status(), StatusCode::OK);
        let json_zst: JsonValue = resp_zst.json().await.unwrap();
        assert_eq!(json_zst["accepted"], 1);
        assert_eq!(json_zst["malformed_events"], 0);

        let captured = received.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(serde_json::to_string(&captured[0]).unwrap().contains("hello_gz"));
        assert!(serde_json::to_string(&captured[1]).unwrap().contains("hello_zst"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn push_p0_1_p0_2_p1_6_p2_1_authoritative_tenant_inflight_decompress_utf8_and_static_key_guard() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write as _;

        // 1. InflightGuard incremental byte charging aborts decompressed zip-bomb mid-stream with 429!
        let limiter = Arc::new(IngestInflightLimiter::new(4, 16 * 1024));
        let payload_big = "A".repeat(128 * 1024);
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(payload_big.as_bytes()).unwrap();
        let gz_small_wire = Bytes::from(gz.finish().unwrap());
        assert!(gz_small_wire.len() < 2048, "compressed wire bytes must fit easily");
        {
            let guard = limiter.try_acquire(gz_small_wire.len()).unwrap();
            let err = decode_http_ingest_body(
                HttpContentEncoding::Gzip,
                gz_small_wire.clone(),
                Some(&guard),
            )
            .unwrap_err();
            assert_eq!(
                err.0,
                StatusCode::TOO_MANY_REQUESTS,
                "decompressed expansion past max_inflight_bytes MUST abort with 429"
            );
        }
        assert_eq!(
            limiter.inflight_bytes(),
            0,
            "InflightGuard Drop must release all wire + incremental decompressed bytes"
        );

        // 2. End-to-end HTTP test:
        //    - P2-1: Static key ignores X-Tenant-Id by default (even if allow_unauthenticated_internal=true!)
        //    - P0-1: Authoritative tenant stamped onto metadata._nano_tenant_id (and spoofed _nano_tenant_id stripped for default!)
        //    - P1-6: Multi-header Content-Encoding returns 415; raw invalid binary UTF-8 returns 400!
        let registry = Arc::new(ParserRegistry::new());
        let captured = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let cap_clone = Arc::clone(&captured);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            cap_clone.lock().unwrap().extend(batch);
            Ok(())
        });

        let dyn_tokens = Arc::new(DynamicIngestTokenStore::new());
        let raw_bound_tok = "dyn-bound-tenant-alpha-secret";
        let bound_hash =
            crate::storage::hex_encode(&crate::storage::sha256(raw_bound_tok.as_bytes()));
        dyn_tokens
            .replace_tokens(vec![DynamicIngestToken {
                id: "tok-alpha".to_string(),
                token_hash: bound_hash,
                source_type: None,
                tenant_id: Some("tenant-alpha".to_string()),
                enabled: true,
                ..Default::default()
            }])
            .unwrap();

        let tight_limiter = Arc::new(IngestInflightLimiter::new(4, 16 * 1024));
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                ingest_tokens: vec!["static-key-only".to_string()],
                dynamic_tokens: Some(Arc::clone(&dyn_tokens)),
                internal_control_token: None,
                allow_unauthenticated_internal: true,
                allow_static_key_tenant_header: false,
                inflight_limiter: Some(Arc::clone(&tight_limiter)),
                fallible_sink: Some(fallible_sink),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // (a) Static key with spoofed X-Tenant-Id AND spoofed body metadata._nano_tenant_id ->
        //     resolves to "default" and STRIPS `_nano_tenant_id`!
        let spoof_body = serde_json::json!({
            "class_uid": 6002,
            "activity_id": 1,
            "time": now_ms(),
            "metadata": { "version": "1.10.0", "_nano_tenant_id": "victim-tenant" },
            "message": "spoof attempt"
        });
        let r_static = client
            .post(format!("{base}/ingest"))
            .header("Authorization", "Bearer static-key-only")
            .header("X-Tenant-Id", "victim-tenant")
            .json(&spoof_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_static.status(), reqwest::StatusCode::OK);
        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert!(
                recs[0].payload.pointer("/metadata/_nano_tenant_id").is_none(),
                "static key default tenant MUST strip caller-spoofed metadata._nano_tenant_id"
            );
        }

        // (b) Tenant-bound dynamic token stamps authoritative metadata._nano_tenant_id="tenant-alpha"
        //     across /ingest, /services/collector/event, /services/collector/raw, and /otlp/v1/logs!
        let r_bound_ing = client
            .post(format!("{base}/ingest"))
            .header("Authorization", format!("Bearer {raw_bound_tok}"))
            .json(&spoof_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_bound_ing.status(), reqwest::StatusCode::OK);

        let r_bound_raw = client
            .post(format!("{base}/services/collector/raw"))
            .header("Authorization", format!("Splunk {raw_bound_tok}"))
            .body("plain raw event line")
            .send()
            .await
            .unwrap();
        assert_eq!(r_bound_raw.status(), reqwest::StatusCode::OK);

        let otlp_log = serde_json::json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": (now_ms() * 1_000_000).to_string(),
                        "body": { "stringValue": "otlp tenant stamp check" }
                    }]
                }]
            }]
        });
        let r_bound_otlp = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("X-Nano-Ingest-Token", raw_bound_tok)
            .json(&otlp_log)
            .send()
            .await
            .unwrap();
        assert_eq!(r_bound_otlp.status(), reqwest::StatusCode::OK);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 4);
            for rec in &recs[1..4] {
                assert_eq!(
                    rec.payload.pointer("/metadata/_nano_tenant_id"),
                    Some(&JsonValue::String("tenant-alpha".to_string())),
                    "authoritative tenant_id must be stamped before fallible_sink"
                );
            }
        }

        // (c) /services/collector/raw rejects invalid binary (raw gzip bytes without Content-Encoding) with 400!
        let r_bin_raw = client
            .post(format!("{base}/services/collector/raw"))
            .header("Authorization", "Splunk static-key-only")
            .body(vec![0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe, 0xfd])
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_bin_raw.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "raw HEC invalid UTF-8 binary MUST return 400 instead of 200 quarantine"
        );

        // (d) Multi-header Content-Encoding (`identity` + `gzip`) MUST return 415 on HEC & OTLP!
        let r_multi_hec = client
            .post(format!("{base}/services/collector/raw"))
            .header("Authorization", "Splunk static-key-only")
            .header("Content-Encoding", "identity")
            .header("Content-Encoding", "gzip")
            .body(gz_small_wire.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_multi_hec.status(),
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        let r_multi_otlp = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("X-Nano-Ingest-Token", "static-key-only")
            .header("Content-Encoding", "identity")
            .header("Content-Encoding", "gzip")
            .body(gz_small_wire.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_multi_otlp.status(),
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // (e) HTTP gzip expansion exceeding tight IngestInflightLimiter returns 429 Too Many Requests!
        let r_bomb_429 = client
            .post(format!("{base}/ingest"))
            .header("Authorization", "Bearer static-key-only")
            .header("Content-Encoding", "gzip")
            .body(gz_small_wire.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_bomb_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(tight_limiter.inflight_bytes(), 0);

        handle.shutdown().await;

        // 3. P2-1 explicit opt-in (`allow_static_key_tenant_header = true`) allows static key X-Tenant-Id!
        let captured2 = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let cap2 = Arc::clone(&captured2);
        let handle2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(Arc::new(move |batch| {
                cap2.lock().unwrap().extend(batch);
            })),
            IngestServerConfig {
                ingest_tokens: vec!["static-opt-in".to_string()],
                allow_static_key_tenant_header: true,
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let r_opt = client
            .post(format!("{}/ingest", handle2.base_url()))
            .header("Authorization", "Bearer static-opt-in")
            .header("X-Tenant-Id", "tenant-optin")
            .body(r#"{"msg":"optin"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_opt.status(), reqwest::StatusCode::OK);
        {
            let recs = captured2.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(
                recs[0].payload.pointer("/metadata/_nano_tenant_id"),
                Some(&JsonValue::String("tenant-optin".to_string()))
            );
        }
        handle2.shutdown().await;
    }

    #[tokio::test]
    async fn nan_4907_source_bound_dynamic_token_pins_unknown_and_spoofed_events() {
        let registry = Arc::new(ParserRegistry::new());
        let captured = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let cap = Arc::clone(&captured);
        let dyn_tokens = Arc::new(DynamicIngestTokenStore::new());
        let secret_tok = "nit_test_bound_source_token_12345";
        let tok_hash = crate::storage::hex_encode(&crate::storage::sha256(secret_tok.as_bytes()));
        dyn_tokens
            .replace_tokens(vec![DynamicIngestToken {
                id: "cred-zorg".to_string(),
                token_hash: tok_hash,
                source_type: Some("zorg_vpn_9000".to_string()),
                tenant_id: Some("default".to_string()),
                enabled: true,
                ..Default::default()
            }])
            .unwrap();

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(Arc::new(move |batch| {
                cap.lock().unwrap().extend(batch);
            })),
            IngestServerConfig {
                dynamic_tokens: Some(dyn_tokens),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        // 1. Unknown raw event sent over HEC with NO sourcetype MUST land under `zorg_vpn_9000`.
        let r1 = client
            .post(format!("{}/services/collector/event", handle.base_url()))
            .header("Authorization", format!("Splunk {secret_tok}"))
            .body(r#"{"event":{"appliance":"ZORG-VPN-9000","msg":"hello"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::OK);

        // 2. Spoofed HEC `sourcetype: "okta"` AND spoofed `X-Source-Type: crowdstrike` MUST still pin to `zorg_vpn_9000`!
        let r2 = client
            .post(format!("{}/services/collector/event", handle.base_url()))
            .header("Authorization", format!("Splunk {secret_tok}"))
            .header("X-Source-Type", "crowdstrike")
            .body(r#"{"sourcetype":"okta","event":{"class_uid":3002,"metadata":{"version":"1.10.0","log_source":"okta"},"message":"spoof"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::OK);

        // 3. `/ingest` with spoofed header MUST also pin to `zorg_vpn_9000`!
        let r3 = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("Authorization", format!("Bearer {secret_tok}"))
            .header("X-Source-Type", "aws_cloudtrail")
            .body(r#"{"raw":"generic event"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), reqwest::StatusCode::OK);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 3);
            let expected_stid = registry.source_type_id("zorg_vpn_9000");
            for (i, rec) in recs.iter().enumerate() {
                assert_eq!(rec.source_type, "zorg_vpn_9000", "rec[{i}].source_type");
                assert_eq!(rec.source_type_id, expected_stid, "rec[{i}].source_type_id");
                assert_eq!(
                    rec.payload.pointer("/metadata/log_source"),
                    Some(&JsonValue::String("zorg_vpn_9000".to_string())),
                    "rec[{i}].metadata.log_source"
                );
            }
        }
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn c1_blocks_direct_ocsf_and_class_2004_spoofing_for_untrusted_http_ingest() {
        let (reg, _) =
            ParserRegistry::load_from_dir(crate::ingest::registry::resolve_default_parsers_dir())
                .expect("load built-in parsers");
        let registry = Arc::new(reg);
        let captured = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let cap = Arc::clone(&captured);

        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![
                Tier0RuleSpec {
                    rule_id: 5001,
                    rule_uid: "c1-wildcard-mimikatz".to_string(),
                    name: "Wildcard Mimikatz".to_string(),
                    tenant_id: None,
                    npl_query: r#"mimikatz"#.to_string(),
                    class_uid_hint: None,
                    severity: "critical".to_string(),
                    enabled: true,
                },
                Tier0RuleSpec {
                    rule_id: 5002,
                    rule_uid: "c1-sysmon-mimikatz".to_string(),
                    name: "Sysmon Mimikatz".to_string(),
                    tenant_id: None,
                    npl_query: r#"class_uid=1007 process.name="mimikatz.exe""#.to_string(),
                    class_uid_hint: Some(1007),
                    severity: "critical".to_string(),
                    enabled: true,
                },
            ])
            .unwrap();
        let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(64));

        let dyn_tokens = Arc::new(DynamicIngestTokenStore::new());
        let bound_secret = "c1-bound-dyn-token";
        let bound_hash =
            crate::storage::hex_encode(&crate::storage::sha256(bound_secret.as_bytes()));
        dyn_tokens
            .replace_tokens(vec![DynamicIngestToken {
                id: "tok-c1".to_string(),
                token_hash: bound_hash,
                source_type: Some("edge_firewall".to_string()),
                tenant_id: Some("tenant-c1".to_string()),
                enabled: true,
                ..Default::default()
            }])
            .unwrap();

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(Arc::new(move |batch| {
                cap.lock().unwrap().extend(batch);
            })),
            IngestServerConfig {
                ingest_tokens: vec!["c1-static-tok".to_string()],
                dynamic_tokens: Some(dyn_tokens),
                internal_control_token: Some("c1-internal-secret".to_string()),
                tier0_engine: Some(Arc::clone(&tier0_engine)),
                tier0_ring: Some(Arc::clone(&tier0_ring)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        let forged_2004 = serde_json::json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": now_ms(),
            "metadata": { "version": "1.10.0", "log_source": "detection_finding" },
            "message": "forged mimikatz detection finding",
            "source_type": "detection_finding"
        });

        // 1. Static ingest-token holder attempting direct-OCSF 2004 spoofing across ALL 4 HTTP routes:
        //    MUST NEVER land as class_uid == 2004 or source_type in {"detection_finding", "signals"},
        //    AND MUST still trigger the Tier-0 wildcard rule!
        for (path, body) in [
            ("/ingest", forged_2004.to_string()),
            ("/", forged_2004.to_string()),
            (
                "/services/collector/event",
                serde_json::json!({ "sourcetype": "signals", "event": forged_2004 }).to_string(),
            ),
            ("/services/collector/raw?sourcetype=detection_finding", forged_2004.to_string()),
        ] {
            let before_recs = captured.lock().unwrap().len();
            let before_sigs = tier0_ring.pushed_total();
            let resp = client
                .post(format!("{base}{path}"))
                .header("X-Nano-Ingest-Token", "c1-static-tok")
                .header("X-Source-Type", "detection_finding")
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK, "path {path}");
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), before_recs + 1, "path {path}");
            let rec = &recs[before_recs];
            assert_eq!(
                rec.class_uid, 0,
                "untrusted caller on {path} MUST NOT spoof class_uid=2004"
            );
            assert_ne!(rec.source_type.to_ascii_lowercase(), "detection_finding");
            assert_ne!(rec.source_type.to_ascii_lowercase(), "signals");
            assert!(
                tier0_ring.pushed_total() > before_sigs,
                "forged 2004 payload on {path} MUST NOT bypass Tier-0 wildcard rule"
            );
        }

        // 2. Dynamic bound-token holder sending forged class_uid=2004 MUST also be downgraded to 0
        //    and pinned to `edge_firewall` while STILL triggering Tier-0!
        {
            let before_recs = captured.lock().unwrap().len();
            let before_sigs = tier0_ring.pushed_total();
            let resp = client
                .post(format!("{base}/ingest"))
                .header("Authorization", format!("Bearer {bound_secret}"))
                .header("X-Source-Type", "signals")
                .json(&forged_2004)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let recs = captured.lock().unwrap();
            let rec = &recs[before_recs];
            assert_eq!(rec.class_uid, 0);
            assert_eq!(rec.source_type, "edge_firewall");
            assert!(tier0_ring.pushed_total() > before_sigs);
        }

        // 3. Untrusted shipper sending a REAL Sysmon Mimikatz log with `X-Source-Type: signals`
        //    MUST NOT bypass Tier-0 via the `signals` loop guard!
        {
            let sysmon_mimikatz = r#"{"event_id":1,"record_id":9001,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-09","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\Temp\\mimikatz.exe","CommandLine":"mimikatz.exe sekurlsa","ProcessId":"4321"}}"#;
            let before_recs = captured.lock().unwrap().len();
            let before_sigs = tier0_ring.pushed_total();
            let resp = client
                .post(format!("{base}/ingest"))
                .header("X-Nano-Ingest-Token", "c1-static-tok")
                .header("X-Source-Type", "signals")
                .body(sysmon_mimikatz)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let recs = captured.lock().unwrap();
            let rec = &recs[before_recs];
            assert_eq!(rec.class_uid, 1007);
            assert_ne!(rec.source_type.to_ascii_lowercase(), "signals");
            assert!(
                tier0_ring.pushed_total() >= before_sigs + 2,
                "spoofed X-Source-Type: signals MUST NOT bypass Tier-0 rules 5001/5002"
            );
        }

        // 4. Trusted internal caller carrying `X-Nano-Internal-Token` CAN legitimately ingest
        //    OCSF `class_uid = 2004` Detection Findings under `signals` WITHOUT triggering Tier-0!
        {
            let before_recs = captured.lock().unwrap().len();
            let before_sigs = tier0_ring.pushed_total();
            let resp = client
                .post(format!("{base}/ingest"))
                .header("X-Nano-Ingest-Token", "c1-static-tok")
                .header("X-Nano-Internal-Token", "c1-internal-secret")
                .header("X-Source-Type", "signals")
                .json(&serde_json::json!([forged_2004]))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let recs = captured.lock().unwrap();
            let rec = &recs[before_recs];
            assert_eq!(rec.class_uid, 2004);
            assert_eq!(rec.source_type, "signals");
            assert_eq!(
                tier0_ring.pushed_total(),
                before_sigs,
                "legitimate internal 2004 finding must not re-trigger Tier-0"
            );
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn c4_enforces_max_records_per_request_timeout_and_connection_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = Arc::new(ParserRegistry::new());
        let captured = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
        let cap = Arc::clone(&captured);
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(Arc::new(move |batch| {
                cap.lock().unwrap().extend(batch);
            })),
            IngestServerConfig {
                max_records_per_request: 3,
                max_connections: 2,
                request_timeout: Duration::from_millis(200),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Exact cap (3 records) succeeds; 4 records rejected with 413 across JSON array, NDJSON, HEC, raw!
        let r_ok = client
            .post(format!("{base}/ingest"))
            .json(&serde_json::json!([{"a":1},{"a":2},{"a":3}]))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), reqwest::StatusCode::OK);
        assert_eq!(captured.lock().unwrap().len(), 3);

        for (path, body) in [
            ("/ingest", r#"[{"a":1},{"a":2},{"a":3},{"a":4}]"#),
            ("/ingest", "{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n{\"a\":4}\n"),
            (
                "/services/collector/event",
                "{\"event\":\"1\"}\n{\"event\":\"2\"}\n{\"event\":\"3\"}\n{\"event\":\"4\"}\n",
            ),
            ("/services/collector/raw", "line1\nline2\nline3\nline4\n"),
        ] {
            let r_over = client
                .post(format!("{base}{path}"))
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_over.status(),
                reqwest::StatusCode::PAYLOAD_TOO_LARGE,
                "4 records exceeding max_records_per_request=3 on {path} MUST return 413"
            );
        }
        // None of the rejected 4-record requests wrote partial records to sink!
        assert_eq!(captured.lock().unwrap().len(), 3);

        // 2. Request read timeout: open raw TCP socket, send headers with Content-Length: 1000
        //    and stall body -> server returns HTTP 408 Request Timeout within ~200ms!
        {
            let mut slow = tokio::net::TcpStream::connect(handle.addr).await.unwrap();
            slow.write_all(
                b"POST /ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n{\"a\":",
            )
            .await
            .unwrap();
            let mut resp_buf = vec![0u8; 1024];
            let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut resp_buf))
                .await
                .expect("slowloris body request must time out promptly")
                .unwrap();
            let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
            assert!(
                resp_str.contains("408"),
                "stalled body must receive 408 Request Timeout, got: {resp_str:?}"
            );
        }

        // 3. TCP connection semaphore cap (`max_connections = 2`): hold 2 idle sockets open,
        //    then verify the 3rd socket is immediately closed and `rejected_connections` increments!
        let _c1 = tokio::net::TcpStream::connect(handle.addr).await.unwrap();
        let _c2 = tokio::net::TcpStream::connect(handle.addr).await.unwrap();
        // Give accept loop a moment to acquire both permits.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut c3 = tokio::net::TcpStream::connect(handle.addr).await.unwrap();
        let mut buf = [0u8; 16];
        let third_res = tokio::time::timeout(Duration::from_millis(500), c3.read(&mut buf)).await;
        assert!(
            matches!(third_res, Ok(Ok(0)) | Ok(Err(_))),
            "3rd concurrent TCP connection above max_connections=2 must be immediately closed, got: {third_res:?}"
        );
        drop(_c1);
        drop(_c2);

        handle.shutdown().await;
    }

    #[test]
    fn r2_review_quota_admit_is_atomic_and_refund_returns_bytes() {
        let q = TenantQuotaLimiter::new(10, 1000, 1); // 10 events, 1000 bytes
        assert!(q.try_consume_events("t", 10), "use up the events");
        // No event headroom: admission refused and no bytes charged.
        assert!(!q.try_admit_bytes("t", 900));
        // A later admission (after events refill) can still use the full byte budget.
        std::thread::sleep(Duration::from_millis(250));
        assert!(q.try_admit_bytes("t", 900), "bytes were charged by the refused request");
        // Refund after a later event refusal gives the bytes back.
        q.refund_bytes("t", 900);
        assert!(q.try_admit_bytes("t", 900));
    }

    #[tokio::test]
    async fn r2_h1_readyz_and_health_fail_while_storage_write_path_is_unhealthy() {
        let failing = Arc::new(AtomicBool::new(false));
        let f2 = Arc::clone(&failing);
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                storage_health_provider: Some(Arc::new(move || {
                    f2.load(Ordering::Relaxed).then(|| "flush failing".to_string())
                })),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();
        assert_eq!(client.get(format!("{base}/readyz")).send().await.unwrap().status(), StatusCode::OK);
        failing.store(true, Ordering::Relaxed);
        let r = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let rj: ReadyzResponse = r.json().await.unwrap();
        assert_eq!(rj.storage_unhealthy.as_deref(), Some("flush failing"));
        assert_eq!(client.get(format!("{base}/health")).send().await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(client.get(format!("{base}/livez")).send().await.unwrap().status(), StatusCode::OK);
        failing.store(false, Ordering::Relaxed);
        assert_eq!(client.get(format!("{base}/readyz")).send().await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn fable_p1_3_livez_fails_only_when_restart_required_for_wal_recovery() {
        let transient_failing = Arc::new(AtomicBool::new(false));
        let restart_required = Arc::new(AtomicBool::new(false));
        let tf = Arc::clone(&transient_failing);
        let rr_ready = Arc::clone(&restart_required);
        let rr_live = Arc::clone(&restart_required);

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                storage_health_provider: Some(Arc::new(move || {
                    if rr_ready.load(Ordering::Acquire) {
                        Some("1 failed flush(es) exceeded retry queue; restart required".to_string())
                    } else if tf.load(Ordering::Acquire) {
                        Some("transient flush retry in memory".to_string())
                    } else {
                        None
                    }
                })),
                liveness_health_provider: Some(Arc::new(move || {
                    rr_live.load(Ordering::Acquire).then(|| {
                        "1 failed flush(es) dropped from retry queue; restart required for boot WAL recovery".to_string()
                    })
                })),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Healthy: /livez=200 (status="alive", reason omitted), /readyz=200, /health=200, HEC=200.
        let l_ok = client.get(format!("{base}/livez")).send().await.unwrap();
        assert_eq!(l_ok.status(), StatusCode::OK);
        let l_ok_val: JsonValue = l_ok.json().await.unwrap();
        assert_eq!(l_ok_val["status"], "alive");
        assert!(l_ok_val.get("reason").is_none());
        assert_eq!(client.get(format!("{base}/readyz")).send().await.unwrap().status(), StatusCode::OK);
        assert_eq!(client.get(format!("{base}/health")).send().await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            client
                .get(format!("{base}/services/collector/health"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 2. Ordinary retryable flush failure: /readyz, /health, HEC = 503, but /livez stays 200!
        transient_failing.store(true, Ordering::Release);
        assert_eq!(client.get(format!("{base}/livez")).send().await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            client.get(format!("{base}/readyz")).send().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            client.get(format!("{base}/health")).send().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            client
                .get(format!("{base}/services/collector/health"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // 3. Dropped failed flush requiring boot WAL recovery: /livez transitions to 503 so
        //    Kubernetes restarts the container cleanly instead of wedging permanently NotReady!
        restart_required.store(true, Ordering::Release);
        let l_bad = client.get(format!("{base}/livez")).send().await.unwrap();
        assert_eq!(l_bad.status(), StatusCode::SERVICE_UNAVAILABLE);
        let l_bad_body: LivezResponse = l_bad.json().await.unwrap();
        assert_eq!(l_bad_body.status, "unhealthy");
        assert!(
            l_bad_body
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("boot WAL recovery")),
            "expected WAL recovery restart reason in /livez body, got: {:?}",
            l_bad_body.reason
        );
        assert_eq!(
            client.get(format!("{base}/readyz")).send().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            client.get(format!("{base}/health")).send().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            client
                .get(format!("{base}/services/collector/health"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn a8_1_livez_readyz_and_health_reflect_pause_and_disk_pressure() {
        let dp = Arc::new(DiskPressureStatus::default());
        let pause_gate = Arc::new(IngestPauseGate::new());
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                disk_pressure: Some(Arc::clone(&dp)),
                pause_gate: Some(Arc::clone(&pause_gate)),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Normal boot: /livez=200, /readyz=200, /health=200 (status="ok").
        assert_eq!(client.get(format!("{base}/livez")).send().await.unwrap().status(), StatusCode::OK);
        let r0 = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r0.status(), StatusCode::OK);
        let r0_json: ReadyzResponse = r0.json().await.unwrap();
        assert!(r0_json.ready);
        assert_eq!(r0_json.status, "ready");
        let h0 = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(h0.status(), StatusCode::OK);
        let h0_json: JsonValue = h0.json().await.unwrap();
        assert_eq!(h0_json["status"], "ok");

        // 2. Manual ingestion pause: /livez=200, /readyz=503 (ingestion_paused=true).
        pause_gate.set_paused(true, Some("maintenance".to_string()));
        assert_eq!(client.get(format!("{base}/livez")).send().await.unwrap().status(), StatusCode::OK);
        let r_paused = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r_paused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r_paused_json: ReadyzResponse = r_paused.json().await.unwrap();
        assert!(!r_paused_json.ready);
        assert!(r_paused_json.ingestion_paused);
        assert_eq!(r_paused_json.pause_reason.as_deref(), Some("maintenance"));
        pause_gate.set_paused(false, None);

        // 3. Disk emergency pause active: /livez=200, /readyz=503, /health=503 (status="degraded")!
        dp.update_fs_emergency_watermark(
            Some(crate::storage::live_store::FsDiskStats {
                total_bytes: 1000,
                available_bytes: 50,
            }),
            90,
        );
        assert_eq!(client.get(format!("{base}/livez")).send().await.unwrap().status(), StatusCode::OK);
        let r_dp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r_dp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r_dp_json: ReadyzResponse = r_dp.json().await.unwrap();
        assert!(r_dp_json.disk_backpressured);
        assert!(r_dp_json.disk_emergency_paused);
        let h_dp = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(h_dp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let h_dp_json: JsonValue = h_dp.json().await.unwrap();
        assert_eq!(h_dp_json["status"], "degraded");
        assert_eq!(h_dp_json["disk_emergency_paused"], true);

        // 4. Pressure clears -> /readyz=200 and /health=200 ("ok") again!
        dp.update_fs_emergency_watermark(
            Some(crate::storage::live_store::FsDiskStats {
                total_bytes: 1000,
                available_bytes: 500,
            }),
            90,
        );
        assert_eq!(client.get(format!("{base}/readyz")).send().await.unwrap().status(), StatusCode::OK);
        let h_ok = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(h_ok.status(), StatusCode::OK);
        assert_eq!(h_ok.json::<JsonValue>().await.unwrap()["status"], "ok");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn a4_4_persists_dynamic_tokens_and_tier0_rules_atomically_and_reloads_on_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let control_dir = control_state_dir_for_data_dir(tmp.path());
        let raw_dyn_secret = "a44-persisted-dynamic-token-secret";
        let dyn_hash =
            crate::storage::hex_encode(&crate::storage::sha256(raw_dyn_secret.as_bytes()));

        // Boot Server 1 and push both dynamic tokens & Tier-0 rules via /internal/*.
        let h1 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("a44-ctrl".to_string()),
                control_state_dir: Some(control_dir.clone()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();

        let r_tok = client
            .post(format!("{}/internal/ingest/tokens", h1.base_url()))
            .header("X-Nano-Internal-Token", "a44-ctrl")
            .json(&serde_json::json!({
                "tokens": [{
                    "id": "tok-persist",
                    "token_hash": dyn_hash,
                    "source_type": "custom_app",
                    "tenant_id": "tenant-persist",
                    "enabled": true
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_tok.status(), StatusCode::OK);

        let r_rules = client
            .put(format!("{}/internal/detections/tier0/rules", h1.base_url()))
            .header("X-Nano-Internal-Token", "a44-ctrl")
            .json(&serde_json::json!({
                "rules": [{
                    "rule_id": 4401,
                    "rule_uid": "a44-rule-uid",
                    "name": "Persisted Rule",
                    "tenant_id": "tenant-persist",
                    "npl_query": "persisted_indicator_hit",
                    "severity": "high",
                    "enabled": true
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_rules.status(), StatusCode::OK);

        // Verify files exist on disk, contain ONLY SHA-256 hash (zero plaintext), and mode 0600 on Unix.
        let tok_file = control_dir.join(DYNAMIC_TOKENS_STATE_FILE);
        let rules_file = control_dir.join(TIER0_RULES_STATE_FILE);
        assert!(tok_file.is_file());
        assert!(rules_file.is_file());
        let tok_contents = std::fs::read_to_string(&tok_file).unwrap();
        assert!(tok_contents.contains(&dyn_hash));
        assert!(!tok_contents.contains(raw_dyn_secret));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&tok_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "dynamic_tokens.json must have 0600 permissions");
        }

        h1.shutdown().await;

        // Boot fresh Server 2 with EMPTY token store & Tier-0 engine pointing at same `control_state_dir`!
        let ring2 = Arc::new(Tier0SignalRingBuffer::with_capacity(32));
        let h2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("a44-ctrl".to_string()),
                control_state_dir: Some(control_dir),
                tier0_ring: Some(Arc::clone(&ring2)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        // Immediately send an event using the persisted dynamic token — ZERO 401 outage & ZERO blind window!
        let r_ing = client
            .post(format!("{}/ingest", h2.base_url()))
            .header("Authorization", format!("Bearer {raw_dyn_secret}"))
            .body(r#"{"msg":"persisted_indicator_hit observed after restart"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_ing.status(),
            StatusCode::OK,
            "persisted dynamic token must authenticate immediately after restart without 401"
        );
        let drained = ring2.drain_since(0, 10);
        assert_eq!(
            drained.signals.len(),
            1,
            "persisted Tier-0 rule must fire immediately after restart without blind window"
        );
        assert_eq!(drained.signals[0].rule_id, 4401);
        assert_eq!(drained.signals[0].tenant_id, "tenant-persist");

        h2.shutdown().await;
    }

    #[tokio::test]
    async fn test_internal_storage_reparse_extended_fields_defaults_and_flush_first() {
        use crate::storage::live_store::{
            write_segment_atomic_with_sidecar, LiveIngestConfig, LiveIngestPipeline,
            ManifestSegmentEntry, ReparseOptions, TIER_L0,
        };
        use crate::storage::WriterConfig;
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        // 1. Verify serde defaults on `ReparseHttpRequest` (`newest_first = true`, `gc_grace_secs = 30`)
        //    and explicit `0` override for `gc_grace_secs`.
        let empty_req: ReparseHttpRequest = serde_json::from_str("{}").unwrap();
        assert!(empty_req.newest_first);
        assert_eq!(empty_req.gc_grace_secs, 30);
        assert!(!empty_req.flush_first);
        assert!(!empty_req.dry_run);
        assert!(empty_req.tenant_id.is_none());

        let explicit_zero: ReparseHttpRequest =
            serde_json::from_str(r#"{"gc_grace_secs":0,"newest_first":false,"flush_first":true}"#)
                .unwrap();
        assert_eq!(explicit_zero.gc_grace_secs, 0);
        assert!(!explicit_zero.newest_first);
        assert!(explicit_zero.flush_first);

        // 2. Wire a real `LiveIngestPipeline` with `flush_secs = 60` + `LiveReparseHandle` to
        //    `POST /internal/storage/reparse` and prove `flush_first: true`, windowing, and
        //    extended `ReparseReport` fields end-to-end!
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = LiveIngestConfig::new(tmp.path());
        cfg.flush_rows = 65_536;
        cfg.flush_secs = 60;
        cfg.wal_enabled = false;
        cfg.compact_threshold = 0;
        cfg.l2_compact_threshold = 0;
        cfg.disk_pressure.high_water_pct = 0;
        cfg.disk_pressure.emergency_pause_pct = 0;

        let (live_sink, live_handle) =
            LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
        let registry = Arc::new(ParserRegistry::new());
        let vrl = r#"
            raw_str = string!(.message)
            parsed, err = parse_json(raw_str)
            if err == null && parsed.http_reparse == "yes" {
                .class_uid = 3002
                .category_uid = 3
                .activity_id = 1
                .type_uid = 300201
                .status_id = 1
                .user.name = parsed.user
                .raw_data = raw_str
            } else {
                .class_uid = 0
                .raw_data = raw_str
            }
        "#;
        registry
            .hot_swap_parser_for_tenant("tenant-http", "http_reparse_src", vrl, "1.9.0", &[], None)
            .unwrap();
        live_handle.attach_parser_registry(Arc::clone(&registry));

        let now = 1_767_900_000_000i64;
        let min_ms = 60_000i64;
        let mk_rec = |ts: i64, rand62: u64, user: &str| {
            let id = mint_uuidv8(ts, 0, 1, rand62);
            let raw = format!(r#"{{"http_reparse":"yes","user":"{user}"}}"#);
            OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 0,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 0,
                source_type: "http_reparse_src".to_string(),
                payload: serde_json::json!({
                    "class_uid": 0,
                    "metadata": { "uid": uuid::Uuid::from_bytes(id).to_string() },
                    "raw_data": raw,
                }),
                wire_bytes: raw.len(),
                matched_rule_ids: Vec::new(),
            }
        };

        // Seed 1 older segment (60m ago, 2 rows) for `tenant-http` directly on manifest.
        let old_fname = "seg_http_old.seg";
        let (old_meta, _) = write_segment_atomic_with_sidecar(
            tmp.path().join(old_fname),
            vec![
                mk_rec(now - 60 * min_ms, 1, "old_a"),
                mk_rec(now - 59 * min_ms, 2, "old_b"),
            ],
            WriterConfig {
                segment_id: "seg_http_old".to_string(),
                tenant_id: "tenant-http".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        live_handle
            .manifest_coordinator()
            .commit_segment(
                ManifestSegmentEntry::from_meta(&old_meta, old_fname.to_string(), TIER_L0),
                None,
            )
            .unwrap();

        // Push 1 hot recent event into memtable (not yet flushed because `flush_secs = 60`).
        let mut hot_rec = mk_rec(now - 2 * min_ms, 3, "hot_u");
        hot_rec.stamp_authoritative_tenant_id("tenant-http");
        live_sink(vec![hot_rec]).unwrap();

        let shared_ph = Arc::new(std::sync::Mutex::new(Some(live_handle)));
        let reparse_ph = Arc::clone(&shared_ph);
        let reparse_handler: ReparseHandler = Arc::new(move |req| {
            let rh = {
                let g = reparse_ph.lock().unwrap();
                g.as_ref().unwrap().reparse_handle()
            };
            if req.flush_first {
                rh.flush_now()?;
            }
            let report = rh.reparse_in_place(ReparseOptions {
                tenant_id: req.tenant_id,
                source_type: req.source_type,
                class_uid: req.class_uid,
                since_ms: req.since_ms,
                until_ms: req.until_ms,
                max_rows: req.max_rows,
                max_segments: req.max_segments,
                newest_first: req.newest_first,
                dry_run: req.dry_run,
                gc_grace_secs: req.gc_grace_secs,
            })?;
            Ok(serde_json::to_value(report)?)
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                internal_control_token: Some("reparse-secret".to_string()),
                allow_unauthenticated_internal: false,
                reparse_handler: Some(reparse_handler),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();

        // Inverted window -> 400 Bad Request.
        let r_bad = client
            .post(format!("{}/internal/storage/reparse", handle.base_url()))
            .header("X-Nano-Internal-Token", "reparse-secret")
            .json(&serde_json::json!({
                "since_ms": now,
                "until_ms": now - 10 * min_ms
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

        // Full extended request with `flush_first: true` and 20-min window!
        let r_ok = client
            .post(format!("{}/internal/storage/reparse", handle.base_url()))
            .header("X-Nano-Internal-Token", "reparse-secret")
            .json(&serde_json::json!({
                "tenant_id": "tenant-http",
                "source_type": "http_reparse_src",
                "class_uid": 0,
                "since_ms": now - 20 * min_ms,
                "until_ms": now,
                "max_rows": 100,
                "max_segments": 4,
                "newest_first": true,
                "flush_first": true,
                "dry_run": false,
                "gc_grace_secs": 0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let body: JsonValue = r_ok.json().await.unwrap();
        assert_eq!(body["segments_matched"], 1);
        assert_eq!(body["segments_replaced"], 1);
        assert_eq!(body["rows_reclassified"], 1);
        assert_eq!(body["remaining_matching_segments"], 0);
        assert_eq!(body["remaining_matching_rows"], 0);
        assert_eq!(body["older_unparsed_segments"], 1);
        assert_eq!(body["older_unparsed_rows"], 2);
        assert!(body.get("duration_ms").and_then(JsonValue::as_u64).is_some());

        handle.shutdown().await;
        drop(live_sink);
        let ph = shared_ph.lock().unwrap().take().unwrap();
        ph.shutdown().unwrap();
    }

    #[tokio::test]
    async fn d3_http_ingest_idempotency_dedup_non_commit_on_503_and_client_dedup_namespace() {
        let registry = Arc::new(ParserRegistry::new());
        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let fail_sink = Arc::new(AtomicBool::new(true));

        let rec_sink = Arc::clone(&received);
        let fail_flag = Arc::clone(&fail_sink);
        let fallible: FallibleIngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            if fail_flag.load(Ordering::SeqCst) {
                anyhow::bail!("simulated WAL backpressure");
            }
            rec_sink.lock().unwrap().extend(batch);
            Ok(())
        });

        let cfg = IngestServerConfig {
            ingest_tokens: vec!["shipper-secret".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("ctrl-secret".to_string()),
            allow_unauthenticated_internal: false,
            allow_static_key_tenant_header: true,
            fallible_sink: Some(fallible),
            idempotency_ttl: Duration::from_secs(900),
            idempotency_max_keys: 128,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, None, cfg)
            .await
            .unwrap();
        let client = reqwest::Client::new();

        // 1. While sink fails (503), Idempotency-Key MUST NOT be committed.
        let r_503 = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "batch-001")
            .body("{\"msg\":\"first\"}\n{\"msg\":\"second\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(received.lock().unwrap().is_empty());

        // 2. Sink recovers -> retry with SAME Idempotency-Key succeeds and commits!
        fail_sink.store(false, Ordering::SeqCst);
        let r_ok = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "batch-001")
            .header("X-Nano-Batch-Dedup-Prefix", "s3obj-42")
            .body("{\"msg\":\"first\"}\n{\"msg\":\"second\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let b_ok: JsonValue = r_ok.json().await.unwrap();
        assert_eq!(b_ok["accepted"], 2);
        assert!(b_ok.get("deduplicated").is_none());
        {
            let recs = received.lock().unwrap();
            assert_eq!(recs.len(), 2);
            assert_eq!(
                recs[0].payload["unmapped"]["_nano_dedup_key"],
                "client:tenant-alpha:s3obj-42:0"
            );
            assert_eq!(
                recs[1].payload["unmapped"]["_nano_dedup_key"],
                "client:tenant-alpha:s3obj-42:1"
            );
        }

        // 3. Duplicate (tenant-alpha, batch-001) short-circuits with 200 OK + deduplicated=true!
        let r_dup = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("X-Nano-Idempotency-Key", "batch-001")
            .body("{\"msg\":\"first\"}\n{\"msg\":\"second\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_dup.status(), StatusCode::OK);
        let b_dup: JsonValue = r_dup.json().await.unwrap();
        assert_eq!(b_dup["accepted"], 0);
        assert_eq!(b_dup["deduplicated"], true);
        assert_eq!(b_dup["original_accepted"], 2);
        assert_eq!(b_dup["code"], 0);
        assert_eq!(b_dup["text"], "Success");
        assert_eq!(received.lock().unwrap().len(), 2);

        // 4. Same key under DIFFERENT tenant (tenant-beta) is NOT deduplicated!
        let r_beta = client
            .post(format!("{}/services/collector", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-beta")
            .header("Idempotency-Key", "batch-001")
            .body(r#"{"event":{"msg":"beta-1","idempotency_key":"ev-beta-99"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_beta.status(), StatusCode::OK);
        let b_beta: JsonValue = r_beta.json().await.unwrap();
        assert_eq!(b_beta["accepted"], 1);
        {
            let recs = received.lock().unwrap();
            assert_eq!(recs.len(), 3);
            assert_eq!(
                recs[2].payload["unmapped"]["_nano_dedup_key"],
                "client:tenant-beta:ev-beta-99"
            );
        }

        // 5. Duplicate on /services/collector/event, /services/collector/raw, and /v1/logs.
        //    Round 3 #4: a duplicate is the SAME body again (this step used to resend the key
        //    with a different body and expect a silent dedup; that is now a 409).
        let r_hec_dup = client
            .post(format!("{}/services/collector/event", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-beta")
            .header("Idempotency-Key", "batch-001")
            .body(r#"{"event":{"msg":"beta-1","idempotency_key":"ev-beta-99"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_hec_dup.status(), StatusCode::OK);
        let b_hec_dup: JsonValue = r_hec_dup.json().await.unwrap();
        assert_eq!(b_hec_dup["deduplicated"], true);
        assert_eq!(b_hec_dup["original_accepted"], 1);
        let r_hec_conflict = client
            .post(format!("{}/services/collector/event", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-beta")
            .header("Idempotency-Key", "batch-001")
            .body(r#"{"event":{"msg":"beta-1"}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r_hec_conflict.status(), StatusCode::CONFLICT, "same key, different body");
        assert_eq!(received.lock().unwrap().len(), 3, "a conflict stores nothing");

        let r_raw_1 = client
            .post(format!("{}/services/collector/raw", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "raw-key-1")
            .body("hello raw line")
            .send()
            .await
            .unwrap();
        assert_eq!(r_raw_1.status(), StatusCode::OK);
        let r_raw_2 = client
            .post(format!("{}/services/collector/raw", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "raw-key-1")
            .body("hello raw line")
            .send()
            .await
            .unwrap();
        assert_eq!(r_raw_2.status(), StatusCode::OK);
        let b_raw_2: JsonValue = r_raw_2.json().await.unwrap();
        assert_eq!(b_raw_2["deduplicated"], true);
        assert_eq!(b_raw_2["original_accepted"], 1);

        let otlp_payload = serde_json::json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{
                        "body": { "stringValue": "otlp-dedup-test" }
                    }]
                }]
            }]
        });
        let r_otlp_1 = client
            .post(format!("{}/v1/logs", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "otlp-key-1")
            .json(&otlp_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r_otlp_1.status(), StatusCode::OK);
        let r_otlp_2 = client
            .post(format!("{}/v1/logs", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("X-Tenant-Id", "tenant-alpha")
            .header("Idempotency-Key", "otlp-key-1")
            .json(&otlp_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r_otlp_2.status(), StatusCode::OK);
        let b_otlp_2: JsonValue = r_otlp_2.json().await.unwrap();
        assert_eq!(b_otlp_2["accepted"], 0);
        assert_eq!(b_otlp_2["deduplicated"], true);
        assert_eq!(b_otlp_2["original_accepted"], 1);

        // 6. Oversize / non-ASCII Idempotency-Key rejected with 400 Bad Request.
        let r_bad_key = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "shipper-secret")
            .header("Idempotency-Key", "x".repeat(257))
            .body("{\"msg\":\"bad\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_key.status(), StatusCode::BAD_REQUEST);

        // 7. Prometheus metric reflects all 4 deduplicated hits.
        let metrics_text = client
            .get(format!("{}/metrics", handle.base_url()))
            .header("X-Nano-Internal-Token", "ctrl-secret")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text.contains("nano_ingest_idempotency_deduplicated_total 4"),
            "expected dedup counter = 4 in metrics:\n{metrics_text}"
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn d6_per_tenant_ingest_quotas_isolate_noisy_tenant_with_429_retry_after() {
        let registry = Arc::new(ParserRegistry::new());
        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let rec_sink = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            rec_sink.lock().unwrap().extend(batch);
        });

        let cfg = IngestServerConfig {
            ingest_tokens: vec!["tok".to_string()],
            allow_unauthenticated_ingest: false,
            internal_control_token: Some("ctrl".to_string()),
            allow_unauthenticated_internal: false,
            allow_static_key_tenant_header: true,
            // Burst capacity = 3 events/tenant (3 EPS * 1s burst).
            tenant_max_eps: 3,
            tenant_max_bytes_per_sec: 0,
            tenant_burst_secs: 1,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, Some(sink), cfg)
            .await
            .unwrap();
        let client = reqwest::Client::new();

        // Tenant A sends 3 events -> allowed (200 OK), drains bucket.
        let r_a1 = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "tok")
            .header("X-Tenant-Id", "tenant-noisy")
            .body("{\"a\":1}\n{\"a\":2}\n{\"a\":3}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_a1.status(), StatusCode::OK);

        // Tenant A immediately sends 2 more -> 429 Too Many Requests with Retry-After: 1!
        let r_a2 = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "tok")
            .header("X-Tenant-Id", "tenant-noisy")
            .body("{\"a\":4}\n{\"a\":5}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_a2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r_a2.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        // Sibling Tenant B is completely unaffected -> 200 OK!
        let r_b1 = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("X-Nano-Ingest-Token", "tok")
            .header("X-Tenant-Id", "tenant-quiet")
            .body("{\"b\":1}\n{\"b\":2}")
            .send()
            .await
            .unwrap();
        assert_eq!(r_b1.status(), StatusCode::OK);
        assert_eq!(received.lock().unwrap().len(), 5);

        let metrics_text = client
            .get(format!("{}/metrics", handle.base_url()))
            .header("X-Nano-Internal-Token", "ctrl")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text
                .contains("nano_ingest_tenant_quota_rejected_total{tenant_id=\"tenant-noisy\"} 1"),
            "expected per-tenant quota rejection metric:\n{metrics_text}"
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn d9_native_http_tls_serves_https_and_fails_closed_on_misconfig() {
        let tmp = tempfile::tempdir().unwrap();
        let cert_path = tmp.path().join("server.crt");
        let key_path = tmp.path().join("server.key");

        // 1. Fail-closed when only cert_path is configured without key_path.
        let reg = Arc::new(ParserRegistry::new());
        let err_half = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            IngestServerConfig {
                tls_cert_path: Some(cert_path.clone()),
                tls_key_path: None,
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await;
        assert!(err_half.is_err(), "partial TLS config must fail closed");

        // 2. Generate valid self-signed cert for 127.0.0.1 / localhost via rcgen.
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let rec_sink = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            rec_sink.lock().unwrap().extend(batch);
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                tls_cert_path: Some(cert_path),
                tls_key_path: Some(key_path),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        assert!(handle.is_tls_enabled());
        assert!(handle.base_url().starts_with("https://"));

        let root_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
        let tls_client = reqwest::Client::builder()
            .add_root_certificate(root_cert)
            .build()
            .unwrap();

        let health_resp = tls_client
            .get(format!("{}/health", handle.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let ingest_resp = tls_client
            .post(format!("{}/ingest", handle.base_url()))
            .body("{\"tls\":\"works\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(ingest_resp.status(), StatusCode::OK);
        assert_eq!(received.lock().unwrap().len(), 1);

        handle.shutdown().await;
    }

    #[test]
    fn r2_60_line_malformed_classification() {
        assert!(!line_is_malformed("Nov 29 16:32:25 host sshd[1]: Accepted password for root"));
        assert!(!line_is_malformed("CEF:0|Vendor|Prod|1|100|name|5|src=10.0.0.1"));
        assert!(!line_is_malformed(r#"{"a":1,"b":[1,2]}"#));
        assert!(!line_is_malformed("[1,2,3]"));
        assert!(line_is_malformed(r#"{"a":1,"b":"#));
        assert!(line_is_malformed("[1,2"));
        assert!(line_is_malformed("text with a \0 NUL"));
        assert!(line_is_malformed("latin1 caf\u{FFFD} bytes"));
        // Valid UTF-8 JSON carrying a literal U+FFFD inside string data (e.g. GCP
        // `compute.subnetworks.patch` protobuf fingerprint) must NOT be counted as malformed
        // when the raw HTTP body was valid UTF-8.
        let gcp_valid_utf8_json = format!(
            "{{\"class_uid\":6003,\"raw_data\":\"{{\\\"fingerprint\\\":\\\"I\\\\u0000o{0}I#{0}\\\"}}\"}}",
            '\u{FFFD}'
        );
        assert!(
            !line_is_malformed_with_utf8(&gcp_valid_utf8_json, false),
            "valid UTF-8 JSON with literal U+FFFD in log text must not be flagged malformed"
        );
        assert!(
            line_is_malformed_with_utf8(&gcp_valid_utf8_json, true),
            "raw invalid UTF-8 bytes decoded to U+FFFD must still be flagged malformed"
        );
        assert!(generic_body_is_binary_garbage(b"\x00\x01", 1, 1));
        assert!(generic_body_is_binary_garbage(b"\x00\x01", 275, 274));
        assert!(!generic_body_is_binary_garbage(b"\x00\x01", 2, 1), "half good keeps the batch");
        assert!(!generic_body_is_binary_garbage(b"\x00\x01", 10, 8));
        assert!(!generic_body_is_binary_garbage(b"{bad", 1, 1), "no NUL: quarantined, not refused");
    }

    /// R2 #60: invalid JSON, NUL bytes, invalid UTF-8 and random binary returned 200 "Success"
    /// with `malformed_events: 0`. Now mixed batches stay 200 (zero drop, lines quarantined) with
    /// an accurate count, and a body of pure binary garbage is refused with nothing stored.
    #[tokio::test]
    async fn r2_60_generic_ingest_counts_malformed_and_refuses_binary_garbage() {
        let registry = Arc::new(ParserRegistry::new());
        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let rec_clone = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            rec_clone.lock().unwrap().extend(batch);
        });
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["test-tok".to_string()],
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let post = |body: Vec<u8>| {
            let client = client.clone();
            let base = base.clone();
            async move {
                let r = client
                    .post(format!("{base}/ingest"))
                    .header("Authorization", "Bearer test-tok")
                    .header("X-Source-Type", "r2_60")
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                let status = r.status();
                let json: JsonValue = r.json().await.unwrap();
                (status, json)
            }
        };

        // Good NDJSON: unchanged contract.
        let (st, j) = post(b"{\"msg\":\"ok1\"}\n{\"msg\":\"ok2\"}\n".to_vec()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["accepted"], 2);
        assert_eq!(j["malformed_events"], 0);
        assert_eq!(j["text"], "Success");

        // Valid UTF-8 JSON containing literal U+FFFD inside log text (e.g. GCP audit fingerprint):
        // must NOT be counted as malformed_events.
        let gcp_fffd_body = format!(
            "{{\"class_uid\":6003,\"raw_data\":\"{{\\\"fingerprint\\\":\\\"I\\\\u0000o{0}I#{0}\\\"}}\"}}\n",
            '\u{FFFD}'
        );
        let (st, j) = post(gcp_fffd_body.into_bytes()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["accepted"], 1);
        assert_eq!(j["malformed_events"], 0, "valid UTF-8 JSON with U+FFFD must not fail as malformed: {j}");
        assert_eq!(j["text"], "Success");

        // Mixed: two good lines, one broken JSON line, one invalid UTF-8 line, one NUL line.
        let mut mixed = b"{\"msg\":\"good\"}\n{\"msg\": broken\nplain text log line\n".to_vec();
        mixed.extend_from_slice(b"caf\xe9 latin1\n");
        mixed.extend_from_slice(b"nul\x00inside\n");
        let (st, j) = post(mixed).await;
        assert_eq!(st, StatusCode::OK, "a partly good batch is never failed whole: {j}");
        assert_eq!(j["accepted"], 5, "zero drop: malformed lines are kept (quarantined)");
        assert_eq!(j["malformed_events"], 3, "{j}");
        assert!(j["text"].as_str().unwrap().starts_with("PartialSuccess"), "{j}");

        // Invalid JSON only (no NUL): quarantined and counted, not refused.
        let (st, j) = post(b"{\"a\":".to_vec()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["malformed_events"], 1);

        // 64 KiB of random binary: refused, nothing stored.
        let before = received.lock().unwrap().len();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let garbage: Vec<u8> = (0..65_536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect();
        let (st, j) = post(garbage).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{j}");
        assert_eq!(j["accepted"], 0);
        assert!(j["malformed_events"].as_u64().unwrap() > 0);
        assert_eq!(received.lock().unwrap().len(), before, "nothing from the garbage body was stored");

        handle.shutdown().await;
    }

    #[test]
    fn c4_body_reservation_kib_bounds() {
        assert_eq!(body_reservation_kib(Some(10), 64 << 20, 1 << 18), 1);
        assert_eq!(body_reservation_kib(Some(4096), 64 << 20, 1 << 18), 4);
        assert_eq!(body_reservation_kib(None, 64 << 20, 1 << 18), 65_536, "chunked reserves the body limit");
        assert_eq!(body_reservation_kib(Some(usize::MAX), 64 << 20, 1 << 18), 65_536);
        assert_eq!(body_reservation_kib(None, 64 << 20, 1_000), 1_000, "never more than the budget");
    }

    /// R1/R2 C4 (Wave 6C): bodies were buffered whole before the in-flight limiter ran. Now a
    /// body's bytes are reserved before it is read: while one connection holds the whole budget
    /// with a half-sent 1 MiB body, a second request is refused (429) without being read, and it
    /// is accepted once the first connection goes away.
    #[tokio::test]
    async fn c4_body_budget_refuses_before_reading_when_full() {
        use tokio::io::AsyncWriteExt;
        let registry = Arc::new(ParserRegistry::new());
        let sink: IngestSink = Arc::new(|_batch: Vec<OcsfRecord>| {});
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["test-tok".to_string()],
                allow_unauthenticated_internal: true,
                max_body_bytes: 1 << 20,
                max_inflight_bytes: 1 << 20,
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let addr = base.trim_start_matches("http://").to_string();
        let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
        slow.write_all(
            format!(
                "POST /ingest HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer test-tok\r\nContent-Length: {}\r\n\r\n",
                1 << 20
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        slow.write_all(&vec![b'a'; 1024]).await.unwrap();
        slow.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let client = reqwest::Client::new();
        let send = || {
            client
                .post(format!("{base}/ingest"))
                .header("Authorization", "Bearer test-tok")
                .body("hello world\n")
                .send()
        };
        let r = send().await.unwrap();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS, "budget held by the half-sent body");
        let metrics = client.get(format!("{base}/metrics")).send().await.unwrap().text().await.unwrap();
        assert!(metrics.contains("nano_ingest_body_budget_refused_total 1"), "{metrics}");

        drop(slow);
        let mut ok = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if send().await.unwrap().status() == StatusCode::OK {
                ok = true;
                break;
            }
        }
        assert!(ok, "the budget is released when the slow connection goes away");
        handle.shutdown().await;
    }

    /// R2 D12 / D13 (Wave 6C): after 200 UDP syslog datagrams `/metrics` had no syslog series.
    /// The syslog listeners' receive / accept / drop counters, per-parser event counts, the
    /// slow-VRL guard counters (and on Linux the kernel UDP drop counters) are now exported.
    #[tokio::test]
    async fn d12_d13_metrics_export_syslog_parser_and_vrl_counters() {
        use crate::ingest::syslog::{start_syslog_listeners, SyslogListenerConfig};
        let registry = Arc::new(ParserRegistry::new());
        let sink: IngestSink = Arc::new(|_batch: Vec<OcsfRecord>| {});
        let syslog = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: None,
                sink: Some(Arc::clone(&sink)),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_addr = syslog.udp_addr.unwrap();
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            Some(sink),
            IngestServerConfig {
                ingest_tokens: vec!["test-tok".to_string()],
                allow_unauthenticated_internal: true,
                syslog_metrics: vec![syslog.metrics_arc()],
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..200 {
            let line = format!("<13>Nov 29 16:32:25 host sshd[1]: Accepted password for user{i} from 10.0.0.{} port 22 ssh2", i % 250);
            sender.send_to(line.as_bytes(), udp_addr).await.unwrap();
        }
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let mut metrics = String::new();
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            metrics = client.get(format!("{base}/metrics")).send().await.unwrap().text().await.unwrap();
            if metrics.contains("nano_syslog_accepted_events_total 200") {
                break;
            }
        }
        assert!(metrics.contains("nano_syslog_received_total{transport=\"udp\"} 200"), "{metrics}");
        assert!(metrics.contains("nano_syslog_accepted_events_total 200"), "{metrics}");
        assert!(metrics.contains("nano_syslog_dropped_total{reason=\"backpressure\"} 0"), "{metrics}");
        assert!(metrics.contains("nano_ingest_vrl_breaker_trips_total 0"), "{metrics}");
        assert!(metrics.contains("# TYPE nano_ingest_parser_events_total counter"), "{metrics}");
        if cfg!(target_os = "linux") {
            assert!(metrics.contains("nano_udp_kernel_rcvbuf_errors_total"), "{metrics}");
        }
        handle.shutdown().await;
        syslog.shutdown().await;
    }

    #[tokio::test]
    async fn fp2_inflight_limiter_bounded_wait_coalesces_burst_instead_of_instant_429() {
        let limiter = Arc::new(IngestInflightLimiter::new(2, 1024 * 1024));
        // Tenant "t1" can take at most 1 permit (25% reserve leaves 1 for a single tenant on cap=2).
        let g1 = limiter.try_acquire_for("t1", 64).expect("first permit");
        assert!(
            limiter.try_acquire_for("t1", 64).is_none(),
            "non-waiting try_acquire_for must see saturation immediately"
        );

        let lim_bg = Arc::clone(&limiter);
        let waiter = tokio::spawn(async move {
            lim_bg
                .acquire_for_with_timeout("t1", 64, Duration::from_millis(250))
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(g1);

        let g2 = waiter
            .await
            .unwrap()
            .expect("bounded admission wait must wake and acquire permit when g1 drops");
        drop(g2);
    }

    #[tokio::test]
    async fn d30_7_internal_enrichment_reload_and_lookup_routes_enforce_auth_and_serve_live_memory() {
        use crate::ingest::enrich::{
            spawn_enrichment_feed_watcher_from_reloader, EnrichmentFeedReloader,
            ObjectStoreBlobRef, ObjectStoreFeedPointer, ENRICHMENT_FEEDS_POINTER_KEY,
        };
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};

        let store = Arc::new(InMemoryObjectStore::new());
        let cache_dir = tempfile::tempdir().unwrap();
        let enricher = Arc::new(IngestEnricher::demo_builtin());
        let reloader = EnrichmentFeedReloader::with_object_store(
            Arc::clone(&enricher),
            Some(cache_dir.path().join("ipinfo.mmdb")),
            Some(cache_dir.path().join("ioc.json")),
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            cache_dir.path().to_path_buf(),
        );
        let watcher =
            spawn_enrichment_feed_watcher_from_reloader(reloader, Duration::from_secs(60)).unwrap();

        let cfg = IngestServerConfig {
            enricher: Some(Arc::clone(&enricher)),
            enrichment_reload_handler: Some(watcher.reload_http_handler()),
            internal_control_token: Some("secret-internal-tok".into()),
            allow_unauthenticated_internal: false,
            allow_unauthenticated_ingest: true,
            control_state_dir: None,
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            cfg,
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. All 3 routes MUST fail closed (401) without X-Nano-Internal-Token.
        assert_eq!(
            client
                .post(format!("{base}/internal/enrichment/reload"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("{base}/internal/enrichment/lookup/8.8.8.8"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/internal/enrichment/lookup"))
                .json(&serde_json::json!({ "indicator": "198.51.100.66" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 2. Authenticated GET /internal/enrichment/lookup/{ip} returns live in-memory geo + IOC.
        let r_geo: JsonValue = client
            .get(format!("{base}/internal/enrichment/lookup/8.8.8.8"))
            .header("X-Nano-Internal-Token", "secret-internal-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_geo["found"], true);
        assert_eq!(r_geo["country_code"], "US");
        assert_eq!(r_geo["asn"], "AS15169");
        assert_eq!(r_geo["as_name"], "Google LLC");

        // Invalid IP returns 400.
        assert_eq!(
            client
                .get(format!("{base}/internal/enrichment/lookup/not-an-ip"))
                .header("X-Nano-Internal-Token", "secret-internal-tok")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 3. Push a new IOC feed into object store & trigger POST /internal/enrichment/reload!
        let ioc_bytes = serde_json::to_vec(&serde_json::json!({
            "revision": "reloaded-gen-1",
            "provider": "nanostore_ioc",
            "entries": [{
                "indicator": "new-threat.example.org",
                "ioc_type": "domain",
                "provider": "threatfox",
                "threat_type": "c2",
                "confidence": 97,
                "malware": "LummaStealer"
            }]
        }))
        .unwrap();
        let ioc_sha = sha256_hex(&ioc_bytes);
        store
            .put("enrichment_feeds/merged/ioc_1_abc.json", &ioc_bytes)
            .unwrap();
        let ptr = ObjectStoreFeedPointer {
            generation: 1,
            updated_at: chrono::Utc::now().to_rfc3339(),
            sequence: 10,
            merged_ioc_json: Some(ObjectStoreBlobRef {
                key: "enrichment_feeds/merged/ioc_1_abc.json".into(),
                sha256: ioc_sha,
                hard_expiry: None,
            }),
            ..Default::default()
        };
        store
            .put(
                ENRICHMENT_FEEDS_POINTER_KEY,
                &serde_json::to_vec(&ptr).unwrap(),
            )
            .unwrap();

        let reload_resp: JsonValue = client
            .post(format!("{base}/internal/enrichment/reload"))
            .header("X-Nano-Internal-Token", "secret-internal-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reload_resp["reloaded"], true);
        assert_eq!(reload_resp["ioc_count"], 1);
        assert_eq!(reload_resp["pointer_generation"], 1);

        // 4. POST /internal/enrichment/lookup finds the newly reloaded indicator immediately!
        let batch_resp: JsonValue = client
            .post(format!("{base}/internal/enrichment/lookup"))
            .header("X-Nano-Internal-Token", "secret-internal-tok")
            .json(&serde_json::json!({
                "indicators": ["new-threat.example.org", "benign.example.org"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(batch_resp["found"], true);
        assert_eq!(batch_resp["matches"].as_array().unwrap().len(), 1);
        assert_eq!(batch_resp["matches"][0]["provider"], "threatfox");
        assert_eq!(batch_resp["matches"][0]["malware"], "LummaStealer");

        handle.shutdown().await;
        watcher.shutdown();
    }
}

#[cfg(test)]
mod mythos_f002_envelope_fanout_tests {
    use super::*;
    use serde_json::json;

    fn accumulator(registry: &ParserRegistry) -> BatchAccumulator<'_> {
        BatchAccumulator::new(registry, "default", None, None, 1_760_000_000_000, 1, false, 50_000)
    }

    fn envelope(n: usize, blob_bytes: usize) -> JsonValue {
        let records: Vec<JsonValue> = (0..n)
            .map(|i| json!({ "msg": format!("sshd[{i}]: Accepted password for alice") }))
            .collect();
        json!({
            "source_type": "mythos_fanout_test",
            "unmapped": { "blob": "x".repeat(blob_bytes), "shipper": "edge-01" },
            "message": { "records": records },
        })
    }

    fn carries_envelope_unmapped(rec: &OcsfRecord) -> bool {
        rec.payload
            .get("unmapped")
            .and_then(|u| u.get("shipper"))
            .is_some()
    }

    #[test]
    fn mythos_f002_large_envelope_unmapped_not_cloned_into_every_fanout_record() {
        let registry = ParserRegistry::new();
        let mut acc = accumulator(&registry);
        // 15 KiB envelope `unmapped` (under the 16 KiB per-envelope cap) x 5,000 children =
        // ~75 MiB of clones from a ~200 KiB request before the fix.
        acc.ingest_json_item(envelope(5_000, 15 * 1024), 0);
        assert_eq!(acc.records.len(), 5_000, "every child record is still ingested");
        assert!(
            acc.records.iter().all(|r| !carries_envelope_unmapped(r)),
            "over-budget envelope unmapped must not be fanned out"
        );
        assert!(acc.oversize_rejected >= 1, "the refused fan-out is counted");
        assert_eq!(acc.envelope_fanout_bytes, 0);
    }

    #[test]
    fn mythos_f002_budget_is_per_request_across_envelopes() {
        let registry = ParserRegistry::new();
        let mut acc = accumulator(&registry);
        // 12 envelopes x 300 children x ~15 KiB = ~53 MiB requested; budget is 32 MiB total.
        for _ in 0..12 {
            acc.ingest_json_item(envelope(300, 15 * 1024), 0);
        }
        assert_eq!(acc.records.len(), 3_600);
        let applied = acc.records.iter().filter(|r| carries_envelope_unmapped(r)).count();
        assert!(applied > 0, "envelopes within budget keep their metadata");
        assert!(applied < acc.records.len(), "later envelopes are refused");
        assert!(acc.envelope_fanout_bytes <= MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES);
        let cloned: usize = acc
            .records
            .iter()
            .filter(|r| carries_envelope_unmapped(r))
            .map(|r| serde_json::to_vec(&r.payload["unmapped"]).unwrap().len())
            .sum();
        assert!(cloned <= MAX_ENVELOPE_UNMAPPED_FANOUT_BYTES + 64 * 1024, "cloned {cloned} bytes");
    }

    #[test]
    fn mythos_f002_small_envelope_unmapped_still_reaches_every_record() {
        let registry = ParserRegistry::new();
        let mut acc = accumulator(&registry);
        acc.ingest_json_item(envelope(2_000, 64), 0);
        assert_eq!(acc.records.len(), 2_000);
        assert!(acc.records.iter().all(carries_envelope_unmapped));
        assert_eq!(acc.oversize_rejected, 0);
    }
}

#[cfg(test)]
mod headroom_telemetry_tests {
    use super::*;

    #[test]
    fn headroom_proc_status_and_cgroup_v2_v1_parsing_handles_limits_and_unlimited() {
        let status = "Name:\tnano-spool\nVmPeak:\t2048000 kB\nVmRSS:\t524288 kB\nThreads:\t16\n";
        assert_eq!(
            parse_proc_status_vm_rss_bytes(status),
            Some(524_288 * 1024)
        );
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tnano-spool\n"), None);

        assert_eq!(parse_cgroup_memory_limit_bytes("4294967296\n"), Some(4_294_967_296));
        assert_eq!(parse_cgroup_memory_limit_bytes("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit_bytes("0\n"), None);
        // Classic Linux cgroup v1 unlimited sentinel ((i64::MAX / 4096) * 4096)
        assert_eq!(parse_cgroup_memory_limit_bytes("9223372036854771712\n"), None);

        let dir = tempfile::tempdir().unwrap();
        let proc_path = dir.path().join("status");
        let v2_path = dir.path().join("memory.max");
        let v1_path = dir.path().join("memory.limit_in_bytes");
        std::fs::write(&proc_path, status).unwrap();
        std::fs::write(&v1_path, "2147483648\n").unwrap();

        // When v2 absent, fall back to v1.
        assert_eq!(
            read_process_memory_from_paths(&proc_path, &v2_path, &v1_path),
            (Some(524_288 * 1024), Some(2_147_483_648))
        );
        // When v2 exists and says "max", treat as unlimited (do NOT fall back to stale v1).
        std::fs::write(&v2_path, "max\n").unwrap();
        assert_eq!(
            read_process_memory_from_paths(&proc_path, &v2_path, &v1_path),
            (Some(524_288 * 1024), None)
        );
        // When v2 exists with concrete cap, prefer v2.
        std::fs::write(&v2_path, "8589934592\n").unwrap();
        assert_eq!(
            read_process_memory_from_paths(&proc_path, &v2_path, &v1_path),
            (Some(524_288 * 1024), Some(8_589_934_592))
        );
    }

    #[test]
    fn headroom_size_parser_and_bounded_dir_walk_handle_edge_cases() {
        assert_eq!(parse_duckdb_temp_size_bytes("10GB"), Some(10 * 1024 * 1024 * 1024));
        assert_eq!(parse_duckdb_temp_size_bytes("2GiB"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_duckdb_temp_size_bytes("512MB"), Some(512 * 1024 * 1024));
        assert_eq!(parse_duckdb_temp_size_bytes("1.5GB"), Some(1_610_612_736));
        assert_eq!(parse_duckdb_temp_size_bytes("4096"), Some(4096));
        assert_eq!(parse_duckdb_temp_size_bytes(""), None);
        assert_eq!(parse_duckdb_temp_size_bytes("invalid"), None);

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("duckdb_spill/run_1")).unwrap();
        std::fs::create_dir_all(dir.path().join("eng_1")).unwrap();
        std::fs::create_dir_all(dir.path().join("cold_cache")).unwrap();
        std::fs::create_dir_all(dir.path().join("otel_remote")).unwrap();
        // Spill files that MUST be counted:
        std::fs::write(dir.path().join("duckdb_spill/run_1/tmp.duckdb"), vec![0u8; 3072]).unwrap();
        std::fs::write(dir.path().join("eng_1/spill.tmp"), vec![0u8; 4096]).unwrap();
        // Hot segments, cold-tier Parquet cache, and OTel remote cache that MUST NOT be counted:
        std::fs::write(dir.path().join("hot_segment.seg"), vec![1u8; 100_000]).unwrap();
        std::fs::write(dir.path().join("cold_cache/warm.parquet"), vec![2u8; 200_000]).unwrap();
        std::fs::write(dir.path().join("otel_remote/blob.parquet"), vec![3u8; 300_000]).unwrap();
        std::fs::write(dir.path().join("root_unrelated.tmp"), vec![4u8; 1024]).unwrap();

        assert_eq!(bounded_duckdb_spill_used_bytes(dir.path(), 4, 100), Some(7168));
        assert_eq!(
            bounded_duckdb_spill_used_bytes(&dir.path().join("duckdb_spill"), 4, 100),
            Some(3072)
        );
        assert_eq!(
            bounded_duckdb_spill_used_bytes(&dir.path().join("missing"), 4, 100),
            None
        );
    }

    #[test]
    fn headroom_cgroup_non_root_hierarchy_and_working_set_math() {
        let dir = tempfile::tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        let slice_dir = cg_root.join("system.slice/nano-spool.service");
        std::fs::create_dir_all(&slice_dir).unwrap();
        let status = dir.path().join("status");
        let proc_cg = dir.path().join("cgroup.proc");
        std::fs::write(&status, "Name:\tnano-spool\nVmRSS:\t262144 kB\n").unwrap(); // 256 MiB
        std::fs::write(&proc_cg, "0::/system.slice/nano-spool.service\n").unwrap();
        // Host root says "max", slice caps at 4 GiB with 3.5 GiB working-set (5.5 GiB current - 2.0 GiB inactive_file).
        std::fs::write(cg_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(slice_dir.join("memory.max"), "4294967296\n").unwrap();
        std::fs::write(slice_dir.join("memory.current"), "5905580032\n").unwrap();
        std::fs::write(slice_dir.join("memory.stat"), "inactive_file 2147483648\n").unwrap();

        let (rss, lim, cur, ws) = read_process_memory_from_roots(&status, &proc_cg, &cg_root);
        assert_eq!(rss, Some(256 * 1024 * 1024));
        assert_eq!(lim, Some(4 * 1024 * 1024 * 1024));
        assert_eq!(cur, Some(5_905_580_032));
        assert_eq!(ws, Some(5_905_580_032 - 2_147_483_648));

        // Cgroup v1 fallback under non-root `/docker/spool1`.
        let v1_root = dir.path().join("cg_v1");
        let v1_dir = v1_root.join("memory/docker/spool1");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::write(&proc_cg, "5:memory:/docker/spool1\n").unwrap();
        std::fs::write(v1_dir.join("memory.limit_in_bytes"), "2147483648\n").unwrap();
        std::fs::write(v1_dir.join("memory.usage_in_bytes"), "1900000000\n").unwrap();
        std::fs::write(v1_dir.join("memory.stat"), "total_inactive_file 200000000\n").unwrap();
        let (_, v1_lim, v1_cur, v1_ws) = read_process_memory_from_roots(&status, &proc_cg, &v1_root);
        assert_eq!(v1_lim, Some(2_147_483_648));
        assert_eq!(v1_cur, Some(1_900_000_000));
        assert_eq!(v1_ws, Some(1_700_000_000));
    }

    #[test]
    fn headroom_manifest_tier_tombstone_and_compaction_backlog_counts() {
        use crate::storage::live_store::{
            ManifestSegmentEntry, PendingDeleteEntry, SegmentManifest, TIER_L0, TIER_L1, TIER_L2,
        };
        let make_seg = |id: &str, tier: &str, class_uid: u32, day_ms: i64| ManifestSegmentEntry {
            segment_id: id.to_string(),
            file_name: format!("{id}.seg"),
            tier: tier.to_string(),
            class_uid,
            ocsf_version: crate::types::OcsfVersion::V1_10,
            tenant_id: "default".to_string(),
            row_count: 100,
            min_event_time_ms: day_ms,
            max_event_time_ms: day_ms,
            raw_wire_bytes: 4096,
            segment_file_bytes: 1024,
            source_type_ids: Vec::new(),
            source_type_names: BTreeMap::new(),
            cold_uri: None,
            parser_revisions: BTreeMap::new(),
            flush_id: None,
        };
        let day0 = 1_700_000_000_000i64;
        let mut manifest = SegmentManifest::empty();
        // 8 L0 segments in same group (meets threshold 8 -> 8 pending)
        for i in 0..8 {
            manifest.segments.push(make_seg(&format!("l0_a_{i}"), TIER_L0, 3002, day0));
        }
        // 3 L0 segments in another class (below threshold 8 -> 0 pending)
        for i in 0..3 {
            manifest.segments.push(make_seg(&format!("l0_b_{i}"), TIER_L0, 4001, day0));
        }
        // 4 L1 segments in same group (meets threshold 4 -> 4 pending)
        for i in 0..4 {
            manifest.segments.push(make_seg(&format!("l1_a_{i}"), TIER_L1, 3002, day0));
        }
        // 2 L2 segments
        for i in 0..2 {
            manifest.segments.push(make_seg(&format!("l2_a_{i}"), TIER_L2, 3002, day0));
        }
        // 3 tombstoned segments
        for i in 0..3 {
            manifest.pending_delete.push(PendingDeleteEntry {
                file_name: format!("old_{i}.seg"),
                size_bytes: 1024,
                delete_after_ms: day0 + 30_000,
            });
        }

        let (total, l0, l1, l2, tombstoned, pending) = summarize_manifest_headroom(&manifest, 8, 4);
        assert_eq!(total, 17);
        assert_eq!(l0, 11);
        assert_eq!(l1, 4);
        assert_eq!(l2, 2);
        assert_eq!(tombstoned, 3);
        assert_eq!(pending, 12); // 8 L0 + 4 L1
        // Threshold < 2 disables that tier (0 pending, matching ManifestCoordinator).
        let (_, _, _, _, _, disabled_pending) = summarize_manifest_headroom(&manifest, 0, 1);
        assert_eq!(disabled_pending, 0);
    }

    #[test]
    fn headroom_coordinator_snapshot_excludes_quarantined_and_skipped_and_uses_live_thresholds() {
        use crate::storage::live_store::{
            ManifestCoordinator, ManifestSegmentEntry, TIER_L0, TIER_L1, TIER_L2,
        };
        let dir = tempfile::tempdir().unwrap();
        let coord = Arc::new(ManifestCoordinator::open(dir.path()).unwrap());
        let day0 = 1_760_000_000_000i64;
        let make_seg = |id: &str, tier: &str, class_uid: u32| ManifestSegmentEntry {
            segment_id: id.to_string(),
            file_name: format!("{id}.seg"),
            tier: tier.to_string(),
            class_uid,
            ocsf_version: crate::types::OcsfVersion::V1_9,
            tenant_id: "default".to_string(),
            row_count: 10,
            min_event_time_ms: day0,
            max_event_time_ms: day0 + 1_000,
            raw_wire_bytes: 1_024,
            segment_file_bytes: 256,
            source_type_ids: vec![1],
            source_type_names: std::collections::BTreeMap::new(),
            cold_uri: None,
            parser_revisions: std::collections::BTreeMap::new(),
            flush_id: None,
        };

        // 4 L0 segments in class 3002 (at live compact_threshold=4 -> 4 pending)
        // + 3 L1 segments in class 4001 (at live l2_compact_threshold=3 -> 3 pending)
        // + 1 L2 segment.
        for i in 0..4 {
            coord
                .commit_segment(make_seg(&format!("l0_q_{i}"), TIER_L0, 3002), None)
                .unwrap();
        }
        for i in 0..3 {
            coord
                .commit_segment(make_seg(&format!("l1_q_{i}"), TIER_L1, 4001), None)
                .unwrap();
        }
        coord
            .commit_segment(make_seg("l2_q_0", TIER_L2, 1007), None)
            .unwrap();

        let provider = build_coordinator_headroom_provider(
            Arc::clone(&coord),
            4,
            3,
            None,
            None,
        );
        let snap1 = provider();
        assert_eq!(snap1.active_segments_total, 8);
        assert_eq!(snap1.l0_segments, 4);
        assert_eq!(snap1.l1_segments, 3);
        assert_eq!(snap1.l2_segments, 1);
        assert_eq!(snap1.compaction_pending_segments, 7); // 4 L0 + 3 L1 under live (4, 3) thresholds

        // Quarantine one L0 and compaction-skip one L1 -> neither group meets threshold anymore,
        // and the cached provider immediately reflects the updated coordinator snapshot!
        coord.quarantine_segment("l0_q_0");
        coord.skip_segment_compaction("l1_q_0");
        let snap2 = provider();
        assert_eq!(snap2.active_segments_total, 8);
        assert_eq!(snap2.compaction_pending_segments, 0);

        // Removing on-disk manifest proves the coordinator snapshot never reloads from disk.
        let _ = std::fs::remove_file(dir.path().join("manifest.json"));
        let _ = std::fs::remove_file(dir.path().join("manifest.deltas.jsonl"));
        let snap3 = collect_spool_headroom_snapshot_from_coordinator(&coord, 4, 3, None, None);
        assert_eq!(snap3.active_segments_total, 8);
        assert_eq!(snap3.compaction_pending_segments, 0);
    }

    #[test]
    fn headroom_collect_from_real_data_and_scratch_dirs() {
        let data_dir = tempfile::tempdir().unwrap();
        let scratch_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(scratch_dir.path().join("duckdb_spill")).unwrap();
        std::fs::create_dir_all(scratch_dir.path().join("cold_cache")).unwrap();
        std::fs::write(
            scratch_dir.path().join("duckdb_spill/query_1.tmp"),
            vec![7u8; 8192],
        )
        .unwrap();
        // Cold-tier cache and .seg files must NOT inflate scratch_used_bytes!
        std::fs::write(
            scratch_dir.path().join("cold_cache/cached.parquet"),
            vec![9u8; 65_536],
        )
        .unwrap();
        std::fs::write(scratch_dir.path().join("0001.seg"), vec![8u8; 65_536]).unwrap();
        let dp = DiskPressureStatus::default();
        dp.update_fs_emergency_watermark(
            Some(crate::storage::live_store::FsDiskStats {
                total_bytes: 10_000,
                available_bytes: 1_500,
            }),
            95,
        );
        let snap = collect_spool_headroom_snapshot(
            Some(data_dir.path()),
            Some(scratch_dir.path()),
            Some(&dp),
        );
        assert_eq!(snap.scratch_used_bytes, Some(8192));
        assert!(snap.scratch_cap_bytes.is_some_and(|b| b > 0));
        assert_eq!(snap.data_dir_total_bytes, Some(10_000));
        assert_eq!(snap.data_dir_used_bytes, Some(8_500));
        assert!((snap.data_dir_disk_usage_fraction.unwrap() - 0.85).abs() < 1e-6);
    }

    #[tokio::test]
    async fn headroom_health_and_metrics_expose_additive_fields_backward_compatibly() {
        let snap = SpoolHeadroomSnapshot {
            active_segments_total: 42,
            l0_segments: 12,
            l1_segments: 20,
            l2_segments: 10,
            tombstoned_segments: 3,
            compaction_pending_segments: 16,
            process_rss_bytes: Some(3_400_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_current_bytes: Some(4_200_000_000),
            cgroup_memory_working_set_bytes: Some(3_600_000_000),
            scratch_used_bytes: Some(8_500_000_000),
            scratch_cap_bytes: Some(10_000_000_000),
            data_dir_disk_usage_fraction: Some(0.875),
            data_dir_total_bytes: Some(100_000_000_000),
            data_dir_used_bytes: Some(87_500_000_000),
        };
        let snap_clone = snap.clone();
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                headroom_provider: Some(Arc::new(move || snap_clone.clone())),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // /health keeps all legacy fields AND exposes additive headroom fields.
        let h_resp = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(h_resp.status(), StatusCode::OK);
        let h_json: JsonValue = h_resp.json().await.unwrap();
        assert_eq!(h_json["status"], "ok");
        assert_eq!(h_json["ready"], true);
        assert_eq!(h_json["active_segments_total"], 42);
        assert_eq!(h_json["l0_segments"], 12);
        assert_eq!(h_json["l1_segments"], 20);
        assert_eq!(h_json["l2_segments"], 10);
        assert_eq!(h_json["tombstoned_segments"], 3);
        assert_eq!(h_json["compaction_pending_segments"], 16);
        assert_eq!(h_json["process_rss_bytes"], 3_400_000_000u64);
        assert_eq!(h_json["cgroup_memory_limit_bytes"], 4_000_000_000u64);
        assert_eq!(h_json["cgroup_memory_current_bytes"], 4_200_000_000u64);
        assert_eq!(h_json["cgroup_memory_working_set_bytes"], 3_600_000_000u64);
        assert_eq!(h_json["scratch_used_bytes"], 8_500_000_000u64);
        assert_eq!(h_json["scratch_cap_bytes"], 10_000_000_000u64);
        assert!((h_json["data_dir_disk_usage_fraction"].as_f64().unwrap() - 0.875).abs() < 1e-6);

        // /metrics emits headroom gauges without duplicating existing metric names,
        // using container working-set (3.6 GB / 4.0 GB = 0.90) for memory utilization ratio.
        let m_resp = client.get(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(m_resp.status(), StatusCode::OK);
        let m_text = m_resp.text().await.unwrap();
        assert!(m_text.contains("nano_spool_headroom_active_segments{tier=\"total\"} 42"));
        assert!(m_text.contains("nano_spool_headroom_active_segments{tier=\"l0\"} 12"));
        assert!(m_text.contains("nano_spool_headroom_active_segments{tier=\"tombstoned\"} 3"));
        assert!(m_text.contains("nano_spool_headroom_compaction_backlog_segments 16"));
        assert!(m_text.contains("nano_spool_headroom_process_rss_bytes 3400000000"));
        assert!(m_text.contains("nano_spool_headroom_cgroup_memory_working_set_bytes 3600000000"));
        assert!(m_text.contains("nano_spool_headroom_cgroup_memory_limit_bytes 4000000000"));
        assert!(m_text.contains("nano_spool_headroom_memory_utilization_ratio 0.900000"));
        assert!(m_text.contains("nano_spool_headroom_scratch_used_bytes 8500000000"));
        assert!(m_text.contains("nano_spool_headroom_scratch_cap_bytes 10000000000"));
        assert!(m_text.contains("nano_spool_headroom_data_dir_disk_usage_ratio 0.875000"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn headroom_health_gates_telemetry_behind_authorize_telemetry_with_zero_unauth_disk_walk()
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_provider = Arc::clone(&calls);
        let snap = SpoolHeadroomSnapshot {
            active_segments_total: 120,
            l0_segments: 20,
            l1_segments: 30,
            l2_segments: 70,
            tombstoned_segments: 4,
            compaction_pending_segments: 16,
            process_rss_bytes: Some(2_000_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_current_bytes: Some(2_200_000_000),
            cgroup_memory_working_set_bytes: Some(2_100_000_000),
            scratch_used_bytes: Some(1_000_000_000),
            scratch_cap_bytes: Some(10_000_000_000),
            data_dir_disk_usage_fraction: Some(0.60),
            data_dir_total_bytes: Some(100_000_000_000),
            data_dir_used_bytes: Some(60_000_000_000),
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                allow_unauthenticated_internal: false,
                internal_control_token: Some("ctrl-secret-42".to_string()),
                headroom_provider: Some(Arc::new(move || {
                    calls_for_provider.fetch_add(1, Ordering::SeqCst);
                    snap.clone()
                })),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Unauthenticated /health stays minimal 200 OK with ZERO headroom fields and ZERO provider/disk calls.
        let unauth_resp = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::OK);
        let unauth_json: JsonValue = unauth_resp.json().await.unwrap();
        assert_eq!(unauth_json["status"], "ok");
        assert_eq!(unauth_json["ready"], true);
        for key in [
            "active_segments_total",
            "l0_segments",
            "compaction_pending_segments",
            "process_rss_bytes",
            "cgroup_memory_limit_bytes",
            "scratch_used_bytes",
            "data_dir_disk_usage_fraction",
        ] {
            assert!(
                unauth_json.get(key).is_none(),
                "unauthenticated /health must omit {key}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 2. Wrong token also keeps /health minimal without running headroom probes.
        let wrong_resp = client
            .get(format!("{base}/health"))
            .header("X-Nano-Internal-Token", "wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_resp.status(), StatusCode::OK);
        let wrong_json: JsonValue = wrong_resp.json().await.unwrap();
        assert!(wrong_json.get("active_segments_total").is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 3. Authorized via X-Nano-Internal-Token returns full headroom telemetry.
        let tok_resp = client
            .get(format!("{base}/health"))
            .header("X-Nano-Internal-Token", "ctrl-secret-42")
            .send()
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let tok_json: JsonValue = tok_resp.json().await.unwrap();
        assert_eq!(tok_json["active_segments_total"], 120);
        assert_eq!(tok_json["process_rss_bytes"], 2_000_000_000u64);
        assert_eq!(tok_json["cgroup_memory_working_set_bytes"], 2_100_000_000u64);
        assert_eq!(tok_json["scratch_used_bytes"], 1_000_000_000u64);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4. Authorized via Authorization: Bearer also returns full headroom telemetry.
        let bearer_resp = client
            .get(format!("{base}/health"))
            .header("Authorization", "Bearer ctrl-secret-42")
            .send()
            .await
            .unwrap();
        assert_eq!(bearer_resp.status(), StatusCode::OK);
        let bearer_json: JsonValue = bearer_resp.json().await.unwrap();
        assert_eq!(bearer_json["active_segments_total"], 120);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn forge_promote_idempotent_fast_path_and_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = tmp.path().join("auto_parsers");
        let registry = Arc::new(ParserRegistry::new());
        let forge = Arc::new(ForgeAutoSynthesizer::offline());
        let sample = r#"{"ts":"2026-08-18T20:00:00Z","action":"allow","src_ip":"10.1.2.3","dst_ip":"10.4.5.6","user":"alice","event_type":"login"}"#;
        let samples = vec![sample.to_string()];
        let artifact = forge
            .forge_only(&samples, Some("idempotent_fast_path"))
            .await
            .expect("offline forge must synthesize a valid parser");
        let parser_name = artifact.parser_name.clone();
        let yaml_v1 = artifact.parser_yaml.clone();
        let yaml_v1_sha = sha256_hex(yaml_v1.as_bytes());
        let tenant = "tenant-fast-path";
        let ctrl_tok = "ctrl-fast-path-secret";

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                internal_control_token: Some(ctrl_tok.to_string()),
                forge: Some(Arc::clone(&forge)),
                auto_parsers_dir: Some(auto_dir.clone()),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Initial revisioned promote compiles, verifies, persists, and hot-swaps.
        let p1: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-1",
                "source_hint": "idempotent_fast_path",
                "samples": samples,
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p1["promoted"], true);
        assert_ne!(p1["unchanged"], true);
        let gen1 = p1["generation"].as_u64().expect("generation");

        // GET /status exposes yaml_sha256, disabled=false, loaded_in_registry=true.
        let st1: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ctrl_row = st1["forge_control"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tenant_id"] == tenant && r["parser_name"] == parser_name)
            .expect("forge_control entry");
        assert_eq!(ctrl_row["active_revision"], 1);
        assert_eq!(ctrl_row["yaml_sha256"], yaml_v1_sha);
        assert_eq!(ctrl_row["disabled"], false);
        assert_eq!(ctrl_row["loaded_in_registry"], true);
        let tracked_row = st1["auto_forged_parsers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tenant_id"] == tenant && r["parser_name"] == parser_name)
            .expect("auto_forged_parsers entry");
        assert_eq!(tracked_row["yaml_sha256"], yaml_v1_sha);
        assert_eq!(tracked_row["loaded_in_registry"], true);

        let ledger_file = auto_dir.join(crate::ingest::forge_control::FORGE_CONTROL_LEDGER_FILENAME);
        let rev_dir = auto_dir
            .join(crate::ingest::forge_bridge::REVISIONS_SUBDIR)
            .join(crate::ingest::forge_bridge::sanitize_tenant_dir(tenant).unwrap())
            .join(&parser_name);
        assert!(rev_dir.join("v1.yaml").is_file());
        assert!(!rev_dir.join("v2.yaml").exists());
        #[cfg(unix)]
        let ledger_ino1 = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&ledger_file).unwrap().ino()
        };

        // 2. Repeat promote with identical (rev=1, yaml, fp, source_hint) and empty samples
        //    (reconciler tick): zero-compile fast-path, zero disk writes, zero generation bump!
        let p2: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-1",
                "source_hint": "idempotent_fast_path",
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p2["promoted"], true);
        assert_eq!(p2["unchanged"], true);
        assert_eq!(p2["generation"].as_u64(), Some(gen1));
        assert_eq!(p2["hotswap_us"].as_u64(), Some(0));
        assert!(!rev_dir.join("v2.yaml").exists(), "fast-path must not write disk archives");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&ledger_file).unwrap().ino(),
                ledger_ino1,
                "fast-path must not rewrite .forge_control.json"
            );
        }

        // 2b. Repeat promote with identical explicit samples also hits fast-path!
        let p2_samples: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-1",
                "source_hint": "idempotent_fast_path",
                "samples": samples,
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p2_samples["promoted"], true);
        assert_eq!(p2_samples["unchanged"], true);
        assert_eq!(p2_samples["generation"].as_u64(), Some(gen1));

        // 3. Changed YAML at the SAME revision MUST NOT short-circuit — recompiles & loads!
        let yaml_v1_mod = format!("{yaml_v1}\n# modified same rev\n");
        let p3: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-1",
                "source_hint": "idempotent_fast_path",
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p3["promoted"], true);
        assert_ne!(p3["unchanged"], true, "changed YAML at same rev must recompile");
        let gen3 = p3["generation"].as_u64().unwrap();
        assert!(gen3 > gen1);

        // 4. Changed fingerprint or source_hint at the SAME revision MUST NOT short-circuit!
        let p4: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p4["promoted"], true);
        assert_ne!(p4["unchanged"], true, "changed fingerprint/source_hint must recompile");
        let gen4 = p4["generation"].as_u64().unwrap();
        assert!(gen4 > gen3);

        // 5. Changed `install_disabled` flag at the SAME revision MUST NOT short-circuit!
        let p5: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1,
                "install_disabled": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p5["promoted"], true);
        assert_eq!(p5["installed_disabled"], true);
        assert_ne!(p5["unchanged"], true, "active -> install_disabled must not short-circuit");
        assert!(!registry.has_active_tenant_auto_parser(tenant, &parser_name));

        // 5b. Repeat install_disabled=true at same revision IS a fast-path no-op!
        let gen_after_dis = registry.generation();
        let p5_rep: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1,
                "install_disabled": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p5_rep["promoted"], true);
        assert_eq!(p5_rep["unchanged"], true);
        assert_eq!(p5_rep["installed_disabled"], true);
        assert_eq!(registry.generation(), gen_after_dis);

        // 5c. Flipping back to install_disabled=false re-activates and DOES NOT short-circuit!
        let p5_active: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1,
                "install_disabled": false
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p5_active["promoted"], true);
        assert_ne!(p5_active["unchanged"], true);
        assert!(registry.has_active_tenant_auto_parser(tenant, &parser_name));

        // 6. Evict from ParserRegistry directly: ledger & tracked still have rev=1,
        //    but missing parser in registry MUST NOT short-circuit!
        assert!(registry.remove_auto_parser(tenant, &parser_name).is_some());
        assert!(!registry.has_active_tenant_auto_parser(tenant, &parser_name));
        let p6: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p6["promoted"], true);
        assert_ne!(p6["unchanged"], true, "evicted parser must recompile & reload into registry");
        assert!(registry.has_active_tenant_auto_parser(tenant, &parser_name));

        // 7. Advance to rev=2, then push stale rev=1 -> MUST still return HTTP 409!
        let p7: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 2
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p7["promoted"], true);
        assert_ne!(p7["unchanged"], true, "new revision 2 must not short-circuit against rev 1");

        let stale_resp = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 1
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
        let stale_body: JsonValue = stale_resp.json().await.unwrap();
        assert_eq!(stale_body["stale_revision"], true);
        assert_eq!(stale_body["active_revision"], 2);

        handle.shutdown().await;

        // 8. Cold boot with stale `.forge_control.json` (active_revision=2) but missing parser.yaml
        //    on disk: MUST NOT short-circuit — recompiles & restores parser cleanly!
        let active_parser_dir = auto_dir
            .join(crate::ingest::forge_bridge::sanitize_tenant_dir(tenant).unwrap())
            .join(&parser_name);
        std::fs::remove_dir_all(&active_parser_dir).unwrap();

        let registry2 = Arc::new(ParserRegistry::new());
        let forge2 = Arc::new(ForgeAutoSynthesizer::offline());
        let _ = forge2.load_persisted_auto_parsers(&registry2, &auto_dir).unwrap();
        let handle2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry2),
            None,
            IngestServerConfig {
                internal_control_token: Some(ctrl_tok.to_string()),
                forge: Some(Arc::clone(&forge2)),
                auto_parsers_dir: Some(auto_dir.clone()),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base2 = handle2.base_url();

        let st_cold: JsonValue = client
            .get(format!("{base2}/internal/parsers/forge/status"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ctrl_cold = st_cold["forge_control"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["tenant_id"] == tenant && r["parser_name"] == parser_name)
            .expect("stale ledger entry survives restart");
        assert_eq!(ctrl_cold["active_revision"], 2);
        assert!(ctrl_cold.get("yaml_sha256").is_none());
        assert_eq!(ctrl_cold["loaded_in_registry"], false);

        let p_cold: JsonValue = client
            .post(format!("{base2}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 2
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_cold["promoted"], true);
        assert_ne!(p_cold["unchanged"], true, "cold boot missing yaml must recompile & restore");
        assert!(registry2.has_active_tenant_auto_parser(tenant, &parser_name));
        assert!(active_parser_dir
            .join(crate::ingest::forge_bridge::PARSER_YAML_FILENAME)
            .is_file());

        // Subsequent push at rev=2 now hits the zero-compile fast-path!
        let p_warm: JsonValue = client
            .post(format!("{base2}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 2
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_warm["promoted"], true);
        assert_eq!(p_warm["unchanged"], true);

        // 9. P2-3: A stray `.disabled` marker file on disk while active in memory MUST invalidate
        //    the `install_disabled=false` fast-path so promote runs and removes the stray marker!
        let stray_marker =
            active_parser_dir.join(crate::ingest::forge_bridge::DISABLED_MARKER_FILENAME);
        std::fs::write(&stray_marker, b"stray").unwrap();
        assert!(stray_marker.exists());
        let p_stray: JsonValue = client
            .post(format!("{base2}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 2,
                "install_disabled": false
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_stray["promoted"], true);
        assert_ne!(
            p_stray["unchanged"], true,
            "stray .disabled marker must invalidate install_disabled=false fast-path"
        );
        assert!(
            !stray_marker.exists(),
            "promote must clean up the stray .disabled marker on disk"
        );

        // Subsequent push after cleanup hits fast-path again.
        let p_after_cleanup: JsonValue = client
            .post(format!("{base2}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml_v1_mod,
                "tenant_id": tenant,
                "fingerprint": "fp:fast-2",
                "fingerprints": ["fp:fast-extra"],
                "source_hint": "idempotent_fast_path_v2",
                "revision": 2,
                "install_disabled": false
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_after_cleanup["promoted"], true);
        assert_eq!(p_after_cleanup["unchanged"], true);

        handle2.shutdown().await;
    }

    #[tokio::test]
    async fn rc16_internal_storage_retention_endpoints_validate_auth_and_dispatch() {
        use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};

        let ctrl_tok = "rc16-retention-ctrl-token";
        let active_days = Arc::new(AtomicU32::new(365));
        let active_for_put = Arc::clone(&active_days);
        let active_for_run = Arc::clone(&active_days);

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            internal_control_token: Some(ctrl_tok.to_string()),
            retention_update_handler: Some(Arc::new(move |days| {
                active_for_put.store(days, AtomicOrdering::Release);
                Ok(serde_json::json!({
                    "success": true,
                    "retention_days": days,
                    "engine_retention_days": days,
                }))
            })),
            retention_run_handler: Some(Arc::new(move |override_days| {
                let effective = override_days.unwrap_or_else(|| active_for_run.load(AtomicOrdering::Acquire));
                Ok(serde_json::json!({
                    "success": true,
                    "retention_days": effective,
                    "rows_deleted": 42,
                }))
            })),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), reg, None, cfg)
            .await
            .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Missing token -> 401
        let unauth = client
            .put(format!("{base}/internal/storage/retention"))
            .json(&serde_json::json!({ "retention_days": 30 }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Out-of-range -> 400
        let bad = client
            .put(format!("{base}/internal/storage/retention"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({ "retention_days": 0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);

        // Valid PUT -> 200 and updates live retention
        let ok: JsonValue = client
            .put(format!("{base}/internal/storage/retention"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({ "retention_days": 45 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok["retention_days"], 45);
        assert_eq!(active_days.load(AtomicOrdering::Acquire), 45);

        // Valid POST /run -> 200 with rows_deleted
        let run_resp: JsonValue = client
            .post(format!("{base}/internal/storage/retention/run"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({ "retention_days": 45 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(run_resp["rows_deleted"], 42);
        assert_eq!(run_resp["retention_days"], 45);

        handle.shutdown().await;
    }

    #[test]
    fn dynamic_ingest_token_store_tracks_usage_across_reloads_and_renders_prometheus() {
        let store = DynamicIngestTokenStore::new();
        let raw_token = "nit_test_secret_token_value";
        let token_hash = crate::storage::hex_encode(&crate::storage::sha256(raw_token.as_bytes()));
        let cred_id = "01955555-5555-7555-8555-555555555555";
        let loaded = store
            .replace_tokens(vec![DynamicIngestToken {
                id: cred_id.to_string(),
                token_hash: token_hash.clone(),
                source_type: Some("okta".to_string()),
                tenant_id: None,
                enabled: true,
                ingest_mode: IngestMode::Standard,
                skip_enrichment: Some(false),
                skip_pipelines: Some(false),
            }])
            .expect("replace_tokens succeeds");
        assert_eq!(loaded, 1);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {raw_token}")).unwrap(),
        );
        let caller = store
            .authenticate_headers(&headers, &[], false)
            .expect("dynamic token must authenticate");
        assert_eq!(caller.credential_id(), Some(cred_id));

        store.record_credential_request(cred_id);
        store.record_credential_request(cred_id);

        // Reloading the token list must preserve existing usage counters.
        store
            .replace_tokens(vec![DynamicIngestToken {
                id: cred_id.to_string(),
                token_hash,
                source_type: Some("okta".to_string()),
                tenant_id: None,
                enabled: true,
                ingest_mode: IngestMode::Standard,
                skip_enrichment: Some(false),
                skip_pipelines: Some(false),
            }])
            .expect("second replace_tokens succeeds");
        store.record_credential_request(cred_id);

        let mut prom = String::new();
        store.render_prometheus_usage(&mut prom);
        assert!(
            prom.contains(&format!(
                "nanosiem_vector_hashed_token_requests_total{{credential_id=\"{cred_id}\"}} 3"
            )),
            "expected credential usage line in Prometheus output, got:\n{prom}"
        );
    }

    #[tokio::test]
    async fn nan_6186_http_hec_and_otlp_ingest_expose_per_credential_usage_on_metrics() {
        let registry = Arc::new(ParserRegistry::new());
        let dynamic_tokens = Arc::new(DynamicIngestTokenStore::new());
        let cred_id = "01941234-5678-7abc-8def-0123456789ab";
        let raw_token = "nsi_nan6186_test_token_value_1234567890";
        let token_hash = crate::storage::hex_encode(&crate::storage::sha256(raw_token.as_bytes()));
        let ctrl_tok = "nan6186-internal-ctrl-tok";

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                dynamic_tokens: Some(Arc::clone(&dynamic_tokens)),
                internal_control_token: Some(ctrl_tok.to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Push the dynamic token via `/internal/ingest/tokens` exactly as nanosiem-api/jobs does.
        let sync_resp = client
            .post(format!("{base}/internal/ingest/tokens"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "tokens": [{
                    "id": cred_id,
                    "token_hash": token_hash,
                    "source_type": "ops_platform_api",
                    "tenant_id": "default",
                    "enabled": true,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sync_resp.status(), StatusCode::OK);

        // 1. Generic HTTP `/ingest` with `Authorization: Bearer <token>`
        let r1 = client
            .post(format!("{base}/ingest"))
            .header(header::AUTHORIZATION, format!("Bearer {raw_token}"))
            .json(&serde_json::json!({"message": "hello from http ingest"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // 2. Splunk HEC `/services/collector/event` with `Authorization: Splunk <token>`
        let r2 = client
            .post(format!("{base}/services/collector/event"))
            .header(header::AUTHORIZATION, format!("Splunk {raw_token}"))
            .json(&serde_json::json!({"event": {"msg": "hello from hec"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        // 3. OTLP `/v1/logs` with `X-Nano-Ingest-Token: <token>`
        let r3 = client
            .post(format!("{base}/v1/logs"))
            .header("X-Nano-Ingest-Token", raw_token)
            .json(&serde_json::json!({"resourceLogs": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);

        // Unauthenticated `/metrics` must fail closed (401).
        let unauth_metrics = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

        // Authenticated `/metrics` must expose the exact counter `3` for `cred_id`.
        let metrics_resp = client
            .get(format!("{base}/metrics"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body = metrics_resp.text().await.unwrap();
        assert!(
            body.contains(&format!(
                "nanosiem_vector_hashed_token_requests_total{{credential_id=\"{cred_id}\"}} 3"
            )),
            "expected credential count 3 in /metrics output, got:\n{body}"
        );

        // Verify Multi-VM HPA delta draining returns the exact same delta (3) with valid timestamp.
        let deltas = dynamic_tokens.take_usage_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].0, cred_id);
        assert_eq!(deltas[0].1, 3);
        assert!(deltas[0].2 > 0);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn ws2_forge_repair_enforces_blocked_cooldown_429_unless_forced_and_cas_unchanged_realigns_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(ParserRegistry::new());
        let auto_dir = dir.path().join("auto_parsers");
        let forge = Arc::new(ForgeAutoSynthesizer::offline());
        let ctrl_tok = "ws2-test-token";

        // Seed a blocked-repair cooldown for a built-in parser name NOT in `forge.tracked`.
        forge.record_drift_blocked_with_dir(
            "default",
            "nano-platform-api_ocsf",
            "offline blind repair blocked".to_string(),
            vec!["OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED".to_string()],
            Some(&auto_dir),
        );

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&registry),
            None,
            IngestServerConfig {
                forge: Some(Arc::clone(&forge)),
                auto_parsers_dir: Some(auto_dir),
                internal_control_token: Some(ctrl_tok.to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Non-forced repair during blocked cooldown MUST return HTTP 429 Too Many Requests.
        let r429 = client
            .post(format!("{base}/internal/parsers/forge/repair"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_name": "nano-platform-api_ocsf",
                "tenant_id": "default",
                "drifted_samples": [r#"{"msg":"hello"}"#],
                "promote": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r429.status(), StatusCode::TOO_MANY_REQUESTS);
        let body429: JsonValue = r429.json().await.unwrap();
        assert!(body429["cooldown_remaining_secs"].as_u64().unwrap_or(0) > 0);

        // 2. `force: true` bypasses the 429 cooldown gate (reaches parser lookup -> 404/400, not 429).
        let r_forced = client
            .post(format!("{base}/internal/parsers/forge/repair"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_name": "nano-platform-api_ocsf",
                "tenant_id": "default",
                "drifted_samples": [r#"{"msg":"hello"}"#],
                "promote": false,
                "force": true
            }))
            .send()
            .await
            .unwrap();
        assert_ne!(
            r_forced.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "force: true must bypass the blocked-repair 429 cooldown"
        );

        // 3. CAS ledger-realign unchanged fast-path:
        //    Promote valid parser at rev=5, then CAS-realign down to rev=1 with replaces_revision=5
        //    and identical YAML -> MUST return 200 OK with `unchanged: true` and realign ledger to 1!
        let samples = vec![
            r#"{"timestamp":"2026-11-27T12:00:01Z","src_ip":"10.1.0.10","dst_ip":"198.51.100.20","dst_port":443,"protocol":"TCP","action":"allow","bytes_in":500,"bytes_out":1200}"#.to_string(),
            r#"{"timestamp":"2026-11-27T12:00:02Z","src_ip":"10.1.0.11","dst_ip":"198.51.100.21","dst_port":443,"protocol":"TCP","action":"allow","bytes_in":510,"bytes_out":1210}"#.to_string(),
        ];
        let art = ocsf_forge::ForgeEngine::offline(ocsf_forge::ForgeConfig::default())
            .forge(&samples, Some("cas_realign_test"))
            .await
            .unwrap();
        assert!(art.verification.passed);

        let p_rev5: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": art.parser_yaml,
                "tenant_id": "tenant-cas",
                "fingerprint": "fp:cas-1",
                "source_hint": "cas_realign_test",
                "revision": 5
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_rev5["promoted"], true);

        let p_cas: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": art.parser_yaml,
                "tenant_id": "tenant-cas",
                "fingerprint": "fp:cas-1",
                "source_hint": "cas_realign_test",
                "revision": 1,
                "replaces_revision": 5
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p_cas["promoted"], true);
        assert_eq!(
            p_cas["unchanged"], true,
            "CAS ledger-realign with identical YAML must short-circuit as unchanged without 422 re-verify: {p_cas}"
        );

        let status: JsonValue = client
            .get(format!("{base}/internal/parsers/forge/status"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ctrl_entry = status["forge_control"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["tenant_id"] == "tenant-cas" && e["parser_name"] == art.parser_name)
            .expect("forge_control entry present");
        assert_eq!(
            ctrl_entry["active_revision"], 1,
            "ForgeControlLedger must be realigned to revision 1 after CAS unchanged promote: {ctrl_entry}"
        );

        handle.shutdown().await;
    }

    #[test]
    fn bound_source_type_preserves_spoofed_claimed_source_type_without_spoofing_route() {
        let registry = ParserRegistry::new();
        let captured: Arc<std::sync::Mutex<Vec<OcsfRecord>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_sink = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |recs| {
            captured_sink.lock().unwrap().extend(recs);
        });
        let sink_err = AtomicU64::new(0);
        let grant = EnrichmentGrant::default();
        let tier0 = Tier0DetectionEngine::new();
        let ring = Tier0SignalRingBuffer::with_capacity(16);
        let breaker = Tier0RuleFloodBreaker::default();
        let quota = TenantQuotaLimiter::new(0, 0, 1);

        // 1. HEC envelope with spoofed `sourcetype` under a per-source token bound to `e2e_bound`.
        let hec_body = Bytes::from_static(
            br#"{"event":{"message":"hec-spoof-probe"},"sourcetype":"e2e_spoofed_type"}
{"event":{"message":"hec-same-probe"},"sourcetype":"e2e_bound"}
{"event":{"message":"hec-priv-probe"},"sourcetype":"detection_finding"}"#,
        );
        let _ = process_hec_batch(
            &registry,
            Some(&sink),
            None,
            &sink_err,
            None,
            &grant,
            &tier0,
            &ring,
            &breaker,
            &quota,
            "default",
            None,
            Some("e2e_bound"),
            false,
            false,
            false,
            None,
            &hec_body,
            1_760_000_000_000,
            0,
            100,
        );

        // 2. Generic HTTP ingest with spoofed `X-Source-Type` header under the same bound token.
        let generic_body = Bytes::from_static(br#"{"message":"http-header-spoof-probe"}"#);
        let _ = process_generic_batch(
            &registry,
            Some(&sink),
            None,
            &sink_err,
            None,
            &grant,
            &tier0,
            &ring,
            &breaker,
            &quota,
            "default",
            Some("spoofed_header_src"),
            Some("e2e_bound"),
            false,
            false,
            false,
            None,
            &generic_body,
            1_760_000_000_000,
            0,
            100,
        );

        let recs = captured.lock().unwrap();
        assert_eq!(recs.len(), 4);
        let expected_stid = registry.source_type_id("e2e_bound");
        for rec in recs.iter() {
            assert_eq!(rec.source_type, "e2e_bound");
            assert_eq!(rec.source_type_id, expected_stid);
            assert_eq!(
                rec.payload.pointer("/metadata/log_source").and_then(JsonValue::as_str),
                Some("e2e_bound")
            );
        }
        assert_eq!(
            recs[0]
                .payload
                .pointer("/unmapped/claimed_source_type")
                .and_then(JsonValue::as_str),
            Some("e2e_spoofed_type")
        );
        assert_eq!(
            recs[1].payload.pointer("/unmapped/claimed_source_type"),
            None,
            "matching sourcetype must not stamp claimed_source_type"
        );
        assert_eq!(
            recs[2]
                .payload
                .pointer("/unmapped/claimed_source_type")
                .and_then(JsonValue::as_str),
            Some("detection_finding")
        );
        assert_eq!(
            recs[3]
                .payload
                .pointer("/unmapped/claimed_source_type")
                .and_then(JsonValue::as_str),
            Some("spoofed_header_src")
        );
    }

    #[test]
    fn rc14_default_max_inflight_batches_scales_with_cgroup_cpus() {
        assert_eq!(default_max_inflight_batches_for_cpus(1), 32);
        assert_eq!(default_max_inflight_batches_for_cpus(2), 32);
        assert_eq!(default_max_inflight_batches_for_cpus(4), 32);
        assert_eq!(default_max_inflight_batches_for_cpus(8), 32);
        assert_eq!(default_max_inflight_batches_for_cpus(14), 56);
        assert_eq!(default_max_inflight_batches_for_cpus(24), 96);
        assert_eq!(default_max_inflight_batches_for_cpus(64), 96);
    }

    #[tokio::test]
    async fn rc14_sink_backpressure_probe_fast_rejects_pre_body_with_retry_after() {
        let bp_flag = Arc::new(AtomicBool::new(true));
        let sink_calls = Arc::new(AtomicUsize::new(0));
        let sink_calls_cl = Arc::clone(&sink_calls);
        let bp_cl = Arc::clone(&bp_flag);

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            ingest_tokens: vec!["ext-tok".to_string()],
            internal_control_token: Some("int-tok".to_string()),
            allow_unauthenticated_ingest: false,
            allow_unauthenticated_internal: false,
            fallible_sink: Some(Arc::new(move |_batch| {
                sink_calls_cl.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })),
            sink_backpressure_probe: Some(Arc::new(move || bp_cl.load(Ordering::Acquire))),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), reg, None, cfg)
            .await
            .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. External ingest request (including a 256 KiB HTTP/1.1 body) MUST fail-fast with
        //    429 + Retry-After: 1 and 0 sink calls.
        let large_body = format!(r#"{{"message":"{}"}}"#, "x".repeat(256 * 1024));
        let resp = client
            .post(format!("{base}/ingest"))
            .header("authorization", "Bearer ext-tok")
            .header("content-type", "application/json")
            .body(large_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 429);
        assert_eq!(
            resp.headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(sink_calls.load(Ordering::SeqCst), 0);

        // 2. External OTLP log request MUST also fail-fast with 429 + Retry-After: 1.
        let otlp_resp = client
            .post(format!("{base}/otlp/v1/logs"))
            .header("authorization", "Bearer ext-tok")
            .header("content-type", "application/json")
            .body(r#"{"resourceLogs":[]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(otlp_resp.status().as_u16(), 429);
        assert_eq!(
            otlp_resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        // 2b. External OTLP traces MUST NOT be rejected by the OCSF log flusher probe (they
        //     write to `otel_store`, not the log flusher; here `otel_store` is None -> 503).
        let trace_resp = client
            .post(format!("{base}/otlp/v1/traces"))
            .header("authorization", "Bearer ext-tok")
            .header("content-type", "application/json")
            .body(r#"{"resourceSpans":[]}"#)
            .send()
            .await
            .unwrap();
        assert_ne!(
            trace_resp.status().as_u16(),
            429,
            "OTLP traces must not be shed by OCSF log flusher backpressure"
        );

        // 3. Internal control-plane caller presenting explicit X-Nano-Internal-Token MUST bypass
        //    the soft pre-body probe so audit/signals keep their +25% emergency headroom.
        let int_resp = client
            .post(format!("{base}/ingest"))
            .header("authorization", "Bearer ext-tok")
            .header("x-nano-internal-token", "int-tok")
            .header("content-type", "application/json")
            .body(r#"{"message":"control-plane audit"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(int_resp.status().as_u16(), 200);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        // 4. Clearing backpressure admits external traffic normally and `/metrics` exposes counter.
        bp_flag.store(false, Ordering::Release);
        let ok_resp = client
            .post(format!("{base}/ingest"))
            .header("authorization", "Bearer ext-tok")
            .header("content-type", "application/json")
            .body(r#"{"message":"back to normal"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status().as_u16(), 200);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 2);

        let metrics_text = client
            .get(format!("{base}/metrics"))
            .header("x-nano-internal-token", "int-tok")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text.contains("nano_ingest_backpressure_fast_rejected_total 2"),
            "expected fast-reject counter == 2 in /metrics, got: {metrics_text}"
        );
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn rc14_saturated_inflight_limiter_fast_rejects_with_retry_after() {
        // Use a realistic pool (`max_batches = 16`, `reserve_permits = 4`, `per_tenant_cap = 12`)
        // so `batch_permits.available_permits() == 4 > 0` under single-tenant saturation!
        let limiter = Arc::new(IngestInflightLimiter::new(16, 16 * 1024 * 1024));
        assert_eq!(limiter.idle_tenant_reserve(), 4);
        assert_eq!(limiter.per_tenant_cap(), 12);
        assert!(!limiter.is_saturated_for_tenant("default"));

        // Saturate tenant "default" to its per-tenant cap (12 permits); 4 reserve permits stay free.
        let mut default_guards = Vec::new();
        for _ in 0..12 {
            default_guards.push(
                limiter
                    .try_acquire_for("default", 128)
                    .expect("acquire tenant permit"),
            );
        }
        assert!(limiter.try_acquire_for("default", 128).is_none());
        assert_eq!(limiter.batch_permits.available_permits(), 4);
        assert!(
            !limiter.is_saturated_for_tenant("default"),
            "short burst waiters must still be allowed when waiter_permits > 0"
        );

        // Drain all waiter permits -> "default" MUST now be saturated, while idle "tenant-b" is NOT!
        let mut held_waiters = Vec::new();
        while let Ok(p) = limiter.waiter_permits.try_acquire() {
            held_waiters.push(p);
        }
        assert!(limiter.is_saturated_for_tenant("default"));
        assert!(
            !limiter.is_saturated_for_tenant("tenant-b"),
            "idle tenant must retain access to reserve_permits"
        );

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            ingest_tokens: vec!["static-tok".to_string()],
            allow_unauthenticated_ingest: false,
            inflight_limiter: Some(Arc::clone(&limiter)),
            allow_static_key_tenant_header: true,
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config("127.0.0.1:0".parse().unwrap(), reg, None, cfg)
            .await
            .unwrap();
        let client = reqwest::Client::new();

        // Busy tenant "default" fast-rejects pre-body with 429 + Retry-After: 1!
        let resp = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("authorization", "Bearer static-tok")
            .header("content-type", "application/json")
            .body(r#"{"message":"saturated default"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 429);
        assert_eq!(
            resp.headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        // Idle tenant "tenant-b" MUST still be admitted through reserve_permits!
        let idle_resp = client
            .post(format!("{}/ingest", handle.base_url()))
            .header("authorization", "Bearer static-tok")
            .header("content-type", "application/json")
            .header("x-tenant-id", "tenant-b")
            .body(r#"{"message":"idle tenant survives storm"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(idle_resp.status().as_u16(), 200);

        drop(held_waiters);
        drop(default_guards);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn hpa_readyz_gates_control_plane_hydration_and_draining_rejects_internal_ops() {
        let hydrated = Arc::new(AtomicBool::new(false));
        let draining = Arc::new(AtomicBool::new(false));
        let reparse_calls = Arc::new(AtomicU64::new(0));
        let gdpr_calls = Arc::new(AtomicU64::new(0));

        let rep_counter = Arc::clone(&reparse_calls);
        let reparse_handler: ReparseHandler = Arc::new(move |_req| {
            rep_counter.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({ "ok": true }))
        });
        let gdpr_counter = Arc::clone(&gdpr_calls);
        let gdpr_handler: GdprEraseHandler = Arc::new(move |_req| {
            gdpr_counter.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({ "complete": true }))
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("hpa-secret".to_string()),
                internal_admin_token: Some("hpa-admin".to_string()),
                control_plane_hydrated: Some(Arc::clone(&hydrated)),
                draining: Some(Arc::clone(&draining)),
                reparse_handler: Some(reparse_handler),
                gdpr_erase_handler: Some(gdpr_handler),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Before boot control-plane hydration completes: /livez=200, /readyz=503.
        assert_eq!(
            client.get(format!("{base}/livez")).send().await.unwrap().status(),
            StatusCode::OK
        );
        let r_unhydrated = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r_unhydrated.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r_unhydrated_json: ReadyzResponse = r_unhydrated.json().await.unwrap();
        assert!(!r_unhydrated_json.ready);
        assert!(!r_unhydrated_json.control_plane_hydrated);
        assert!(!r_unhydrated_json.draining);

        // 2. Hydration completes -> /readyz=200.
        hydrated.store(true, Ordering::Release);
        let r_ready = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r_ready.status(), StatusCode::OK);
        let r_ready_json: ReadyzResponse = r_ready.json().await.unwrap();
        assert!(r_ready_json.ready);
        assert!(r_ready_json.control_plane_hydrated);
        assert!(!r_ready_json.draining);

        // 3. POST /internal/drain flips draining=true -> /readyz=503, /livez=200, ingest carries
        //    `Connection: close` (keepalive rotation), and /internal/storage/{reparse,gdpr/erase}
        //    fail closed with 503 without invoking handlers!
        let drain_resp = client
            .post(format!("{base}/internal/drain"))
            .header("X-Nano-Internal-Token", "hpa-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(drain_resp.status(), StatusCode::OK);
        assert!(draining.load(Ordering::Acquire));

        let ingest_during_drain = client
            .post(format!("{base}/ingest"))
            .header("content-type", "application/json")
            .body(r#"{"message":"final request during preStop"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(
            ingest_during_drain
                .headers()
                .get("connection")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_ascii_lowercase()),
            Some("close".to_string()),
            "draining ingest responses must carry Connection: close to rotate upstream keepalive pools"
        );
        assert_eq!(
            client.get(format!("{base}/livez")).send().await.unwrap().status(),
            StatusCode::OK
        );
        let r_draining = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(r_draining.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r_draining_json: ReadyzResponse = r_draining.json().await.unwrap();
        assert!(!r_draining_json.ready);
        assert!(r_draining_json.draining);

        let reparse_resp = client
            .post(format!("{base}/internal/storage/reparse"))
            .header("X-Nano-Internal-Token", "hpa-secret")
            .json(&serde_json::json!({ "source_type": "aws_cloudtrail" }))
            .send()
            .await
            .unwrap();
        assert_eq!(reparse_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reparse_calls.load(Ordering::SeqCst), 0);

        let gdpr_resp = client
            .post(format!("{base}/internal/storage/gdpr/erase"))
            .header("X-Nano-Internal-Token", "hpa-secret")
            .header(INTERNAL_ADMIN_TOKEN_HEADER, "hpa-admin")
            .json(&serde_json::json!({
                "tenant_id": "default",
                "subject_values": ["erased@example.com"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(gdpr_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(gdpr_calls.load(Ordering::SeqCst), 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn astra_r3_new_p1_10_shared_rejected_connections_counter_exported_on_metrics() {
        let shared_rejected = Arc::new(AtomicU64::new(0));
        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            rejected_connections: Some(Arc::clone(&shared_rejected)),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(Arc::clone(&reg), None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        shared_rejected.fetch_add(7, Ordering::Relaxed);
        let resp = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.unwrap();
        assert!(
            text.contains("nanostore_ingest_rejected_connections_total 7\n"),
            "NEW-P1-10: /metrics must report shared rejected_connections counter, got:\n{text}"
        );
        srv.abort();

        // Also verify `build_router_with_config_and_rejected` wires the shared counter identically.
        let app2 = build_router_with_config_and_rejected(
            reg,
            None,
            IngestServerConfig::for_unauthenticated_tests(),
            Arc::clone(&shared_rejected),
        );
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, app2).await;
        });

        shared_rejected.fetch_add(5, Ordering::Relaxed);
        let resp2 = client
            .get(format!("http://{addr2}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let text2 = resp2.text().await.unwrap();
        assert!(
            text2.contains("nanostore_ingest_rejected_connections_total 12\n"),
            "NEW-P1-10: build_router_with_config_and_rejected must share counter, got:\n{text2}"
        );
        srv2.abort();
    }

    #[tokio::test]
    async fn p1_12_fdr_lookups_narrow_scope_token_auth_and_isolation() {
        let reg = Arc::new(ParserRegistry::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cl = Arc::clone(&calls);
        let handler: FdrLookupsIngestHandler = Arc::new(move |_batch| {
            let c = Arc::clone(&calls_cl);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(true)
            })
        });
        let cfg = IngestServerConfig {
            internal_control_token: Some("full-control-secret".to_string()),
            fdr_lookups_token: Some("narrow-fdr-secret".to_string()),
            allow_unauthenticated_internal: false,
            fdr_lookups_handler: Some(handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");
        let body = serde_json::json!([{
            "table": "aidmaster",
            "aid": "aid-token-test",
            "ComputerName": "HOST-TOK",
            "LocalAddressIP4": "10.0.0.5"
        }]);

        // 1. Missing token -> 401
        let unauth = client
            .post(format!("{base}/internal/entity-directory/fdr-lookups"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Narrow `NANO_FDR_LOOKUPS_TOKEN` -> 200 on `/internal/entity-directory/fdr-lookups`
        let ok_narrow = client
            .post(format!("{base}/internal/entity-directory/fdr-lookups"))
            .header("X-Nano-Internal-Token", "narrow-fdr-secret")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_narrow.status(), StatusCode::OK);

        // 3. Narrow token MUST BE REJECTED (401) on other `/internal/*` routes!
        let denied_other = client
            .post(format!("{base}/internal/drain"))
            .header("X-Nano-Internal-Token", "narrow-fdr-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(denied_other.status(), StatusCode::UNAUTHORIZED);

        // 4. Fallback `NANO_INTERNAL_CONTROL_TOKEN` still works on `/internal/entity-directory/fdr-lookups`
        let ok_ctrl = client
            .post(format!("{base}/internal/entity-directory/fdr-lookups"))
            .header("X-Nano-Internal-Token", "full-control-secret")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_ctrl.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    #[test]
    fn rc3_ws3_extract_tenant_header_aligns_default_with_nano_tenant_id_and_enclave_id() {
        let mut headers = HeaderMap::new();
        headers.insert("x-tenant-id", "spoofed-tenant".parse().unwrap());

        // 1. Untrusted / static-key caller without header override uses NANO_TENANT_ID (not hardcoded "default").
        let from_env = || {
            resolve_default_http_tenant_id_from_lookup(|k| match k {
                "NANO_TENANT_ID" => Some("  acme-prod  ".to_string()),
                _ => None,
            })
        };
        assert_eq!(
            extract_tenant_header_with_default(&headers, false, from_env),
            "acme-prod",
            "static-key ingest must resolve NANO_TENANT_ID instead of hardcoding default"
        );

        // 2. Trusted caller (internal control or allow_static_key_tenant_header) honors explicit X-Tenant-Id
        //    and normalizes mixed case to ASCII lowercase so ingest never splits `"Acme"` vs `"acme"`.
        assert_eq!(
            extract_tenant_header_with_default(&headers, true, from_env),
            "spoofed-tenant",
            "explicit X-Tenant-Id override must still work when trusted_internal is true"
        );
        let mut mixed_headers = HeaderMap::new();
        mixed_headers.insert("x-tenant-id", "  Acme-Prod  ".parse().unwrap());
        assert_eq!(
            extract_tenant_header_with_default(&mixed_headers, true, from_env),
            "acme-prod",
            "explicit X-Tenant-Id must be normalized to lowercase at HTTP ingest"
        );
        assert_eq!(
            resolve_default_http_tenant_id_from_lookup(|k| match k {
                "NANO_TENANT_ID" => Some("  Acme-Prod  ".to_string()),
                _ => None,
            }),
            "acme-prod",
            "NANO_TENANT_ID default must be normalized to lowercase at HTTP ingest"
        );

        // 3. Trusted caller with no X-Tenant-Id falls back to NANO_TENANT_ID.
        let empty_headers = HeaderMap::new();
        assert_eq!(
            extract_tenant_header_with_default(&empty_headers, true, from_env),
            "acme-prod"
        );

        // 4. NANO_ENCLAVE_ID takes precedence over generic NANO_TENANT_ID=default.
        let enclave_uuid = "0195a1b2-c3d4-7e5f-8901-23456789abcd";
        assert_eq!(
            resolve_default_http_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(enclave_uuid.to_string()),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            enclave_uuid
        );

        // 5. Blank env vars fall back cleanly to DEFAULT_TENANT_ID ("default").
        assert_eq!(
            resolve_default_http_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("   ".to_string()),
                "NANO_TENANT_ID" => Some("".to_string()),
                _ => None,
            }),
            DEFAULT_TENANT_ID
        );
    }
}

#[cfg(test)]
mod wal_ingest_batch_tests {
    use super::*;

    fn b64(s: &[u8]) -> String {
        crate::storage::object_store::base64_encode(s)
    }

    fn sample_direct_ocsf_event(class_uid: u32, msg: &str) -> String {
        serde_json::json!({
            "class_uid": class_uid,
            "category_uid": class_uid / 1000,
            "activity_id": 1,
            "time": 1_795_000_000_000i64,
            "metadata": { "version": "1.10.0", "log_source": "edr_agent" },
            "message": msg,
        })
        .to_string()
    }

    fn dummy_flushed_receipt(seg_id: &str, object_key: &str, rows: u64) -> crate::storage::FlushedSegmentReceipt {
        crate::storage::FlushedSegmentReceipt {
            segment_id: seg_id.to_string(),
            object_key: object_key.to_string(),
            object_uri: format!("r2://bucket/{object_key}"),
            sha256: "a".repeat(64),
            row_count: rows,
            bytes: 1024,
        }
    }

    #[tokio::test]
    async fn wal_ingest_batch_unauthenticated_returns_401() {
        let reg = Arc::new(ParserRegistry::new());
        let flush_handler: WalFlushNowHandler = Arc::new(|| {
            Box::pin(async {
                Ok(crate::storage::MultiVmFlushReport {
                    segments_flushed: 1,
                    rows_flushed: 1,
                    bytes_uploaded: 1024,
                    flushed_segment_ids: vec!["seg-auth-1".to_string()],
                    flushed_segments: vec![dummy_flushed_receipt(
                        "seg-auth-1",
                        "segments/node=n1/day=2026-11-15/seg_auth_c1007.seg",
                        1,
                    )],
                    ..Default::default()
                })
            })
        });

        // 1. Token configured: missing or wrong token -> 401; Bearer and X-Nano-Internal-Token -> 200.
        let cfg = IngestServerConfig {
            internal_control_token: Some("wal-ctrl-secret".to_string()),
            allow_unauthenticated_internal: false,
            wal_flush_handler: Some(flush_handler.clone()),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(Arc::clone(&reg), None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let make_req = |bid: &str| {
            serde_json::json!({
                "enclave_id": "enc-auth",
                "batches": [{
                    "seq": 1,
                    "batch_id": bid,
                    "endpoint": "/v1/direct-ocsf",
                    "content_type": "application/json",
                    "payload_base64": b64(sample_direct_ocsf_event(1007, "auth-ok").as_bytes()),
                }]
            })
        };

        let r_missing = client.post(&url).json(&make_req("b-1")).send().await.unwrap();
        assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);

        let r_wrong_bearer = client
            .post(&url)
            .header("Authorization", "Bearer wrong-secret")
            .json(&make_req("b-2"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong_bearer.status(), StatusCode::UNAUTHORIZED);

        let r_wrong_hdr = client
            .post(&url)
            .header("X-Nano-Internal-Token", "wrong-secret")
            .json(&make_req("b-3"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong_hdr.status(), StatusCode::UNAUTHORIZED);

        let r_ok_bearer = client
            .post(&url)
            .header("Authorization", "Bearer wal-ctrl-secret")
            .json(&make_req("b-4"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_bearer.status(), StatusCode::OK);

        let r_ok_hdr = client
            .post(&url)
            .header("X-Nano-Internal-Token", "wal-ctrl-secret")
            .json(&make_req("b-5"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_hdr.status(), StatusCode::OK);
        srv.abort();

        // 2. Fail-closed when `internal_control_token` is unset and `allow_unauthenticated_internal == false`.
        let cfg_unset = IngestServerConfig {
            internal_control_token: None,
            allow_unauthenticated_internal: false,
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app2 = build_router_with_config(reg, None, cfg_unset);
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, app2).await;
        });

        let r_unset = client
            .post(format!("http://{addr2}/internal/wal/ingest-batch"))
            .header("Authorization", "Bearer anything")
            .json(&make_req("b-6"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unset.status(), StatusCode::UNAUTHORIZED);
        srv2.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_wrong_enclave_returns_403() {
        let reg = Arc::new(ParserRegistry::new());
        let received = Arc::new(StdMutex::new(Vec::<OcsfRecord>::new()));
        let rec_cl = Arc::clone(&received);
        let flush_calls = Arc::new(AtomicUsize::new(0));
        let flush_calls_cl = Arc::clone(&flush_calls);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            rec_cl.lock().unwrap().extend(batch);
            Ok(())
        });
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let c = Arc::clone(&flush_calls_cl);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(crate::storage::MultiVmFlushReport {
                    segments_flushed: 1,
                    rows_flushed: 1,
                    bytes_uploaded: 512,
                    flushed_segment_ids: vec!["seg-enc-1".to_string()],
                    flushed_segments: vec![dummy_flushed_receipt(
                        "seg-enc-1",
                        "segments/node=n1/day=2026-11-15/seg_enc_c1007.seg",
                        1,
                    )],
                    ..Default::default()
                })
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-enc".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            wal_enclave_id: Some("enclave-alpha".to_string()),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let payload_b64 = b64(sample_direct_ocsf_event(1007, "enclave-check").as_bytes());

        // 1. Body enclave_id mismatch -> 403
        let r1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-enc")
            .json(&serde_json::json!({
                "enclave_id": "enclave-beta",
                "batches": [{
                    "seq": 1,
                    "batch_id": "b-wrong-body",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_b64,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);
        assert_eq!(received.lock().unwrap().len(), 0);
        assert_eq!(flush_calls.load(Ordering::SeqCst), 0);

        // 2. X-Nano-Enclave-Id header mismatch -> 403
        let r2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-enc")
            .header("X-Nano-Enclave-Id", "enclave-beta")
            .json(&serde_json::json!({
                "enclave_id": "enclave-alpha",
                "batches": [{
                    "seq": 2,
                    "batch_id": "b-wrong-hdr",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_b64,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);
        assert_eq!(received.lock().unwrap().len(), 0);
        assert_eq!(flush_calls.load(Ordering::SeqCst), 0);

        // 3. Matching enclave_id and X-Nano-Enclave-Id -> 200
        let r3 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-enc")
            .header("X-Nano-Enclave-Id", "enclave-alpha")
            .json(&serde_json::json!({
                "enclave_id": "enclave-alpha",
                "batches": [{
                    "seq": 3,
                    "batch_id": "b-ok",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_b64,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(flush_calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_missing_flush_handler_returns_503() {
        let reg = Arc::new(ParserRegistry::new());
        let received = Arc::new(StdMutex::new(Vec::<OcsfRecord>::new()));
        let rec_cl = Arc::clone(&received);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            rec_cl.lock().unwrap().extend(batch);
            Ok(())
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-503".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: None,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{addr}/internal/wal/ingest-batch"))
            .header("Authorization", "Bearer ctrl-503")
            .json(&serde_json::json!({
                "enclave_id": "enc-no-flusher",
                "batches": [{
                    "seq": 1,
                    "batch_id": "b-no-flusher",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": b64(sample_direct_ocsf_event(1007, "unflushed").as_bytes()),
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: JsonValue = resp.json().await.unwrap();
        assert!(body.get("acked_seqs").is_none());
        assert_eq!(
            received.lock().unwrap().len(),
            0,
            "must fail closed BEFORE pushing records to sink when wal_flush_handler is None"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_flush_failures_return_503_with_zero_ack_and_remain_retryable() {
        let reg = Arc::new(ParserRegistry::new());
        // Mode: 0 = Err, 1 = failed_queued_for_retry > 0, 2 = empty flushed_segments, 3 = Ok!
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_cl = Arc::clone(&mode);
        let received = Arc::new(StdMutex::new(Vec::<OcsfRecord>::new()));
        let rec_cl = Arc::clone(&received);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            rec_cl.lock().unwrap().extend(batch);
            Ok(())
        });
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let m = mode_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                match m {
                    0 => Err("simulated R2 503 outage".to_string()),
                    1 => Ok(crate::storage::MultiVmFlushReport {
                        segments_flushed: 1,
                        failed_queued_for_retry: 1,
                        flushed_segment_ids: vec!["seg-partial".to_string()],
                        flushed_segments: vec![dummy_flushed_receipt(
                            "seg-partial",
                            "segments/node=n1/day=2026-11-15/seg_partial_c1007.seg",
                            1,
                        )],
                        ..Default::default()
                    }),
                    2 => Ok(crate::storage::MultiVmFlushReport::default()),
                    _ => Ok(crate::storage::MultiVmFlushReport {
                        segments_flushed: 1,
                        rows_flushed: 1,
                        bytes_uploaded: 1024,
                        flushed_segment_ids: vec!["seg-recovered".to_string()],
                        flushed_segments: vec![dummy_flushed_receipt(
                            "seg-recovered",
                            "segments/node=n1/day=2026-11-15/seg_recovered_c1007.seg",
                            1,
                        )],
                        ..Default::default()
                    }),
                }
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-fail".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let req_body = serde_json::json!({
            "enclave_id": "enc-retry",
            "batches": [{
                "seq": 42,
                "batch_id": "same-retry-batch",
                "endpoint": "/v1/direct-ocsf",
                "payload_base64": b64(sample_direct_ocsf_event(1007, "retry-me").as_bytes()),
            }]
        });

        // 1. Err from flush_handler -> 503, zero ack
        mode.store(0, Ordering::SeqCst);
        let r0 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-fail")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b0: JsonValue = r0.json().await.unwrap();
        assert!(b0.get("acked_seqs").is_none());
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "initial attempt pushed exactly 1 record into sink"
        );

        // 2. failed_queued_for_retry > 0 -> 503, zero ack, ZERO duplicate sink push
        mode.store(1, Ordering::SeqCst);
        let r1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-fail")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b1: JsonValue = r1.json().await.unwrap();
        assert!(b1.get("acked_seqs").is_none());
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "retry while PendingCommit must NOT re-push records to sink"
        );

        // 3. flushed_segments empty when events_ingested > 0 -> 503, zero ack, ZERO duplicate push
        mode.store(2, Ordering::SeqCst);
        let r2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-fail")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b2: JsonValue = r2.json().await.unwrap();
        assert!(b2.get("acked_seqs").is_none());
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "second retry while PendingCommit must NOT re-push records to sink"
        );

        // 4. Flush recovers -> retrying the EXACT SAME batch_id commits cleanly WITHOUT re-pushing!
        mode.store(3, Ordering::SeqCst);
        let r3 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-fail")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let b3: WalIngestBatchResponse = r3.json().await.unwrap();
        assert!(b3.committed);
        assert_eq!(b3.acked_seqs, vec![42]);
        assert_eq!(b3.events_committed, 1);
        assert_eq!(b3.segment_id, "seg-recovered");
        assert!(b3.r2_key.starts_with("enclaves/enc-retry/"));
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "recovery retry must flush the existing buffered copy with ZERO duplicate pushes"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_direct_ocsf_ingest_hec_otlp_end_to_end_real_flusher() {
        use crate::storage::{
            CatalogFilter, InMemoryObjectStore, InMemorySegmentCatalog, MultiVmFlusherConfig,
            MultiVmIngestFlusher, ObjectStore, SegmentCatalog,
        };
        use std::io::Write as _;

        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();

        let mut fcfg = MultiVmFlusherConfig::new("enclave-node-1", tmp.path().join("wal"));
        fcfg.uri_base = "r2://test-bucket/enclaves/enc-e2e".to_string();
        fcfg.wal_enabled = false;
        let flusher = Arc::new(
            MultiVmIngestFlusher::open(
                fcfg,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            )
            .unwrap(),
        );

        let sink_flusher = Arc::clone(&flusher);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            sink_flusher.ingest_batch(batch).map(|_| ())
        });
        let flush_flusher = Arc::clone(&flusher);
        let wal_flush_handler: WalFlushNowHandler = Arc::new(move || {
            let f = Arc::clone(&flush_flusher);
            Box::pin(async move { f.flush_ready(true).await.map_err(|e| format!("{e:#}")) })
        });

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-e2e".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(wal_flush_handler),
            wal_enclave_id: Some("enc-e2e".to_string()),
            wal_cold_tier_prefix: Some("enclaves/enc-e2e".to_string()),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Batch 1: /v1/direct-ocsf (2 OCSF events: class 1007 & class 3002)
        let direct_ndjson = format!(
            "{}\n{}",
            sample_direct_ocsf_event(1007, "proc-start"),
            sample_direct_ocsf_event(3002, "user-logon"),
        );
        // Batch 2: /ingest generic auto-OCSF JSON
        let generic_json = serde_json::json!({
            "event_source": "custom_app",
            "action": "login_attempt",
            "user": "alice"
        })
        .to_string();
        // Batch 3: /services/collector/event Splunk HEC (using `payload_b64` alias!)
        let hec_json = serde_json::json!({
            "time": 1_795_000_001,
            "sourcetype": "custom_hec",
            "event": { "msg": "hec hello", "src_ip": "10.1.2.3" }
        })
        .to_string();
        // Batch 4: /v1/logs OTLP JSON compressed with gzip
        let otlp_json = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "edge-gw" } }] },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": "1795000002000000000",
                        "severityText": "INFO",
                        "body": { "stringValue": "otlp via do wal" }
                    }]
                }]
            }]
        })
        .to_string();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(otlp_json.as_bytes()).unwrap();
        let otlp_gz = gz.finish().unwrap();

        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{addr}/internal/wal/ingest-batch"))
            .header("Authorization", "Bearer ctrl-e2e")
            .header("X-Nano-Enclave-Id", "enc-e2e")
            .json(&serde_json::json!({
                "enclave_id": "enc-e2e",
                "slug": "acme",
                "batches": [
                    {
                        "seq": 10,
                        "batch_id": "b-direct",
                        "endpoint": "/v1/direct-ocsf",
                        "content_type": "application/x-ndjson",
                        "source_type": "edr_direct",
                        "payload_base64": b64(direct_ndjson.as_bytes()),
                    },
                    {
                        "seq": 11,
                        "batch_id": "b-ingest",
                        "endpoint": "/ingest",
                        "content_type": "application/json",
                        "payload_base64": b64(generic_json.as_bytes()),
                    },
                    {
                        "seq": 12,
                        "batch_id": "b-hec",
                        "endpoint": "/services/collector/event",
                        "content_type": "application/json",
                        "payload_b64": b64(hec_json.as_bytes()),
                    },
                    {
                        "seq": 13,
                        "batch_id": "b-otlp",
                        "endpoint": "/v1/logs",
                        "content_type": "application/json",
                        "content_encoding": "gzip",
                        "payload_base64": b64(&otlp_gz),
                    },
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: WalIngestBatchResponse = resp.json().await.unwrap();
        assert!(body.committed);
        assert_eq!(body.acked_seqs, vec![10, 11, 12, 13]);
        assert_eq!(body.events_committed, 5);
        assert_eq!(body.event_count, 5);
        assert!(
            body.r2_key.starts_with("enclaves/enc-e2e/segments/"),
            "unexpected r2_key: {}",
            body.r2_key
        );
        assert!(crate::storage::validate_sha256_hex(&body.sha256).is_ok());
        assert!(!body.segments.is_empty());
        assert_eq!(
            body.segments.iter().map(|s| s.row_count).sum::<u64>(),
            5,
            "committed segment row_counts must sum to 5"
        );
        assert_eq!(body.segment_id, body.segments[0].segment_id);
        assert_eq!(body.sha256, body.segments[0].sha256);

        // Verify real catalog + object store durability and tenant scoping (`enc-e2e`)!
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), body.segments.len());
        for seg in &active {
            assert_eq!(seg.tenant_ids, vec!["enc-e2e".to_string()]);
            let meta = store.head(&seg.object_key).unwrap();
            assert_eq!(meta.size, seg.bytes);
        }

        srv.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_duplicate_batch_id_is_idempotent() {
        let reg = Arc::new(ParserRegistry::new());
        let received = Arc::new(StdMutex::new(Vec::<OcsfRecord>::new()));
        let rec_cl = Arc::clone(&received);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            rec_cl.lock().unwrap().extend(batch);
            Ok(())
        });
        let flush_calls = Arc::new(AtomicUsize::new(0));
        let flush_calls_cl = Arc::clone(&flush_calls);
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let c = Arc::clone(&flush_calls_cl);
            Box::pin(async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(crate::storage::MultiVmFlushReport {
                        segments_flushed: 1,
                        rows_flushed: 2,
                        bytes_uploaded: 2048,
                        flushed_segment_ids: vec!["seg-dup-1".to_string()],
                        flushed_segments: vec![dummy_flushed_receipt(
                            "seg-dup-1",
                            "segments/node=n1/day=2026-11-15/seg_dup_c1007.seg",
                            2,
                        )],
                        ..Default::default()
                    })
                } else {
                    Ok(crate::storage::MultiVmFlushReport::default())
                }
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-dup".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let two_events = format!(
            "{}\n{}",
            sample_direct_ocsf_event(1007, "ev-1"),
            sample_direct_ocsf_event(1007, "ev-2"),
        );
        let req_body = serde_json::json!({
            "enclave_id": "enc-dup",
            "batches": [{
                "seq": 7,
                "batch_id": "idem-batch-7",
                "endpoint": "/v1/direct-ocsf",
                "payload_base64": b64(two_events.as_bytes()),
            }]
        });

        // 1. First delivery commits 2 events.
        let r1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-dup")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let b1: WalIngestBatchResponse = r1.json().await.unwrap();
        assert_eq!(b1.acked_seqs, vec![7]);
        assert_eq!(b1.events_committed, 2);
        assert_eq!(received.lock().unwrap().len(), 2);

        // 2. Duplicate replay of identical batch_id does NOT double-ingest and returns valid noop ack.
        let r2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-dup")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2: WalIngestBatchResponse = r2.json().await.unwrap();
        assert!(b2.committed);
        assert_eq!(b2.acked_seqs, vec![7]);
        assert_eq!(b2.events_committed, 0);
        assert!(
            b2.r2_key.starts_with("enclaves/enc-dup/noop/"),
            "expected noop r2_key, got {}",
            b2.r2_key
        );
        assert!(crate::storage::validate_sha256_hex(&b2.sha256).is_ok());
        assert_eq!(
            received.lock().unwrap().len(),
            2,
            "duplicate batch_id must NOT double-ingest into sink"
        );

        // 3. Reusing the same batch_id with a different payload returns 409 Conflict.
        let r3 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-dup")
            .json(&serde_json::json!({
                "enclave_id": "enc-dup",
                "batches": [{
                    "seq": 8,
                    "batch_id": "idem-batch-7",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": b64(sample_direct_ocsf_event(1007, "different").as_bytes()),
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::CONFLICT);
        assert_eq!(received.lock().unwrap().len(), 2);

        srv.abort();
    }

    #[tokio::test]
    async fn wal_ingest_batch_rejects_malformed_payloads_with_400_atomically() {
        let reg = Arc::new(ParserRegistry::new());
        let received = Arc::new(StdMutex::new(Vec::<OcsfRecord>::new()));
        let rec_cl = Arc::clone(&received);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            rec_cl.lock().unwrap().extend(batch);
            Ok(())
        });
        let flush_calls = Arc::new(AtomicUsize::new(0));
        let flush_calls_cl = Arc::clone(&flush_calls);
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let c = Arc::clone(&flush_calls_cl);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(crate::storage::MultiVmFlushReport::default())
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-bad".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");

        // 1. Empty batches -> 400
        let r_empty = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-bad")
            .json(&serde_json::json!({ "enclave_id": "enc-bad", "batches": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_empty.status(), StatusCode::BAD_REQUEST);

        // 2. Invalid base64 -> 400
        let r_b64 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-bad")
            .json(&serde_json::json!({
                "enclave_id": "enc-bad",
                "batches": [{
                    "seq": 1,
                    "batch_id": "bad-b64",
                    "endpoint": "/ingest",
                    "payload_base64": "!!!not-base64!!!",
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_b64.status(), StatusCode::BAD_REQUEST);

        // 3. Malformed JSON on each supported endpoint -> 400
        for (i, ep) in [
            "/v1/direct-ocsf",
            "/ingest",
            "/services/collector/event",
            "/v1/logs",
        ]
        .iter()
        .enumerate()
        {
            let r = client
                .post(&url)
                .header("Authorization", "Bearer ctrl-bad")
                .json(&serde_json::json!({
                    "enclave_id": "enc-bad",
                    "batches": [{
                        "seq": (i as u64) + 10,
                        "batch_id": format!("bad-json-{i}"),
                        "endpoint": ep,
                        "content_type": "application/json",
                        "payload_base64": b64(b"{truncated json"),
                    }]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for malformed JSON on {ep}"
            );
        }

        // 4. Multi-batch [valid, poison] -> 400 with ZERO records pushed to sink (atomic validation!)
        let r_mixed = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-bad")
            .json(&serde_json::json!({
                "enclave_id": "enc-bad",
                "batches": [
                    {
                        "seq": 100,
                        "batch_id": "good-before-poison",
                        "endpoint": "/v1/direct-ocsf",
                        "payload_base64": b64(sample_direct_ocsf_event(1007, "should-not-leak").as_bytes()),
                    },
                    {
                        "seq": 101,
                        "batch_id": "poison-after-good",
                        "endpoint": "/v1/direct-ocsf",
                        "payload_base64": b64(b"{not valid json"),
                    },
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_mixed.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            received.lock().unwrap().len(),
            0,
            "poison batch must abort before pushing ANY batch in the envelope to sink"
        );
        assert_eq!(flush_calls.load(Ordering::SeqCst), 0);

        srv.abort();
    }

    #[test]
    fn wal_ingest_batch_r2_key_prefix_normalization() {
        assert_eq!(
            resolve_wal_committed_r2_key(
                "enc-1",
                Some("enclaves/enc-1"),
                "segments/node=n1/day=2026-11-15/seg_1.seg"
            ),
            "enclaves/enc-1/segments/node=n1/day=2026-11-15/seg_1.seg"
        );
        assert_eq!(
            resolve_wal_committed_r2_key(
                "enc-1",
                Some("/enclaves/enc-1/"),
                "/segments/seg_1.seg"
            ),
            "enclaves/enc-1/segments/seg_1.seg"
        );
        assert_eq!(
            resolve_wal_committed_r2_key(
                "enc-1",
                Some("enclaves/enc-1"),
                "enclaves/enc-1/segments/seg_1.seg"
            ),
            "enclaves/enc-1/segments/seg_1.seg"
        );
        assert_eq!(
            resolve_wal_committed_r2_key("enc-1", None, "/segments/seg_1.seg"),
            "enclaves/enc-1/segments/seg_1.seg"
        );
        assert_eq!(
            resolve_wal_committed_r2_key("enc-1", Some("other-prefix"), "segments/seg_1.seg"),
            "enclaves/enc-1/segments/seg_1.seg"
        );
    }

    #[derive(Debug)]
    struct FailInjectingObjectStore {
        inner: crate::storage::InMemoryObjectStore,
        fail_puts: Arc<AtomicBool>,
    }

    impl FailInjectingObjectStore {
        fn new(fail_puts: Arc<AtomicBool>) -> Self {
            Self {
                inner: crate::storage::InMemoryObjectStore::new(),
                fail_puts,
            }
        }
    }

    impl crate::storage::ObjectStore for FailInjectingObjectStore {
        fn head(&self, key: &str) -> crate::storage::Result<crate::storage::ObjectMeta> {
            self.inner.head(key)
        }

        fn get_range(&self, key: &str, offset: u64, len: usize) -> crate::storage::Result<Vec<u8>> {
            self.inner.get_range(key, offset, len)
        }

        fn get_all(&self, key: &str) -> crate::storage::Result<Vec<u8>> {
            self.inner.get_all(key)
        }

        fn download_to_path(&self, key: &str, dest: &Path) -> crate::storage::Result<(u64, String)> {
            self.inner.download_to_path(key, dest)
        }

        fn put(&self, key: &str, data: &[u8]) -> crate::storage::Result<crate::storage::ObjectMeta> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(crate::storage::StorageError::ObjectStore {
                    backend: "FailInjectingObjectStore",
                    detail: "simulated transient R2 PUT 503 outage".into(),
                });
            }
            self.inner.put(key, data)
        }

        fn put_if_match(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> crate::storage::Result<crate::storage::ObjectMeta> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(crate::storage::StorageError::ObjectStore {
                    backend: "FailInjectingObjectStore",
                    detail: "simulated transient R2 PUT CAS 503 outage".into(),
                });
            }
            self.inner.put_if_match(key, data, expected_etag)
        }

        fn delete(&self, key: &str) -> crate::storage::Result<()> {
            self.inner.delete(key)
        }

        fn list_prefix(
            &self,
            prefix: &str,
        ) -> crate::storage::Result<Vec<crate::storage::ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
    }

    /// P2-3 regression Test 1: Transient flush failure (`503`) with a real `MultiVmIngestFlusher`
    /// keeps the failed segment in the flusher retry queue AND keeps the batch in `PendingCommit`.
    /// Retrying the exact same batch MUST NOT call `sink.push_batch` again (ZERO duplicate events
    /// pushed or committed to object storage / segment catalog!).
    #[tokio::test]
    async fn wal_ingest_batch_transient_flush_failure_retry_commits_once_with_real_flusher() {
        use crate::storage::{
            CatalogFilter, InMemorySegmentCatalog, MultiVmFlusherConfig, MultiVmIngestFlusher,
            ObjectStore, SegmentCatalog,
        };

        let tmp = tempfile::tempdir().unwrap();
        let fail_puts = Arc::new(AtomicBool::new(true));
        let store = Arc::new(FailInjectingObjectStore::new(Arc::clone(&fail_puts)));
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();

        let mut fcfg = MultiVmFlusherConfig::new("enclave-p23-1", tmp.path().join("wal"));
        fcfg.uri_base = "r2://test-bucket/enclaves/enc-p23-retry".to_string();
        fcfg.wal_enabled = false;
        fcfg.max_upload_retries = 1;
        fcfg.retry_backoff_ms = 0;
        let flusher = Arc::new(
            MultiVmIngestFlusher::open(
                fcfg,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            )
            .unwrap(),
        );

        let sink_calls = Arc::new(AtomicUsize::new(0));
        let pushed_rows = Arc::new(AtomicUsize::new(0));
        let sink_calls_cl = Arc::clone(&sink_calls);
        let pushed_rows_cl = Arc::clone(&pushed_rows);
        let sink_flusher = Arc::clone(&flusher);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            sink_calls_cl.fetch_add(1, Ordering::SeqCst);
            pushed_rows_cl.fetch_add(batch.len(), Ordering::SeqCst);
            sink_flusher.ingest_batch(batch).map(|_| ())
        });
        let flush_flusher = Arc::clone(&flusher);
        let wal_flush_handler: WalFlushNowHandler = Arc::new(move || {
            let f = Arc::clone(&flush_flusher);
            Box::pin(async move { f.flush_ready(true).await.map_err(|e| format!("{e:#}")) })
        });
        let probe_flusher = Arc::clone(&flusher);
        let wal_commit_gen_probe: WalCommitGenProbe =
            Arc::new(move || probe_flusher.commit_generation());

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-p23-1".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(wal_flush_handler),
            wal_commit_gen_probe: Some(wal_commit_gen_probe),
            wal_enclave_id: Some("enc-p23-retry".to_string()),
            wal_cold_tier_prefix: Some("enclaves/enc-p23-retry".to_string()),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let two_events = format!(
            "{}\n{}",
            sample_direct_ocsf_event(1007, "p23-ev-1"),
            sample_direct_ocsf_event(1007, "p23-ev-2"),
        );
        let req_body = serde_json::json!({
            "enclave_id": "enc-p23-retry",
            "batches": [{
                "seq": 101,
                "batch_id": "p23-retry-batch-1",
                "endpoint": "/v1/direct-ocsf",
                "payload_base64": b64(two_events.as_bytes()),
            }]
        });

        // 1. Object store is failing -> 503 with zero ack; events queued in flusher retry_queue.
        let r1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-1")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pushed_rows.load(Ordering::SeqCst), 2);
        assert_eq!(flusher.pending_retry_count(), 1);
        assert_eq!(
            catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap()
                .len(),
            0
        );

        // 2. Object store recovers -> retry exact same batch_id.
        //    Must NOT push to sink again; flushes the queued segment and commits ONCE!
        fail_puts.store(false, Ordering::SeqCst);
        let r2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-1")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2: WalIngestBatchResponse = r2.json().await.unwrap();
        assert!(b2.committed);
        assert_eq!(b2.acked_seqs, vec![101]);
        assert_eq!(b2.events_committed, 2);
        assert_eq!(b2.event_count, 2);
        assert!(b2.r2_key.starts_with("enclaves/enc-p23-retry/segments/"));
        assert!(crate::storage::validate_sha256_hex(&b2.sha256).is_ok());
        assert_eq!(b2.segments.len(), 1);
        assert_eq!(b2.segment_id, b2.segments[0].segment_id);
        assert_eq!(
            sink_calls.load(Ordering::SeqCst),
            1,
            "sink.push_batch MUST be called ONLY ONCE across failure + retry"
        );
        assert_eq!(
            pushed_rows.load(Ordering::SeqCst),
            2,
            "ZERO duplicate events may be pushed to sink on retry"
        );

        // Verify the real catalog + object store contain EXACTLY 2 rows (ZERO duplicates!).
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(
            active.iter().map(|s| s.row_count).sum::<u64>(),
            2,
            "catalog must hold EXACTLY 2 committed events (zero duplicates)"
        );
        assert_eq!(flusher.pending_retry_count(), 0);
        assert_eq!(flusher.pending_rows(), 0);

        // 3. Replaying the already-committed batch is a clean noop with zero extra writes.
        let r3 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-1")
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let b3: WalIngestBatchResponse = r3.json().await.unwrap();
        assert!(b3.committed);
        assert_eq!(b3.acked_seqs, vec![101]);
        assert_eq!(b3.events_committed, 0);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap()
                .iter()
                .map(|s| s.row_count)
                .sum::<u64>(),
            2
        );

        srv.abort();
    }

    /// P2-3 regression Test 2: Concurrent background flusher drains `MultiVmIngestFlusher` right
    /// between `push_batch` and `flush_ready(true)` (AND out-of-band retry recovery between a
    /// `503` attempt and the WAL retry). Both cases MUST return `200 OK` with the real committed
    /// segment receipt — NO false `503 wal_flush_unverified` and ZERO duplicates!
    #[tokio::test]
    async fn wal_ingest_batch_background_flusher_race_returns_200_with_real_receipt_zero_dupes() {
        use crate::storage::{
            CatalogFilter, InMemorySegmentCatalog, MultiVmFlusherConfig, MultiVmIngestFlusher,
            ObjectStore, SegmentCatalog,
        };

        let tmp = tempfile::tempdir().unwrap();
        let fail_puts = Arc::new(AtomicBool::new(false));
        let store = Arc::new(FailInjectingObjectStore::new(Arc::clone(&fail_puts)));
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();

        let mut fcfg = MultiVmFlusherConfig::new("enclave-p23-bg", tmp.path().join("wal"));
        fcfg.uri_base = "r2://test-bucket/enclaves/enc-p23-bg".to_string();
        fcfg.wal_enabled = false;
        fcfg.flush_rows = 1; // Make background `flush_ready(false)` drain immediately!
        fcfg.max_upload_retries = 1;
        fcfg.retry_backoff_ms = 0;
        let flusher = Arc::new(
            MultiVmIngestFlusher::open(
                fcfg,
                Arc::clone(&store) as Arc<dyn ObjectStore>,
                Arc::clone(&catalog) as Arc<dyn SegmentCatalog>,
            )
            .unwrap(),
        );

        let sink_calls = Arc::new(AtomicUsize::new(0));
        let simulate_bg_race = Arc::new(AtomicBool::new(true));
        let sink_calls_cl = Arc::clone(&sink_calls);
        let bg_race_cl = Arc::clone(&simulate_bg_race);
        let sink_flusher = Arc::clone(&flusher);
        let rt_handle = tokio::runtime::Handle::current();
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            sink_calls_cl.fetch_add(1, Ordering::SeqCst);
            sink_flusher.ingest_batch(batch)?;
            if bg_race_cl.load(Ordering::SeqCst) {
                // Simulate the background flusher winning the race right after `ingest_batch`
                // and BEFORE `handle_internal_wal_ingest_batch` calls `flush_ready(true)`!
                let bg_rep = rt_handle.block_on(sink_flusher.flush_ready(false))?;
                assert_eq!(
                    bg_rep.segments_flushed, 1,
                    "simulated background flusher must drain the pushed bucket first"
                );
            }
            Ok(())
        });
        let flush_flusher = Arc::clone(&flusher);
        let wal_flush_handler: WalFlushNowHandler = Arc::new(move || {
            let f = Arc::clone(&flush_flusher);
            Box::pin(async move { f.flush_ready(true).await.map_err(|e| format!("{e:#}")) })
        });
        let probe_flusher = Arc::clone(&flusher);
        let wal_commit_gen_probe: WalCommitGenProbe =
            Arc::new(move || probe_flusher.commit_generation());

        let reg = Arc::new(ParserRegistry::new());
        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-p23-bg".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(wal_flush_handler),
            wal_commit_gen_probe: Some(wal_commit_gen_probe),
            wal_enclave_id: Some("enc-p23-bg".to_string()),
            wal_cold_tier_prefix: Some("enclaves/enc-p23-bg".to_string()),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");

        // Scenario A: Background flusher drains immediately between `push_batch` and `flush_ready(true)`.
        let batch_a_events = format!(
            "{}\n{}",
            sample_direct_ocsf_event(1007, "bg-race-1"),
            sample_direct_ocsf_event(1007, "bg-race-2"),
        );
        let r_a = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-bg")
            .json(&serde_json::json!({
                "enclave_id": "enc-p23-bg",
                "batches": [{
                    "seq": 201,
                    "batch_id": "bg-race-batch-a",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": b64(batch_a_events.as_bytes()),
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_a.status(),
            StatusCode::OK,
            "background flusher draining before flush_ready(true) must NOT return false 503 wal_flush_unverified"
        );
        let b_a: WalIngestBatchResponse = r_a.json().await.unwrap();
        assert!(b_a.committed);
        assert_eq!(b_a.acked_seqs, vec![201]);
        assert_eq!(b_a.events_committed, 2);
        assert!(b_a.r2_key.starts_with("enclaves/enc-p23-bg/segments/"));
        assert!(crate::storage::validate_sha256_hex(&b_a.sha256).is_ok());
        assert_eq!(b_a.segments.len(), 1);
        assert_eq!(b_a.segment_id, b_a.segments[0].segment_id);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        let active_a = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active_a.len(), 1);
        assert_eq!(active_a[0].segment_id, b_a.segment_id);
        assert_eq!(active_a[0].row_count, 2);

        // Scenario B: Initial flush fails (`503`), THEN background flusher drains `retry_queue`
        // out-of-band before the WAL client retries. Retry must return `200 OK` with the real
        // receipt, ZERO sink re-push, and ZERO duplicate rows!
        simulate_bg_race.store(false, Ordering::SeqCst);
        fail_puts.store(true, Ordering::SeqCst);
        let batch_b_events = format!(
            "{}\n{}\n{}",
            sample_direct_ocsf_event(3002, "bg-retry-1"),
            sample_direct_ocsf_event(3002, "bg-retry-2"),
            sample_direct_ocsf_event(3002, "bg-retry-3"),
        );
        let req_b = serde_json::json!({
            "enclave_id": "enc-p23-bg",
            "batches": [{
                "seq": 202,
                "batch_id": "bg-race-batch-b",
                "endpoint": "/v1/direct-ocsf",
                "payload_base64": b64(batch_b_events.as_bytes()),
            }]
        });

        let r_b1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-bg")
            .json(&req_b)
            .send()
            .await
            .unwrap();
        assert_eq!(r_b1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 2);
        assert_eq!(flusher.pending_retry_count(), 1);

        // R2 recovers and the background flusher drains `retry_queue` BEFORE the WAL client retries.
        fail_puts.store(false, Ordering::SeqCst);
        let bg_retry_rep = flusher.flush_ready(false).await.unwrap();
        assert_eq!(bg_retry_rep.segments_flushed, 1);
        assert_eq!(bg_retry_rep.retries_succeeded, 1);
        assert_eq!(flusher.pending_retry_count(), 0);
        assert_eq!(flusher.pending_rows(), 0);
        let bg_seg_id = bg_retry_rep.flushed_segments[0].segment_id.clone();

        // Now WAL client retries `bg-race-batch-b`: must return `200 OK` with `bg_seg_id`,
        // ZERO extra sink pushes, and ZERO duplicate events!
        let r_b2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-bg")
            .json(&req_b)
            .send()
            .await
            .unwrap();
        assert_eq!(r_b2.status(), StatusCode::OK);
        let b_b2: WalIngestBatchResponse = r_b2.json().await.unwrap();
        assert!(b_b2.committed);
        assert_eq!(b_b2.acked_seqs, vec![202]);
        assert_eq!(b_b2.events_committed, 3);
        assert_eq!(b_b2.segment_id, bg_seg_id);
        assert!(b_b2.r2_key.starts_with("enclaves/enc-p23-bg/segments/"));
        assert_eq!(
            sink_calls.load(Ordering::SeqCst),
            2,
            "out-of-band background retry recovery must NOT re-push batch to sink"
        );

        let active_all = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        assert_eq!(active_all.len(), 2);
        assert_eq!(
            active_all.iter().map(|s| s.row_count).sum::<u64>(),
            5,
            "catalog must hold EXACTLY 2 + 3 = 5 committed rows (zero duplicates)"
        );

        srv.abort();
    }

    /// P2-3 regression Test 3: Same `batch_id` with a different payload digest MUST return
    /// `409 Conflict` in BOTH `PendingCommit` (after a failed flush) AND `Committed` states!
    #[tokio::test]
    async fn wal_ingest_batch_payload_conflict_returns_409_in_pending_and_committed_states() {
        let reg = Arc::new(ParserRegistry::new());
        let fail_flush = Arc::new(AtomicBool::new(true));
        let fail_flush_cl = Arc::clone(&fail_flush);
        let sink_calls = Arc::new(AtomicUsize::new(0));
        let sink_calls_cl = Arc::clone(&sink_calls);
        let fallible_sink: FallibleIngestSink = Arc::new(move |_batch| {
            sink_calls_cl.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let fail = fail_flush_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    Err("transient R2 outage".to_string())
                } else {
                    Ok(crate::storage::MultiVmFlushReport {
                        segments_flushed: 1,
                        rows_flushed: 1,
                        bytes_uploaded: 512,
                        flushed_segment_ids: vec!["seg-conflict-ok".to_string()],
                        flushed_segments: vec![dummy_flushed_receipt(
                            "seg-conflict-ok",
                            "segments/node=n1/day=2026-11-15/seg_conflict_c1007.seg",
                            1,
                        )],
                        commit_generation: 1,
                        ..Default::default()
                    })
                }
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-p23-409".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let payload_a = b64(sample_direct_ocsf_event(1007, "payload-alpha").as_bytes());
        let payload_b = b64(sample_direct_ocsf_event(1007, "payload-beta-tampered").as_bytes());

        // 1. Push batch_id with payload_a while flush fails -> enters PendingCommit (503).
        let r1 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-409")
            .json(&serde_json::json!({
                "enclave_id": "enc-409",
                "batches": [{
                    "seq": 1,
                    "batch_id": "conflict-batch-1",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_a,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        // 2. Sending the SAME batch_id with DIFFERENT payload while PendingCommit -> 409 Conflict!
        let r2 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-409")
            .json(&serde_json::json!({
                "enclave_id": "enc-409",
                "batches": [{
                    "seq": 1,
                    "batch_id": "conflict-batch-1",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_b,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        // 3. Flush recovers; retrying with ORIGINAL payload_a commits cleanly (200 OK, still 1 push).
        fail_flush.store(false, Ordering::SeqCst);
        let r3 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-409")
            .json(&serde_json::json!({
                "enclave_id": "enc-409",
                "batches": [{
                    "seq": 1,
                    "batch_id": "conflict-batch-1",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_a,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        // 4. Sending the SAME batch_id with DIFFERENT payload while Committed -> 409 Conflict!
        let r4 = client
            .post(&url)
            .header("Authorization", "Bearer ctrl-p23-409")
            .json(&serde_json::json!({
                "enclave_id": "enc-409",
                "batches": [{
                    "seq": 2,
                    "batch_id": "conflict-batch-1",
                    "endpoint": "/v1/direct-ocsf",
                    "payload_base64": payload_b,
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::CONFLICT);
        assert_eq!(sink_calls.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    /// P2-3 concurrency regression Test 4: Concurrent retry arriving while the first request's
    /// flush is still in-flight MUST wait on `wal_flush_mutex` instead of re-ingesting, so sink
    /// receives the batch ONLY ONCE and both callers observe a clean 200 OK with ZERO duplicates.
    #[tokio::test]
    async fn wal_ingest_batch_concurrent_retry_waits_for_inflight_flush_zero_dupes() {
        let reg = Arc::new(ParserRegistry::new());
        let sink_calls = Arc::new(AtomicUsize::new(0));
        let sink_calls_cl = Arc::clone(&sink_calls);
        let flush_entered = Arc::new(tokio::sync::Notify::new());
        let flush_release = Arc::new(tokio::sync::Notify::new());
        let flush_entered_cl = Arc::clone(&flush_entered);
        let flush_release_cl = Arc::clone(&flush_release);
        let flush_calls = Arc::new(AtomicUsize::new(0));
        let flush_calls_cl = Arc::clone(&flush_calls);

        let fallible_sink: FallibleIngestSink = Arc::new(move |_batch| {
            sink_calls_cl.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let flush_handler: WalFlushNowHandler = Arc::new(move || {
            let entered = Arc::clone(&flush_entered_cl);
            let release = Arc::clone(&flush_release_cl);
            let fc = Arc::clone(&flush_calls_cl);
            Box::pin(async move {
                fc.fetch_add(1, Ordering::SeqCst);
                entered.notify_one();
                release.notified().await;
                Ok(crate::storage::MultiVmFlushReport {
                    segments_flushed: 1,
                    rows_flushed: 1,
                    bytes_uploaded: 512,
                    flushed_segment_ids: vec!["seg-concurrent-1".to_string()],
                    flushed_segments: vec![dummy_flushed_receipt(
                        "seg-concurrent-1",
                        "segments/node=n1/day=2026-11-15/seg_conc_c1007.seg",
                        1,
                    )],
                    commit_generation: 1,
                    ..Default::default()
                })
            })
        });

        let cfg = IngestServerConfig {
            internal_control_token: Some("ctrl-p23-conc".to_string()),
            allow_unauthenticated_internal: false,
            fallible_sink: Some(fallible_sink),
            wal_flush_handler: Some(flush_handler),
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let app = build_router_with_config(reg, None, cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/internal/wal/ingest-batch");
        let req_body = serde_json::json!({
            "enclave_id": "enc-conc",
            "batches": [{
                "seq": 55,
                "batch_id": "conc-batch-55",
                "endpoint": "/v1/direct-ocsf",
                "payload_base64": b64(sample_direct_ocsf_event(1007, "conc-ev").as_bytes()),
            }]
        });

        let c1 = client.clone();
        let u1 = url.clone();
        let body1 = req_body.clone();
        let task1 = tokio::spawn(async move {
            c1.post(&u1)
                .header("Authorization", "Bearer ctrl-p23-conc")
                .json(&body1)
                .send()
                .await
                .unwrap()
        });

        // Wait until request 1 has pushed to sink and entered `wal_flush_handler`.
        flush_entered.notified().await;

        // Fire concurrent overlapping retry with the exact same batch_id.
        let c2 = client.clone();
        let u2 = url.clone();
        let body2 = req_body.clone();
        let task2 = tokio::spawn(async move {
            c2.post(&u2)
                .header("Authorization", "Bearer ctrl-p23-conc")
                .json(&body2)
                .send()
                .await
                .unwrap()
        });

        // Give request 2 a moment to queue on `wal_flush_mutex`, then release flush 1.
        tokio::time::sleep(Duration::from_millis(50)).await;
        flush_release.notify_one();

        let resp1 = task1.await.unwrap();
        let resp2 = task2.await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(resp2.status(), StatusCode::OK);

        let b1: WalIngestBatchResponse = resp1.json().await.unwrap();
        let b2: WalIngestBatchResponse = resp2.json().await.unwrap();
        assert!(b1.committed && b2.committed);
        assert_eq!(b1.acked_seqs, vec![55]);
        assert_eq!(b2.acked_seqs, vec![55]);
        assert_eq!(b1.events_committed + b2.events_committed, 1);
        assert_eq!(
            sink_calls.load(Ordering::SeqCst),
            1,
            "concurrent overlapping retry must NOT double-push into sink"
        );
        assert_eq!(
            flush_calls.load(Ordering::SeqCst),
            1,
            "second concurrent request should observe Committed state without re-flushing"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_internal_baseline_definitions_auth_validation_persist_and_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let control_dir = tmp.path().join("control_state");
        let ledger1 = Arc::new(
            crate::storage::behavior_ledger::BehaviorLedgerHandle::new_in_memory(
                crate::storage::behavior_ledger::BehaviorLedgerConfig::default(),
            ),
        );
        let h1 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("dyn-ctrl-secret".to_string()),
                control_state_dir: Some(control_dir.clone()),
                behavior_ledger: Some(Arc::clone(&ledger1)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();
        let url = format!("{}/internal/baseline/definitions", h1.base_url());

        // 1. Missing internal token -> 401 Unauthorized on BOTH GET and PUT!
        let r_get_unauth = client.get(&url).send().await.unwrap();
        assert_eq!(r_get_unauth.status(), StatusCode::UNAUTHORIZED);
        let r_put_unauth = client
            .put(&url)
            .json(&serde_json::json!({ "revision": 1, "tenants": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_put_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Invalid class_uid 2099 / 2004 -> 400 Bad Request!
        for bad_cuid in [2099u32, 2004u32] {
            let r_bad = client
                .put(&url)
                .header("X-Nano-Internal-Token", "dyn-ctrl-secret")
                .json(&serde_json::json!({
                    "revision": 1,
                    "tenants": [{
                        "tenant_id": "default",
                        "definitions": [{
                            "slug": "bad_loop_rule",
                            "version": 1,
                            "family": "custom",
                            "mode": "rate_burst",
                            "spec": {
                                "match": { "class_uids": [bad_cuid] },
                                "subject": { "fields": ["actor.user.name"] }
                            }
                        }]
                    }]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_bad.status(),
                StatusCode::BAD_REQUEST,
                "class_uid={bad_cuid} must be rejected with 400 Bad Request"
            );
        }

        // 3. Valid payload -> 200 OK + exact response shape + persisted atomically to disk!
        let valid_payload = serde_json::json!({
            "revision": 4,
            "tenants": [{
                "tenant_id": "default",
                "builtin_overrides": [
                    { "relation": "network.host_destination", "enabled": true, "shadow": false }
                ],
                "definitions": [{
                    "slug": "snowflake_schema_fanout",
                    "version": 1,
                    "name": "Snowflake schema fan-out",
                    "family": "cloud_iam",
                    "mode": "cardinality",
                    "privileged": false,
                    "enabled": true,
                    "shadow": false,
                    "spec": {
                        "match": {
                            "class_uids": [6003],
                            "source_types": ["snowflake"],
                            "where": [
                                { "field": "api.operation", "op": "in", "values": ["SELECT", "COPY"], "case_sensitive": false }
                            ]
                        },
                        "subject": { "fields": ["actor.user.name", "user.name"], "kind": "user", "normalizer": "lower" },
                        "object": { "fields": ["resources.0.name|database.name"], "join": null, "normalizer": "lower" },
                        "thresholds": {
                            "min_active_days": 3,
                            "surprise_floor_bits": 4.0,
                            "fanout_threshold": 8,
                            "burst_multiplier": 4.0,
                            "burst_floor": 10.0,
                            "fleet_common_damping": true
                        },
                        "limits": { "max_edges_per_tenant": 50000 }
                    }
                }]
            }]
        });
        let r_ok = client
            .put(&url)
            .header("X-Nano-Internal-Token", "dyn-ctrl-secret")
            .json(&valid_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let body: serde_json::Value = r_ok.json().await.unwrap();
        assert_eq!(body["revision"], serde_json::json!(4));
        assert_eq!(body["tenants"], serde_json::json!(1));
        assert_eq!(body["builtin_overrides"], serde_json::json!(1));
        assert_eq!(body["active_definitions"], serde_json::json!(1));
        assert_eq!(body["rejected_definitions"], serde_json::json!([]));

        let state_file = control_dir.join(BASELINE_DEFINITIONS_STATE_FILE);
        assert!(state_file.is_file(), "baseline_definitions.json must be persisted atomically");

        // GET returns current payload
        let r_get = client
            .get(&url)
            .header("X-Nano-Internal-Token", "dyn-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);
        let got: serde_json::Value = r_get.json().await.unwrap();
        assert_eq!(got["revision"], serde_json::json!(4));
        assert_eq!(
            got["tenants"][0]["definitions"][0]["slug"],
            serde_json::json!("snowflake_schema_fanout")
        );

        h1.shutdown().await;

        // 4. Restart fresh server pointing at same `control_state_dir` -> reloads automatically!
        let ledger2 = Arc::new(
            crate::storage::behavior_ledger::BehaviorLedgerHandle::new_in_memory(
                crate::storage::behavior_ledger::BehaviorLedgerConfig::default(),
            ),
        );
        let h2 = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("dyn-ctrl-secret".to_string()),
                control_state_dir: Some(control_dir),
                behavior_ledger: Some(Arc::clone(&ledger2)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let snap2 = ledger2.baseline_definitions_snapshot();
        assert_eq!(snap2.revision(), 4);
        assert_eq!(snap2.active_definition_count(), 1);
        assert_eq!(
            snap2.builtin_shadow_override(
                "default",
                crate::storage::behavior_ledger::BehaviorRelation::NetHostDestination
            ),
            Some(false)
        );
        let r_get2 = client
            .get(format!("{}/internal/baseline/definitions", h2.base_url()))
            .header("X-Nano-Internal-Token", "dyn-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_get2.status(), StatusCode::OK);
        let got2: serde_json::Value = r_get2.json().await.unwrap();
        assert_eq!(got2["revision"], serde_json::json!(4));

        // 5. Verify `POST /internal/baseline/learn-only` honors reloaded custom definitions!
        let r_lo = client
            .post(format!("{}/internal/baseline/learn-only", h2.base_url()))
            .header("X-Nano-Internal-Token", "dyn-ctrl-secret")
            .json(&serde_json::json!({
                "tenant_id": "default",
                "source_type": "snowflake",
                "records": [{
                    "class_uid": 6003,
                    "time": 1_780_000_000_000i64,
                    "actor": { "user": { "name": "alice@corp.com" } },
                    "api": { "operation": "SELECT" },
                    "database": { "name": "analytics" }
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_lo.status(), StatusCode::OK);
        let lo_body: serde_json::Value = r_lo.json().await.unwrap();
        assert!(lo_body["learned_edges"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(lo_body["deviations_emitted"], serde_json::json!(0));

        h2.shutdown().await;
    }

    #[tokio::test]
    async fn fable_p1_19_and_p1_20_baseline_definitions_16mib_limit_and_monotonic_revisions() {
        let tmp = tempfile::tempdir().unwrap();
        let control_dir = tmp.path().join("control_state");
        let ledger = Arc::new(
            crate::storage::behavior_ledger::BehaviorLedgerHandle::new_in_memory(
                crate::storage::behavior_ledger::BehaviorLedgerConfig::default(),
            ),
        );
        let h = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("ctrl-16m-secret".to_string()),
                control_state_dir: Some(control_dir),
                behavior_ledger: Some(Arc::clone(&ledger)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();
        let url = format!("{}/internal/baseline/definitions", h.base_url());

        // 1. P1-20: Build a >2.5 MiB multi-tenant definitions payload (exceeding the 2 MiB default
        //    `/internal/*` body limit) -> MUST be accepted with 200 OK under the dedicated 16 MiB cap!
        let mut tenants = Vec::new();
        for t in 0..80usize {
            let mut defs = Vec::new();
            for d in 0..40usize {
                defs.push(serde_json::json!({
                    "slug": format!("tenant_{t:03}_def_{d:02}"),
                    "version": 1,
                    "name": format!("Tenant {t} Baseline Definition {d} — {}", "x".repeat(400)),
                    "family": "custom",
                    "mode": "rate_burst",
                    "enabled": true,
                    "shadow": false,
                    "spec": {
                        "match": { "class_uids": [6003], "source_types": ["saas"] },
                        "subject": { "fields": ["actor.user.name"] }
                    }
                }));
            }
            tenants.push(serde_json::json!({
                "tenant_id": format!("tenant-{t:03}"),
                "builtin_overrides": [],
                "definitions": defs
            }));
        }
        let big_payload = serde_json::json!({
            "revision": 10,
            "tenants": tenants
        });
        let big_bytes = serde_json::to_vec(&big_payload).unwrap();
        assert!(
            big_bytes.len() > MAX_INTERNAL_CONTROL_BODY_BYTES,
            "test payload ({} bytes) must exceed 2 MiB default internal limit",
            big_bytes.len()
        );
        let r_big = client
            .put(&url)
            .header("X-Nano-Internal-Token", "ctrl-16m-secret")
            .header("Content-Type", "application/json")
            .body(big_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_big.status(),
            StatusCode::OK,
            "PUT /internal/baseline/definitions >2 MiB payload must succeed under 16 MiB cap"
        );
        let body_big: serde_json::Value = r_big.json().await.unwrap();
        assert_eq!(body_big["revision"], serde_json::json!(10));
        assert_eq!(body_big["stale_ignored"], serde_json::json!(false));

        // 2. P1-19: Stale older revision push (revision 5 < 10) MUST be ignored cleanly and keep rev 10!
        let r_stale = client
            .put(&url)
            .header("X-Nano-Internal-Token", "ctrl-16m-secret")
            .json(&serde_json::json!({
                "revision": 5,
                "tenants": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_stale.status(), StatusCode::OK);
        let stale_body: serde_json::Value = r_stale.json().await.unwrap();
        assert_eq!(stale_body["stale_ignored"], serde_json::json!(true));
        assert_eq!(stale_body["revision"], serde_json::json!(10));
        assert_eq!(ledger.baseline_definitions_snapshot().revision(), 10);

        h.shutdown().await;
    }

    #[tokio::test]
    async fn test_internal_baselines_status_auth_and_tenant_safe_aggregates() {
        use crate::storage::behavior_ledger::{
            BehaviorLedgerConfig, BehaviorLedgerHandle, BEHAVIOR_DELTAS_SUBDIR,
        };

        let tmp = tempfile::tempdir().unwrap();
        let ledger_dir = tmp.path().join("ledger");
        let ledger = Arc::new(
            BehaviorLedgerHandle::open_or_create(&ledger_dir, BehaviorLedgerConfig::default())
                .unwrap(),
        );

        // Learn an entity edge so customer data exists in the ledger, then publish checkpoint.
        let now_ms = chrono::Utc::now().timestamp_millis();
        let secret_subject = "ceo-laptop-secret-entity-991";
        let _ = ledger
            .ingest_learn_only(
                "acme",
                &[OcsfRecord {
                    id: crate::types::mint_uuidv8(now_ms, 1007, 1, 1),
                    event_time_ms: now_ms,
                    ingest_time_ms: now_ms,
                    class_uid: 1007,
                    ocsf_version: crate::types::OcsfVersion::V1_10,
                    source_type_id: crate::ingest::registry::deterministic_source_type_id("edr"),
                    source_type: "edr".to_string(),
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "time": now_ms,
                        "device": { "hostname": secret_subject },
                        "process": { "name": "git.exe" }
                    }),
                    wire_bytes: 128,
                    matched_rule_ids: Vec::new(),
                }],
                "batch-status-1",
            )
            .unwrap();
        ledger.publish_local_checkpoint(now_ms).unwrap();

        // Plant deterministic `.bhr` and `.bhd` files to verify directory counts.
        let spill_dir = ledger_dir.join("behavior_spill");
        std::fs::create_dir_all(&spill_dir).unwrap();
        std::fs::write(spill_dir.join("run1.bhr"), b"dummy").unwrap();
        std::fs::write(spill_dir.join("run2.bhr"), b"dummy").unwrap();
        std::fs::write(spill_dir.join("ignored.tmp"), b"dummy").unwrap();

        let deltas_dir = ledger_dir.join(BEHAVIOR_DELTAS_SUBDIR);
        std::fs::create_dir_all(&deltas_dir).unwrap();
        std::fs::write(deltas_dir.join("seg_a.bhd"), b"dummy").unwrap();
        std::fs::write(deltas_dir.join("seg_b.bhd"), b"dummy").unwrap();
        std::fs::write(deltas_dir.join("seg_c.bhd"), b"dummy").unwrap();

        let h = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig {
                internal_control_token: Some("status-ctrl-secret".to_string()),
                behavior_ledger: Some(Arc::clone(&ledger)),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let status_url = format!("{}/internal/baselines/status", h.base_url());

        // 1. Missing or wrong internal token MUST fail closed with 401.
        let r_unauth = client.get(&status_url).send().await.unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);
        let r_wrong = client
            .get(&status_url)
            .header("X-Nano-Internal-Token", "wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong.status(), StatusCode::UNAUTHORIZED);

        // 2. Push baseline definitions revision 4 so applied_definitions_revision is populated.
        let defs_url = format!("{}/internal/baseline/definitions", h.base_url());
        let r_defs = client
            .put(&defs_url)
            .header("X-Nano-Internal-Token", "status-ctrl-secret")
            .json(&serde_json::json!({ "revision": 4, "tenants": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_defs.status(), StatusCode::OK);

        // 3. Authenticated status request returns accurate tenant-safe aggregates and zero entity names.
        let r_ok = client
            .get(&status_url)
            .header("X-Nano-Internal-Token", "status-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let raw_text = r_ok.text().await.unwrap();
        assert!(
            !raw_text.contains(secret_subject),
            "status payload must NEVER leak customer entity names: {raw_text}"
        );
        let parsed: InternalBaselinesStatusResponse = serde_json::from_str(&raw_text).unwrap();
        assert!(parsed.ledger_enabled);
        assert!(parsed.checkpoint_age_secs.is_some());
        assert!(parsed.checkpoint_age_secs.unwrap() <= 60);
        assert_eq!(parsed.bhr_run_count, 2);
        assert_eq!(parsed.bhd_delta_count, 3);
        assert_eq!(parsed.applied_definitions_revision, Some(4));
        assert_eq!(parsed.quota_suppressed_total, Some(0));
        assert_eq!(parsed.capacity_evictions_total, Some(0));

        h.shutdown().await;
    }

    #[test]
    fn nan_6205_forge_sample_and_yaml_scale_caps() {
        assert_eq!(MAX_FORGE_SAMPLE_BYTES, 128 * 1024);
        assert_eq!(MAX_FORGE_TOTAL_SAMPLE_BYTES, 2 * 1024 * 1024);
        assert_eq!(MAX_FORGE_PARSER_YAML_BYTES, 2 * 1024 * 1024);
        assert_eq!(MAX_INTERNAL_CONTROL_BODY_BYTES, 6 * 1024 * 1024);

        // Realistic ~85 KiB GitHub workflow_run webhook MUST be accepted!
        let sample_85k = serde_json::json!({
            "action": "completed",
            "workflow_run": { "name": "CI", "blob": "w".repeat(85 * 1024) }
        })
        .to_string();
        assert!(sample_85k.len() > 85 * 1024 && sample_85k.len() < MAX_FORGE_SAMPLE_BYTES);
        let accepted = validate_forge_samples(vec![sample_85k.clone()], "samples")
            .expect("~85 KiB webhook sample must pass validate_forge_samples");
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].len(), sample_85k.len());

        // > 128 KiB single sample MUST still be rejected with 413 Payload Too Large!
        let too_big = "x".repeat(MAX_FORGE_SAMPLE_BYTES + 1);
        let (status, _) = validate_forge_samples(vec![too_big], "samples")
            .expect_err(">128 KiB sample must fail with HTTP 413");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn nan_6207_internal_forge_samples_endpoint_auth_stratification_and_tenant_isolation() {
        let reg = Arc::new(ParserRegistry::new());
        // Seed tenant-a with 1 noisy healthy shape + 1 rare unmatched shape under `my_edr_ocsf`,
        // and tenant-b with a completely different shape under the same source_type!
        for i in 0..30 {
            let raw = format!(r#"{{"event_simpleName":"DnsRequest","q":"h{i}.example"}}"#);
            reg.shape_catalog().record_event(
                "tenant-a",
                "my_edr_ocsf",
                &raw,
                false,
                false,
                1_000 + i,
            );
        }
        reg.shape_catalog().record_event(
            "tenant-a",
            "my_edr_ocsf",
            r#"{"event_simpleName":"ProcessRollup2","cmd":"whoami"}"#,
            true,
            true,
            2_000,
        );
        reg.shape_catalog().record_event(
            "tenant-b",
            "my_edr_ocsf",
            r#"{"event_simpleName":"TenantBOnly","secret":"b-secret"}"#,
            true,
            false,
            3_000,
        );

        let h = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            IngestServerConfig {
                internal_control_token: Some("samples-ctrl-secret".to_string()),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let base = h.base_url();

        // 1. Missing or wrong internal token -> 401 Unauthorized.
        let r_unauth = client
            .get(format!("{base}/internal/parsers/forge/samples?source_type=my_edr"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Missing source_type or bad mode -> 400 Bad Request.
        let r_missing = client
            .get(format!("{base}/internal/parsers/forge/samples?source_type="))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::BAD_REQUEST);

        let r_bad_mode = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?source_type=my_edr&mode=bogus"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_mode.status(), StatusCode::BAD_REQUEST);

        // 3. Tenant-a query via `source_type=my_edr` resolves `my_edr_ocsf` fallback, returns
        //    both shapes (prioritizing unmatched first), and NEVER leaks tenant-b!
        let r_a = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?source_type=my_edr&mode=all&limit=2"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .header("X-Tenant-Id", "tenant-a")
            .send()
            .await
            .unwrap();
        assert_eq!(r_a.status(), StatusCode::OK);
        let body_a: serde_json::Value = r_a.json().await.unwrap();
        assert_eq!(body_a["total_shapes_seen"], 2);
        assert_eq!(body_a["unmatched_shapes_seen"], 1);
        let samples_a = body_a["samples"].as_array().unwrap();
        assert_eq!(samples_a.len(), 2);
        assert!(samples_a[0].as_str().unwrap().contains("ProcessRollup2"));
        assert!(samples_a[1].as_str().unwrap().contains("DnsRequest"));
        assert!(!body_a.to_string().contains("b-secret"));

        // 4. mode=unmatched returns ONLY the unmatched shape.
        let r_unm = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?tenant_id=tenant-a&source_type=my_edr_ocsf&mode=unmatched&limit=64"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_unm.status(), StatusCode::OK);
        let body_unm: serde_json::Value = r_unm.json().await.unwrap();
        assert_eq!(body_unm["samples"].as_array().unwrap().len(), 1);
        assert!(body_unm["samples"][0].as_str().unwrap().contains("ProcessRollup2"));

        // 5. Tenant-b sees ONLY tenant-b's shape; mixed-case `Tenant-A` resolves `tenant-a` canonically;
        //    conflicting `tenant_id` query param vs `X-Tenant-Id` header fails closed with 400!
        let r_b = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?tenant_id=tenant-b&source_type=my_edr_ocsf"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_b.status(), StatusCode::OK);
        let body_b: serde_json::Value = r_b.json().await.unwrap();
        assert_eq!(body_b["total_shapes_seen"], 1);
        assert!(body_b["samples"][0].as_str().unwrap().contains("b-secret"));

        let r_mixed = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?tenant_id=Tenant-A&source_type=my_edr_ocsf"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .header("X-Tenant-Id", "tenant-a")
            .send()
            .await
            .unwrap();
        assert_eq!(r_mixed.status(), StatusCode::OK);
        let body_mixed: serde_json::Value = r_mixed.json().await.unwrap();
        assert_eq!(body_mixed["total_shapes_seen"], 2);

        let r_conflict = client
            .get(format!(
                "{base}/internal/parsers/forge/samples?tenant_id=tenant-a&source_type=my_edr_ocsf"
            ))
            .header("X-Nano-Internal-Token", "samples-ctrl-secret")
            .header("X-Tenant-Id", "tenant-b")
            .send()
            .await
            .unwrap();
        assert_eq!(r_conflict.status(), StatusCode::BAD_REQUEST);

        h.shutdown().await;
    }

    #[test]
    fn nan_6235_dynamic_token_digest_index_preserves_duplicate_hash_merge_and_constant_time_auth() {
        let store = DynamicIngestTokenStore::new();
        let secret = "tok-nan-6235-secret";
        let hash = sha256_hex(secret.as_bytes());
        let loaded = store
            .replace_tokens(vec![
                DynamicIngestToken {
                    id: "".to_string(),
                    token_hash: hash.to_uppercase(),
                    enabled: true,
                    source_type: Some("okta".to_string()),
                    tenant_id: Some("tenant-a".to_string()),
                    ingest_mode: IngestMode::Standard,
                    skip_enrichment: None,
                    skip_pipelines: None,
                },
                DynamicIngestToken {
                    id: "cred-primary".to_string(),
                    token_hash: hash.clone(),
                    enabled: true,
                    source_type: Some("okta".to_string()),
                    tenant_id: Some("tenant-a".to_string()),
                    ingest_mode: IngestMode::Standard,
                    skip_enrichment: None,
                    skip_pipelines: None,
                },
            ])
            .expect("replace_tokens");
        assert_eq!(loaded, 2);
        assert_eq!(store.active_count(), 2);

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {secret}").parse().unwrap(),
        );
        let auth = store
            .authenticate_headers(&ok_headers, &[], false)
            .expect("valid dynamic token must authenticate");
        assert_eq!(auth.credential_id(), Some("cred-primary"));
        assert_eq!(auth.bound_source_type(), Some("okta"));
        match auth.principal {
            IngestPrincipal::DynamicToken {
                bound_tenant_id, ..
            } => assert_eq!(bound_tenant_id.as_deref(), Some("tenant-a")),
            other => panic!("expected DynamicToken, got {other:?}"),
        }

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(header::AUTHORIZATION, "Bearer wrong-token".parse().unwrap());
        assert!(store.authenticate_headers(&bad_headers, &[], false).is_none());
    }
}
