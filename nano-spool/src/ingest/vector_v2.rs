// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native Vector v2 gRPC/HTTP2 over Mandatory Mutual TLS Ingest Listener (`:6000`) — NAN-6103.
//!
//! Security & Protocol Guarantees:
//! - **Mandatory mTLS (`NAN-5515`)**: Zero plaintext mode, zero client-cert bypass. Uses
//!   `rustls::ServerConfig` with `WebPkiClientVerifier` rooted strictly at `client-ca.crt`
//!   (per-sender CA anchor bundle) and ALPN `h2`. Fails closed BEFORE binding if ANY of
//!   `server.crt`, `server.key`, or `client-ca.crt` is missing, unreadable, empty, or invalid.
//! - **Hot-reloadable TLS material**: Watches `(mtime, len)` of `server.crt`, `server.key`, and
//!   `client-ca.crt` and atomically swaps `ArcSwap<TlsAcceptor>` when all 3 files parse cleanly,
//!   retaining the last known-good mTLS acceptor on transient errors.
//! - **Wire-compatible Vector v2 gRPC (`HTTP/2`)**:
//!   - `POST /vector.Vector/PushEvents` (uncompressed AND `grpc-encoding: gzip` with bounded
//!     `GzDecoder::take` zip-bomb protection; supports modern `Log.value`, legacy `Log.fields`,
//!     plus `Metric` and `Trace` structured JSON fallback with zero silent drops).
//!   - `POST /vector.Vector/HealthCheck` -> `HealthCheckResponse { status: SERVING (1) }`.
//!   - Emits proper HTTP/2 `content-type: application/grpc` responses with `grpc-status` trailers
//!     compatible with upstream Tonic / Vector 0.2x–0.6x sinks (`acknowledgements.enabled = true`).
//! - **Crash-safe acknowledgements**: Executes synchronous `fallible_sink` (WAL write + `fsync`)
//!   BEFORE evaluating Tier-0 rules and BEFORE returning `grpc-status: 0`.
//! - **Source-Type Route Guard (`NAN-4907`)**: By default (`trust_source_type == false`), pins
//!   incoming events under fixed `source_type = "vector_native"` and preserves any sender-declared
//!   `.source_type` as `claimed_source_type` inside the JSON payload and `unmapped`. Opt in to
//!   honoring sender `.source_type` via `NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE=true`.
//! - **Shared Backpressure & Flood Guardrails**: Shares [`IngestPauseGate`],
//!   [`DiskPressureStatus`], [`IngestInflightLimiter`], and [`Tier0RuleFloodBreaker`].
//!
//! Zero `unsafe` blocks.

use crate::detection::{Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0SignalRingBuffer};
use crate::ingest::enrich::{EnrichmentGrant, IngestEnricher};
use crate::ingest::fingerprint::DEFAULT_TENANT_ID;
use crate::ingest::proto_prescan;
use crate::ingest::registry::ParserRegistry;
use crate::ingest::server::{
    distinct_class_day_buckets, max_buckets_per_request, FallibleIngestSink, InflightGuard,
    IngestInflightLimiter, IngestPauseGate, IngestSink, TenantQuotaLimiter,
    DEFAULT_MAX_INFLIGHT_BYTES,
};
use crate::ingest::{
    commit_pending_tier0, decompress_bounded_with_guard, pre_evaluate_tier0_for_post_wal_emit,
    stamp_batch_authoritative_tenant, stamp_record_authoritative_tenant, DecompressError,
    HttpContentEncoding,
};
use crate::storage::live_store::DiskPressureStatus;
use crate::storage::otel_store::{normalize_otel_tenant, OtelMetricPoint, OtelStore};
use crate::types::OcsfRecord;
use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use axum::body::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use prost::Message as ProstMessage;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

/// Default server certificate path inside containers/hosts (`NAN-5515`).
pub const DEFAULT_VECTOR_NATIVE_CRT_FILE: &str = "/etc/nano/vector-native/server.crt";
/// Default server private key path inside containers/hosts (`NAN-5515`).
pub const DEFAULT_VECTOR_NATIVE_KEY_FILE: &str = "/etc/nano/vector-native/server.key";
/// Default per-sender client CA anchor bundle path (`NAN-5515`).
pub const DEFAULT_VECTOR_NATIVE_CA_FILE: &str = "/etc/nano/vector-native/client-ca.crt";
/// Persisted UI-managed per-sender client CA overlay under `<control_state_dir>` (`0600`).
pub const VECTOR_NATIVE_UI_CLIENT_CA_FILE: &str = "vector_native_ui_client_ca.crt";
/// Hard cap on UI-managed client CA overlay PEM bytes (`1 MiB`).
pub const MAX_UI_CLIENT_CA_BUNDLE_BYTES: usize = 1024 * 1024;
/// Hard cap on individual certificates inside the UI-managed client CA overlay bundle.
pub const MAX_UI_CLIENT_CA_CERTS: usize = 4096;
/// Floor default for maximum concurrent mTLS TCP/HTTP2 connections accepted on `:6000`.
pub const DEFAULT_MAX_VECTOR_NATIVE_CONNS: usize = 512;
/// Environment variable overriding maximum concurrent Vector v2 mTLS connections (`"auto"` / unset
/// scales via [`nano_budget::RuntimeResourceBudget::ingest_max_vector_native_conns`], `512..=8_192`).
pub const VECTOR_NATIVE_MAX_CONNS_ENV: &str = "NANO_VECTOR_NATIVE_MAX_CONNS";

/// Resolve maximum concurrent Vector native v2 gRPC connections (`NANO_VECTOR_NATIVE_MAX_CONNS`,
/// unset/`"auto"` scales via [`nano_budget::RuntimeResourceBudget::ingest_max_vector_native_conns`]).
pub fn configured_max_vector_native_conns() -> usize {
    if let Ok(raw) = std::env::var(VECTOR_NATIVE_MAX_CONNS_ENV) {
        if !nano_budget::is_auto_or_empty(&raw) {
            if let Ok(n) = raw.trim().parse::<usize>() {
                if n > 0 {
                    return n.clamp(1, 65_536);
                }
            }
        }
    }
    nano_budget::RuntimeResourceBudget::detect()
        .ingest_max_vector_native_conns()
        .max(DEFAULT_MAX_VECTOR_NATIVE_CONNS)
}
/// Default TLS handshake timeout before closing a stalled client connection.
pub const DEFAULT_VECTOR_NATIVE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default polling cadence for hot-reloading rotated `client-ca.crt` / `server.crt` / `server.key`.
pub const DEFAULT_VECTOR_NATIVE_TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum lifetime of any persistent HTTP/2 mTLS connection before `GOAWAY` drain (`NAN-5515`).
pub const DEFAULT_VECTOR_NATIVE_MAX_CONN_AGE: Duration = Duration::from_secs(3600);
/// Default per-RPC body read timeout guarding against slowloris streams (Push P0-3).
pub const DEFAULT_VECTOR_NATIVE_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard upper bound on a single gRPC wire frame payload (`64 MiB`).
pub const MAX_VECTOR_V2_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Hard upper bound on decompressed gzip/zstd gRPC payload (`64 MiB` zip-bomb guard).
pub const MAX_VECTOR_V2_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Hard upper bound on events unpacked from a single `PushEventsRequest` (anti-OOM).
pub const MAX_VECTOR_V2_EVENTS_PER_REQUEST: usize = 200_000;
/// Ceiling on the estimated heap of the per-quantile points one push expands to (f010).
const MAX_SUMMARY_FANOUT_BYTES: usize = 512 * 1024 * 1024;
/// Heap of one JSON map entry (key and value) in a tree node, not counting text.
const JSON_FIELD_BYTES: usize = std::mem::size_of::<String>() + std::mem::size_of::<serde_json::Value>();
/// Heap of a non-empty JSON map: its first node always has room for 11 entries.
const JSON_OBJECT_COST_BYTES: usize = 11 * JSON_FIELD_BYTES + 16;
/// Heap of each entry: tree nodes are at least about half full.
const JSON_ENTRY_COST_BYTES: usize = 2 * JSON_FIELD_BYTES;
/// Maximum protobuf `Value` nesting depth converted to JSON (stack-overflow DoS guard).
const MAX_PROTO_VALUE_DEPTH: usize = 32;
/// Maximum HTTP/2 concurrent streams permitted per client connection.
const MAX_H2_CONCURRENT_STREAMS: u32 = 256;
const DEFAULT_H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DEFAULT_H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const DEFAULT_H2_INITIAL_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;
const DEFAULT_H2_INITIAL_CONN_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const DEFAULT_H2_GOAWAY_DRAIN_GRACE: Duration = Duration::from_secs(5);
/// Fixed `source_type` route enforced by `NAN-4907` when `trust_source_type == false`.
pub const VECTOR_NATIVE_SOURCE_TYPE: &str = "vector_native";
/// Primary env var selecting the tenant ID stamped onto Vector v2 native records.
pub const VECTOR_NATIVE_TENANT_ID_ENV: &str = "NANO_VECTOR_NATIVE_TENANT_ID";
/// Optional env var pinning the expected SPIFFE trust domain for mTLS client cert tenant SANs.
pub const VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN_ENV: &str = "NANO_VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN";
/// Env var enabling strict SPIFFE tenant SAN require-mode (fail closed on SAN-less certs,
/// mandatory trust domain, allowed tenant UUID list, and excludes UI-managed overlay CAs).
pub const VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN_ENV: &str =
    "NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN";
/// Optional comma-separated UUID allowlist of tenants permitted to authenticate via SPIFFE SANs
/// (falls back to `NANO_ENCLAVE_ID` when unset).
pub const VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS_ENV: &str =
    "NANO_VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS";
/// Enclave ID fallback for single-tenant MSSP enclave SPIFFE allowlist.
const ENCLAVE_ID_ENV: &str = "NANO_ENCLAVE_ID";
/// Fallback env var when `NANO_VECTOR_NATIVE_TENANT_ID` is unset.
const FALLBACK_TENANT_ID_ENV: &str = "NANO_TENANT_ID";

const GRPC_CONTENT_TYPE: &str = "application/grpc";
const GRPC_STATUS_HEADER: HeaderName = HeaderName::from_static("grpc-status");
const GRPC_MESSAGE_HEADER: HeaderName = HeaderName::from_static("grpc-message");
const GRPC_ACCEPT_ENCODING_HEADER: HeaderName = HeaderName::from_static("grpc-accept-encoding");

/// Resolve the Vector v2 tenant ID from `NANO_VECTOR_NATIVE_TENANT_ID`, falling back to
/// `NANO_ENCLAVE_ID`, then `NANO_TENANT_ID`, and finally `"default"`.
pub fn resolve_vector_native_tenant_id() -> String {
    resolve_vector_native_tenant_id_from_lookup(|k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`resolve_vector_native_tenant_id`] for unit tests.
pub fn resolve_vector_native_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    lookup(VECTOR_NATIVE_TENANT_ID_ENV)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup(ENCLAVE_ID_ENV)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            lookup(FALLBACK_TENANT_ID_ENV)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string())
}

/// Errors returned when extracting a SPIFFE tenant identity from an mTLS client X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpiffeSanError {
    #[error("failed parsing X.509 DER certificate: {0}")]
    InvalidCertificate(String),
    #[error("failed parsing X.509 Subject Alternative Name extension: {0}")]
    InvalidSanExtension(String),
    #[error("SPIFFE trust domain mismatch: expected '{expected}', got '{actual}'")]
    TrustDomainMismatch { expected: String, actual: String },
    #[error("malformed SPIFFE URI: {0}")]
    MalformedSpiffeUri(String),
    #[error("invalid tenant UUID in SPIFFE SAN URI: {0}")]
    InvalidTenantUuid(String),
    #[error("client certificate carries multiple conflicting SPIFFE tenant SAN URIs")]
    ConflictingTenantSans,
    #[error("client certificate is missing a required SPIFFE /tenant/<uuid> SAN URI")]
    MissingRequiredTenantSan,
    #[error("SPIFFE tenant SAN require-mode enabled without NANO_VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN")]
    MissingRequiredTrustDomain,
    #[error("SPIFFE tenant UUID '{0}' is not in the configured allowed tenant set")]
    TenantNotAllowed(uuid::Uuid),
    #[error("mTLS peer presented no client certificate")]
    MissingPeerCertificate,
}

/// Resolves the allowed SPIFFE tenant UUID set from `NANO_VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS`
/// (comma-separated UUIDs) or falls back to `NANO_ENCLAVE_ID` when valid.
pub fn resolve_spiffe_allowed_tenants_from_lookup<F>(
    lookup: F,
) -> Option<std::collections::HashSet<uuid::Uuid>>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = lookup(VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let mut set = std::collections::HashSet::new();
            for part in trimmed.split(',') {
                let s = part.trim();
                if s.is_empty() {
                    continue;
                }
                match uuid::Uuid::parse_str(s) {
                    Ok(u) => {
                        set.insert(u);
                    }
                    Err(_) => {
                        // Fail closed: any malformed entry invalidates the allowlist.
                        return Some(std::collections::HashSet::new());
                    }
                }
            }
            return Some(set);
        }
    }
    if let Some(enclave_raw) = lookup(ENCLAVE_ID_ENV) {
        let trimmed = enclave_raw.trim();
        if !trimmed.is_empty() {
            if let Ok(u) = uuid::Uuid::parse_str(trimmed) {
                let mut set = std::collections::HashSet::new();
                set.insert(u);
                return Some(set);
            }
            // Malformed NANO_ENCLAVE_ID fails closed with empty set.
            return Some(std::collections::HashSet::new());
        }
    }
    None
}

/// Enforces SPIFFE tenant SAN extraction & require-mode allowlist policy against a peer leaf cert.
///
/// Security invariant (P1-B): SPIFFE SAN tenant binding is ONLY active in explicit require-SAN mode
/// (`NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN=true`), where trust domain, allowed tenant set,
/// and UI overlay CA exclusion are all enforced. Default single-tenant mode
/// (`require_tenant_san == false`) ALWAYS returns `Ok(None)` so an unguarded peer cert SAN can
/// NEVER override the listener's authoritative `tenant_id`.
pub fn enforce_spiffe_tenant_san_policy(
    peer_cert_der: Option<&[u8]>,
    require_tenant_san: bool,
    expected_trust_domain: Option<&str>,
    allowed_tenants: Option<&std::collections::HashSet<uuid::Uuid>>,
) -> std::result::Result<Option<uuid::Uuid>, SpiffeSanError> {
    if !require_tenant_san {
        return Ok(None);
    }

    let domain = expected_trust_domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(SpiffeSanError::MissingRequiredTrustDomain)?;
    let cert_der = peer_cert_der.ok_or(SpiffeSanError::MissingPeerCertificate)?;
    let tenant_uuid = extract_spiffe_tenant_id_from_der_cert(cert_der, Some(domain))?
        .ok_or(SpiffeSanError::MissingRequiredTenantSan)?;
    let allowed = allowed_tenants.is_some_and(|set| set.contains(&tenant_uuid));
    if !allowed {
        return Err(SpiffeSanError::TenantNotAllowed(tenant_uuid));
    }
    Ok(Some(tenant_uuid))
}

/// Extracts a tenant UUID from an X.509 DER client certificate's Subject Alternative Name URI
/// extensions matching `spiffe://<trust_domain>/tenant/<uuid>`.
///
/// Fail-closed invariants:
/// - Returns `Ok(None)` if the certificate has no SAN extension or no `spiffe://` tenant URI.
/// - Returns `Err(SpiffeSanError::TrustDomainMismatch)` if `expected_trust_domain` is `Some` and a
///   `spiffe://.../tenant/...` URI specifies a different trust domain.
/// - Returns `Err(SpiffeSanError::InvalidTenantUuid)` if a `spiffe://.../tenant/<seg>` segment is
///   not a valid UUID.
/// - Returns `Err(SpiffeSanError::ConflictingTenantSans)` if a certificate asserts multiple
///   different tenant UUIDs.
pub fn extract_spiffe_tenant_id_from_der_cert(
    cert_der: &[u8],
    expected_trust_domain: Option<&str>,
) -> std::result::Result<Option<uuid::Uuid>, SpiffeSanError> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;

    let (rem, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| SpiffeSanError::InvalidCertificate(e.to_string()))?;
    if !rem.is_empty() {
        return Err(SpiffeSanError::InvalidCertificate(
            "trailing bytes after X.509 certificate DER".to_string(),
        ));
    }

    let san_ext = cert
        .subject_alternative_name()
        .map_err(|e| SpiffeSanError::InvalidSanExtension(e.to_string()))?;
    let Some(san) = san_ext else {
        return Ok(None);
    };

    let mut resolved_tenant: Option<uuid::Uuid> = None;
    for name in &san.value.general_names {
        let GeneralName::URI(uri) = name else {
            continue;
        };
        let Some(rest) = uri.strip_prefix("spiffe://") else {
            continue;
        };
        let Some((trust_domain, path)) = rest.split_once('/') else {
            return Err(SpiffeSanError::MalformedSpiffeUri(uri.to_string()));
        };
        if trust_domain.is_empty()
            || trust_domain.len() > 255
            || !trust_domain.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
        {
            return Err(SpiffeSanError::MalformedSpiffeUri(uri.to_string()));
        }

        let Some(tenant_seg) = path.strip_prefix("tenant/") else {
            continue;
        };
        if let Some(expected) = expected_trust_domain {
            if trust_domain != expected {
                return Err(SpiffeSanError::TrustDomainMismatch {
                    expected: expected.to_string(),
                    actual: trust_domain.to_string(),
                });
            }
        }
        if tenant_seg.is_empty() || tenant_seg.contains('/') {
            return Err(SpiffeSanError::InvalidTenantUuid(tenant_seg.to_string()));
        }
        let tenant_uuid = uuid::Uuid::parse_str(tenant_seg)
            .map_err(|_| SpiffeSanError::InvalidTenantUuid(tenant_seg.to_string()))?;

        match resolved_tenant {
            Some(prev) if prev != tenant_uuid => {
                return Err(SpiffeSanError::ConflictingTenantSans);
            }
            None => resolved_tenant = Some(tenant_uuid),
            Some(_) => {}
        }
    }

    Ok(resolved_tenant)
}

// ============================================================================
// Upstream Vector v2 Protobuf Schema (`proto/vector/vector.proto` & `event.proto`)
// ============================================================================

/// Mythos f011: wire-level pre-scan of a decompressed `PushEventsRequest` that rejects it
/// before `prost` decode when it carries more than [`MAX_VECTOR_V2_EVENTS_PER_REQUEST`]
/// `EventWrapper`s, would decode past [`proto_prescan::DEFAULT_MAX_PROTO_DECODED_BYTES`] (e.g.
/// millions of empty nested `Value`s), nests deeper than
/// [`proto_prescan::DEFAULT_MAX_PROTO_DEPTH`], or is malformed. Nothing is allocated per event.
pub(crate) fn prescan_push_events(payload: &[u8]) -> Result<(), (GrpcStatusCode, String)> {
    let limits = proto_prescan::PrescanLimits {
        max_records: MAX_VECTOR_V2_EVENTS_PER_REQUEST,
        max_decoded_bytes: proto_prescan::DEFAULT_MAX_PROTO_DECODED_BYTES,
        max_depth: proto_prescan::DEFAULT_MAX_PROTO_DEPTH,
    };
    proto_prescan::prescan(payload, &proto_prescan::vector::PUSH_EVENTS_REQUEST, &limits)
        .map(|_| ())
        .map_err(|err| match err {
            proto_prescan::PrescanError::TooManyRecords { max } => (
                GrpcStatusCode::InvalidArgument,
                format!("PushEvents batch contains more than {max} events (max {MAX_VECTOR_V2_EVENTS_PER_REQUEST})"),
            ),
            proto_prescan::PrescanError::DecodedBytesExceeded { .. } => (
                GrpcStatusCode::ResourceExhausted,
                format!("PushEvents payload rejected before decode: {err}"),
            ),
            _ => (
                GrpcStatusCode::InvalidArgument,
                format!("corrupt Vector v2 PushEventsRequest protobuf: {err}"),
            ),
        })
}

/// Wire-compatible `google.protobuf.Timestamp`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoTimestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

impl ProtoTimestamp {
    pub fn to_epoch_ms(&self) -> Option<i64> {
        let nanos = self.nanos.clamp(0, 999_999_999);
        self.seconds
            .checked_mul(1_000)
            .and_then(|ms| ms.checked_add(i64::from(nanos / 1_000_000)))
    }

    pub fn to_rfc3339(&self) -> Option<String> {
        let nanos = self.nanos.clamp(0, 999_999_999) as u32;
        chrono::DateTime::from_timestamp(self.seconds, nanos)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
    }
}

/// `vector.PushEventsRequest` (`proto/vector/vector.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct PushEventsRequest {
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<EventWrapper>,
}

/// `vector.PushEventsResponse` (`proto/vector/vector.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct PushEventsResponse {}

/// `vector.HealthCheckRequest` (`proto/vector/vector.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct HealthCheckRequest {}

/// `vector.ServingStatus` (`proto/vector/vector.proto` / gRPC health checking convention).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ServingStatus {
    Unknown = 0,
    Serving = 1,
    NotServing = 2,
}

/// `vector.HealthCheckResponse` (`proto/vector/vector.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct HealthCheckResponse {
    #[prost(enumeration = "ServingStatus", tag = "1")]
    pub status: i32,
}

/// `event.EventWrapper` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct EventWrapper {
    #[prost(oneof = "event_wrapper::Event", tags = "1, 2, 3")]
    pub event: Option<event_wrapper::Event>,
}

pub mod event_wrapper {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Event {
        #[prost(message, tag = "1")]
        Log(super::Log),
        #[prost(message, tag = "2")]
        Metric(super::Metric),
        #[prost(message, tag = "3")]
        Trace(super::Trace),
    }
}

/// Minimal wire-compatible `event.Metadata` (`tag = 4` on modern Vector 0.3x–0.6x `Log`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoMetadata {
    #[prost(message, optional, tag = "1")]
    pub value: Option<ProtoValue>,
}

/// `event.Log` (`lib/vector-core/proto/event.proto`).
///
/// Supports BOTH modern root `value` (tag 2) AND legacy `fields` map (tag 1) so upstream
/// Vector 0.2x–0.6x aggregators interoperate seamlessly.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Log {
    /// Legacy Vector v2 map format (`fields = 1`).
    #[prost(map = "string, message", tag = "1")]
    pub fields: HashMap<String, ProtoValue>,
    /// Modern Vector v2 root Value format (`value = 2`).
    #[prost(message, optional, tag = "2")]
    pub value: Option<ProtoValue>,
    /// Legacy metadata value (`metadata = 3`).
    #[prost(message, optional, tag = "3")]
    pub metadata: Option<ProtoValue>,
    /// Modern full metadata (`metadata_full = 4`).
    #[prost(message, optional, tag = "4")]
    pub metadata_full: Option<ProtoMetadata>,
}

/// `event.ValueNull` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ValueNull {
    NullValue = 0,
}

/// `event.ValueMap` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ValueMap {
    #[prost(map = "string, message", tag = "1")]
    pub fields: HashMap<String, ProtoValue>,
}

/// `event.ValueArray` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ValueArray {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<ProtoValue>,
}

/// `event.Value` (`lib/vector-core/proto/event.proto` — tag 3 is reserved in upstream Vector).
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoValue {
    #[prost(oneof = "proto_value::Kind", tags = "1, 2, 4, 5, 6, 7, 8, 9")]
    pub kind: Option<proto_value::Kind>,
}

pub mod proto_value {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Kind {
        #[prost(bytes = "vec", tag = "1")]
        RawBytes(Vec<u8>),
        #[prost(message, tag = "2")]
        Timestamp(super::ProtoTimestamp),
        #[prost(int64, tag = "4")]
        Integer(i64),
        #[prost(double, tag = "5")]
        Float(f64),
        #[prost(bool, tag = "6")]
        Boolean(bool),
        #[prost(message, tag = "7")]
        Map(super::ValueMap),
        #[prost(message, tag = "8")]
        Array(super::ValueArray),
        #[prost(enumeration = "super::ValueNull", tag = "9")]
        Null(i32),
    }
}

/// `event.Counter` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Counter {
    #[prost(double, tag = "1")]
    pub value: f64,
}

/// `event.Gauge` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Gauge {
    #[prost(double, tag = "1")]
    pub value: f64,
}

/// `event.Set` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricSet {
    #[prost(string, repeated, tag = "1")]
    pub values: Vec<String>,
}

/// `event.MetricTagValues` (`tags_v2 = 20`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricTagValues {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<MetricTagValue>,
}

/// `event.MetricTagValue`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricTagValue {
    #[prost(string, optional, tag = "1")]
    pub value: Option<String>,
}

/// `event.DistributionSample` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct DistributionSample {
    #[prost(double, tag = "1")]
    pub value: f64,
    #[prost(uint32, tag = "2")]
    pub rate: u32,
}

/// `event.Distribution1` (`lib/vector-core/proto/event.proto`, legacy tag 8).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Distribution1 {
    #[prost(double, repeated, tag = "1")]
    pub values: Vec<f64>,
    #[prost(uint32, repeated, tag = "2")]
    pub sample_rates: Vec<u32>,
    #[prost(int32, tag = "3")]
    pub statistic: i32,
}

/// `event.Distribution2` (`lib/vector-core/proto/event.proto`, tag 12).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Distribution2 {
    #[prost(message, repeated, tag = "1")]
    pub samples: Vec<DistributionSample>,
    #[prost(int32, tag = "2")]
    pub statistic: i32,
}

/// `event.HistogramBucket` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct HistogramBucket {
    #[prost(double, tag = "1")]
    pub upper_limit: f64,
    #[prost(uint32, tag = "2")]
    pub count: u32,
}

/// `event.HistogramBucket3` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct HistogramBucket3 {
    #[prost(double, tag = "1")]
    pub upper_limit: f64,
    #[prost(uint64, tag = "2")]
    pub count: u64,
}

/// `event.AggregatedHistogram1` (`lib/vector-core/proto/event.proto`, legacy tag 9).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedHistogram1 {
    #[prost(double, repeated, tag = "1")]
    pub buckets: Vec<f64>,
    #[prost(uint32, repeated, tag = "2")]
    pub counts: Vec<u32>,
    #[prost(uint32, tag = "3")]
    pub count: u32,
    #[prost(double, tag = "4")]
    pub sum: f64,
}

/// `event.AggregatedHistogram2` (`lib/vector-core/proto/event.proto`, legacy tag 13).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedHistogram2 {
    #[prost(message, repeated, tag = "1")]
    pub buckets: Vec<HistogramBucket>,
    #[prost(uint32, tag = "2")]
    pub count: u32,
    #[prost(double, tag = "3")]
    pub sum: f64,
}

/// `event.AggregatedHistogram3` (`lib/vector-core/proto/event.proto`, tag 16).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedHistogram3 {
    #[prost(message, repeated, tag = "1")]
    pub buckets: Vec<HistogramBucket3>,
    #[prost(uint64, tag = "2")]
    pub count: u64,
    #[prost(double, tag = "3")]
    pub sum: f64,
    #[prost(bool, tag = "4")]
    pub sum_missing: bool,
}

/// `event.SummaryQuantile` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct SummaryQuantile {
    #[prost(double, tag = "1")]
    pub quantile: f64,
    #[prost(double, tag = "2")]
    pub value: f64,
}

/// `event.AggregatedSummary1` (`lib/vector-core/proto/event.proto`, legacy tag 10).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedSummary1 {
    #[prost(double, repeated, tag = "1")]
    pub quantiles: Vec<f64>,
    #[prost(double, repeated, tag = "2")]
    pub values: Vec<f64>,
    #[prost(uint32, tag = "3")]
    pub count: u32,
    #[prost(double, tag = "4")]
    pub sum: f64,
}

/// `event.AggregatedSummary2` (`lib/vector-core/proto/event.proto`, legacy tag 14).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedSummary2 {
    #[prost(message, repeated, tag = "1")]
    pub quantiles: Vec<SummaryQuantile>,
    #[prost(uint32, tag = "2")]
    pub count: u32,
    #[prost(double, tag = "3")]
    pub sum: f64,
}

/// `event.AggregatedSummary3` (`lib/vector-core/proto/event.proto`, tag 17).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AggregatedSummary3 {
    #[prost(message, repeated, tag = "1")]
    pub quantiles: Vec<SummaryQuantile>,
    #[prost(uint64, tag = "2")]
    pub count: u64,
    #[prost(double, tag = "3")]
    pub sum: f64,
}

/// `event.Sketch.AgentDDSketch` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentDdSketch {
    #[prost(uint32, tag = "1")]
    pub count: u32,
    #[prost(double, tag = "2")]
    pub min: f64,
    #[prost(double, tag = "3")]
    pub max: f64,
    #[prost(double, tag = "4")]
    pub sum: f64,
    #[prost(double, tag = "5")]
    pub avg: f64,
    #[prost(sint32, repeated, tag = "6")]
    pub k: Vec<i32>,
    #[prost(uint32, repeated, tag = "7")]
    pub n: Vec<u32>,
}

/// `event.Sketch` (`lib/vector-core/proto/event.proto`, tag 15).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Sketch {
    #[prost(oneof = "sketch::SketchKind", tags = "1")]
    pub sketch: Option<sketch::SketchKind>,
}

pub mod sketch {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum SketchKind {
        #[prost(message, tag = "1")]
        AgentDdSketch(super::AgentDdSketch),
    }
}

/// `event.Metric` (`lib/vector-core/proto/event.proto`, Vector 0.3x–0.6x full value compatibility).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Metric {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(message, optional, tag = "2")]
    pub timestamp: Option<ProtoTimestamp>,
    #[prost(map = "string, string", tag = "3")]
    pub tags_v1: HashMap<String, String>,
    #[prost(int32, tag = "4")]
    pub kind: i32,
    #[prost(
        oneof = "metric_value::Value",
        tags = "5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17"
    )]
    pub value: Option<metric_value::Value>,
    #[prost(string, optional, tag = "11")]
    pub namespace: Option<String>,
    #[prost(uint32, tag = "18")]
    pub interval_ms: u32,
    #[prost(map = "string, message", tag = "20")]
    pub tags_v2: HashMap<String, MetricTagValues>,
}

pub mod metric_value {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        #[prost(message, tag = "5")]
        Counter(super::Counter),
        #[prost(message, tag = "6")]
        Gauge(super::Gauge),
        #[prost(message, tag = "7")]
        Set(super::MetricSet),
        #[prost(message, tag = "8")]
        Distribution1(super::Distribution1),
        #[prost(message, tag = "9")]
        AggregatedHistogram1(super::AggregatedHistogram1),
        #[prost(message, tag = "10")]
        AggregatedSummary1(super::AggregatedSummary1),
        #[prost(message, tag = "12")]
        Distribution2(super::Distribution2),
        #[prost(message, tag = "13")]
        AggregatedHistogram2(super::AggregatedHistogram2),
        #[prost(message, tag = "14")]
        AggregatedSummary2(super::AggregatedSummary2),
        #[prost(message, tag = "15")]
        Sketch(super::Sketch),
        #[prost(message, tag = "16")]
        AggregatedHistogram3(super::AggregatedHistogram3),
        #[prost(message, tag = "17")]
        AggregatedSummary3(super::AggregatedSummary3),
    }
}

/// `event.Trace` (`lib/vector-core/proto/event.proto`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Trace {
    #[prost(map = "string, message", tag = "1")]
    pub fields: HashMap<String, ProtoValue>,
    #[prost(message, optional, tag = "3")]
    pub metadata_full: Option<ProtoMetadata>,
}

// ============================================================================
// Telemetry Counters & Configuration
// ============================================================================

/// Shared atomic counters for the native Vector v2 gRPC/mTLS listener (exposed on `/metrics` & `/stats`).
#[derive(Debug, Default)]
pub struct VectorV2Metrics {
    pub requests_total: AtomicU64,
    pub events_ingested_total: AtomicU64,
    pub rejected_total: AtomicU64,
    pub tls_handshake_errors_total: AtomicU64,
    pub sink_errors_total: AtomicU64,
}

impl VectorV2Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> VectorV2MetricsSnapshot {
        VectorV2MetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            events_ingested_total: self.events_ingested_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
            tls_handshake_errors_total: self.tls_handshake_errors_total.load(Ordering::Relaxed),
            sink_errors_total: self.sink_errors_total.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time snapshot of [`VectorV2Metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VectorV2MetricsSnapshot {
    pub requests_total: u64,
    pub events_ingested_total: u64,
    pub rejected_total: u64,
    pub tls_handshake_errors_total: u64,
    pub sink_errors_total: u64,
}

/// Configuration for the native Vector v2 gRPC/mTLS listener (`:6000`).
#[derive(Clone)]
pub struct VectorV2Config {
    /// TCP bind address (e.g. `0.0.0.0:6000` or `127.0.0.1:0` in tests).
    pub addr: SocketAddr,
    /// Server certificate chain PEM (`NANO_VECTOR_NATIVE_CRT_FILE`).
    pub crt_file: PathBuf,
    /// Server private key PEM (`NANO_VECTOR_NATIVE_KEY_FILE`).
    pub key_file: PathBuf,
    /// Client CA anchor bundle PEM (`NANO_VECTOR_NATIVE_CA_FILE`). Mandatory — zero plaintext mode.
    pub ca_file: PathBuf,
    /// Optional writable persisted overlay file (`<control_state_dir>/vector_native_ui_client_ca.crt`)
    /// storing UI/API-managed per-sender client CA anchors alongside mounted `ca_file`.
    pub ui_ca_overlay_file: Option<PathBuf>,
    /// `NAN-4907`: When `false` (default), route under fixed `source_type = "vector_native"` and
    /// preserve sender `.source_type` only as `claimed_source_type`. When `true`, honor normalized
    /// lowercase `.source_type` (fallback `"unknown"`).
    pub trust_source_type: bool,
    /// Tenant scope stamped onto records (env: `NANO_VECTOR_NATIVE_TENANT_ID` -> `NANO_TENANT_ID` -> `"default"`).
    pub tenant_id: String,
    /// Optional expected SPIFFE trust domain (`NANO_VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN`) enforced
    /// when extracting `spiffe://<trust_domain>/tenant/<uuid>` SAN URIs from mTLS client certs.
    pub spiffe_trust_domain: Option<String>,
    /// When `true` (`NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN=true`), EVERY Vector v2 mTLS
    /// peer MUST present a valid SPIFFE `/tenant/<uuid>` SAN matching `spiffe_trust_domain` and
    /// `spiffe_allowed_tenants`, AND UI-managed client CA overlays are excluded from trust.
    pub require_spiffe_tenant_san: bool,
    /// Optional allowlist of tenant UUIDs permitted via SPIFFE SAN (`NANO_VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS`
    /// or fallback `NANO_ENCLAVE_ID`). Mandatory and non-empty when `require_spiffe_tenant_san == true`.
    pub spiffe_allowed_tenants: Option<std::collections::HashSet<uuid::Uuid>>,
    /// Shard ID stamped into minted RFC 9562 UUIDv8 IDs.
    pub shard_id: u16,
    /// Maximum concurrent mTLS connections (default `512`).
    pub max_connections: usize,
    /// TLS handshake timeout per TCP connection (default `10s`).
    pub handshake_timeout: Duration,
    /// Maximum gRPC wire frame payload length in bytes (default `64 MiB`).
    pub max_frame_bytes: usize,
    /// Maximum decompressed gzip payload length in bytes (default `64 MiB` zip-bomb guard).
    pub max_decompressed_bytes: usize,
    /// Polling cadence for hot-reloading rotated TLS cert/key/CA files (default `5s`).
    pub tls_reload_interval: Duration,
    /// Maximum persistent HTTP/2 connection lifetime before `GOAWAY` drain (default `3600s`; `NAN-5515`).
    pub max_connection_age: Duration,
    /// Maximum time allowed to stream a single gRPC RPC body before `DEADLINE_EXCEEDED` (default `30s`).
    pub body_read_timeout: Duration,
    /// Shared ingestion pause gate (respects `POST /internal/ingest/pause` AND startup hydration
    /// admission barrier `IngestPauseGate::is_startup_hydrated`; P1-27).
    pub pause_gate: Arc<IngestPauseGate>,
    /// Optional explicit startup control-plane hydration flag (mirrors HTTP & syslog admission
    /// gate; `None` = standalone/hydrated). When `Some(flag)` and `false`, `PushEvents` fails
    /// closed with retryable `GrpcStatusCode::Unavailable` until hydration completes (`P1-27`).
    pub startup_hydrated: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Optional shared disk-pressure emergency watermark monitor.
    pub disk_pressure: Option<Arc<DiskPressureStatus>>,
    /// Optional shared concurrency & inflight-byte limiter (shares `DEFAULT_MAX_INFLIGHT_BYTES` with HTTP).
    pub inflight_limiter: Option<Arc<IngestInflightLimiter>>,
    /// R3-a2-8: the HTTP ingest per-tenant quota, shared so a tenant cannot exceed it through
    /// the native listener. `None` = no quota on this listener.
    pub tenant_quota: Option<Arc<TenantQuotaLimiter>>,
    /// Optional native OpenTelemetry store receiving converted Vector v2 `Metric` points (Push P1-5).
    pub otel_store: Option<Arc<OtelStore>>,
    /// Optional Day-1 ingest enricher.
    pub enricher: Option<Arc<IngestEnricher>>,
    /// Enrichment tenant grant.
    pub enrichment_grant: EnrichmentGrant,
    /// Optional Tier-0 real-time detection engine.
    pub tier0_engine: Option<Arc<Tier0DetectionEngine>>,
    /// Optional Tier-0 signal ring buffer.
    pub tier0_ring: Option<Arc<Tier0SignalRingBuffer>>,
    /// Optional Tier-0 per-`(tenant, rule)` flood circuit breaker.
    pub tier0_breaker: Option<Arc<Tier0RuleFloodBreaker>>,
    /// Optional infallible downstream sink (e.g. unit test collector).
    pub sink: Option<IngestSink>,
    /// Optional fallible durable downstream sink (`LiveIngestPipeline::start_fallible` WAL `fsync`).
    pub fallible_sink: Option<FallibleIngestSink>,
    /// Optional shared metrics instance exposed on HTTP `/metrics` & `/stats`.
    pub metrics: Option<Arc<VectorV2Metrics>>,
}

impl VectorV2Config {
    /// Construct a fail-closed default config bound to `addr` using standard `/etc/nano/vector-native/*` paths.
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            crt_file: PathBuf::from(DEFAULT_VECTOR_NATIVE_CRT_FILE),
            key_file: PathBuf::from(DEFAULT_VECTOR_NATIVE_KEY_FILE),
            ca_file: PathBuf::from(DEFAULT_VECTOR_NATIVE_CA_FILE),
            ui_ca_overlay_file: None,
            trust_source_type: false,
            tenant_id: resolve_vector_native_tenant_id(),
            spiffe_trust_domain: std::env::var(VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            require_spiffe_tenant_san: std::env::var(VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN_ENV)
                .ok()
                .is_some_and(|v| {
                    let t = v.trim();
                    t.eq_ignore_ascii_case("true") || t == "1"
                }),
            spiffe_allowed_tenants: resolve_spiffe_allowed_tenants_from_lookup(|k| {
                std::env::var(k).ok()
            }),
            shard_id: crate::types::resolve_ingest_shard_id(),
            max_connections: configured_max_vector_native_conns(),
            handshake_timeout: DEFAULT_VECTOR_NATIVE_HANDSHAKE_TIMEOUT,
            max_frame_bytes: MAX_VECTOR_V2_FRAME_BYTES,
            max_decompressed_bytes: MAX_VECTOR_V2_DECOMPRESSED_BYTES,
            tls_reload_interval: DEFAULT_VECTOR_NATIVE_TLS_RELOAD_INTERVAL,
            max_connection_age: DEFAULT_VECTOR_NATIVE_MAX_CONN_AGE,
            body_read_timeout: DEFAULT_VECTOR_NATIVE_BODY_TIMEOUT,
            pause_gate: Arc::new(IngestPauseGate::new()),
            startup_hydrated: None,
            disk_pressure: None,
            inflight_limiter: None,
            tenant_quota: None,
            otel_store: None,
            enricher: None,
            enrichment_grant: EnrichmentGrant::disabled(),
            tier0_engine: None,
            tier0_ring: None,
            tier0_breaker: None,
            sink: None,
            fallible_sink: None,
            metrics: None,
        }
    }
}

// ============================================================================
// Mandatory mTLS Builder & Hot-Reload Material Tracking (`NAN-5515`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    sha256: [u8; 32],
}

/// Explicit per-file observation state so `NotFound` (`Missing`) and non-`NotFound` I/O errors
/// (`PermissionDenied`, `IsADirectory`, etc.) never collapse into the same value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStampState {
    Present(FileStamp),
    Missing,
    IoError(std::io::ErrorKind),
}

fn read_file_stamp(path: &Path) -> FileStampState {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return FileStampState::Missing;
        }
        Err(err) => return FileStampState::IoError(err.kind()),
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return FileStampState::Missing;
        }
        Err(err) => return FileStampState::IoError(err.kind()),
    };
    FileStampState::Present(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        sha256: crate::storage::sha256(&bytes),
    })
}

fn read_tls_stamps(crt: &Path, key: &Path, ca: &Path) -> [FileStampState; 4] {
    let server_ca = sibling_server_ca_path(crt);
    [
        read_file_stamp(crt),
        read_file_stamp(key),
        read_file_stamp(ca),
        server_ca
            .as_deref()
            .map(read_file_stamp)
            .unwrap_or(FileStampState::Missing),
    ]
}

fn sibling_server_ca_path(crt_file: &Path) -> Option<PathBuf> {
    crt_file.parent().map(|dir| dir.join("server-ca.crt"))
}

static UI_CA_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically persist the UI-managed client CA overlay bundle to `path` (`0600` tmp + fsync + rename).
fn write_ui_ca_overlay_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI client CA overlay path has no parent directory",
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let seq = UI_CA_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(VECTOR_NATIVE_UI_CLIENT_CA_FILE);
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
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

/// Skip ASCII whitespace and `#`-prefixed comment lines between PEM blocks.
fn skip_pem_ws_and_comments(mut input: &[u8]) -> &[u8] {
    loop {
        while let Some((&b, rest)) = input.split_first() {
            if b.is_ascii_whitespace() {
                input = rest;
            } else {
                break;
            }
        }
        if input.starts_with(b"#") {
            match input.iter().position(|&b| b == b'\n') {
                Some(idx) => input = &input[idx + 1..],
                None => return &[],
            }
        } else {
            return input;
        }
    }
}

/// Strictly validate and parse a PEM bundle of X.509 client CA certificates.
///
/// Empty / whitespace-only input returns `Ok(Vec::new())`. Non-empty input MUST consist strictly
/// of valid `-----BEGIN CERTIFICATE-----` blocks (rejecting malformed PEM, trailing garbage,
/// private keys, or non-X.509 DER payloads).
pub fn parse_strict_ca_bundle_pem(
    pem_str: &str,
) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    if pem_str.len() > MAX_UI_CLIENT_CA_BUNDLE_BYTES {
        return Err(format!(
            "client_ca_bundle_pem exceeds maximum size of {MAX_UI_CLIENT_CA_BUNDLE_BYTES} bytes"
        ));
    }
    if pem_str.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err(
            "client_ca_bundle_pem must contain public certificates only, never private keys"
                .to_string(),
        );
    }
    if pem_str.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut rest = skip_pem_ws_and_comments(pem_str.as_bytes());
    if rest.is_empty() {
        return Err("client_ca_bundle_pem contains no PEM certificates".to_string());
    }

    let mut certs = Vec::new();
    let mut probe_store = RootCertStore::empty();
    while !rest.is_empty() {
        if !rest.starts_with(b"-----BEGIN ") {
            return Err(
                "client_ca_bundle_pem contains unexpected non-PEM content outside certificate blocks"
                    .to_string(),
            );
        }
        let (remainder, pem) = x509_parser::pem::parse_x509_pem(rest)
            .map_err(|e| format!("malformed PEM block in client_ca_bundle_pem: {e}"))?;
        if pem.label != "CERTIFICATE" {
            return Err(format!(
                "unsupported PEM block type '{}' in client_ca_bundle_pem (expected CERTIFICATE)",
                pem.label
            ));
        }
        let (der_rem, _x509) = x509_parser::parse_x509_certificate(&pem.contents)
            .map_err(|e| format!("invalid X.509 certificate in client_ca_bundle_pem: {e}"))?;
        if !der_rem.is_empty() {
            return Err(
                "invalid X.509 certificate in client_ca_bundle_pem: trailing DER bytes".to_string(),
            );
        }
        let der = CertificateDer::from(pem.contents);
        probe_store.add(der.clone()).map_err(|e| {
            format!("client CA certificate rejected by rustls RootCertStore: {e}")
        })?;
        certs.push(der);
        if certs.len() > MAX_UI_CLIENT_CA_CERTS {
            return Err(format!(
                "client_ca_bundle_pem exceeds maximum of {MAX_UI_CLIENT_CA_CERTS} certificates"
            ));
        }
        rest = skip_pem_ws_and_comments(remainder);
    }

    if certs.is_empty() {
        return Err("client_ca_bundle_pem contains 0 valid certificates".to_string());
    }
    Ok(certs)
}

/// Generate a self-signed locked CA anchor whose private key is discarded immediately.
///
/// Mirrors `scripts/lib/vector-native-pki.sh`'s `locked-anchor.crt`: guarantees
/// `WebPkiClientVerifier` never has an empty `RootCertStore` (even when all UI-managed
/// client CAs are revoked and no mounted anchor exists) while ensuring no client certificate
/// can ever chain to it.
fn generate_ephemeral_locked_anchor() -> Result<CertificateDer<'static>> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generate ephemeral keypair for Vector v2 locked anchor")?;
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::OrganizationName, "nano");
    dn.push(
        rcgen::DnType::CommonName,
        "nano vector-native locked anchor (no key exists)",
    );
    params.distinguished_name = dn;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params
        .self_signed(&key)
        .context("self-sign Vector v2 locked anchor")?;
    drop(key);
    Ok(cert.der().clone())
}

#[derive(Debug, Clone)]
struct ServerCertMetadata {
    server_cert_pem: String,
    server_ca_pem: Option<String>,
    server_not_after: Option<String>,
}

/// Extract the CA certificate PEM senders should place in `tls.ca_file`:
/// 1. Sibling `server-ca.crt` next to `server.crt` (canonical deployment layout).
/// 2. Any embedded CA certificate(s) (`is_ca() == true`) in a fullchain `server.crt` (skipping the leaf).
/// 3. `server.crt` itself ONLY when it is self-signed (`subject == issuer`).
/// 4. `None` when `server.crt` is a bare CA-signed leaf without its issuer cert (avoids handing
///    senders a leaf cert that OpenSSL rejects as a trust anchor).
fn load_server_cert_metadata(crt_file: &Path) -> Result<ServerCertMetadata> {
    let crt_raw = std::fs::read_to_string(crt_file)
        .with_context(|| format!("read Vector v2 server certificate {}", crt_file.display()))?;

    let mut server_not_after = None;
    let mut parsed_blocks: Vec<(bool, bool, Vec<u8>)> = Vec::new();
    let mut rest = skip_pem_ws_and_comments(crt_raw.as_bytes());
    while rest.starts_with(b"-----BEGIN ") {
        let Ok((rem, pem)) = x509_parser::pem::parse_x509_pem(rest) else {
            break;
        };
        if pem.label == "CERTIFICATE" {
            if let Ok((_, x509)) = x509_parser::parse_x509_certificate(&pem.contents) {
                if server_not_after.is_none() {
                    let ts = x509.validity().not_after.timestamp();
                    server_not_after = chrono::DateTime::from_timestamp(ts, 0)
                        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                }
                let is_self_signed =
                    x509.subject() == x509.issuer() && x509.verify_signature(None).is_ok();
                parsed_blocks.push((x509.is_ca(), is_self_signed, pem.contents));
            }
        }
        rest = skip_pem_ws_and_comments(rem);
    }

    let sibling_ca = sibling_server_ca_path(crt_file)
        .and_then(|ca_path| std::fs::read_to_string(&ca_path).ok())
        .filter(|pem| {
            !pem.trim().is_empty()
                && parse_strict_ca_bundle_pem(pem)
                    .map(|certs| !certs.is_empty())
                    .unwrap_or(false)
        });

    let server_ca_pem = if let Some(ca) = sibling_ca {
        Some(ca)
    } else if parsed_blocks.len() > 1 {
        let ca_pems: Vec<String> = parsed_blocks
            .iter()
            .skip(1)
            .filter(|(is_ca, _, _)| *is_ca)
            .map(|(_, _, der)| der_to_cert_pem(der))
            .collect();
        if ca_pems.is_empty() {
            None
        } else {
            Some(ca_pems.join(""))
        }
    } else if parsed_blocks
        .first()
        .is_some_and(|(_, is_self_signed, _)| *is_self_signed)
    {
        Some(crt_raw.clone())
    } else {
        None
    };

    Ok(ServerCertMetadata {
        server_cert_pem: crt_raw,
        server_ca_pem,
        server_not_after,
    })
}

fn der_to_cert_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(B64[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(B64[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            b64.push(B64[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(B64[(triple & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

const UI_CA_GENERATION_PREFIX: &str = "# nano-generation: ";

fn parse_persisted_overlay_file(raw: &str) -> (u64, String) {
    let mut generation = 0u64;
    let mut body_lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(UI_CA_GENERATION_PREFIX) {
            if let Ok(parsed) = rest.trim().parse::<u64>() {
                generation = generation.max(parsed);
            }
            continue;
        }
        body_lines.push(line);
    }
    let body = body_lines.join("\n");
    let normalized = if body.trim().is_empty() {
        String::new()
    } else {
        format!("{}\n", body.trim())
    };
    (generation, normalized)
}

fn format_persisted_overlay_file(generation: u64, normalized_pem: &str) -> String {
    if generation == 0 {
        normalized_pem.to_string()
    } else if normalized_pem.is_empty() {
        format!("{UI_CA_GENERATION_PREFIX}{generation}\n")
    } else {
        format!("{UI_CA_GENERATION_PREFIX}{generation}\n{normalized_pem}")
    }
}

struct BuiltMtlsAcceptor {
    acceptor: TlsAcceptor,
    mounted_ca_count: usize,
    ui_ca_count: usize,
}

fn build_mtls_acceptor_with_overlay(
    crt_file: &Path,
    key_file: &Path,
    ca_file: &Path,
    ui_overlay_pem: &str,
    locked_anchor: Option<&CertificateDer<'static>>,
) -> Result<BuiltMtlsAcceptor> {
    let crt_bytes = std::fs::read(crt_file)
        .with_context(|| format!("read Vector v2 server certificate {}", crt_file.display()))?;
    if crt_bytes.is_empty() {
        bail!(
            "Vector v2 server certificate {} is empty (mTLS fail-closed)",
            crt_file.display()
        );
    }

    let key_bytes = std::fs::read(key_file)
        .with_context(|| format!("read Vector v2 server private key {}", key_file.display()))?;
    if key_bytes.is_empty() {
        bail!(
            "Vector v2 server private key {} is empty (mTLS fail-closed)",
            key_file.display()
        );
    }

    let ui_certs = parse_strict_ca_bundle_pem(ui_overlay_pem)
        .map_err(|msg| anyhow::anyhow!("invalid UI client CA overlay: {msg}"))?;

    let mut mounted_certs: Vec<CertificateDer<'static>> = Vec::new();
    match std::fs::read(ca_file) {
        Ok(ca_bytes) => {
            if ca_bytes.is_empty() {
                if ui_certs.is_empty() && locked_anchor.is_none() {
                    bail!(
                        "Vector v2 client CA bundle {} is empty (mTLS fail-closed)",
                        ca_file.display()
                    );
                }
            } else {
                for parsed in CertificateDer::pem_slice_iter(&ca_bytes) {
                    let cert = parsed.with_context(|| {
                        format!(
                            "parse PEM CA anchor block in {}",
                            ca_file.display()
                        )
                    })?;
                    mounted_certs.push(cert);
                }
                if mounted_certs.is_empty() {
                    bail!(
                        "Vector v2 client CA bundle {} contains 0 valid anchor certificates (mTLS fail-closed)",
                        ca_file.display()
                    );
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if ui_certs.is_empty() && locked_anchor.is_none() {
                return Err(err).with_context(|| {
                    format!("read Vector v2 client CA bundle {}", ca_file.display())
                });
            }
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!("read Vector v2 client CA bundle {}", ca_file.display())
            });
        }
    }

    let mut server_certs: Vec<CertificateDer<'static>> = Vec::new();
    for parsed in CertificateDer::pem_slice_iter(&crt_bytes) {
        let cert = parsed.with_context(|| {
            format!(
                "parse PEM certificate block in {}",
                crt_file.display()
            )
        })?;
        server_certs.push(cert);
    }
    if server_certs.is_empty() {
        bail!(
            "Vector v2 server certificate {} contains 0 valid PEM certificates",
            crt_file.display()
        );
    }

    let server_key = PrivateKeyDer::from_pem_slice(&key_bytes).with_context(|| {
        format!(
            "parse PEM private key in {} (expected PKCS#8, RSA, or SEC1 EC key)",
            key_file.display()
        )
    })?;

    let mut client_roots = RootCertStore::empty();
    let mounted_ca_count = mounted_certs.len();
    for cert in mounted_certs {
        client_roots.add(cert).with_context(|| {
            format!(
                "add client CA anchor certificate from {} into RootCertStore",
                ca_file.display()
            )
        })?;
    }
    let ui_ca_count = ui_certs.len();
    for cert in ui_certs {
        client_roots
            .add(cert)
            .context("add UI client CA anchor certificate into RootCertStore")?;
    }

    if client_roots.is_empty() {
        if let Some(anchor) = locked_anchor {
            client_roots
                .add(anchor.clone())
                .context("add locked fallback anchor into RootCertStore")?;
        } else {
            bail!(
                "Vector v2 client CA bundle {} contains 0 valid anchor certificates (mTLS fail-closed)",
                ca_file.display()
            );
        }
    }

    let provider = crate::internal_tls::crypto_provider();
    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::clone(&provider),
    )
    .build()
    .context("build mandatory WebPkiClientVerifier for Vector v2 mTLS")?;

    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configure safe TLS protocol versions for Vector v2 mTLS")?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .context("configure Vector v2 mTLS server certificate and private key")?;
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];

    Ok(BuiltMtlsAcceptor {
        acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        mounted_ca_count,
        ui_ca_count,
    })
}

/// Load `server.crt`, `server.key`, and `client-ca.crt` and construct a fail-closed
/// mandatory-mTLS `tokio_rustls::TlsAcceptor` with ALPN `h2` (`NAN-5515`).
///
/// Refuses to construct an acceptor if ANY file is missing, unreadable, empty, corrupt,
/// or yields zero valid certificates. There is NO plaintext or client-auth-bypass mode.
pub fn build_mtls_acceptor(
    crt_file: &Path,
    key_file: &Path,
    ca_file: &Path,
) -> Result<TlsAcceptor> {
    build_mtls_acceptor_with_overlay(crt_file, key_file, ca_file, "", None)
        .map(|built| built.acceptor)
}

/// Status snapshot returned by `GET /internal/vector-native/status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorNativeStatusSnapshot {
    pub enabled: bool,
    pub listen_addr: Option<String>,
    pub server_cert_pem: Option<String>,
    pub server_ca_pem: Option<String>,
    pub server_not_after: Option<String>,
    pub client_ca_count: usize,
    pub ui_client_ca_count: usize,
    #[serde(default)]
    pub ui_ca_generation: u64,
}

impl VectorNativeStatusSnapshot {
    /// Status payload when the Vector native mTLS listener is not enabled on this node.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            listen_addr: None,
            server_cert_pem: None,
            server_ca_pem: None,
            server_not_after: None,
            client_ca_count: 0,
            ui_client_ca_count: 0,
            ui_ca_generation: 0,
        }
    }
}

/// Result returned by `POST /internal/vector-native/client-ca`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorNativeClientCaUpdateResult {
    pub ok: bool,
    pub client_ca_count: usize,
    pub ui_client_ca_count: usize,
    pub persisted: bool,
    #[serde(default)]
    pub changed: bool,
    #[serde(default)]
    pub stale_ignored: bool,
    #[serde(default)]
    pub applied_generation: u64,
}

/// Errors produced by [`VectorNativeLiveHandle::update_ui_client_ca_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VectorNativeCaUpdateError {
    InvalidBundle(String),
    Internal(String),
}

impl std::fmt::Display for VectorNativeCaUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBundle(msg) | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for VectorNativeCaUpdateError {}

struct VectorNativeLiveInner {
    ui_ca_bundle_pem: String,
    ui_ca_certs_der: Vec<Vec<u8>>,
    last_applied_generation: u64,
    mounted_ca_count: usize,
    ui_ca_count: usize,
}

/// Shared hot-swappable mTLS control handle between the running Vector v2 listener (`:6000`)
/// and the internal HTTP control plane (`GET /internal/vector-native/status`,
/// `POST /internal/vector-native/client-ca`).
pub struct VectorNativeLiveHandle {
    listen_addr: SocketAddr,
    crt_file: PathBuf,
    key_file: PathBuf,
    ca_file: PathBuf,
    ui_ca_overlay_file: Option<PathBuf>,
    /// When `true`, UI-managed client CA overlays are disabled so only bootstrap/system CAs can
    /// authenticate SPIFFE tenant identities.
    require_spiffe_tenant_san: bool,
    acceptor: Arc<ArcSwap<TlsAcceptor>>,
    tls_epoch: watch::Sender<u64>,
    locked_anchor: OnceLock<CertificateDer<'static>>,
    status_snapshot: ArcSwap<VectorNativeStatusSnapshot>,
    /// Monotonic counter incremented on every applied UI CA overlay change (including
    /// generation-less `update_ui_client_ca_bundle` calls) so TLS reload suppression breaks
    /// immediately whenever the overlay changes.
    overlay_mutation_seq: AtomicU64,
    state: StdMutex<VectorNativeLiveInner>,
}

impl VectorNativeLiveHandle {
    /// Lock-free read of current listener status, server certificate/CA PEMs, and active client CA
    /// counts (never blocks an async worker thread while an update holds the write lock).
    pub fn status(&self) -> VectorNativeStatusSnapshot {
        (**self.status_snapshot.load()).clone()
    }

    fn publish_status(
        &self,
        server_meta: &ServerCertMetadata,
        mounted_ca_count: usize,
        ui_ca_count: usize,
        ui_ca_generation: u64,
    ) {
        self.status_snapshot.store(Arc::new(VectorNativeStatusSnapshot {
            enabled: true,
            listen_addr: Some(self.listen_addr.to_string()),
            server_cert_pem: Some(server_meta.server_cert_pem.clone()),
            server_ca_pem: server_meta.server_ca_pem.clone(),
            server_not_after: server_meta.server_not_after.clone(),
            client_ca_count: mounted_ca_count.saturating_add(ui_ca_count),
            ui_client_ca_count: ui_ca_count,
            ui_ca_generation,
        }));
    }

    fn get_or_init_locked_anchor(&self) -> Result<&CertificateDer<'static>> {
        if let Some(cert) = self.locked_anchor.get() {
            return Ok(cert);
        }
        let generated = generate_ephemeral_locked_anchor()?;
        let _ = self.locked_anchor.set(generated);
        self.locked_anchor
            .get()
            .ok_or_else(|| anyhow::anyhow!("locked anchor OnceLock unexpectedly empty"))
    }

    /// Convenience wrapper calling [`Self::update_ui_client_ca_bundle_with_generation`] without a
    /// monotonic generation fence.
    pub fn update_ui_client_ca_bundle(
        &self,
        client_ca_bundle_pem: &str,
    ) -> std::result::Result<VectorNativeClientCaUpdateResult, VectorNativeCaUpdateError> {
        self.update_ui_client_ca_bundle_with_generation(client_ca_bundle_pem, None)
    }

    /// Validate `client_ca_bundle_pem`, atomically persist to `<control_state>/vector_native_ui_client_ca.crt`
    /// (`0600`), rebuild `TlsAcceptor` merging mounted `client-ca.crt` + UI overlay, and atomically swap
    /// `ArcSwap<TlsAcceptor>`.
    ///
    /// Concurrency & connection-stability guarantees:
    /// - Rejects stale out-of-order pushes (`generation < last_applied_generation`, or a conflicting
    ///   bundle carrying an already-applied non-zero `generation`) as a no-op so concurrent API
    ///   replicas can never temporarily un-revoke a sender.
    /// - Returns early WITHOUT writing disk, swapping `ArcSwap`, or bumping `tls_epoch` when the
    ///   validated certificate bundle is unchanged (so periodic sync ticks never disconnect live
    ///   Vector senders!).
    /// - Bumps `tls_epoch` (draining persistent HTTP/2 connections via `GOAWAY`) ONLY when at least
    ///   one previously trusted UI client CA certificate was removed (revocation), avoiding
    ///   unnecessary disconnects on pure additions.
    pub fn update_ui_client_ca_bundle_with_generation(
        &self,
        client_ca_bundle_pem: &str,
        generation: Option<u64>,
    ) -> std::result::Result<VectorNativeClientCaUpdateResult, VectorNativeCaUpdateError> {
        if self.require_spiffe_tenant_san {
            return Err(VectorNativeCaUpdateError::InvalidBundle(
                "UI client CA overlays are disabled when NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN=true"
                    .to_string(),
            ));
        }
        // Fast-fail validation before acquiring lock or touching disk.
        let validated_certs = parse_strict_ca_bundle_pem(client_ca_bundle_pem)
            .map_err(VectorNativeCaUpdateError::InvalidBundle)?;
        let new_certs_der: Vec<Vec<u8>> = validated_certs
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        let normalized = if client_ca_bundle_pem.trim().is_empty() {
            String::new()
        } else {
            format!("{}\n", client_ca_bundle_pem.trim())
        };

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        let any_removed = guard
            .ui_ca_certs_der
            .iter()
            .any(|old| !new_certs_der.contains(old));
        let any_added = new_certs_der
            .iter()
            .any(|new| !guard.ui_ca_certs_der.contains(new));
        let bundle_unchanged =
            !any_removed && !any_added && new_certs_der.len() == guard.ui_ca_certs_der.len();

        // Stale out-of-order push protection across multi-replica API instances:
        // - Lower generation is always stale.
        // - With PostgreSQL's serialized `vector_native_ca_generation` counter, each non-zero
        //   generation maps 1-to-1 to a single CA set, so a conflicting bundle at the same
        //   non-zero generation is also defensively ignored.
        if let Some(gen_val) = generation {
            if gen_val < guard.last_applied_generation
                || (gen_val == guard.last_applied_generation
                    && gen_val > 0
                    && !bundle_unchanged)
            {
                return Ok(VectorNativeClientCaUpdateResult {
                    ok: true,
                    client_ca_count: guard.mounted_ca_count.saturating_add(guard.ui_ca_count),
                    ui_client_ca_count: guard.ui_ca_count,
                    persisted: false,
                    changed: false,
                    stale_ignored: true,
                    applied_generation: guard.last_applied_generation,
                });
            }
        }

        // No-op fast path: identical certificate set -> skip disk fsync, acceptor swap, and GOAWAY!
        if bundle_unchanged {
            if let Some(gen_val) = generation {
                if gen_val > guard.last_applied_generation {
                    guard.last_applied_generation = gen_val;
                    let mut snap = (**self.status_snapshot.load()).clone();
                    snap.ui_ca_generation = gen_val;
                    self.status_snapshot.store(Arc::new(snap));
                    self.overlay_mutation_seq.fetch_add(1, Ordering::Release);
                }
            }
            return Ok(VectorNativeClientCaUpdateResult {
                ok: true,
                client_ca_count: guard.mounted_ca_count.saturating_add(guard.ui_ca_count),
                ui_client_ca_count: guard.ui_ca_count,
                persisted: false,
                changed: false,
                stale_ignored: false,
                applied_generation: guard.last_applied_generation,
            });
        }

        let anchor = self
            .get_or_init_locked_anchor()
            .map_err(|e| VectorNativeCaUpdateError::Internal(format!("{e:#}")))?;

        let built = build_mtls_acceptor_with_overlay(
            &self.crt_file,
            &self.key_file,
            &self.ca_file,
            &normalized,
            Some(anchor),
        )
        .map_err(|e| VectorNativeCaUpdateError::Internal(format!("{e:#}")))?;

        let server_meta = load_server_cert_metadata(&self.crt_file)
            .map_err(|e| VectorNativeCaUpdateError::Internal(format!("{e:#}")))?;

        let next_generation = generation
            .map(|g| g.max(guard.last_applied_generation))
            .unwrap_or(guard.last_applied_generation);

        let persisted = if let Some(ref overlay_path) = self.ui_ca_overlay_file {
            let file_contents = format_persisted_overlay_file(next_generation, &normalized);
            write_ui_ca_overlay_atomic(overlay_path, file_contents.as_bytes()).map_err(|e| {
                VectorNativeCaUpdateError::Internal(format!(
                    "persist UI client CA overlay {}: {e}",
                    overlay_path.display()
                ))
            })?;
            true
        } else {
            false
        };

        self.acceptor.store(Arc::new(built.acceptor));
        if any_removed {
            // Drain active persistent HTTP/2 connections via GOAWAY ONLY when a client CA was
            // removed (revocation), so newly revoked senders cannot keep pushing forever while
            // pure additions and steady-state syncs cause zero churn.
            self.tls_epoch.send_modify(|e| *e = e.saturating_add(1));
        }

        guard.ui_ca_bundle_pem = normalized;
        guard.ui_ca_certs_der = new_certs_der;
        guard.last_applied_generation = next_generation;
        guard.mounted_ca_count = built.mounted_ca_count;
        guard.ui_ca_count = built.ui_ca_count;
        self.publish_status(
            &server_meta,
            built.mounted_ca_count,
            built.ui_ca_count,
            next_generation,
        );
        self.overlay_mutation_seq.fetch_add(1, Ordering::Release);

        Ok(VectorNativeClientCaUpdateResult {
            ok: true,
            client_ca_count: built.mounted_ca_count.saturating_add(built.ui_ca_count),
            ui_client_ca_count: built.ui_ca_count,
            persisted,
            changed: true,
            stale_ignored: false,
            applied_generation: next_generation,
        })
    }

    /// Re-read mounted `server.crt`, `server.key`, `client-ca.crt` (and sibling `server-ca.crt`)
    /// from disk while preserving the active UI client CA overlay bundle, atomically swap the live
    /// `TlsAcceptor`, and optionally bump `tls_epoch`.
    pub fn reload_from_disk(&self, bump_epoch: bool) -> Result<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let overlay_active = self.ui_ca_overlay_file.as_ref().is_some_and(|p| p.exists())
            || !guard.ui_ca_bundle_pem.is_empty();
        let anchor = if overlay_active {
            Some(self.get_or_init_locked_anchor()?)
        } else {
            None
        };
        let built = build_mtls_acceptor_with_overlay(
            &self.crt_file,
            &self.key_file,
            &self.ca_file,
            &guard.ui_ca_bundle_pem,
            anchor,
        )?;
        let server_meta = load_server_cert_metadata(&self.crt_file)?;
        self.acceptor.store(Arc::new(built.acceptor));
        if bump_epoch {
            self.tls_epoch.send_modify(|e| *e = e.saturating_add(1));
        }
        guard.mounted_ca_count = built.mounted_ca_count;
        guard.ui_ca_count = built.ui_ca_count;
        self.publish_status(
            &server_meta,
            built.mounted_ca_count,
            built.ui_ca_count,
            guard.last_applied_generation,
        );
        Ok(())
    }
}

// ============================================================================
// gRPC Framing, Gzip Zip-Bomb Protection & HTTP/2 Trailer Body
// ============================================================================

/// Standard gRPC status codes used by the Vector v2 listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GrpcStatusCode {
    Ok = 0,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    ResourceExhausted = 8,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
}

impl GrpcStatusCode {
    fn as_header_value(self) -> HeaderValue {
        match self {
            Self::Ok => HeaderValue::from_static("0"),
            Self::InvalidArgument => HeaderValue::from_static("3"),
            Self::DeadlineExceeded => HeaderValue::from_static("4"),
            Self::ResourceExhausted => HeaderValue::from_static("8"),
            Self::Unimplemented => HeaderValue::from_static("12"),
            Self::Internal => HeaderValue::from_static("13"),
            Self::Unavailable => HeaderValue::from_static("14"),
        }
    }
}

/// Custom HTTP/2 body that emits optional gRPC frame data followed by mandatory HTTP/2 trailers
/// (`grpc-status` and optional percent-encoded `grpc-message`), matching Tonic / Vector clients.
pub struct GrpcBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl GrpcBody {
    fn ok(framed_payload: Bytes) -> Self {
        let mut trailers = HeaderMap::new();
        trailers.insert(GRPC_STATUS_HEADER, GrpcStatusCode::Ok.as_header_value());
        Self {
            data: Some(framed_payload),
            trailers: Some(trailers),
        }
    }

    fn error(code: GrpcStatusCode, message: &str) -> Self {
        let mut trailers = HeaderMap::new();
        trailers.insert(GRPC_STATUS_HEADER, code.as_header_value());
        if !message.is_empty() {
            let encoded = percent_encode_grpc_message(message);
            if let Ok(val) = HeaderValue::from_str(&encoded) {
                trailers.insert(GRPC_MESSAGE_HEADER, val);
            }
        }
        Self {
            data: None,
            trailers: Some(trailers),
        }
    }
}

impl Body for GrpcBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }
}

fn percent_encode_grpc_message(msg: &str) -> String {
    const MAX_MSG_BYTES: usize = 512;
    let slice = if msg.len() > MAX_MSG_BYTES {
        let mut cut = MAX_MSG_BYTES;
        while cut > 0 && !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        &msg[..cut]
    } else {
        msg
    };
    let mut out = String::with_capacity(slice.len());
    for b in slice.bytes() {
        if (0x20..=0x7E).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn grpc_response(body: GrpcBody) -> Response<GrpcBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(GRPC_CONTENT_TYPE),
    );
    resp.headers_mut().insert(
        GRPC_ACCEPT_ENCODING_HEADER,
        HeaderValue::from_static("gzip, zstd, identity"),
    );
    resp
}

/// Encode a protobuf message into a 5-byte uncompressed gRPC wire frame `[0][len: u32 BE][bytes]`.
pub fn encode_grpc_frame<M: ProstMessage>(msg: &M) -> Bytes {
    let encoded_len = msg.encoded_len();
    let mut buf = Vec::with_capacity(5 + encoded_len);
    buf.push(0u8);
    buf.extend_from_slice(&(encoded_len as u32).to_be_bytes());
    let _ = msg.encode(&mut buf);
    Bytes::from(buf)
}

#[derive(Debug)]
enum FrameDecodeError {
    InvalidArgument(String),
    ResourceExhausted(String),
    Unimplemented(String),
}

/// Decode a single 5-byte gRPC length-prefixed frame with strict frame-size ceiling, multi-member
/// `gzip` (`MultiGzDecoder`) and window-capped `zstd` (`window_log_max(23)`) zip-bomb protection,
/// and incremental `InflightGuard` byte budget charging (Push P0-2 / P1-5).
fn decode_grpc_frame(
    wire: &[u8],
    grpc_encoding: Option<&str>,
    max_frame_bytes: usize,
    max_decompressed_bytes: usize,
    guard: Option<&InflightGuard>,
) -> std::result::Result<Vec<u8>, FrameDecodeError> {
    if wire.len() < 5 {
        return Err(FrameDecodeError::InvalidArgument(format!(
            "truncated gRPC frame header ({} bytes; expected >= 5)",
            wire.len()
        )));
    }
    let compressed_flag = wire[0];
    if compressed_flag > 1 {
        return Err(FrameDecodeError::InvalidArgument(format!(
            "invalid gRPC compression flag {compressed_flag} (expected 0 or 1)"
        )));
    }
    let declared_len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
    if declared_len > max_frame_bytes {
        return Err(FrameDecodeError::InvalidArgument(format!(
            "gRPC frame length {declared_len} exceeds limit {max_frame_bytes}"
        )));
    }
    let expected_total = 5usize.saturating_add(declared_len);
    if wire.len() != expected_total {
        return Err(FrameDecodeError::InvalidArgument(format!(
            "gRPC frame length mismatch: header declares {declared_len} payload bytes, got {}",
            wire.len().saturating_sub(5)
        )));
    }

    let payload = &wire[5..expected_total];
    let encoding_lc = grpc_encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if compressed_flag == 0 {
        if let Some(ref enc) = encoding_lc {
            if enc != "identity" && enc != "gzip" && enc != "zstd" {
                return Err(FrameDecodeError::Unimplemented(format!(
                    "unsupported grpc-encoding: {enc}"
                )));
            }
        }
        return Ok(payload.to_vec());
    }

    // compressed_flag == 1
    let http_enc = match encoding_lc.as_deref() {
        Some("gzip") => HttpContentEncoding::Gzip,
        Some("zstd") => HttpContentEncoding::Zstd,
        Some("identity") | None => {
            return Err(FrameDecodeError::InvalidArgument(
                "gRPC compressed frame flag is 1 without grpc-encoding: gzip or zstd".to_string(),
            ));
        }
        Some(other) => {
            return Err(FrameDecodeError::Unimplemented(format!(
                "unsupported grpc-encoding: {other}"
            )));
        }
    };

    decompress_bounded_with_guard(http_enc, payload, max_decompressed_bytes, guard).map_err(|err| {
        match err {
            DecompressError::InvalidGzip(e) => {
                FrameDecodeError::InvalidArgument(format!("corrupt gzip gRPC payload: {e}"))
            }
            DecompressError::InvalidZstd(e) => {
                FrameDecodeError::InvalidArgument(format!("corrupt zstd gRPC payload: {e}"))
            }
            DecompressError::LimitExceeded(lim) => FrameDecodeError::InvalidArgument(format!(
                "decompressed gRPC payload exceeds safety limit of {lim} bytes"
            )),
            DecompressError::InflightBudgetExceeded => FrameDecodeError::ResourceExhausted(
                "server is busy: decompressed gRPC payload exceeds inflight byte budget"
                    .to_string(),
            ),
        }
    })
}

// ============================================================================
// Vector v2 EventWrapper -> JSON Normalization + NAN-4907 Source-Type Guard
// ============================================================================

fn proto_value_to_json(val: &ProtoValue, depth: usize) -> JsonValue {
    if depth >= MAX_PROTO_VALUE_DEPTH {
        return JsonValue::Null;
    }
    match &val.kind {
        Some(proto_value::Kind::RawBytes(bytes)) => {
            JsonValue::String(String::from_utf8_lossy(bytes).into_owned())
        }
        Some(proto_value::Kind::Timestamp(ts)) => ts
            .to_rfc3339()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
        Some(proto_value::Kind::Integer(i)) => JsonValue::Number((*i).into()),
        Some(proto_value::Kind::Float(f)) => serde_json::Number::from_f64(*f)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        Some(proto_value::Kind::Boolean(b)) => JsonValue::Bool(*b),
        Some(proto_value::Kind::Map(m)) => {
            let mut out = Map::with_capacity(m.fields.len());
            for (k, v) in &m.fields {
                out.insert(k.clone(), proto_value_to_json(v, depth + 1));
            }
            JsonValue::Object(out)
        }
        Some(proto_value::Kind::Array(arr)) => JsonValue::Array(
            arr.items
                .iter()
                .map(|v| proto_value_to_json(v, depth + 1))
                .collect(),
        ),
        Some(proto_value::Kind::Null(_)) | None => JsonValue::Null,
    }
}

fn extract_timestamp_ms_from_proto_map(fields: &HashMap<String, ProtoValue>) -> Option<i64> {
    let ts_val = fields.get("timestamp").or_else(|| fields.get("time"))?;
    match &ts_val.kind {
        Some(proto_value::Kind::Timestamp(ts)) => ts.to_epoch_ms(),
        Some(proto_value::Kind::Integer(i)) => normalize_epoch_int_ms(*i),
        Some(proto_value::Kind::RawBytes(bytes)) => {
            let s = std::str::from_utf8(bytes).ok()?;
            parse_timestamp_str_ms(s)
        }
        _ => None,
    }
}

fn extract_timestamp_ms_from_json_map(map: &Map<String, JsonValue>) -> Option<i64> {
    let val = map.get("timestamp").or_else(|| map.get("time"))?;
    if let Some(i) = val.as_i64() {
        return normalize_epoch_int_ms(i);
    }
    if let Some(s) = val.as_str() {
        return parse_timestamp_str_ms(s);
    }
    None
}

fn normalize_epoch_int_ms(i: i64) -> Option<i64> {
    if i <= 0 {
        return None;
    }
    if i < 100_000_000_000 {
        i.checked_mul(1_000)
    } else {
        Some(i)
    }
}

fn parse_timestamp_str_ms(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn is_vector_transport_envelope(obj: &Map<String, JsonValue>) -> bool {
    obj.contains_key("message")
        && obj.keys().all(|k| {
            matches!(
                k.as_str(),
                "message"
                    | "timestamp"
                    | "time"
                    | "source_type"
                    | "sourcetype"
                    | "host"
                    | "hostname"
                    | "source_ip"
                    | "file"
                    | "auth_status"
                    | "content_format"
                    | "metadata"
            )
        })
}

fn strip_untrusted_nano_keys(rec: &mut OcsfRecord) {
    if let JsonValue::Object(ref mut payload) = rec.payload {
        if let Some(JsonValue::Object(ref mut unmapped)) = payload.get_mut("unmapped") {
            unmapped.retain(|k, _| !k.starts_with("_nano_"));
        }
    }
}

fn ensure_object_field<'a>(
    parent: &'a mut Map<String, JsonValue>,
    key: &str,
) -> &'a mut Map<String, JsonValue> {
    if !matches!(parent.get(key), Some(JsonValue::Object(_))) {
        parent.insert(key.to_string(), JsonValue::Object(Map::new()));
    }
    match parent.get_mut(key) {
        Some(JsonValue::Object(map)) => map,
        _ => unreachable!("inserted Object above"),
    }
}

/// Convert a single Vector v2 `EventWrapper` into an [`OcsfRecord`], enforcing `NAN-4907`
/// source-type pinning when `trust_source_type == false`.
///
/// Returns `Ok(None)` for empty `EventWrapper { event: None }`, `Err(())` if rejected as oversize.
#[allow(clippy::too_many_arguments)]
pub fn convert_vector_event_to_ocsf(
    registry: &ParserRegistry,
    tenant_id: &str,
    wrapper: &EventWrapper,
    trust_source_type: bool,
    ingest_time_ms: i64,
    shard_id: u16,
) -> std::result::Result<Option<OcsfRecord>, ()> {
    let Some(ref ev) = wrapper.event else {
        return Ok(None);
    };

    let (mut map, env_ts_ms) = match ev {
        event_wrapper::Event::Log(log) => extract_log_map_and_time(log),
        event_wrapper::Event::Metric(metric) => extract_metric_map_and_time(metric),
        event_wrapper::Event::Trace(trace) => extract_trace_map_and_time(trace),
    };

    // Strip any untrusted sender-supplied `claimed_source_type` and internal `_nano_*` keys.
    map.remove("claimed_source_type");
    map.retain(|k, _| !k.starts_with("_nano_"));

    let raw_source_type = map
        .get("source_type")
        .or_else(|| map.get("sourcetype"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let original_message = map
        .get("message")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .or_else(|| map.get("log").and_then(JsonValue::as_str).map(str::to_owned));

    if !trust_source_type {
        // NAN-4907: A client cert proves a sender may transmit, NOT which parser route it owns.
        // Force `source_type = "vector_native"` and preserve any declared source type strictly as
        // `claimed_source_type` inside the normalized JSON payload & `unmapped`.
        let claimed = (raw_source_type != "unknown"
            && raw_source_type != VECTOR_NATIVE_SOURCE_TYPE)
            .then_some(raw_source_type);
        if let Some(ref c) = claimed {
            map.insert(
                "claimed_source_type".to_string(),
                JsonValue::String(c.clone()),
            );
        }
        map.insert(
            "source_type".to_string(),
            JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()),
        );
        map.insert(
            "auth_status".to_string(),
            JsonValue::String("vector_forwarded".to_string()),
        );
        map.insert(
            "content_format".to_string(),
            JsonValue::String("vector".to_string()),
        );
        {
            let md = ensure_object_field(&mut map, "metadata");
            md.insert(
                "forwarded_via".to_string(),
                JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()),
            );
        }

        let raw_json = serde_json::to_string(&JsonValue::Object(map)).unwrap_or_default();
        // NAN-4907 / Push P0-5: Use the untrusted parse path (disables `try_direct_ocsf` so an
        // untrusted forwarder cannot spoof `class_uid` / `metadata.log_source`) and pass
        // `source_hint = None` so unmatched logs quarantine by structural fingerprint only
        // (preventing ForgeDaemon from promoting a single parser that hijacks `"vector_native"`).
        let Some(mut rec) = registry
            .try_parse_raw_for_tenant_untrusted_outcome(
                tenant_id,
                None,
                &raw_json,
                env_ts_ms,
                ingest_time_ms,
                shard_id,
            )
            .map_err(|_| ())?
        else {
            return Ok(None);
        };

        // Enforce NAN-4907 route pinning unconditionally afterward.
        rec.source_type = VECTOR_NATIVE_SOURCE_TYPE.to_string();
        rec.source_type_id = registry.source_type_id(VECTOR_NATIVE_SOURCE_TYPE);
        strip_untrusted_nano_keys(&mut rec);

        if let JsonValue::Object(ref mut payload) = rec.payload {
            {
                let md = ensure_object_field(payload, "metadata");
                md.insert(
                    "log_source".to_string(),
                    JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()),
                );
                md.insert(
                    "forwarded_via".to_string(),
                    JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()),
                );
            }
            if let Some(ref c) = claimed {
                let unmapped = ensure_object_field(payload, "unmapped");
                unmapped.insert(
                    "claimed_source_type".to_string(),
                    JsonValue::String(c.clone()),
                );
            }
            if rec.class_uid == 0 {
                if let Some(msg) = original_message {
                    payload.insert("message".to_string(), JsonValue::String(msg));
                }
            }
        }
        stamp_record_authoritative_tenant(&mut rec, tenant_id);
        rec.wire_bytes = serde_json::to_vec(&rec.payload)
            .map(|b| b.len())
            .unwrap_or(rec.wire_bytes);
        return Ok(Some(rec));
    }

    // Opt-in trusted mode (`NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE=true`):
    // Honor normalized lowercase `.source_type` EXCEPT privileged internal names (Carbon-05 P0-2 /
    // Carbon-08 P1-2) and ALWAYS keep `allow_direct_ocsf = false` (C1) so Vector forwarders can
    // never forge internal `signals`/`detection_finding`/`audit`/`synthetics` or bypass VRL.
    let raw_for_parser = if is_vector_transport_envelope(&map) {
        match map.get("message") {
            Some(JsonValue::String(s)) => s.clone(),
            Some(other) => serde_json::to_string(other).unwrap_or_default(),
            None => serde_json::to_string(&JsonValue::Object(map.clone())).unwrap_or_default(),
        }
    } else {
        serde_json::to_string(&JsonValue::Object(map.clone())).unwrap_or_default()
    };

    let is_priv_src = |s: &str| {
        let t = s.trim();
        t.eq_ignore_ascii_case("detection_finding")
            || t.eq_ignore_ascii_case("signals")
            || t.eq_ignore_ascii_case("findings")
            || t.eq_ignore_ascii_case("audit")
            || t.eq_ignore_ascii_case("synthetics")
    };
    let safe_hint = (!is_priv_src(&raw_source_type)).then_some(raw_source_type.as_str());

    let Some(mut rec) = registry
        .try_parse_raw_for_tenant_untrusted_outcome(
            tenant_id,
            safe_hint,
            &raw_for_parser,
            env_ts_ms,
            ingest_time_ms,
            shard_id,
        )
        .map_err(|_| ())?
    else {
        return Ok(None);
    };

    if is_priv_src(&rec.source_type) {
        rec.source_type = "unknown".to_string();
        rec.source_type_id = 0;
        if let JsonValue::Object(ref mut payload) = rec.payload {
            let md = ensure_object_field(payload, "metadata");
            md.insert(
                "log_source".to_string(),
                JsonValue::String("unknown".to_string()),
            );
        }
    }

    strip_untrusted_nano_keys(&mut rec);
    if let JsonValue::Object(ref mut payload) = rec.payload {
        let md = ensure_object_field(payload, "metadata");
        md.insert(
            "forwarded_via".to_string(),
            JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()),
        );
    }
    stamp_record_authoritative_tenant(&mut rec, tenant_id);
    rec.wire_bytes = serde_json::to_vec(&rec.payload)
        .map(|b| b.len())
        .unwrap_or(rec.wire_bytes);
    Ok(Some(rec))
}

fn extract_log_map_and_time(log: &Log) -> (Map<String, JsonValue>, Option<i64>) {
    // Prefer modern `Log.value` (tag 2) when present and non-empty; fall back to legacy `Log.fields` (tag 1).
    if let Some(ref root_val) = log.value {
        match &root_val.kind {
            Some(proto_value::Kind::Map(vm)) if !vm.fields.is_empty() => {
                let ts_ms = extract_timestamp_ms_from_proto_map(&vm.fields);
                let mut map = Map::with_capacity(vm.fields.len());
                for (k, v) in &vm.fields {
                    map.insert(k.clone(), proto_value_to_json(v, 0));
                }
                let final_ts = ts_ms.or_else(|| extract_timestamp_ms_from_json_map(&map));
                return (map, final_ts);
            }
            Some(proto_value::Kind::Map(_)) if !log.fields.is_empty() => {}
            Some(_) => {
                let converted = proto_value_to_json(root_val, 0);
                let mut map = Map::new();
                map.insert("message".to_string(), converted);
                return (map, None);
            }
            None => {}
        }
    }

    if !log.fields.is_empty() {
        let ts_ms = extract_timestamp_ms_from_proto_map(&log.fields);
        let mut map = Map::with_capacity(log.fields.len());
        for (k, v) in &log.fields {
            map.insert(k.clone(), proto_value_to_json(v, 0));
        }
        let final_ts = ts_ms.or_else(|| extract_timestamp_ms_from_json_map(&map));
        return (map, final_ts);
    }

    (Map::new(), None)
}

fn extract_metric_map_and_time(metric: &Metric) -> (Map<String, JsonValue>, Option<i64>) {
    let mut map = Map::new();
    map.insert(
        "event_kind".to_string(),
        JsonValue::String("metric".to_string()),
    );
    map.insert("name".to_string(), JsonValue::String(metric.name.clone()));
    if let Some(ref ns) = metric.namespace {
        if !ns.is_empty() {
            map.insert("namespace".to_string(), JsonValue::String(ns.clone()));
        }
    }
    let kind_str = if metric.kind == 1 {
        "absolute"
    } else {
        "incremental"
    };
    map.insert("kind".to_string(), JsonValue::String(kind_str.to_string()));
    if metric.interval_ms > 0 {
        map.insert(
            "interval_ms".to_string(),
            JsonValue::Number(metric.interval_ms.into()),
        );
    }

    let ts_ms = metric.timestamp.as_ref().and_then(ProtoTimestamp::to_epoch_ms);
    if let Some(rfc3339) = metric.timestamp.as_ref().and_then(ProtoTimestamp::to_rfc3339) {
        map.insert("timestamp".to_string(), JsonValue::String(rfc3339));
    }

    let mut tags = Map::new();
    for (k, v) in &metric.tags_v1 {
        tags.insert(k.clone(), JsonValue::String(v.clone()));
    }
    for (k, vs) in &metric.tags_v2 {
        let mut vals: Vec<JsonValue> = vs
            .values
            .iter()
            .map(|tv| match &tv.value {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            })
            .collect();
        if vals.len() == 1 {
            if let Some(single) = vals.pop() {
                tags.insert(k.clone(), single);
            }
        } else if !vals.is_empty() {
            tags.insert(k.clone(), JsonValue::Array(vals));
        }
    }
    if !tags.is_empty() {
        map.insert("tags".to_string(), JsonValue::Object(tags));
    }

    match &metric.value {
        Some(metric_value::Value::Counter(c)) => {
            map.insert(
                "value".to_string(),
                serde_json::json!({ "counter": c.value }),
            );
        }
        Some(metric_value::Value::Gauge(g)) => {
            map.insert("value".to_string(), serde_json::json!({ "gauge": g.value }));
        }
        Some(metric_value::Value::Set(s)) => {
            map.insert(
                "value".to_string(),
                serde_json::json!({ "set": s.values }),
            );
        }
        Some(metric_value::Value::Distribution1(d)) => {
            let (count, sum) = distribution1_count_sum(d);
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "distribution": {
                        "count": count,
                        "sum": sum,
                        "samples": d.values.len(),
                        "statistic": d.statistic,
                    }
                }),
            );
        }
        Some(metric_value::Value::Distribution2(d)) => {
            let (count, sum) = distribution2_count_sum(d);
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "distribution": {
                        "count": count,
                        "sum": sum,
                        "samples": d.samples.len(),
                        "statistic": d.statistic,
                    }
                }),
            );
        }
        Some(metric_value::Value::AggregatedHistogram1(h)) => {
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "histogram": {
                        "count": h.count,
                        "sum": h.sum,
                        "buckets": h.buckets,
                        "counts": h.counts,
                    }
                }),
            );
        }
        Some(metric_value::Value::AggregatedHistogram2(h)) => {
            let bounds: Vec<f64> = h.buckets.iter().map(|b| b.upper_limit).collect();
            let counts: Vec<u32> = h.buckets.iter().map(|b| b.count).collect();
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "histogram": {
                        "count": h.count,
                        "sum": h.sum,
                        "buckets": bounds,
                        "counts": counts,
                    }
                }),
            );
        }
        Some(metric_value::Value::AggregatedHistogram3(h)) => {
            let bounds: Vec<f64> = h.buckets.iter().map(|b| b.upper_limit).collect();
            let counts: Vec<u64> = h.buckets.iter().map(|b| b.count).collect();
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "histogram": {
                        "count": h.count,
                        "sum": if h.sum_missing { JsonValue::Null } else { serde_json::json!(h.sum) },
                        "buckets": bounds,
                        "counts": counts,
                    }
                }),
            );
        }
        Some(metric_value::Value::AggregatedSummary1(s)) => {
            let qs: Vec<JsonValue> = s
                .quantiles
                .iter()
                .zip(s.values.iter())
                .map(|(q, v)| serde_json::json!({ "quantile": q, "value": v }))
                .collect();
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "summary": { "count": s.count, "sum": s.sum, "quantiles": qs }
                }),
            );
        }
        Some(metric_value::Value::AggregatedSummary2(s)) => {
            let qs: Vec<JsonValue> = s
                .quantiles
                .iter()
                .map(|q| serde_json::json!({ "quantile": q.quantile, "value": q.value }))
                .collect();
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "summary": { "count": s.count, "sum": s.sum, "quantiles": qs }
                }),
            );
        }
        Some(metric_value::Value::AggregatedSummary3(s)) => {
            let qs: Vec<JsonValue> = s
                .quantiles
                .iter()
                .map(|q| serde_json::json!({ "quantile": q.quantile, "value": q.value }))
                .collect();
            map.insert(
                "value".to_string(),
                serde_json::json!({
                    "summary": { "count": s.count, "sum": s.sum, "quantiles": qs }
                }),
            );
        }
        Some(metric_value::Value::Sketch(sk)) => {
            if let Some(sketch::SketchKind::AgentDdSketch(dd)) = &sk.sketch {
                map.insert(
                    "value".to_string(),
                    serde_json::json!({
                        "sketch": {
                            "count": dd.count,
                            "min": dd.min,
                            "max": dd.max,
                            "sum": dd.sum,
                            "avg": dd.avg,
                            "bins": dd.k.len().min(dd.n.len()),
                        }
                    }),
                );
            }
        }
        None => {}
    }

    (map, ts_ms)
}

fn distribution1_count_sum(d: &Distribution1) -> (u64, f64) {
    let mut count = 0u64;
    let mut sum = 0.0f64;
    for (idx, &val) in d.values.iter().enumerate() {
        let rate = d.sample_rates.get(idx).copied().unwrap_or(1).max(1) as u64;
        count = count.saturating_add(rate);
        if val.is_finite() {
            sum += val * (rate as f64);
        }
    }
    (count, sum)
}

fn distribution2_count_sum(d: &Distribution2) -> (u64, f64) {
    let mut count = 0u64;
    let mut sum = 0.0f64;
    for s in &d.samples {
        let rate = s.rate.max(1) as u64;
        count = count.saturating_add(rate);
        if s.value.is_finite() {
            sum += s.value * (rate as f64);
        }
    }
    (count, sum)
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

/// f010: estimated heap of the EXTRA points [`metric_proto_to_otel_points`] builds for a summary:
/// one per quantile, each with its own copy of the whole tag map. All other metrics become one
/// point, whose size the wire limits already bound, and cost nothing here.
fn summary_fanout_heap_bytes(metric: &Metric) -> usize {
    let quantiles = match &metric.value {
        Some(metric_value::Value::AggregatedSummary1(s)) => s.quantiles.len().min(s.values.len()),
        Some(metric_value::Value::AggregatedSummary2(s)) => s.quantiles.len(),
        Some(metric_value::Value::AggregatedSummary3(s)) => s.quantiles.len(),
        _ => return 0,
    };
    // A value can also be copied out as the service or host name.
    let tag = |k: &str, v: usize| JSON_ENTRY_COST_BYTES + k.len() + 2 * v;
    let v1: usize = metric.tags_v1.iter().map(|(k, v)| tag(k, v.len())).sum();
    let v2: usize = metric
        .tags_v2
        .iter()
        .flat_map(|(k, vs)| {
            let more = vs.values.iter().map(|t| tag("", t.value.as_ref().map_or(0, String::len)));
            std::iter::once(tag(k, 0)).chain(more)
        })
        .sum();
    let name = metric.name.len() + metric.namespace.as_ref().map_or(0, String::len);
    // Both forms go into one map. Vector sends the same tags in both, but a sender may not.
    (std::mem::size_of::<OtelMetricPoint>() + JSON_OBJECT_COST_BYTES + name + v1.saturating_add(v2))
        .saturating_mul(quantiles)
}

/// Convert an upstream Vector v2 protobuf [`Metric`] (including tags `8..=17`: `Distribution1/2`,
/// `AggregatedHistogram1/2/3`, `AggregatedSummary1/2/3`, and `Sketch`) into native
/// [`OtelMetricPoint`]s so no Vector `0.3x–0.6x` metrics are silently dropped (Push P1-5).
pub fn metric_proto_to_otel_points(
    metric: &Metric,
    tenant_id: &str,
    ingest_time_ms: i64,
) -> Vec<OtelMetricPoint> {
    let metric_name = match metric.namespace.as_deref().map(str::trim) {
        Some(ns) if !ns.is_empty() => format!("{ns}.{}", metric.name),
        _ => metric.name.clone(),
    };
    if metric_name.trim().is_empty() {
        return Vec::new();
    }
    let timestamp_ms = metric
        .timestamp
        .as_ref()
        .and_then(ProtoTimestamp::to_epoch_ms)
        .unwrap_or(ingest_time_ms);
    let norm_tenant = normalize_otel_tenant(tenant_id);
    // Vector kind: 0 = Incremental (OTLP DELTA = 1), 1 = Absolute (OTLP CUMULATIVE = 2).
    let aggregation_temporality = if metric.kind == 1 { 2u8 } else { 1u8 };

    let mut attributes = Map::new();
    for (k, v) in &metric.tags_v1 {
        attributes.insert(k.clone(), JsonValue::String(v.clone()));
    }
    for (k, vs) in &metric.tags_v2 {
        let mut vals: Vec<JsonValue> = vs
            .values
            .iter()
            .map(|tv| match &tv.value {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            })
            .collect();
        if vals.len() == 1 {
            if let Some(single) = vals.pop() {
                attributes.insert(k.clone(), single);
            }
        } else if !vals.is_empty() {
            attributes.insert(k.clone(), JsonValue::Array(vals));
        }
    }

    let service_name = attributes
        .get("service.name")
        .or_else(|| attributes.get("service"))
        .or_else(|| attributes.get("app"))
        .and_then(JsonValue::as_str)
        .unwrap_or("vector")
        .to_string();
    let host_name = attributes
        .get("host.name")
        .or_else(|| attributes.get("host"))
        .or_else(|| attributes.get("hostname"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);

    let make_point = |name: String,
                      metric_type: &str,
                      value_f64: f64,
                      count: u64,
                      sum: f64,
                      explicit_bounds: Vec<f64>,
                      bucket_counts: Vec<u64>,
                      attrs: Map<String, JsonValue>| OtelMetricPoint {
        metric_name: name,
        metric_type: metric_type.to_string(),
        service_name: service_name.clone(),
        host_name: host_name.clone(),
        timestamp_ms,
        value_f64: finite_or_zero(value_f64),
        count,
        sum: finite_or_zero(sum),
        unit: String::new(),
        attributes: attrs,
        resource_attributes: Map::new(),
        aggregation_temporality,
        bucket_counts,
        explicit_bounds,
        tenant_id: norm_tenant.clone(),
    };

    let mut points = Vec::new();
    match &metric.value {
        Some(metric_value::Value::Counter(c)) => {
            points.push(make_point(
                metric_name,
                "sum",
                c.value,
                1,
                c.value,
                Vec::new(),
                Vec::new(),
                attributes,
            ));
        }
        Some(metric_value::Value::Gauge(g)) => {
            points.push(make_point(
                metric_name,
                "gauge",
                g.value,
                1,
                g.value,
                Vec::new(),
                Vec::new(),
                attributes,
            ));
        }
        Some(metric_value::Value::Set(s)) => {
            let n = s.values.len() as u64;
            points.push(make_point(
                metric_name,
                "gauge",
                n as f64,
                n,
                n as f64,
                Vec::new(),
                Vec::new(),
                attributes,
            ));
        }
        Some(metric_value::Value::Distribution1(d)) => {
            let (count, sum) = distribution1_count_sum(d);
            let avg = if count > 0 { sum / (count as f64) } else { 0.0 };
            points.push(make_point(
                metric_name,
                "histogram",
                avg,
                count,
                sum,
                Vec::new(),
                Vec::new(),
                attributes,
            ));
        }
        Some(metric_value::Value::Distribution2(d)) => {
            let (count, sum) = distribution2_count_sum(d);
            let avg = if count > 0 { sum / (count as f64) } else { 0.0 };
            points.push(make_point(
                metric_name,
                "histogram",
                avg,
                count,
                sum,
                Vec::new(),
                Vec::new(),
                attributes,
            ));
        }
        Some(metric_value::Value::AggregatedHistogram1(h)) => {
            let count = u64::from(h.count);
            let avg = if count > 0 {
                h.sum / (count as f64)
            } else {
                0.0
            };
            let bucket_counts: Vec<u64> = h.counts.iter().map(|&c| u64::from(c)).collect();
            points.push(make_point(
                metric_name,
                "histogram",
                avg,
                count,
                h.sum,
                h.buckets.clone(),
                bucket_counts,
                attributes,
            ));
        }
        Some(metric_value::Value::AggregatedHistogram2(h)) => {
            let count = u64::from(h.count);
            let avg = if count > 0 {
                h.sum / (count as f64)
            } else {
                0.0
            };
            let explicit_bounds: Vec<f64> = h.buckets.iter().map(|b| b.upper_limit).collect();
            let bucket_counts: Vec<u64> = h.buckets.iter().map(|b| u64::from(b.count)).collect();
            points.push(make_point(
                metric_name,
                "histogram",
                avg,
                count,
                h.sum,
                explicit_bounds,
                bucket_counts,
                attributes,
            ));
        }
        Some(metric_value::Value::AggregatedHistogram3(h)) => {
            let sum = if h.sum_missing { 0.0 } else { h.sum };
            let avg = if h.count > 0 && !h.sum_missing {
                sum / (h.count as f64)
            } else {
                0.0
            };
            let explicit_bounds: Vec<f64> = h.buckets.iter().map(|b| b.upper_limit).collect();
            let bucket_counts: Vec<u64> = h.buckets.iter().map(|b| b.count).collect();
            points.push(make_point(
                metric_name,
                "histogram",
                avg,
                h.count,
                sum,
                explicit_bounds,
                bucket_counts,
                attributes,
            ));
        }
        Some(metric_value::Value::AggregatedSummary1(s)) => {
            let count = u64::from(s.count);
            let avg = if count > 0 {
                s.sum / (count as f64)
            } else {
                0.0
            };
            points.push(make_point(
                metric_name.clone(),
                "histogram",
                avg,
                count,
                s.sum,
                Vec::new(),
                Vec::new(),
                attributes.clone(),
            ));
            for (&q, &v) in s.quantiles.iter().zip(s.values.iter()) {
                let mut q_attrs = attributes.clone();
                q_attrs.insert("quantile".to_string(), serde_json::json!(q));
                points.push(make_point(
                    format!("{metric_name}.quantile"),
                    "gauge",
                    v,
                    1,
                    v,
                    Vec::new(),
                    Vec::new(),
                    q_attrs,
                ));
            }
        }
        Some(metric_value::Value::AggregatedSummary2(s)) => {
            let count = u64::from(s.count);
            let avg = if count > 0 {
                s.sum / (count as f64)
            } else {
                0.0
            };
            points.push(make_point(
                metric_name.clone(),
                "histogram",
                avg,
                count,
                s.sum,
                Vec::new(),
                Vec::new(),
                attributes.clone(),
            ));
            for q in &s.quantiles {
                let mut q_attrs = attributes.clone();
                q_attrs.insert("quantile".to_string(), serde_json::json!(q.quantile));
                points.push(make_point(
                    format!("{metric_name}.quantile"),
                    "gauge",
                    q.value,
                    1,
                    q.value,
                    Vec::new(),
                    Vec::new(),
                    q_attrs,
                ));
            }
        }
        Some(metric_value::Value::AggregatedSummary3(s)) => {
            let avg = if s.count > 0 {
                s.sum / (s.count as f64)
            } else {
                0.0
            };
            points.push(make_point(
                metric_name.clone(),
                "histogram",
                avg,
                s.count,
                s.sum,
                Vec::new(),
                Vec::new(),
                attributes.clone(),
            ));
            for q in &s.quantiles {
                let mut q_attrs = attributes.clone();
                q_attrs.insert("quantile".to_string(), serde_json::json!(q.quantile));
                points.push(make_point(
                    format!("{metric_name}.quantile"),
                    "gauge",
                    q.value,
                    1,
                    q.value,
                    Vec::new(),
                    Vec::new(),
                    q_attrs,
                ));
            }
        }
        Some(metric_value::Value::Sketch(sk)) => {
            if let Some(sketch::SketchKind::AgentDdSketch(dd)) = &sk.sketch {
                let mut sk_attrs = attributes;
                sk_attrs.insert("sketch.min".to_string(), serde_json::json!(dd.min));
                sk_attrs.insert("sketch.max".to_string(), serde_json::json!(dd.max));
                points.push(make_point(
                    metric_name,
                    "histogram",
                    dd.avg,
                    u64::from(dd.count),
                    dd.sum,
                    Vec::new(),
                    Vec::new(),
                    sk_attrs,
                ));
            }
        }
        None => {}
    }

    points
}

fn extract_trace_map_and_time(trace: &Trace) -> (Map<String, JsonValue>, Option<i64>) {
    let ts_ms = extract_timestamp_ms_from_proto_map(&trace.fields);
    let mut map = Map::with_capacity(trace.fields.len() + 1);
    for (k, v) in &trace.fields {
        map.insert(k.clone(), proto_value_to_json(v, 0));
    }
    map.entry("event_kind".to_string())
        .or_insert_with(|| JsonValue::String("trace".to_string()));
    let final_ts = ts_ms.or_else(|| extract_timestamp_ms_from_json_map(&map));
    (map, final_ts)
}

// ============================================================================
// Listener State, Request Handler & Graceful Lifecycle
// ============================================================================

#[derive(Clone)]
struct VectorV2State {
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    fallible_sink: Option<FallibleIngestSink>,
    otel_store: Option<Arc<OtelStore>>,
    enricher: Option<Arc<IngestEnricher>>,
    enrichment_grant: EnrichmentGrant,
    tier0_engine: Option<Arc<Tier0DetectionEngine>>,
    tier0_ring: Option<Arc<Tier0SignalRingBuffer>>,
    tier0_breaker: Arc<Tier0RuleFloodBreaker>,
    pause_gate: Arc<IngestPauseGate>,
    startup_hydrated: Option<Arc<std::sync::atomic::AtomicBool>>,
    disk_pressure: Option<Arc<DiskPressureStatus>>,
    inflight_limiter: Arc<IngestInflightLimiter>,
    tenant_quota: Option<Arc<TenantQuotaLimiter>>,
    trust_source_type: bool,
    tenant_id: String,
    spiffe_trust_domain: Option<String>,
    require_spiffe_tenant_san: bool,
    spiffe_allowed_tenants: Option<Arc<std::collections::HashSet<uuid::Uuid>>>,
    shard_id: u16,
    max_frame_bytes: usize,
    max_decompressed_bytes: usize,
    body_read_timeout: Duration,
    metrics: Arc<VectorV2Metrics>,
}

impl VectorV2State {
    #[inline]
    fn is_startup_hydrated(&self) -> bool {
        self.pause_gate.is_startup_hydrated()
            && self
                .startup_hydrated
                .as_ref()
                .is_none_or(|flag| flag.load(Ordering::Acquire))
    }

    #[inline]
    fn is_paused(&self) -> bool {
        self.pause_gate.is_paused()
    }

    #[inline]
    fn is_disk_backpressured(&self) -> bool {
        self.disk_pressure
            .as_ref()
            .is_some_and(|dp| dp.is_ingest_backpressured())
    }

    /// Unified admission predicate mirroring HTTP (`ingest/server.rs`) and syslog
    /// (`ingest/syslog.rs`): blocks `PushEvents` with retryable `GrpcStatusCode::Unavailable`
    /// while startup control-plane hydration is pending, ingestion is paused, or local NVMe
    /// disk pressure is active (`P1-27`).
    #[inline]
    fn admission_block_reason(&self) -> Option<&'static str> {
        if !self.is_startup_hydrated() {
            return Some("node startup control-plane hydration pending; retry shortly");
        }
        if self.is_paused() {
            return Some("ingestion paused");
        }
        if self.is_disk_backpressured() {
            return Some("ingest paused due to disk pressure");
        }
        None
    }
}

fn eval_vector_tier0(state: &VectorV2State, records: &mut [OcsfRecord]) {
    let (Some(ref engine), Some(ref ring)) = (&state.tier0_engine, &state.tier0_ring) else {
        return;
    };
    if records.is_empty() || engine.rule_count() == 0 {
        return;
    }
    let matches = engine.evaluate_batch_with_breaker(
        &state.tenant_id,
        records,
        &state.tier0_breaker,
    );
    if !matches.is_empty() {
        let _ = ring.push_matches(&state.tenant_id, records, &matches);
    }
}

async fn handle_grpc_request(
    state: VectorV2State,
    req: Request<Incoming>,
) -> std::result::Result<Response<GrpcBody>, Infallible> {
    if req.method() != Method::POST {
        state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
        return Ok(grpc_response(GrpcBody::error(
            GrpcStatusCode::Unimplemented,
            "only HTTP/2 POST gRPC calls are supported",
        )));
    }

    match req.uri().path() {
        "/vector.Vector/HealthCheck" => Ok(handle_health_check(&state, req).await),
        "/vector.Vector/PushEvents" => Ok(handle_push_events(state, req).await),
        other => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            Ok(grpc_response(GrpcBody::error(
                GrpcStatusCode::Unimplemented,
                &format!("unknown Vector v2 gRPC method: {other}"),
            )))
        }
    }
}

async fn handle_health_check(
    state: &VectorV2State,
    req: Request<Incoming>,
) -> Response<GrpcBody> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    // Drain request body up to a small cap (64 KiB) with bounded timeout so slowloris cannot pin streams.
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        Limited::new(req.into_body(), 64 * 1024).collect(),
    )
    .await;
    let resp_msg = HealthCheckResponse {
        status: ServingStatus::Serving as i32,
    };
    grpc_response(GrpcBody::ok(encode_grpc_frame(&resp_msg)))
}

enum WireBodyReadError {
    TooLarge,
    InflightBudgetExceeded,
    Transport(String),
}

async fn read_bounded_grpc_body(
    mut body: Incoming,
    max_wire_bytes: usize,
    guard: &InflightGuard,
) -> std::result::Result<Bytes, WireBodyReadError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| WireBodyReadError::Transport(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            if buf.len().saturating_add(data.len()) > max_wire_bytes {
                return Err(WireBodyReadError::TooLarge);
            }
            if !guard.try_reserve_extra_bytes(data.len()) {
                return Err(WireBodyReadError::InflightBudgetExceeded);
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(buf))
}

async fn handle_push_events(
    state: VectorV2State,
    req: Request<Incoming>,
) -> Response<GrpcBody> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    if let Some(reason) = state.admission_block_reason() {
        state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
        return grpc_response(GrpcBody::error(GrpcStatusCode::Unavailable, reason));
    }

    // Push P0-2: Acquire a batch concurrency permit BEFORE streaming wire frames so concurrent
    // HTTP/2 streams cannot buffer gigabytes pre-limiter.
    // R3-a2-8: charged to the listener's tenant, so it gets the same per-tenant share (and the
    // idle-tenant reserve) as HTTP ingest instead of taking any free permit.
    let Some(inflight_guard) = state.inflight_limiter.try_acquire_for(&state.tenant_id, 0) else {
        state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
        return grpc_response(GrpcBody::error(
            GrpcStatusCode::ResourceExhausted,
            "server is busy: ingest concurrency or inflight byte limit reached",
        ));
    };

    let grpc_encoding = req
        .headers()
        .get("grpc-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let max_wire_bytes = state.max_frame_bytes.saturating_add(5);
    // Push P0-3: Bound body collection with a per-RPC timeout returning DEADLINE_EXCEEDED (4) on slowloris.
    let body_bytes = match tokio::time::timeout(
        state.body_read_timeout,
        read_bounded_grpc_body(req.into_body(), max_wire_bytes, &inflight_guard),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(WireBodyReadError::TooLarge)) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return grpc_response(GrpcBody::error(
                GrpcStatusCode::InvalidArgument,
                &format!(
                    "gRPC frame exceeds maximum allowed size of {} bytes",
                    state.max_frame_bytes
                ),
            ));
        }
        Ok(Err(WireBodyReadError::InflightBudgetExceeded)) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return grpc_response(GrpcBody::error(
                GrpcStatusCode::ResourceExhausted,
                "server is busy: gRPC wire payload exceeds inflight byte budget",
            ));
        }
        Ok(Err(WireBodyReadError::Transport(err))) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return grpc_response(GrpcBody::error(
                GrpcStatusCode::InvalidArgument,
                &format!("failed to read gRPC request body: {err}"),
            ));
        }
        Err(_) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return grpc_response(GrpcBody::error(
                GrpcStatusCode::DeadlineExceeded,
                "timed out reading gRPC request body",
            ));
        }
    };

    // R3-a2-8: the tenant's byte quota, charged before the work and refunded on refusal.
    let quota_bytes = body_bytes.len();
    if let Some(q) = state.tenant_quota.as_ref() {
        if !q.try_admit_bytes(&state.tenant_id, quota_bytes) {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            return grpc_response(GrpcBody::error(
                GrpcStatusCode::ResourceExhausted,
                "tenant ingest quota exceeded",
            ));
        }
    }

    let ingest_time_ms = chrono::Utc::now().timestamp_millis();
    let worker_state = state.clone();

    enum PushError {
        Status(GrpcStatusCode, String),
    }

    let res = tokio::task::spawn_blocking(move || {
        let mut guard = inflight_guard;
        let payload_bytes = decode_grpc_frame(
            &body_bytes,
            grpc_encoding.as_deref(),
            worker_state.max_frame_bytes,
            worker_state.max_decompressed_bytes,
            Some(&guard),
        )
        .map_err(|err| match err {
            FrameDecodeError::InvalidArgument(m) => {
                PushError::Status(GrpcStatusCode::InvalidArgument, m)
            }
            FrameDecodeError::ResourceExhausted(m) => {
                PushError::Status(GrpcStatusCode::ResourceExhausted, m)
            }
            FrameDecodeError::Unimplemented(m) => {
                PushError::Status(GrpcStatusCode::Unimplemented, m)
            }
        })?;

        // Mythos f011: count `events` (and estimate decoded heap) on the raw wire BEFORE
        // `prost` materializes every `EventWrapper`; see `prescan_push_events`.
        prescan_push_events(&payload_bytes).map_err(|(code, msg)| PushError::Status(code, msg))?;

        let push_req = PushEventsRequest::decode(payload_bytes.as_slice()).map_err(|err| {
            PushError::Status(
                GrpcStatusCode::InvalidArgument,
                format!("corrupt Vector v2 PushEventsRequest protobuf: {err}"),
            )
        })?;

        if push_req.events.len() > MAX_VECTOR_V2_EVENTS_PER_REQUEST {
            return Err(PushError::Status(
                GrpcStatusCode::InvalidArgument,
                format!(
                    "PushEvents batch contains {} events (max {MAX_VECTOR_V2_EVENTS_PER_REQUEST})",
                    push_req.events.len()
                ),
            ));
        }

        // Refuse now rather than after parsing when the flusher has no room (NAN-6178). Metrics go
        // to the OTel store, so a batch of only metrics is not held back by a full log buffer.
        let has_logs = push_req.events.iter().any(|w| {
            worker_state.otel_store.is_none() || !matches!(w.event, Some(event_wrapper::Event::Metric(_)))
        });
        if has_logs
            && !worker_state.inflight_limiter.reserve_sink_buffer(&mut guard, payload_bytes.len(), false)
        {
            return Err(PushError::Status(
                GrpcStatusCode::ResourceExhausted,
                "server is busy: ingest buffer is full".to_string(),
            ));
        }

        let mut records: Vec<OcsfRecord> = Vec::with_capacity(push_req.events.len());
        let mut otel_metrics: Vec<OtelMetricPoint> = Vec::new();
        let mut accepted_metrics = 0u64;
        let mut summary_heap_bytes = 0usize;
        let mut oversize_count = 0usize;
        for wrapper in &push_req.events {
            if worker_state.otel_store.is_some() {
                if let Some(event_wrapper::Event::Metric(metric)) = &wrapper.event {
                    summary_heap_bytes =
                        summary_heap_bytes.saturating_add(summary_fanout_heap_bytes(metric));
                    if summary_heap_bytes > MAX_SUMMARY_FANOUT_BYTES {
                        // INVALID_ARGUMENT: Vector does not retry it, and counts it as an error.
                        return Err(PushError::Status(
                            GrpcStatusCode::InvalidArgument,
                            format!(
                                "PushEvents summary metrics expand to more than {} MiB (tags times summary quantiles); \
                                 send smaller batches (batch.max_bytes or batch.max_events on the Vector sink)",
                                MAX_SUMMARY_FANOUT_BYTES >> 20
                            ),
                        ));
                    }
                    let pts = metric_proto_to_otel_points(
                        metric,
                        &worker_state.tenant_id,
                        ingest_time_ms,
                    );
                    if !pts.is_empty() {
                        accepted_metrics += 1;
                        otel_metrics.extend(pts);
                        continue;
                    }
                }
            }
            match convert_vector_event_to_ocsf(
                &worker_state.registry,
                &worker_state.tenant_id,
                wrapper,
                worker_state.trust_source_type,
                ingest_time_ms,
                worker_state.shard_id,
            ) {
                Ok(Some(rec)) => records.push(rec),
                Ok(None) => {}
                Err(()) => oversize_count += 1,
            }
        }

        if records.is_empty() && otel_metrics.is_empty() && oversize_count > 0 {
            return Err(PushError::Status(
                GrpcStatusCode::InvalidArgument,
                format!("all {oversize_count} events exceeded max_event_bytes"),
            ));
        }

        // P1-27: Re-verify startup hydration & pause admission right before persisting so a
        // request that arrived during a pause transition cannot bypass the gate.
        if let Some(reason) = worker_state.admission_block_reason() {
            return Err(PushError::Status(
                GrpcStatusCode::Unavailable,
                reason.to_string(),
            ));
        }

        if !otel_metrics.is_empty() {
            if let Some(ref otel_store) = worker_state.otel_store {
                if let Err(err) = otel_store.buffer_metrics(otel_metrics) {
                    worker_state
                        .metrics
                        .sink_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(PushError::Status(
                        GrpcStatusCode::Unavailable,
                        format!("failed to persist Vector v2 metrics in OtelStore: {err}"),
                    ));
                }
            }
        }

        let accepted_logs = records.len() as u64;
        if accepted_logs > 0 {
            // R3-a2-6: the (class, UTC day) fan-out cap of HTTP ingest; INVALID_ARGUMENT is not
            // retried by Vector, like the HTTP 422.
            let max_buckets = max_buckets_per_request();
            if max_buckets > 0 {
                let buckets = distinct_class_day_buckets(&records);
                if buckets > max_buckets {
                    return Err(PushError::Status(
                        GrpcStatusCode::InvalidArgument,
                        format!(
                            "this request spans {buckets} (event class, UTC day) buckets; the limit is {max_buckets}"
                        ),
                    ));
                }
            }
            if let Some(q) = worker_state.tenant_quota.as_ref() {
                if !q.try_consume_events(&worker_state.tenant_id, records.len()) {
                    return Err(PushError::Status(
                        GrpcStatusCode::ResourceExhausted,
                        "tenant ingest quota exceeded".to_string(),
                    ));
                }
            }
            if let Some(ref enricher) = worker_state.enricher {
                enricher.enrich_batch_for_tenant(
                    &worker_state.tenant_id,
                    &mut records,
                    &worker_state.enrichment_grant,
                );
            }

            // Crash-safe durability (`acknowledgements.enabled = true`, Push P0-1 & P0-2):
            // Stamp authoritative tenant, persist via `fallible_sink` (WAL write + `fsync`)
            // BEFORE emitting Tier-0 signals and BEFORE returning gRPC status 0, with ZERO
            // full-batch `records.clone()`!
            match (worker_state.fallible_sink.as_ref(), worker_state.sink.as_ref()) {
                (Some(fs), Some(s)) => {
                    stamp_batch_authoritative_tenant(&mut records, &worker_state.tenant_id);
                    if let Err(err) = fs(records.clone()) {
                        worker_state
                            .metrics
                            .sink_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(PushError::Status(
                            GrpcStatusCode::Unavailable,
                            format!("ingest sink backpressure/write failed: {err}"),
                        ));
                    }
                    eval_vector_tier0(&worker_state, &mut records);
                    s(records);
                }
                (Some(fs), None) => {
                    let pending_tier0 = worker_state
                        .tier0_engine
                        .as_deref()
                        .and_then(|engine| {
                            pre_evaluate_tier0_for_post_wal_emit(
                                engine,
                                &worker_state.tenant_id,
                                &records,
                            )
                        });
                    stamp_batch_authoritative_tenant(&mut records, &worker_state.tenant_id);
                    if let Err(err) = fs(records) {
                        worker_state
                            .metrics
                            .sink_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(PushError::Status(
                            GrpcStatusCode::Unavailable,
                            format!("ingest sink backpressure/write failed: {err}"),
                        ));
                    }
                    if let Some(ref ring) = worker_state.tier0_ring {
                        commit_pending_tier0(
                            pending_tier0,
                            ring,
                            &worker_state.tier0_breaker,
                            &worker_state.tenant_id,
                        );
                    }
                }
                (None, Some(s)) => {
                    eval_vector_tier0(&worker_state, &mut records);
                    stamp_batch_authoritative_tenant(&mut records, &worker_state.tenant_id);
                    s(records);
                }
                (None, None) => {
                    eval_vector_tier0(&worker_state, &mut records);
                }
            }
        }

        let total_accepted = accepted_logs.saturating_add(accepted_metrics);
        if total_accepted > 0 {
            worker_state
                .metrics
                .events_ingested_total
                .fetch_add(total_accepted, Ordering::Relaxed);
        }

        Ok::<u64, PushError>(total_accepted)
    })
    .await;

    match res {
        Ok(Ok(_accepted)) => grpc_response(GrpcBody::ok(encode_grpc_frame(&PushEventsResponse {}))),
        Ok(Err(PushError::Status(code, msg))) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            // Nothing was stored: give the byte charge back (R3-a2-8).
            if let Some(q) = state.tenant_quota.as_ref() {
                q.refund_bytes(&state.tenant_id, quota_bytes);
            }
            grpc_response(GrpcBody::error(code, &msg))
        }
        Err(join_err) => {
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %join_err, "Vector v2 PushEvents worker task failed");
            grpc_response(GrpcBody::error(
                GrpcStatusCode::Internal,
                "Vector v2 ingest worker failed",
            ))
        }
    }
}

/// Running handle for the native Vector v2 gRPC/mTLS listener (`:6000`).
pub struct VectorV2ListenerHandle {
    pub addr: SocketAddr,
    live: Arc<VectorNativeLiveHandle>,
    metrics: Arc<VectorV2Metrics>,
    cancel_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl VectorV2ListenerHandle {
    /// Snapshot of atomic counters for this Vector v2 listener.
    pub fn metrics(&self) -> VectorV2MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Shared metrics handle (for wiring into HTTP `/metrics` & `/stats`).
    pub fn metrics_handle(&self) -> Arc<VectorV2Metrics> {
        Arc::clone(&self.metrics)
    }

    /// Shared live mTLS control handle (for wiring into `GET /internal/vector-native/status`
    /// and `POST /internal/vector-native/client-ca`).
    pub fn live_handle(&self) -> Arc<VectorNativeLiveHandle> {
        Arc::clone(&self.live)
    }

    /// Explicitly hot-reload `server.crt`, `server.key`, and `client-ca.crt` from disk while
    /// preserving any active UI client CA overlay, atomically swap the live `TlsAcceptor`, and
    /// increment `tls_epoch` so active persistent HTTP/2 connections drain cleanly with `GOAWAY`
    /// (`NAN-5515` CA revocation enforcement).
    ///
    /// Fails closed (returns `Err` and retains the previous valid mTLS acceptor) if ANY file is
    /// invalid or empty.
    pub fn reload_tls(&self) -> Result<()> {
        self.live.reload_from_disk(true)
    }

    /// Gracefully stop accepting new connections, send HTTP/2 GOAWAY to active connections,
    /// and wait for in-flight RPCs to drain cleanly.
    pub async fn shutdown(self) {
        let _ = self.cancel_tx.send(true);
        let _ = self.accept_task.await;
    }
}

/// Validate mTLS credentials (`NAN-5515` fail-closed), merge any persisted UI client CA overlay,
/// bind TCP listener, and spawn the HTTP/2 gRPC Vector v2 accept & non-blocking TLS hot-reload loop.
pub async fn start_vector_v2_listener(
    registry: Arc<ParserRegistry>,
    config: VectorV2Config,
) -> Result<VectorV2ListenerHandle> {
    // Fail closed BEFORE binding TCP: in SPIFFE tenant SAN require-mode, both a non-empty trust
    // domain and a non-empty tenant UUID allowlist are mandatory, and UI overlay CAs are excluded
    // so only bootstrap/system mounted `client-ca.crt` anchors can attest tenant identity.
    if config.require_spiffe_tenant_san {
        if config
            .spiffe_trust_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            anyhow::bail!(
                "NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN=true requires a non-empty NANO_VECTOR_NATIVE_SPIFFE_TRUST_DOMAIN"
            );
        }
        if config
            .spiffe_allowed_tenants
            .as_ref()
            .is_none_or(|set| set.is_empty())
        {
            anyhow::bail!(
                "NANO_VECTOR_NATIVE_SPIFFE_REQUIRE_TENANT_SAN=true requires a non-empty tenant UUID allowlist (NANO_VECTOR_NATIVE_SPIFFE_ALLOWED_TENANTS or NANO_ENCLAVE_ID)"
            );
        }
    }

    // Fail closed BEFORE binding TCP: if server.crt, server.key, or client-ca.crt (when no UI
    // overlay anchors exist) is missing, unreadable, empty, or contains 0 valid certs, return Err
    // immediately and never bind.
    let crt_init = config.crt_file.clone();
    let key_init = config.key_file.clone();
    let ca_init = config.ca_file.clone();
    let overlay_init = if config.require_spiffe_tenant_san {
        // Exclude UI-managed overlay CAs from attesting SPIFFE tenant identities.
        None
    } else {
        config.ui_ca_overlay_file.clone()
    };
    let (
        built_init,
        initial_overlay_pem,
        initial_overlay_certs_der,
        initial_generation,
        boot_locked_anchor,
        server_meta,
        initial_stamps,
    ) = tokio::task::spawn_blocking(move || {
        let (initial_gen, ui_overlay_pem, overlay_file_existed) = match overlay_init.as_deref() {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(raw) => {
                    let (gen_val, body) = parse_persisted_overlay_file(&raw);
                    (gen_val, body, true)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (0u64, String::new(), false),
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "read persisted Vector v2 UI client CA overlay {}",
                            path.display()
                        )
                    });
                }
            },
            None => (0u64, String::new(), false),
        };
        let ui_certs_der: Vec<Vec<u8>> = parse_strict_ca_bundle_pem(&ui_overlay_pem)
            .map_err(|msg| anyhow::anyhow!("invalid persisted UI client CA overlay: {msg}"))?
            .into_iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        // When UI overlay management is active (overlay path configured & already initialized on
        // disk, e.g. empty after revoking the last UI cert while mounted client-ca.crt is absent),
        // supply the locked anchor at boot too so restarts match runtime behavior and never brick.
        let boot_locked_anchor = if overlay_init.is_some() && overlay_file_existed {
            Some(generate_ephemeral_locked_anchor()?)
        } else {
            None
        };
        let built = build_mtls_acceptor_with_overlay(
            &crt_init,
            &key_init,
            &ca_init,
            &ui_overlay_pem,
            boot_locked_anchor.as_ref(),
        )?;
        let meta = load_server_cert_metadata(&crt_init)?;
        let stamps = read_tls_stamps(&crt_init, &key_init, &ca_init);
        Ok::<_, anyhow::Error>((
            built,
            ui_overlay_pem,
            ui_certs_der,
            initial_gen,
            boot_locked_anchor,
            meta,
            stamps,
        ))
    })
    .await
    .context("join initial Vector v2 mTLS setup task")??;
    let acceptor = Arc::new(ArcSwap::from_pointee(built_init.acceptor));

    let listener = TcpListener::bind(config.addr)
        .await
        .with_context(|| format!("bind Vector v2 mTLS listener on {}", config.addr))?;
    let bound_addr = listener.local_addr()?;

    let metrics = config
        .metrics
        .unwrap_or_else(|| Arc::new(VectorV2Metrics::new()));
    let tier0_breaker = config
        .tier0_breaker
        .unwrap_or_else(|| Arc::new(Tier0RuleFloodBreaker::from_env()));
    let max_frame_bytes = config.max_frame_bytes.clamp(1024, MAX_VECTOR_V2_FRAME_BYTES);
    let max_decompressed_bytes = config
        .max_decompressed_bytes
        .clamp(1024, MAX_VECTOR_V2_DECOMPRESSED_BYTES);
    let inflight_limiter = config.inflight_limiter.unwrap_or_else(|| {
        Arc::new(IngestInflightLimiter::new(
            crate::ingest::server::default_max_inflight_batches_for_host(),
            DEFAULT_MAX_INFLIGHT_BYTES.max(max_frame_bytes),
        ))
    });

    let body_read_timeout = config.body_read_timeout.max(Duration::from_millis(50));
    let state = VectorV2State {
        registry,
        sink: config.sink,
        fallible_sink: config.fallible_sink,
        otel_store: config.otel_store,
        enricher: config.enricher,
        enrichment_grant: config.enrichment_grant,
        tier0_engine: config.tier0_engine,
        tier0_ring: config.tier0_ring,
        tier0_breaker,
        pause_gate: config.pause_gate,
        startup_hydrated: config.startup_hydrated,
        disk_pressure: config.disk_pressure,
        inflight_limiter,
        tenant_quota: config.tenant_quota,
        trust_source_type: config.trust_source_type,
        tenant_id: config.tenant_id,
        spiffe_trust_domain: config.spiffe_trust_domain,
        require_spiffe_tenant_san: config.require_spiffe_tenant_san,
        spiffe_allowed_tenants: config.spiffe_allowed_tenants.map(Arc::new),
        shard_id: config.shard_id,
        max_frame_bytes,
        max_decompressed_bytes,
        body_read_timeout,
        metrics: Arc::clone(&metrics),
    };

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (tls_epoch_tx, _tls_epoch_rx) = watch::channel::<u64>(0);
    let max_connections = config.max_connections.max(1);
    let handshake_timeout = config.handshake_timeout.max(Duration::from_millis(100));
    let tls_reload_interval = config.tls_reload_interval.max(Duration::from_millis(100));
    let max_connection_age = config.max_connection_age.max(Duration::from_millis(100));

    let locked_anchor = OnceLock::new();
    if let Some(anchor) = boot_locked_anchor {
        let _ = locked_anchor.set(anchor);
    }
    let initial_status = VectorNativeStatusSnapshot {
        enabled: true,
        listen_addr: Some(bound_addr.to_string()),
        server_cert_pem: Some(server_meta.server_cert_pem),
        server_ca_pem: server_meta.server_ca_pem,
        server_not_after: server_meta.server_not_after,
        client_ca_count: built_init
            .mounted_ca_count
            .saturating_add(built_init.ui_ca_count),
        ui_client_ca_count: built_init.ui_ca_count,
        ui_ca_generation: initial_generation,
    };
    let live = Arc::new(VectorNativeLiveHandle {
        listen_addr: bound_addr,
        crt_file: config.crt_file.clone(),
        key_file: config.key_file.clone(),
        ca_file: config.ca_file.clone(),
        ui_ca_overlay_file: if config.require_spiffe_tenant_san {
            None
        } else {
            config.ui_ca_overlay_file.clone()
        },
        require_spiffe_tenant_san: config.require_spiffe_tenant_san,
        acceptor: Arc::clone(&acceptor),
        tls_epoch: tls_epoch_tx.clone(),
        locked_anchor,
        status_snapshot: ArcSwap::from_pointee(initial_status),
        overlay_mutation_seq: AtomicU64::new(0),
        state: StdMutex::new(VectorNativeLiveInner {
            ui_ca_bundle_pem: initial_overlay_pem,
            ui_ca_certs_der: initial_overlay_certs_der,
            last_applied_generation: initial_generation,
            mounted_ca_count: built_init.mounted_ca_count,
            ui_ca_count: built_init.ui_ca_count,
        }),
    });

    let loop_acceptor = Arc::clone(&acceptor);
    let loop_tls_epoch = tls_epoch_tx;
    let loop_live = Arc::clone(&live);
    let crt_file = config.crt_file;
    let key_file = config.key_file;
    let ca_file = config.ca_file;

    let accept_task = tokio::spawn(run_accept_loop(
        listener,
        loop_acceptor,
        loop_tls_epoch,
        loop_live,
        crt_file,
        key_file,
        ca_file,
        initial_stamps,
        tls_reload_interval,
        max_connections,
        handshake_timeout,
        max_connection_age,
        state,
        cancel_rx,
    ));

    Ok(VectorV2ListenerHandle {
        addr: bound_addr,
        live,
        metrics,
        cancel_tx,
        accept_task,
    })
}

const TLS_RELOAD_RETRY_INITIAL_BACKOFF: Duration = Duration::from_secs(10);
const TLS_RELOAD_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(60);
const TLS_RELOAD_WARN_REMINDER_INTERVAL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
struct FailedTlsReloadState {
    stamps: [FileStampState; 4],
    ui_ca_generation: u64,
    overlay_mutation_seq: u64,
    error_message: String,
    backoff: Duration,
    next_retry_at: Instant,
    last_warned_at: Instant,
}

#[derive(Debug)]
enum TlsReloadOutcome {
    Unchanged,
    Reloaded {
        stamps: [FileStampState; 4],
        ca_changed: bool,
    },
    Failed {
        cached_state: Option<FailedTlsReloadState>,
        error_message: String,
        repeated: bool,
    },
}

fn poll_tls_reload_once(
    crt: &Path,
    key: &Path,
    ca: &Path,
    prev_stamps: &[FileStampState; 4],
    prev_failed: Option<&FailedTlsReloadState>,
    live_ref: &VectorNativeLiveHandle,
) -> TlsReloadOutcome {
    poll_tls_reload_once_at(crt, key, ca, prev_stamps, prev_failed, live_ref, Instant::now())
}

fn poll_tls_reload_once_at(
    crt: &Path,
    key: &Path,
    ca: &Path,
    prev_stamps: &[FileStampState; 4],
    prev_failed: Option<&FailedTlsReloadState>,
    live_ref: &VectorNativeLiveHandle,
    now: Instant,
) -> TlsReloadOutcome {
    poll_tls_reload_once_with_reloader(
        crt,
        key,
        ca,
        prev_stamps,
        prev_failed,
        live_ref,
        now,
        |ca_changed| live_ref.reload_from_disk(ca_changed),
    )
}

#[allow(clippy::too_many_arguments)]
fn poll_tls_reload_once_with_reloader<F>(
    crt: &Path,
    key: &Path,
    ca: &Path,
    prev_stamps: &[FileStampState; 4],
    prev_failed: Option<&FailedTlsReloadState>,
    live_ref: &VectorNativeLiveHandle,
    now: Instant,
    reload_fn: F,
) -> TlsReloadOutcome
where
    F: FnOnce(bool) -> Result<()>,
{
    let stamps = read_tls_stamps(crt, key, ca);
    if &stamps == prev_stamps {
        return TlsReloadOutcome::Unchanged;
    }
    let ui_ca_generation = live_ref.status_snapshot.load().ui_ca_generation;
    let overlay_mutation_seq = live_ref.overlay_mutation_seq.load(Ordering::Acquire);
    if let Some(prev) = prev_failed {
        if prev.stamps == stamps
            && prev.ui_ca_generation == ui_ca_generation
            && prev.overlay_mutation_seq == overlay_mutation_seq
            && now < prev.next_retry_at
        {
            return TlsReloadOutcome::Failed {
                cached_state: Some(prev.clone()),
                error_message: prev.error_message.clone(),
                repeated: true,
            };
        }
    }
    let ca_changed = stamps[2] != prev_stamps[2];
    // Preserves any active UI client CA overlay while swapping the live
    // acceptor and draining H2 connections via GOAWAY when `client-ca.crt` changed.
    match reload_fn(ca_changed) {
        Ok(()) => TlsReloadOutcome::Reloaded { stamps, ca_changed },
        Err(err) => {
            let error_message = format!("{err:#}");
            let after_stamps = read_tls_stamps(crt, key, ca);
            let stable = after_stamps == stamps;
            let matching_prev = if stable {
                prev_failed.filter(|prev| {
                    prev.stamps == stamps && prev.error_message == error_message
                })
            } else {
                None
            };
            let (repeated, next_backoff, last_warned_at) = match matching_prev {
                Some(prev) => {
                    let next_backoff = prev
                        .backoff
                        .saturating_mul(2)
                        .min(TLS_RELOAD_RETRY_MAX_BACKOFF);
                    let reminder_due = now.saturating_duration_since(prev.last_warned_at)
                        >= TLS_RELOAD_WARN_REMINDER_INTERVAL;
                    if reminder_due {
                        (false, next_backoff, now)
                    } else {
                        (true, next_backoff, prev.last_warned_at)
                    }
                }
                None => (false, TLS_RELOAD_RETRY_INITIAL_BACKOFF, now),
            };
            let cached_state = stable.then(|| FailedTlsReloadState {
                stamps,
                ui_ca_generation,
                overlay_mutation_seq,
                error_message: error_message.clone(),
                backoff: next_backoff,
                next_retry_at: now + next_backoff,
                last_warned_at,
            });
            TlsReloadOutcome::Failed {
                cached_state,
                error_message,
                repeated,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_accept_loop(
    listener: TcpListener,
    acceptor: Arc<ArcSwap<TlsAcceptor>>,
    tls_epoch: watch::Sender<u64>,
    live: Arc<VectorNativeLiveHandle>,
    crt_file: PathBuf,
    key_file: PathBuf,
    ca_file: PathBuf,
    mut last_stamps: [FileStampState; 4],
    tls_reload_interval: Duration,
    max_connections: usize,
    handshake_timeout: Duration,
    max_connection_age: Duration,
    state: VectorV2State,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(max_connections));
    let mut active_conns: JoinSet<()> = JoinSet::new();
    let mut reload_tick = tokio::time::interval(tls_reload_interval);
    reload_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    reload_tick.tick().await;
    let mut pending_reload: Option<JoinHandle<TlsReloadOutcome>> = None;
    let mut last_failed_reload: Option<FailedTlsReloadState> = None;

    loop {
        while active_conns.try_join_next().is_some() {}

        tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            _ = reload_tick.tick() => {
                // Push P2-3: Offload all `std::fs` metadata/PEM reads & `rustls::ServerConfig`
                // construction to `spawn_blocking` so `listener.accept()` is never stalled.
                if pending_reload.is_none() {
                    let crt = crt_file.clone();
                    let key = key_file.clone();
                    let ca = ca_file.clone();
                    let prev_stamps = last_stamps.clone();
                    let prev_failed = last_failed_reload.clone();
                    let live_ref = Arc::clone(&live);
                    pending_reload = Some(tokio::task::spawn_blocking(move || {
                        poll_tls_reload_once(
                            &crt,
                            &key,
                            &ca,
                            &prev_stamps,
                            prev_failed.as_ref(),
                            &live_ref,
                        )
                    }));
                }
            }
            reload_res = async {
                match pending_reload.as_mut() {
                    Some(h) => h.await,
                    None => std::future::pending().await,
                }
            }, if pending_reload.is_some() => {
                pending_reload = None;
                match reload_res {
                    Ok(TlsReloadOutcome::Unchanged) => {
                        last_failed_reload = None;
                    }
                    Ok(TlsReloadOutcome::Reloaded {
                        stamps,
                        ca_changed,
                    }) => {
                        last_stamps = stamps;
                        last_failed_reload = None;
                        tracing::info!(
                            ca_file = %ca_file.display(),
                            crt_file = %crt_file.display(),
                            ca_changed,
                            "Hot-reloaded Vector v2 mTLS certificate/CA bundle (preserving UI overlay)"
                        );
                    }
                    Ok(TlsReloadOutcome::Failed {
                        cached_state,
                        error_message,
                        repeated,
                    }) => {
                        if repeated {
                            tracing::debug!(
                                error = %error_message,
                                "Vector v2 TLS reload still failing with unchanged files; keeping previous active mTLS acceptor"
                            );
                        } else {
                            tracing::warn!(
                                error = %error_message,
                                "Ignoring invalid Vector v2 TLS reload; keeping previous active mTLS acceptor"
                            );
                        }
                        last_failed_reload = cached_state;
                    }
                    Err(join_err) => {
                        tracing::warn!(
                            error = %join_err,
                            "Vector v2 TLS reload blocking task failed; keeping previous active mTLS acceptor"
                        );
                    }
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp_stream, peer)) => {
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(%peer, max_connections, "Vector v2 mTLS connection limit reached; rejecting");
                            drop(tcp_stream);
                            continue;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let current_acceptor = acceptor.load_full();
                        let conn_state = state.clone();
                        let conn_cancel = cancel_rx.clone();
                        let conn_tls_epoch = tls_epoch.subscribe();
                        active_conns.spawn(async move {
                            let _permit = permit;
                            serve_mtls_connection(
                                tcp_stream,
                                peer,
                                current_acceptor,
                                handshake_timeout,
                                max_connection_age,
                                conn_state,
                                conn_cancel,
                                conn_tls_epoch,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Vector v2 mTLS TCP accept error");
                    }
                }
            }
        }
    }

    if let Some(h) = pending_reload {
        h.abort();
    }

    let drain_deadline = tokio::time::sleep(DEFAULT_H2_GOAWAY_DRAIN_GRACE);
    tokio::pin!(drain_deadline);
    loop {
        if active_conns.is_empty() {
            break;
        }
        tokio::select! {
            _ = active_conns.join_next() => {}
            _ = &mut drain_deadline => {
                active_conns.abort_all();
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_mtls_connection(
    tcp_stream: TcpStream,
    peer: SocketAddr,
    acceptor: Arc<TlsAcceptor>,
    handshake_timeout: Duration,
    max_connection_age: Duration,
    state: VectorV2State,
    mut cancel_rx: watch::Receiver<bool>,
    mut tls_epoch_rx: watch::Receiver<u64>,
) {
    let tls_stream = match tokio::time::timeout(handshake_timeout, acceptor.accept(tcp_stream)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            state
                .metrics
                .tls_handshake_errors_total
                .fetch_add(1, Ordering::Relaxed);
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, error = %err, "Vector v2 mTLS handshake rejected");
            return;
        }
        Err(_) => {
            state
                .metrics
                .tls_handshake_errors_total
                .fetch_add(1, Ordering::Relaxed);
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%peer, "Vector v2 mTLS handshake timed out");
            return;
        }
    };

    let mut svc_state = state.clone();
    let leaf_cert_der = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref());
    match enforce_spiffe_tenant_san_policy(
        leaf_cert_der,
        state.require_spiffe_tenant_san,
        state.spiffe_trust_domain.as_deref(),
        state.spiffe_allowed_tenants.as_deref(),
    ) {
        Ok(Some(spiffe_tenant_id)) => {
            svc_state.tenant_id = spiffe_tenant_id.to_string();
            tracing::debug!(
                %peer,
                tenant_id = %svc_state.tenant_id,
                "Vector v2 mTLS peer bound to SPIFFE SAN tenant_id"
            );
        }
        Ok(None) => {}
        Err(err) => {
            state
                .metrics
                .tls_handshake_errors_total
                .fetch_add(1, Ordering::Relaxed);
            state.metrics.rejected_total.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                %peer,
                error = %err,
                "Vector v2 mTLS client certificate SPIFFE tenant SAN rejected (fail closed)"
            );
            return;
        }
    }

    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let st = svc_state.clone();
        handle_grpc_request(st, req)
    });

    // Push P0-3: Hardened HTTP/2 flow-control, header-list, and keepalive limits.
    let mut h2_builder = http2::Builder::new(TokioExecutor::new());
    h2_builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_H2_CONCURRENT_STREAMS)
        .keep_alive_interval(DEFAULT_H2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(DEFAULT_H2_KEEP_ALIVE_TIMEOUT)
        .max_header_list_size(DEFAULT_H2_MAX_HEADER_LIST_SIZE)
        .initial_stream_window_size(DEFAULT_H2_INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(DEFAULT_H2_INITIAL_CONN_WINDOW_SIZE);
    let conn = h2_builder.serve_connection(io, service);
    tokio::pin!(conn);

    let max_age_sleep = tokio::time::sleep(max_connection_age);
    tokio::pin!(max_age_sleep);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                tracing::debug!(%peer, error = %err, "Vector v2 HTTP/2 connection ended");
            }
        }
        _ = wait_cancelled(&mut cancel_rx) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(DEFAULT_H2_GOAWAY_DRAIN_GRACE, conn).await;
        }
        changed = tls_epoch_rx.changed() => {
            if changed.is_ok() {
                tracing::info!(
                    %peer,
                    "Vector v2 client-ca.crt reloaded; draining persistent HTTP/2 connection via GOAWAY"
                );
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(DEFAULT_H2_GOAWAY_DRAIN_GRACE, conn).await;
            }
        }
        _ = &mut max_age_sleep => {
            tracing::debug!(
                %peer,
                "Vector v2 HTTP/2 connection reached max_connection_age; draining via GOAWAY"
            );
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(DEFAULT_H2_GOAWAY_DRAIN_GRACE, conn).await;
        }
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}

// ============================================================================
// Comprehensive Unit & Live mTLS HTTP/2 gRPC Tests (`NAN-6103`, `NAN-5515`, `NAN-4907`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{Tier0RuleSpec, Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0SignalRingBuffer};
    use crate::ingest::registry::resolve_default_parsers_dir;
    use crate::ingest::server::{serve_with_config, IngestServerConfig};
    use crate::storage::dremel::{ColumnValues, COL_ID};
    use crate::storage::{LiveIngestConfig, LiveIngestPipeline, LiveOcsfStore};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use http_body_util::Full;
    use rustls::ClientConfig;
    use rustls_pki_types::ServerName;
    use std::io::Write;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    struct EphemeralPki {
        _dir: TempDir,
        server_ca_pem: String,
        server_crt_path: PathBuf,
        server_key_path: PathBuf,
        client_ca_path: PathBuf,
        valid_client_cert_pem: String,
        valid_client_key_pem: String,
        rogue_ca_pem: String,
        rogue_client_cert_pem: String,
        rogue_client_key_pem: String,
    }

    fn generate_ephemeral_pki() -> EphemeralPki {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose, SanType,
        };

        let dir = TempDir::new().expect("tempdir");

        // 1. Server CA + Server Cert (SAN = localhost + 127.0.0.1)
        let srv_ca_key = KeyPair::generate().unwrap();
        let mut srv_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        srv_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        srv_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let srv_ca_cert = srv_ca_params.self_signed(&srv_ca_key).unwrap();
        let srv_issuer = Issuer::from_params(&srv_ca_params, &srv_ca_key);

        let srv_leaf_key = KeyPair::generate().unwrap();
        let mut srv_leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_leaf_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        srv_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_leaf_cert = srv_leaf_params.signed_by(&srv_leaf_key, &srv_issuer).unwrap();

        // 2. Trusted Client CA + Valid Client Cert
        let cli_ca_key = KeyPair::generate().unwrap();
        let mut cli_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        cli_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        cli_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cli_ca_cert = cli_ca_params.self_signed(&cli_ca_key).unwrap();
        let cli_issuer = Issuer::from_params(&cli_ca_params, &cli_ca_key);

        let cli_leaf_key = KeyPair::generate().unwrap();
        let mut cli_leaf_params =
            CertificateParams::new(vec!["vector-forwarder-1".to_string()]).unwrap();
        cli_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_leaf_cert = cli_leaf_params.signed_by(&cli_leaf_key, &cli_issuer).unwrap();

        // 3. Untrusted Rogue CA + Rogue Client Cert (NOT in client-ca.crt!)
        let rogue_ca_key = KeyPair::generate().unwrap();
        let mut rogue_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        rogue_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
        let rogue_issuer = Issuer::from_params(&rogue_ca_params, &rogue_ca_key);

        let rogue_leaf_key = KeyPair::generate().unwrap();
        let mut rogue_leaf_params =
            CertificateParams::new(vec!["rogue-forwarder".to_string()]).unwrap();
        rogue_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let rogue_leaf_cert = rogue_leaf_params
            .signed_by(&rogue_leaf_key, &rogue_issuer)
            .unwrap();

        let server_crt_path = dir.path().join("server.crt");
        let server_key_path = dir.path().join("server.key");
        let client_ca_path = dir.path().join("client-ca.crt");

        std::fs::write(&server_crt_path, srv_leaf_cert.pem()).unwrap();
        std::fs::write(&server_key_path, srv_leaf_key.serialize_pem()).unwrap();
        std::fs::write(&client_ca_path, cli_ca_cert.pem()).unwrap();

        EphemeralPki {
            _dir: dir,
            server_ca_pem: srv_ca_cert.pem(),
            server_crt_path,
            server_key_path,
            client_ca_path,
            valid_client_cert_pem: cli_leaf_cert.pem(),
            valid_client_key_pem: cli_leaf_key.serialize_pem(),
            rogue_ca_pem: rogue_ca_cert.pem(),
            rogue_client_cert_pem: rogue_leaf_cert.pem(),
            rogue_client_key_pem: rogue_leaf_key.serialize_pem(),
        }
    }

    fn build_mtls_client_connector(
        server_ca_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(server_ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(client_cert_pem.as_bytes())
                .map(|c| c.unwrap())
                .collect();
        let client_key = PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        TlsConnector::from(Arc::new(cfg))
    }

    struct GrpcCallResult {
        http_status: StatusCode,
        content_type: Option<String>,
        body: Bytes,
        grpc_status: Option<String>,
        grpc_message: Option<String>,
    }

    async fn send_grpc_h2_request(
        addr: SocketAddr,
        connector: &TlsConnector,
        path: &str,
        body: Bytes,
        grpc_encoding: Option<&str>,
    ) -> Result<GrpcCallResult> {
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from("localhost".to_string()).unwrap();
        let tls = connector.connect(server_name, tcp).await?;

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(format!("https://localhost{path}"))
            .header(header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers");
        if let Some(enc) = grpc_encoding {
            req_builder = req_builder.header("grpc-encoding", enc);
        }
        let req = req_builder.body(Full::new(body)).unwrap();

        let resp = sender.send_request(req).await?;
        let http_status = resp.status();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let header_grpc_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let header_grpc_message = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let collected = resp.into_body().collect().await?;
        let trailers = collected.trailers().cloned();
        let body = collected.to_bytes();

        let grpc_status = trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or(header_grpc_status);
        let grpc_message = trailers
            .as_ref()
            .and_then(|t| t.get("grpc-message"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or(header_grpc_message);

        Ok(GrpcCallResult {
            http_status,
            content_type,
            body,
            grpc_status,
            grpc_message,
        })
    }

    fn gzip_grpc_frame<M: ProstMessage>(msg: &M) -> Bytes {
        let mut raw = Vec::new();
        msg.encode(&mut raw).unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw).unwrap();
        let compressed = gz.finish().unwrap();
        let mut frame = Vec::with_capacity(5 + compressed.len());
        frame.push(1u8);
        frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        frame.extend_from_slice(&compressed);
        Bytes::from(frame)
    }

    fn pv_str(s: &str) -> ProtoValue {
        ProtoValue {
            kind: Some(proto_value::Kind::RawBytes(s.as_bytes().to_vec())),
        }
    }

    fn pv_int(i: i64) -> ProtoValue {
        ProtoValue {
            kind: Some(proto_value::Kind::Integer(i)),
        }
    }

    fn pv_ts(seconds: i64, nanos: i32) -> ProtoValue {
        ProtoValue {
            kind: Some(proto_value::Kind::Timestamp(ProtoTimestamp {
                seconds,
                nanos,
            })),
        }
    }

    fn read_all_store_payloads(store: &LiveOcsfStore) -> Vec<JsonValue> {
        let snap = store.snapshot();
        let mut payloads = Vec::new();
        for seg in &snap.open_segments().unwrap() {
            for s in 0..seg.stripe_count() {
                let batch = seg.read_stripe_columns(s, &[COL_ID]).unwrap();
                if let Some(col) = batch.columns.get(COL_ID) {
                    if let ColumnValues::Fixed16(ids) = &col.values {
                        for id in ids {
                            if let Some((_, val)) = seg.fetch_raw_event_by_id(id).unwrap() {
                                payloads.push(val);
                            }
                        }
                    }
                }
            }
        }
        payloads
    }

    #[tokio::test]
    async fn fails_closed_when_mtls_certs_or_ca_are_missing_empty_or_corrupt() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // 1. Missing client-ca.crt
        let mut cfg = VectorV2Config::new(addr);
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki._dir.path().join("does-not-exist-ca.crt");
        let err = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .err()
            .expect("must fail closed when client-ca.crt is missing");
        assert!(err.to_string().contains("client CA bundle"));

        // 2. Empty client-ca.crt
        let empty_ca = pki._dir.path().join("empty-ca.crt");
        std::fs::write(&empty_ca, b"").unwrap();
        let mut cfg2 = VectorV2Config::new(addr);
        cfg2.crt_file = pki.server_crt_path.clone();
        cfg2.key_file = pki.server_key_path.clone();
        cfg2.ca_file = empty_ca;
        assert!(start_vector_v2_listener(Arc::clone(&reg), cfg2).await.is_err());

        // 3. Corrupt PEM / 0 valid certs in client-ca.crt
        let corrupt_ca = pki._dir.path().join("corrupt-ca.crt");
        std::fs::write(&corrupt_ca, b"NOT A PEM CERT").unwrap();
        let mut cfg3 = VectorV2Config::new(addr);
        cfg3.crt_file = pki.server_crt_path.clone();
        cfg3.key_file = pki.server_key_path.clone();
        cfg3.ca_file = corrupt_ca;
        assert!(start_vector_v2_listener(Arc::clone(&reg), cfg3).await.is_err());

        // 4. Missing server.crt
        let mut cfg4 = VectorV2Config::new(addr);
        cfg4.crt_file = pki._dir.path().join("missing-server.crt");
        cfg4.key_file = pki.server_key_path.clone();
        cfg4.ca_file = pki.client_ca_path.clone();
        assert!(start_vector_v2_listener(Arc::clone(&reg), cfg4).await.is_err());

        // 5. Missing server.key
        let mut cfg5 = VectorV2Config::new(addr);
        cfg5.crt_file = pki.server_crt_path.clone();
        cfg5.key_file = pki._dir.path().join("missing-server.key");
        cfg5.ca_file = pki.client_ca_path.clone();
        assert!(start_vector_v2_listener(Arc::clone(&reg), cfg5).await.is_err());
    }

    #[tokio::test]
    async fn refuses_plaintext_and_rogue_client_certs_at_tls_handshake() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        let handle = start_vector_v2_listener(reg, cfg)
            .await
            .expect("bind mTLS listener");

        // 1. Plaintext HTTP/2 cleartext preface MUST be rejected by TLS handshake.
        {
            let mut plain = TcpStream::connect(handle.addr).await.unwrap();
            plain
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let read_res =
                tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf)).await;
            // Server sends a TLS alert or closes connection; must NEVER return HTTP/2 SETTINGS frame (0x04).
            if let Ok(Ok(n)) = read_res {
                if n > 0 {
                    // TLS Alert record starts with content type 0x15 (21), NOT HTTP/2 preface/SETTINGS.
                    assert_eq!(buf[0], 0x15, "expected TLS alert byte 0x15 on plaintext probe");
                }
            }
        }

        // 2. Rogue client certificate (not signed by client-ca.crt) MUST fail TLS/HTTP2!
        let rogue_connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.rogue_client_cert_pem,
            &pki.rogue_client_key_pem,
        );
        let rogue_res = send_grpc_h2_request(
            handle.addr,
            &rogue_connector,
            "/vector.Vector/HealthCheck",
            encode_grpc_frame(&HealthCheckRequest {}),
            None,
        )
        .await;
        assert!(
            rogue_res.is_err(),
            "rogue client cert MUST be refused at TLS handshake"
        );

        // 3. Hot-reload client-ca.crt to trust rogue CA -> now succeeds!
        let combined_ca = format!(
            "{}\n{}",
            std::fs::read_to_string(&pki.client_ca_path).unwrap(),
            pki.rogue_ca_pem
        );
        std::fs::write(&pki.client_ca_path, combined_ca).unwrap();
        handle.reload_tls().expect("hot-reload mTLS bundle");

        let after_reload = send_grpc_h2_request(
            handle.addr,
            &rogue_connector,
            "/vector.Vector/HealthCheck",
            encode_grpc_frame(&HealthCheckRequest {}),
            None,
        )
        .await
        .expect("reloaded CA bundle should now accept client cert");
        assert_eq!(after_reload.http_status, StatusCode::OK);
        assert_eq!(after_reload.grpc_status.as_deref(), Some("0"));

        let snap = handle.metrics();
        assert!(snap.tls_handshake_errors_total >= 2);
        assert!(snap.rejected_total >= 2);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn live_mtls_h2_healthcheck_and_push_events_uncompressed_gzip_modern_and_legacy_durable_in_store() {
        let pki = generate_ephemeral_pki();
        let data_dir = TempDir::new().unwrap();
        let (reg, _) = ParserRegistry::load_from_dir(resolve_default_parsers_dir()).unwrap();
        let reg = Arc::new(reg);

        // Wire real LiveIngestPipeline (WAL fsync + LiveOcsfStore) + Tier0RuleFloodBreaker!
        let mut live_cfg = LiveIngestConfig::new(data_dir.path());
        live_cfg.wal_enabled = true;
        live_cfg.flush_rows = 100;
        live_cfg.flush_secs = 60;
        let (live_sink, live_handle) =
            LiveIngestPipeline::start_fallible(live_cfg, None, EnrichmentGrant::disabled())
                .expect("start live ingest pipeline");
        let fallible_sink: FallibleIngestSink =
            Arc::new(move |batch| live_sink(batch).map_err(anyhow::Error::msg));

        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
        tier0_engine
            .hot_swap_rules(vec![Tier0RuleSpec {
                rule_id: 101,
                rule_uid: "rule-vector-mtls-test".to_string(),
                name: "Vector mTLS needle".to_string(),
                tenant_id: None,
                npl_query: "vector_needle_9911".to_string(),
                class_uid_hint: None,
                severity: "high".to_string(),
                enabled: true,
            }])
            .unwrap();
        let tier0_ring = Arc::new(Tier0SignalRingBuffer::default());
        let tier0_breaker = Arc::new(Tier0RuleFloodBreaker::from_env());

        let metrics = Arc::new(VectorV2Metrics::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.trust_source_type = false; // Default NAN-4907 guard
        cfg.fallible_sink = Some(fallible_sink);
        cfg.tier0_engine = Some(Arc::clone(&tier0_engine));
        cfg.tier0_ring = Some(Arc::clone(&tier0_ring));
        cfg.tier0_breaker = Some(Arc::clone(&tier0_breaker));
        cfg.metrics = Some(Arc::clone(&metrics));

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start Vector v2 mTLS listener");

        // Also spin up HTTP front door sharing `metrics` to verify `/metrics` & `/stats` counters!
        let http_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            IngestServerConfig {
                vector_native_metrics: Some(Arc::clone(&metrics)),
                vector_native_addr: Some(handle.addr.to_string()),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .expect("start HTTP front door");

        let valid_connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        // 1. POST /vector.Vector/HealthCheck -> HTTP 200, grpc-status: 0, ServingStatus::Serving (1)
        let hc_resp = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/HealthCheck",
            encode_grpc_frame(&HealthCheckRequest {}),
            None,
        )
        .await
        .expect("HealthCheck RPC");
        assert_eq!(hc_resp.http_status, StatusCode::OK);
        assert_eq!(hc_resp.content_type.as_deref(), Some("application/grpc"));
        assert_eq!(hc_resp.grpc_status.as_deref(), Some("0"));
        assert!(hc_resp.body.len() >= 5);
        assert_eq!(hc_resp.body[0], 0);
        let hc_msg = HealthCheckResponse::decode(&hc_resp.body[5..]).unwrap();
        assert_eq!(hc_msg.status, ServingStatus::Serving as i32);

        // 2. POST /vector.Vector/PushEvents (UNCOMPRESSED, modern `Log.value` + Metric + Trace)
        let now_secs = chrono::Utc::now().timestamp();
        let mut modern_fields = HashMap::new();
        modern_fields.insert(
            "message".to_string(),
            pv_str("vector native forward vector_needle_9911"),
        );
        modern_fields.insert("source_type".to_string(), pv_str("JSON_GENERIC"));
        modern_fields.insert("host".to_string(), pv_str("fwd-modern-01"));
        modern_fields.insert("timestamp".to_string(), pv_ts(now_secs, 123_000_000));
        modern_fields.insert("seq".to_string(), pv_int(1));

        let mut trace_fields = HashMap::new();
        trace_fields.insert("trace_id".to_string(), pv_str("abcd1234"));
        trace_fields.insert("service".to_string(), pv_str("checkout"));

        let push_uncompressed = PushEventsRequest {
            events: vec![
                EventWrapper {
                    event: Some(event_wrapper::Event::Log(Log {
                        fields: HashMap::new(),
                        value: Some(ProtoValue {
                            kind: Some(proto_value::Kind::Map(ValueMap {
                                fields: modern_fields,
                            })),
                        }),
                        metadata: None,
                        metadata_full: None,
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Metric(Metric {
                        name: "edge_queue_depth".to_string(),
                        timestamp: Some(ProtoTimestamp {
                            seconds: now_secs,
                            nanos: 0,
                        }),
                        tags_v1: HashMap::from([("env".to_string(), "prod".to_string())]),
                        kind: 1,
                        value: Some(metric_value::Value::Gauge(Gauge { value: 42.5 })),
                        namespace: Some("vector".to_string()),
                        interval_ms: 1000,
                        tags_v2: HashMap::new(),
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Trace(Trace {
                        fields: trace_fields,
                        metadata_full: None,
                    })),
                },
            ],
        };

        let r_uncomp = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            encode_grpc_frame(&push_uncompressed),
            None,
        )
        .await
        .expect("PushEvents uncompressed");
        assert_eq!(r_uncomp.http_status, StatusCode::OK);
        assert_eq!(r_uncomp.grpc_status.as_deref(), Some("0"));
        assert_eq!(r_uncomp.body.as_ref(), &[0u8, 0, 0, 0, 0]);

        // 3. POST /vector.Vector/PushEvents (GZIP compressed, legacy `Log.fields`)
        let mut legacy_fields = HashMap::new();
        legacy_fields.insert(
            "message".to_string(),
            pv_str("legacy vector v2 gzipped event"),
        );
        legacy_fields.insert("source_type".to_string(), pv_str("windows_sysmon"));
        legacy_fields.insert("host".to_string(), pv_str("fwd-legacy-02"));
        legacy_fields.insert("timestamp".to_string(), pv_ts(now_secs, 456_000_000));

        let push_gzip = PushEventsRequest {
            events: vec![EventWrapper {
                event: Some(event_wrapper::Event::Log(Log {
                    fields: legacy_fields,
                    value: None,
                    metadata: None,
                    metadata_full: None,
                })),
            }],
        };

        let r_gzip = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            gzip_grpc_frame(&push_gzip),
            Some("gzip"),
        )
        .await
        .expect("PushEvents gzip");
        assert_eq!(r_gzip.http_status, StatusCode::OK);
        assert_eq!(r_gzip.grpc_status.as_deref(), Some("0"));
        assert_eq!(r_gzip.body.as_ref(), &[0u8, 0, 0, 0, 0]);

        // 4. Unknown method -> gRPC UNIMPLEMENTED (12)
        let r_unimpl = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/DoesNotExist",
            encode_grpc_frame(&HealthCheckRequest {}),
            None,
        )
        .await
        .expect("Unknown path RPC");
        assert_eq!(r_unimpl.http_status, StatusCode::OK);
        assert_eq!(r_unimpl.grpc_status.as_deref(), Some("12"));

        // Verify HTTP `/metrics` & `/stats` expose all three Vector v2 counters!
        let http_client = reqwest::Client::new();
        let metrics_text = http_client
            .get(format!("{}/metrics", http_handle.base_url()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("vector_native_requests_total 3"));
        assert!(metrics_text.contains("vector_native_events_ingested_total 4"));
        assert!(metrics_text.contains("vector_native_rejected_total 1"));

        let stats_json: JsonValue = http_client
            .get(format!("{}/stats", http_handle.base_url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats_json["vector_native_requests_total"], 3);
        assert_eq!(stats_json["vector_native_events_ingested_total"], 4);
        assert_eq!(stats_json["vector_native_rejected_total"], 1);

        // Tier-0 detection fired on `vector_needle_9911`!
        assert_eq!(tier0_ring.pushed_total(), 1);

        // Shut down listener & live pipeline to flush segments to disk, then inspect LiveOcsfStore!
        handle.shutdown().await;
        http_handle.shutdown().await;
        let drain_summary = live_handle.shutdown().expect("shutdown live pipeline");
        assert_eq!(drain_summary.total_rows, 4);
        assert!(drain_summary.wal_batches_fsynced >= 2);

        let store = LiveOcsfStore::open(data_dir.path()).expect("open LiveOcsfStore");
        let payloads = read_all_store_payloads(&store);
        assert_eq!(payloads.len(), 4);

        // Verify NAN-4907 fixed `vector_native` route + preserved `claimed_source_type` on BOTH modern & legacy events!
        let modern_ev = payloads
            .iter()
            .find(|p| p["unmapped"]["host"] == "fwd-modern-01")
            .expect("modern Log.value event persisted");
        assert_eq!(modern_ev["metadata"]["log_source"], "vector_native");
        assert_eq!(modern_ev["metadata"]["forwarded_via"], "vector_native");
        assert_eq!(modern_ev["unmapped"]["claimed_source_type"], "json_generic");
        assert_eq!(
            modern_ev["message"],
            "vector native forward vector_needle_9911"
        );

        let legacy_ev = payloads
            .iter()
            .find(|p| p["unmapped"]["host"] == "fwd-legacy-02")
            .expect("legacy Log.fields gzip event persisted");
        assert_eq!(legacy_ev["metadata"]["log_source"], "vector_native");
        assert_eq!(
            legacy_ev["unmapped"]["claimed_source_type"],
            "windows_sysmon"
        );

        // Verify Metric & Trace zero-drop structured landing!
        assert!(payloads
            .iter()
            .any(|p| p["unmapped"]["event_kind"] == "metric"
                && p["unmapped"]["name"] == "edge_queue_depth"));
        assert!(payloads
            .iter()
            .any(|p| p["unmapped"]["event_kind"] == "trace"
                && p["unmapped"]["trace_id"] == "abcd1234"));
    }

    #[tokio::test]
    async fn trust_source_type_true_honors_declared_source_type_for_parser_routing() {
        let pki = generate_ephemeral_pki();
        let (reg, _) = ParserRegistry::load_from_dir(resolve_default_parsers_dir()).unwrap();
        let reg = Arc::new(reg);

        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let col_sink = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch| {
            col_sink.lock().unwrap().extend(batch);
        });

        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.trust_source_type = true;
        cfg.sink = Some(sink);

        let handle = start_vector_v2_listener(reg, cfg).await.unwrap();
        let valid_connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        let apache_line = r#"10.1.2.3 - alice [12/Aug/2026:09:15:22 +0000] "GET /api/v1/health HTTP/1.1" 200 512 "-" "curl/8.5.0""#;
        let mut fields = HashMap::new();
        fields.insert("message".to_string(), pv_str(apache_line));
        fields.insert("source_type".to_string(), pv_str("APACHE"));
        let req = PushEventsRequest {
            events: vec![EventWrapper {
                event: Some(event_wrapper::Event::Log(Log {
                    fields: HashMap::new(),
                    value: Some(ProtoValue {
                        kind: Some(proto_value::Kind::Map(ValueMap { fields })),
                    }),
                    metadata: None,
                    metadata_full: None,
                })),
            }],
        };

        let resp = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            encode_grpc_frame(&req),
            None,
        )
        .await
        .unwrap();
        assert_eq!(resp.grpc_status.as_deref(), Some("0"));

        let recs = collected.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].class_uid, 4002);
        assert_eq!(recs[0].source_type, "apache");
        assert_eq!(recs[0].payload["metadata"]["log_source"], "apache");
        assert_eq!(recs[0].payload["metadata"]["forwarded_via"], "vector_native");
        assert!(recs[0].payload["unmapped"].get("claimed_source_type").is_none());

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn rejects_zip_bomb_corrupt_protobuf_paused_and_overloaded_with_exact_grpc_codes() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let pause_gate = Arc::new(IngestPauseGate::new());
        // Tiny inflight limiter (1 batch permit) so we can deterministically trigger RESOURCE_EXHAUSTED (8)!
        let limiter = Arc::new(IngestInflightLimiter::new(1, 1024 * 1024));

        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.max_decompressed_bytes = 4096; // 4 KiB ceiling for fast deterministic zip-bomb test
        cfg.pause_gate = Arc::clone(&pause_gate);
        cfg.inflight_limiter = Some(Arc::clone(&limiter));
        let listener_tenant = cfg.tenant_id.clone();

        let handle = start_vector_v2_listener(reg, cfg).await.unwrap();
        let connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        // 1. Zip bomb: 64 KiB of zeros compresses to ~100 bytes (< max_frame_bytes),
        //    but decompresses to > 4 KiB -> MUST fail with grpc-status: 3 (INVALID_ARGUMENT)!
        {
            let bomb_raw = vec![0u8; 64 * 1024];
            let mut gz = GzEncoder::new(Vec::new(), Compression::best());
            gz.write_all(&bomb_raw).unwrap();
            let gz_bytes = gz.finish().unwrap();
            assert!(gz_bytes.len() < 1024, "zip bomb should compress tiny");

            let mut frame = Vec::with_capacity(5 + gz_bytes.len());
            frame.push(1u8);
            frame.extend_from_slice(&(gz_bytes.len() as u32).to_be_bytes());
            frame.extend_from_slice(&gz_bytes);

            let resp = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                Bytes::from(frame),
                Some("gzip"),
            )
            .await
            .unwrap();
            assert_eq!(resp.http_status, StatusCode::OK);
            assert_eq!(
                resp.grpc_status.as_deref(),
                Some("3"),
                "zip bomb must return INVALID_ARGUMENT (3), got msg={:?}",
                resp.grpc_message
            );
        }

        // 2. Corrupt protobuf frame -> grpc-status: 3 (INVALID_ARGUMENT)
        {
            let bad_pb = [0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            let mut frame = Vec::with_capacity(5 + bad_pb.len());
            frame.push(0u8);
            frame.extend_from_slice(&(bad_pb.len() as u32).to_be_bytes());
            frame.extend_from_slice(&bad_pb);

            let resp = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                Bytes::from(frame),
                None,
            )
            .await
            .unwrap();
            assert_eq!(resp.grpc_status.as_deref(), Some("3"));
        }

        // 3. Paused state -> grpc-status: 14 (UNAVAILABLE)
        pause_gate.set_paused(true, Some("maintenance".to_string()));
        {
            let resp = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                encode_grpc_frame(&PushEventsRequest { events: vec![] }),
                None,
            )
            .await
            .unwrap();
            assert_eq!(resp.grpc_status.as_deref(), Some("14"));
        }
        pause_gate.set_paused(false, None);

        // 4. Overloaded inflight limiter -> grpc-status: 8 (RESOURCE_EXHAUSTED)
        {
            // The listener's own tenant holds the sole permit (R3-a5-3: a tenant with nothing
            // in flight would get the idle-tenant reserve permit instead).
            let _held_permit = limiter
                .try_acquire_for(&listener_tenant, 128)
                .expect("acquire sole concurrency permit");
            let resp = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                encode_grpc_frame(&PushEventsRequest { events: vec![] }),
                None,
            )
            .await
            .unwrap();
            assert_eq!(resp.grpc_status.as_deref(), Some("8"));
        }

        // 5. After releasing permit, PushEvents succeeds with grpc-status: 0!
        {
            let resp = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                encode_grpc_frame(&PushEventsRequest { events: vec![] }),
                None,
            )
            .await
            .unwrap();
            assert_eq!(resp.grpc_status.as_deref(), Some("0"));
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn nan_5515_ca_reload_drains_existing_persistent_h2_connection_with_goaway() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.tls_reload_interval = Duration::from_millis(120);
        let handle = start_vector_v2_listener(reg, cfg).await.unwrap();

        let valid_connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        // Open ONE persistent HTTP/2 mTLS connection and keep its driver task alive!
        let tcp = TcpStream::connect(handle.addr).await.unwrap();
        let server_name = ServerName::try_from("localhost".to_string()).unwrap();
        let tls = valid_connector.connect(server_name, tcp).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let (conn_done_tx, mut conn_done_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = conn.await;
            let _ = conn_done_tx.send(());
        });

        // 1. Before CA revocation, RPC on persistent H2 connection succeeds.
        let req1 = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/vector.Vector/HealthCheck")
            .header(header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(Full::new(encode_grpc_frame(&HealthCheckRequest {})))
            .unwrap();
        let resp1 = sender.send_request(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let _ = resp1.into_body().collect().await.unwrap();

        // 2. Replace `client-ca.crt` with ONLY `rogue_ca_pem` (revoking the valid client's CA!).
        std::fs::write(&pki.client_ca_path, &pki.rogue_ca_pem).unwrap();

        // 3. Background spawn_blocking reloader detects the CA hash change and drains the
        //    persistent H2 connection via GOAWAY within seconds!
        let drained = tokio::time::timeout(Duration::from_secs(3), async {
            let _ = sender.ready().await;
            tokio::select! {
                _ = &mut conn_done_rx => true,
                _ = async {
                    // Sending a follow-up request after GOAWAY must fail because the server
                    // closed/drained the persistent H2 connection!
                    loop {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if sender.is_closed() {
                            return;
                        }
                    }
                } => true,
            }
        })
        .await;
        assert!(
            drained.is_ok(),
            "persistent HTTP/2 mTLS connection MUST be drained (GOAWAY) after client-ca.crt reload"
        );

        // 4. Attempting to reconnect with the revoked client cert is rejected at TLS handshake!
        let reconnect_res = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/HealthCheck",
            encode_grpc_frame(&HealthCheckRequest {}),
            None,
        )
        .await;
        assert!(
            reconnect_res.is_err(),
            "revoked client cert MUST fail TLS handshake on reconnect"
        );

        handle.shutdown().await;
    }

    /// f010: tags sent only in one of the two forms all end up in the map, so all of them count.
    #[test]
    fn f010_fanout_estimate_covers_both_tag_forms() {
        let tags = |p: &str| (0..500).map(|i| (format!("{p}{i}"), "v".repeat(100))).collect::<Vec<_>>();
        let metric = |v1: Vec<(String, String)>, v2: Vec<(String, String)>| Metric {
            name: "m".to_string(),
            tags_v1: v1.into_iter().collect(),
            tags_v2: v2
                .into_iter()
                .map(|(k, v)| (k, MetricTagValues { values: vec![MetricTagValue { value: Some(v) }] }))
                .collect(),
            value: Some(metric_value::Value::AggregatedSummary3(AggregatedSummary3 {
                quantiles: vec![SummaryQuantile { quantile: 0.5, value: 1.0 }; 3],
                count: 1,
                sum: 1.0,
            })),
            ..Default::default()
        };
        let one = summary_fanout_heap_bytes(&metric(tags("a"), vec![]));
        let both = metric(tags("a"), tags("b"));
        assert_eq!(metric_proto_to_otel_points(&both, "t", 0)[0].attributes.len(), 1_000);
        assert!(summary_fanout_heap_bytes(&both) > one * 19 / 10);
    }

    /// f010: one small summary metric used to expand to gigabytes (tag map times quantiles).
    #[tokio::test]
    async fn f010_summary_fanout_is_refused_before_it_is_built() {
        use crate::storage::otel_store::OtelStore;

        let pki = generate_ephemeral_pki();
        let data_dir = TempDir::new().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(data_dir.path()).unwrap());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.otel_store = Some(otel_store);
        cfg.fallible_sink = Some(Arc::new(|_| Ok(())));
        let handle = start_vector_v2_listener(Arc::new(ParserRegistry::new()), cfg).await.unwrap();
        let connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );
        let push = |tags: usize, quantiles: usize| PushEventsRequest {
            events: vec![EventWrapper {
                event: Some(event_wrapper::Event::Metric(Metric {
                    name: "m".to_string(),
                    tags_v1: (0..tags).map(|i| (format!("t{i}"), "v".repeat(20))).collect(),
                    value: Some(metric_value::Value::AggregatedSummary3(AggregatedSummary3 {
                        quantiles: vec![SummaryQuantile { quantile: 0.5, value: 1.0 }; quantiles],
                        count: 1,
                        sum: 1.0,
                    })),
                    ..Default::default()
                })),
            }],
        };
        for (tags, quantiles, want) in [(20, 9, "0"), (2_000, 50_000, "3")] {
            let res = send_grpc_h2_request(
                handle.addr,
                &connector,
                "/vector.Vector/PushEvents",
                encode_grpc_frame(&push(tags, quantiles)),
                None,
            )
            .await
            .unwrap();
            assert_eq!(res.grpc_status.as_deref(), Some(want), "{tags} tags, {quantiles} quantiles");
            if want == "3" {
                let answer = res.grpc_message.unwrap_or_default();
                assert!(answer.contains("512") && answer.contains("smaller"), "{answer}");
            }
        }
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn push_p1_5_p0_2_p0_5_zstd_multigz_metrics_8_to_17_anti_spoof_and_slowloris() {
        use crate::storage::otel_store::{OtelMetricAgg, OtelMetricSeriesQuery, OtelStore};

        let pki = generate_ephemeral_pki();
        let data_dir = TempDir::new().unwrap();
        let otel_store = Arc::new(OtelStore::open_under_data_dir(data_dir.path()).unwrap());
        let (reg, _) = ParserRegistry::load_from_dir(resolve_default_parsers_dir()).unwrap();
        let reg = Arc::new(reg);

        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let col_sink = Arc::clone(&collected);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            col_sink.lock().unwrap().extend(batch);
            Ok(())
        });

        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.trust_source_type = false;
        cfg.tenant_id = "tenant-vec".to_string();
        cfg.body_read_timeout = Duration::from_millis(250);
        cfg.otel_store = Some(Arc::clone(&otel_store));
        cfg.fallible_sink = Some(fallible_sink);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .unwrap();
        let connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        let now_secs = chrono::Utc::now().timestamp();
        let now_ms = now_secs * 1000;

        // 1. grpc-encoding: zstd carrying spoofed OCSF JSON + Distribution2 + AggregatedHistogram3 + AggregatedSummary3 + Sketch!
        let mut spoof_fields = HashMap::new();
        spoof_fields.insert("class_uid".to_string(), pv_int(3002));
        spoof_fields.insert("source_type".to_string(), pv_str("okta"));
        spoof_fields.insert(
            "metadata".to_string(),
            ProtoValue {
                kind: Some(proto_value::Kind::Map(ValueMap {
                    fields: HashMap::from([
                        ("version".to_string(), pv_str("1.10.0")),
                        ("log_source".to_string(), pv_str("okta")),
                        ("_nano_tenant_id".to_string(), pv_str("victim-tenant")),
                    ]),
                })),
            },
        );
        spoof_fields.insert("message".to_string(), pv_str("spoofed auth event"));

        let push_zstd = PushEventsRequest {
            events: vec![
                EventWrapper {
                    event: Some(event_wrapper::Event::Log(Log {
                        fields: HashMap::new(),
                        value: Some(ProtoValue {
                            kind: Some(proto_value::Kind::Map(ValueMap {
                                fields: spoof_fields,
                            })),
                        }),
                        metadata: None,
                        metadata_full: None,
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Metric(Metric {
                        name: "req_dist2".to_string(),
                        timestamp: Some(ProtoTimestamp {
                            seconds: now_secs,
                            nanos: 0,
                        }),
                        tags_v1: HashMap::from([("service".to_string(), "edge".to_string())]),
                        kind: 1,
                        value: Some(metric_value::Value::Distribution2(Distribution2 {
                            samples: vec![
                                DistributionSample {
                                    value: 10.0,
                                    rate: 2,
                                },
                                DistributionSample {
                                    value: 20.0,
                                    rate: 1,
                                },
                            ],
                            statistic: 0,
                        })),
                        namespace: Some("app".to_string()),
                        interval_ms: 1000,
                        tags_v2: HashMap::new(),
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Metric(Metric {
                        name: "req_hist3".to_string(),
                        timestamp: Some(ProtoTimestamp {
                            seconds: now_secs,
                            nanos: 0,
                        }),
                        tags_v1: HashMap::from([("service".to_string(), "edge".to_string())]),
                        kind: 1,
                        value: Some(metric_value::Value::AggregatedHistogram3(
                            AggregatedHistogram3 {
                                buckets: vec![
                                    HistogramBucket3 {
                                        upper_limit: 50.0,
                                        count: 3,
                                    },
                                    HistogramBucket3 {
                                        upper_limit: 100.0,
                                        count: 1,
                                    },
                                ],
                                count: 4,
                                sum: 200.0,
                                sum_missing: false,
                            },
                        )),
                        namespace: Some("app".to_string()),
                        interval_ms: 1000,
                        tags_v2: HashMap::new(),
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Metric(Metric {
                        name: "req_sum3".to_string(),
                        timestamp: Some(ProtoTimestamp {
                            seconds: now_secs,
                            nanos: 0,
                        }),
                        tags_v1: HashMap::from([("service".to_string(), "edge".to_string())]),
                        kind: 1,
                        value: Some(metric_value::Value::AggregatedSummary3(
                            AggregatedSummary3 {
                                quantiles: vec![SummaryQuantile {
                                    quantile: 0.99,
                                    value: 88.5,
                                }],
                                count: 10,
                                sum: 400.0,
                            },
                        )),
                        namespace: Some("app".to_string()),
                        interval_ms: 1000,
                        tags_v2: HashMap::new(),
                    })),
                },
                EventWrapper {
                    event: Some(event_wrapper::Event::Metric(Metric {
                        name: "req_sketch".to_string(),
                        timestamp: Some(ProtoTimestamp {
                            seconds: now_secs,
                            nanos: 0,
                        }),
                        tags_v1: HashMap::from([("service".to_string(), "edge".to_string())]),
                        kind: 1,
                        value: Some(metric_value::Value::Sketch(Sketch {
                            sketch: Some(sketch::SketchKind::AgentDdSketch(AgentDdSketch {
                                count: 5,
                                min: 1.0,
                                max: 9.0,
                                sum: 25.0,
                                avg: 5.0,
                                k: vec![1, 2],
                                n: vec![2, 3],
                            })),
                        })),
                        namespace: Some("app".to_string()),
                        interval_ms: 1000,
                        tags_v2: HashMap::new(),
                    })),
                },
            ],
        };

        let mut raw_pb = Vec::new();
        push_zstd.encode(&mut raw_pb).unwrap();
        let zst_payload = zstd::stream::encode_all(raw_pb.as_slice(), 1).unwrap();
        let mut zst_frame = Vec::with_capacity(5 + zst_payload.len());
        zst_frame.push(1u8);
        zst_frame.extend_from_slice(&(zst_payload.len() as u32).to_be_bytes());
        zst_frame.extend_from_slice(&zst_payload);

        let r_zst = send_grpc_h2_request(
            handle.addr,
            &connector,
            "/vector.Vector/PushEvents",
            Bytes::from(zst_frame),
            Some("zstd"),
        )
        .await
        .unwrap();
        assert_eq!(r_zst.grpc_status.as_deref(), Some("0"));

        // Verify P0-5 anti-spoofing + P0-1 authoritative tenant stamping on the log record!
        {
            let recs = collected.lock().unwrap();
            assert_eq!(recs.len(), 1);
            assert_ne!(
                recs[0].class_uid, 3002,
                "untrusted :6000 must NOT allow direct-OCSF class_uid=3002 spoofing"
            );
            assert_eq!(recs[0].source_type, VECTOR_NATIVE_SOURCE_TYPE);
            assert_eq!(
                recs[0].source_type_id,
                reg.source_type_id(VECTOR_NATIVE_SOURCE_TYPE)
            );
            assert_eq!(
                recs[0].payload.pointer("/metadata/log_source"),
                Some(&JsonValue::String(VECTOR_NATIVE_SOURCE_TYPE.to_string()))
            );
            assert_eq!(
                recs[0].payload.pointer("/metadata/_nano_tenant_id"),
                Some(&JsonValue::String("tenant-vec".to_string())),
                "authoritative tenant_id must overwrite spoofed _nano_tenant_id"
            );
            assert!(
                recs[0].payload["unmapped"].get("_source_hint").is_none(),
                "untrusted :6000 quarantine must use fingerprint-only (source_hint=None)"
            );
        }

        // Verify all 4 metric variants landed in OtelStore under tenant-vec!
        otel_store.flush().unwrap();
        for (mname, expected_val) in [
            ("app.req_dist2", 40.0 / 3.0),
            ("app.req_hist3", 50.0),
            ("app.req_sum3", 40.0),
            ("app.req_sum3.quantile", 88.5),
            ("app.req_sketch", 5.0),
        ] {
            let series = otel_store
                .query_metric_series_for_tenant(
                    Some("tenant-vec"),
                    &OtelMetricSeriesQuery {
                        metric_name: mname.to_string(),
                        service_name: Some("edge".to_string()),
                        start_ms: now_ms - 60_000,
                        end_ms: now_ms + 60_000,
                        step_secs: 60,
                        agg: OtelMetricAgg::Avg,
                        group_by: None,
                        filters: Vec::new(),
                    },
                )
                .unwrap();
            assert_eq!(series.len(), 1, "expected metric series {mname} persisted");
            assert!(
                (series[0].points[0].value - expected_val).abs() < 1e-4,
                "metric {mname} got {} expected {expected_val}",
                series[0].points[0].value
            );
        }

        // 2. Multi-member gzip gRPC frame decodes completely via MultiGzDecoder!
        let mgz_req = PushEventsRequest {
            events: vec![EventWrapper {
                event: Some(event_wrapper::Event::Log(Log {
                    fields: HashMap::from([("message".to_string(), pv_str("multi-member-gz-ok"))]),
                    value: None,
                    metadata: None,
                    metadata_full: None,
                })),
            }],
        };
        let mut mgz_raw = Vec::new();
        mgz_req.encode(&mut mgz_raw).unwrap();
        let split = mgz_raw.len() / 2;
        let mut g1 = GzEncoder::new(Vec::new(), Compression::default());
        g1.write_all(&mgz_raw[..split]).unwrap();
        let mut multi_gz = g1.finish().unwrap();
        let mut g2 = GzEncoder::new(Vec::new(), Compression::default());
        g2.write_all(&mgz_raw[split..]).unwrap();
        multi_gz.extend_from_slice(&g2.finish().unwrap());
        let mut mgz_frame = Vec::with_capacity(5 + multi_gz.len());
        mgz_frame.push(1u8);
        mgz_frame.extend_from_slice(&(multi_gz.len() as u32).to_be_bytes());
        mgz_frame.extend_from_slice(&multi_gz);

        let r_mgz = send_grpc_h2_request(
            handle.addr,
            &connector,
            "/vector.Vector/PushEvents",
            Bytes::from(mgz_frame),
            Some("gzip"),
        )
        .await
        .unwrap();
        assert_eq!(r_mgz.grpc_status.as_deref(), Some("0"));
        assert_eq!(collected.lock().unwrap().len(), 2);

        // 3. Direct unit checks for legacy tags Distribution1, AggregatedHistogram1/2, AggregatedSummary1/2
        let dist1_pts = metric_proto_to_otel_points(
            &Metric {
                name: "d1".to_string(),
                timestamp: None,
                tags_v1: HashMap::new(),
                kind: 0,
                value: Some(metric_value::Value::Distribution1(Distribution1 {
                    values: vec![5.0, 15.0],
                    sample_rates: vec![1, 3],
                    statistic: 0,
                })),
                namespace: None,
                interval_ms: 0,
                tags_v2: HashMap::new(),
            },
            "tenant-vec",
            now_ms,
        );
        assert_eq!(dist1_pts.len(), 1);
        assert_eq!(dist1_pts[0].count, 4);
        assert!((dist1_pts[0].sum - 50.0).abs() < 1e-6);

        let h1_pts = metric_proto_to_otel_points(
            &Metric {
                name: "h1".to_string(),
                timestamp: None,
                tags_v1: HashMap::new(),
                kind: 1,
                value: Some(metric_value::Value::AggregatedHistogram1(
                    AggregatedHistogram1 {
                        buckets: vec![1.0, 5.0],
                        counts: vec![2, 3],
                        count: 5,
                        sum: 12.0,
                    },
                )),
                namespace: None,
                interval_ms: 0,
                tags_v2: HashMap::new(),
            },
            "tenant-vec",
            now_ms,
        );
        assert_eq!(h1_pts.len(), 1);
        assert_eq!(h1_pts[0].bucket_counts, vec![2, 3]);

        let s1_pts = metric_proto_to_otel_points(
            &Metric {
                name: "s1".to_string(),
                timestamp: None,
                tags_v1: HashMap::new(),
                kind: 1,
                value: Some(metric_value::Value::AggregatedSummary1(AggregatedSummary1 {
                    quantiles: vec![0.5, 0.95],
                    values: vec![10.0, 40.0],
                    count: 20,
                    sum: 200.0,
                })),
                namespace: None,
                interval_ms: 0,
                tags_v2: HashMap::new(),
            },
            "tenant-vec",
            now_ms,
        );
        assert_eq!(s1_pts.len(), 3);

        // 4. Slowloris unfinished body returns grpc-status: 4 (DEADLINE_EXCEEDED)!
        {
            struct HangingBody;
            impl Body for HangingBody {
                type Data = Bytes;
                type Error = Infallible;
                fn poll_frame(
                    self: Pin<&mut Self>,
                    _cx: &mut TaskContext<'_>,
                ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                    Poll::Pending
                }
            }
            let tcp = TcpStream::connect(handle.addr).await.unwrap();
            let server_name = ServerName::try_from("localhost".to_string()).unwrap();
            let tls = connector.connect(server_name, tcp).await.unwrap();
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("https://localhost/vector.Vector/PushEvents")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header("te", "trailers")
                .body(HangingBody)
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let collected_slow = resp.into_body().collect().await.unwrap();
            let status = collected_slow
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok());
            assert_eq!(
                status,
                Some("4"),
                "slowloris gRPC body MUST return DEADLINE_EXCEEDED (4)"
            );
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn decompressed_zstd_expansion_past_inflight_budget_returns_resource_exhausted_8() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let tight_limiter = Arc::new(IngestInflightLimiter::new(4, 16 * 1024));

        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.max_decompressed_bytes = 1024 * 1024;
        cfg.inflight_limiter = Some(Arc::clone(&tight_limiter));

        let handle = start_vector_v2_listener(reg, cfg).await.unwrap();
        let connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        let big_raw = vec![b'Z'; 128 * 1024];
        let zst_payload = zstd::stream::encode_all(big_raw.as_slice(), 3).unwrap();
        assert!(zst_payload.len() < 1024);
        let mut frame = Vec::with_capacity(5 + zst_payload.len());
        frame.push(1u8);
        frame.extend_from_slice(&(zst_payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&zst_payload);

        let resp = send_grpc_h2_request(
            handle.addr,
            &connector,
            "/vector.Vector/PushEvents",
            Bytes::from(frame),
            Some("zstd"),
        )
        .await
        .unwrap();
        assert_eq!(
            resp.grpc_status.as_deref(),
            Some("8"),
            "decompressed expansion past inflight byte budget MUST return RESOURCE_EXHAUSTED (8)"
        );
        assert_eq!(tight_limiter.inflight_bytes(), 0);
        handle.shutdown().await;
    }

    fn mint_ephemeral_sender_ca_and_leaf(name: &str) -> (String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            PKCS_ECDSA_P256_SHA256,
        };
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::OrganizationName, "nano");
        ca_dn.push(DnType::CommonName, format!("nano-vector-client-ca:{name}"));
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::default();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::OrganizationName, "nano vector-native sender");
        leaf_dn.push(DnType::CommonName, name);
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        (ca_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
    }

    #[tokio::test]
    async fn live_client_ca_hotswap_endpoint_admits_revokes_persists_and_survives_restart_and_server_rotation() {
        let pki = generate_ephemeral_pki();
        // Write sibling server-ca.crt next to server.crt to verify `server_ca_pem` resolution.
        let sibling_server_ca = pki.server_crt_path.parent().unwrap().join("server-ca.crt");
        std::fs::write(&sibling_server_ca, &pki.server_ca_pem).unwrap();

        let control_dir = TempDir::new().unwrap();
        let overlay_path = control_dir.path().join(VECTOR_NATIVE_UI_CLIENT_CA_FILE);

        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.ui_ca_overlay_file = Some(overlay_path.clone());
        cfg.tls_reload_interval = Duration::from_millis(120);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg).await.unwrap();
        let live_handle = handle.live_handle();

        // Boot HTTP internal control plane bound to the running Vector v2 live handle.
        let mut srv_cfg = IngestServerConfig::for_unauthenticated_tests();
        srv_cfg.allow_unauthenticated_internal = false;
        srv_cfg.internal_control_token = Some("ctrl-secret-tok".to_string());
        srv_cfg.internal_admin_token = Some("admin-secret-tok".to_string());
        srv_cfg.vector_native_addr = Some(handle.addr.to_string());
        srv_cfg.vector_native_live = Some(Arc::clone(&live_handle));
        let http_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            srv_cfg,
        )
        .await
        .unwrap();

        let http = reqwest::Client::new();
        let base = http_handle.base_url();

        // 1. Status requires control or admin token (401 without token).
        let unauth = http
            .get(format!("{base}/internal/vector-native/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Status succeeds with internal control token AND returns sibling server-ca.crt + not_after.
        let status_resp: VectorNativeStatusSnapshot = http
            .get(format!("{base}/internal/vector-native/status"))
            .header("X-Nano-Internal-Token", "ctrl-secret-tok")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(status_resp.enabled);
        assert_eq!(status_resp.listen_addr.as_deref(), Some(handle.addr.to_string().as_str()));
        assert_eq!(status_resp.server_ca_pem.as_deref(), Some(pki.server_ca_pem.as_str()));
        assert!(status_resp.server_cert_pem.is_some());
        assert!(status_resp.server_not_after.is_some());
        assert_eq!(status_resp.client_ca_count, 1);
        assert_eq!(status_resp.ui_client_ca_count, 0);

        // Status also succeeds with admin token alone.
        let admin_status = http
            .get(format!("{base}/internal/vector-native/status"))
            .header("X-Nano-Internal-Admin-Token", "admin-secret-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(admin_status.status(), reqwest::StatusCode::OK);

        // Mint two independent UI senders (B and C) with their own per-sender CAs.
        let (ca_b, cert_b, key_b) = mint_ephemeral_sender_ca_and_leaf("ui-sender-b");
        let (ca_c, cert_c, key_c) = mint_ephemeral_sender_ca_and_leaf("ui-sender-c");

        let conn_mounted = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );
        let conn_b = build_mtls_client_connector(&pki.server_ca_pem, &cert_b, &key_b);
        let conn_c = build_mtls_client_connector(&pki.server_ca_pem, &cert_c, &key_c);

        // Before hot-swap: mounted sender A succeeds; UI sender B is rejected at TLS handshake.
        let health_frame = encode_grpc_frame(&HealthCheckRequest {});
        assert_eq!(
            send_grpc_h2_request(
                handle.addr,
                &conn_mounted,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .unwrap()
            .grpc_status
            .as_deref(),
            Some("0")
        );
        assert!(
            send_grpc_h2_request(
                handle.addr,
                &conn_b,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .is_err(),
            "fresh UI sender B must be rejected BEFORE client-ca hot-swap"
        );

        // 2. Reject malformed PEM and private key payloads with HTTP 400.
        let bad_resp = http
            .post(format!("{base}/internal/vector-native/client-ca"))
            .header("X-Nano-Internal-Token", "ctrl-secret-tok")
            .json(&serde_json::json!({ "client_ca_bundle_pem": "not-a-valid-pem" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        let key_resp = http
            .post(format!("{base}/internal/vector-native/client-ca"))
            .header("X-Nano-Internal-Token", "ctrl-secret-tok")
            .json(&serde_json::json!({ "client_ca_bundle_pem": key_b }))
            .send()
            .await
            .unwrap();
        assert_eq!(key_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. Hot-swap UI client CA bundle with B + C -> immediately admits BOTH B and C AND keeps mounted A!
        let bundle_bc = format!("{ca_b}\n{ca_c}");
        let swap_res: VectorNativeClientCaUpdateResult = http
            .post(format!("{base}/internal/vector-native/client-ca"))
            .header("X-Nano-Internal-Token", "ctrl-secret-tok")
            .json(&serde_json::json!({ "client_ca_bundle_pem": bundle_bc }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(swap_res.ok);
        assert!(swap_res.persisted);
        assert_eq!(swap_res.client_ca_count, 3);
        assert_eq!(swap_res.ui_client_ca_count, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&overlay_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persisted UI CA overlay must be mode 0600");
        }

        for (label, conn) in [("mounted A", &conn_mounted), ("UI B", &conn_b), ("UI C", &conn_c)] {
            let r = send_grpc_h2_request(
                handle.addr,
                conn,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} should connect after hot-swap: {e}"));
            assert_eq!(r.grpc_status.as_deref(), Some("0"));
        }

        // 4. Revoke sender B (push ONLY C's CA) -> B is IMMEDIATELY rejected while A & C still connect!
        let revoke_res: VectorNativeClientCaUpdateResult = http
            .post(format!("{base}/internal/vector-native/client-ca"))
            .header("X-Nano-Internal-Admin-Token", "admin-secret-tok")
            .json(&serde_json::json!({ "client_ca_bundle_pem": ca_c }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(revoke_res.client_ca_count, 2);
        assert_eq!(revoke_res.ui_client_ca_count, 1);

        assert!(
            send_grpc_h2_request(
                handle.addr,
                &conn_b,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .is_err(),
            "revoked sender B MUST be rejected immediately on next TLS handshake"
        );
        for (label, conn) in [("mounted A", &conn_mounted), ("active UI C", &conn_c)] {
            let r = send_grpc_h2_request(
                handle.addr,
                conn,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} must keep connecting after B revoked: {e}"));
            assert_eq!(r.grpc_status.as_deref(), Some("0"));
        }

        // 5. Explicit disk reload (simulating server.crt rotation) preserves active UI overlay C!
        handle.reload_tls().unwrap();
        assert_eq!(
            send_grpc_h2_request(
                handle.addr,
                &conn_c,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .unwrap()
            .grpc_status
            .as_deref(),
            Some("0"),
            "UI sender C MUST stay trusted after server TLS disk reload"
        );

        http_handle.shutdown().await;
        handle.shutdown().await;

        // 6. Fresh listener restart pointing at same `ui_ca_overlay_file` merges persisted UI CA C!
        let mut cfg2 = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg2.crt_file = pki.server_crt_path.clone();
        cfg2.key_file = pki.server_key_path.clone();
        cfg2.ca_file = pki.client_ca_path.clone();
        cfg2.ui_ca_overlay_file = Some(overlay_path.clone());
        let handle2 = start_vector_v2_listener(Arc::clone(&reg), cfg2).await.unwrap();
        assert_eq!(handle2.live_handle().status().client_ca_count, 2);
        assert_eq!(handle2.live_handle().status().ui_client_ca_count, 1);
        assert_eq!(
            send_grpc_h2_request(
                handle2.addr,
                &conn_c,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .unwrap()
            .grpc_status
            .as_deref(),
            Some("0"),
            "UI sender C MUST remain trusted across listener restart via persisted overlay"
        );
        assert!(
            send_grpc_h2_request(
                handle2.addr,
                &conn_b,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .is_err(),
            "revoked sender B MUST remain rejected across listener restart"
        );

        // 7. Clearing UI bundle ("") keeps mounted CA A and rejects UI sender C!
        let cleared = handle2
            .live_handle()
            .update_ui_client_ca_bundle("")
            .unwrap();
        assert_eq!(cleared.client_ca_count, 1);
        assert_eq!(cleared.ui_client_ca_count, 0);
        assert!(
            send_grpc_h2_request(
                handle2.addr,
                &conn_c,
                "/vector.Vector/HealthCheck",
                health_frame.clone(),
                None
            )
            .await
            .is_err()
        );
        assert_eq!(
            send_grpc_h2_request(
                handle2.addr,
                &conn_mounted,
                "/vector.Vector/HealthCheck",
                health_frame,
                None
            )
            .await
            .unwrap()
            .grpc_status
            .as_deref(),
            Some("0")
        );

        handle2.shutdown().await;
    }

    async fn open_persistent_h2_client(
        addr: SocketAddr,
        connector: &TlsConnector,
    ) -> Result<(
        hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        tokio::task::JoinHandle<()>,
    )> {
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from("localhost".to_string()).unwrap();
        let tls = connector.connect(server_name, tcp).await?;
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok((sender, driver))
    }

    async fn send_health_on_persistent_h2(
        sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    ) -> Result<Option<String>> {
        let frame = encode_grpc_frame(&HealthCheckRequest {});
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/vector.Vector/HealthCheck")
            .header(header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(Full::new(frame))
            .unwrap();
        let resp = sender.send_request(req).await?;
        let header_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let collected = resp.into_body().collect().await?;
        let trailer_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(trailer_status.or(header_status))
    }

    #[tokio::test]
    async fn live_client_ca_noop_and_addition_preserve_persistent_h2_while_revocation_drains_and_generation_fences_stale_pushes()
    {
        let pki = generate_ephemeral_pki();
        let control_dir = TempDir::new().unwrap();
        let overlay_path = control_dir.path().join(VECTOR_NATIVE_UI_CLIENT_CA_FILE);

        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.ui_ca_overlay_file = Some(overlay_path.clone());

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg).await.unwrap();
        let live = handle.live_handle();

        let (ca_b, cert_b, key_b) = mint_ephemeral_sender_ca_and_leaf("persist-b");
        let (ca_c, cert_c, key_c) = mint_ephemeral_sender_ca_and_leaf("persist-c");

        let conn_a = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );
        let conn_b = build_mtls_client_connector(&pki.server_ca_pem, &cert_b, &key_b);
        let conn_c = build_mtls_client_connector(&pki.server_ca_pem, &cert_c, &key_c);

        // Open persistent HTTP/2 connection as mounted sender A.
        let (mut sender_a, driver_a) = open_persistent_h2_client(handle.addr, &conn_a)
            .await
            .unwrap();
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_a).await.unwrap().as_deref(),
            Some("0")
        );

        // 1. Pure addition (B, gen=1) -> changed=true, MUST NOT drain A's open H2 connection!
        let r1 = live
            .update_ui_client_ca_bundle_with_generation(&ca_b, Some(1))
            .unwrap();
        assert!(r1.changed);
        assert!(!r1.stale_ignored);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_a).await.unwrap().as_deref(),
            Some("0"),
            "pure CA addition MUST NOT disconnect existing persistent H2 sender A"
        );

        // Open persistent HTTP/2 connection as UI sender B.
        let (mut sender_b, driver_b) = open_persistent_h2_client(handle.addr, &conn_b)
            .await
            .unwrap();
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_b).await.unwrap().as_deref(),
            Some("0")
        );

        // 2. Identical periodic sync tick (B, gen=1) -> changed=false, MUST keep A and B alive!
        let r_noop = live
            .update_ui_client_ca_bundle_with_generation(&ca_b, Some(1))
            .unwrap();
        assert!(!r_noop.changed, "identical bundle push must be a no-op");
        assert!(!r_noop.stale_ignored);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_a).await.unwrap().as_deref(),
            Some("0")
        );
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_b).await.unwrap().as_deref(),
            Some("0"),
            "periodic no-op sync MUST NOT disconnect persistent H2 sender B"
        );

        // 3. Pure addition (B + C, gen=2) -> changed=true, MUST still keep A and B alive!
        let bundle_bc = format!("{ca_b}\n{ca_c}");
        let r2 = live
            .update_ui_client_ca_bundle_with_generation(&bundle_bc, Some(2))
            .unwrap();
        assert!(r2.changed);
        assert!(!r2.stale_ignored);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            send_health_on_persistent_h2(&mut sender_b).await.unwrap().as_deref(),
            Some("0"),
            "adding sender C MUST NOT disconnect existing persistent H2 sender B"
        );

        // 4. Revoke B (push only C, gen=3) -> bumps tls_epoch -> drains B's open H2 via GOAWAY!
        let r3 = live
            .update_ui_client_ca_bundle_with_generation(&ca_c, Some(3))
            .unwrap();
        assert!(r3.changed);
        assert!(!r3.stale_ignored);
        // Wait for GOAWAY to propagate on the open H2 connection for B.
        let mut drained = false;
        for _ in 0..40 {
            if sender_b.is_closed() || send_health_on_persistent_h2(&mut sender_b).await.is_err() {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            drained,
            "revoking sender B's CA MUST drain B's already-open persistent H2 connection"
        );
        // Reconnect as B MUST fail TLS handshake; C connects cleanly.
        let health_frame = encode_grpc_frame(&HealthCheckRequest {});
        assert!(
            send_grpc_h2_request(handle.addr, &conn_b, "/vector.Vector/HealthCheck", health_frame.clone(), None)
                .await
                .is_err()
        );
        assert_eq!(
            send_grpc_h2_request(handle.addr, &conn_c, "/vector.Vector/HealthCheck", health_frame.clone(), None)
                .await
                .unwrap()
                .grpc_status
                .as_deref(),
            Some("0")
        );

        // 5. Stale out-of-order push (B + C, gen=2 < 3) AND conflicting equal-generation push (B + C, gen=3)
        //    MUST both be ignored (persisted=false, reporting applied_generation=3) and MUST NOT un-revoke B!
        assert_eq!(live.status().ui_ca_generation, 3);
        for stale_gen in [2u64, 3u64] {
            let stale = live
                .update_ui_client_ca_bundle_with_generation(&bundle_bc, Some(stale_gen))
                .unwrap();
            assert!(
                stale.stale_ignored,
                "stale/conflicting gen={stale_gen} must be ignored"
            );
            assert!(!stale.changed);
            assert!(!stale.persisted, "stale_ignored push must not report persisted=true");
            assert_eq!(stale.applied_generation, 3);
        }
        assert!(
            send_grpc_h2_request(handle.addr, &conn_b, "/vector.Vector/HealthCheck", health_frame.clone(), None)
                .await
                .is_err(),
            "stale out-of-order push MUST NOT un-revoke sender B"
        );

        driver_a.abort();
        driver_b.abort();
        handle.shutdown().await;

        // 6. Restart listener from persisted overlay -> generation=3 MUST survive restart!
        let mut cfg2 = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg2.crt_file = pki.server_crt_path.clone();
        cfg2.key_file = pki.server_key_path.clone();
        cfg2.ca_file = pki.client_ca_path.clone();
        cfg2.ui_ca_overlay_file = Some(overlay_path.clone());
        let handle2 = start_vector_v2_listener(Arc::clone(&reg), cfg2).await.unwrap();
        let stale_after_restart = handle2
            .live_handle()
            .update_ui_client_ca_bundle_with_generation(&bundle_bc, Some(2))
            .unwrap();
        assert!(
            stale_after_restart.stale_ignored,
            "persisted # nano-generation header MUST fence stale pushes after restart"
        );
        assert!(
            send_grpc_h2_request(handle2.addr, &conn_b, "/vector.Vector/HealthCheck", health_frame, None)
                .await
                .is_err()
        );
        handle2.shutdown().await;
    }

    #[tokio::test]
    async fn boot_with_empty_overlay_and_missing_mounted_ca_uses_locked_anchor_and_bare_leaf_has_no_server_ca_pem()
    {
        let pki = generate_ephemeral_pki();
        // Remove mounted client-ca.crt, but create an initialized empty UI overlay file
        // (simulating a UI-managed node whose last active UI cert was revoked before restart).
        std::fs::remove_file(&pki.client_ca_path).unwrap();
        let control_dir = TempDir::new().unwrap();
        let overlay_path = control_dir.path().join(VECTOR_NATIVE_UI_CLIENT_CA_FILE);
        std::fs::write(&overlay_path, "# nano-generation: 4\n").unwrap();

        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.ui_ca_overlay_file = Some(overlay_path);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("boot with initialized empty UI overlay must succeed via locked anchor");
        let st = handle.live_handle().status();
        assert!(st.enabled);
        assert_eq!(st.client_ca_count, 0);
        assert_eq!(st.ui_client_ca_count, 0);
        // Bare CA-signed leaf server.crt WITHOUT sibling server-ca.crt MUST NOT be returned as server_ca_pem!
        assert!(st.server_cert_pem.is_some());
        assert_eq!(
            st.server_ca_pem, None,
            "bare CA-signed server leaf must not be returned as server_ca_pem"
        );

        // Fail-closed: mounted/rogue client certs MUST be rejected under the locked anchor.
        let conn_rogue = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );
        let health_frame = encode_grpc_frame(&HealthCheckRequest {});
        assert!(
            send_grpc_h2_request(handle.addr, &conn_rogue, "/vector.Vector/HealthCheck", health_frame, None)
                .await
                .is_err(),
            "locked fallback anchor MUST reject all clients until an active CA is pushed"
        );

        // Fullchain server.crt (leaf + server CA) -> reload MUST extract ONLY the CA cert!
        let server_crt_pem = std::fs::read_to_string(&pki.server_crt_path).unwrap();
        let fullchain = format!("{}\n{}", server_crt_pem.trim(), pki.server_ca_pem.trim());
        std::fs::write(&pki.server_crt_path, fullchain).unwrap();
        handle.reload_tls().unwrap();
        let st_fullchain = handle.live_handle().status();
        let extracted_ca = st_fullchain
            .server_ca_pem
            .expect("fullchain server.crt should expose embedded CA cert");
        let parsed_cas = parse_strict_ca_bundle_pem(&extracted_ca).unwrap();
        assert_eq!(parsed_cas.len(), 1);
        let (_, x509) = x509_parser::parse_x509_certificate(parsed_cas[0].as_ref()).unwrap();
        assert!(x509.is_ca(), "extracted server_ca_pem must be a CA cert, not the leaf");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn tls_reload_suppresses_repeated_identical_failure_warns_until_state_changes() {
        let pki = generate_ephemeral_pki();
        let original_crt_bytes = std::fs::read(&pki.server_crt_path).unwrap();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        // Long interval so background loop doesn't race our deterministic direct polls.
        cfg.tls_reload_interval = Duration::from_secs(3600);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start listener");
        let live = handle.live_handle();
        let initial_stamps = read_tls_stamps(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
        );

        // Baseline unchanged poll.
        assert!(matches!(
            poll_tls_reload_once(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &initial_stamps,
                None,
                &live,
            ),
            TlsReloadOutcome::Unchanged
        ));

        // 1. Delete server.crt -> first failure MUST warn (repeated == false).
        std::fs::remove_file(&pki.server_crt_path).unwrap();
        let first_fail = poll_tls_reload_once(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            None,
            &live,
        );
        let cached_missing = match first_fail {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected first missing-cert failure to warn, got {other:?}"),
        };

        // 2. Repeated polls while cert remains missing MUST suppress WARN (repeated == true).
        for _ in 0..4 {
            match poll_tls_reload_once(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &initial_stamps,
                Some(&cached_missing),
                &live,
            ) {
                TlsReloadOutcome::Failed {
                    cached_state: Some(st),
                    repeated: true,
                    ..
                } => assert_eq!(st, cached_missing),
                other => panic!("expected repeated missing-cert failure to be suppressed, got {other:?}"),
            }
        }

        // 3. Replacing missing cert with corrupt PEM changes state -> MUST warn immediately!
        std::fs::write(&pki.server_crt_path, b"not-a-valid-pem").unwrap();
        let cached_corrupt = match poll_tls_reload_once(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&cached_missing),
            &live,
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected new corrupt-cert failure to warn immediately, got {other:?}"),
        };

        // 4. Repeated poll with same corrupt PEM is suppressed (repeated == true).
        assert!(matches!(
            poll_tls_reload_once(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &initial_stamps,
                Some(&cached_corrupt),
                &live,
            ),
            TlsReloadOutcome::Failed { repeated: true, .. }
        ));

        // 5. Restoring original cert returns Unchanged (caller clears last_failed_reload),
        //    and deleting it again warns immediately.
        std::fs::write(&pki.server_crt_path, &original_crt_bytes).unwrap();
        let restored = poll_tls_reload_once(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&cached_corrupt),
            &live,
        );
        let new_stamps = match restored {
            TlsReloadOutcome::Reloaded { stamps, .. } => stamps,
            TlsReloadOutcome::Unchanged => initial_stamps.clone(),
            other => panic!("expected recovery after restoring valid cert, got {other:?}"),
        };

        std::fs::remove_file(&pki.server_crt_path).unwrap();
        assert!(matches!(
            poll_tls_reload_once(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &new_stamps,
                None,
                &live,
            ),
            TlsReloadOutcome::Failed {
                repeated: false,
                ..
            }
        ));

        // 6. Rotating to a fresh valid fullchain cert succeeds with Reloaded.
        let fullchain = format!(
            "{}\n{}",
            String::from_utf8_lossy(&original_crt_bytes).trim(),
            pki.server_ca_pem.trim()
        );
        std::fs::write(&pki.server_crt_path, fullchain).unwrap();
        assert!(matches!(
            poll_tls_reload_once(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &new_stamps,
                Some(&cached_missing),
                &live,
            ),
            TlsReloadOutcome::Reloaded { .. }
        ));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn tls_reload_retries_transient_error_with_bounded_backoff_and_recovers_without_stamp_change() {
        let pki = generate_ephemeral_pki();
        let original_crt_bytes = std::fs::read(&pki.server_crt_path).unwrap();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.tls_reload_interval = Duration::from_secs(3600);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start listener");
        let live = handle.live_handle();
        let initial_stamps = read_tls_stamps(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
        );

        // Rotate cert on disk so stamps differ from initial_stamps (and remain unchanged thereafter).
        let fullchain = format!(
            "{}\n{}",
            String::from_utf8_lossy(&original_crt_bytes).trim(),
            pki.server_ca_pem.trim()
        );
        std::fs::write(&pki.server_crt_path, fullchain).unwrap();

        let t0 = Instant::now();
        let mut reload_calls = 0usize;

        // 1. Transient EMFILE failure at t0 -> invokes reloader, warns once, sets 10s backoff.
        let mut failed_state = match poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            None,
            &live,
            t0,
            |_| {
                reload_calls += 1;
                Err(anyhow::anyhow!("transient EMFILE"))
            },
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected initial warn failure, got {other:?}"),
        };
        assert_eq!(reload_calls, 1);
        assert_eq!(failed_state.backoff, Duration::from_secs(10));

        // 2. Poll before backoff expires (t0 + 5s) -> skips reloader, suppressed (repeated=true).
        match poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&failed_state),
            &live,
            t0 + Duration::from_secs(5),
            |_| {
                reload_calls += 1;
                Ok(())
            },
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: true,
                ..
            } => failed_state = st,
            other => panic!("expected backoff-suppressed failure, got {other:?}"),
        }
        assert_eq!(reload_calls, 1, "must not retry before next_retry_at");

        // 3. Exponential backoff retries (10s -> 20s -> 40s -> 60s cap), suppressing duplicate WARNs.
        for (elapsed_secs, expected_next_backoff_secs) in [
            (10u64, 20u64),
            (30, 40),
            (70, 60),
            (130, 60),
        ] {
            let prev_calls = reload_calls;
            failed_state = match poll_tls_reload_once_with_reloader(
                &pki.server_crt_path,
                &pki.server_key_path,
                &pki.client_ca_path,
                &initial_stamps,
                Some(&failed_state),
                &live,
                t0 + Duration::from_secs(elapsed_secs),
                |_| {
                    reload_calls += 1;
                    Err(anyhow::anyhow!("transient EMFILE"))
                },
            ) {
                TlsReloadOutcome::Failed {
                    cached_state: Some(st),
                    repeated: true,
                    ..
                } => st,
                other => panic!(
                    "expected suppressed retry at +{elapsed_secs}s, got {other:?}"
                ),
            };
            assert_eq!(reload_calls, prev_calls + 1);
            assert_eq!(
                failed_state.backoff,
                Duration::from_secs(expected_next_backoff_secs)
            );
        }

        // 4. Low-frequency hourly WARN reminder at t0 + 3600s emits repeated=false once.
        failed_state = match poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&failed_state),
            &live,
            t0 + Duration::from_secs(3600),
            |_| {
                reload_calls += 1;
                Err(anyhow::anyhow!("transient EMFILE"))
            },
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected hourly reminder WARN, got {other:?}"),
        };

        // 5. Transient condition clears with UNCHANGED file stamps -> next retry recovers cleanly!
        let recovered = poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&failed_state),
            &live,
            t0 + Duration::from_secs(3660),
            |ca_changed| {
                reload_calls += 1;
                live.reload_from_disk(ca_changed)
            },
        );
        assert!(
            matches!(recovered, TlsReloadOutcome::Reloaded { .. }),
            "retry backoff must recover when transient error clears with unchanged stamps: {recovered:?}"
        );
        assert_eq!(reload_calls, 7);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn tls_reload_distinguishes_missing_from_io_error_states() {
        let pki = generate_ephemeral_pki();
        let original_crt_bytes = std::fs::read(&pki.server_crt_path).unwrap();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.tls_reload_interval = Duration::from_secs(3600);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start listener");
        let live = handle.live_handle();
        let initial_stamps = read_tls_stamps(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
        );
        let t0 = Instant::now();

        // 1. Missing file -> FileStampState::Missing, warns once.
        std::fs::remove_file(&pki.server_crt_path).unwrap();
        assert_eq!(read_file_stamp(&pki.server_crt_path), FileStampState::Missing);
        let missing_state = match poll_tls_reload_once_at(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            None,
            &live,
            t0,
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected Missing warn, got {other:?}"),
        };

        // 2. Replace missing path with a directory -> FileStampState::IoError(IsADirectory) != Missing.
        //    Poll immediately at t0 + 1s (before 10s backoff) -> MUST warn immediately!
        std::fs::create_dir(&pki.server_crt_path).unwrap();
        let dir_stamp = read_file_stamp(&pki.server_crt_path);
        assert!(
            matches!(dir_stamp, FileStampState::IoError(_)),
            "expected IoError for directory at cert path, got {dir_stamp:?}"
        );
        assert_ne!(dir_stamp, FileStampState::Missing);

        let mut invoked_for_dir = false;
        let dir_state = match poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&missing_state),
            &live,
            t0 + Duration::from_secs(1),
            |ca_changed| {
                invoked_for_dir = true;
                live.reload_from_disk(ca_changed)
            },
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected Missing -> IoError transition to warn immediately, got {other:?}"),
        };
        assert!(invoked_for_dir, "Missing -> IoError must invoke reload_from_disk immediately");

        // 3. Transition back IoError -> Missing at t0 + 2s MUST also warn immediately!
        std::fs::remove_dir(&pki.server_crt_path).unwrap();
        let mut invoked_for_missing_again = false;
        let missing_again = match poll_tls_reload_once_with_reloader(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&dir_state),
            &live,
            t0 + Duration::from_secs(2),
            |ca_changed| {
                invoked_for_missing_again = true;
                live.reload_from_disk(ca_changed)
            },
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected IoError -> Missing transition to warn immediately, got {other:?}"),
        };
        assert!(invoked_for_missing_again);

        // 4. Unix PermissionDenied check (skipped if running as root where mode 0000 is still readable).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&pki.server_crt_path, &original_crt_bytes).unwrap();
            std::fs::set_permissions(&pki.server_crt_path, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let perm_stamp = read_file_stamp(&pki.server_crt_path);
            if perm_stamp == FileStampState::IoError(std::io::ErrorKind::PermissionDenied) {
                let mut invoked_for_perm = false;
                let res = poll_tls_reload_once_with_reloader(
                    &pki.server_crt_path,
                    &pki.server_key_path,
                    &pki.client_ca_path,
                    &initial_stamps,
                    Some(&missing_again),
                    &live,
                    t0 + Duration::from_secs(3),
                    |ca_changed| {
                        invoked_for_perm = true;
                        live.reload_from_disk(ca_changed)
                    },
                );
                assert!(invoked_for_perm);
                assert!(
                    matches!(res, TlsReloadOutcome::Failed { repeated: false, .. }),
                    "Missing -> PermissionDenied must immediately emit fresh WARN, got {res:?}"
                );
            }
            std::fs::set_permissions(&pki.server_crt_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let _ = (&original_crt_bytes, &missing_again);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn tls_reload_breaks_suppression_on_generationless_ui_ca_overlay_update() {
        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.tls_reload_interval = Duration::from_secs(3600);

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start listener");
        let live = handle.live_handle();
        let initial_stamps = read_tls_stamps(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
        );
        let t0 = Instant::now();

        // 1. Delete mounted client-ca.crt with no UI overlay -> fails & caches FailedTlsReloadState.
        let client_ca_pem = std::fs::read_to_string(&pki.client_ca_path).unwrap();
        std::fs::remove_file(&pki.client_ca_path).unwrap();
        let failed = match poll_tls_reload_once_at(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            None,
            &live,
            t0,
        ) {
            TlsReloadOutcome::Failed {
                cached_state: Some(st),
                repeated: false,
                ..
            } => st,
            other => panic!("expected missing client-ca.crt failure, got {other:?}"),
        };
        assert_eq!(live.status().ui_ca_generation, 0);

        // 2. Apply a generation-less UI client CA overlay update (`generation: None`).
        //    `ui_ca_generation` stays 0, while `overlay_mutation_seq` increments!
        let upd = live
            .update_ui_client_ca_bundle(&client_ca_pem)
            .expect("generation-less overlay update succeeds");
        assert!(upd.changed);
        assert_eq!(upd.applied_generation, 0);
        assert_eq!(live.status().ui_ca_generation, 0);

        // 3. Poll immediately at t0 + 1s (before 10s backoff) with identical missing disk stamps ->
        //    MUST break suppression and reload cleanly using the new UI overlay!
        let outcome = poll_tls_reload_once_at(
            &pki.server_crt_path,
            &pki.server_key_path,
            &pki.client_ca_path,
            &initial_stamps,
            Some(&failed),
            &live,
            t0 + Duration::from_secs(1),
        );
        assert!(
            matches!(outcome, TlsReloadOutcome::Reloaded { .. }),
            "generation-less UI CA overlay update must break failure suppression immediately, got {outcome:?}"
        );

        handle.shutdown().await;
    }

    /// P1-27 (R2): Native Vector v2 gRPC listener MUST block `PushEvents` with retryable gRPC
    /// `Unavailable` (status 14) BEFORE startup control-plane hydration completes (and while
    /// ingestion is paused), persisting ZERO events until hydration succeeds and pause is cleared!
    #[tokio::test]
    async fn astra_r2_p1_27_vector_v2_blocks_push_events_until_startup_hydration_and_respects_pause() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let pki = generate_ephemeral_pki();
        let reg = Arc::new(ParserRegistry::new());
        let pause_gate = Arc::new(IngestPauseGate::new_awaiting_startup_hydration());
        let startup_hydrated = Arc::new(AtomicBool::new(false));
        let persisted_rows = Arc::new(AtomicUsize::new(0));
        let persisted_sink_ref = Arc::clone(&persisted_rows);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            persisted_sink_ref.fetch_add(batch.len(), Ordering::SeqCst);
            Ok(())
        });

        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = pki.server_crt_path.clone();
        cfg.key_file = pki.server_key_path.clone();
        cfg.ca_file = pki.client_ca_path.clone();
        cfg.fallible_sink = Some(fallible_sink);
        cfg.pause_gate = Arc::clone(&pause_gate);
        cfg.startup_hydrated = Some(Arc::clone(&startup_hydrated));

        let handle = start_vector_v2_listener(Arc::clone(&reg), cfg)
            .await
            .expect("start Vector v2 mTLS listener");

        let valid_connector = build_mtls_client_connector(
            &pki.server_ca_pem,
            &pki.valid_client_cert_pem,
            &pki.valid_client_key_pem,
        );

        let make_push_req = |msg: &str| {
            let mut fields = HashMap::new();
            fields.insert("message".to_string(), pv_str(msg));
            let req = PushEventsRequest {
                events: vec![EventWrapper {
                    event: Some(event_wrapper::Event::Log(Log {
                        fields,
                        value: None,
                        metadata: None,
                        metadata_full: None,
                    })),
                }],
            };
            encode_grpc_frame(&req)
        };

        // 1. Before startup hydration completes: PushEvents MUST be rejected with gRPC status 14
        //    (`Unavailable`) and ZERO persisted rows!
        let r1 = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            make_push_req("before-hydration"),
            None,
        )
        .await
        .expect("PushEvents RPC before hydration");
        assert_eq!(r1.http_status, StatusCode::OK);
        assert_eq!(
            r1.grpc_status.as_deref(),
            Some("14"),
            "Vector v2 PushEvents MUST return gRPC Unavailable (14) before startup hydration, got {:?} {:?}",
            r1.grpc_status,
            r1.grpc_message
        );
        assert_eq!(persisted_rows.load(Ordering::SeqCst), 0);

        // 2. Hydration installs a persisted PG pause BEFORE opening the gate -> STILL rejected!
        pause_gate.set_paused(true, Some("persisted_pg_pause".to_string()));
        pause_gate.mark_startup_hydrated();
        startup_hydrated.store(true, Ordering::Release);

        let r2 = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            make_push_req("hydrated-but-paused"),
            None,
        )
        .await
        .expect("PushEvents RPC while paused");
        assert_eq!(
            r2.grpc_status.as_deref(),
            Some("14"),
            "Vector v2 PushEvents MUST stay rejected with Unavailable (14) while paused, got {:?} {:?}",
            r2.grpc_status,
            r2.grpc_message
        );
        assert_eq!(persisted_rows.load(Ordering::SeqCst), 0);

        // 3. Unpause -> PushEvents accepted (grpc-status 0) and persisted cleanly!
        pause_gate.set_paused(false, None);
        let r3 = send_grpc_h2_request(
            handle.addr,
            &valid_connector,
            "/vector.Vector/PushEvents",
            make_push_req("after-hydration-and-unpause"),
            None,
        )
        .await
        .expect("PushEvents RPC after unpause");
        assert_eq!(r3.http_status, StatusCode::OK);
        assert_eq!(
            r3.grpc_status.as_deref(),
            Some("0"),
            "Vector v2 PushEvents MUST succeed once hydrated and unpaused, got {:?} {:?}",
            r3.grpc_status,
            r3.grpc_message
        );
        assert_eq!(persisted_rows.load(Ordering::SeqCst), 1);

        handle.shutdown().await;
    }
}

#[cfg(test)]
mod mythos_f011_push_events_prescan_tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn grpc_frame(payload: &[u8], compressed: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 5);
        out.push(u8::from(compressed));
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    fn log_event(msg: &str) -> EventWrapper {
        let mut fields = HashMap::new();
        fields.insert(
            "message".to_string(),
            ProtoValue {
                kind: Some(proto_value::Kind::RawBytes(msg.as_bytes().to_vec())),
            },
        );
        EventWrapper {
            event: Some(event_wrapper::Event::Log(Log {
                fields,
                value: None,
                metadata: None,
                metadata_full: None,
            })),
        }
    }

    #[test]
    fn mythos_f011_gzip_bomb_of_empty_event_wrappers_rejected_before_decode() {
        // 1M empty `EventWrapper`s = 2 MB of wire, a few KB gzipped; prost would allocate
        // 1M x size_of::<EventWrapper>() before the old post-decode count check ran.
        let n = 1_000_000usize;
        let payload: Vec<u8> = std::iter::repeat_n([0x0au8, 0x00], n).flatten().collect();
        let wire = grpc_frame(&gzip(&payload), true);
        assert!(wire.len() < 64 * 1024, "attack body is tiny on the wire: {}", wire.len());

        let decompressed = decode_grpc_frame(
            &wire,
            Some("gzip"),
            MAX_VECTOR_V2_FRAME_BYTES,
            MAX_VECTOR_V2_DECOMPRESSED_BYTES,
            None,
        )
        .ok()
        .expect("frame decompresses within the zip-bomb cap");
        let (code, msg) = prescan_push_events(&decompressed).unwrap_err();
        assert_eq!(code, GrpcStatusCode::InvalidArgument);
        assert!(msg.contains("200000"), "{msg}");
    }

    #[test]
    fn mythos_f011_nested_empty_value_amplification_rejected_before_decode() {
        // One event whose Log root `Value` is an array of 6M empty `Value`s (12 MB of wire):
        // ~6M x 56 B+ once decoded. The event-count cap alone cannot see this.
        let n = 6_000_000usize;
        let items: Vec<u8> = std::iter::repeat_n([0x0au8, 0x00], n).flatten().collect();
        let mut arr = Vec::new();
        prost::encoding::encode_varint(items.len() as u64, &mut arr);
        let mut value = vec![0x42]; // Value.array (field 8, LEN)
        value.extend_from_slice(&arr);
        value.extend_from_slice(&items);
        let mut log = vec![0x12]; // Log.value (field 2, LEN)
        prost::encoding::encode_varint(value.len() as u64, &mut log);
        log.extend_from_slice(&value);
        let mut wrapper = vec![0x0a]; // EventWrapper.log (field 1, LEN)
        prost::encoding::encode_varint(log.len() as u64, &mut wrapper);
        wrapper.extend_from_slice(&log);
        let mut req = vec![0x0a]; // PushEventsRequest.events (field 1, LEN)
        prost::encoding::encode_varint(wrapper.len() as u64, &mut req);
        req.extend_from_slice(&wrapper);
        assert!(req.len() <= MAX_VECTOR_V2_DECOMPRESSED_BYTES);

        let (code, msg) = prescan_push_events(&req).unwrap_err();
        assert_eq!(code, GrpcStatusCode::ResourceExhausted, "{msg}");
    }

    #[test]
    fn mythos_f011_legit_push_events_pass_prescan_and_decode_unchanged() {
        let req = PushEventsRequest {
            events: (0..5_000).map(|i| log_event(&format!("sshd[{i}]: Accepted password for alice"))).collect(),
        };
        let bytes = req.encode_to_vec();
        prescan_push_events(&bytes).expect("legit batch passes");
        let decoded = PushEventsRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded, req);

        // Exactly at the cap is accepted; one over is rejected.
        let at_cap: Vec<u8> = std::iter::repeat_n([0x0au8, 0x00], MAX_VECTOR_V2_EVENTS_PER_REQUEST)
            .flatten()
            .collect();
        prescan_push_events(&at_cap).expect("cap is inclusive");
        let mut over = at_cap;
        over.extend_from_slice(&[0x0a, 0x00]);
        assert!(prescan_push_events(&over).is_err());

        // Malformed wire is rejected as InvalidArgument, never panics.
        let (code, _) = prescan_push_events(&[0x0a, 0x7f, 0x00]).unwrap_err();
        assert_eq!(code, GrpcStatusCode::InvalidArgument);
    }

    fn generate_client_cert_der_with_sans(sans: Vec<rcgen::SanType>) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("generate ECDSA keypair");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = sans;
        params
            .self_signed(&key)
            .expect("self-sign test client cert")
            .der()
            .to_vec()
    }

    #[test]
    fn spiffe_san_extraction_valid_wrong_domain_missing_and_conflicting() {
        use rcgen::SanType;

        let tenant_a = uuid::Uuid::now_v7();
        let tenant_b = uuid::Uuid::now_v7();

        // 1. Valid SPIFFE SAN with matching trust domain and with wildcard/None trust domain
        let valid_uri = format!("spiffe://mssp.local/tenant/{tenant_a}");
        let valid_der = generate_client_cert_der_with_sans(vec![SanType::URI(
            valid_uri.try_into().unwrap(),
        )]);
        assert_eq!(
            extract_spiffe_tenant_id_from_der_cert(&valid_der, Some("mssp.local")).unwrap(),
            Some(tenant_a)
        );
        assert_eq!(
            extract_spiffe_tenant_id_from_der_cert(&valid_der, None).unwrap(),
            Some(tenant_a)
        );

        // 2. Wrong trust domain -> fail closed with TrustDomainMismatch
        let wrong_domain_err =
            extract_spiffe_tenant_id_from_der_cert(&valid_der, Some("corp.prod")).unwrap_err();
        assert_eq!(
            wrong_domain_err,
            SpiffeSanError::TrustDomainMismatch {
                expected: "corp.prod".to_string(),
                actual: "mssp.local".to_string(),
            }
        );

        // 3. Missing SAN extension and non-SPIFFE DNS SAN -> Ok(None)
        let no_san_der = generate_client_cert_der_with_sans(Vec::new());
        assert_eq!(
            extract_spiffe_tenant_id_from_der_cert(&no_san_der, Some("mssp.local")).unwrap(),
            None
        );
        let dns_san_der = generate_client_cert_der_with_sans(vec![SanType::DnsName(
            "collector.example.com".to_string().try_into().unwrap(),
        )]);
        assert_eq!(
            extract_spiffe_tenant_id_from_der_cert(&dns_san_der, Some("mssp.local")).unwrap(),
            None
        );

        // 4. Conflicting dual-tenant SANs -> fail closed with ConflictingTenantSans
        let dual_der = generate_client_cert_der_with_sans(vec![
            SanType::URI(format!("spiffe://mssp.local/tenant/{tenant_a}").try_into().unwrap()),
            SanType::URI(format!("spiffe://mssp.local/tenant/{tenant_b}").try_into().unwrap()),
        ]);
        assert_eq!(
            extract_spiffe_tenant_id_from_der_cert(&dual_der, Some("mssp.local")).unwrap_err(),
            SpiffeSanError::ConflictingTenantSans
        );

        // 5. Malformed tenant UUID -> fail closed with InvalidTenantUuid
        let bad_uuid_der = generate_client_cert_der_with_sans(vec![SanType::URI(
            "spiffe://mssp.local/tenant/not-a-valid-uuid"
                .to_string()
                .try_into()
                .unwrap(),
        )]);
        assert!(matches!(
            extract_spiffe_tenant_id_from_der_cert(&bad_uuid_der, Some("mssp.local")),
            Err(SpiffeSanError::InvalidTenantUuid(_))
        ));

        // 6. Corrupt DER bytes -> fail closed with InvalidCertificate
        assert!(matches!(
            extract_spiffe_tenant_id_from_der_cert(b"not-der-bytes", None),
            Err(SpiffeSanError::InvalidCertificate(_))
        ));
    }

    #[tokio::test]
    async fn spiffe_san_require_mode_enforces_domain_allowlist_and_excludes_ui_overlay_cas() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
        use std::collections::HashSet;
        use tokio_rustls::rustls;

        let tenant_a = uuid::Uuid::now_v7();
        let tenant_b = uuid::Uuid::now_v7();
        let allowed = HashSet::from([tenant_a]);

        // Pure policy checks: missing trust domain, SAN-less cert, disallowed tenant all fail closed.
        let valid_a_der = generate_client_cert_der_with_sans(vec![SanType::URI(
            format!("spiffe://mssp.local/tenant/{tenant_a}")
                .try_into()
                .unwrap(),
        )]);
        let valid_b_der = generate_client_cert_der_with_sans(vec![SanType::URI(
            format!("spiffe://mssp.local/tenant/{tenant_b}")
                .try_into()
                .unwrap(),
        )]);
        let sanless_der = generate_client_cert_der_with_sans(Vec::new());

        assert_eq!(
            enforce_spiffe_tenant_san_policy(Some(&valid_a_der), true, None, Some(&allowed))
                .unwrap_err(),
            SpiffeSanError::MissingRequiredTrustDomain
        );
        assert_eq!(
            enforce_spiffe_tenant_san_policy(
                Some(&sanless_der),
                true,
                Some("mssp.local"),
                Some(&allowed)
            )
            .unwrap_err(),
            SpiffeSanError::MissingRequiredTenantSan
        );
        assert_eq!(
            enforce_spiffe_tenant_san_policy(
                Some(&valid_b_der),
                true,
                Some("mssp.local"),
                Some(&allowed)
            )
            .unwrap_err(),
            SpiffeSanError::TenantNotAllowed(tenant_b)
        );
        assert_eq!(
            enforce_spiffe_tenant_san_policy(
                Some(&valid_a_der),
                true,
                Some("mssp.local"),
                Some(&allowed)
            )
            .unwrap(),
            Some(tenant_a)
        );

        // P1-B: In default single-tenant mode (`require_tenant_san = false`), a peer cert carrying
        // ANY SPIFFE SAN (including `spiffe://evil/tenant/<other>` or `spiffe://mssp.local/tenant/<other>`)
        // MUST yield `Ok(None)` and NEVER override the listener's authoritative `tenant_id`!
        let evil_der = generate_client_cert_der_with_sans(vec![SanType::URI(
            format!("spiffe://evil/tenant/{tenant_b}")
                .try_into()
                .unwrap(),
        )]);
        assert_eq!(
            enforce_spiffe_tenant_san_policy(Some(&evil_der), false, None, None).unwrap(),
            None,
            "non-require mode must ignore spiffe://evil/tenant/<other> and never override tenant_id"
        );
        assert_eq!(
            enforce_spiffe_tenant_san_policy(
                Some(&valid_b_der),
                false,
                Some("mssp.local"),
                Some(&allowed)
            )
            .unwrap(),
            None,
            "non-require mode must never bind tenant_id from peer cert SAN"
        );

        // Live mTLS listener test: verify startup fail-closed + UI overlay CA exclusion + live handshake!
        let dir = tempfile::tempdir().unwrap();
        let mk_ca = |cn: &str| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            let cert = params.self_signed(&key).unwrap();
            (cert, params, key)
        };
        let (server_ca, server_ca_params, server_ca_key) = mk_ca("Test Server CA");
        let (bootstrap_ca, bootstrap_ca_params, bootstrap_ca_key) = mk_ca("Bootstrap Client CA");
        let (overlay_ca, overlay_ca_params, overlay_ca_key) = mk_ca("Attacker UI Overlay CA");

        let sign_leaf = |cn: &str,
                         sans: Vec<SanType>,
                         issuer_params: &CertificateParams,
                         issuer_key: &KeyPair| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.subject_alt_names = sans;
            let issuer = rcgen::Issuer::from_params(issuer_params, issuer_key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem(), key.serialize_pem(), cert.der().to_vec(), key.serialize_der())
        };

        let (srv_pem, srv_key_pem, _, _) = sign_leaf(
            "localhost",
            vec![
                SanType::DnsName("localhost".to_string().try_into().unwrap()),
                SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            ],
            &server_ca_params,
            &server_ca_key,
        );
        let crt_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");
        let ca_path = dir.path().join("client-ca.crt");
        let overlay_path = dir.path().join("ui-overlay.crt");
        std::fs::write(&crt_path, &srv_pem).unwrap();
        std::fs::write(&key_path, &srv_key_pem).unwrap();
        std::fs::write(&ca_path, bootstrap_ca.pem()).unwrap();
        // Pre-seed an overlay file containing the attacker CA: MUST be ignored in require-SAN mode!
        std::fs::write(&overlay_path, overlay_ca.pem()).unwrap();

        let registry = Arc::new(ParserRegistry::new());
        // Missing trust domain in require mode -> fails closed at startup!
        let mut bad_cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        bad_cfg.crt_file = crt_path.clone();
        bad_cfg.key_file = key_path.clone();
        bad_cfg.ca_file = ca_path.clone();
        bad_cfg.require_spiffe_tenant_san = true;
        bad_cfg.spiffe_trust_domain = None;
        bad_cfg.spiffe_allowed_tenants = Some(allowed.clone());
        assert!(start_vector_v2_listener(Arc::clone(&registry), bad_cfg)
            .await
            .is_err());

        // Start live listener in require-SAN mode with pre-seeded overlay file present on disk.
        let mut cfg = VectorV2Config::new("127.0.0.1:0".parse().unwrap());
        cfg.crt_file = crt_path;
        cfg.key_file = key_path;
        cfg.ca_file = ca_path;
        cfg.ui_ca_overlay_file = Some(overlay_path);
        cfg.require_spiffe_tenant_san = true;
        cfg.spiffe_trust_domain = Some("mssp.local".to_string());
        cfg.spiffe_allowed_tenants = Some(allowed);
        let handle = start_vector_v2_listener(registry, cfg).await.unwrap();

        // UI overlay CA was excluded at boot AND live UI overlay updates are refused!
        assert_eq!(handle.live.status().ui_client_ca_count, 0);
        assert!(handle
            .live
            .update_ui_client_ca_bundle(&overlay_ca.pem())
            .is_err());

        // Helper to build a rustls client connector presenting a specific client cert/key DER.
        let server_ca_der = server_ca.der().to_vec();
        let connect_and_healthcheck = |client_der: Vec<u8>, client_key_der: Vec<u8>| {
            let server_ca_der = server_ca_der.clone();
            let addr = handle.addr;
            async move {
                let mut roots = rustls::RootCertStore::empty();
                roots
                    .add(rustls::pki_types::CertificateDer::from(server_ca_der))
                    .unwrap();
                let cli_certs = vec![rustls::pki_types::CertificateDer::from(client_der)];
                let cli_key = rustls::pki_types::PrivateKeyDer::try_from(client_key_der).unwrap();
                let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(cli_certs, cli_key)
                .unwrap();
                tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
                let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
                let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
                let server_name =
                    rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
                let tls = connector.connect(server_name, tcp).await.ok()?;
                let io = TokioIo::new(tls);
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .ok()?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = hyper::Request::builder()
                    .method("POST")
                    .uri("https://localhost/vector.Vector/HealthCheck")
                    .header("content-type", "application/grpc")
                    .body(http_body_util::Full::new(Bytes::from_static(&[0, 0, 0, 0, 0])))
                    .unwrap();
                let resp = sender.send_request(req).await.ok()?;
                Some(resp.status())
            }
        };

        // 1. Cert signed by excluded overlay CA claiming allowed tenant_a -> REFUSED at TLS handshake!
        let (_, _, overlay_cli_der, overlay_cli_key) = sign_leaf(
            "overlay-attacker",
            vec![SanType::URI(
                format!("spiffe://mssp.local/tenant/{tenant_a}")
                    .try_into()
                    .unwrap(),
            )],
            &overlay_ca_params,
            &overlay_ca_key,
        );
        assert!(
            connect_and_healthcheck(overlay_cli_der, overlay_cli_key)
                .await
                .is_none(),
            "overlay CA must not authenticate SPIFFE tenant identity"
        );

        // 2. Bootstrap-signed SAN-less cert -> REFUSED (connection dropped before h2 service)!
        let (_, _, sanless_cli_der, sanless_cli_key) =
            sign_leaf("sanless", vec![], &bootstrap_ca_params, &bootstrap_ca_key);
        assert!(
            connect_and_healthcheck(sanless_cli_der, sanless_cli_key)
                .await
                .is_none(),
            "SAN-less cert must be refused in require-SAN mode"
        );

        // 3. Bootstrap-signed cert for disallowed tenant_b -> REFUSED!
        let (_, _, other_cli_der, other_cli_key) = sign_leaf(
            "other-tenant",
            vec![SanType::URI(
                format!("spiffe://mssp.local/tenant/{tenant_b}")
                    .try_into()
                    .unwrap(),
            )],
            &bootstrap_ca_params,
            &bootstrap_ca_key,
        );
        assert!(
            connect_and_healthcheck(other_cli_der, other_cli_key)
                .await
                .is_none(),
            "disallowed tenant UUID must be refused"
        );

        // 4. Bootstrap-signed cert for allowed tenant_a -> SUCCEEDS (HTTP 200 gRPC HealthCheck)!
        let (_, _, good_cli_der, good_cli_key) = sign_leaf(
            "tenant-a-collector",
            vec![SanType::URI(
                format!("spiffe://mssp.local/tenant/{tenant_a}")
                    .try_into()
                    .unwrap(),
            )],
            &bootstrap_ca_params,
            &bootstrap_ca_key,
        );
        assert_eq!(
            connect_and_healthcheck(good_cli_der, good_cli_key).await,
            Some(hyper::StatusCode::OK)
        );

        let _ = handle.cancel_tx.send(true);
        let _ = handle.accept_task.await;
    }

    #[test]
    fn rc3_ws3_vector_native_tenant_precedence_prefers_enclave_id_over_generic_tenant_id() {
        let enclave = "11111111-2222-3333-4444-555555555555";
        assert_eq!(
            resolve_vector_native_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("vector-explicit".to_string()),
                "NANO_ENCLAVE_ID" => Some(enclave.to_string()),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            "vector-explicit"
        );
        assert_eq!(
            resolve_vector_native_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(format!("  {enclave}  ")),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            enclave
        );
        assert_eq!(
            resolve_vector_native_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("   ".to_string()),
                "NANO_TENANT_ID" => Some("acme".to_string()),
                _ => None,
            }),
            "acme"
        );
        assert_eq!(
            resolve_vector_native_tenant_id_from_lookup(|_| None),
            DEFAULT_TENANT_ID
        );
    }
}
