// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native Syslog UDP/TCP Front Door (RFC 5424 & RFC 3164) for `nanostore` (NAN-6079).
//!
//! - Opt-in via `NANO_OCSF_SYSLOG_UDP_ADDR` / `--syslog-udp-addr` and
//!   `NANO_OCSF_SYSLOG_TCP_ADDR` / `--syslog-tcp-addr` (unbound by default so existing dev/test
//!   servers never collide).
//! - Parses RFC 5424 (`<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`) and RFC 3164
//!   (`<PRI>MMM DD HH:MM:SS HOST TAG[PID]: MSG`, with UTC Dec 31 -> Jan 1 year-rollover safety).
//! - Supports both newline-delimited (RFC 6587 non-transparent) and octet-counted
//!   (`<LEN> <FRAME>`) TCP framing, bounded strictly at [`MAX_SYSLOG_FRAME_BYTES`] (64 KiB).
//! - Bounded concurrent TCP client connections, per-connection idle read timeout, graceful
//!   shutdown via cancellation token (`SyslogCancellationToken`), and respects both
//!   [`IngestPauseGate`] and [`DiskPressureStatus`].
//! - Routes parsed OCSF `1.10.0` records straight into the configured ingest sink /
//!   `LiveIngestPipeline` (`LiveOcsfStore`) with `metadata.log_source = "syslog"`.
//!
//! Zero `unsafe` blocks.

use crate::detection::{Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0SignalRingBuffer};
use crate::ingest::enrich::{EnrichmentGrant, IngestEnricher};
use crate::ingest::fingerprint::DEFAULT_TENANT_ID;
use crate::ingest::registry::{
    is_pipeline_failure_record, parse_ingest_timezone, parse_rfc3164_with_tz_ms, IngestTimeZone,
    ParserRegistry,
};
use crate::ingest::server::{FallibleIngestSink, IngestPauseGate, IngestSink};
use crate::ingest::{
    commit_pending_tier0, pre_evaluate_tier0_for_post_wal_emit, stamp_batch_authoritative_tenant,
    stamp_record_authoritative_tenant,
};
use crate::storage::live_store::DiskPressureStatus;
use crate::types::{mint_uuidv8, DirtyDataPolicy, OcsfRecord, OcsfVersion};
use anyhow::{bail, Context, Result};
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{json, Map, Value};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

/// Primary environment variable selecting the tenant ID stamped onto native syslog records.
pub const SYSLOG_TENANT_ID_ENV: &str = "NANO_OCSF_SYSLOG_TENANT_ID";
/// Fallback environment variable when `NANO_OCSF_SYSLOG_TENANT_ID` is unset.
pub const FALLBACK_TENANT_ID_ENV: &str = "NANO_TENANT_ID";
/// Environment variable selecting explicit TCP framing mode (`auto|octet|newline`; Push P1-4).
pub const SYSLOG_TCP_FRAMING_ENV: &str = "NANO_OCSF_SYSLOG_TCP_FRAMING";
/// Environment variable selecting optional RFC 5425 Syslog-over-TLS bind address (D9).
pub const SYSLOG_TLS_ADDR_ENV: &str = "NANO_OCSF_SYSLOG_TLS_ADDR";
/// Environment variable selecting PEM certificate chain for Syslog-over-TLS (D9).
pub const SYSLOG_TLS_CERT_FILE_ENV: &str = "NANO_OCSF_SYSLOG_TLS_CERT_FILE";
/// Environment variable selecting PEM private key for Syslog-over-TLS (D9).
pub const SYSLOG_TLS_KEY_FILE_ENV: &str = "NANO_OCSF_SYSLOG_TLS_KEY_FILE";
/// Environment variable selecting the number of `SO_REUSEPORT` UDP syslog workers (`1..=8`; D13).
pub const SYSLOG_UDP_WORKERS_ENV: &str = "NANO_OCSF_SYSLOG_UDP_WORKERS";
/// Environment variable selecting default timezone for RFC 3164 yearless timestamps (D10).
pub const SYSLOG_TIMEZONE_ENV: &str = "NANO_OCSF_SYSLOG_TIMEZONE";
/// Environment variable configuring a comma-separated source-IP/CIDR allowlist enforced at
/// socket `recv_from`/`accept` across UDP, TCP, and TLS syslog listeners (fail-closed on
/// malformed entries; unset/empty allows all peers and emits a startup warning when bound to a
/// non-loopback address).
pub const SYSLOG_ALLOW_CIDRS_ENV: &str = "NANO_OCSF_SYSLOG_ALLOW_CIDRS";
/// Minimum interval between warning logs emitted when rejecting disallowed syslog peers so
/// unauthorized UDP/TCP floods cannot spam logs.
const SYSLOG_REJECT_LOG_INTERVAL: Duration = Duration::from_secs(10);
/// Maximum number of `SO_REUSEPORT` UDP syslog workers (D13).
pub const MAX_SYSLOG_UDP_WORKERS: usize = 8;
/// TLS handshake timeout on RFC 5425 Syslog-over-TLS client connections (D9).
const DEFAULT_SYSLOG_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum datagrams coalesced into one UDP syslog ingest/WAL batch before immediate flush.
pub const DEFAULT_SYSLOG_UDP_BATCH_SIZE: usize = 512;
/// Maximum coalescing latency in milliseconds for partial UDP syslog batches.
pub const DEFAULT_SYSLOG_UDP_FLUSH_INTERVAL_MS: u64 = 2;
/// Bounded MPSC queue capacity decoupling `UdpSocket::recv_from` from batch parse/WAL flushes.
pub const DEFAULT_SYSLOG_UDP_CHANNEL_CAPACITY: usize = 16_384;
/// Hard byte cap on UDP datagrams queued in the MPSC channel (`32 MiB`; Push P1-4).
pub const MAX_UDP_QUEUED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum frames coalesced into a single TCP syslog micro-batch (Push P1-4).
pub const DEFAULT_SYSLOG_TCP_BATCH_SIZE: usize = 512;
/// Hard per-connection byte cap on a single TCP/TLS syslog micro-batch (`1 MiB`).
pub const MAX_SYSLOG_TCP_BATCH_BYTES: usize = 1024 * 1024;
/// Hard shared aggregate byte cap on buffered TCP/TLS syslog frames across all active
/// connections (`32 MiB`); when reached, connections flush immediately or pause socket reads to
/// apply kernel TCP window backpressure instead of OOMing.
pub const MAX_SYSLOG_TCP_GLOBAL_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum linger window in milliseconds for coalescing TCP syslog frames into one WAL batch.
pub const DEFAULT_SYSLOG_TCP_LINGER_MS: u64 = 5;
/// Bounded retry attempts for durable TCP `fallible_sink` writes before closing the connection.
const TCP_SINK_MAX_ATTEMPTS: usize = 3;
/// Maximum concurrent UDP batch flush tasks in flight from the UDP consumer.
const MAX_CONCURRENT_UDP_FLUSH_BATCHES: usize = 8;

/// Explicit or automatic RFC 6587 TCP syslog framing mode (`NANO_OCSF_SYSLOG_TCP_FRAMING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyslogTcpFramingMode {
    /// Strict RFC 5424/3164 octet-counted detection with safe newline fallback (default).
    #[default]
    Auto,
    /// Strictly RFC 6587 octet-counted (`<LEN> <FRAME>`).
    Octet,
    /// Strictly RFC 6587 non-transparent newline-delimited (`\n`).
    Newline,
}

/// Resolve TCP syslog framing mode from `NANO_OCSF_SYSLOG_TCP_FRAMING` (`auto|octet|newline`).
pub fn resolve_syslog_tcp_framing() -> SyslogTcpFramingMode {
    resolve_syslog_tcp_framing_from_lookup(|k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`resolve_syslog_tcp_framing`] for unit tests.
pub fn resolve_syslog_tcp_framing_from_lookup<F>(lookup: F) -> SyslogTcpFramingMode
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(SYSLOG_TCP_FRAMING_ENV)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("octet" | "octet-counted" | "octet_counted") => SyslogTcpFramingMode::Octet,
        Some("newline" | "non-transparent" | "non_transparent" | "lf") => {
            SyslogTcpFramingMode::Newline
        }
        _ => SyslogTcpFramingMode::Auto,
    }
}

/// Resolve the default syslog tenant ID from `NANO_OCSF_SYSLOG_TENANT_ID`, falling back to
/// `NANO_ENCLAVE_ID`, then `NANO_TENANT_ID`, and finally `"default"`.
pub fn resolve_syslog_tenant_id() -> String {
    resolve_syslog_tenant_id_from_lookup(|k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`resolve_syslog_tenant_id`] for unit tests.
pub fn resolve_syslog_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    lookup(SYSLOG_TENANT_ID_ENV)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup("NANO_ENCLAVE_ID")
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

/// Hard upper bound on a single syslog UDP datagram or TCP frame (`64 KiB`).
pub const MAX_SYSLOG_FRAME_BYTES: usize = 64 * 1024;
/// Default maximum concurrent syslog TCP client connections.
pub const DEFAULT_MAX_SYSLOG_TCP_CONNECTIONS: usize = 1_024;
/// Default per-connection TCP idle timeout in seconds (`5 minutes`).
pub const DEFAULT_SYSLOG_TCP_IDLE_TIMEOUT_SECS: u64 = 300;
/// Canonical `metadata.log_source` & fallback `source_type` stamped on native syslog records.
pub const SYSLOG_LOG_SOURCE: &str = "syslog";
/// Fallback OCSF `1.10.0` `class_uid` when no specialized vendor VRL parser matches (`Application Lifecycle`).
pub const SYSLOG_OCSF_CLASS_UID: u32 = 6002;
/// OCSF `category_uid` (`Application Activity`).
pub const SYSLOG_OCSF_CATEGORY_UID: u32 = 6;
/// OCSF `activity_id` (`99` = Other).
pub const SYSLOG_OCSF_ACTIVITY_ID: u32 = 99;

static SYSLOG_SEQ_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Multi-consumer cooperative cancellation token used for graceful syslog listener shutdown.
#[derive(Clone)]
pub struct SyslogCancellationToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for SyslogCancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl SyslogCancellationToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Signal cancellation to all active UDP/TCP loops and in-flight TCP connection tasks.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has been requested.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves once cancellation is signalled.
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        loop {
            if self.rx.changed().await.is_err() || *self.rx.borrow() {
                return;
            }
        }
    }
}

/// Atomic telemetry counters for native syslog UDP/TCP/TLS ingestion.
#[derive(Debug, Default)]
pub struct SyslogMetrics {
    pub udp_received: AtomicU64,
    pub tcp_received: AtomicU64,
    pub accepted_events: AtomicU64,
    pub dropped_paused: AtomicU64,
    pub dropped_backpressure: AtomicU64,
    pub dropped_oversize: AtomicU64,
    pub sink_errors: AtomicU64,
    /// Events dropped because their batch spanned more (class, UTC day) buckets than
    /// `NANO_INGEST_MAX_BUCKETS_PER_REQUEST` (R3-a2-6).
    pub dropped_bucket_cap: AtomicU64,
    /// UDP datagrams or TCP/TLS connections dropped at socket `recv_from`/`accept` because the
    /// peer source IP was not in `NANO_OCSF_SYSLOG_ALLOW_CIDRS`.
    pub rejected_ip_count: AtomicU64,
}

impl SyslogMetrics {
    pub fn snapshot(&self) -> SyslogMetricsSnapshot {
        SyslogMetricsSnapshot {
            udp_received: self.udp_received.load(Ordering::Relaxed),
            tcp_received: self.tcp_received.load(Ordering::Relaxed),
            accepted_events: self.accepted_events.load(Ordering::Relaxed),
            dropped_paused: self.dropped_paused.load(Ordering::Relaxed),
            dropped_backpressure: self.dropped_backpressure.load(Ordering::Relaxed),
            dropped_oversize: self.dropped_oversize.load(Ordering::Relaxed),
            sink_errors: self.sink_errors.load(Ordering::Relaxed),
            dropped_bucket_cap: self.dropped_bucket_cap.load(Ordering::Relaxed),
            rejected_ip_count: self.rejected_ip_count.load(Ordering::Relaxed),
        }
    }

    /// Total UDP packets and TCP/TLS connections rejected by the socket-level CIDR allowlist.
    pub fn syslog_rejected_ip_total(&self) -> u64 {
        self.rejected_ip_count.load(Ordering::Relaxed)
    }
}

/// Point-in-time snapshot of [`SyslogMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyslogMetricsSnapshot {
    pub udp_received: u64,
    pub tcp_received: u64,
    pub accepted_events: u64,
    pub dropped_paused: u64,
    pub dropped_backpressure: u64,
    pub dropped_oversize: u64,
    pub sink_errors: u64,
    pub dropped_bucket_cap: u64,
    pub rejected_ip_count: u64,
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4 so dual-stack
/// sockets match IPv4 CIDRs seamlessly and IPv6 CIDRs like `::/64` can never inadvertently admit
/// mapped IPv4 traffic.
#[inline]
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[inline]
fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Single IPv4 or IPv6 CIDR entry parsed with pure Rust `std::net::IpAddr` (zero dependencies,
/// zero `unsafe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 {
        network: u32,
        mask: u32,
        prefix_len: u8,
    },
    V6 {
        network: u128,
        mask: u128,
        prefix_len: u8,
    },
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
                ..
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
                ..
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

impl IpCidr {
    /// Parse a single IPv4/IPv6 CIDR (`a.b.c.d/len`, `xxxx::/len`) or bare single IP (treated as
    /// `/32` for IPv4 or `/128` for IPv6). IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` with
    /// prefix `96..=128` or bare IP) are normalized to IPv4 so dual-stack listeners behave
    /// identically for both representations. Fails closed on any syntax or prefix-length error.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty IP/CIDR entry");
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str.parse().with_context(|| {
            format!("invalid IP address {ip_str:?} in CIDR entry {trimmed:?}")
        })?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => Self::parse_prefix_len(p, 32, trimmed)?,
                    None => 32,
                };
                Ok(Self::from_v4(v4, prefix_len, trimmed))
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => Self::parse_prefix_len(p, 128, trimmed)?,
                    None => 128,
                };
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix_len >= 96 {
                        return Ok(Self::from_v4(v4, prefix_len - 96, trimmed));
                    }
                }
                let mask = ipv6_mask(prefix_len);
                let raw_bits = u128::from(v6);
                let network = raw_bits & mask;
                let cidr = Self::V6 {
                    network,
                    mask,
                    prefix_len,
                };
                if raw_bits != network {
                    tracing::warn!(
                        input = trimmed,
                        normalized = %cidr,
                        env = SYSLOG_ALLOW_CIDRS_ENV,
                        "Syslog CIDR entry has non-zero host bits; masked to network prefix (verify prefix length is intentional)"
                    );
                }
                Ok(cidr)
            }
        }
    }

    fn from_v4(v4: Ipv4Addr, prefix_len: u8, raw_input: &str) -> Self {
        let mask = ipv4_mask(prefix_len);
        let raw_bits = u32::from(v4);
        let network = raw_bits & mask;
        let cidr = Self::V4 {
            network,
            mask,
            prefix_len,
        };
        if raw_bits != network {
            tracing::warn!(
                input = raw_input,
                normalized = %cidr,
                env = SYSLOG_ALLOW_CIDRS_ENV,
                "Syslog CIDR entry has non-zero host bits; masked to network prefix (verify prefix length is intentional)"
            );
        }
        cidr
    }

    fn parse_prefix_len(prefix_str: &str, max_bits: u8, full_entry: &str) -> Result<u8> {
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!(
                "invalid CIDR prefix length {prefix_str:?} in {full_entry:?} (expected integer 0..={max_bits})"
            );
        }
        let len: u8 = prefix_str.parse().map_err(|_| {
            anyhow::anyhow!(
                "invalid CIDR prefix length {prefix_str:?} in {full_entry:?} (expected integer 0..={max_bits})"
            )
        })?;
        if len > max_bits {
            bail!("CIDR prefix length /{len} exceeds maximum /{max_bits} in {full_entry:?}");
        }
        Ok(len)
    }

    /// Returns `true` if `ip` (after IPv4-mapped IPv6 normalization) matches this CIDR.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.contains_normalized(normalize_ip(ip))
    }

    #[inline]
    fn contains_normalized(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }

    /// Returns `true` if this entry is a `/0` catch-all wildcard (`0.0.0.0/0` or `::/0`).
    #[inline]
    pub fn is_wildcard(&self) -> bool {
        match *self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => prefix_len == 0,
        }
    }
}

/// Socket-level source-IP CIDR allowlist enforced on native UDP, TCP, and TLS syslog listeners.
///
/// Always fails closed on parse errors: any malformed CIDR, out-of-range prefix length, or empty
/// comma-separated token returns an error instead of silently opening syslog to the world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogIpAllowlist {
    entries: Vec<IpCidr>,
}

impl SyslogIpAllowlist {
    /// Parse a comma-separated list of IPv4/IPv6 CIDRs or bare single IPs.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            bail!("{SYSLOG_ALLOW_CIDRS_ENV} allowlist specification is empty");
        }
        let mut entries = Vec::new();
        for raw_part in trimmed.split(',') {
            let part = raw_part.trim();
            if part.is_empty() {
                bail!("invalid {SYSLOG_ALLOW_CIDRS_ENV}: empty CIDR entry in {spec:?}");
            }
            entries.push(IpCidr::parse(part).with_context(|| {
                format!("invalid {SYSLOG_ALLOW_CIDRS_ENV} entry {part:?}")
            })?);
        }
        Ok(Self { entries })
    }

    /// Parse an optional raw allowlist string (`None` or whitespace-only -> `Ok(None)` unrestricted;
    /// any non-empty specification is parsed fail-closed via [`Self::parse`]).
    pub fn parse_optional(raw: Option<&str>) -> Result<Option<Self>> {
        match raw {
            None => Ok(None),
            Some(s) if s.trim().is_empty() => Ok(None),
            Some(s) => Self::parse(s).map(Some),
        }
    }

    /// Returns `true` if `ip` matches at least one configured CIDR entry.
    #[inline]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        self.entries
            .iter()
            .any(|cidr| cidr.contains_normalized(normalized))
    }

    /// Number of configured CIDR entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this allowlist contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Slice of parsed CIDR entries.
    #[inline]
    pub fn entries(&self) -> &[IpCidr] {
        &self.entries
    }

    /// Returns `true` if any entry is a `/0` catch-all wildcard (`0.0.0.0/0` or `::/0`).
    #[inline]
    pub fn has_wildcard_cidr(&self) -> bool {
        self.entries.iter().any(IpCidr::is_wildcard)
    }
}

/// Read the raw `NANO_OCSF_SYSLOG_ALLOW_CIDRS` env var (trimmed; `None` if unset or whitespace-only).
pub fn resolve_syslog_allow_cidrs_env() -> Option<String> {
    resolve_syslog_allow_cidrs_from_lookup(|k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`resolve_syslog_allow_cidrs_env`] for unit tests.
pub fn resolve_syslog_allow_cidrs_from_lookup<F>(lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(SYSLOG_ALLOW_CIDRS_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolve and fail-closed parse the syslog CIDR allowlist from an optional CLI flag override
/// (`--syslog-allow-cidrs`) or `NANO_OCSF_SYSLOG_ALLOW_CIDRS`.
pub fn resolve_syslog_allowlist_from_lookup<F>(
    cli_val: Option<&str>,
    lookup: F,
) -> Result<Option<SyslogIpAllowlist>>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = cli_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| resolve_syslog_allow_cidrs_from_lookup(lookup));
    SyslogIpAllowlist::parse_optional(raw.as_deref())
}

/// Evaluate whether binding a syslog listener on `addr` with `allowlist` warrants a startup
/// exposure warning (non-loopback bind with no allowlist, or with a `/0` wildcard entry).
pub fn syslog_non_loopback_exposure_warning(
    transport: &str,
    addr: SocketAddr,
    allowlist: Option<&SyslogIpAllowlist>,
) -> Option<&'static str> {
    if normalize_ip(addr.ip()).is_loopback() {
        return None;
    }
    let is_tls = transport.eq_ignore_ascii_case("tls");
    match allowlist {
        None if is_tls => Some(
            "Syslog-over-TLS listener is bound to a non-loopback address with no \
             NANO_OCSF_SYSLOG_ALLOW_CIDRS restriction. RFC 5425 Syslog-over-TLS does not perform \
             client-certificate authentication — NEVER expose syslog directly to the public \
             internet; restrict to a private VLAN/VPC/VPN or set NANO_OCSF_SYSLOG_ALLOW_CIDRS \
             (e.g. 10.10.20.0/24,192.168.50.0/24).",
        ),
        None => Some(
            "Syslog listener is bound to a non-loopback address with no NANO_OCSF_SYSLOG_ALLOW_CIDRS \
             restriction. Raw syslog (:514) is unauthenticated — NEVER expose syslog directly to the \
             public internet; restrict to a private VLAN/VPC/VPN or set NANO_OCSF_SYSLOG_ALLOW_CIDRS \
             (e.g. 10.10.20.0/24,192.168.50.0/24).",
        ),
        Some(list) if list.has_wildcard_cidr() && is_tls => Some(
            "Syslog-over-TLS listener is bound to a non-loopback address with a /0 wildcard entry \
             in NANO_OCSF_SYSLOG_ALLOW_CIDRS. RFC 5425 Syslog-over-TLS does not perform \
             client-certificate authentication — NEVER expose syslog directly to the public \
             internet; replace /0 with specific trusted private VLAN/VPC/VPN CIDRs.",
        ),
        Some(list) if list.has_wildcard_cidr() => Some(
            "Syslog listener is bound to a non-loopback address with a /0 wildcard entry in \
             NANO_OCSF_SYSLOG_ALLOW_CIDRS. Raw syslog (:514) is unauthenticated — NEVER expose syslog \
             directly to the public internet; replace /0 with specific trusted private VLAN/VPC/VPN CIDRs.",
        ),
        Some(_) => None,
    }
}

fn log_syslog_listener_security_posture(
    transport: &'static str,
    addr: SocketAddr,
    allowlist: Option<&SyslogIpAllowlist>,
) {
    if let Some(warning) = syslog_non_loopback_exposure_warning(transport, addr, allowlist) {
        tracing::warn!(
            transport,
            bind_addr = %addr,
            env = SYSLOG_ALLOW_CIDRS_ENV,
            "{warning}"
        );
    } else if let Some(list) = allowlist {
        tracing::info!(
            transport,
            bind_addr = %addr,
            cidr_count = list.len(),
            "Syslog socket-level source-IP CIDR allowlist active"
        );
    }
}

/// Lock-free rate limiter for rejected-peer warning logs so unauthorized UDP/TCP floods cannot
/// spam logs or exhaust disk.
struct RejectLogRateLimiter {
    started_at: Instant,
    /// Monotonic milliseconds since `started_at` shifted by +1 (`0` = never emitted yet).
    last_emit_ms: AtomicU64,
    /// Count of rejected packets/connections suppressed since the previous warning log.
    suppressed_since_last: AtomicU64,
    interval_ms: u64,
}

impl RejectLogRateLimiter {
    fn new(interval: Duration) -> Self {
        Self {
            started_at: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
            suppressed_since_last: AtomicU64::new(0),
            interval_ms: interval.as_millis().max(1) as u64,
        }
    }

    /// Returns `Some(suppressed_count)` if the caller should emit a warning log now, or `None`
    /// if the log is rate-limited (atomically incrementing `suppressed_since_last`).
    fn should_log(&self) -> Option<u64> {
        let now_ms = (self.started_at.elapsed().as_millis() as u64).saturating_add(1);
        let last = self.last_emit_ms.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < self.interval_ms {
            self.suppressed_since_last.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .last_emit_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let suppressed = self.suppressed_since_last.swap(0, Ordering::AcqRel);
            Some(suppressed)
        } else {
            self.suppressed_since_last.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// Detected syslog wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogFormat {
    Rfc5424,
    Rfc3164,
    Unstructured,
}

impl SyslogFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rfc5424 => "rfc5424",
            Self::Rfc3164 => "rfc3164",
            Self::Unstructured => "unstructured",
        }
    }
}

/// Parsed fields extracted from an RFC 5424, RFC 3164, or fallback raw syslog line.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSyslogMessage {
    pub format: SyslogFormat,
    pub pri: Option<u8>,
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub version: Option<u8>,
    pub event_time_ms: i64,
    pub hostname: Option<String>,
    pub app_name: Option<String>,
    pub proc_id: Option<String>,
    pub msg_id: Option<String>,
    pub structured_data: Map<String, Value>,
    pub message: String,
    pub raw: String,
}

/// Parse an RFC 5424 or RFC 3164 syslog line in UTC (falling back cleanly to unstructured zero-drop
/// preservation if framing is non-standard).
pub fn parse_syslog_message(raw_line: &str, ingest_time_ms: i64) -> ParsedSyslogMessage {
    parse_syslog_message_with_offset(raw_line, ingest_time_ms, None)
}

/// Timezone-aware variant of [`parse_syslog_message`] interpreting RFC 3164 timestamps in
/// `default_offset` (defaulting to UTC when `None`, while always honoring explicit RFC 5424
/// offsets; D10).
pub fn parse_syslog_message_with_offset(
    raw_line: &str,
    ingest_time_ms: i64,
    default_offset: Option<chrono::FixedOffset>,
) -> ParsedSyslogMessage {
    parse_syslog_message_with_tz(raw_line, ingest_time_ms, default_offset.map(IngestTimeZone::Fixed))
}

/// Zone-aware [`parse_syslog_message_with_offset`]: a named zone follows daylight saving time
/// (R2 D10).
pub fn parse_syslog_message_with_tz(
    raw_line: &str,
    ingest_time_ms: i64,
    default_offset: Option<IngestTimeZone>,
) -> ParsedSyslogMessage {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']);
    let trimmed_start = trimmed.trim_start();
    let (pri, after_pri) = parse_pri(trimmed_start);
    let facility = pri.map(|p| p / 8);
    let severity = pri.map(|p| p % 8);

    // 1. RFC 5424: `<PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]`
    if pri.is_some() {
        if let Some(parsed) =
            try_parse_rfc5424(trimmed, after_pri, pri, facility, severity, ingest_time_ms)
        {
            return parsed;
        }
    }

    // 2. RFC 3164: `[<PRI>]MMM SP DD SP HH:MM:SS SP HOSTNAME SP TAG: MSG`
    if let Some(parsed) = try_parse_rfc3164(
        trimmed,
        after_pri,
        pri,
        facility,
        severity,
        ingest_time_ms,
        default_offset,
    ) {
        return parsed;
    }

    // 3. Zero-drop unstructured fallback
    ParsedSyslogMessage {
        format: SyslogFormat::Unstructured,
        pri,
        facility,
        severity,
        version: None,
        event_time_ms: ingest_time_ms,
        hostname: None,
        app_name: None,
        proc_id: None,
        msg_id: None,
        structured_data: Map::new(),
        message: after_pri.trim().to_string(),
        raw: trimmed.to_string(),
    }
}

fn parse_pri(s: &str) -> (Option<u8>, &str) {
    let Some(rest) = s.strip_prefix('<') else {
        return (None, s);
    };
    let Some(close) = rest.find('>') else {
        return (None, s);
    };
    if !(1..=3).contains(&close) {
        return (None, s);
    }
    let digits = &rest[..close];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (None, s);
    }
    match digits.parse::<u8>() {
        Ok(pri) if pri <= 191 => (Some(pri), &rest[close + 1..]),
        _ => (None, s),
    }
}

fn nil_opt(tok: &str) -> Option<String> {
    let t = tok.trim();
    if t.is_empty() || t == "-" {
        None
    } else {
        Some(t.to_string())
    }
}

fn try_parse_rfc5424(
    raw_full: &str,
    after_pri: &str,
    pri: Option<u8>,
    facility: Option<u8>,
    severity: Option<u8>,
    ingest_time_ms: i64,
) -> Option<ParsedSyslogMessage> {
    let (ver_tok, rest) = split_single_sp(after_pri)?;
    if ver_tok.is_empty() || ver_tok.len() > 2 || !ver_tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = ver_tok.parse::<u8>().ok()?;
    if version == 0 {
        return None;
    }

    let (ts_tok, rest) = split_single_sp(rest)?;
    let (host_tok, rest) = split_single_sp(rest)?;
    let (app_tok, rest) = split_single_sp(rest)?;
    let (proc_tok, rest) = split_single_sp(rest)?;
    let (msgid_tok, rest) = split_single_sp(rest)?;

    let event_time_ms = if ts_tok == "-" {
        ingest_time_ms
    } else {
        chrono::DateTime::parse_from_rfc3339(ts_tok)
            .ok()?
            .timestamp_millis()
    };

    let (structured_data, after_sd) = parse_rfc5424_structured_data(rest)?;
    let after_sp = after_sd.strip_prefix(' ').unwrap_or(after_sd);
    let msg_raw = after_sp.strip_prefix('\u{FEFF}').unwrap_or(after_sp);

    Some(ParsedSyslogMessage {
        format: SyslogFormat::Rfc5424,
        pri,
        facility,
        severity,
        version: Some(version),
        event_time_ms,
        hostname: nil_opt(host_tok),
        app_name: nil_opt(app_tok),
        proc_id: nil_opt(proc_tok),
        msg_id: nil_opt(msgid_tok),
        structured_data,
        message: msg_raw.to_string(),
        raw: raw_full.to_string(),
    })
}

fn split_single_sp(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(' ')?;
    Some((&s[..idx], &s[idx + 1..]))
}

/// Parse RFC 5424 STRUCTURED-DATA (`"-"` or one or more `[sd-id k="v" ...]`) returning the parsed
/// JSON map and the remaining slice starting at the optional SP before MSG.
fn parse_rfc5424_structured_data(input: &str) -> Option<(Map<String, Value>, &str)> {
    if let Some(rest) = input.strip_prefix('-') {
        if rest.is_empty() || rest.starts_with(' ') {
            return Some((Map::new(), rest));
        }
        return None;
    }
    if !input.starts_with('[') {
        return None;
    }
    let mut sd_map = Map::new();
    let mut rest = input;
    let mut elements = 0usize;
    while rest.starts_with('[') && elements < 32 {
        elements += 1;
        rest = &rest[1..];
        let mut idx = 0usize;
        let bytes = rest.as_bytes();
        // Read SD-ID up to SP or ']'
        while idx < bytes.len() && bytes[idx] != b' ' && bytes[idx] != b']' {
            idx += 1;
        }
        if idx == 0 || idx >= bytes.len() {
            return None;
        }
        let sd_id = rest[..idx].to_string();
        let mut params = Map::new();
        while idx < bytes.len() && bytes[idx] != b']' {
            while idx < bytes.len() && bytes[idx] == b' ' {
                idx += 1;
            }
            if idx >= bytes.len() || bytes[idx] == b']' {
                break;
            }
            let key_start = idx;
            while idx < bytes.len() && bytes[idx] != b'=' && bytes[idx] != b']' {
                idx += 1;
            }
            if idx >= bytes.len() || bytes[idx] != b'=' {
                return None;
            }
            let key = rest[key_start..idx].trim().to_string();
            idx += 1; // skip '='
            if idx >= bytes.len() || bytes[idx] != b'"' {
                return None;
            }
            idx += 1; // skip opening '"'
            let mut val = String::new();
            let mut closed = false;
            while idx < bytes.len() {
                let b = bytes[idx];
                if b == b'\\' && idx + 1 < bytes.len() {
                    let ch = rest[idx + 1..].chars().next()?;
                    val.push(ch);
                    idx += 1 + ch.len_utf8();
                } else if b == b'"' {
                    idx += 1;
                    closed = true;
                    break;
                } else {
                    // Advance by valid UTF-8 char
                    let ch = rest[idx..].chars().next()?;
                    val.push(ch);
                    idx += ch.len_utf8();
                }
            }
            if !closed {
                return None;
            }
            if !key.is_empty() && params.len() < 64 {
                params.insert(key, Value::String(val));
            }
        }
        if idx >= bytes.len() || bytes[idx] != b']' {
            return None;
        }
        rest = &rest[idx + 1..];
        sd_map.insert(sd_id, Value::Object(params));
    }
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    Some((sd_map, rest))
}

fn try_parse_rfc3164(
    raw_full: &str,
    after_pri: &str,
    pri: Option<u8>,
    facility: Option<u8>,
    severity: Option<u8>,
    ingest_time_ms: i64,
    default_offset: Option<IngestTimeZone>,
) -> Option<ParsedSyslogMessage> {
    let s = after_pri.trim_start();
    if s.len() < 15 {
        return None;
    }
    // `get` instead of `&s[..3]`: byte 3 can fall inside a multi-byte char on hostile input.
    let mon = s.get(..3)?;
    if !matches!(
        mon,
        "Jan" | "Feb" | "Mar" | "Apr" | "May" | "Jun" | "Jul" | "Aug" | "Sep" | "Oct" | "Nov" | "Dec"
    ) || !s.as_bytes()[3].is_ascii_whitespace()
    {
        return None;
    }

    // Consume: `MMM` + spaces + `D`/`DD` + spaces + `HH:MM:SS`
    let after_mon = s[3..].trim_start();
    let day_end = after_mon.find(|c: char| c.is_ascii_whitespace())?;
    let day_tok = &after_mon[..day_end];
    if !(1..=2).contains(&day_tok.len()) || !day_tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after_day = after_mon[day_end..].trim_start();
    if after_day.len() < 8 {
        return None;
    }
    let hms_tok = after_day.get(..8)?;
    if hms_tok.as_bytes()[2] != b':' || hms_tok.as_bytes()[5] != b':' {
        return None;
    }
    let ts_str = format!("{mon} {day_tok} {hms_tok}");
    let tz = default_offset.unwrap_or_else(IngestTimeZone::utc);
    let event_time_ms = parse_rfc3164_with_tz_ms(&ts_str, ingest_time_ms, tz)?;

    let rest = after_day[8..].trim_start();
    if rest.is_empty() {
        return Some(ParsedSyslogMessage {
            format: SyslogFormat::Rfc3164,
            pri,
            facility,
            severity,
            version: None,
            event_time_ms,
            hostname: None,
            app_name: None,
            proc_id: None,
            msg_id: None,
            structured_data: Map::new(),
            message: String::new(),
            raw: raw_full.to_string(),
        });
    }

    let (host_tok, after_host) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&rest[..idx], rest[idx..].trim_start()),
        None => (rest, ""),
    };
    let hostname = (!host_tok.is_empty() && !host_tok.ends_with(':')).then(|| host_tok.to_string());
    let body = if hostname.is_some() { after_host } else { rest };

    let (app_name, proc_id, message) = parse_rfc3164_tag_and_msg(body);

    Some(ParsedSyslogMessage {
        format: SyslogFormat::Rfc3164,
        pri,
        facility,
        severity,
        version: None,
        event_time_ms,
        hostname,
        app_name,
        proc_id,
        msg_id: None,
        structured_data: Map::new(),
        message,
        raw: raw_full.to_string(),
    })
}

fn parse_rfc3164_tag_and_msg(body: &str) -> (Option<String>, Option<String>, String) {
    if let Some(colon_idx) = body.find(':') {
        let candidate = &body[..colon_idx];
        // RFC 3164 TAG is up to 32 alphanumeric / '-', '_', '.', '/', optional `[pid]`, no spaces.
        if !candidate.is_empty()
            && candidate.len() <= 64
            && !candidate.bytes().any(|b| b.is_ascii_whitespace())
        {
            let msg = body[colon_idx + 1..].trim_start().to_string();
            if let Some(open) = candidate.find('[') {
                if let Some(close) = candidate.strip_suffix(']') {
                    let app = close[..open].trim();
                    let pid = close[open + 1..].trim();
                    return (
                        (!app.is_empty()).then(|| app.to_string()),
                        (!pid.is_empty()).then(|| pid.to_string()),
                        msg,
                    );
                }
            }
            return (Some(candidate.to_string()), None, msg);
        }
    }
    (None, None, body.to_string())
}

fn syslog_severity_to_ocsf(sev: Option<u8>) -> (u8, &'static str) {
    match sev {
        Some(0) => (6, "Fatal"),
        Some(1 | 2) => (5, "Critical"),
        Some(3) => (4, "High"),
        Some(4) => (3, "Medium"),
        Some(5) => (2, "Low"),
        _ => (1, "Informational"),
    }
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

/// Convert a syslog line into a canonical OCSF `1.10.0` [`OcsfRecord`] with
/// `metadata.log_source = "syslog"`.
///
/// Attempts specialized built-in/auto-forged VRL parsing via `registry` first; if the message is
/// unclassified (`class_uid == 0`), builds a clean OCSF `1.10.0` record directly from the parsed
/// RFC 5424 / RFC 3164 fields so valid syslog messages are never stranded in quarantine.
pub fn syslog_line_to_ocsf_record(
    registry: &ParserRegistry,
    tenant_id: &str,
    raw_line: &str,
    transport: &str,
    peer_addr: SocketAddr,
    ingest_time_ms: i64,
    shard_id: u16,
) -> Option<OcsfRecord> {
    syslog_line_to_ocsf_record_with_offset(
        registry,
        tenant_id,
        raw_line,
        transport,
        peer_addr,
        ingest_time_ms,
        shard_id,
        None,
    )
}

/// Timezone-aware variant of [`syslog_line_to_ocsf_record`] applying `default_offset` to RFC 3164
/// yearless timestamps (D10).
#[allow(clippy::too_many_arguments)]
pub fn syslog_line_to_ocsf_record_with_offset(
    registry: &ParserRegistry,
    tenant_id: &str,
    raw_line: &str,
    transport: &str,
    peer_addr: SocketAddr,
    ingest_time_ms: i64,
    shard_id: u16,
    default_offset: Option<chrono::FixedOffset>,
) -> Option<OcsfRecord> {
    syslog_line_to_ocsf_record_with_tz(
        registry,
        tenant_id,
        raw_line,
        transport,
        peer_addr,
        ingest_time_ms,
        shard_id,
        default_offset.map(IngestTimeZone::Fixed),
    )
}

/// Zone-aware [`syslog_line_to_ocsf_record_with_offset`] (R2 D10).
#[allow(clippy::too_many_arguments)]
pub fn syslog_line_to_ocsf_record_with_tz(
    registry: &ParserRegistry,
    tenant_id: &str,
    raw_line: &str,
    transport: &str,
    peer_addr: SocketAddr,
    ingest_time_ms: i64,
    shard_id: u16,
    default_offset: Option<IngestTimeZone>,
) -> Option<OcsfRecord> {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return None;
    }

    let parsed = parse_syslog_message_with_tz(trimmed, ingest_time_ms, default_offset);
    let policy = registry.dirty_data_policy();
    let event_time_ms = clamp_event_time(parsed.event_time_ms, ingest_time_ms, &policy);

    // Push P0-5 / NAN-4907: Use the untrusted parse path (disables `try_direct_ocsf`) so raw
    // syslog senders cannot spoof arbitrary OCSF `class_uid` / `metadata.log_source` / `source_type`
    // by sending pre-formed OCSF JSON on `:514`.
    let parsed_outcome = registry.try_parse_raw_for_tenant_untrusted_with_origin(
        tenant_id,
        None,
        trimmed,
        Some(event_time_ms),
        ingest_time_ms,
        shard_id,
    );
    if matches!(parsed_outcome, Ok(None)) {
        return None;
    }
    if let Ok(Some((mut rec, from_pipeline))) = parsed_outcome {
        // f149: a tenant pipeline may mask this line, so its result is final. Rebuilding the event
        // from the raw line, as done below for unparsed lines, would store what it withheld.
        if is_pipeline_failure_record(&rec) {
            strip_reserved_and_tag_syslog(&mut rec, registry, transport, peer_addr);
            stamp_record_authoritative_tenant(&mut rec, tenant_id);
            return Some(rec);
        }
        if rec.class_uid != 0 || from_pipeline {
            let is_priv_src = |s: &str| {
                let t = s.trim();
                t.eq_ignore_ascii_case("detection_finding")
                    || t.eq_ignore_ascii_case("signals")
                    || t.eq_ignore_ascii_case("findings")
                    || t.eq_ignore_ascii_case("audit")
                    || t.eq_ignore_ascii_case("synthetics")
            };
            if is_priv_src(&rec.source_type) {
                rec.source_type = SYSLOG_LOG_SOURCE.to_string();
                rec.source_type_id = registry.source_type_id(SYSLOG_LOG_SOURCE);
                if let Some(md) = rec
                    .payload
                    .as_object_mut()
                    .and_then(|o| o.get_mut("metadata"))
                    .and_then(serde_json::Value::as_object_mut)
                {
                    md.insert(
                        "log_source".to_string(),
                        serde_json::Value::String(SYSLOG_LOG_SOURCE.to_string()),
                    );
                }
            }
            if parsed.format == SyslogFormat::Rfc3164 && default_offset.is_some() {
                // Round 3 #13: a zone pushed for the source (log_sources.timezone) also wins
                // over the listener-wide default.
                let parser_has_tz = registry.source_timezone(&rec.source_type).is_some()
                    || registry
                        .get_parser_info_for_tenant(tenant_id, &rec.source_type)
                        .and_then(|info| info.default_timezone)
                        .is_some();
                if !parser_has_tz && rec.event_time_ms != event_time_ms {
                    rec.event_time_ms = event_time_ms;
                    if let Some(obj) = rec.payload.as_object_mut() {
                        obj.insert("time".to_string(), json!(event_time_ms));
                    }
                    // Keep the self-routing UUIDv8 in step with the corrected time so row
                    // expand hits Pass 1 instead of a full-store scan.
                    rec.remint_id_if_routing_stale();
                }
            }
            strip_reserved_and_tag_syslog(&mut rec, registry, transport, peer_addr);
            if !from_pipeline {
                add_syslog_header_fields(&mut rec, &parsed);
            }
            stamp_record_authoritative_tenant(&mut rec, tenant_id);
            return Some(rec);
        }
    }

    // Build canonical OCSF 1.10.0 syslog record directly.
    let (sev_id, sev_name) = syslog_severity_to_ocsf(parsed.severity);
    let seq = SYSLOG_SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let id_bytes = mint_uuidv8(event_time_ms, SYSLOG_OCSF_CLASS_UID, shard_id, seq);
    let uid_str = uuid::Uuid::from_bytes(id_bytes).to_string();
    let source_type_id = registry.source_type_id(SYSLOG_LOG_SOURCE);

    let mut message = parsed.message.clone();
    let mut raw_data = parsed.raw.clone();
    if policy.max_raw_data_bytes > 0 {
        if message.len() > policy.max_raw_data_bytes {
            message = truncate_utf8(&message, policy.max_raw_data_bytes).to_string();
        }
        if raw_data.len() > policy.max_raw_data_bytes {
            raw_data = truncate_utf8(&raw_data, policy.max_raw_data_bytes).to_string();
        }
    }

    let mut metadata = Map::new();
    metadata.insert("version".to_string(), json!("1.10.0"));
    metadata.insert("uid".to_string(), json!(uid_str));
    metadata.insert("log_source".to_string(), json!(SYSLOG_LOG_SOURCE));
    metadata.insert(
        "product".to_string(),
        json!({
            "name": parsed.app_name.as_deref().unwrap_or("syslog"),
            "vendor_name": "syslog",
        }),
    );

    let mut payload = Map::new();
    payload.insert("class_uid".to_string(), json!(SYSLOG_OCSF_CLASS_UID));
    payload.insert("class_name".to_string(), json!("Application Lifecycle"));
    payload.insert("category_uid".to_string(), json!(SYSLOG_OCSF_CATEGORY_UID));
    payload.insert("category_name".to_string(), json!("Application Activity"));
    payload.insert("activity_id".to_string(), json!(SYSLOG_OCSF_ACTIVITY_ID));
    payload.insert("activity_name".to_string(), json!("Other"));
    payload.insert(
        "type_uid".to_string(),
        json!(SYSLOG_OCSF_CLASS_UID * 100 + SYSLOG_OCSF_ACTIVITY_ID),
    );
    payload.insert("time".to_string(), json!(event_time_ms));
    payload.insert("severity_id".to_string(), json!(sev_id));
    payload.insert("severity".to_string(), json!(sev_name));
    payload.insert(
        "status_id".to_string(),
        json!(if sev_id >= 4 { 2 } else { 1 }),
    );
    payload.insert("message".to_string(), json!(message));
    payload.insert("raw_data".to_string(), json!(raw_data));
    payload.insert("source_type".to_string(), json!(SYSLOG_LOG_SOURCE));
    if let Some(ref host) = parsed.hostname {
        payload.insert("device".to_string(), json!({ "hostname": host }));
    }
    if let Some(ref app) = parsed.app_name {
        payload.insert("app_name".to_string(), json!(app));
        let mut proc_obj = Map::new();
        proc_obj.insert("name".to_string(), json!(app));
        if let Some(ref pid_str) = parsed.proc_id {
            if let Ok(pid_num) = pid_str.parse::<i64>() {
                proc_obj.insert("pid".to_string(), json!(pid_num));
            }
        }
        payload.insert("process".to_string(), Value::Object(proc_obj));
    }
    payload.insert(
        "src_endpoint".to_string(),
        json!({ "ip": peer_addr.ip().to_string(), "port": peer_addr.port() }),
    );
    payload.insert("metadata".to_string(), Value::Object(metadata));

    let mut syslog_meta = Map::new();
    syslog_meta.insert("format".to_string(), json!(parsed.format.as_str()));
    syslog_meta.insert("transport".to_string(), json!(transport));
    syslog_meta.insert("peer_addr".to_string(), json!(peer_addr.to_string()));
    if let Some(p) = parsed.pri {
        syslog_meta.insert("pri".to_string(), json!(p));
    }
    if let Some(fac) = parsed.facility {
        syslog_meta.insert("facility".to_string(), json!(fac));
    }
    if let Some(sev) = parsed.severity {
        syslog_meta.insert("severity".to_string(), json!(sev));
    }
    if let Some(ver) = parsed.version {
        syslog_meta.insert("version".to_string(), json!(ver));
    }
    if let Some(ref pid) = parsed.proc_id {
        syslog_meta.insert("proc_id".to_string(), json!(pid));
    }
    if let Some(ref mid) = parsed.msg_id {
        syslog_meta.insert("msg_id".to_string(), json!(mid));
    }
    if !parsed.structured_data.is_empty() {
        syslog_meta.insert(
            "structured_data".to_string(),
            Value::Object(parsed.structured_data),
        );
    }
    let mut unmapped = Map::new();
    unmapped.insert("syslog".to_string(), Value::Object(syslog_meta));
    payload.insert("unmapped".to_string(), Value::Object(unmapped));

    let payload_val = Value::Object(payload);
    let wire_bytes = serde_json::to_vec(&payload_val)
        .map(|b| b.len())
        .unwrap_or(0);
    if policy.max_event_bytes > 0 && wire_bytes > policy.max_event_bytes {
        return None;
    }

    let mut rec = OcsfRecord {
        id: id_bytes,
        event_time_ms,
        ingest_time_ms,
        class_uid: SYSLOG_OCSF_CLASS_UID,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id,
        source_type: SYSLOG_LOG_SOURCE.to_string(),
        payload: payload_val,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    };
    stamp_record_authoritative_tenant(&mut rec, tenant_id);
    Some(rec)
}

/// Stamp the listener's own facts (source, transport, peer) on a parsed record. Adds nothing taken
/// from the line itself, so it is safe on records a tenant pipeline masked or withheld.
fn strip_reserved_and_tag_syslog(
    rec: &mut OcsfRecord,
    registry: &ParserRegistry,
    transport: &str,
    peer_addr: SocketAddr,
) {
    // Push P0-5 / NAN-4907: ALWAYS overwrite `rec.source_type` and recompute `rec.source_type_id`
    // so untrusted syslog payloads can never hijack stripe `source_type_id` indexes.
    rec.source_type = SYSLOG_LOG_SOURCE.to_string();
    rec.source_type_id = registry.source_type_id(SYSLOG_LOG_SOURCE);
    let Value::Object(ref mut payload) = rec.payload else {
        return;
    };
    payload.insert("source_type".to_string(), json!(SYSLOG_LOG_SOURCE));
    if !matches!(payload.get("metadata"), Some(Value::Object(_))) {
        payload.insert("metadata".to_string(), Value::Object(Map::new()));
    }
    if let Some(Value::Object(ref mut m)) = payload.get_mut("metadata") {
        m.insert("log_source".to_string(), json!(SYSLOG_LOG_SOURCE));
    }
    if payload.get("src_endpoint").is_none() {
        payload.insert(
            "src_endpoint".to_string(),
            json!({ "ip": peer_addr.ip().to_string(), "port": peer_addr.port() }),
        );
    }
    let unmapped = payload
        .entry("unmapped".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(ref mut u) = unmapped {
        // Strip untrusted `_nano_*` fields on external syslog input.
        u.retain(|k, _| !k.starts_with("_nano_"));
        u.insert("syslog_transport".to_string(), json!(transport));
    }
    rec.wire_bytes = serde_json::to_vec(&rec.payload)
        .map(|b| b.len())
        .unwrap_or(rec.wire_bytes);
}

/// Add fields read from the syslog header (host, structured data) that the parser left out.
fn add_syslog_header_fields(rec: &mut OcsfRecord, parsed: &ParsedSyslogMessage) {
    let Value::Object(ref mut payload) = rec.payload else {
        return;
    };
    let mut changed = false;
    if payload.get("device").is_none() {
        if let Some(ref host) = parsed.hostname {
            payload.insert("device".to_string(), json!({ "hostname": host }));
            changed = true;
        }
    }
    if !parsed.structured_data.is_empty() {
        if let Some(Value::Object(u)) = payload.get_mut("unmapped") {
            u.insert(
                "syslog_structured_data".to_string(),
                Value::Object(parsed.structured_data.clone()),
            );
            changed = true;
        }
    }
    if changed {
        rec.wire_bytes = serde_json::to_vec(&rec.payload)
            .map(|b| b.len())
            .unwrap_or(rec.wire_bytes);
    }
}

/// Alias for [`SyslogListenerConfig`] for concise call-site imports.
pub type SyslogConfig = SyslogListenerConfig;

fn resolve_syslog_env_path(var: &str) -> Option<PathBuf> {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn resolve_syslog_tls_addr() -> Option<SocketAddr> {
    std::env::var(SYSLOG_TLS_ADDR_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<SocketAddr>().ok())
}

/// Resolve the configured `SO_REUSEPORT` UDP worker count (`NANO_OCSF_SYSLOG_UDP_WORKERS`,
/// clamped `1..=8`, defaulting to `1` for backwards compatibility; D13).
pub fn resolve_syslog_udp_workers() -> usize {
    resolve_syslog_udp_workers_from_lookup(|k| std::env::var(k).ok())
}

/// Deterministic lookup-driven variant of [`resolve_syslog_udp_workers`] for unit tests.
pub fn resolve_syslog_udp_workers_from_lookup<F>(lookup: F) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    lookup(SYSLOG_UDP_WORKERS_ENV)
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, MAX_SYSLOG_UDP_WORKERS)
}

/// Resolve default RFC 3164 timezone from `NANO_OCSF_SYSLOG_TIMEZONE` (D10).
pub fn resolve_syslog_timezone() -> Option<String> {
    std::env::var(SYSLOG_TIMEZONE_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Configuration for the native Syslog UDP/TCP/TLS listener.
#[derive(Clone)]
pub struct SyslogListenerConfig {
    /// Optional UDP bind address (env: `NANO_OCSF_SYSLOG_UDP_ADDR`; `None` = unbound).
    pub udp_addr: Option<SocketAddr>,
    /// Optional TCP bind address (env: `NANO_OCSF_SYSLOG_TCP_ADDR`; `None` = unbound).
    pub tcp_addr: Option<SocketAddr>,
    /// Optional RFC 5425 Syslog-over-TLS bind address (env: `NANO_OCSF_SYSLOG_TLS_ADDR`; D9).
    pub tls_addr: Option<SocketAddr>,
    /// PEM certificate chain file for Syslog-over-TLS (env: `NANO_OCSF_SYSLOG_TLS_CERT_FILE`; D9).
    pub tls_cert_path: Option<PathBuf>,
    /// PEM private key file for Syslog-over-TLS (env: `NANO_OCSF_SYSLOG_TLS_KEY_FILE`; D9).
    pub tls_key_path: Option<PathBuf>,
    /// Number of `SO_REUSEPORT` UDP receiver workers (`1..=8`, default `1`; env:
    /// `NANO_OCSF_SYSLOG_UDP_WORKERS`; D13).
    pub udp_workers: usize,
    /// Optional default timezone applied when normalizing yearless RFC 3164 timestamps
    /// (env: `NANO_OCSF_SYSLOG_TIMEZONE`; default UTC; D10).
    pub default_timezone: Option<String>,
    /// Optional comma-separated source-IP/CIDR allowlist enforced at socket `recv_from`/`accept`
    /// across UDP, TCP, and TLS listeners (env: `NANO_OCSF_SYSLOG_ALLOW_CIDRS`).
    ///
    /// Fails closed on startup if non-empty and malformed; `None` or empty allows all peers and
    /// emits a prominent startup warning whenever a listener binds a non-loopback address.
    pub allow_cidrs: Option<String>,
    /// Maximum accepted datagram/frame length in bytes (default `64 KiB`).
    pub max_frame_bytes: usize,
    /// Maximum concurrent TCP/TLS client connections (default `1024`).
    pub max_tcp_connections: usize,
    /// Per-connection TCP/TLS idle read timeout (default `300s`).
    pub tcp_idle_timeout: Duration,
    /// RFC 6587 TCP/TLS framing mode (`auto|octet|newline`; env: `NANO_OCSF_SYSLOG_TCP_FRAMING`).
    pub tcp_framing: SyslogTcpFramingMode,
    /// Maximum total bytes queued in the UDP MPSC channel (default `32 MiB`; Push P1-4).
    pub max_udp_queued_bytes: usize,
    /// Tenant scope stamped onto ingested syslog records (env: `NANO_OCSF_SYSLOG_TENANT_ID`,
    /// falling back to `NANO_TENANT_ID` / `"default"`).
    pub tenant_id: String,
    /// Shard ID stamped into minted RFC 9562 UUIDv8 IDs.
    pub shard_id: u16,
    /// Shared ingestion pause gate (respects `POST /internal/ingest/pause` and startup hydration).
    pub pause_gate: Arc<IngestPauseGate>,
    /// Optional explicit startup control-plane hydration flag (`None` = standalone/hydrated).
    /// While `Some(false)`, syslog admission holds/rejects writes identically to pause (P1-27).
    pub startup_hydrated: Option<Arc<AtomicBool>>,
    /// Optional shared disk-pressure monitor.
    pub disk_pressure: Option<Arc<DiskPressureStatus>>,
    /// Optional Day-1 ingest enricher.
    pub enricher: Option<Arc<IngestEnricher>>,
    /// Enrichment tenant grant.
    pub enrichment_grant: EnrichmentGrant,
    /// Optional Tier-0 real-time detection engine.
    pub tier0_engine: Option<Arc<Tier0DetectionEngine>>,
    /// Optional Tier-0 signal ring buffer.
    pub tier0_ring: Option<Arc<Tier0SignalRingBuffer>>,
    /// Optional Tier-0 per-`(tenant, rule)` flood circuit breaker (defaults to
    /// `Tier0RuleFloodBreaker::from_env()` when `None`).
    pub tier0_breaker: Option<Arc<Tier0RuleFloodBreaker>>,
    /// Infallible downstream sink (e.g. unit test collector or `LiveIngestPipeline::start`).
    pub sink: Option<IngestSink>,
    /// Fallible downstream sink (e.g. `LiveIngestPipeline::start_fallible`).
    pub fallible_sink: Option<FallibleIngestSink>,
}

impl Default for SyslogListenerConfig {
    fn default() -> Self {
        Self {
            udp_addr: None,
            tcp_addr: None,
            tls_addr: resolve_syslog_tls_addr(),
            tls_cert_path: resolve_syslog_env_path(SYSLOG_TLS_CERT_FILE_ENV),
            tls_key_path: resolve_syslog_env_path(SYSLOG_TLS_KEY_FILE_ENV),
            udp_workers: resolve_syslog_udp_workers(),
            default_timezone: resolve_syslog_timezone(),
            allow_cidrs: resolve_syslog_allow_cidrs_env(),
            max_frame_bytes: MAX_SYSLOG_FRAME_BYTES,
            max_tcp_connections: configured_max_syslog_tcp_connections(),
            tcp_idle_timeout: Duration::from_secs(DEFAULT_SYSLOG_TCP_IDLE_TIMEOUT_SECS),
            tcp_framing: resolve_syslog_tcp_framing(),
            max_udp_queued_bytes: configured_syslog_udp_queued_bytes(),
            tenant_id: resolve_syslog_tenant_id(),
            shard_id: 0,
            pause_gate: Arc::new(IngestPauseGate::new()),
            startup_hydrated: None,
            disk_pressure: None,
            enricher: None,
            enrichment_grant: EnrichmentGrant::disabled(),
            tier0_engine: None,
            tier0_ring: None,
            tier0_breaker: None,
            sink: None,
            fallible_sink: None,
        }
    }
}

/// Default maximum concurrent blocking parse/sink jobs across syslog listeners (floor).
const DEFAULT_MAX_SYSLOG_INFLIGHT_PARSES: usize = 64;

fn configured_max_syslog_inflight_parses() -> usize {
    if let Ok(raw) = std::env::var("NANO_OCSF_SYSLOG_MAX_INFLIGHT_PARSES") {
        if !nano_budget::is_auto_or_empty(&raw) {
            if let Ok(n) = raw.trim().parse::<usize>() {
                if n > 0 {
                    return n.clamp(1, 4_096);
                }
            }
        }
    }
    nano_budget::RuntimeResourceBudget::detect()
        .ingest_max_inflight_batches()
        .max(DEFAULT_MAX_SYSLOG_INFLIGHT_PARSES)
}

fn configured_max_syslog_tcp_connections() -> usize {
    if let Ok(raw) = std::env::var("NANO_OCSF_SYSLOG_MAX_TCP_CONNECTIONS") {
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
        .max(DEFAULT_MAX_SYSLOG_TCP_CONNECTIONS)
}

fn configured_syslog_udp_queued_bytes() -> usize {
    if let Ok(raw) = std::env::var("NANO_OCSF_SYSLOG_MAX_UDP_QUEUED_BYTES") {
        if !nano_budget::is_auto_or_empty(&raw) {
            if let Some(bytes) = nano_budget::parse_human_memory_bytes(&raw) {
                return bytes.clamp(1024 * 1024, 2 * 1024 * 1024 * 1024);
            }
        }
    }
    (nano_budget::RuntimeResourceBudget::detect().ingest_max_inflight_bytes() / 2)
        .clamp(MAX_UDP_QUEUED_BYTES, 512 * 1024 * 1024)
}

fn configured_syslog_tcp_global_buffered_bytes() -> usize {
    if let Ok(raw) = std::env::var("NANO_OCSF_SYSLOG_TCP_GLOBAL_BUFFERED_BYTES") {
        if !nano_budget::is_auto_or_empty(&raw) {
            if let Some(bytes) = nano_budget::parse_human_memory_bytes(&raw) {
                return bytes.clamp(1024 * 1024, 2 * 1024 * 1024 * 1024);
            }
        }
    }
    (nano_budget::RuntimeResourceBudget::detect().ingest_max_inflight_bytes() / 2)
        .clamp(MAX_SYSLOG_TCP_GLOBAL_BUFFERED_BYTES, 512 * 1024 * 1024)
}

fn configured_max_concurrent_udp_flush_batches() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .ingest_flush_concurrency()
        .max(MAX_CONCURRENT_UDP_FLUSH_BATCHES)
}

#[derive(Clone)]
struct SyslogDispatch {
    registry: Arc<ParserRegistry>,
    sink: Option<IngestSink>,
    fallible_sink: Option<FallibleIngestSink>,
    enricher: Option<Arc<IngestEnricher>>,
    enrichment_grant: EnrichmentGrant,
    tier0_engine: Option<Arc<Tier0DetectionEngine>>,
    tier0_ring: Option<Arc<Tier0SignalRingBuffer>>,
    tier0_breaker: Arc<Tier0RuleFloodBreaker>,
    pause_gate: Arc<IngestPauseGate>,
    startup_hydrated: Option<Arc<AtomicBool>>,
    disk_pressure: Option<Arc<DiskPressureStatus>>,
    parse_sem: Arc<Semaphore>,
    tenant_id: String,
    shard_id: u16,
    default_tz_offset: Option<IngestTimeZone>,
    allowlist: Option<Arc<SyslogIpAllowlist>>,
    reject_log_limiter: Arc<RejectLogRateLimiter>,
    tcp_buffered_bytes: Arc<AtomicUsize>,
    tcp_global_buffered_bytes_cap: usize,
    metrics: Arc<SyslogMetrics>,
}

impl SyslogDispatch {
    #[inline]
    fn check_peer_allowed(&self, peer: SocketAddr, transport: &'static str) -> bool {
        let Some(ref allowlist) = self.allowlist else {
            return true;
        };
        if allowlist.is_allowed(peer.ip()) {
            return true;
        }
        let rejected_total = self
            .metrics
            .rejected_ip_count
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        if let Some(suppressed_since_last) = self.reject_log_limiter.should_log() {
            tracing::warn!(
                transport,
                peer_ip = %peer.ip(),
                rejected_total,
                suppressed_since_last,
                env = SYSLOG_ALLOW_CIDRS_ENV,
                "Rejected syslog peer outside configured CIDR allowlist"
            );
        }
        false
    }

    #[inline]
    fn is_startup_hydrated(&self) -> bool {
        self.pause_gate.is_startup_hydrated()
            && self
                .startup_hydrated
                .as_ref()
                .is_none_or(|flag| flag.load(Ordering::Acquire))
    }

    fn is_paused(&self) -> bool {
        self.pause_gate.is_paused() || !self.is_startup_hydrated()
    }

    fn is_backpressured(&self) -> bool {
        self.disk_pressure
            .as_ref()
            .is_some_and(|dp| dp.is_ingest_backpressured())
    }

    /// Reliable TCP batch dispatch with bounded retry (`TCP_SINK_MAX_ATTEMPTS`) on `fallible_sink`
    /// failure. Returns `Err(())` if all attempts fail so `handle_tcp_client` closes the TCP
    /// connection rather than discarding frames while ACKing the TCP window (Push P0-6).
    async fn ingest_tcp_batch_reliable(
        &self,
        items: Vec<(String, SocketAddr)>,
        transport: &'static str,
        cancel: &mut SyslogCancellationToken,
    ) -> std::result::Result<(), ()> {
        if items.is_empty() {
            return Ok(());
        }
        let shared_items = Arc::new(items);
        let ingest_time_ms = chrono::Utc::now().timestamp_millis();

        for attempt in 1..=TCP_SINK_MAX_ATTEMPTS {
            let Ok(permit) = self.parse_sem.clone().acquire_owned().await else {
                return Err(());
            };
            let this = self.clone();
            let batch_items = Arc::clone(&shared_items);
            let outcome = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                this.execute_syslog_batch_blocking(&batch_items, transport, ingest_time_ms)
            })
            .await;

            match outcome {
                Ok(Ok(accepted)) => {
                    if accepted > 0 {
                        self.metrics
                            .accepted_events
                            .fetch_add(accepted, Ordering::Relaxed);
                    }
                    return Ok(());
                }
                Ok(Err((accepted, err))) => {
                    tracing::warn!(
                        error = %err,
                        attempt,
                        max_attempts = TCP_SINK_MAX_ATTEMPTS,
                        batch_size = accepted,
                        "Syslog TCP fallible_sink write failed"
                    );
                    if attempt == TCP_SINK_MAX_ATTEMPTS {
                        self.metrics
                            .sink_errors
                            .fetch_add(accepted, Ordering::Relaxed);
                        return Err(());
                    }
                    let backoff = Duration::from_millis(25 * (attempt as u64));
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            self.metrics
                                .sink_errors
                                .fetch_add(accepted, Ordering::Relaxed);
                            return Err(());
                        }
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }
                Err(join_err) => {
                    tracing::error!(error = %join_err, "Syslog TCP parse/sink worker task failed");
                    return Err(());
                }
            }
        }
        Err(())
    }

    async fn ingest_udp_batch(&self, items: Vec<UdpQueuedDatagram>) {
        if items.is_empty() {
            return;
        }
        let item_count = items.len() as u64;
        if self.is_paused() {
            self.metrics
                .dropped_paused
                .fetch_add(item_count, Ordering::Relaxed);
            return;
        }
        if self.is_backpressured() {
            self.metrics
                .dropped_backpressure
                .fetch_add(item_count, Ordering::Relaxed);
            return;
        }
        let Ok(permit) = self.parse_sem.clone().acquire_owned().await else {
            return;
        };
        let this = self.clone();
        let ingest_time_ms = chrono::Utc::now().timestamp_millis();
        let _ = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let raw_items: Vec<(String, SocketAddr)> = items
                .iter()
                .map(|d| (d.raw.clone(), d.peer))
                .collect();
            drop(items);
            match this.execute_syslog_batch_blocking(&raw_items, "udp", ingest_time_ms) {
                Ok(accepted) => {
                    if accepted > 0 {
                        this.metrics
                            .accepted_events
                            .fetch_add(accepted, Ordering::Relaxed);
                    }
                }
                Err((accepted, err)) => {
                    this.metrics
                        .sink_errors
                        .fetch_add(accepted, Ordering::Relaxed);
                    tracing::warn!(
                        error = %err,
                        transport = "udp",
                        batch_size = accepted,
                        "Syslog fallible_sink write failed"
                    );
                }
            }
        })
        .await;
    }

    fn execute_syslog_batch_blocking(
        &self,
        items: &[(String, SocketAddr)],
        transport: &'static str,
        ingest_time_ms: i64,
    ) -> std::result::Result<u64, (u64, anyhow::Error)> {
        let mut batch: Vec<OcsfRecord> = Vec::with_capacity(items.len());
        for (raw, peer_addr) in items {
            if let Some(rec) = syslog_line_to_ocsf_record_with_tz(
                &self.registry,
                &self.tenant_id,
                raw,
                transport,
                *peer_addr,
                ingest_time_ms,
                self.shard_id,
                self.default_tz_offset,
            ) {
                batch.push(rec);
            }
        }
        // R3-a2-6: the (class, UTC day) fan-out cap of HTTP ingest. A syslog stream has no
        // request to refuse, so events past the first buckets of the batch are dropped and
        // counted (`dropped_bucket_cap`) instead of creating hundreds of segments.
        let dropped = crate::ingest::server::drop_records_past_bucket_cap(
            &mut batch,
            crate::ingest::server::max_buckets_per_request(),
        );
        if dropped > 0 {
            self.metrics.dropped_bucket_cap.fetch_add(dropped as u64, Ordering::Relaxed);
            tracing::warn!(
                tenant_id = %self.tenant_id,
                dropped,
                "syslog batch spans too many (class, UTC day) buckets; dropped the excess events"
            );
        }
        if batch.is_empty() {
            return Ok(0);
        }
        let accepted = batch.len() as u64;
        // P1-27: Final defense-in-depth admission check inside blocking dispatch so a batch
        // cannot cross into the sink before initial control-plane hydration completes or while paused.
        if !self.is_startup_hydrated() || self.pause_gate.is_paused() {
            return Err((
                accepted,
                anyhow::anyhow!("syslog ingestion blocked: paused or awaiting startup hydration"),
            ));
        }
        if let Some(ref enricher) = self.enricher {
            enricher.enrich_batch_for_tenant(&self.tenant_id, &mut batch, &self.enrichment_grant);
        }
        match (self.fallible_sink.as_ref(), self.sink.as_ref()) {
            (Some(fs), Some(s)) => {
                stamp_batch_authoritative_tenant(&mut batch, &self.tenant_id);
                if let Err(err) = fs(batch.clone()) {
                    return Err((accepted, err));
                }
                eval_syslog_tier0(self, &mut batch);
                s(batch);
            }
            (Some(fs), None) => {
                let pending_tier0 = self.tier0_engine.as_deref().and_then(|engine| {
                    pre_evaluate_tier0_for_post_wal_emit(engine, &self.tenant_id, &batch)
                });
                stamp_batch_authoritative_tenant(&mut batch, &self.tenant_id);
                if let Err(err) = fs(batch) {
                    return Err((accepted, err));
                }
                if let Some(ref ring) = self.tier0_ring {
                    commit_pending_tier0(pending_tier0, ring, &self.tier0_breaker, &self.tenant_id);
                }
            }
            (None, Some(s)) => {
                eval_syslog_tier0(self, &mut batch);
                stamp_batch_authoritative_tenant(&mut batch, &self.tenant_id);
                s(batch);
            }
            (None, None) => {
                eval_syslog_tier0(self, &mut batch);
            }
        }
        Ok(accepted)
    }
}

fn eval_syslog_tier0(dispatch: &SyslogDispatch, records: &mut [OcsfRecord]) {
    let (Some(ref engine), Some(ref ring)) = (&dispatch.tier0_engine, &dispatch.tier0_ring) else {
        return;
    };
    if records.is_empty() || engine.rule_count() == 0 {
        return;
    }
    let matches = engine.evaluate_batch_with_breaker(
        &dispatch.tenant_id,
        records,
        &dispatch.tier0_breaker,
    );
    if !matches.is_empty() {
        let _ = ring.push_matches(&dispatch.tenant_id, records, &matches);
    }
}

/// Running handle for bound native Syslog UDP, TCP, and/or TLS listeners.
pub struct SyslogListenerHandle {
    pub udp_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    pub tls_addr: Option<SocketAddr>,
    pub udp_worker_count: usize,
    cancel: SyslogCancellationToken,
    metrics: Arc<SyslogMetrics>,
    tasks: Vec<JoinHandle<()>>,
}

impl SyslogListenerHandle {
    pub fn metrics(&self) -> SyslogMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Shared live counters, for exporting on the ingest server's `/metrics` (R2 D12 / D13).
    pub fn metrics_arc(&self) -> Arc<SyslogMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn cancellation_token(&self) -> SyslogCancellationToken {
        self.cancel.clone()
    }

    /// Gracefully stop all syslog UDP/TCP/TLS accept and connection loops.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Build a fail-closed RFC 5425 Syslog-over-TLS `tokio_rustls::TlsAcceptor` from PEM cert & key files (D9).
pub fn build_syslog_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let cert_bytes = std::fs::read(cert_path)
        .with_context(|| format!("read syslog TLS certificate {}", cert_path.display()))?;
    if cert_bytes.is_empty() {
        bail!(
            "syslog TLS certificate {} is empty (fail-closed)",
            cert_path.display()
        );
    }
    let key_bytes = std::fs::read(key_path)
        .with_context(|| format!("read syslog TLS private key {}", key_path.display()))?;
    if key_bytes.is_empty() {
        bail!(
            "syslog TLS private key {} is empty (fail-closed)",
            key_path.display()
        );
    }

    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = item.with_context(|| {
            format!(
                "parse PEM certificate block in {}",
                cert_path.display()
            )
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        bail!(
            "syslog TLS certificate {} contains 0 valid PEM certificates",
            cert_path.display()
        );
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).with_context(|| {
        format!(
            "parse PEM private key in {} (expected PKCS#8, RSA, or SEC1 EC key)",
            key_path.display()
        )
    })?;

    let provider = crate::internal_tls::crypto_provider();
    let server_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configure safe TLS protocol versions for Syslog TLS")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configure Syslog TLS server certificate and private key")?;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

#[cfg(unix)]
fn bind_udp_reuseport_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
    )))]
    {
        return std::net::UdpSocket::bind(addr);
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
    ))]
    {
        use std::os::fd::FromRawFd;

        #[cfg(target_os = "linux")]
        const AF_INET: i32 = 2;
        #[cfg(target_os = "linux")]
        const AF_INET6: i32 = 10;
        #[cfg(target_os = "linux")]
        const SOCK_DGRAM: i32 = 2;
        #[cfg(target_os = "linux")]
        const SOL_SOCKET: i32 = 1;
        #[cfg(target_os = "linux")]
        const SO_REUSEADDR: i32 = 2;
        #[cfg(target_os = "linux")]
        const SO_REUSEPORT: i32 = 15;

        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const AF_INET: i32 = 2;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const AF_INET6: i32 = 30;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const SOCK_DGRAM: i32 = 2;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const SOL_SOCKET: i32 = 0xffff;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const SO_REUSEADDR: i32 = 0x0004;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "ios",
        ))]
        const SO_REUSEPORT: i32 = 0x0200;

        extern "C" {
            fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
            fn setsockopt(
                sockfd: i32,
                level: i32,
                optname: i32,
                optval: *const std::ffi::c_void,
                optlen: u32,
            ) -> i32;
            fn bind(sockfd: i32, addr: *const u8, addrlen: u32) -> i32;
            fn close(fd: i32) -> i32;
        }

        let domain = match addr {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        };
        // SAFETY: Standard POSIX `socket(2)` call returning a fresh fd or `-1` on error.
        let fd = unsafe { socket(domain, SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let one: i32 = 1;
        let opt_ptr = (&one as *const i32).cast::<std::ffi::c_void>();
        let opt_len = std::mem::size_of::<i32>() as u32;
        // SAFETY: Valid `fd` and valid pointer/len for `c_int` socket options.
        let rc_addr = unsafe { setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, opt_ptr, opt_len) };
        if rc_addr != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }
        // SAFETY: Valid `fd` and valid pointer/len for `SO_REUSEPORT`.
        let rc_port = unsafe { setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, opt_ptr, opt_len) };
        if rc_port != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }

        let bind_rc = match addr {
            SocketAddr::V4(v4) => {
                #[cfg(target_os = "linux")]
                #[repr(C)]
                struct SockAddrIn {
                    sin_family: u16,
                    sin_port: [u8; 2],
                    sin_addr: [u8; 4],
                    sin_zero: [u8; 8],
                }
                #[cfg(not(target_os = "linux"))]
                #[repr(C)]
                struct SockAddrIn {
                    sin_len: u8,
                    sin_family: u8,
                    sin_port: [u8; 2],
                    sin_addr: [u8; 4],
                    sin_zero: [u8; 8],
                }
                #[cfg(target_os = "linux")]
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be_bytes(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0u8; 8],
                };
                #[cfg(not(target_os = "linux"))]
                let sa = SockAddrIn {
                    sin_len: std::mem::size_of::<SockAddrIn>() as u8,
                    sin_family: AF_INET as u8,
                    sin_port: v4.port().to_be_bytes(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0u8; 8],
                };
                // SAFETY: `sa` matches the OS `sockaddr_in` ABI layout and size.
                unsafe {
                    bind(
                        fd,
                        (&sa as *const SockAddrIn).cast::<u8>(),
                        std::mem::size_of::<SockAddrIn>() as u32,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                #[cfg(target_os = "linux")]
                #[repr(C)]
                struct SockAddrIn6 {
                    sin6_family: u16,
                    sin6_port: [u8; 2],
                    sin6_flowinfo: u32,
                    sin6_addr: [u8; 16],
                    sin6_scope_id: u32,
                }
                #[cfg(not(target_os = "linux"))]
                #[repr(C)]
                struct SockAddrIn6 {
                    sin6_len: u8,
                    sin6_family: u8,
                    sin6_port: [u8; 2],
                    sin6_flowinfo: u32,
                    sin6_addr: [u8; 16],
                    sin6_scope_id: u32,
                }
                #[cfg(target_os = "linux")]
                let sa = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: v6.port().to_be_bytes(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                #[cfg(not(target_os = "linux"))]
                let sa = SockAddrIn6 {
                    sin6_len: std::mem::size_of::<SockAddrIn6>() as u8,
                    sin6_family: AF_INET6 as u8,
                    sin6_port: v6.port().to_be_bytes(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: `sa` matches the OS `sockaddr_in6` ABI layout and size.
                unsafe {
                    bind(
                        fd,
                        (&sa as *const SockAddrIn6).cast::<u8>(),
                        std::mem::size_of::<SockAddrIn6>() as u32,
                    )
                }
            }
        };
        if bind_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }

        // SAFETY: `fd` is a valid, bound UDP socket owned exclusively by us.
        let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        std_sock.set_nonblocking(true)?;
        Ok(std_sock)
    }
}

async fn bind_syslog_udp_sockets(
    addr: SocketAddr,
    workers: usize,
) -> Result<(SocketAddr, Vec<UdpSocket>)> {
    let workers = workers.clamp(1, MAX_SYSLOG_UDP_WORKERS);
    if workers <= 1 {
        let socket = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("bind syslog UDP listener on {addr}"))?;
        let local = socket.local_addr()?;
        return Ok((local, vec![socket]));
    }

    #[cfg(unix)]
    {
        let first_std = bind_udp_reuseport_socket(addr)
            .with_context(|| format!("bind SO_REUSEPORT syslog UDP worker 0 on {addr}"))?;
        let local = first_std.local_addr()?;
        let mut sockets = Vec::with_capacity(workers);
        sockets.push(
            UdpSocket::from_std(first_std)
                .context("wrap SO_REUSEPORT syslog UDP worker 0 in tokio::net::UdpSocket")?,
        );
        for worker_idx in 1..workers {
            let std_sock = bind_udp_reuseport_socket(local).with_context(|| {
                format!("bind SO_REUSEPORT syslog UDP worker {worker_idx} on {local}")
            })?;
            sockets.push(UdpSocket::from_std(std_sock).with_context(|| {
                format!("wrap SO_REUSEPORT syslog UDP worker {worker_idx} in tokio::net::UdpSocket")
            })?);
        }
        Ok((local, sockets))
    }

    #[cfg(not(unix))]
    {
        tracing::warn!(
            requested_workers = workers,
            "SO_REUSEPORT multi-worker UDP syslog is only supported on Unix; falling back to 1 worker"
        );
        let socket = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("bind syslog UDP listener on {addr}"))?;
        let local = socket.local_addr()?;
        Ok((local, vec![socket]))
    }
}

/// Bind and serve a dedicated RFC 5425 Syslog-over-TLS listener (`tokio-rustls`, D9), reusing the
/// exact same framing, tenant isolation, pause/backpressure, and untrusted-parse logic as TCP syslog.
pub async fn serve_syslog_tls(
    registry: Arc<ParserRegistry>,
    mut config: SyslogListenerConfig,
    tls_addr: SocketAddr,
    cert_path: PathBuf,
    key_path: PathBuf,
) -> Result<SyslogListenerHandle> {
    config.udp_addr = None;
    config.tcp_addr = None;
    config.tls_addr = Some(tls_addr);
    config.tls_cert_path = Some(cert_path);
    config.tls_key_path = Some(key_path);
    start_syslog_listeners(registry, config).await
}

/// Bind configured UDP (single or multi-worker `SO_REUSEPORT`), TCP, and/or TLS syslog listeners
/// (passing `127.0.0.1:0` for ephemeral ports) and spawn their async accept/receive loops.
pub async fn start_syslog_listeners(
    registry: Arc<ParserRegistry>,
    config: SyslogListenerConfig,
) -> Result<SyslogListenerHandle> {
    // Fail-closed CIDR allowlist validation BEFORE binding any socket so a malformed
    // `NANO_OCSF_SYSLOG_ALLOW_CIDRS` can never silently open syslog to the world.
    let allowlist = SyslogIpAllowlist::parse_optional(config.allow_cidrs.as_deref())
        .with_context(|| format!("failed to parse {SYSLOG_ALLOW_CIDRS_ENV} (fail-closed)"))?
        .map(Arc::new);

    // D9: Validate Syslog TLS configuration fail-closed BEFORE binding any socket.
    let tls_acceptor = match (
        config.tls_addr,
        config.tls_cert_path.as_ref(),
        config.tls_key_path.as_ref(),
    ) {
        (Some(_), Some(cert), Some(key)) => Some(build_syslog_tls_acceptor(cert, key)?),
        (Some(_), _, _) => {
            bail!(
                "NANO_OCSF_SYSLOG_TLS_ADDR requires both NANO_OCSF_SYSLOG_TLS_CERT_FILE and NANO_OCSF_SYSLOG_TLS_KEY_FILE (fail-closed)"
            );
        }
        (None, _, _) => None,
    };

    let max_frame_bytes = config.max_frame_bytes.clamp(512, 1024 * 1024);
    let max_tcp_connections = config.max_tcp_connections.max(1);
    let tcp_idle_timeout = config.tcp_idle_timeout;
    let tcp_framing = config.tcp_framing;
    let max_udp_queued_bytes = config.max_udp_queued_bytes.max(1024);
    let udp_workers_cfg = config.udp_workers.clamp(1, MAX_SYSLOG_UDP_WORKERS);
    let default_tz_offset = match config.default_timezone.as_deref() {
        Some(spec) if !spec.trim().is_empty() => {
            let parsed = parse_ingest_timezone(spec);
            if parsed.is_none() {
                tracing::warn!(
                    timezone = spec,
                    "Unrecognized syslog default_timezone; falling back to UTC"
                );
            }
            parsed
        }
        _ => None,
    };
    let metrics = Arc::new(SyslogMetrics::default());
    let cancel = SyslogCancellationToken::new();

    let tier0_breaker = config
        .tier0_breaker
        .unwrap_or_else(|| Arc::new(Tier0RuleFloodBreaker::from_env()));
    let dispatch = SyslogDispatch {
        registry,
        sink: config.sink,
        fallible_sink: config.fallible_sink,
        enricher: config.enricher,
        enrichment_grant: config.enrichment_grant,
        tier0_engine: config.tier0_engine,
        tier0_ring: config.tier0_ring,
        tier0_breaker,
        pause_gate: config.pause_gate,
        startup_hydrated: config.startup_hydrated,
        disk_pressure: config.disk_pressure,
        parse_sem: Arc::new(Semaphore::new(configured_max_syslog_inflight_parses())),
        tenant_id: config.tenant_id,
        shard_id: config.shard_id,
        default_tz_offset,
        allowlist: allowlist.clone(),
        reject_log_limiter: Arc::new(RejectLogRateLimiter::new(SYSLOG_REJECT_LOG_INTERVAL)),
        tcp_buffered_bytes: Arc::new(AtomicUsize::new(0)),
        tcp_global_buffered_bytes_cap: configured_syslog_tcp_global_buffered_bytes(),
        metrics: Arc::clone(&metrics),
    };

    let mut tasks = Vec::new();
    let mut bound_udp = None;
    let mut bound_tcp = None;
    let mut bound_tls = None;
    let mut udp_worker_count = 0usize;

    if let Some(addr) = config.udp_addr {
        let (local, sockets) = bind_syslog_udp_sockets(addr, udp_workers_cfg).await?;
        log_syslog_listener_security_posture("udp", local, allowlist.as_deref());
        bound_udp = Some(local);
        udp_worker_count = sockets.len();
        let per_worker_queued_bytes = (max_udp_queued_bytes / udp_worker_count.max(1)).max(1024);
        for socket in sockets {
            let d = dispatch.clone();
            let tok = cancel.clone();
            tasks.push(tokio::spawn(run_udp_loop(
                socket,
                max_frame_bytes,
                per_worker_queued_bytes,
                d,
                tok,
            )));
        }
    }

    if let Some(addr) = config.tcp_addr {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind syslog TCP listener on {addr}"))?;
        let local = listener.local_addr()?;
        log_syslog_listener_security_posture("tcp", local, allowlist.as_deref());
        bound_tcp = Some(local);
        let d = dispatch.clone();
        let tok = cancel.clone();
        tasks.push(tokio::spawn(run_tcp_accept_loop(
            listener,
            max_frame_bytes,
            max_tcp_connections,
            tcp_idle_timeout,
            tcp_framing,
            d,
            tok,
        )));
    }

    if let (Some(addr), Some(acceptor)) = (config.tls_addr, tls_acceptor) {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind syslog TLS listener on {addr}"))?;
        let local = listener.local_addr()?;
        log_syslog_listener_security_posture("tls", local, allowlist.as_deref());
        bound_tls = Some(local);
        let d = dispatch.clone();
        let tok = cancel.clone();
        tasks.push(tokio::spawn(run_tls_accept_loop(
            listener,
            acceptor,
            max_frame_bytes,
            max_tcp_connections,
            tcp_idle_timeout,
            tcp_framing,
            d,
            tok,
        )));
    }

    Ok(SyslogListenerHandle {
        udp_addr: bound_udp,
        tcp_addr: bound_tcp,
        tls_addr: bound_tls,
        udp_worker_count,
        cancel,
        metrics,
        tasks,
    })
}

/// RAII-accounted UDP datagram queued in the bounded MPSC channel so queued + in-flight UDP
/// memory can never exceed `MAX_UDP_QUEUED_BYTES` (`32 MiB`, Push P1-4).
struct UdpQueuedDatagram {
    raw: String,
    peer: SocketAddr,
    bytes: usize,
    queued_bytes: Arc<AtomicUsize>,
}

impl Drop for UdpQueuedDatagram {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.queued_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

fn try_reserve_udp_queued_bytes(counter: &AtomicUsize, bytes: usize, cap: usize) -> bool {
    if bytes == 0 {
        return true;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(bytes) else {
            return false;
        };
        if next > cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

async fn run_udp_batch_consumer(
    mut rx: mpsc::Receiver<UdpQueuedDatagram>,
    dispatch: SyslogDispatch,
) {
    let mut batch: Vec<UdpQueuedDatagram> = Vec::with_capacity(DEFAULT_SYSLOG_UDP_BATCH_SIZE);
    let mut ticker =
        tokio::time::interval(Duration::from_millis(DEFAULT_SYSLOG_UDP_FLUSH_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate t=0 tick so idle listeners wait a full interval.
    ticker.tick().await;
    let mut in_flight: JoinSet<()> = JoinSet::new();

    let flush_batch = |to_flush: Vec<UdpQueuedDatagram>,
                       in_flight: &mut JoinSet<()>,
                       dispatch: &SyslogDispatch| {
        if to_flush.is_empty() {
            return;
        }
        let d = dispatch.clone();
        in_flight.spawn(async move {
            d.ingest_udp_batch(to_flush).await;
        });
    };

    let max_concurrent_udp_flush = configured_max_concurrent_udp_flush_batches();
    loop {
        while in_flight.try_join_next().is_some() {}
        while in_flight.len() >= max_concurrent_udp_flush {
            let _ = in_flight.join_next().await;
        }

        tokio::select! {
            biased;
            maybe_item = rx.recv() => {
                match maybe_item {
                    Some(item) => {
                        batch.push(item);
                        while batch.len() < DEFAULT_SYSLOG_UDP_BATCH_SIZE {
                            match rx.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= DEFAULT_SYSLOG_UDP_BATCH_SIZE {
                            let to_flush = std::mem::replace(
                                &mut batch,
                                Vec::with_capacity(DEFAULT_SYSLOG_UDP_BATCH_SIZE),
                            );
                            flush_batch(to_flush, &mut in_flight, &dispatch);
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_batch(std::mem::take(&mut batch), &mut in_flight, &dispatch);
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    let to_flush = std::mem::replace(
                        &mut batch,
                        Vec::with_capacity(DEFAULT_SYSLOG_UDP_BATCH_SIZE),
                    );
                    flush_batch(to_flush, &mut in_flight, &dispatch);
                }
            }
        }
    }

    while in_flight.join_next().await.is_some() {}
}

async fn run_udp_loop(
    socket: UdpSocket,
    max_frame_bytes: usize,
    max_udp_queued_bytes: usize,
    dispatch: SyslogDispatch,
    mut cancel: SyslogCancellationToken,
) {
    let (tx, rx) = mpsc::channel::<UdpQueuedDatagram>(DEFAULT_SYSLOG_UDP_CHANNEL_CAPACITY);
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let consumer_handle = tokio::spawn(run_udp_batch_consumer(rx, dispatch.clone()));

    // Allocate max_frame_bytes + 1 so datagrams exceeding max_frame_bytes can be detected cleanly.
    let mut buf = vec![0u8; max_frame_bytes.saturating_add(1)];
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((len, peer)) => {
                        if !dispatch.check_peer_allowed(peer, "udp") {
                            continue;
                        }
                        dispatch.metrics.udp_received.fetch_add(1, Ordering::Relaxed);
                        if len == 0 {
                            continue;
                        }
                        if len > max_frame_bytes {
                            dispatch.metrics.dropped_oversize.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if dispatch.is_paused() {
                            dispatch.metrics.dropped_paused.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if dispatch.is_backpressured() {
                            dispatch
                                .metrics
                                .dropped_backpressure
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let raw = String::from_utf8_lossy(&buf[..len]).into_owned();
                        let item_bytes = raw.len().max(1);
                        if !try_reserve_udp_queued_bytes(
                            &queued_bytes,
                            item_bytes,
                            max_udp_queued_bytes,
                        ) {
                            dispatch
                                .metrics
                                .dropped_backpressure
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let queued = UdpQueuedDatagram {
                            raw,
                            peer,
                            bytes: item_bytes,
                            queued_bytes: Arc::clone(&queued_bytes),
                        };
                        match tx.try_send(queued) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_dropped_guard)) => {
                                dispatch
                                    .metrics
                                    .dropped_backpressure
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            Err(mpsc::error::TrySendError::Closed(_dropped_guard)) => break,
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Syslog UDP recv_from error");
                    }
                }
            }
        }
    }

    // Drop channel sender and wait for the batch consumer to drain all buffered datagrams cleanly.
    drop(tx);
    let _ = consumer_handle.await;
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    max_frame_bytes: usize,
    max_tcp_connections: usize,
    idle_timeout: Duration,
    framing: SyslogTcpFramingMode,
    dispatch: SyslogDispatch,
    mut cancel: SyslogCancellationToken,
) {
    let conn_sem = Arc::new(Semaphore::new(max_tcp_connections));
    let mut client_tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        // Reclaim finished connection task handles periodically.
        client_tasks.retain(|h| !h.is_finished());

        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        if !dispatch.check_peer_allowed(peer, "tcp") {
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            tracing::warn!(%peer, "Syslog TCP connection limit reached; dropping connection");
                            drop(stream);
                            continue;
                        };
                        let d = dispatch.clone();
                        let child_cancel = cancel.clone();
                        client_tasks.push(tokio::spawn(async move {
                            let _permit = permit;
                            handle_stream_client(
                                stream,
                                peer,
                                "tcp",
                                max_frame_bytes,
                                idle_timeout,
                                framing,
                                d,
                                child_cancel,
                            )
                            .await;
                        }));
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Syslog TCP accept error");
                    }
                }
            }
        }
    }

    for task in client_tasks {
        let _ = task.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tls_accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    max_frame_bytes: usize,
    max_tcp_connections: usize,
    idle_timeout: Duration,
    framing: SyslogTcpFramingMode,
    dispatch: SyslogDispatch,
    mut cancel: SyslogCancellationToken,
) {
    let conn_sem = Arc::new(Semaphore::new(max_tcp_connections));
    let mut client_tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        client_tasks.retain(|h| !h.is_finished());

        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        if !dispatch.check_peer_allowed(peer, "tls") {
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            tracing::warn!(%peer, "Syslog TLS connection limit reached; dropping connection");
                            drop(stream);
                            continue;
                        };
                        let acc = acceptor.clone();
                        let d = dispatch.clone();
                        let mut child_cancel = cancel.clone();
                        client_tasks.push(tokio::spawn(async move {
                            let _permit = permit;
                            let tls_res = tokio::select! {
                                _ = child_cancel.cancelled() => return,
                                res = tokio::time::timeout(
                                    DEFAULT_SYSLOG_TLS_HANDSHAKE_TIMEOUT,
                                    acc.accept(stream),
                                ) => res,
                            };
                            let tls_stream = match tls_res {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    tracing::debug!(%peer, error = %err, "Syslog TLS handshake failed");
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(%peer, "Syslog TLS handshake timed out");
                                    return;
                                }
                            };
                            handle_stream_client(
                                tls_stream,
                                peer,
                                "tls",
                                max_frame_bytes,
                                idle_timeout,
                                framing,
                                d,
                                child_cancel,
                            )
                            .await;
                        }));
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Syslog TLS accept error");
                    }
                }
            }
        }
    }

    for task in client_tasks {
        let _ = task.await;
    }
}

enum TcpFrameRead {
    Frame(String),
    Oversize,
    /// Octet-counted frame declared a length exceeding `max_frame_bytes`; stream cannot be safely
    /// resynchronized without reading unbounded attacker-controlled bytes, so close immediately.
    OversizeClose,
    Eof,
}

fn is_rfc3164_month_prefix(bytes: &[u8]) -> bool {
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    MONTHS
        .iter()
        .any(|m| m.starts_with(&bytes[..bytes.len().min(3)]))
}

fn is_rfc3164_month_exact(bytes: &[u8]) -> bool {
    matches!(
        bytes,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OctetHeaderProbe {
    NeedMore,
    Matched,
    NotOctet,
}

/// Strict RFC 5424 (`<PRI><VERSION> `) or RFC 3164 (`<PRI>[ ]MMM `) header detector used in
/// `SyslogTcpFramingMode::Auto` so newline lines like `10000 <tag>\n` never trigger octet reads
/// and never stall waiting for extra bytes (Push P1-4).
fn classify_octet_syslog_header_prefix(buf: &[u8]) -> OctetHeaderProbe {
    if buf.is_empty() {
        return OctetHeaderProbe::NeedMore;
    }
    if buf[0] != b'<' {
        return OctetHeaderProbe::NotOctet;
    }
    // Parse 1..=3 ASCII digits followed by '>' with PRI <= 191.
    let mut i = 1usize;
    let mut pri: u16 = 0;
    while i < buf.len() && i <= 4 {
        let b = buf[i];
        if b == b'>' {
            if i == 1 || pri > 191 {
                return OctetHeaderProbe::NotOctet;
            }
            break;
        }
        if !b.is_ascii_digit() || i == 4 {
            return OctetHeaderProbe::NotOctet;
        }
        pri = pri * 10 + u16::from(b - b'0');
        i += 1;
    }
    if i >= buf.len() {
        return OctetHeaderProbe::NeedMore;
    }
    debug_assert_eq!(buf[i], b'>');
    let after_pri = &buf[i + 1..];
    if after_pri.is_empty() {
        return OctetHeaderProbe::NeedMore;
    }

    // 1. Strict RFC 5424: `<PRI><VERSION> ` where VERSION is `'1'..='9'` (1..=2 digits) + `' '`.
    if (b'1'..=b'9').contains(&after_pri[0]) {
        return match after_pri.len() {
            1 => OctetHeaderProbe::NeedMore,
            2 => {
                if after_pri[1] == b' ' {
                    OctetHeaderProbe::Matched
                } else if after_pri[1].is_ascii_digit() {
                    OctetHeaderProbe::NeedMore
                } else {
                    OctetHeaderProbe::NotOctet
                }
            }
            _ => {
                if after_pri[1] == b' ' || (after_pri[1].is_ascii_digit() && after_pri[2] == b' ') {
                    OctetHeaderProbe::Matched
                } else {
                    OctetHeaderProbe::NotOctet
                }
            }
        };
    }

    // 2. Strict RFC 3164: `<PRI>[ ]MMM ` (month abbreviation followed by literal space).
    let mon_slice = if after_pri[0] == b' ' {
        &after_pri[1..]
    } else {
        after_pri
    };
    if mon_slice.is_empty() {
        return OctetHeaderProbe::NeedMore;
    }
    if mon_slice.len() < 3 {
        return if is_rfc3164_month_prefix(mon_slice) {
            OctetHeaderProbe::NeedMore
        } else {
            OctetHeaderProbe::NotOctet
        };
    }
    if !is_rfc3164_month_exact(&mon_slice[..3]) {
        return OctetHeaderProbe::NotOctet;
    }
    if mon_slice.len() == 3 {
        return OctetHeaderProbe::NeedMore;
    }
    if mon_slice[3] == b' ' {
        OctetHeaderProbe::Matched
    } else {
        OctetHeaderProbe::NotOctet
    }
}

enum TcpFrameDecoderState {
    Start,
    OctetLen {
        digits: Vec<u8>,
    },
    OctetBody {
        buf: Vec<u8>,
        target_len: usize,
    },
    AutoDigits {
        prefix: Vec<u8>,
    },
    AutoOctetProbe {
        prefix: Vec<u8>,
        declared_len: usize,
        lookahead: Vec<u8>,
    },
    Newline {
        acc: Vec<u8>,
        oversize: bool,
    },
}

impl TcpFrameDecoderState {
    fn into_newline(mut acc: Vec<u8>, max_frame_bytes: usize) -> Self {
        let oversize = acc.len() > max_frame_bytes;
        if oversize {
            acc.clear();
        }
        Self::Newline { acc, oversize }
    }
}

enum DecoderStep {
    Continue,
    Transition(TcpFrameDecoderState),
    Done(std::io::Result<TcpFrameRead>),
}

/// Cancel-safe, resumable per-connection syslog TCP frame decoder (`Fable P2 #13`).
///
/// Every `.await` inside [`Self::read_frame`] is strictly `BufReader::fill_buf().await`, which
/// consumes zero bytes until synchronous state advancement runs. Timing out a mid-batch read when
/// the micro-batch linger window expires therefore preserves every partial-frame byte intact so
/// the connection can flush its completed batch and release its share of
/// `SyslogDispatch::tcp_buffered_bytes` before resuming the partial frame under `idle_timeout`.
struct TcpFrameDecoder {
    state: TcpFrameDecoderState,
}

impl TcpFrameDecoder {
    fn new() -> Self {
        Self {
            state: TcpFrameDecoderState::Start,
        }
    }

    /// Read one bounded syslog frame from a TCP stream according to `framing` (`Auto`, `Octet`, or
    /// `Newline`), enforcing [`max_frame_bytes`] without unbounded allocations, false octet stalls,
    /// or byte loss across timer cancellation.
    async fn read_frame<S: AsyncRead + Unpin>(
        &mut self,
        reader: &mut BufReader<S>,
        max_frame_bytes: usize,
        framing: SyslogTcpFramingMode,
    ) -> std::io::Result<TcpFrameRead> {
        loop {
            let step = match &mut self.state {
                TcpFrameDecoderState::Start => {
                    let peek = reader.fill_buf().await?;
                    if peek.is_empty() {
                        DecoderStep::Done(Ok(TcpFrameRead::Eof))
                    } else {
                        let skip = peek
                            .iter()
                            .take_while(|&&b| b == b'\r' || b == b'\n')
                            .count();
                        if skip > 0 {
                            reader.consume(skip);
                            DecoderStep::Continue
                        } else {
                            let first = peek[0];
                            match framing {
                                SyslogTcpFramingMode::Newline => {
                                    DecoderStep::Transition(TcpFrameDecoderState::Newline {
                                        acc: Vec::new(),
                                        oversize: false,
                                    })
                                }
                                SyslogTcpFramingMode::Octet => {
                                    if !first.is_ascii_digit() {
                                        DecoderStep::Done(Err(std::io::Error::new(
                                            std::io::ErrorKind::InvalidData,
                                            "expected RFC 6587 octet-counted frame length",
                                        )))
                                    } else {
                                        DecoderStep::Transition(TcpFrameDecoderState::OctetLen {
                                            digits: Vec::with_capacity(10),
                                        })
                                    }
                                }
                                SyslogTcpFramingMode::Auto => {
                                    if first.is_ascii_digit() {
                                        DecoderStep::Transition(TcpFrameDecoderState::AutoDigits {
                                            prefix: Vec::with_capacity(24),
                                        })
                                    } else {
                                        DecoderStep::Transition(TcpFrameDecoderState::Newline {
                                            acc: Vec::new(),
                                            oversize: false,
                                        })
                                    }
                                }
                            }
                        }
                    }
                }
                TcpFrameDecoderState::OctetLen { digits } => {
                    let buf = reader.fill_buf().await?;
                    if buf.is_empty() {
                        DecoderStep::Done(Ok(TcpFrameRead::Eof))
                    } else {
                        let b = buf[0];
                        reader.consume(1);
                        if b == b' ' && !digits.is_empty() {
                            match std::str::from_utf8(digits)
                                .ok()
                                .and_then(|s| s.parse::<usize>().ok())
                            {
                                None => DecoderStep::Done(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "unparseable RFC 6587 octet-counted frame length",
                                ))),
                                Some(0) => {
                                    DecoderStep::Done(Ok(TcpFrameRead::Frame(String::new())))
                                }
                                Some(n) if n > max_frame_bytes => {
                                    DecoderStep::Done(Ok(TcpFrameRead::OversizeClose))
                                }
                                Some(n) => {
                                    DecoderStep::Transition(TcpFrameDecoderState::OctetBody {
                                        buf: Vec::with_capacity(n.min(4096)),
                                        target_len: n,
                                    })
                                }
                            }
                        } else if !b.is_ascii_digit() {
                            DecoderStep::Done(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid byte in RFC 6587 octet-counted length prefix",
                            )))
                        } else {
                            digits.push(b);
                            if digits.len() >= 11 {
                                DecoderStep::Done(Ok(TcpFrameRead::OversizeClose))
                            } else {
                                DecoderStep::Continue
                            }
                        }
                    }
                }
                TcpFrameDecoderState::OctetBody { buf, target_len } => {
                    let target = *target_len;
                    if buf.len() >= target {
                        let frame = std::mem::take(buf);
                        DecoderStep::Done(Ok(TcpFrameRead::Frame(
                            String::from_utf8_lossy(&frame).into_owned(),
                        )))
                    } else {
                        let avail = reader.fill_buf().await?;
                        if avail.is_empty() {
                            DecoderStep::Done(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while reading RFC 6587 octet-counted syslog frame",
                            )))
                        } else {
                            let take = (target - buf.len()).min(avail.len());
                            buf.extend_from_slice(&avail[..take]);
                            reader.consume(take);
                            if buf.len() >= target {
                                let frame = std::mem::take(buf);
                                DecoderStep::Done(Ok(TcpFrameRead::Frame(
                                    String::from_utf8_lossy(&frame).into_owned(),
                                )))
                            } else {
                                DecoderStep::Continue
                            }
                        }
                    }
                }
                TcpFrameDecoderState::AutoDigits { prefix } => {
                    if prefix.len() >= 10 {
                        let acc = std::mem::take(prefix);
                        DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                            acc,
                            max_frame_bytes,
                        ))
                    } else {
                        let buf = reader.fill_buf().await?;
                        if buf.is_empty() {
                            let acc = std::mem::take(prefix);
                            DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                                acc,
                                max_frame_bytes,
                            ))
                        } else {
                            let b = buf[0];
                            reader.consume(1);
                            if b == b'\n' {
                                let frame = std::mem::take(prefix);
                                DecoderStep::Done(Ok(if frame.len() > max_frame_bytes {
                                    TcpFrameRead::Oversize
                                } else {
                                    TcpFrameRead::Frame(
                                        String::from_utf8_lossy(&frame).into_owned(),
                                    )
                                }))
                            } else if b == b' ' && !prefix.is_empty() {
                                if let Some(declared_len) = std::str::from_utf8(prefix)
                                    .ok()
                                    .and_then(|s| s.parse::<usize>().ok())
                                {
                                    let p = std::mem::take(prefix);
                                    DecoderStep::Transition(
                                        TcpFrameDecoderState::AutoOctetProbe {
                                            prefix: p,
                                            declared_len,
                                            lookahead: Vec::with_capacity(12),
                                        },
                                    )
                                } else {
                                    let mut acc = std::mem::take(prefix);
                                    acc.push(b' ');
                                    DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                                        acc,
                                        max_frame_bytes,
                                    ))
                                }
                            } else {
                                prefix.push(b);
                                if !b.is_ascii_digit() || prefix.len() >= 10 {
                                    let acc = std::mem::take(prefix);
                                    DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                                        acc,
                                        max_frame_bytes,
                                    ))
                                } else {
                                    DecoderStep::Continue
                                }
                            }
                        }
                    }
                }
                TcpFrameDecoderState::AutoOctetProbe {
                    prefix,
                    declared_len,
                    lookahead,
                } => {
                    let decl = *declared_len;
                    if lookahead.len() >= 12 {
                        let mut acc = std::mem::take(prefix);
                        let la = std::mem::take(lookahead);
                        acc.push(b' ');
                        acc.extend_from_slice(&la);
                        DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                            acc,
                            max_frame_bytes,
                        ))
                    } else {
                        let buf = reader.fill_buf().await?;
                        if buf.is_empty() {
                            let mut acc = std::mem::take(prefix);
                            let la = std::mem::take(lookahead);
                            acc.push(b' ');
                            acc.extend_from_slice(&la);
                            DecoderStep::Transition(TcpFrameDecoderState::into_newline(
                                acc,
                                max_frame_bytes,
                            ))
                        } else {
                            let b = buf[0];
                            reader.consume(1);
                            lookahead.push(b);
                            if b == b'\n' {
                                let mut acc = std::mem::take(prefix);
                                let mut la = std::mem::take(lookahead);
                                la.pop();
                                acc.push(b' ');
                                acc.extend_from_slice(&la);
                                DecoderStep::Done(Ok(if acc.len() > max_frame_bytes {
                                    TcpFrameRead::Oversize
                                } else {
                                    TcpFrameRead::Frame(
                                        String::from_utf8_lossy(&acc).into_owned(),
                                    )
                                }))
                            } else {
                                match classify_octet_syslog_header_prefix(lookahead) {
                                    OctetHeaderProbe::NeedMore => {
                                        if lookahead.len() >= 12 {
                                            let mut acc = std::mem::take(prefix);
                                            let la = std::mem::take(lookahead);
                                            acc.push(b' ');
                                            acc.extend_from_slice(&la);
                                            DecoderStep::Transition(
                                                TcpFrameDecoderState::into_newline(
                                                    acc,
                                                    max_frame_bytes,
                                                ),
                                            )
                                        } else {
                                            DecoderStep::Continue
                                        }
                                    }
                                    OctetHeaderProbe::NotOctet => {
                                        let mut acc = std::mem::take(prefix);
                                        let la = std::mem::take(lookahead);
                                        acc.push(b' ');
                                        acc.extend_from_slice(&la);
                                        DecoderStep::Transition(
                                            TcpFrameDecoderState::into_newline(
                                                acc,
                                                max_frame_bytes,
                                            ),
                                        )
                                    }
                                    OctetHeaderProbe::Matched => {
                                        if decl >= lookahead.len() {
                                            if decl > max_frame_bytes {
                                                DecoderStep::Done(Ok(TcpFrameRead::OversizeClose))
                                            } else {
                                                let la = std::mem::take(lookahead);
                                                if decl == la.len() {
                                                    DecoderStep::Done(Ok(TcpFrameRead::Frame(
                                                        String::from_utf8_lossy(&la).into_owned(),
                                                    )))
                                                } else {
                                                    let mut frame = Vec::with_capacity(
                                                        decl.min(4096).max(la.len()),
                                                    );
                                                    frame.extend_from_slice(&la);
                                                    DecoderStep::Transition(
                                                        TcpFrameDecoderState::OctetBody {
                                                            buf: frame,
                                                            target_len: decl,
                                                        },
                                                    )
                                                }
                                            }
                                        } else {
                                            let mut acc = std::mem::take(prefix);
                                            let la = std::mem::take(lookahead);
                                            acc.push(b' ');
                                            acc.extend_from_slice(&la);
                                            DecoderStep::Transition(
                                                TcpFrameDecoderState::into_newline(
                                                    acc,
                                                    max_frame_bytes,
                                                ),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                TcpFrameDecoderState::Newline { acc, oversize } => {
                    let buf = reader.fill_buf().await?;
                    if buf.is_empty() {
                        let is_oversize = *oversize;
                        let frame = std::mem::take(acc);
                        if frame.is_empty() && !is_oversize {
                            DecoderStep::Done(Ok(TcpFrameRead::Eof))
                        } else if is_oversize {
                            DecoderStep::Done(Ok(TcpFrameRead::Oversize))
                        } else {
                            DecoderStep::Done(Ok(TcpFrameRead::Frame(
                                String::from_utf8_lossy(&frame).into_owned(),
                            )))
                        }
                    } else if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                        if !*oversize {
                            if acc.len().saturating_add(nl) > max_frame_bytes {
                                *oversize = true;
                            } else {
                                acc.extend_from_slice(&buf[..nl]);
                            }
                        }
                        reader.consume(nl + 1);
                        let is_oversize = *oversize;
                        let frame = std::mem::take(acc);
                        if is_oversize {
                            DecoderStep::Done(Ok(TcpFrameRead::Oversize))
                        } else {
                            DecoderStep::Done(Ok(TcpFrameRead::Frame(
                                String::from_utf8_lossy(&frame).into_owned(),
                            )))
                        }
                    } else {
                        let avail = buf.len();
                        if !*oversize {
                            if acc.len().saturating_add(avail) > max_frame_bytes {
                                *oversize = true;
                                acc.clear();
                            } else {
                                acc.extend_from_slice(buf);
                            }
                        }
                        reader.consume(avail);
                        DecoderStep::Continue
                    }
                }
            };

            match step {
                DecoderStep::Continue => {}
                DecoderStep::Transition(next) => self.state = next,
                DecoderStep::Done(res) => {
                    self.state = TcpFrameDecoderState::Start;
                    return res;
                }
            }
        }
    }
}

async fn wait_for_tcp_ingest_ready(
    dispatch: &SyslogDispatch,
    cancel: &mut SyslogCancellationToken,
) -> bool {
    while dispatch.is_paused() || dispatch.is_backpressured() {
        tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    true
}

async fn wait_for_tcp_ingest_and_budget_ready(
    dispatch: &SyslogDispatch,
    cancel: &mut SyslogCancellationToken,
) -> bool {
    while dispatch.is_paused()
        || dispatch.is_backpressured()
        || dispatch.tcp_buffered_bytes.load(Ordering::Acquire)
            >= dispatch.tcp_global_buffered_bytes_cap
    {
        let wait = if dispatch.is_paused() || dispatch.is_backpressured() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(5)
        };
        tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    true
}

/// RAII accounting guard for one TCP/TLS connection's buffered micro-batch bytes against the
/// shared `SyslogDispatch::tcp_buffered_bytes` cap (releases cleanly on flush, break, or cancel).
struct TcpBufferedBytesGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl TcpBufferedBytesGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        Self { counter, bytes: 0 }
    }

    #[inline]
    fn bytes(&self) -> usize {
        self.bytes
    }

    #[inline]
    fn add(&mut self, n: usize) {
        if n > 0 {
            self.counter.fetch_add(n, Ordering::AcqRel);
            self.bytes = self.bytes.saturating_add(n);
        }
    }

    #[inline]
    fn release_all(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
            self.bytes = 0;
        }
    }
}

impl Drop for TcpBufferedBytesGuard {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream_client<S: AsyncRead + Unpin>(
    stream: S,
    peer: SocketAddr,
    transport: &'static str,
    max_frame_bytes: usize,
    idle_timeout: Duration,
    framing: SyslogTcpFramingMode,
    dispatch: SyslogDispatch,
    mut cancel: SyslogCancellationToken,
) {
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let mut decoder = TcpFrameDecoder::new();
    let mut batch: Vec<(String, SocketAddr)> = Vec::new();
    let mut buffered = TcpBufferedBytesGuard::new(Arc::clone(&dispatch.tcp_buffered_bytes));
    let linger = Duration::from_millis(DEFAULT_SYSLOG_TCP_LINGER_MS);

    loop {
        // Push P0-6: Stall TCP `recv` while paused, disk-backpressured, or over the global
        // TCP/TLS buffered-byte cap so kernel TCP zero-window backpressures rsyslog/syslog-ng
        // instead of reading & OOMing or silently dropping events!
        if !wait_for_tcp_ingest_and_budget_ready(&dispatch, &mut cancel).await {
            break;
        }

        // 1. Read the first frame of a micro-batch (bounded by idle_timeout; zero bytes held in
        //    the shared global `tcp_buffered_bytes` budget while awaiting the peer).
        let read_fut = tokio::time::timeout(
            idle_timeout,
            decoder.read_frame(&mut reader, max_frame_bytes, framing),
        );
        let first_outcome = tokio::select! {
            _ = cancel.cancelled() => break,
            res = read_fut => res,
        };

        let mut close_after_flush = false;
        match first_outcome {
            Ok(Ok(TcpFrameRead::Frame(line))) => {
                dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                buffered.add(line.len().max(1));
                batch.push((line, peer));
            }
            Ok(Ok(TcpFrameRead::Oversize)) => {
                dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                dispatch
                    .metrics
                    .dropped_oversize
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Ok(Ok(TcpFrameRead::OversizeClose)) => {
                dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                dispatch
                    .metrics
                    .dropped_oversize
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            Ok(Ok(TcpFrameRead::Eof)) => break,
            Ok(Err(err)) => {
                tracing::debug!(%peer, error = %err, "Syslog TCP client read error");
                break;
            }
            Err(_) => {
                tracing::debug!(%peer, "Syslog TCP client idle timeout; closing");
                break;
            }
        }

        // 2. Push P1-4 + Fable P2 #13: Cancel-safe micro-batching up to 512 frames, 1 MiB
        //    per-connection byte cap, 32 MiB shared global TCP/TLS cap, or 5ms linger window.
        //    Every mid-batch `decoder.read_frame` is bounded strictly by the remaining linger
        //    deadline (never `idle_timeout`) so a connection holding completed frames in `batch`
        //    NEVER pins `dispatch.tcp_buffered_bytes` across an idle read. Because
        //    `TcpFrameDecoder` is cancel-safe at every `fill_buf().await`, expiring the linger
        //    timer preserves any partial-frame bytes intact, flushes `batch`, releases `buffered`,
        //    and resumes the partial frame on the next outer iteration under `idle_timeout`.
        let linger_deadline = tokio::time::Instant::now() + linger;
        while batch.len() < DEFAULT_SYSLOG_TCP_BATCH_SIZE
            && buffered.bytes() < MAX_SYSLOG_TCP_BATCH_BYTES
            && dispatch.tcp_buffered_bytes.load(Ordering::Acquire)
                < dispatch.tcp_global_buffered_bytes_cap
        {
            if dispatch.is_paused() || dispatch.is_backpressured() {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= linger_deadline {
                break;
            }
            let remaining = (linger_deadline - now).min(idle_timeout);
            let next_outcome = tokio::select! {
                _ = cancel.cancelled() => {
                    close_after_flush = true;
                    break;
                }
                res = tokio::time::timeout(
                    remaining,
                    decoder.read_frame(&mut reader, max_frame_bytes, framing),
                ) => res,
            };
            match next_outcome {
                Ok(Ok(TcpFrameRead::Frame(line))) => {
                    dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                    buffered.add(line.len().max(1));
                    batch.push((line, peer));
                }
                Ok(Ok(TcpFrameRead::Oversize)) => {
                    dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                    dispatch
                        .metrics
                        .dropped_oversize
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(Ok(TcpFrameRead::OversizeClose)) => {
                    dispatch.metrics.tcp_received.fetch_add(1, Ordering::Relaxed);
                    dispatch
                        .metrics
                        .dropped_oversize
                        .fetch_add(1, Ordering::Relaxed);
                    close_after_flush = true;
                    break;
                }
                Ok(Ok(TcpFrameRead::Eof)) => {
                    close_after_flush = true;
                    break;
                }
                Ok(Err(err)) => {
                    tracing::debug!(%peer, error = %err, "Syslog TCP client read error in micro-batch");
                    close_after_flush = true;
                    break;
                }
                Err(_) => {
                    // Linger window expired cleanly: partial-frame bytes remain intact inside
                    // `decoder` so step 3 flushes `batch` and releases `tcp_buffered_bytes`
                    // promptly without closing the connection or tearing the partial frame.
                    break;
                }
            }
        }

        // 3. Re-check pause/backpressure before committing if toggled while the first frame arrived.
        if !batch.is_empty() {
            if !wait_for_tcp_ingest_ready(&dispatch, &mut cancel).await {
                break;
            }
            let to_flush = std::mem::take(&mut batch);
            let flush_res = dispatch
                .ingest_tcp_batch_reliable(to_flush, transport, &mut cancel)
                .await;
            buffered.release_all();
            if flush_res.is_err() {
                tracing::warn!(
                    %peer,
                    "Syslog TCP fallible_sink failed after {} retries; closing connection to signal backpressure",
                    TCP_SINK_MAX_ATTEMPTS
                );
                break;
            }
        }

        if close_after_flush {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R2 #60 follow-up: RFC3164 month and time slices used byte ranges that could split a
    /// multi-byte char on hostile UDP input and panic the listener.
    #[test]
    fn r2_60_rfc3164_multibyte_input_never_panics() {
        for raw in [
            "<13>J\u{e9}n 29 16:32:25 host app: x",
            "<13>\u{FFFD}an 29 16:32:25 host app: x",
            "<13>Nov 29 16:3\u{e9}:25 host app: x",
            "<13>Nov 29 \u{FFFD}\u{FFFD}\u{FFFD} host app: x",
        ] {
            let parsed = parse_syslog_message(raw, 1_795_950_000_000);
            assert_eq!(parsed.raw, raw);
        }
    }
    use crate::ingest::registry::parse_fixed_offset_or_tz;
    use crate::storage::dremel::{ColumnValues, COL_ID};
    use crate::storage::{LiveIngestConfig, LiveIngestPipeline, LiveOcsfStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn read_all_store_payloads(store: &LiveOcsfStore) -> Vec<Value> {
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

    #[test]
    fn parses_rfc5424_and_rfc3164_syslog_lines_accurately() {
        let ingest_ms = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:05Z")
            .unwrap()
            .timestamp_millis();

        // 1. RFC 5424 with structured data and UTF-8 BOM
        let rfc5424 = "<165>1 2026-11-27T12:34:56.789Z edge-fw-01 evntslog 4321 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\" note=\"a\\\"b\"] \u{FEFF}Connection blocked from 198.51.100.7";
        let p5424 = parse_syslog_message(rfc5424, ingest_ms);
        assert_eq!(p5424.format, SyslogFormat::Rfc5424);
        assert_eq!(p5424.pri, Some(165));
        assert_eq!(p5424.facility, Some(20));
        assert_eq!(p5424.severity, Some(5));
        assert_eq!(p5424.version, Some(1));
        assert_eq!(
            p5424.event_time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-11-27T12:34:56.789Z")
                .unwrap()
                .timestamp_millis()
        );
        assert_eq!(p5424.hostname.as_deref(), Some("edge-fw-01"));
        assert_eq!(p5424.app_name.as_deref(), Some("evntslog"));
        assert_eq!(p5424.proc_id.as_deref(), Some("4321"));
        assert_eq!(p5424.msg_id.as_deref(), Some("ID47"));
        assert_eq!(p5424.message, "Connection blocked from 198.51.100.7");
        assert_eq!(
            p5424.structured_data["exampleSDID@32473"]["eventSource"],
            "Application"
        );
        assert_eq!(p5424.structured_data["exampleSDID@32473"]["note"], "a\"b");

        // 2. RFC 3164 with Dec 31 -> Jan 1 year rollover and tag[pid]
        let rfc3164 = "<38>Dec 31 23:59:58 bastion-01 sshd[1234]: Accepted publickey for alice";
        let p3164 = parse_syslog_message(rfc3164, ingest_ms);
        assert_eq!(p3164.format, SyslogFormat::Rfc3164);
        assert_eq!(p3164.pri, Some(38));
        assert_eq!(p3164.facility, Some(4));
        assert_eq!(p3164.severity, Some(6));
        assert_eq!(
            p3164.event_time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:58Z")
                .unwrap()
                .timestamp_millis()
        );
        assert_eq!(p3164.hostname.as_deref(), Some("bastion-01"));
        assert_eq!(p3164.app_name.as_deref(), Some("sshd"));
        assert_eq!(p3164.proc_id.as_deref(), Some("1234"));
        assert_eq!(p3164.message, "Accepted publickey for alice");

        // 3. RFC 5424 structured data with escaped multi-byte UTF-8 must never panic!
        let utf8_esc = "<165>1 2026-11-27T12:34:56Z host app - - [sd@1 k=\"\\é\"] ok";
        let p_utf8 = parse_syslog_message(utf8_esc, ingest_ms);
        assert_eq!(p_utf8.format, SyslogFormat::Rfc5424);
        assert_eq!(p_utf8.structured_data["sd@1"]["k"], "é");
    }

    #[tokio::test]
    async fn udp_syslog_listener_ingests_rfc5424_and_rfc3164_into_live_ocsf_store() {
        let tmp = tempfile::tempdir().unwrap();
        let mut live_cfg = LiveIngestConfig::new(tmp.path());
        live_cfg.flush_secs = 1;
        live_cfg.wal_enabled = false;
        let (fallible_sink_raw, live_handle) =
            LiveIngestPipeline::start_fallible(live_cfg, None, EnrichmentGrant::disabled())
                .unwrap();
        let fallible_sink: FallibleIngestSink =
            Arc::new(move |batch| fallible_sink_raw(batch).map_err(anyhow::Error::msg));

        let registry = Arc::new(ParserRegistry::new());
        let pause_gate = Arc::new(IngestPauseGate::new());
        let handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: None,
                pause_gate: Arc::clone(&pause_gate),
                fallible_sink: Some(fallible_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_addr = handle.udp_addr.expect("ephemeral UDP port bound");
        assert!(handle.tcp_addr.is_none());

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        let msg1 = format!(
            "<165>1 {now_rfc3339} udp-host-01 app-udp 9001 ID1 [meta@1 env=\"prod\"] UDP RFC5424 test"
        );
        let now_3164 = chrono::Utc::now().format("%b %e %H:%M:%S").to_string();
        let msg2 = format!("<38>{now_3164} udp-host-02 sshd[777]: UDP RFC3164 test");

        sender.send_to(msg1.as_bytes(), udp_addr).await.unwrap();
        sender.send_to(msg2.as_bytes(), udp_addr).await.unwrap();

        // Wait until both UDP datagrams are accepted.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while handle.metrics().accepted_events < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle.metrics().accepted_events, 2);

        // Pause gate must drop subsequent UDP datagrams without writing.
        pause_gate.set_paused(true, Some("maintenance".to_string()));
        sender
            .send_to(
                b"<134>1 - paused-host app - - - should be dropped while paused",
                udp_addr,
            )
            .await
            .unwrap();
        let pause_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while handle.metrics().dropped_paused < 1 && tokio::time::Instant::now() < pause_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle.metrics().dropped_paused, 1);
        assert_eq!(handle.metrics().accepted_events, 2);

        handle.shutdown().await;
        let summary = live_handle.shutdown().unwrap();
        assert_eq!(summary.total_rows, 2);

        // Read back directly from LiveOcsfStore and verify metadata.log_source == "syslog"!
        let store = LiveOcsfStore::open(tmp.path()).unwrap();
        assert!(!store.snapshot().segments.is_empty());
        let payloads = read_all_store_payloads(&store);
        assert_eq!(payloads.len(), 2);
        for p in &payloads {
            assert_eq!(p["metadata"]["log_source"], "syslog");
            assert_eq!(p["metadata"]["version"], "1.10.0");
            assert_eq!(p["unmapped"]["syslog"]["transport"], "udp");
        }
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "udp-host-01"
                && p["message"] == "UDP RFC5424 test"));
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "udp-host-02"
                && p["message"] == "UDP RFC3164 test"));
    }

    #[tokio::test]
    async fn tcp_syslog_listener_handles_newline_octet_counting_oversize_and_pause_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let mut live_cfg = LiveIngestConfig::new(tmp.path());
        live_cfg.flush_secs = 1;
        live_cfg.wal_enabled = false;
        let (fallible_sink_raw, live_handle) =
            LiveIngestPipeline::start_fallible(live_cfg, None, EnrichmentGrant::disabled())
                .unwrap();
        let fallible_sink: FallibleIngestSink =
            Arc::new(move |batch| fallible_sink_raw(batch).map_err(anyhow::Error::msg));

        let registry = Arc::new(ParserRegistry::new());
        let pause_gate = Arc::new(IngestPauseGate::new());
        let handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: None,
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                max_frame_bytes: 1024, // bounded frame limit for test
                pause_gate: Arc::clone(&pause_gate),
                fallible_sink: Some(fallible_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let tcp_addr = handle.tcp_addr.expect("ephemeral TCP port bound");
        assert!(handle.udp_addr.is_none());

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        let now_3164 = chrono::Utc::now().format("%b %e %H:%M:%S").to_string();

        // 1. Newline-delimited RFC 3164
        let nl_line = format!("<34>{now_3164} tcp-host-01 sudo[42]: TCP newline message\n");
        stream.write_all(nl_line.as_bytes()).await.unwrap();

        // 2. RFC 6587 octet-counted RFC 5424
        let rfc5424 = format!(
            "<165>1 {now_rfc3339} tcp-host-02 firewall 555 ID9 - TCP octet-counted message"
        );
        let oct_frame = format!("{} {rfc5424}", rfc5424.len());
        stream.write_all(oct_frame.as_bytes()).await.unwrap();

        // 3. Oversize newline frame (> 1024 B) -> rejected without breaking subsequent frames!
        let oversize = format!("<134>{now_3164} big-host app: {}\n", "X".repeat(2048));
        stream.write_all(oversize.as_bytes()).await.unwrap();

        // 4. Subsequent valid frame after oversize frame still succeeds!
        let after_oversize =
            format!("<134>{now_3164} tcp-host-03 kernel: recovered after oversize\n");
        stream.write_all(after_oversize.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while (handle.metrics().accepted_events < 3 || handle.metrics().dropped_oversize < 1)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle.metrics().accepted_events, 3);
        assert_eq!(handle.metrics().dropped_oversize, 1);

        // 5. Push P0-6: Pause gate backpressures TCP instead of dropping! Frames sent while paused
        //    are NOT committed and NOT dropped, and flush losslessly as soon as ingestion resumes!
        pause_gate.set_paused(true, Some("drain".to_string()));
        stream
            .write_all(format!("<134>{now_3164} paused-tcp app: held while paused\n").as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            handle.metrics().dropped_paused,
            0,
            "TCP syslog must NEVER drop frames while paused"
        );
        assert_eq!(
            handle.metrics().accepted_events,
            3,
            "TCP syslog must NOT commit frames while paused"
        );

        pause_gate.set_paused(false, None);
        stream
            .write_all(format!("<134>{now_3164} tcp-host-04 app: resumed ok\n").as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let resume_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while handle.metrics().accepted_events < 5 && tokio::time::Instant::now() < resume_deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle.metrics().accepted_events, 5);
        assert_eq!(handle.metrics().dropped_paused, 0);

        drop(stream);
        handle.shutdown().await;
        let summary = live_handle.shutdown().unwrap();
        assert_eq!(summary.total_rows, 5);

        let store = LiveOcsfStore::open(tmp.path()).unwrap();
        let payloads = read_all_store_payloads(&store);
        assert_eq!(payloads.len(), 5);
        for p in &payloads {
            assert_eq!(p["metadata"]["log_source"], "syslog");
            assert_eq!(p["unmapped"]["syslog"]["transport"], "tcp");
        }
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "tcp-host-01"
                && p["message"] == "TCP newline message"));
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "tcp-host-02"
                && p["message"] == "TCP octet-counted message"));
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "tcp-host-03"
                && p["message"] == "recovered after oversize"));
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "paused-tcp"
                && p["message"] == "held while paused"));
        assert!(payloads
            .iter()
            .any(|p| p["device"]["hostname"] == "tcp-host-04"
                && p["message"] == "resumed ok"));
    }

    #[test]
    fn syslog_tenant_id_env_resolution_precedence() {
        assert_eq!(resolve_syslog_tenant_id_from_lookup(|_| None), "default");
        assert_eq!(
            resolve_syslog_tenant_id_from_lookup(|k| match k {
                FALLBACK_TENANT_ID_ENV => Some("tenant-global".to_string()),
                _ => None,
            }),
            "tenant-global"
        );
        assert_eq!(
            resolve_syslog_tenant_id_from_lookup(|k| match k {
                SYSLOG_TENANT_ID_ENV => Some("  tenant-syslog  ".to_string()),
                FALLBACK_TENANT_ID_ENV => Some("tenant-global".to_string()),
                _ => None,
            }),
            "tenant-syslog"
        );
    }

    #[tokio::test]
    async fn udp_syslog_mpsc_batcher_coalesces_batches_and_enforces_tier0_flood_breaker() {
        use crate::detection::Tier0RuleSpec;
        use std::sync::Mutex;

        let engine = Arc::new(Tier0DetectionEngine::new());
        let rule = Tier0RuleSpec {
            rule_id: 60991,
            rule_uid: "syslog-flood-rule".to_string(),
            name: "Syslog Flood Test".to_string(),
            tenant_id: None,
            npl_query: format!(
                r#"class_uid={} AND device.hostname="fw-01""#,
                SYSLOG_OCSF_CLASS_UID
            ),
            class_uid_hint: Some(SYSLOG_OCSF_CLASS_UID),
            severity: "high".to_string(),
            enabled: true,
        };
        engine.hot_swap_rules(vec![rule]).unwrap();
        let ring = Arc::new(Tier0SignalRingBuffer::default());
        let breaker = Arc::new(Tier0RuleFloodBreaker::new(3, 64));

        let batch_sizes: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let batch_sizes_cb = Arc::clone(&batch_sizes);
        let sink: IngestSink = Arc::new(move |batch| {
            batch_sizes_cb.lock().unwrap().push(batch.len());
        });

        let registry = Arc::new(ParserRegistry::new());
        let handle = start_syslog_listeners(
            registry,
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: None,
                tenant_id: "tenant-syslog-burst".to_string(),
                tier0_engine: Some(Arc::clone(&engine)),
                tier0_ring: Some(Arc::clone(&ring)),
                tier0_breaker: Some(Arc::clone(&breaker)),
                sink: Some(sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_addr = handle.udp_addr.expect("ephemeral UDP port bound");

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let total_sent = 40usize;
        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        for i in 0..total_sent {
            let msg = format!(
                "<165>1 {now_rfc3339} fw-01 app 100 ID{i} - FLOOD_MARKER burst-event-{i}"
            );
            sender.send_to(msg.as_bytes(), udp_addr).await.unwrap();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while handle.metrics().accepted_events < total_sent as u64
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        handle.shutdown().await;

        let sizes = batch_sizes.lock().unwrap().clone();
        let total_ingested: usize = sizes.iter().sum();
        assert_eq!(total_ingested, total_sent);
        assert!(
            sizes.len() < total_sent,
            "expected MPSC batcher to coalesce 40 UDP datagrams into fewer batches, got {sizes:?}"
        );

        // Tier0RuleFloodBreaker MUST cap signals at 3 and suppress the remaining 37!
        assert_eq!(ring.pushed_total(), 3);
        assert_eq!(breaker.signals_suppressed_total(), (total_sent - 3) as u64);
    }

    #[tokio::test]
    async fn push_p0_5_p0_1_syslog_blocks_direct_ocsf_spoofing_and_stamps_authoritative_tenant() {
        let (reg, _) =
            ParserRegistry::load_from_dir(crate::ingest::registry::resolve_default_parsers_dir())
                .unwrap();
        let peer: SocketAddr = "198.51.100.42:51400".parse().unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();

        // Spoofed direct-OCSF JSON with class_uid=3002, metadata.log_source="okta", and
        // caller-spoofed metadata._nano_tenant_id="victim"!
        let spoof_json = r#"{"class_uid":3002,"activity_id":1,"metadata":{"version":"1.10.0","log_source":"okta","_nano_tenant_id":"victim"},"message":"fake okta login"}"#;

        // 1. Default tenant strips `_nano_tenant_id` and blocks class_uid=3002 / source_type="okta"!
        let rec_default = syslog_line_to_ocsf_record(
            &reg,
            "default",
            spoof_json,
            "udp",
            peer,
            now_ms,
            0,
        )
        .expect("record produced");
        assert_eq!(rec_default.class_uid, SYSLOG_OCSF_CLASS_UID);
        assert_eq!(rec_default.source_type, SYSLOG_LOG_SOURCE);
        assert_eq!(
            rec_default.source_type_id,
            reg.source_type_id(SYSLOG_LOG_SOURCE)
        );
        assert_eq!(rec_default.payload["metadata"]["log_source"], "syslog");
        assert!(
            rec_default
                .payload
                .pointer("/metadata/_nano_tenant_id")
                .is_none(),
            "default syslog tenant must strip spoofed _nano_tenant_id"
        );

        // 2. Configured syslog tenant stamps authoritative `_nano_tenant_id`!
        let rec_tenant = syslog_line_to_ocsf_record(
            &reg,
            "tenant-syslog-sec",
            spoof_json,
            "tcp",
            peer,
            now_ms,
            0,
        )
        .expect("record produced");
        assert_eq!(rec_tenant.class_uid, SYSLOG_OCSF_CLASS_UID);
        assert_eq!(rec_tenant.source_type, SYSLOG_LOG_SOURCE);
        assert_eq!(
            rec_tenant.payload.pointer("/metadata/_nano_tenant_id"),
            Some(&json!("tenant-syslog-sec"))
        );
    }

    #[tokio::test]
    async fn push_p0_6_p1_4_tcp_micro_batching_sink_failure_disconnect_and_10000_tag_newline_safety() {
        use std::sync::Mutex;

        // 1. TCP micro-batching coalesces 40 rapid frames into fewer sink calls AND safely
        //    parses `10000 <tag>\n` without entering a 300s octet-counted stall!
        let batch_sizes: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_msgs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let bs_cb = Arc::clone(&batch_sizes);
        let msg_cb = Arc::clone(&captured_msgs);
        let fallible_sink: FallibleIngestSink = Arc::new(move |batch| {
            bs_cb.lock().unwrap().push(batch.len());
            for rec in batch {
                if let Some(m) = rec.payload["message"].as_str() {
                    msg_cb.lock().unwrap().push(m.to_string());
                }
            }
            Ok(())
        });

        let registry = Arc::new(ParserRegistry::new());
        let handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                fallible_sink: Some(fallible_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let tcp_addr = handle.tcp_addr.unwrap();

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        let mut payload = String::new();
        // Leading newline payload starting with `10000 <tag>\n` (previously stalled 300s!).
        payload.push_str("10000 <tag>\n");
        for i in 0..39 {
            payload.push_str(&format!(
                "<165>1 {now_rfc3339} batch-host app - ID{i} - tcp micro-batch line {i}\n"
            ));
        }
        stream.write_all(payload.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while handle.metrics().accepted_events < 40 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            handle.metrics().accepted_events,
            40,
            "10000 <tag>\\n + 39 lines must ingest cleanly within <3s without octet stall"
        );
        let sizes = batch_sizes.lock().unwrap().clone();
        assert!(
            sizes.len() < 40,
            "TCP micro-batcher must coalesce 40 lines into fewer WAL sink calls, got {sizes:?}"
        );
        assert!(
            captured_msgs
                .lock()
                .unwrap()
                .iter()
                .any(|m| m.contains("10000 <tag>")),
            "newline payload `10000 <tag>` must be preserved losslessly"
        );
        drop(stream);
        handle.shutdown().await;

        // 2. TCP fallible_sink persistent failure retries 3 times and closes the TCP connection!
        let attempts = Arc::new(AtomicU64::new(0));
        let att_cb = Arc::clone(&attempts);
        let failing_sink: FallibleIngestSink = Arc::new(move |_batch| {
            att_cb.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("simulated WAL ENOSPC");
        });

        let handle_fail = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                fallible_sink: Some(failing_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let fail_addr = handle_fail.tcp_addr.unwrap();

        let mut fail_stream = TcpStream::connect(fail_addr).await.unwrap();
        fail_stream
            .write_all(b"<165>1 - host app - - - must close tcp on wal error\n")
            .await
            .unwrap();
        fail_stream.flush().await.unwrap();

        // Peer must observe EOF (server closed TCP connection instead of silently ACKing drops!).
        let mut eof_buf = [0u8; 16];
        let read_eof =
            tokio::time::timeout(Duration::from_secs(3), fail_stream.read(&mut eof_buf))
                .await
                .expect("server must close TCP socket promptly after 3 sink retries");
        match read_eof {
            Ok(0) => {} // Clean TCP FIN/EOF
            Err(_) => {} // TCP RST
            Ok(n) => panic!("expected server to close TCP socket, got {n} bytes"),
        }
        assert_eq!(attempts.load(Ordering::SeqCst), TCP_SINK_MAX_ATTEMPTS as u64);
        assert_eq!(handle_fail.metrics().sink_errors, 1);
        assert_eq!(handle_fail.metrics().accepted_events, 0);
        handle_fail.shutdown().await;

        // 3. Explicit framing mode env parser & UDP byte cap reservation check.
        assert_eq!(
            resolve_syslog_tcp_framing_from_lookup(|_| None),
            SyslogTcpFramingMode::Auto
        );
        assert_eq!(
            resolve_syslog_tcp_framing_from_lookup(|_| Some("octet".to_string())),
            SyslogTcpFramingMode::Octet
        );
        assert_eq!(
            resolve_syslog_tcp_framing_from_lookup(|_| Some("newline".to_string())),
            SyslogTcpFramingMode::Newline
        );

        let counter = Arc::new(AtomicUsize::new(0));
        assert!(try_reserve_udp_queued_bytes(&counter, 2000, 3000));
        assert!(!try_reserve_udp_queued_bytes(&counter, 1500, 3000));
        {
            let _guard = UdpQueuedDatagram {
                raw: "x".repeat(500),
                peer: "127.0.0.1:9".parse().unwrap(),
                bytes: 2000,
                queued_bytes: Arc::clone(&counter),
            };
        }
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn d9_syslog_tls_handshake_and_ingest_and_fail_closed_misconfig() {
        let tmp = tempfile::tempdir().unwrap();
        let cert_path = tmp.path().join("syslog.crt");
        let key_path = tmp.path().join("syslog.key");
        let registry = Arc::new(ParserRegistry::new());

        // 1. Fail-closed when tls_addr is set without cert/key.
        let bad = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                tls_addr: Some("127.0.0.1:0".parse().unwrap()),
                tls_cert_path: None,
                tls_key_path: None,
                ..SyslogListenerConfig::default()
            },
        )
        .await;
        assert!(bad.is_err(), "Syslog TLS without cert/key must fail closed");

        // 2. Generate self-signed cert/key and start `serve_syslog_tls`.
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();

        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let sink_buf = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let handle = serve_syslog_tls(
            Arc::clone(&registry),
            SyslogListenerConfig {
                tenant_id: "tenant-tls".to_string(),
                sink: Some(sink),
                ..SyslogListenerConfig::default()
            },
            "127.0.0.1:0".parse().unwrap(),
            cert_path.clone(),
            key_path.clone(),
        )
        .await
        .unwrap();
        let tls_addr = handle.tls_addr.expect("bound TLS syslog addr");

        // Connect with tokio-rustls client trusting the self-signed cert.
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(certified.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
        let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

        // Send both newline-delimited and RFC 6587 octet-counted frames over TLS!
        let line1 = "<165>1 2026-06-15T12:00:00Z fw-tls app1 42 ID1 - tls newline event\n";
        let frame2 = "<165>1 2026-06-15T12:00:01Z fw-tls app2 43 ID2 - tls octet event";
        let oct2 = format!("{} {}", frame2.len(), frame2);
        tls_stream.write_all(line1.as_bytes()).await.unwrap();
        tls_stream.write_all(oct2.as_bytes()).await.unwrap();
        tls_stream.flush().await.unwrap();
        tls_stream.shutdown().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while received.lock().unwrap().len() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let recs = received.lock().unwrap();
            assert_eq!(recs.len(), 2, "expected 2 TLS syslog records");
            assert_eq!(recs[0].payload["unmapped"]["syslog"]["transport"], "tls");
            assert_eq!(
                recs[0].payload.pointer("/metadata/_nano_tenant_id"),
                Some(&json!("tenant-tls"))
            );
            assert_eq!(recs[1].payload["unmapped"]["syslog"]["transport"], "tls");
        }
        handle.shutdown().await;
    }

    #[test]
    fn d10_syslog_rfc3164_applies_configured_default_timezone() {
        let ingest_ms = chrono::DateTime::parse_from_rfc3339("2026-06-15T18:00:00Z")
            .unwrap()
            .timestamp_millis();
        let line = "<38>Jun 15 12:30:00 bastion-est sshd[42]: Accepted key for bob";

        // Default UTC interprets 12:30:00 as 12:30:00Z.
        let p_utc = parse_syslog_message(line, ingest_ms);
        assert_eq!(
            p_utc.event_time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
                .unwrap()
                .timestamp_millis()
        );

        // America/New_York (EST = -05:00) interprets 12:30:00 local as 17:30:00Z!
        let est = parse_fixed_offset_or_tz("America/New_York").unwrap();
        let p_est = parse_syslog_message_with_offset(line, ingest_ms, Some(est));
        assert_eq!(
            p_est.event_time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-06-15T17:30:00Z")
                .unwrap()
                .timestamp_millis()
        );

        // RFC 5424 with explicit offset (+02:00) is NEVER overridden by default_timezone!
        let line5424 = "<165>1 2026-06-15T14:30:00+02:00 host app 1 - - explicit offset";
        let p5424 = parse_syslog_message_with_offset(line5424, ingest_ms, Some(est));
        assert_eq!(
            p5424.event_time_ms,
            chrono::DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
                .unwrap()
                .timestamp_millis()
        );
    }

    #[tokio::test]
    async fn d13_multi_worker_so_reuseport_udp_syslog_receivers() {
        assert_eq!(resolve_syslog_udp_workers_from_lookup(|_| None), 1);
        assert_eq!(
            resolve_syslog_udp_workers_from_lookup(|_| Some("4".to_string())),
            4
        );
        assert_eq!(
            resolve_syslog_udp_workers_from_lookup(|_| Some("99".to_string())),
            8
        );
        assert_eq!(
            resolve_syslog_udp_workers_from_lookup(|_| Some("0".to_string())),
            1
        );

        let registry = Arc::new(ParserRegistry::new());
        let received = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let sink_buf = Arc::clone(&received);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                udp_workers: 4,
                sink: Some(sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_addr = handle.udp_addr.expect("bound multi-worker UDP addr");
        #[cfg(unix)]
        assert_eq!(handle.udp_worker_count, 4);

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..24 {
            let msg = format!("<165>1 - host-udp app - - - reuseport-msg-{i}");
            sender.send_to(msg.as_bytes(), udp_addr).await.unwrap();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while received.lock().unwrap().len() < 24 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(received.lock().unwrap().len(), 24);
        handle.shutdown().await;
    }

    #[test]
    fn syslog_cidr_allowlist_parses_v4_v6_bare_ips_and_normalizes_ipv4_mapped_v6() {
        let list = SyslogIpAllowlist::parse(
            "10.0.0.0/8, 172.16.0.0/12, 192.168.1.55/24, 203.0.113.7, 2001:db8::/32, ::1, ::ffff:198.51.100.0/120",
        )
        .expect("valid mixed IPv4/IPv6 CIDR list");
        assert_eq!(list.len(), 7);
        assert!(!list.has_wildcard_cidr());

        // IPv4 CIDR + host-bit masking + bare /32
        assert!(list.is_allowed("10.255.0.1".parse().unwrap()));
        assert!(list.is_allowed("172.31.255.254".parse().unwrap()));
        assert!(!list.is_allowed("172.32.0.1".parse().unwrap()));
        assert!(list.is_allowed("192.168.1.1".parse().unwrap()));
        assert!(list.is_allowed("192.168.1.254".parse().unwrap()));
        assert!(!list.is_allowed("192.168.2.1".parse().unwrap()));
        assert!(list.is_allowed("203.0.113.7".parse().unwrap()));
        assert!(!list.is_allowed("203.0.113.8".parse().unwrap()));

        // IPv6 CIDR + bare /128
        assert!(list.is_allowed("2001:db8:abcd::1".parse().unwrap()));
        assert!(!list.is_allowed("2001:db9::1".parse().unwrap()));
        assert!(list.is_allowed("::1".parse().unwrap()));
        assert!(!list.is_allowed("::2".parse().unwrap()));

        // IPv4-mapped IPv6 peer matches IPv4 CIDR & bare IPv4
        let loopback_v4 = SyslogIpAllowlist::parse("127.0.0.0/8").unwrap();
        assert!(loopback_v4.is_allowed("127.0.0.1".parse().unwrap()));
        assert!(loopback_v4.is_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!loopback_v4.is_allowed("::ffff:198.51.100.1".parse().unwrap()));
        assert!(!loopback_v4.is_allowed("::1".parse().unwrap()));

        // IPv4-mapped IPv6 CIDR entry (`::ffff:198.51.100.0/120`) matches both IPv4 and mapped IPv6
        assert!(list.is_allowed("198.51.100.42".parse().unwrap()));
        assert!(list.is_allowed("::ffff:198.51.100.42".parse().unwrap()));
        assert!(!list.is_allowed("198.51.101.1".parse().unwrap()));

        // Dual-stack bypass guard: `::/64` must NOT inadvertently admit IPv4-mapped `::ffff:x.x.x.x`
        let v6_zero_prefix = SyslogIpAllowlist::parse("::/64").unwrap();
        assert!(v6_zero_prefix.is_allowed("::1".parse().unwrap()));
        assert!(!v6_zero_prefix.is_allowed("::ffff:198.51.100.1".parse().unwrap()));
        assert!(!v6_zero_prefix.is_allowed("198.51.100.1".parse().unwrap()));

        // Wildcard /0 entries parse cleanly without shift overflow and flag `has_wildcard_cidr()`
        let v4_any = SyslogIpAllowlist::parse("0.0.0.0/0").unwrap();
        assert!(v4_any.has_wildcard_cidr());
        assert!(v4_any.is_allowed("198.51.100.99".parse().unwrap()));
        assert!(v4_any.is_allowed("::ffff:198.51.100.99".parse().unwrap()));
        assert!(!v4_any.is_allowed("2001:db8::1".parse().unwrap()));

        let v6_any = SyslogIpAllowlist::parse("::/0").unwrap();
        assert!(v6_any.has_wildcard_cidr());
        assert!(v6_any.is_allowed("2001:db8::1".parse().unwrap()));
        assert!(!v6_any.is_allowed("198.51.100.99".parse().unwrap()));
    }

    #[test]
    fn syslog_cidr_allowlist_fails_closed_on_malformed_inputs_and_env_precedence() {
        for bad in [
            "",
            "   ",
            ",",
            " , ",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "10.0.0.0/8,,192.168.0.0/16",
            "not-an-ip",
            "256.0.0.1/24",
            "10.0.0.1:514",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "10.0.0.0/8/16",
            "10.0.0.0/ 8",
            "10.0.0.0/8 192.168.0.0/16",
            "10.0.0.0/8,bad-cidr",
        ] {
            assert!(
                SyslogIpAllowlist::parse(bad).is_err(),
                "malformed CIDR spec {bad:?} must fail closed"
            );
        }

        // Optional parsing: None / empty / whitespace-only -> Ok(None); non-empty malformed -> Err
        assert!(SyslogIpAllowlist::parse_optional(None).unwrap().is_none());
        assert!(SyslogIpAllowlist::parse_optional(Some("")).unwrap().is_none());
        assert!(SyslogIpAllowlist::parse_optional(Some("   \t ")).unwrap().is_none());
        assert!(SyslogIpAllowlist::parse_optional(Some(",")).is_err());
        assert!(SyslogIpAllowlist::parse_optional(Some("10.0.0.0/99")).is_err());

        // Env / CLI lookup precedence
        assert!(resolve_syslog_allowlist_from_lookup(None, |_| None)
            .unwrap()
            .is_none());
        assert!(resolve_syslog_allowlist_from_lookup(None, |_| Some("  ".to_string()))
            .unwrap()
            .is_none());
        assert!(resolve_syslog_allowlist_from_lookup(None, |k| match k {
            SYSLOG_ALLOW_CIDRS_ENV => Some("not-a-cidr".to_string()),
            _ => None,
        })
        .is_err());
        let resolved = resolve_syslog_allowlist_from_lookup(
            Some("127.0.0.1"),
            |_| Some("not-a-cidr".to_string()),
        )
        .expect("CLI flag overrides env")
        .expect("allowlist present");
        assert!(resolved.is_allowed("127.0.0.1".parse().unwrap()));
        assert!(!resolved.is_allowed("127.0.0.2".parse().unwrap()));

        // Startup non-loopback exposure warning policy (UDP/TCP and TLS)
        assert!(
            syslog_non_loopback_exposure_warning("udp", "127.0.0.1:5514".parse().unwrap(), None)
                .is_none()
        );
        assert!(
            syslog_non_loopback_exposure_warning("tcp", "[::1]:5514".parse().unwrap(), None)
                .is_none()
        );
        assert!(syslog_non_loopback_exposure_warning(
            "tls",
            "[::ffff:127.0.0.1]:5514".parse().unwrap(),
            None
        )
        .is_none());
        let warn_v4 =
            syslog_non_loopback_exposure_warning("udp", "0.0.0.0:5514".parse().unwrap(), None)
                .expect("non-loopback unrestricted IPv4 bind must emit warning");
        assert!(warn_v4.contains("NANO_OCSF_SYSLOG_ALLOW_CIDRS"));
        assert!(warn_v4.contains("NEVER expose syslog directly to the public internet"));
        let warn_tls =
            syslog_non_loopback_exposure_warning("tls", "0.0.0.0:6514".parse().unwrap(), None)
                .expect("non-loopback unrestricted TLS bind must emit warning");
        assert!(warn_tls.contains("RFC 5425 Syslog-over-TLS"));
        assert!(warn_tls.contains("NANO_OCSF_SYSLOG_ALLOW_CIDRS"));
        assert!(
            syslog_non_loopback_exposure_warning("tcp", "[::]:5514".parse().unwrap(), None)
                .is_some()
        );
        assert!(
            syslog_non_loopback_exposure_warning("udp", "10.0.0.5:5514".parse().unwrap(), None)
                .is_some()
        );
        let restricted = SyslogIpAllowlist::parse("10.0.0.0/8").unwrap();
        assert!(syslog_non_loopback_exposure_warning(
            "udp",
            "0.0.0.0:5514".parse().unwrap(),
            Some(&restricted)
        )
        .is_none());
        let wildcard = SyslogIpAllowlist::parse("0.0.0.0/0").unwrap();
        assert!(syslog_non_loopback_exposure_warning(
            "udp",
            "0.0.0.0:5514".parse().unwrap(),
            Some(&wildcard)
        )
        .is_some());
        assert!(syslog_non_loopback_exposure_warning(
            "tls",
            "0.0.0.0:6514".parse().unwrap(),
            Some(&wildcard)
        )
        .is_some());

        // Lock-free warning log rate limiter suppresses floods and reports suppressed count
        let limiter = RejectLogRateLimiter::new(Duration::from_millis(30));
        assert_eq!(limiter.should_log(), Some(0));
        for _ in 0..50 {
            assert_eq!(limiter.should_log(), None);
        }
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(limiter.should_log(), Some(50));
    }

    #[tokio::test]
    async fn syslog_cidr_allowlist_enforces_udp_tcp_and_tls_and_fails_closed_on_bad_config() {
        let registry = Arc::new(ParserRegistry::new());

        // 1. Fail-closed on malformed CIDR BEFORE binding any socket
        let bad_res = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                allow_cidrs: Some("127.0.0.0/8,bad-cidr".to_string()),
                ..SyslogListenerConfig::default()
            },
        )
        .await;
        assert!(
            bad_res.is_err(),
            "start_syslog_listeners must fail closed on malformed allow_cidrs"
        );

        // 2. Allowed CIDR (`127.0.0.0/8`): UDP + TCP ingest cleanly with 0 rejections
        let allowed_events = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let allowed_cb = Arc::clone(&allowed_events);
        let allowed_sink: IngestSink = Arc::new(move |batch| {
            allowed_cb.lock().unwrap().extend(batch);
        });
        let allowed_handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                allow_cidrs: Some("127.0.0.0/8".to_string()),
                sink: Some(allowed_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_ok_addr = allowed_handle.udp_addr.unwrap();
        let tcp_ok_addr = allowed_handle.tcp_addr.unwrap();

        let udp_sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_sender
            .send_to(
                b"<165>1 - allow-udp app - - - udp allowed event",
                udp_ok_addr,
            )
            .await
            .unwrap();
        let mut tcp_sender = TcpStream::connect(tcp_ok_addr).await.unwrap();
        tcp_sender
            .write_all(b"<165>1 - allow-tcp app - - - tcp allowed event\n")
            .await
            .unwrap();
        tcp_sender.flush().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while allowed_handle.metrics().accepted_events < 2
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(allowed_handle.metrics().accepted_events, 2);
        assert_eq!(allowed_handle.metrics().rejected_ip_count, 0);
        assert_eq!(allowed_events.lock().unwrap().len(), 2);
        drop(tcp_sender);
        allowed_handle.shutdown().await;

        // 3. Disallowed CIDR (`192.0.2.0/24`): drops UDP packets and closes TCP immediately
        let denied_events = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let denied_cb = Arc::clone(&denied_events);
        let denied_sink: IngestSink = Arc::new(move |batch| {
            denied_cb.lock().unwrap().extend(batch);
        });
        let denied_handle = start_syslog_listeners(
            Arc::clone(&registry),
            SyslogListenerConfig {
                udp_addr: Some("127.0.0.1:0".parse().unwrap()),
                tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
                allow_cidrs: Some("192.0.2.0/24".to_string()),
                sink: Some(denied_sink),
                ..SyslogListenerConfig::default()
            },
        )
        .await
        .unwrap();
        let udp_deny_addr = denied_handle.udp_addr.unwrap();
        let tcp_deny_addr = denied_handle.tcp_addr.unwrap();

        for _ in 0..3 {
            udp_sender
                .send_to(
                    b"<165>1 - blocked-udp app - - - udp must be dropped",
                    udp_deny_addr,
                )
                .await
                .unwrap();
        }
        let mut denied_tcp = TcpStream::connect(tcp_deny_addr).await.unwrap();
        let _ = denied_tcp
            .write_all(b"<165>1 - blocked-tcp app - - - tcp must be dropped\n")
            .await;
        let mut eof_buf = [0u8; 16];
        let tcp_read =
            tokio::time::timeout(Duration::from_secs(2), denied_tcp.read(&mut eof_buf))
                .await
                .expect("disallowed TCP peer must be closed promptly");
        match tcp_read {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected immediate close for disallowed TCP peer, got {n} bytes"),
        }

        let deny_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while denied_handle.metrics().rejected_ip_count < 2
            && tokio::time::Instant::now() < deny_deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Small settle window to confirm zero events leak into the sink.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = denied_handle.metrics();
        assert!(
            snap.rejected_ip_count >= 2,
            "expected at least 1 UDP + 1 TCP rejection, got {}",
            snap.rejected_ip_count
        );
        assert_eq!(snap.accepted_events, 0);
        assert_eq!(snap.udp_received, 0);
        assert_eq!(snap.tcp_received, 0);
        assert!(denied_events.lock().unwrap().is_empty());
        denied_handle.shutdown().await;

        // 4. Disallowed CIDR (`192.0.2.0/24`) on TLS: dropped BEFORE TLS handshake completes
        let tmp = tempfile::tempdir().unwrap();
        let cert_path = tmp.path().join("syslog-allow.crt");
        let key_path = tmp.path().join("syslog-allow.key");
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();

        let tls_denied_events = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let tls_denied_cb = Arc::clone(&tls_denied_events);
        let tls_denied_sink: IngestSink = Arc::new(move |batch| {
            tls_denied_cb.lock().unwrap().extend(batch);
        });
        let tls_handle = serve_syslog_tls(
            Arc::clone(&registry),
            SyslogListenerConfig {
                allow_cidrs: Some("192.0.2.0/24".to_string()),
                sink: Some(tls_denied_sink),
                ..SyslogListenerConfig::default()
            },
            "127.0.0.1:0".parse().unwrap(),
            cert_path.clone(),
            key_path.clone(),
        )
        .await
        .unwrap();
        let tls_addr = tls_handle.tls_addr.unwrap();

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(certified.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let handshake = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(server_name.clone(), tcp),
        )
        .await
        .expect("TLS handshake attempt should terminate promptly on IP reject");
        assert!(
            handshake.is_err(),
            "disallowed peer must be dropped before TLS handshake succeeds"
        );
        let tls_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tls_handle.metrics().rejected_ip_count < 1
            && tokio::time::Instant::now() < tls_deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(tls_handle.metrics().rejected_ip_count, 1);
        assert_eq!(tls_handle.metrics_arc().syslog_rejected_ip_total(), 1);
        assert_eq!(tls_handle.metrics().accepted_events, 0);
        assert!(tls_denied_events.lock().unwrap().is_empty());
        tls_handle.shutdown().await;

        // 5. Allowed CIDR (`127.0.0.1`) on TLS: handshake succeeds and ingests cleanly
        let tls_ok_events = Arc::new(std::sync::Mutex::new(Vec::<OcsfRecord>::new()));
        let tls_ok_cb = Arc::clone(&tls_ok_events);
        let tls_ok_sink: IngestSink = Arc::new(move |batch| {
            tls_ok_cb.lock().unwrap().extend(batch);
        });
        let tls_ok_handle = serve_syslog_tls(
            Arc::clone(&registry),
            SyslogListenerConfig {
                allow_cidrs: Some("127.0.0.1".to_string()),
                sink: Some(tls_ok_sink),
                ..SyslogListenerConfig::default()
            },
            "127.0.0.1:0".parse().unwrap(),
            cert_path,
            key_path,
        )
        .await
        .unwrap();
        let tls_ok_addr = tls_ok_handle.tls_addr.unwrap();
        let tcp_ok = TcpStream::connect(tls_ok_addr).await.unwrap();
        let mut tls_stream = connector.connect(server_name, tcp_ok).await.unwrap();
        tls_stream
            .write_all(b"<165>1 - allow-tls app - - - tls allowed event\n")
            .await
            .unwrap();
        tls_stream.flush().await.unwrap();
        tls_stream.shutdown().await.unwrap();
        let tls_ok_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tls_ok_handle.metrics().accepted_events < 1
            && tokio::time::Instant::now() < tls_ok_deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(tls_ok_handle.metrics().accepted_events, 1);
        assert_eq!(tls_ok_handle.metrics().rejected_ip_count, 0);
        assert_eq!(tls_ok_events.lock().unwrap().len(), 1);
        tls_ok_handle.shutdown().await;
    }

    #[tokio::test]
    async fn fable_p2_13_tcp_partial_frame_stall_releases_global_budget_and_resumes_losslessly() {
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_cb = Arc::clone(&captured);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            let mut g = cap_cb.lock().unwrap();
            for rec in batch {
                if let Some(m) = rec.payload["message"].as_str() {
                    g.push(m.to_string());
                }
            }
        });

        // Pre-charge the shared 32 MiB TCP/TLS buffered-byte counter so only 1024 bytes of
        // headroom remain. Each stalling connection sends 2 complete ~350B frames (~700B < 1024B)
        // followed immediately by an unterminated partial frame so it enters the mid-batch read
        // loop while holding ~700B; together A1+A2 (~1400B) exceed the remaining 1024B headroom
        // and would starve Connection B for the full 60s `idle_timeout` if they pinned their
        // `tcp_buffered_bytes` across the idle partial-frame read!
        let baseline_bytes = MAX_SYSLOG_TCP_GLOBAL_BUFFERED_BYTES - 1024;
        let tcp_buffered_bytes = Arc::new(AtomicUsize::new(baseline_bytes));
        let dispatch = SyslogDispatch {
            registry: Arc::new(ParserRegistry::new()),
            sink: Some(sink),
            fallible_sink: None,
            enricher: None,
            enrichment_grant: EnrichmentGrant::disabled(),
            tier0_engine: None,
            tier0_ring: None,
            tier0_breaker: Arc::new(Tier0RuleFloodBreaker::from_env()),
            pause_gate: Arc::new(IngestPauseGate::new()),
            startup_hydrated: None,
            disk_pressure: None,
            parse_sem: Arc::new(Semaphore::new(DEFAULT_MAX_SYSLOG_INFLIGHT_PARSES)),
            tenant_id: DEFAULT_TENANT_ID.to_string(),
            shard_id: 0,
            default_tz_offset: None,
            allowlist: None,
            reject_log_limiter: Arc::new(RejectLogRateLimiter::new(SYSLOG_REJECT_LOG_INTERVAL)),
            tcp_buffered_bytes: Arc::clone(&tcp_buffered_bytes),
            tcp_global_buffered_bytes_cap: MAX_SYSLOG_TCP_GLOBAL_BUFFERED_BYTES,
            metrics: Arc::new(SyslogMetrics::default()),
        };

        let cancel = SyslogCancellationToken::new();
        let idle_timeout = Duration::from_secs(60);

        let (mut client_a1, server_a1) = tokio::io::duplex(64 * 1024);
        let (mut client_a2, server_a2) = tokio::io::duplex(64 * 1024);
        let (mut client_b, server_b) = tokio::io::duplex(64 * 1024);
        let peer_a1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let peer_a2: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:41003".parse().unwrap();

        let task_a1 = tokio::spawn(handle_stream_client(
            server_a1,
            peer_a1,
            "tcp",
            MAX_SYSLOG_FRAME_BYTES,
            idle_timeout,
            SyslogTcpFramingMode::Auto,
            dispatch.clone(),
            cancel.clone(),
        ));
        let task_a2 = tokio::spawn(handle_stream_client(
            server_a2,
            peer_a2,
            "tcp",
            MAX_SYSLOG_FRAME_BYTES,
            idle_timeout,
            SyslogTcpFramingMode::Auto,
            dispatch.clone(),
            cancel.clone(),
        ));
        let task_b = tokio::spawn(handle_stream_client(
            server_b,
            peer_b,
            "tcp",
            MAX_SYSLOG_FRAME_BYTES,
            idle_timeout,
            SyslogTcpFramingMode::Auto,
            dispatch.clone(),
            cancel.clone(),
        ));

        let has_msg = |needle: &str| {
            captured
                .lock()
                .unwrap()
                .iter()
                .any(|m| m.contains(needle))
        };

        // 1. Both A1 and A2 send 2 complete ~350B frames + an unterminated partial newline frame
        //    and stall. Both must flush and release `tcp_buffered_bytes` within the 5ms linger
        //    window (NOT held across the 60s `idle_timeout`).
        let pad = "p".repeat(300);
        let burst_a1 = format!(
            "<165>1 - host-a1 app - - - complete-a1-0 {pad}\n\
             <165>1 - host-a1 app - - - complete-a1-1 {pad}\n\
             <165>1 - host-a1 app - - - partial-a1-"
        );
        let burst_a2 = format!(
            "<165>1 - host-a2 app - - - complete-a2-0 {pad}\n\
             <165>1 - host-a2 app - - - complete-a2-1 {pad}\n\
             <165>1 - host-a2 app - - - partial-a2-"
        );
        client_a1.write_all(burst_a1.as_bytes()).await.unwrap();
        client_a1.flush().await.unwrap();
        client_a2.write_all(burst_a2.as_bytes()).await.unwrap();
        client_a2.flush().await.unwrap();

        let deadline1 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (captured.lock().unwrap().len() < 4
            || tcp_buffered_bytes.load(Ordering::Acquire) > baseline_bytes)
            && tokio::time::Instant::now() < deadline1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            captured.lock().unwrap().len(),
            4,
            "stalled connections must flush completed frames promptly within linger"
        );
        assert_eq!(
            tcp_buffered_bytes.load(Ordering::Acquire),
            baseline_bytes,
            "stalled connections must release tcp_buffered_bytes instead of pinning global budget across idle read"
        );

        // 2. While A1 and A2 remain stalled mid-partial-frame, Connection B sends a frame and
        //    must ingest promptly without being starved by A1/A2.
        client_b
            .write_all(b"<165>1 - host-b app - - - healthy-conn-b\n")
            .await
            .unwrap();
        client_b.flush().await.unwrap();

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !has_msg("healthy-conn-b") && tokio::time::Instant::now() < deadline2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            has_msg("healthy-conn-b"),
            "connection B must not be starved while A1/A2 stall mid-frame"
        );

        // 3. Complete both partial newline frames after the stall -> both delivered intact!
        client_a1.write_all(b"resumed-ok\n").await.unwrap();
        client_a1.flush().await.unwrap();
        client_a2.write_all(b"resumed-ok\n").await.unwrap();
        client_a2.flush().await.unwrap();

        let deadline3 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!has_msg("partial-a1-resumed-ok") || !has_msg("partial-a2-resumed-ok"))
            && tokio::time::Instant::now() < deadline3
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(has_msg("partial-a1-resumed-ok"));
        assert!(has_msg("partial-a2-resumed-ok"));
        assert_eq!(tcp_buffered_bytes.load(Ordering::Acquire), baseline_bytes);

        // 4. Verify resumable RFC 6587 octet-counted decoding across linger expiry:
        //    (a) split inside `<PRI>VER ` AutoOctetProbe,
        //    (b) split inside OctetBody, and
        //    (c) split non-octet newline fallback (`10000 <tag>\n`).
        let octet_frame_1 = "<165>1 - host-a1 app - - - octet-split-probe-ok";
        let octet_wire_1 = format!("{} {}", octet_frame_1.len(), octet_frame_1);
        let split_probe = octet_wire_1.find('>').unwrap();
        let mut burst_probe = format!("<165>1 - host-a1 app - - - pre-octet-complete {pad}\n");
        burst_probe.push_str(&octet_wire_1[..split_probe]);
        client_a1.write_all(burst_probe.as_bytes()).await.unwrap();
        client_a1.flush().await.unwrap();

        let deadline4 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!has_msg("pre-octet-complete")
            || tcp_buffered_bytes.load(Ordering::Acquire) > baseline_bytes)
            && tokio::time::Instant::now() < deadline4
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(has_msg("pre-octet-complete"));
        assert_eq!(tcp_buffered_bytes.load(Ordering::Acquire), baseline_bytes);

        let octet_frame_2 = "<165>1 - host-a1 app - - - octet-split-body-ok";
        let octet_wire_2 = format!("{} {}", octet_frame_2.len(), octet_frame_2);
        let split_body = octet_wire_2.len() - 7;
        let mut burst_body = String::new();
        burst_body.push_str(&octet_wire_1[split_probe..]);
        burst_body.push_str(&octet_wire_2[..split_body]);
        client_a1.write_all(burst_body.as_bytes()).await.unwrap();
        client_a1.flush().await.unwrap();

        let deadline5 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!has_msg("octet-split-probe-ok")
            || tcp_buffered_bytes.load(Ordering::Acquire) > baseline_bytes)
            && tokio::time::Instant::now() < deadline5
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(has_msg("octet-split-probe-ok"));
        assert_eq!(tcp_buffered_bytes.load(Ordering::Acquire), baseline_bytes);

        let mut burst_fallback = String::new();
        burst_fallback.push_str(&octet_wire_2[split_body..]);
        burst_fallback.push_str("10000 <ta");
        client_a1
            .write_all(burst_fallback.as_bytes())
            .await
            .unwrap();
        client_a1.flush().await.unwrap();

        let deadline6 = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!has_msg("octet-split-body-ok")
            || tcp_buffered_bytes.load(Ordering::Acquire) > baseline_bytes)
            && tokio::time::Instant::now() < deadline6
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(has_msg("octet-split-body-ok"));
        assert_eq!(tcp_buffered_bytes.load(Ordering::Acquire), baseline_bytes);

        client_a1.write_all(b"g>\n").await.unwrap();
        client_a1.flush().await.unwrap();

        let deadline7 = tokio::time::Instant::now() + Duration::from_secs(2);
        while !has_msg("10000 <tag>") && tokio::time::Instant::now() < deadline7 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            has_msg("10000 <tag>"),
            "split non-octet newline fallback `10000 <tag>` must resume losslessly"
        );
        assert_eq!(tcp_buffered_bytes.load(Ordering::Acquire), baseline_bytes);

        drop(client_a1);
        drop(client_a2);
        drop(client_b);
        let _ = tokio::time::timeout(Duration::from_secs(2), task_a1).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_a2).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task_b).await;
    }

    #[test]
    fn rc3_ws3_syslog_tenant_precedence_prefers_enclave_id_over_generic_tenant_id() {
        let enclave = "11111111-2222-3333-4444-555555555555";
        assert_eq!(
            resolve_syslog_tenant_id_from_lookup(|k| match k {
                "NANO_OCSF_SYSLOG_TENANT_ID" => Some("syslog-explicit".to_string()),
                "NANO_ENCLAVE_ID" => Some(enclave.to_string()),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            "syslog-explicit"
        );
        assert_eq!(
            resolve_syslog_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(format!("  {enclave}  ")),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            enclave
        );
        assert_eq!(
            resolve_syslog_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("   ".to_string()),
                "NANO_TENANT_ID" => Some("acme".to_string()),
                _ => None,
            }),
            "acme"
        );
        assert_eq!(resolve_syslog_tenant_id_from_lookup(|_| None), DEFAULT_TENANT_ID);
    }
}
