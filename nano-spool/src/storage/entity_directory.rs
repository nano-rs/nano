// SPDX-License-Identifier: AGPL-3.0-or-later

//! Core Time-Versioned Entity Directory (`OCSFEDS1` snapshot + `OCSFIDL1` segment sidecar):
//! - Maps Windows SIDs (`S-1-...`) -> user identities & Postgres directory profiles
//! - Maps EDR sensor IDs (`device.uid`) -> hostnames, FQDNs, and OS names
//! - Maps canonicalized IPv4/IPv6 addresses -> time-versioned priority-ranked lease timelines
//!   (`4 = DHCP`, `3 = EDR/Device`, `2 = Auth`, `1 = Network/Other`, `0 = Static Asset`)
//! - Strict multi-tenant isolation on every lookup, fold, sync, and export
//! - Fail-closed RBAC source filtering BEFORE priority/recency selection so denied sources
//!   never mask allowed sources
//! - Fail-closed GDPR Art. 17 scrubbing with full string-pool recompaction (zero residual bytes)
//! - Compact 32-byte `Copy` `IpLeaseInterval` + interned `Vec<Box<str>>` string pool
//! - Bounded Zstd + `xxh3_64` + `bincode` wire codecs and atomic local persistence

use crate::storage::catalog::sanitize_key_component;
use crate::storage::{
    hex_encode, zstd_decode_stream_bounded, Sha256Hasher, DEFAULT_ZSTD_LEVEL,
    MAX_DECOMPRESSED_CHUNK_BYTES,
};
use crate::types::{canonicalize_ip, EnrichmentProvenanceEntry, RbacScope, MS_PER_DAY};
use anyhow::{anyhow, bail, Context, Result};
use bincode::Options as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

// =============================================================================
// 1. Public Constants, Priority Scale & Configuration Helpers
// =============================================================================

/// Magic header bytes for compressed `EntityDirectorySnapshot` blobs (`OCSFEDS1`).
pub const ENTITY_DIR_SNAPSHOT_MAGIC: [u8; 8] = *b"OCSFEDS1";
/// Maximum supported wire format version for `EntityDirectorySnapshot` (`OCSFEDS1`).
/// - v1: legacy `HashMap` layout without `coverage_start_ms` (decoded with `coverage_start_ms = None`).
/// - v2: legacy `HashMap` layout with `coverage_start_ms: Option<i64>` (compacted into v3 on load;
///   default write wire format in v2.6.2 for N-1 rollback compatibility with v2.6.1).
/// - v3: compact flat-string-arena (`string_bytes` + `string_offsets`) + sorted `Vec` / CSR slab layout
///   (ALWAYS used in memory; opt-in on wire via `NANO_ENTITY_DIR_WIRE_VERSION=3`).
pub const ENTITY_DIR_SNAPSHOT_VERSION: u32 = 3;
/// Minimum reader version required to decode `OCSFEDS1` v3 snapshots.
pub const ENTITY_DIR_MIN_READER_VERSION: u32 = 3;
/// Default wire format version written by `encode_entity_directory_snapshot_bytes` (`2` for N-1
/// rollback safety; opt into `3` via `NANO_ENTITY_DIR_WIRE_VERSION=3`).
pub const ENTITY_DIR_DEFAULT_WIRE_VERSION: u32 = 2;
/// Environment override selecting `OCSFEDS1` wire format version (`"2"` default, `"3"` opt-in).
pub const ENTITY_DIR_WIRE_VERSION_ENV: &str = "NANO_ENTITY_DIR_WIRE_VERSION";

/// Upper safety clamp for `EntityDirectoryBuilder::max_estimated_bytes` (`2 GiB`), kept safely
/// below `u32::MAX` (`4 GiB`) so `StringArenaBuilder` offsets can never overflow or panic.
pub const MAX_ENTITY_DIR_BUILDER_ESTIMATED_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Standard Zstd frame magic (`0xFD2FB528`, little-endian) checked before stream decoding.
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Magic header bytes for standalone Zstd-6 `SegmentIdentitySidecar` blobs (`OCSFIDL1`).
pub const ENTITY_DIR_SIDECAR_MAGIC: [u8; 8] = *b"OCSFIDL1";
/// Current wire format version for `SegmentIdentitySidecar` (`OCSFIDL1`).
pub const ENTITY_DIR_SIDECAR_VERSION: u16 = 1;

/// Default local filename for persisted `EntityDirectorySnapshot` blobs.
pub const ENTITY_DIR_DEFAULT_FILE_NAME: &str = "entity_dir.snap";
/// Legacy baseline safety cap on `EntityDirectorySnapshot` blobs (`128 MiB`).
///
/// Runtime codecs use [`configured_entity_dir_snapshot_max_bytes()`] which scales dynamically via
/// `nano_budget::RuntimeResourceBudget` (`128 MiB..4 GiB`, env-overridable via
/// [`ENTITY_DIR_MAX_SNAPSHOT_BYTES_ENV`]).
pub const MAX_ENTITY_DIR_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;
/// Upper safety ceiling on explicit snapshot byte cap overrides (`8 GiB`).
pub const MAX_ENTITY_DIR_SNAPSHOT_OVERRIDE_BYTES: usize = 8 * 1024 * 1024 * 1024;
/// Default maximum carry-forward age for an IP lease (`24 hours`).
pub const DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS: i64 = 24 * 60 * 60 * 1_000;

/// IP lease source priorities (higher wins on equal active-window eligibility).
pub const ENTITY_DIR_PRIORITY_STATIC_ASSET: u8 = 0;
pub const ENTITY_DIR_PRIORITY_NETWORK: u8 = 1;
pub const ENTITY_DIR_PRIORITY_AUTH: u8 = 2;
pub const ENTITY_DIR_PRIORITY_EDR_DEVICE: u8 = 3;
pub const ENTITY_DIR_PRIORITY_DHCP: u8 = 4;

/// Maximum gap (`1 hour`) across which identical-attribute contiguous IP intervals coalesce
/// when no intervening conflicting interval of `>= priority` exists.
pub const ENTITY_DIR_COALESCE_GAP_MS: i64 = 60 * 60 * 1_000;

/// Sliding window (`5 minutes`) used by the NAT-gateway multi-host ambiguity guard.
pub const ENTITY_DIR_NAT_AMBIGUITY_WINDOW_MS: i64 = 5 * 60 * 1_000;
/// Bracket window (`[-20m, +20m]`) evaluated for non-DHCP IP reassignment detection & candidate
/// surfacing (`priority < ENTITY_DIR_PRIORITY_DHCP`).
pub const ENTITY_DIR_REASSIGNMENT_WINDOW_MS: i64 = 20 * 60 * 1_000;
/// Maximum distinct hostnames allowed on one `(tenant, ip)` across non-overlapping rapid bursts
/// inside a 5-minute window before refusing attribution as a shared NAT gateway / proxy.
pub const ENTITY_DIR_NAT_AMBIGUITY_MAX_HOSTS: usize = 4;
/// Bounded window (`±24 hours`) around the event/winner evaluated by the truncated-bucket
/// multi-host churn check so long-lived rotating DHCP/VPN IPs are not permanently poisoned across
/// their entire retained bucket history (R2-23).
pub const ENTITY_DIR_TRUNCATED_CHURN_WINDOW_MS: i64 = 24 * 60 * 60 * 1_000;
/// Default simultaneous overlapping distinct hostname threshold within a 5-minute window that
/// triggers `EntityIpLookupResult::Ambiguous` (`>= 2` overlapping distinct hostnames).
pub const DEFAULT_ENTITY_DIR_AMBIGUOUS_HOSTS: usize = 2;
/// Environment override for the simultaneous overlapping distinct hostname ambiguity threshold
/// (`NANO_ENTITY_DIR_AMBIGUOUS_HOSTS`, default `2`, clamped `>= 2`).
pub const ENTITY_DIR_AMBIGUOUS_HOSTS_ENV: &str = "NANO_ENTITY_DIR_AMBIGUOUS_HOSTS";

/// Baseline estimated uncompressed byte budget floor enforced inside [`EntityDirectoryBuilder`]
/// (`96 MiB`). Runtime defaults scale dynamically via `nano_budget::RuntimeResourceBudget`
/// (`96 MiB..2 GiB`).
pub const DEFAULT_ENTITY_DIR_MAX_ESTIMATED_BYTES: usize = 96 * 1024 * 1024;
pub const ENTITY_DIR_MAX_ESTIMATED_BYTES_ENV: &str = "NANO_ENTITY_DIR_MAX_ESTIMATED_BYTES";
pub const ENTITY_DIR_MAX_SNAPSHOT_BYTES_ENV: &str = "NANO_ENTITY_DIR_MAX_SNAPSHOT_BYTES";
pub const ENTITY_DIR_MAX_ENTITIES_ENV: &str = "NANO_ENTITY_DIR_MAX_ENTITIES";

/// Canonical `source_type_names` strings reserved for CrowdStrike FDR lookup tables
/// (zero `OCSFIDL1` wire format bump required).
pub const FDR_AIDMASTER_SOURCE_NAME: &str = "crowdstrike_fdr_aidmaster";
pub const FDR_MANAGEDASSETS_SOURCE_NAME: &str = "crowdstrike_fdr_managedassets";
pub const FDR_USERINFO_SOURCE_NAME: &str = "crowdstrike_fdr_userinfo";

/// Default retention window when constructing a builder without explicit retention.
pub const DEFAULT_ENTITY_DIR_RETENTION_DAYS: u16 = 90;

/// Legacy baseline entity count caps (runtime defaults scale via `nano_budget::RuntimeResourceBudget`).
pub const DEFAULT_ENTITY_DIR_MAX_IPS: usize = 500_000;
pub const DEFAULT_ENTITY_DIR_MAX_INTERVALS_PER_IP: usize = 64;
pub const DEFAULT_ENTITY_DIR_MAX_SIDS: usize = 500_000;
pub const DEFAULT_ENTITY_DIR_MAX_SENSORS: usize = 500_000;
pub const DEFAULT_ENTITY_DIR_MAX_DIRECTORY_USERS: usize = 500_000;

pub const ENTITY_DIR_MAX_IPS_ENV: &str = "NANO_ENTITY_DIR_MAX_IPS";
pub const ENTITY_DIR_MAX_INTERVALS_PER_IP_ENV: &str = "NANO_ENTITY_DIR_MAX_INTERVALS_PER_IP";
pub const ENTITY_DIR_MAX_SIDS_ENV: &str = "NANO_ENTITY_DIR_MAX_SIDS";
pub const ENTITY_DIR_MAX_SENSORS_ENV: &str = "NANO_ENTITY_DIR_MAX_SENSORS";
pub const ENTITY_DIR_MAX_DIRECTORY_USERS_ENV: &str = "NANO_ENTITY_DIR_MAX_DIRECTORY_USERS";
pub const ENTITY_DIR_INGEST_IP_STAMP_ENV: &str = "NANO_ENTITY_DIR_INGEST_IP_STAMP";
pub const ENTITY_DIR_INGEST_IP_STAMP_ENABLED_ENV: &str = "NANO_ENTITY_DIR_INGEST_IP_STAMP_ENABLED";
pub const ENTITY_DIR_MAX_LEASE_AGE_SECS_ENV: &str = "NANO_ENTITY_DIR_MAX_LEASE_AGE_SECS";

const ENTITY_DIR_ZSTD_LEVEL: i32 = 3;
const NONE_STR: u32 = u32::MAX;
pub const FLAG_STATIC_ASSET: u8 = 1 << 0;
pub const FLAG_FDR_AIDMASTER: u8 = 1 << 1;
const BUCKET_FLAG_TRUNCATED: u16 = 1 << 0;

static ENTITY_DIR_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ENTITY_DIR_EVICTIONS_TOTAL: AtomicU64 = AtomicU64::new(0);
static ENTITY_DIR_SNAPSHOT_OVERSIZE_SKIPS_TOTAL: AtomicU64 = AtomicU64::new(0);
static CACHED_ENTITY_DIR_AMBIGUOUS_HOSTS: OnceLock<usize> = OnceLock::new();

/// Total entity-directory entries evicted due to entity-count or byte-budget caps (process-lifetime).
pub fn entity_dir_evictions_total() -> u64 {
    ENTITY_DIR_EVICTIONS_TOTAL.load(Ordering::Relaxed)
}

/// Total remote/local entity-directory snapshots skipped or rejected for exceeding snapshot size caps.
pub fn entity_dir_snapshot_oversize_skips_total() -> u64 {
    ENTITY_DIR_SNAPSHOT_OVERSIZE_SKIPS_TOTAL.load(Ordering::Relaxed)
}

/// Record an entity-directory snapshot oversize rejection/skip (used by codecs and multi-VM sync).
pub fn record_entity_dir_snapshot_oversize_skip() {
    ENTITY_DIR_SNAPSHOT_OVERSIZE_SKIPS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// Resolve the `OCSFEDS1` wire version written by [`encode_entity_directory_snapshot_bytes`].
/// Defaults to `2` for N-1 rollback safety with v2.6.1; set `NANO_ENTITY_DIR_WIRE_VERSION=3`
/// to opt in to v3 wire encoding (in-memory representation is ALWAYS compact v3).
pub fn configured_entity_dir_wire_version() -> u32 {
    match std::env::var(ENTITY_DIR_WIRE_VERSION_ENV).ok().as_deref().map(str::trim) {
        Some("3") | Some("v3") | Some("V3") => ENTITY_DIR_SNAPSHOT_VERSION,
        _ => ENTITY_DIR_DEFAULT_WIRE_VERSION,
    }
}

fn parse_bool_str(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

fn parse_usize_env(name: &str, default: usize, min_val: usize, max_val: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(min_val, max_val))
        .unwrap_or(default)
}

fn parse_bytes_env(name: &str, default: usize, min_val: usize, max_val: usize) -> usize {
    std::env::var(name)
        .ok()
        .filter(|v| !nano_budget::is_auto_or_empty(v))
        .and_then(|v| {
            v.trim()
                .parse::<usize>()
                .ok()
                .or_else(|| nano_budget::parse_human_memory_bytes(&v))
        })
        .map(|n| n.clamp(min_val, max_val))
        .unwrap_or(default)
}

/// Resolve dynamic [`EntityDirectoryBuilder`] uncompressed byte budget (`96 MiB..2 GiB` default
/// via `nano_budget::RuntimeResourceBudget`, overridable via `NANO_ENTITY_DIR_MAX_ESTIMATED_BYTES`,
/// clamped `<= 2 GiB` so `StringArenaBuilder` `u32` offsets can never overflow).
pub fn configured_entity_dir_builder_max_bytes() -> usize {
    let default = nano_budget::RuntimeResourceBudget::detect()
        .entity_dir_builder_max_bytes()
        .min(MAX_ENTITY_DIR_BUILDER_ESTIMATED_BYTES);
    parse_bytes_env(
        ENTITY_DIR_MAX_ESTIMATED_BYTES_ENV,
        default,
        64 * 1024,
        MAX_ENTITY_DIR_BUILDER_ESTIMATED_BYTES,
    )
}

/// Resolve dynamic `OCSFEDS1` snapshot compressed/uncompressed byte cap (`128 MiB..4 GiB` default
/// via `nano_budget::RuntimeResourceBudget`, overridable via `NANO_ENTITY_DIR_MAX_SNAPSHOT_BYTES`).
pub fn configured_entity_dir_snapshot_max_bytes() -> usize {
    let default = nano_budget::RuntimeResourceBudget::detect().entity_dir_snapshot_max_bytes();
    parse_bytes_env(
        ENTITY_DIR_MAX_SNAPSHOT_BYTES_ENV,
        default,
        1024 * 1024,
        MAX_ENTITY_DIR_SNAPSHOT_OVERRIDE_BYTES,
    )
}

/// Resolve dynamic default per-table entity cap (`500k..5M` via `nano_budget::RuntimeResourceBudget`,
/// overridable via `NANO_ENTITY_DIR_MAX_ENTITIES`).
pub fn configured_entity_dir_max_entities() -> usize {
    let default = nano_budget::RuntimeResourceBudget::detect().entity_dir_max_entities();
    parse_usize_env(ENTITY_DIR_MAX_ENTITIES_ENV, default, 1, 20_000_000)
}

#[inline]
pub fn is_fdr_aidmaster_source_name(name: &str) -> bool {
    let t = name.trim();
    t.eq_ignore_ascii_case(FDR_AIDMASTER_SOURCE_NAME)
        || t.eq_ignore_ascii_case(FDR_MANAGEDASSETS_SOURCE_NAME)
}

/// Resolve whether ingest-time Phase 4 `IP -> host` stamping is enabled
/// (`NANO_ENTITY_DIR_INGEST_IP_STAMP` / legacy `NANO_ENTITY_DIR_INGEST_IP_STAMP_ENABLED`,
/// default `false` — opt-in once operators configure `NANO_ENTITY_DIR_TRUSTED_SOURCES`, while
/// `SID -> user`, `sensor_id -> hostname`, and query-time `| resolve_identity` stay ON by default).
pub fn configured_ingest_ip_stamp_enabled() -> bool {
    if let Some(v) = std::env::var(ENTITY_DIR_INGEST_IP_STAMP_ENV)
        .ok()
        .and_then(|raw| parse_bool_str(&raw))
    {
        return v;
    }
    if let Some(v) = std::env::var(ENTITY_DIR_INGEST_IP_STAMP_ENABLED_ENV)
        .ok()
        .and_then(|raw| parse_bool_str(&raw))
    {
        return v;
    }
    false
}

/// Alias for [`configured_ingest_ip_stamp_enabled`] (default `false`).
pub fn entity_dir_ingest_ip_stamp_enabled() -> bool {
    configured_ingest_ip_stamp_enabled()
}

/// Resolve simultaneous overlapping distinct hostname threshold for IP ambiguity refusal
/// (`NANO_ENTITY_DIR_AMBIGUOUS_HOSTS`, default `2`, clamped `2..=1024`). Cached in a `OnceLock`
/// to avoid per-lookup `std::env::var` overhead on hot query/ingest paths.
pub fn configured_entity_dir_ambiguous_hosts() -> usize {
    *CACHED_ENTITY_DIR_AMBIGUOUS_HOSTS.get_or_init(|| {
        parse_usize_env(
            ENTITY_DIR_AMBIGUOUS_HOSTS_ENV,
            DEFAULT_ENTITY_DIR_AMBIGUOUS_HOSTS,
            2,
            1_024,
        )
    })
}

#[inline]
fn same_machine_host_lc(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if !a.contains('.') && b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'.' {
        return true;
    }
    if !b.contains('.') && a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'.' {
        return true;
    }
    false
}

/// Resolve configured maximum IP lease carry-forward age in milliseconds
/// (`NANO_ENTITY_DIR_MAX_LEASE_AGE_SECS`, default `86_400` seconds = 24 hours).
pub fn configured_entity_dir_max_lease_age_ms() -> i64 {
    std::env::var(ENTITY_DIR_MAX_LEASE_AGE_SECS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&secs| secs >= 0)
        .map(|secs| secs.saturating_mul(1_000))
        .unwrap_or(DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS)
}

#[inline]
fn norm_tenant(tenant_id: &str) -> std::borrow::Cow<'_, str> {
    let t = tenant_id.trim();
    if t.is_empty() {
        std::borrow::Cow::Borrowed("default")
    } else if t.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(t.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(t)
    }
}

#[inline]
fn is_windows_sid(raw: &str) -> bool {
    let t = raw.trim();
    t.len() >= 4 && t.as_bytes()[..4].eq_ignore_ascii_case(b"S-1-")
}

#[inline]
fn is_usable_identity_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified(),
    }
}

#[inline]
fn parse_canonical_identity_ip(raw: &str) -> Option<IpAddr> {
    let parsed: IpAddr = raw.trim().parse().ok()?;
    let canon = canonicalize_ip(parsed);
    is_usable_identity_ip(canon).then_some(canon)
}

#[inline]
fn rbac_allows_source(rbac: Option<&RbacScope>, source_type_id: u16) -> bool {
    match rbac {
        None => true,
        Some(r) => {
            if r.is_source_restricted() && source_type_id == 0 {
                return false;
            }
            r.allows(source_type_id)
        }
    }
}

// =============================================================================
// 2. Object-Store Key Helpers
// =============================================================================

/// Normalize the shared bucket root prefix for `entity_directory/*` objects so compactor
/// (`object_prefix = "segments"`), ingest (`key_prefix = ""`), GDPR, and search (`prefix = ""`)
/// ALWAYS agree on `"entity_directory/entity_dir.snap"` (matching `"prevalence/prevalence.snap"`),
/// while preserving custom namespace prefixes such as `"prod"` or `"tenants"`.
#[inline]
fn entity_dir_root_prefix(prefix: &str) -> &str {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("segments") {
        ""
    } else if let Some(parent) = trimmed
        .strip_suffix("/segments")
        .or_else(|| trimmed.strip_suffix("/SEGMENTS"))
    {
        parent.trim_matches('/')
    } else {
        trimmed
    }
}

/// Object-store key for the canonical `EntityDirectorySnapshot` (`OCSFEDS1`).
pub fn entity_dir_object_key(prefix: &str) -> String {
    let root = entity_dir_root_prefix(prefix);
    if root.is_empty() {
        format!("entity_directory/{ENTITY_DIR_DEFAULT_FILE_NAME}")
    } else {
        format!("{root}/entity_directory/{ENTITY_DIR_DEFAULT_FILE_NAME}")
    }
}

/// Object-store key for the GDPR erasure generation marker (`entity_dir.gen`).
pub fn entity_dir_gen_marker_key(prefix: &str) -> String {
    let root = entity_dir_root_prefix(prefix);
    if root.is_empty() {
        "entity_directory/entity_dir.gen".to_string()
    } else {
        format!("{root}/entity_directory/entity_dir.gen")
    }
}

/// Object-store prefix holding per-segment `OCSFIDL1` identity delta sidecars.
pub fn entity_dir_delta_prefix(prefix: &str) -> String {
    let root = entity_dir_root_prefix(prefix);
    if root.is_empty() {
        "entity_directory/delta/".to_string()
    } else {
        format!("{root}/entity_directory/delta/")
    }
}

/// Generation-stamped object-store key for one segment's `OCSFIDL1` identity delta sidecar.
pub fn entity_dir_delta_key(prefix: &str, erasure_gen: u64, seg_id: &str) -> String {
    let safe_id = sanitize_key_component(seg_id, "seg");
    format!(
        "{}g{erasure_gen}_{safe_id}.idl",
        entity_dir_delta_prefix(prefix)
    )
}

// =============================================================================
// 3. Per-Segment Identity Sidecar (`OCSFIDL1`) Types & Bounded Zstd-6 Codec
// =============================================================================

/// Observed Windows SID -> account identity binding from raw segment telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySidObservation {
    pub sid: String,
    pub username: String,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub source_type_id: u16,
    pub observed_at_ms: i64,
}

/// Observed EDR/device sensor ID -> hostname/FQDN/OS binding from raw segment telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySensorObservation {
    pub sensor_id: String,
    pub hostname: String,
    pub fqdn: Option<String>,
    pub os_name: Option<String>,
    pub source_type_id: u16,
    pub observed_at_ms: i64,
}

/// Observed time-bounded IP -> (hostname, user) interval from raw segment telemetry.
/// Priority scale: `4 = DHCP (4004)`, `3 = EDR/Device (1007, 5001, 5002, 5003)`,
/// `2 = Auth (3002)`, `1 = Network/Other`, `0 = Static asset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityIpIntervalObservation {
    pub ip: std::net::IpAddr,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub priority: u8,
    pub source_type_id: u16,
    pub valid_from_ms: i64,
    pub valid_to_ms: i64,
}

/// Standalone per-segment identity sidecar (`OCSFIDL1`) folded into [`EntityDirectoryBuilder`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SegmentIdentitySidecar {
    pub segment_id: String,
    pub tenant_id: String,
    pub min_event_time_ms: i64,
    pub max_event_time_ms: i64,
    pub source_type_names: BTreeMap<u16, String>,
    pub sid_bindings: Vec<IdentitySidObservation>,
    pub sensor_bindings: Vec<IdentitySensorObservation>,
    pub ip_intervals: Vec<IdentityIpIntervalObservation>,
}

impl SegmentIdentitySidecar {
    pub fn is_empty(&self) -> bool {
        self.sid_bindings.is_empty()
            && self.sensor_bindings.is_empty()
            && self.ip_intervals.is_empty()
    }
}

#[inline]
fn zigzag_encode(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn zigzag_decode(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[inline]
fn write_varint_u32(mut v: u32, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let mut res = 0u32;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift > 28 {
            bail!("corrupt OCSFIDL1 sidecar: truncated or overflowing varint_u32");
        }
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if b < 0x80 {
            return Ok(res);
        }
        shift += 7;
    }
}

#[inline]
fn write_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn read_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift > 63 {
            bail!("corrupt OCSFIDL1 sidecar: truncated or overflowing varint_u64");
        }
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            return Ok(res);
        }
        shift += 7;
    }
}

fn write_str(s: &str, out: &mut Vec<u8>) -> Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| anyhow!("OCSFIDL1 string length {} overflows u32", s.len()))?;
    write_varint_u32(len, out);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_varint_u32(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| anyhow!("corrupt OCSFIDL1 sidecar: string length overflow"))?;
    if end > buf.len() {
        bail!("corrupt OCSFIDL1 sidecar: truncated string ({len} bytes)");
    }
    let s = std::str::from_utf8(&buf[*pos..end])
        .context("corrupt OCSFIDL1 sidecar: invalid UTF-8")?
        .to_string();
    *pos = end;
    Ok(s)
}

fn write_opt_str(opt: Option<&str>, out: &mut Vec<u8>) -> Result<()> {
    match opt {
        None => {
            out.push(0);
            Ok(())
        }
        Some(s) => {
            out.push(1);
            write_str(s, out)
        }
    }
}

fn read_opt_str(buf: &[u8], pos: &mut usize) -> Result<Option<String>> {
    if *pos >= buf.len() {
        bail!("corrupt OCSFIDL1 sidecar: truncated Option<String> tag");
    }
    let tag = buf[*pos];
    *pos += 1;
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_str(buf, pos)?)),
        other => bail!("corrupt OCSFIDL1 sidecar: invalid Option<String> tag {other}"),
    }
}

/// Encode a [`SegmentIdentitySidecar`] as a standalone Zstd-6 `OCSFIDL1` blob with `xxh3_64`
/// body integrity verification (100% N-1 transparent).
pub fn encode_identity_sidecar_zstd(sidecar: &SegmentIdentitySidecar) -> Result<Vec<u8>> {
    let est = 64
        + sidecar.sid_bindings.len() * 48
        + sidecar.sensor_bindings.len() * 48
        + sidecar.ip_intervals.len() * 40;
    let mut body = Vec::with_capacity(est.min(4 * 1024 * 1024));

    write_str(&sidecar.segment_id, &mut body)?;
    write_str(&sidecar.tenant_id, &mut body)?;
    body.extend_from_slice(&sidecar.min_event_time_ms.to_le_bytes());
    body.extend_from_slice(&sidecar.max_event_time_ms.to_le_bytes());

    let src_count = u32::try_from(sidecar.source_type_names.len())
        .map_err(|_| anyhow!("source_type_names count overflows u32"))?;
    write_varint_u32(src_count, &mut body);
    for (&id, name) in &sidecar.source_type_names {
        body.extend_from_slice(&id.to_le_bytes());
        write_str(name, &mut body)?;
    }

    let sid_count = u32::try_from(sidecar.sid_bindings.len())
        .map_err(|_| anyhow!("sid_bindings count overflows u32"))?;
    write_varint_u32(sid_count, &mut body);
    for obs in &sidecar.sid_bindings {
        write_str(&obs.sid, &mut body)?;
        write_str(&obs.username, &mut body)?;
        write_opt_str(obs.upn.as_deref(), &mut body)?;
        write_opt_str(obs.email.as_deref(), &mut body)?;
        body.extend_from_slice(&obs.source_type_id.to_le_bytes());
        let delta = obs.observed_at_ms.wrapping_sub(sidecar.min_event_time_ms);
        write_varint_u64(zigzag_encode(delta), &mut body);
    }

    let sensor_count = u32::try_from(sidecar.sensor_bindings.len())
        .map_err(|_| anyhow!("sensor_bindings count overflows u32"))?;
    write_varint_u32(sensor_count, &mut body);
    for obs in &sidecar.sensor_bindings {
        write_str(&obs.sensor_id, &mut body)?;
        write_str(&obs.hostname, &mut body)?;
        write_opt_str(obs.fqdn.as_deref(), &mut body)?;
        write_opt_str(obs.os_name.as_deref(), &mut body)?;
        body.extend_from_slice(&obs.source_type_id.to_le_bytes());
        let delta = obs.observed_at_ms.wrapping_sub(sidecar.min_event_time_ms);
        write_varint_u64(zigzag_encode(delta), &mut body);
    }

    let ip_count = u32::try_from(sidecar.ip_intervals.len())
        .map_err(|_| anyhow!("ip_intervals count overflows u32"))?;
    write_varint_u32(ip_count, &mut body);
    for obs in &sidecar.ip_intervals {
        match obs.ip {
            IpAddr::V4(v4) => {
                body.push(4);
                body.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                body.push(6);
                body.extend_from_slice(&v6.octets());
            }
        }
        write_opt_str(obs.hostname.as_deref(), &mut body)?;
        write_opt_str(obs.user.as_deref(), &mut body)?;
        body.push(obs.priority);
        body.extend_from_slice(&obs.source_type_id.to_le_bytes());
        let from_delta = obs.valid_from_ms.wrapping_sub(sidecar.min_event_time_ms);
        let span_delta = obs.valid_to_ms.wrapping_sub(obs.valid_from_ms);
        write_varint_u64(zigzag_encode(from_delta), &mut body);
        write_varint_u64(zigzag_encode(span_delta), &mut body);
    }

    let total_raw = 20usize.saturating_add(body.len());
    if total_raw > MAX_DECOMPRESSED_CHUNK_BYTES {
        bail!(
            "OCSFIDL1 sidecar uncompressed size {total_raw} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}"
        );
    }

    let mut raw = Vec::with_capacity(total_raw);
    raw.extend_from_slice(&ENTITY_DIR_SIDECAR_MAGIC);
    raw.extend_from_slice(&ENTITY_DIR_SIDECAR_VERSION.to_le_bytes());
    raw.extend_from_slice(&0u16.to_le_bytes()); // reserved flags
    raw.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&body).to_le_bytes());
    raw.extend_from_slice(&body);

    zstd::bulk::compress(&raw, DEFAULT_ZSTD_LEVEL).context("zstd-6 compress OCSFIDL1 sidecar")
}

/// Decode a standalone Zstd-6 `OCSFIDL1` sidecar using the bounded anti-zip-bomb decoder
/// (`zstd_decode_stream_bounded`) and verifying magic, version, flags, and `xxh3_64` checksum.
pub fn decode_identity_sidecar_zstd(bytes: &[u8]) -> Result<SegmentIdentitySidecar> {
    if bytes.len() > MAX_DECOMPRESSED_CHUNK_BYTES {
        bail!(
            "OCSFIDL1 sidecar compressed size {} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}",
            bytes.len()
        );
    }
    let raw = zstd_decode_stream_bounded(bytes, MAX_DECOMPRESSED_CHUNK_BYTES)
        .context("bounded zstd decode OCSFIDL1 sidecar")?;
    if raw.len() < 20 {
        bail!("corrupt OCSFIDL1 sidecar: truncated header ({} < 20 bytes)", raw.len());
    }
    let magic: [u8; 8] = raw[0..8].try_into().unwrap();
    if magic != ENTITY_DIR_SIDECAR_MAGIC {
        bail!(
            "invalid OCSFIDL1 sidecar magic: expected {:?}, got {:?}",
            ENTITY_DIR_SIDECAR_MAGIC,
            magic
        );
    }
    let version = u16::from_le_bytes(raw[8..10].try_into().unwrap());
    if version > ENTITY_DIR_SIDECAR_VERSION {
        return Err(crate::storage::StorageError::UnsupportedVersion(version as u32).into());
    }
    if version != ENTITY_DIR_SIDECAR_VERSION {
        bail!("unsupported OCSFIDL1 sidecar version {version}");
    }
    let flags = u16::from_le_bytes(raw[10..12].try_into().unwrap());
    if flags != 0 {
        bail!("unsupported OCSFIDL1 sidecar flags {flags:#x}");
    }
    let expected_xxh3 = u64::from_le_bytes(raw[12..20].try_into().unwrap());
    let actual_xxh3 = xxhash_rust::xxh3::xxh3_64(&raw[20..]);
    if actual_xxh3 != expected_xxh3 {
        bail!(
            "corrupt OCSFIDL1 sidecar: xxh3_64 mismatch (expected {expected_xxh3:#018x}, actual {actual_xxh3:#018x})"
        );
    }

    let mut pos = 20usize;
    let segment_id = read_str(&raw, &mut pos)?;
    let tenant_id = read_str(&raw, &mut pos)?;
    if pos + 16 > raw.len() {
        bail!("corrupt OCSFIDL1 sidecar: truncated event timestamps");
    }
    let min_event_time_ms = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    let max_event_time_ms = i64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap());
    pos += 16;

    // Source type names (min 3 bytes/entry: u16 + varint len)
    let src_count = read_varint_u32(&raw, &mut pos)? as usize;
    if src_count > raw.len().saturating_sub(pos) / 3 {
        bail!("corrupt OCSFIDL1 sidecar: source_type_names count {src_count} exceeds remaining bytes");
    }
    let mut source_type_names = BTreeMap::new();
    for _ in 0..src_count {
        if pos + 2 > raw.len() {
            bail!("corrupt OCSFIDL1 sidecar: truncated source_type_id");
        }
        let id = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap());
        pos += 2;
        let name = read_str(&raw, &mut pos)?;
        source_type_names.insert(id, name);
    }

    // SID bindings (min 7 bytes/entry: 2 str len + 2 opt tags + u16 + 1 varint)
    let sid_count = read_varint_u32(&raw, &mut pos)? as usize;
    if sid_count > raw.len().saturating_sub(pos) / 7 {
        bail!("corrupt OCSFIDL1 sidecar: sid_bindings count {sid_count} exceeds remaining bytes");
    }
    let mut sid_bindings = Vec::with_capacity(sid_count.min(65_536));
    for _ in 0..sid_count {
        let sid = read_str(&raw, &mut pos)?;
        let username = read_str(&raw, &mut pos)?;
        let upn = read_opt_str(&raw, &mut pos)?;
        let email = read_opt_str(&raw, &mut pos)?;
        if pos + 2 > raw.len() {
            bail!("corrupt OCSFIDL1 sidecar: truncated sid source_type_id");
        }
        let source_type_id = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap());
        pos += 2;
        let delta = zigzag_decode(read_varint_u64(&raw, &mut pos)?);
        let observed_at_ms = min_event_time_ms.wrapping_add(delta);
        sid_bindings.push(IdentitySidObservation {
            sid,
            username,
            upn,
            email,
            source_type_id,
            observed_at_ms,
        });
    }

    // Sensor bindings (min 7 bytes/entry)
    let sensor_count = read_varint_u32(&raw, &mut pos)? as usize;
    if sensor_count > raw.len().saturating_sub(pos) / 7 {
        bail!("corrupt OCSFIDL1 sidecar: sensor_bindings count {sensor_count} exceeds remaining bytes");
    }
    let mut sensor_bindings = Vec::with_capacity(sensor_count.min(65_536));
    for _ in 0..sensor_count {
        let sensor_id = read_str(&raw, &mut pos)?;
        let hostname = read_str(&raw, &mut pos)?;
        let fqdn = read_opt_str(&raw, &mut pos)?;
        let os_name = read_opt_str(&raw, &mut pos)?;
        if pos + 2 > raw.len() {
            bail!("corrupt OCSFIDL1 sidecar: truncated sensor source_type_id");
        }
        let source_type_id = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap());
        pos += 2;
        let delta = zigzag_decode(read_varint_u64(&raw, &mut pos)?);
        let observed_at_ms = min_event_time_ms.wrapping_add(delta);
        sensor_bindings.push(IdentitySensorObservation {
            sensor_id,
            hostname,
            fqdn,
            os_name,
            source_type_id,
            observed_at_ms,
        });
    }

    // IP intervals (min 12 bytes/entry: 1 tag + 4 ip + 2 opt tags + 1 prio + 2 src + 2 varints)
    let ip_count = read_varint_u32(&raw, &mut pos)? as usize;
    if ip_count > raw.len().saturating_sub(pos) / 12 {
        bail!("corrupt OCSFIDL1 sidecar: ip_intervals count {ip_count} exceeds remaining bytes");
    }
    let mut ip_intervals = Vec::with_capacity(ip_count.min(65_536));
    for _ in 0..ip_count {
        if pos >= raw.len() {
            bail!("corrupt OCSFIDL1 sidecar: truncated ip tag");
        }
        let ip_tag = raw[pos];
        pos += 1;
        let ip = match ip_tag {
            4 => {
                if pos + 4 > raw.len() {
                    bail!("corrupt OCSFIDL1 sidecar: truncated IPv4 bytes");
                }
                let octets: [u8; 4] = raw[pos..pos + 4].try_into().unwrap();
                pos += 4;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            6 => {
                if pos + 16 > raw.len() {
                    bail!("corrupt OCSFIDL1 sidecar: truncated IPv6 bytes");
                }
                let octets: [u8; 16] = raw[pos..pos + 16].try_into().unwrap();
                pos += 16;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            other => bail!("corrupt OCSFIDL1 sidecar: invalid ip tag {other}"),
        };
        let hostname = read_opt_str(&raw, &mut pos)?;
        let user = read_opt_str(&raw, &mut pos)?;
        if pos + 3 > raw.len() {
            bail!("corrupt OCSFIDL1 sidecar: truncated priority/source_type_id");
        }
        let priority = raw[pos];
        let source_type_id = u16::from_le_bytes(raw[pos + 1..pos + 3].try_into().unwrap());
        pos += 3;
        let from_delta = zigzag_decode(read_varint_u64(&raw, &mut pos)?);
        let span_delta = zigzag_decode(read_varint_u64(&raw, &mut pos)?);
        let valid_from_ms = min_event_time_ms.wrapping_add(from_delta);
        let valid_to_ms = valid_from_ms.wrapping_add(span_delta);
        ip_intervals.push(IdentityIpIntervalObservation {
            ip,
            hostname,
            user,
            priority,
            source_type_id,
            valid_from_ms,
            valid_to_ms,
        });
    }

    if pos != raw.len() {
        bail!(
            "corrupt OCSFIDL1 sidecar: {} unexpected trailing bytes",
            raw.len().saturating_sub(pos)
        );
    }

    Ok(SegmentIdentitySidecar {
        segment_id,
        tenant_id,
        min_event_time_ms,
        max_event_time_ms,
        source_type_names,
        sid_bindings,
        sensor_bindings,
        ip_intervals,
    })
}

// =============================================================================
// 4. PG Directory Sync Input & Public Resolved Lookup Types
// =============================================================================

/// Row synced from PostgreSQL user/directory registry into [`EntityDirectoryBuilder`].
#[derive(Debug, Clone)]
pub struct PgUserRegistryInput {
    pub external_id: Option<String>,
    pub username: String,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
}

/// Static IP -> hostname row synced from PostgreSQL asset registry (`priority = 0`).
#[derive(Debug, Clone)]
pub struct PgAssetIpInput {
    pub ip: String,
    pub hostname: String,
}

/// Resolved Windows SID -> user identity result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSidUser {
    pub username: String,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
}

/// Resolved EDR sensor ID -> host identity result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSensorHost {
    pub hostname: String,
    pub fqdn: Option<String>,
    pub os_name: Option<String>,
}

/// Resolved user directory profile result (lookup by username, UPN, email, or external_id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUserProfile {
    pub username: String,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
}

/// Candidate identity binding observed near an event timestamp during non-DHCP IP reassignment
/// or NAT-ambiguity evaluation (`[-20m, +20m]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCandidate {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub source: Option<String>,
    pub identity_source: String,
    pub priority: u8,
    pub valid_from_ms: i64,
    pub valid_to_ms: i64,
    pub gap_secs: i64,
}

/// Resolved IP lease binding (point-in-time or latest for host/user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIpLease {
    pub ip: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub fqdn: Option<String>,
    pub source: Option<String>,
    pub source_type_id: u16,
    pub priority: u8,
    pub valid_from_ms: i64,
    pub valid_to_ms: i64,
    pub identity_source: String,
    pub identity_confidence: String,
    pub reassignment_suspected: bool,
    pub identity_gap_secs: Option<i64>,
    pub identity_candidates: Vec<IdentityCandidate>,
}

/// Result of point-in-time IP resolution [`EntityDirectorySnapshot::lookup_ip_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityIpLookupResult {
    Hit(ResolvedIpLease),
    Miss { fallback_required: bool },
    /// IP had `>= threshold` simultaneously overlapping distinct hostnames or `> 4` rapid-burst
    /// hostnames within a 5-minute window overlapping `event_time_ms` (shared NAT gateway /
    /// proxy / overlapping RFC1918); refuse single-host attribution and return observed candidates.
    Ambiguous {
        candidates: Vec<IdentityCandidate>,
        reassignment_suspected: bool,
    },
}

/// Flattened non-overlapping priority-resolved IP lease era exported for DuckDB `ASOF JOIN`
/// and read-only AgentLane views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedIdentityLease {
    pub ip: String,
    pub hostname: String,
    pub user: String,
    pub source: String,
    pub lease_start_ms: i64,
    pub valid_to_ms: i64,
    pub priority: u8,
    pub identity_source: String,
    pub identity_confidence: String,
    pub reassignment_suspected: bool,
    pub identity_gap_secs: Option<i64>,
}

/// Flattened RBAC-filtered sensor binding exported for read-only AgentLane DuckDB views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedSensorBinding {
    pub sensor_id: String,
    pub hostname: String,
    pub fqdn: Option<String>,
    pub os_name: Option<String>,
    pub source: String,
    pub observed_at_ms: i64,
}

// =============================================================================
// 5. Compact Interned Snapshot Storage (`OCSFEDS1` v3) & `EntityDirectorySnapshot`
// =============================================================================

/// Compact 32-byte `Copy` IP lease interval referencing the snapshot's interned string arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct IpLeaseInterval {
    valid_from_ms: i64,
    valid_to_ms: i64,
    hostname: u32,
    user: u32,
    source_type_id: u16,
    priority: u8,
    flags: u8,
}

const _: () = assert!(std::mem::size_of::<IpLeaseInterval>() == 32);

impl IpLeaseInterval {
    #[inline]
    fn is_static(&self) -> bool {
        self.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET || (self.flags & FLAG_STATIC_ASSET) != 0
    }
}

/// Legacy v1/v2 per-IP sorted lease timeline bucket (retained for N-1 deserialization).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IpTimelineBucket {
    intervals: Vec<IpLeaseInterval>,
    oldest_retained_ms: i64,
    truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SidBindingRecord {
    username: u32,
    upn: u32,
    email: u32,
    display_name: u32,
    department: u32,
    title: u32,
    source_type_id: u16,
    from_directory: bool,
    observed_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct DirectoryProfileRecord {
    tenant: u32,
    external_id: u32,
    username: u32,
    upn: u32,
    email: u32,
    display_name: u32,
    department: u32,
    title: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SensorBindingRecord {
    hostname: u32,
    fqdn: u32,
    os_name: u32,
    source_type_id: u16,
    observed_at_ms: i64,
}

/// Legacy v1/v2 per-source latest IP lease record (retained for N-1 deserialization).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LatestLeaseRecordV2 {
    ip: IpAddr,
    hostname: u32,
    user: u32,
    source_type_id: u16,
    priority: u8,
    valid_from_ms: i64,
    valid_to_ms: i64,
}

/// Compact v3 per-source latest IP lease stored in per-tenant CSR slab `latest_leases`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LatestLeaseRecord {
    ip: IpAddr,
    hostname: u32,
    user: u32,
    source_type_id: u16,
    priority: u8,
    flags: u8,
    valid_from_ms: i64,
    valid_to_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SidEntry {
    key: u32,
    record: SidBindingRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct UserAliasEntry {
    key: u32,
    profile_idx: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SensorEntry {
    key: u32,
    record: SensorBindingRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct IpV4Bucket {
    ip: u32,
    start: u32,
    len: u16,
    flags: u16,
    oldest_retained_ms: i64,
}

impl IpV4Bucket {
    #[inline]
    fn is_truncated(&self) -> bool {
        (self.flags & BUCKET_FLAG_TRUNCATED) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct IpV6Bucket {
    ip: u128,
    start: u32,
    len: u16,
    flags: u16,
    oldest_retained_ms: i64,
}

impl IpV6Bucket {
    #[inline]
    fn is_truncated(&self) -> bool {
        (self.flags & BUCKET_FLAG_TRUNCATED) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LatestRangeEntry {
    key: u32,
    start: u32,
    len: u16,
    _reserved: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct HostFqdnEntry {
    key: u32,
    fqdn: u32,
}

/// Compact per-tenant partition inside `OCSFEDS1` v3 [`EntityDirectorySnapshot`].
///
/// All tables are flat sorted `Vec`s searched via O(log N) binary search, with contiguous CSR
/// slabs `ip_intervals` and `latest_leases` — zero per-entity heap allocations or HashMap buckets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TenantDirectorySlice {
    tenant: u32,
    sid_entries: Vec<SidEntry>,
    user_aliases: Vec<UserAliasEntry>,
    sensor_entries: Vec<SensorEntry>,
    ip_intervals: Vec<IpLeaseInterval>,
    ip_v4_buckets: Vec<IpV4Bucket>,
    ip_v6_buckets: Vec<IpV6Bucket>,
    latest_leases: Vec<LatestLeaseRecord>,
    host_latest_index: Vec<LatestRangeEntry>,
    user_latest_index: Vec<LatestRangeEntry>,
    host_fqdn_index: Vec<HostFqdnEntry>,
}

/// Zero-per-string-allocation flat UTF-8 string arena builder with open-addressed `xxh3_64` dedup.
struct StringArenaBuilder {
    bytes: Vec<u8>,
    offsets: Vec<u32>,
    buckets: Vec<u32>,
    count: usize,
}

impl StringArenaBuilder {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            offsets: vec![0u32],
            buckets: Vec::new(),
            count: 0,
        }
    }

    fn with_capacity(est_strings: usize, est_bytes: usize) -> Self {
        let cap_buckets = if est_strings == 0 {
            0
        } else {
            ((est_strings.saturating_mul(10) / 7).max(16)).next_power_of_two()
        };
        Self {
            bytes: Vec::with_capacity(est_bytes),
            offsets: {
                let mut v = Vec::with_capacity(est_strings.saturating_add(1));
                v.push(0u32);
                v
            },
            buckets: if cap_buckets > 0 {
                vec![NONE_STR; cap_buckets]
            } else {
                Vec::new()
            },
            count: 0,
        }
    }

    #[inline]
    fn slice_bytes(&self, idx: u32) -> &[u8] {
        let i = idx as usize;
        let start = self.offsets[i] as usize;
        let end = self.offsets[i + 1] as usize;
        &self.bytes[start..end]
    }

    fn grow(&mut self) {
        let new_cap = (self.buckets.len().saturating_mul(2)).max(1024);
        let mask = new_cap - 1;
        let mut new_buckets = vec![NONE_STR; new_cap];
        for idx in 0..self.count {
            let b = self.slice_bytes(idx as u32);
            let mut slot = (xxhash_rust::xxh3::xxh3_64(b) as usize) & mask;
            while new_buckets[slot] != NONE_STR {
                slot = (slot + 1) & mask;
            }
            new_buckets[slot] = idx as u32;
        }
        self.buckets = new_buckets;
    }

    fn intern(&mut self, s: &str) -> u32 {
        let raw = s.as_bytes();
        if self.buckets.is_empty() || (self.count + 1).saturating_mul(10) >= self.buckets.len() * 7
        {
            self.grow();
        }
        let mask = self.buckets.len() - 1;
        let mut slot = (xxhash_rust::xxh3::xxh3_64(raw) as usize) & mask;
        loop {
            let cur = self.buckets[slot];
            if cur == NONE_STR {
                let idx = self.count as u32;
                let new_end = self
                    .bytes
                    .len()
                    .checked_add(raw.len())
                    .and_then(|n| u32::try_from(n).ok())
                    .expect("EntityDirectorySnapshot string arena exceeded 4 GiB u32 offset limit");
                self.bytes.extend_from_slice(raw);
                self.offsets.push(new_end);
                self.buckets[slot] = idx;
                self.count += 1;
                return idx;
            }
            if self.slice_bytes(cur) == raw {
                return cur;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn intern_opt(&mut self, s: Option<&str>) -> u32 {
        match s {
            Some(v) if !v.is_empty() => self.intern(v),
            _ => NONE_STR,
        }
    }

    fn finish(mut self) -> (Vec<u8>, Vec<u32>) {
        if self.count == 0 {
            return (Vec::new(), Vec::new());
        }
        self.bytes.shrink_to_fit();
        self.offsets.shrink_to_fit();
        (self.bytes, self.offsets)
    }
}

/// Legacy wire-v1 `EntityDirectorySnapshot` layout (before v2 added `coverage_start_ms`),
/// decoded transparently via v1 -> v2 -> v3 compaction on load.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EntityDirectorySnapshotV1 {
    strings: Vec<Box<str>>,
    sid_to_user: HashMap<String, HashMap<String, SidBindingRecord>>,
    directory_profiles: Vec<DirectoryProfileRecord>,
    user_alias_to_profile: HashMap<String, HashMap<String, u32>>,
    sensor_to_host: HashMap<String, HashMap<String, SensorBindingRecord>>,
    ip_timelines: HashMap<String, HashMap<IpAddr, IpTimelineBucket>>,
    host_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>>,
    user_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>>,
    host_fqdns: HashMap<String, HashMap<String, u32>>,
    source_type_names: BTreeMap<u16, String>,
    pg_user_registry_synced_at_ms: Option<i64>,
    pg_user_registry_watermark: (i64, i64),
    built_at_ms: i64,
    revision: String,
    snapshot_sha256: String,
    erasure_generation: u64,
}

/// Legacy wire-v2 `EntityDirectorySnapshot` layout (nested `HashMap`s + `Vec<Box<str>>`),
/// compacted into `OCSFEDS1` v3 on load for seamless N-1 upgrades.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EntityDirectorySnapshotV2 {
    strings: Vec<Box<str>>,
    sid_to_user: HashMap<String, HashMap<String, SidBindingRecord>>,
    directory_profiles: Vec<DirectoryProfileRecord>,
    user_alias_to_profile: HashMap<String, HashMap<String, u32>>,
    sensor_to_host: HashMap<String, HashMap<String, SensorBindingRecord>>,
    ip_timelines: HashMap<String, HashMap<IpAddr, IpTimelineBucket>>,
    host_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>>,
    user_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>>,
    host_fqdns: HashMap<String, HashMap<String, u32>>,
    source_type_names: BTreeMap<u16, String>,
    pg_user_registry_synced_at_ms: Option<i64>,
    pg_user_registry_watermark: (i64, i64),
    built_at_ms: i64,
    revision: String,
    snapshot_sha256: String,
    erasure_generation: u64,
    #[serde(default)]
    coverage_start_ms: Option<i64>,
}

impl From<EntityDirectorySnapshotV1> for EntityDirectorySnapshotV2 {
    fn from(v1: EntityDirectorySnapshotV1) -> Self {
        Self {
            strings: v1.strings,
            sid_to_user: v1.sid_to_user,
            directory_profiles: v1.directory_profiles,
            user_alias_to_profile: v1.user_alias_to_profile,
            sensor_to_host: v1.sensor_to_host,
            ip_timelines: v1.ip_timelines,
            host_to_latest: v1.host_to_latest,
            user_to_latest: v1.user_to_latest,
            host_fqdns: v1.host_fqdns,
            source_type_names: v1.source_type_names,
            pg_user_registry_synced_at_ms: v1.pg_user_registry_synced_at_ms,
            pg_user_registry_watermark: v1.pg_user_registry_watermark,
            built_at_ms: v1.built_at_ms,
            revision: v1.revision,
            snapshot_sha256: v1.snapshot_sha256,
            erasure_generation: v1.erasure_generation,
            coverage_start_ms: None,
        }
    }
}

impl EntityDirectorySnapshotV2 {
    fn validate_indices(&self) -> Result<()> {
        let pool_len = self.strings.len();
        let check_idx = |idx: u32, ctx: &str| -> Result<()> {
            if idx != NONE_STR && (idx as usize) >= pool_len {
                bail!("corrupt OCSFEDS1 v1/v2 snapshot: {ctx} string index {idx} >= pool len {pool_len}");
            }
            Ok(())
        };
        for inner in self.sid_to_user.values() {
            for rec in inner.values() {
                check_idx(rec.username, "sid.username")?;
                check_idx(rec.upn, "sid.upn")?;
                check_idx(rec.email, "sid.email")?;
                check_idx(rec.display_name, "sid.display_name")?;
                check_idx(rec.department, "sid.department")?;
                check_idx(rec.title, "sid.title")?;
            }
        }
        for prof in &self.directory_profiles {
            check_idx(prof.tenant, "profile.tenant")?;
            check_idx(prof.external_id, "profile.external_id")?;
            check_idx(prof.username, "profile.username")?;
            check_idx(prof.upn, "profile.upn")?;
            check_idx(prof.email, "profile.email")?;
            check_idx(prof.display_name, "profile.display_name")?;
            check_idx(prof.department, "profile.department")?;
            check_idx(prof.title, "profile.title")?;
        }
        let prof_len = self.directory_profiles.len();
        for inner in self.user_alias_to_profile.values() {
            for &idx in inner.values() {
                if (idx as usize) >= prof_len {
                    bail!(
                        "corrupt OCSFEDS1 v1/v2 snapshot: user_alias_to_profile index {idx} >= profiles len {prof_len}"
                    );
                }
            }
        }
        for inner in self.sensor_to_host.values() {
            for rec in inner.values() {
                check_idx(rec.hostname, "sensor.hostname")?;
                check_idx(rec.fqdn, "sensor.fqdn")?;
                check_idx(rec.os_name, "sensor.os_name")?;
            }
        }
        for inner in self.ip_timelines.values() {
            for bucket in inner.values() {
                let mut prev_from = i64::MIN;
                for iv in &bucket.intervals {
                    if iv.valid_from_ms < prev_from {
                        bail!("corrupt OCSFEDS1 v1/v2 snapshot: unsorted IP timeline interval");
                    }
                    prev_from = iv.valid_from_ms;
                    check_idx(iv.hostname, "ip.hostname")?;
                    check_idx(iv.user, "ip.user")?;
                }
            }
        }
        for inner in self.host_to_latest.values() {
            for list in inner.values() {
                for rec in list {
                    check_idx(rec.hostname, "host_latest.hostname")?;
                    check_idx(rec.user, "host_latest.user")?;
                }
            }
        }
        for inner in self.user_to_latest.values() {
            for list in inner.values() {
                for rec in list {
                    check_idx(rec.hostname, "user_latest.hostname")?;
                    check_idx(rec.user, "user_latest.user")?;
                }
            }
        }
        for inner in self.host_fqdns.values() {
            for &idx in inner.values() {
                check_idx(idx, "host_fqdns")?;
            }
        }
        Ok(())
    }
}

impl From<EntityDirectorySnapshotV2> for EntityDirectorySnapshot {
    fn from(v2: EntityDirectorySnapshotV2) -> Self {
        let mut arena = StringArenaBuilder::new();
        let remap_str = |arena: &mut StringArenaBuilder, idx: u32| -> u32 {
            if idx == NONE_STR {
                NONE_STR
            } else {
                v2.strings
                    .get(idx as usize)
                    .map(|s| arena.intern(s.as_ref()))
                    .unwrap_or(NONE_STR)
            }
        };
        let extra_flags_for = |source_type_id: u16, priority: u8| -> u8 {
            let mut f = if priority == ENTITY_DIR_PRIORITY_STATIC_ASSET {
                FLAG_STATIC_ASSET
            } else {
                0
            };
            if v2
                .source_type_names
                .get(&source_type_id)
                .is_some_and(|n| is_fdr_aidmaster_source_name(n))
            {
                f |= FLAG_FDR_AIDMASTER;
            }
            f
        };

        let directory_profiles: Vec<DirectoryProfileRecord> = v2
            .directory_profiles
            .iter()
            .map(|p| DirectoryProfileRecord {
                tenant: remap_str(&mut arena, p.tenant),
                external_id: remap_str(&mut arena, p.external_id),
                username: remap_str(&mut arena, p.username),
                upn: remap_str(&mut arena, p.upn),
                email: remap_str(&mut arena, p.email),
                display_name: remap_str(&mut arena, p.display_name),
                department: remap_str(&mut arena, p.department),
                title: remap_str(&mut arena, p.title),
            })
            .collect();

        let mut tenant_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for t in v2
            .sid_to_user
            .keys()
            .chain(v2.user_alias_to_profile.keys())
            .chain(v2.sensor_to_host.keys())
            .chain(v2.ip_timelines.keys())
            .chain(v2.host_to_latest.keys())
            .chain(v2.user_to_latest.keys())
            .chain(v2.host_fqdns.keys())
        {
            tenant_set.insert(t.clone());
        }

        let mut tenants: Vec<TenantDirectorySlice> = Vec::with_capacity(tenant_set.len());
        for tenant_name in tenant_set {
            let tenant_idx = arena.intern(&tenant_name);
            let mut slice = TenantDirectorySlice {
                tenant: tenant_idx,
                ..Default::default()
            };

            if let Some(m) = v2.sid_to_user.get(&tenant_name) {
                let mut pairs: Vec<(&String, &SidBindingRecord)> = m.iter().collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.sid_entries = pairs
                    .into_iter()
                    .map(|(sid, rec)| SidEntry {
                        key: arena.intern(sid),
                        record: SidBindingRecord {
                            username: remap_str(&mut arena, rec.username),
                            upn: remap_str(&mut arena, rec.upn),
                            email: remap_str(&mut arena, rec.email),
                            display_name: remap_str(&mut arena, rec.display_name),
                            department: remap_str(&mut arena, rec.department),
                            title: remap_str(&mut arena, rec.title),
                            source_type_id: rec.source_type_id,
                            from_directory: rec.from_directory,
                            observed_at_ms: rec.observed_at_ms,
                        },
                    })
                    .collect();
            }

            if let Some(m) = v2.user_alias_to_profile.get(&tenant_name) {
                let mut pairs: Vec<(&String, u32)> = m.iter().map(|(k, &v)| (k, v)).collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.user_aliases = pairs
                    .into_iter()
                    .map(|(k, prof_idx)| UserAliasEntry {
                        key: arena.intern(k),
                        profile_idx: prof_idx,
                    })
                    .collect();
            }

            if let Some(m) = v2.sensor_to_host.get(&tenant_name) {
                let mut pairs: Vec<(&String, &SensorBindingRecord)> = m.iter().collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.sensor_entries = pairs
                    .into_iter()
                    .map(|(k, rec)| SensorEntry {
                        key: arena.intern(k),
                        record: SensorBindingRecord {
                            hostname: remap_str(&mut arena, rec.hostname),
                            fqdn: remap_str(&mut arena, rec.fqdn),
                            os_name: remap_str(&mut arena, rec.os_name),
                            source_type_id: rec.source_type_id,
                            observed_at_ms: rec.observed_at_ms,
                        },
                    })
                    .collect();
            }

            if let Some(m) = v2.ip_timelines.get(&tenant_name) {
                let mut v4_list: Vec<(u32, &IpTimelineBucket)> = Vec::new();
                let mut v6_list: Vec<(u128, &IpTimelineBucket)> = Vec::new();
                for (&ip, bucket) in m {
                    match ip {
                        IpAddr::V4(v4) => v4_list.push((u32::from(v4), bucket)),
                        IpAddr::V6(v6) => v6_list.push((u128::from(v6), bucket)),
                    }
                }
                v4_list.sort_unstable_by_key(|(ip, _)| *ip);
                v6_list.sort_unstable_by_key(|(ip, _)| *ip);
                slice.ip_v4_buckets.reserve(v4_list.len());
                slice.ip_v6_buckets.reserve(v6_list.len());

                for (ip_u32, bucket) in v4_list {
                    let start = slice.ip_intervals.len() as u32;
                    let take_len = bucket.intervals.len().min(u16::MAX as usize);
                    for iv in bucket.intervals.iter().take(take_len) {
                        slice.ip_intervals.push(IpLeaseInterval {
                            valid_from_ms: iv.valid_from_ms,
                            valid_to_ms: iv.valid_to_ms,
                            hostname: remap_str(&mut arena, iv.hostname),
                            user: remap_str(&mut arena, iv.user),
                            source_type_id: iv.source_type_id,
                            priority: iv.priority,
                            flags: iv.flags | extra_flags_for(iv.source_type_id, iv.priority),
                        });
                    }
                    let flags = if bucket.truncated || bucket.intervals.len() > take_len {
                        BUCKET_FLAG_TRUNCATED
                    } else {
                        0
                    };
                    slice.ip_v4_buckets.push(IpV4Bucket {
                        ip: ip_u32,
                        start,
                        len: take_len as u16,
                        flags,
                        oldest_retained_ms: bucket.oldest_retained_ms,
                    });
                }

                for (ip_u128, bucket) in v6_list {
                    let start = slice.ip_intervals.len() as u32;
                    let take_len = bucket.intervals.len().min(u16::MAX as usize);
                    for iv in bucket.intervals.iter().take(take_len) {
                        slice.ip_intervals.push(IpLeaseInterval {
                            valid_from_ms: iv.valid_from_ms,
                            valid_to_ms: iv.valid_to_ms,
                            hostname: remap_str(&mut arena, iv.hostname),
                            user: remap_str(&mut arena, iv.user),
                            source_type_id: iv.source_type_id,
                            priority: iv.priority,
                            flags: iv.flags | extra_flags_for(iv.source_type_id, iv.priority),
                        });
                    }
                    let flags = if bucket.truncated || bucket.intervals.len() > take_len {
                        BUCKET_FLAG_TRUNCATED
                    } else {
                        0
                    };
                    slice.ip_v6_buckets.push(IpV6Bucket {
                        ip: ip_u128,
                        start,
                        len: take_len as u16,
                        flags,
                        oldest_retained_ms: bucket.oldest_retained_ms,
                    });
                }
            }

            if let Some(m) = v2.host_to_latest.get(&tenant_name) {
                let mut pairs: Vec<(&String, &Vec<LatestLeaseRecordV2>)> = m.iter().collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.host_latest_index.reserve(pairs.len());
                for (host_key, recs) in pairs {
                    let start = slice.latest_leases.len() as u32;
                    let take_len = recs.len().min(u16::MAX as usize);
                    for rec in recs.iter().take(take_len) {
                        slice.latest_leases.push(LatestLeaseRecord {
                            ip: rec.ip,
                            hostname: remap_str(&mut arena, rec.hostname),
                            user: remap_str(&mut arena, rec.user),
                            source_type_id: rec.source_type_id,
                            priority: rec.priority,
                            flags: extra_flags_for(rec.source_type_id, rec.priority),
                            valid_from_ms: rec.valid_from_ms,
                            valid_to_ms: rec.valid_to_ms,
                        });
                    }
                    slice.host_latest_index.push(LatestRangeEntry {
                        key: arena.intern(host_key),
                        start,
                        len: take_len as u16,
                        _reserved: 0,
                    });
                }
            }

            if let Some(m) = v2.user_to_latest.get(&tenant_name) {
                let mut pairs: Vec<(&String, &Vec<LatestLeaseRecordV2>)> = m.iter().collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.user_latest_index.reserve(pairs.len());
                for (user_key, recs) in pairs {
                    let start = slice.latest_leases.len() as u32;
                    let take_len = recs.len().min(u16::MAX as usize);
                    for rec in recs.iter().take(take_len) {
                        slice.latest_leases.push(LatestLeaseRecord {
                            ip: rec.ip,
                            hostname: remap_str(&mut arena, rec.hostname),
                            user: remap_str(&mut arena, rec.user),
                            source_type_id: rec.source_type_id,
                            priority: rec.priority,
                            flags: extra_flags_for(rec.source_type_id, rec.priority),
                            valid_from_ms: rec.valid_from_ms,
                            valid_to_ms: rec.valid_to_ms,
                        });
                    }
                    slice.user_latest_index.push(LatestRangeEntry {
                        key: arena.intern(user_key),
                        start,
                        len: take_len as u16,
                        _reserved: 0,
                    });
                }
            }

            if let Some(m) = v2.host_fqdns.get(&tenant_name) {
                let mut pairs: Vec<(&String, u32)> = m.iter().map(|(k, &v)| (k, v)).collect();
                pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
                slice.host_fqdn_index = pairs
                    .into_iter()
                    .map(|(k, fqdn_idx)| HostFqdnEntry {
                        key: arena.intern(k),
                        fqdn: remap_str(&mut arena, fqdn_idx),
                    })
                    .collect();
            }

            tenants.push(slice);
        }

        let (string_bytes, string_offsets) = arena.finish();
        Self {
            string_bytes,
            string_offsets,
            directory_profiles,
            tenants,
            source_type_names: v2.source_type_names,
            pg_user_registry_synced_at_ms: v2.pg_user_registry_synced_at_ms,
            pg_user_registry_watermark: v2.pg_user_registry_watermark,
            built_at_ms: v2.built_at_ms,
            revision: v2.revision,
            snapshot_sha256: v2.snapshot_sha256,
            erasure_generation: v2.erasure_generation,
            coverage_start_ms: v2.coverage_start_ms,
        }
    }
}

impl From<EntityDirectorySnapshotV1> for EntityDirectorySnapshot {
    fn from(v1: EntityDirectorySnapshotV1) -> Self {
        EntityDirectorySnapshotV2::from(v1).into()
    }
}

impl EntityDirectorySnapshot {
    /// Losslessly convert this compact in-memory v3 snapshot into wire-v2 [`EntityDirectorySnapshotV2`]
    /// for N-1 rollback-compatible serialization (readable by v2.6.1+ nodes). String indices `0..N`
    /// map 1:1 from `string_bytes`/`string_offsets` into `v2.strings`.
    fn to_v2(&self) -> EntityDirectorySnapshotV2 {
        let num_strings = self.string_offsets.len().saturating_sub(1);
        let mut strings: Vec<Box<str>> = Vec::with_capacity(num_strings);
        for i in 0..num_strings {
            strings.push(self.get_str(i as u32).unwrap_or("").into());
        }

        let mut sid_to_user: HashMap<String, HashMap<String, SidBindingRecord>> = HashMap::new();
        let mut user_alias_to_profile: HashMap<String, HashMap<String, u32>> = HashMap::new();
        let mut sensor_to_host: HashMap<String, HashMap<String, SensorBindingRecord>> =
            HashMap::new();
        let mut ip_timelines: HashMap<String, HashMap<IpAddr, IpTimelineBucket>> = HashMap::new();
        let mut host_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>> =
            HashMap::new();
        let mut user_to_latest: HashMap<String, HashMap<String, Vec<LatestLeaseRecordV2>>> =
            HashMap::new();
        let mut host_fqdns: HashMap<String, HashMap<String, u32>> = HashMap::new();

        for slice in &self.tenants {
            let Some(tenant_name) = self.get_string(slice.tenant) else {
                continue;
            };

            if !slice.sid_entries.is_empty() {
                let mut m = HashMap::with_capacity(slice.sid_entries.len());
                for e in &slice.sid_entries {
                    if let Some(k) = self.get_string(e.key) {
                        m.insert(k, e.record);
                    }
                }
                if !m.is_empty() {
                    sid_to_user.insert(tenant_name.clone(), m);
                }
            }

            if !slice.user_aliases.is_empty() {
                let mut m = HashMap::with_capacity(slice.user_aliases.len());
                for e in &slice.user_aliases {
                    if let Some(k) = self.get_string(e.key) {
                        m.insert(k, e.profile_idx);
                    }
                }
                if !m.is_empty() {
                    user_alias_to_profile.insert(tenant_name.clone(), m);
                }
            }

            if !slice.sensor_entries.is_empty() {
                let mut m = HashMap::with_capacity(slice.sensor_entries.len());
                for e in &slice.sensor_entries {
                    if let Some(k) = self.get_string(e.key) {
                        m.insert(k, e.record);
                    }
                }
                if !m.is_empty() {
                    sensor_to_host.insert(tenant_name.clone(), m);
                }
            }

            let ip_count = slice.ip_v4_buckets.len() + slice.ip_v6_buckets.len();
            if ip_count > 0 {
                let mut m = HashMap::with_capacity(ip_count);
                for b4 in &slice.ip_v4_buckets {
                    let start = b4.start as usize;
                    let end = start.saturating_add(b4.len as usize);
                    if let Some(ivs) = slice.ip_intervals.get(start..end) {
                        m.insert(
                            IpAddr::V4(Ipv4Addr::from(b4.ip)),
                            IpTimelineBucket {
                                intervals: ivs.to_vec(),
                                oldest_retained_ms: b4.oldest_retained_ms,
                                truncated: b4.is_truncated(),
                            },
                        );
                    }
                }
                for b6 in &slice.ip_v6_buckets {
                    let start = b6.start as usize;
                    let end = start.saturating_add(b6.len as usize);
                    if let Some(ivs) = slice.ip_intervals.get(start..end) {
                        m.insert(
                            IpAddr::V6(Ipv6Addr::from(b6.ip)),
                            IpTimelineBucket {
                                intervals: ivs.to_vec(),
                                oldest_retained_ms: b6.oldest_retained_ms,
                                truncated: b6.is_truncated(),
                            },
                        );
                    }
                }
                if !m.is_empty() {
                    ip_timelines.insert(tenant_name.clone(), m);
                }
            }

            if !slice.host_latest_index.is_empty() {
                let mut m = HashMap::with_capacity(slice.host_latest_index.len());
                for entry in &slice.host_latest_index {
                    let Some(k) = self.get_string(entry.key) else {
                        continue;
                    };
                    let start = entry.start as usize;
                    let end = start.saturating_add(entry.len as usize);
                    if let Some(recs) = slice.latest_leases.get(start..end) {
                        let list: Vec<LatestLeaseRecordV2> = recs
                            .iter()
                            .map(|r| LatestLeaseRecordV2 {
                                ip: r.ip,
                                hostname: r.hostname,
                                user: r.user,
                                source_type_id: r.source_type_id,
                                priority: r.priority,
                                valid_from_ms: r.valid_from_ms,
                                valid_to_ms: r.valid_to_ms,
                            })
                            .collect();
                        m.insert(k, list);
                    }
                }
                if !m.is_empty() {
                    host_to_latest.insert(tenant_name.clone(), m);
                }
            }

            if !slice.user_latest_index.is_empty() {
                let mut m = HashMap::with_capacity(slice.user_latest_index.len());
                for entry in &slice.user_latest_index {
                    let Some(k) = self.get_string(entry.key) else {
                        continue;
                    };
                    let start = entry.start as usize;
                    let end = start.saturating_add(entry.len as usize);
                    if let Some(recs) = slice.latest_leases.get(start..end) {
                        let list: Vec<LatestLeaseRecordV2> = recs
                            .iter()
                            .map(|r| LatestLeaseRecordV2 {
                                ip: r.ip,
                                hostname: r.hostname,
                                user: r.user,
                                source_type_id: r.source_type_id,
                                priority: r.priority,
                                valid_from_ms: r.valid_from_ms,
                                valid_to_ms: r.valid_to_ms,
                            })
                            .collect();
                        m.insert(k, list);
                    }
                }
                if !m.is_empty() {
                    user_to_latest.insert(tenant_name.clone(), m);
                }
            }

            if !slice.host_fqdn_index.is_empty() {
                let mut m = HashMap::with_capacity(slice.host_fqdn_index.len());
                for entry in &slice.host_fqdn_index {
                    if let Some(k) = self.get_string(entry.key) {
                        m.insert(k, entry.fqdn);
                    }
                }
                if !m.is_empty() {
                    host_fqdns.insert(tenant_name.clone(), m);
                }
            }
        }

        EntityDirectorySnapshotV2 {
            strings,
            sid_to_user,
            directory_profiles: self.directory_profiles.clone(),
            user_alias_to_profile,
            sensor_to_host,
            ip_timelines,
            host_to_latest,
            user_to_latest,
            host_fqdns,
            source_type_names: self.source_type_names.clone(),
            pg_user_registry_synced_at_ms: self.pg_user_registry_synced_at_ms,
            pg_user_registry_watermark: self.pg_user_registry_watermark,
            built_at_ms: self.built_at_ms,
            revision: self.revision.clone(),
            snapshot_sha256: self.snapshot_sha256.clone(),
            erasure_generation: self.erasure_generation,
            coverage_start_ms: self.coverage_start_ms,
        }
    }
}

/// Immutable, compact, flat-arena Entity Directory snapshot (`OCSFEDS1` v3) shared lock-free
/// across ingest (`ArcSwap`) and query (Gear-1 / Gear-2 DuckDB `ASOF JOIN` / AgentLane).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntityDirectorySnapshot {
    /// Flat UTF-8 arena backing all interned strings (zero per-string `Box<str>` heap allocs).
    string_bytes: Vec<u8>,
    /// Byte offsets into `string_bytes` (`len == num_strings + 1`, or empty when `0` strings).
    string_offsets: Vec<u32>,
    directory_profiles: Vec<DirectoryProfileRecord>,
    /// Per-tenant compact partitions sorted by tenant name.
    tenants: Vec<TenantDirectorySlice>,
    source_type_names: BTreeMap<u16, String>,
    pg_user_registry_synced_at_ms: Option<i64>,
    pg_user_registry_watermark: (i64, i64),
    built_at_ms: i64,
    revision: String,
    snapshot_sha256: String,
    erasure_generation: u64,
    /// Earliest non-static IP lease `valid_from_ms` folded into this directory (preserved
    /// monotonically across snapshots) so pre-upgrade lookups fall back cleanly on a miss.
    #[serde(default)]
    pub coverage_start_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct BucketView<'a> {
    intervals: &'a [IpLeaseInterval],
    oldest_retained_ms: i64,
    truncated: bool,
}

#[inline]
fn interval_gap_ms(iv: IpLeaseInterval, event_time_ms: i64) -> i64 {
    if iv.is_static() {
        return 0;
    }
    if event_time_ms < iv.valid_from_ms {
        iv.valid_from_ms.saturating_sub(event_time_ms)
    } else if event_time_ms > iv.valid_to_ms {
        event_time_ms.saturating_sub(iv.valid_to_ms)
    } else {
        0
    }
}

impl EntityDirectorySnapshot {
    #[inline]
    fn num_strings(&self) -> usize {
        self.string_offsets.len().saturating_sub(1)
    }

    #[inline]
    fn get_str(&self, idx: u32) -> Option<&str> {
        if idx == NONE_STR {
            return None;
        }
        let i = idx as usize;
        let start = *self.string_offsets.get(i)? as usize;
        let end = *self.string_offsets.get(i + 1)? as usize;
        let slice = self.string_bytes.get(start..end)?;
        std::str::from_utf8(slice).ok()
    }

    #[inline]
    fn get_string(&self, idx: u32) -> Option<String> {
        self.get_str(idx).map(|s| s.to_string())
    }

    #[inline]
    fn tenant_slice(&self, eff_tenant: &str) -> Option<&TenantDirectorySlice> {
        if let Ok(pos) = self
            .tenants
            .binary_search_by(|t| self.get_str(t.tenant).unwrap_or("").cmp(eff_tenant))
        {
            return self.tenants.get(pos);
        }
        // Fallback for pre-upgrade snapshots carrying mixed-case tenant keys (e.g. `"Acme"`).
        self.tenants
            .iter()
            .find(|t| self.get_str(t.tenant).is_some_and(|s| s.eq_ignore_ascii_case(eff_tenant)))
    }

    #[inline]
    fn bucket_view<'a>(
        slice: &'a TenantDirectorySlice,
        canon_ip: IpAddr,
    ) -> Option<BucketView<'a>> {
        match canon_ip {
            IpAddr::V4(v4) => {
                let key = u32::from(v4);
                let pos = slice.ip_v4_buckets.binary_search_by_key(&key, |b| b.ip).ok()?;
                let b = slice.ip_v4_buckets[pos];
                let start = b.start as usize;
                let end = start.saturating_add(b.len as usize);
                Some(BucketView {
                    intervals: slice.ip_intervals.get(start..end)?,
                    oldest_retained_ms: b.oldest_retained_ms,
                    truncated: b.is_truncated(),
                })
            }
            IpAddr::V6(v6) => {
                let key = u128::from(v6);
                let pos = slice.ip_v6_buckets.binary_search_by_key(&key, |b| b.ip).ok()?;
                let b = slice.ip_v6_buckets[pos];
                let start = b.start as usize;
                let end = start.saturating_add(b.len as usize);
                Some(BucketView {
                    intervals: slice.ip_intervals.get(start..end)?,
                    oldest_retained_ms: b.oldest_retained_ms,
                    truncated: b.is_truncated(),
                })
            }
        }
    }

    fn resolve_fqdn(&self, tenant: &TenantDirectorySlice, hostname: Option<&str>) -> Option<String> {
        let host = hostname?;
        if host.contains('.') {
            return Some(host.to_string());
        }
        let lower = host.to_ascii_lowercase();
        let pos = tenant
            .host_fqdn_index
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(lower.as_str()))
            .ok()?;
        self.get_string(tenant.host_fqdn_index[pos].fqdn)
    }

    fn resolve_source_name(&self, source_type_id: u16, priority: u8) -> Option<String> {
        if let Some(name) = self.source_type_names.get(&source_type_id) {
            if !name.trim().is_empty() {
                return Some(name.clone());
            }
        }
        if priority == ENTITY_DIR_PRIORITY_STATIC_ASSET && source_type_id == 0 {
            return Some("static_asset".to_string());
        }
        None
    }

    fn classify_identity_source(
        &self,
        source_type_id: u16,
        priority: u8,
        flags: u8,
    ) -> &'static str {
        if priority == ENTITY_DIR_PRIORITY_STATIC_ASSET || (flags & FLAG_STATIC_ASSET) != 0 {
            return "static_asset";
        }
        if priority >= ENTITY_DIR_PRIORITY_DHCP {
            return "dhcp";
        }
        if (flags & FLAG_FDR_AIDMASTER) != 0
            || self
                .source_type_names
                .get(&source_type_id)
                .is_some_and(|n| is_fdr_aidmaster_source_name(n))
        {
            return "fdr_aidmaster";
        }
        match priority {
            ENTITY_DIR_PRIORITY_EDR_DEVICE => "edr_observed",
            ENTITY_DIR_PRIORITY_AUTH => "auth_observed",
            _ => "network_observed",
        }
    }

    fn non_dhcp_single_host_confidence(identity_source: &str, gap_ms: i64) -> &'static str {
        const FIVE_MIN_MS: i64 = 5 * 60 * 1_000;
        if gap_ms <= FIVE_MIN_MS {
            if matches!(identity_source, "fdr_aidmaster" | "edr_observed") {
                "high"
            } else {
                "medium"
            }
        } else if gap_ms <= ENTITY_DIR_REASSIGNMENT_WINDOW_MS {
            "medium"
        } else {
            "low"
        }
    }

    fn latest_lease_confidence(identity_source: &str) -> &'static str {
        match identity_source {
            "dhcp" => "high",
            "fdr_aidmaster" | "edr_observed" | "auth_observed" => "medium",
            _ => "low",
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize_lease(
        &self,
        tenant: &TenantDirectorySlice,
        ip: IpAddr,
        hostname_idx: u32,
        user_idx: u32,
        source_type_id: u16,
        priority: u8,
        flags: u8,
        valid_from_ms: i64,
        valid_to_ms: i64,
        identity_confidence: &'static str,
        reassignment_suspected: bool,
        identity_gap_secs: Option<i64>,
        identity_candidates: Vec<IdentityCandidate>,
    ) -> ResolvedIpLease {
        let hostname = self.get_string(hostname_idx);
        let user = self.get_string(user_idx);
        let fqdn = self.resolve_fqdn(tenant, hostname.as_deref());
        let source = self.resolve_source_name(source_type_id, priority);
        let identity_source = self
            .classify_identity_source(source_type_id, priority, flags)
            .to_string();
        ResolvedIpLease {
            ip: ip.to_string(),
            hostname,
            user,
            fqdn,
            source,
            source_type_id,
            priority,
            valid_from_ms,
            valid_to_ms,
            identity_source,
            identity_confidence: identity_confidence.to_string(),
            reassignment_suspected,
            identity_gap_secs,
            identity_candidates,
        }
    }

    /// Collect clustered, deduplicated [`IdentityCandidate`]s around `event_time_ms` within
    /// `[-20m, +20m]` (optionally including `extra_iv` even if its carry-forward interval ended
    /// before `event_time_ms - 20m`).
    fn collect_reassignment_clusters(
        &self,
        intervals: &[IpLeaseInterval],
        event_time_ms: i64,
        rbac: Option<&RbacScope>,
        extra_iv: Option<IpLeaseInterval>,
    ) -> (Vec<IdentityCandidate>, usize, bool, i64) {
        struct HostCluster {
            rep_lc: String,
            best_iv: IpLeaseInterval,
            best_gap_ms: i64,
            any_after_t: bool,
            any_covers_t: bool,
        }

        let lo_bound = event_time_ms.saturating_sub(ENTITY_DIR_REASSIGNMENT_WINDOW_MS);
        let hi_bound = event_time_ms.saturating_add(ENTITY_DIR_REASSIGNMENT_WINDOW_MS);
        let mut clusters: Vec<HostCluster> = Vec::new();

        let mut consider = |iv: IpLeaseInterval| {
            if !rbac_allows_source(rbac, iv.source_type_id) {
                return;
            }
            let Some(host_raw) = self.get_str(iv.hostname) else {
                return;
            };
            let h_lc = host_raw.trim().to_ascii_lowercase();
            if h_lc.is_empty() {
                return;
            }
            let gap_ms = interval_gap_ms(iv, event_time_ms);
            let covers = iv.is_static()
                || (iv.valid_from_ms <= event_time_ms && event_time_ms <= iv.valid_to_ms);
            let after_t = !iv.is_static() && iv.valid_from_ms > event_time_ms;

            if let Some(pos) = clusters
                .iter()
                .position(|c| same_machine_host_lc(&c.rep_lc, &h_lc))
            {
                let c = &mut clusters[pos];
                if !c.rep_lc.contains('.') && h_lc.contains('.') {
                    c.rep_lc = h_lc;
                }
                c.any_after_t |= after_t;
                c.any_covers_t |= covers;
                let better = (gap_ms < c.best_gap_ms)
                    || (gap_ms == c.best_gap_ms
                        && (iv.priority, iv.valid_to_ms) > (c.best_iv.priority, c.best_iv.valid_to_ms));
                if better {
                    c.best_iv = iv;
                    c.best_gap_ms = gap_ms;
                }
            } else {
                clusters.push(HostCluster {
                    rep_lc: h_lc,
                    best_iv: iv,
                    best_gap_ms: gap_ms,
                    any_after_t: after_t,
                    any_covers_t: covers,
                });
            }
        };

        if let Some(extra) = extra_iv {
            consider(extra);
        }
        for &iv in intervals {
            if iv.is_static() {
                continue;
            }
            if iv.valid_from_ms > hi_bound || iv.valid_to_ms < lo_bound {
                continue;
            }
            consider(iv);
        }

        let distinct_hosts = clusters.len();
        let best_host_lc = extra_iv
            .and_then(|iv| self.get_str(iv.hostname))
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        let mut other_after_t = false;
        let mut min_other_gap_ms = i64::MAX;
        if let Some(ref best_lc) = best_host_lc {
            for c in &clusters {
                if !same_machine_host_lc(&c.rep_lc, best_lc) {
                    other_after_t |= c.any_after_t || c.any_covers_t;
                    min_other_gap_ms = min_other_gap_ms.min(c.best_gap_ms);
                }
            }
        }

        let mut candidates: Vec<IdentityCandidate> = clusters
            .into_iter()
            .map(|c| {
                let iv = c.best_iv;
                let identity_source = self
                    .classify_identity_source(iv.source_type_id, iv.priority, iv.flags)
                    .to_string();
                IdentityCandidate {
                    hostname: self.get_string(iv.hostname),
                    user: self.get_string(iv.user),
                    source: self.resolve_source_name(iv.source_type_id, iv.priority),
                    identity_source,
                    priority: iv.priority,
                    valid_from_ms: iv.valid_from_ms,
                    valid_to_ms: iv.valid_to_ms,
                    gap_secs: c.best_gap_ms / 1_000,
                }
            })
            .collect();

        candidates.sort_by(|a, b| {
            a.gap_secs
                .cmp(&b.gap_secs)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.hostname.cmp(&b.hostname))
                .then_with(|| a.valid_from_ms.cmp(&b.valid_from_ms))
        });

        (candidates, distinct_hosts, other_after_t, min_other_gap_ms)
    }

    /// True if this snapshot holds zero SID, sensor, IP, and directory-profile entries.
    pub fn is_empty(&self) -> bool {
        self.total_entries() == 0
    }

    /// Total number of tracked entities across SIDs, sensors, IPs, and user directory profiles.
    pub fn total_entries(&self) -> usize {
        let mut sids = 0usize;
        let mut sensors = 0usize;
        let mut ips = 0usize;
        for t in &self.tenants {
            sids = sids.saturating_add(t.sid_entries.len());
            sensors = sensors.saturating_add(t.sensor_entries.len());
            ips = ips
                .saturating_add(t.ip_v4_buckets.len())
                .saturating_add(t.ip_v6_buckets.len());
        }
        sids.saturating_add(sensors)
            .saturating_add(ips)
            .saturating_add(self.directory_profiles.len())
    }

    pub fn built_at_ms(&self) -> i64 {
        self.built_at_ms
    }

    pub fn erasure_generation(&self) -> u64 {
        self.erasure_generation
    }

    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn pg_user_registry_synced_at_ms(&self) -> Option<i64> {
        self.pg_user_registry_synced_at_ms
    }

    pub fn pg_user_registry_watermark(&self) -> (i64, i64) {
        self.pg_user_registry_watermark
    }

    pub fn coverage_start_ms(&self) -> Option<i64> {
        self.coverage_start_ms
    }

    /// Segment-header provenance entry for `feed_id = "entity_directory"`.
    pub fn provenance(&self) -> EnrichmentProvenanceEntry {
        EnrichmentProvenanceEntry {
            feed_id: "entity_directory".to_string(),
            snapshot_sha256: self.snapshot_sha256.clone(),
            revision: self.revision.clone(),
            enriched_at_ms: self.built_at_ms,
        }
    }

    /// Strictly tenant-isolated Windows SID lookup (trims whitespace & canonicalizes SID uppercase).
    /// Enriches telemetry-observed SID bindings with matching Postgres directory profile attributes
    /// (`upn`, `email`, `display_name`, `department`, `title`) when available.
    pub fn lookup_sid(&self, tenant_id: &str, sid: &str) -> Option<ResolvedSidUser> {
        let eff_tenant = norm_tenant(tenant_id);
        let canon_sid = sid.trim().to_ascii_uppercase();
        if canon_sid.is_empty() {
            return None;
        }
        let tenant = self.tenant_slice(&eff_tenant)?;
        let pos = tenant
            .sid_entries
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(canon_sid.as_str()))
            .ok()?;
        let rec = &tenant.sid_entries[pos].record;
        let username = self.get_string(rec.username)?;
        let mut upn = self.get_string(rec.upn);
        let mut email = self.get_string(rec.email);
        let mut display_name = self.get_string(rec.display_name);
        let mut department = self.get_string(rec.department);
        let mut title = self.get_string(rec.title);

        if upn.is_none()
            || email.is_none()
            || display_name.is_none()
            || department.is_none()
            || title.is_none()
        {
            if let Some(prof) = self.lookup_user_profile(&eff_tenant, &username) {
                if upn.is_none() {
                    upn = prof.upn;
                }
                if email.is_none() {
                    email = prof.email;
                }
                if display_name.is_none() {
                    display_name = prof.display_name;
                }
                if department.is_none() {
                    department = prof.department;
                }
                if title.is_none() {
                    title = prof.title;
                }
            }
        }

        Some(ResolvedSidUser {
            username,
            upn,
            email,
            display_name,
            department,
            title,
        })
    }

    /// Strictly tenant-isolated EDR sensor ID lookup (trims whitespace & lowercases sensor_id).
    pub fn lookup_sensor(&self, tenant_id: &str, sensor_id: &str) -> Option<ResolvedSensorHost> {
        let eff_tenant = norm_tenant(tenant_id);
        let canon_sensor = sensor_id.trim().to_ascii_lowercase();
        if canon_sensor.is_empty() {
            return None;
        }
        let tenant = self.tenant_slice(&eff_tenant)?;
        let pos = tenant
            .sensor_entries
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(canon_sensor.as_str()))
            .ok()?;
        let rec = &tenant.sensor_entries[pos].record;
        let hostname = self.get_string(rec.hostname)?;
        let fqdn = self
            .get_string(rec.fqdn)
            .or_else(|| hostname.contains('.').then(|| hostname.clone()));
        let os_name = self.get_string(rec.os_name);
        Some(ResolvedSensorHost {
            hostname,
            fqdn,
            os_name,
        })
    }

    /// Export RBAC-filtered sensor bindings for `tenant_id` (used by read-only AgentLane views).
    pub fn export_sensor_bindings(
        &self,
        tenant_id: &str,
        rbac: Option<&RbacScope>,
    ) -> Vec<ExportedSensorBinding> {
        let eff_tenant = norm_tenant(tenant_id);
        if let Some(scope) = rbac {
            if !scope.allows_tenant(&eff_tenant) {
                return Vec::new();
            }
        }
        let Some(tenant) = self.tenant_slice(&eff_tenant) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(tenant.sensor_entries.len());
        for entry in &tenant.sensor_entries {
            let rec = entry.record;
            if !rbac_allows_source(rbac, rec.source_type_id) {
                continue;
            }
            let Some(sensor_id) = self.get_string(entry.key) else {
                continue;
            };
            let Some(hostname) = self.get_string(rec.hostname) else {
                continue;
            };
            let fqdn = self
                .get_string(rec.fqdn)
                .or_else(|| hostname.contains('.').then(|| hostname.clone()));
            let os_name = self.get_string(rec.os_name);
            let source = self
                .resolve_source_name(rec.source_type_id, ENTITY_DIR_PRIORITY_EDR_DEVICE)
                .unwrap_or_default();
            out.push(ExportedSensorBinding {
                sensor_id,
                hostname,
                fqdn,
                os_name,
                source,
                observed_at_ms: rec.observed_at_ms,
            });
        }
        out
    }

    /// Strictly tenant-isolated directory profile lookup by `username`, `upn`, `email`, or
    /// `external_id` (case-insensitive).
    pub fn lookup_user_profile(&self, tenant_id: &str, key: &str) -> Option<ResolvedUserProfile> {
        let eff_tenant = norm_tenant(tenant_id);
        let canon_key = key.trim().to_ascii_lowercase();
        if canon_key.is_empty() {
            return None;
        }
        let tenant = self.tenant_slice(&eff_tenant)?;
        let pos = tenant
            .user_aliases
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(canon_key.as_str()))
            .ok()?;
        let prof_idx = tenant.user_aliases[pos].profile_idx;
        let prof = self.directory_profiles.get(prof_idx as usize)?;
        let username = self.get_string(prof.username)?;
        Some(ResolvedUserProfile {
            username,
            upn: self.get_string(prof.upn),
            email: self.get_string(prof.email),
            display_name: self.get_string(prof.display_name),
            department: self.get_string(prof.department),
            title: self.get_string(prof.title),
        })
    }

    /// Rank one candidate IP lease interval at `event_time_ms` (assuming `iv.valid_from_ms <= event_time_ms`):
    /// - Tier 2 (active covering: `event_time_ms <= iv.valid_to_ms`): `(2, priority DESC, valid_to_ms DESC)`
    /// - Tier 1 (expired carry-forward: `valid_to_ms < event_time_ms <= valid_to_ms + max_age`):
    ///   `(1, valid_to_ms DESC, priority DESC)` so fresher EDR evidence beats stale expired DHCP!
    /// - Tier 0 (static asset fallback): `(0, priority DESC, valid_to_ms DESC)`
    #[inline]
    fn ip_lease_rank_score(
        iv: IpLeaseInterval,
        event_time_ms: i64,
        max_age: i64,
    ) -> Option<(u8, i64, i64)> {
        if iv.is_static() {
            return Some((0, iv.priority as i64, iv.valid_to_ms));
        }
        if event_time_ms <= iv.valid_to_ms {
            return Some((2, iv.priority as i64, iv.valid_to_ms));
        }
        let age = event_time_ms.saturating_sub(iv.valid_to_ms);
        if age <= max_age {
            return Some((1, iv.valid_to_ms, iv.priority as i64));
        }
        None
    }

    /// True if `>= threshold` (`NANO_ENTITY_DIR_AMBIGUOUS_HOSTS`, default `2`) distinct
    /// RBAC-allowed hostnames simultaneously overlap at any instant inside `[t - 5m, t + 5m]`
    /// (NAT gateway / proxy / overlapping RFC1918), OR `> 4` distinct non-overlapping hostnames
    /// burst inside a single 5-minute window containing `event_time_ms`.
    fn is_nat_ambiguous_at(
        &self,
        intervals: &[IpLeaseInterval],
        event_time_ms: i64,
        rbac: Option<&RbacScope>,
    ) -> bool {
        self.is_nat_ambiguous_at_with_threshold(
            intervals,
            event_time_ms,
            rbac,
            configured_entity_dir_ambiguous_hosts(),
        )
    }

    fn is_nat_ambiguous_at_with_threshold(
        &self,
        intervals: &[IpLeaseInterval],
        event_time_ms: i64,
        rbac: Option<&RbacScope>,
        overlap_threshold: usize,
    ) -> bool {
        let threshold = overlap_threshold.max(2);
        if intervals.len() < threshold {
            return false;
        }
        let win = ENTITY_DIR_NAT_AMBIGUITY_WINDOW_MS;
        let lo_bound = event_time_ms.saturating_sub(win);
        let hi_bound = event_time_ms.saturating_add(win);

        let mut distinct_hosts: Vec<String> = Vec::new();
        let mut cands: Vec<(i64, i64, i64, i64, usize)> = Vec::new();
        for &iv in intervals {
            if iv.is_static() || iv.hostname == NONE_STR {
                continue;
            }
            if iv.valid_from_ms > hi_bound || iv.valid_to_ms < lo_bound {
                continue;
            }
            if !rbac_allows_source(rbac, iv.source_type_id) {
                continue;
            }
            let Some(h) = self.get_str(iv.hostname) else {
                continue;
            };
            let h_lc = h.trim().to_ascii_lowercase();
            if h_lc.is_empty() {
                continue;
            }
            let host_id = match distinct_hosts
                .iter()
                .position(|rep| same_machine_host_lc(rep, &h_lc))
            {
                Some(pos) => {
                    if !distinct_hosts[pos].contains('.') && h_lc.contains('.') {
                        distinct_hosts[pos] = h_lc;
                    }
                    pos
                }
                None => {
                    let pos = distinct_hosts.len();
                    distinct_hosts.push(h_lc);
                    pos
                }
            };
            let c_from = iv.valid_from_ms.max(lo_bound);
            let c_to = iv.valid_to_ms.min(hi_bound);
            let lo_w = iv.valid_from_ms.saturating_sub(win).max(lo_bound);
            let hi_w = iv.valid_to_ms.min(event_time_ms);
            cands.push((c_from, c_to, lo_w, hi_w, host_id));
        }

        if distinct_hosts.len() < threshold {
            return false;
        }

        let mut seen = vec![false; distinct_hosts.len()];
        for &(t, _, _, _, _) in &cands {
            seen.fill(false);
            let mut overlap_count = 0usize;
            for &(c_from, c_to, _, _, host_id) in &cands {
                if c_from <= t && t <= c_to && !seen[host_id] {
                    seen[host_id] = true;
                    overlap_count += 1;
                    if overlap_count >= threshold {
                        return true;
                    }
                }
            }
        }

        let burst_max = ENTITY_DIR_NAT_AMBIGUITY_MAX_HOSTS.max(threshold);
        if distinct_hosts.len() > burst_max {
            for &(_, _, w, _, _) in &cands {
                seen.fill(false);
                let mut count = 0usize;
                for &(_, _, lo_w, hi_w, host_id) in &cands {
                    if lo_w <= hi_w && lo_w <= w && w <= hi_w && !seen[host_id] {
                        seen[host_id] = true;
                        count += 1;
                        if count > burst_max {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    /// True if a winning non-static interval itself lies inside a shared-IP / NAT ambiguous cluster
    /// (preventing carry-forward events 30+ minutes after a multi-host snapshot from bypassing the
    /// `[event_time - 5m, event_time + 5m]` check).
    fn is_winner_nat_ambiguous(
        &self,
        intervals: &[IpLeaseInterval],
        winner: IpLeaseInterval,
        rbac: Option<&RbacScope>,
    ) -> bool {
        if winner.is_static() {
            return false;
        }
        self.is_nat_ambiguous_at(intervals, winner.valid_to_ms, rbac)
            || (winner.valid_from_ms != winner.valid_to_ms
                && self.is_nat_ambiguous_at(intervals, winner.valid_from_ms, rbac))
    }

    /// True if a bucket overflowed `max_intervals_per_ip` (`truncated == true`) AND holds more
    /// than `ENTITY_DIR_NAT_AMBIGUITY_MAX_HOSTS` distinct RBAC-allowed non-static hostnames
    /// intersecting `[center_ms - 24h, center_ms + 24h]` (shared NAT/proxy/egress IP churn
    /// signature without permanently poisoning rotating DHCP/VPN pool IPs; R2-23).
    fn is_truncated_many_host_bucket(
        &self,
        intervals: &[IpLeaseInterval],
        truncated: bool,
        center_ms: i64,
        rbac: Option<&RbacScope>,
    ) -> bool {
        if !truncated {
            return false;
        }
        let lo = center_ms.saturating_sub(ENTITY_DIR_TRUNCATED_CHURN_WINDOW_MS);
        let hi = center_ms.saturating_add(ENTITY_DIR_TRUNCATED_CHURN_WINDOW_MS);
        let limit = ENTITY_DIR_NAT_AMBIGUITY_MAX_HOSTS;
        let mut distinct_hosts: Vec<String> = Vec::new();
        for &iv in intervals {
            if iv.is_static() || iv.hostname == NONE_STR || !rbac_allows_source(rbac, iv.source_type_id)
            {
                continue;
            }
            if iv.valid_from_ms > hi || iv.valid_to_ms < lo {
                continue;
            }
            let Some(h) = self.get_str(iv.hostname) else {
                continue;
            };
            let h_lc = h.trim().to_ascii_lowercase();
            if h_lc.is_empty() {
                continue;
            }
            if !distinct_hosts
                .iter()
                .any(|rep| same_machine_host_lc(rep, &h_lc))
            {
                distinct_hosts.push(h_lc);
                if distinct_hosts.len() > limit {
                    return true;
                }
            }
        }
        false
    }

    /// Point-in-time RBAC-enforced IP -> (hostname, user) resolution with non-DHCP `[-20m, +20m]`
    /// IP reassignment confidence guard.
    pub fn lookup_ip_at(
        &self,
        tenant_id: &str,
        ip: &str,
        event_time_ms: i64,
        max_lease_age_ms: i64,
        rbac: Option<&RbacScope>,
    ) -> EntityIpLookupResult {
        let eff_tenant = norm_tenant(tenant_id);
        if let Some(scope) = rbac {
            if !scope.allows_tenant(&eff_tenant) {
                return EntityIpLookupResult::Miss {
                    fallback_required: false,
                };
            }
        }
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            return EntityIpLookupResult::Miss {
                fallback_required: false,
            };
        };
        let canon_ip = canonicalize_ip(parsed);
        let pre_coverage_miss = self
            .coverage_start_ms
            .is_none_or(|start| event_time_ms < start);
        let Some(tenant) = self.tenant_slice(&eff_tenant) else {
            return EntityIpLookupResult::Miss {
                fallback_required: pre_coverage_miss,
            };
        };
        let Some(bucket) = Self::bucket_view(tenant, canon_ip) else {
            return EntityIpLookupResult::Miss {
                fallback_required: pre_coverage_miss,
            };
        };

        // NAT-gateway / shared proxy ambiguity guard: refuse attribution when >= threshold
        // distinct hostnames simultaneously overlap (or >4 rapid-burst hosts) inside [T-5m, T+5m].
        if self.is_nat_ambiguous_at(bucket.intervals, event_time_ms, rbac) {
            let (candidates, _, _, _) =
                self.collect_reassignment_clusters(bucket.intervals, event_time_ms, rbac, None);
            return EntityIpLookupResult::Ambiguous {
                candidates,
                reassignment_suspected: true,
            };
        }

        let cut = bucket
            .intervals
            .partition_point(|iv| iv.valid_from_ms <= event_time_ms);

        let max_age = max_lease_age_ms.max(0);
        let mut saw_denied = false;
        let mut best: Option<((u8, i64, i64), IpLeaseInterval)> = None;

        for &iv in bucket.intervals[..cut].iter().rev() {
            let Some(score) = Self::ip_lease_rank_score(iv, event_time_ms, max_age) else {
                continue;
            };

            if !rbac_allows_source(rbac, iv.source_type_id) {
                saw_denied = true;
                continue;
            }

            match best {
                None => best = Some((score, iv)),
                Some((best_score, _)) if score > best_score => best = Some((score, iv)),
                _ => {}
            }
        }

        match best {
            Some((_, iv)) => {
                // R2-23: Active covering DHCP lease is authoritative (any simultaneous overlap
                // at `event_time_ms` was already checked by `is_nat_ambiguous_at` above), so
                // rotating DHCP/VPN pool IPs keep resolving even after crossing the 64-interval cap.
                let is_active_covering_dhcp = iv.priority >= ENTITY_DIR_PRIORITY_DHCP
                    && iv.valid_from_ms <= event_time_ms
                    && event_time_ms <= iv.valid_to_ms;
                // P2-13 / R2-23: For non-static, non-active-DHCP winners, evaluate distinct-host
                // density around the winning interval itself AND refuse attribution on truncated
                // buckets with >4 distinct hosts within a bounded ±24h window around event/winner.
                if !iv.is_static()
                    && !is_active_covering_dhcp
                    && (self.is_winner_nat_ambiguous(bucket.intervals, iv, rbac)
                        || self.is_truncated_many_host_bucket(
                            bucket.intervals,
                            bucket.truncated,
                            event_time_ms,
                            rbac,
                        )
                        || self.is_truncated_many_host_bucket(
                            bucket.intervals,
                            bucket.truncated,
                            iv.valid_to_ms,
                            rbac,
                        ))
                {
                    let (mut candidates, distinct, _, _) = self.collect_reassignment_clusters(
                        bucket.intervals,
                        event_time_ms,
                        rbac,
                        Some(iv),
                    );
                    if distinct < 2 {
                        let (win_cands, _, _, _) = self.collect_reassignment_clusters(
                            bucket.intervals,
                            iv.valid_to_ms,
                            rbac,
                            Some(iv),
                        );
                        candidates = win_cands;
                    }
                    return EntityIpLookupResult::Ambiguous {
                        candidates,
                        reassignment_suspected: true,
                    };
                }

                let identity_source =
                    self.classify_identity_source(iv.source_type_id, iv.priority, iv.flags);
                let gap_ms = interval_gap_ms(iv, event_time_ms);
                let identity_gap_secs = if iv.is_static() {
                    None
                } else {
                    Some(gap_ms / 1_000)
                };

                // P2-13: Active covering DHCP lease is authoritative; expired DHCP carry-forward
                // runs the same [-20m, +20m] competing-host cluster check as non-DHCP leases!
                let (identity_confidence, reassignment_suspected, identity_candidates) =
                    if iv.priority >= ENTITY_DIR_PRIORITY_DHCP && event_time_ms <= iv.valid_to_ms {
                        ("high", false, Vec::new())
                    } else {
                        let (candidates, distinct_hosts, other_after_t, min_other_gap_ms) = self
                            .collect_reassignment_clusters(
                                bucket.intervals,
                                event_time_ms,
                                rbac,
                                Some(iv),
                            );
                        if distinct_hosts >= 2 {
                            let best_covers = !iv.is_static()
                                && iv.valid_from_ms <= event_time_ms
                                && event_time_ms <= iv.valid_to_ms;
                            let bracketed = !best_covers && other_after_t;
                            let strictly_dominant = best_covers
                                || (!bracketed
                                    && !iv.is_static()
                                    && min_other_gap_ms > gap_ms.saturating_add(10 * 60 * 1_000));
                            let conf = if strictly_dominant {
                                "low"
                            } else {
                                "ambiguous"
                            };
                            (conf, true, candidates)
                        } else if iv.priority >= ENTITY_DIR_PRIORITY_DHCP {
                            let conf = if gap_ms <= 60 * 60 * 1_000 {
                                "medium"
                            } else {
                                "low"
                            };
                            (conf, false, Vec::new())
                        } else if iv.is_static() {
                            ("low", false, Vec::new())
                        } else {
                            let conf = Self::non_dhcp_single_host_confidence(identity_source, gap_ms);
                            (conf, false, Vec::new())
                        }
                    };

                EntityIpLookupResult::Hit(self.materialize_lease(
                    tenant,
                    canon_ip,
                    iv.hostname,
                    iv.user,
                    iv.source_type_id,
                    iv.priority,
                    iv.flags,
                    iv.valid_from_ms,
                    iv.valid_to_ms,
                    identity_confidence,
                    reassignment_suspected,
                    identity_gap_secs,
                    identity_candidates,
                ))
            }
            None => EntityIpLookupResult::Miss {
                fallback_required: saw_denied
                    || pre_coverage_miss
                    || (bucket.truncated && event_time_ms < bucket.oldest_retained_ms),
            },
        }
    }

    /// Latest RBAC-allowed IP lease observed for `hostname` (case-insensitive, tenant-isolated).
    pub fn lookup_host_latest(
        &self,
        tenant_id: &str,
        hostname: &str,
        rbac: Option<&RbacScope>,
    ) -> Option<ResolvedIpLease> {
        let eff_tenant = norm_tenant(tenant_id);
        if let Some(scope) = rbac {
            if !scope.allows_tenant(&eff_tenant) {
                return None;
            }
        }
        let canon = hostname.trim().to_ascii_lowercase();
        if canon.is_empty() {
            return None;
        }
        let tenant = self.tenant_slice(&eff_tenant)?;
        let pos = tenant
            .host_latest_index
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(canon.as_str()))
            .ok()?;
        let range = tenant.host_latest_index[pos];
        let start = range.start as usize;
        let end = start.saturating_add(range.len as usize);
        let candidates = tenant.latest_leases.get(start..end)?;
        let mut best: Option<LatestLeaseRecord> = None;
        for &rec in candidates {
            if !rbac_allows_source(rbac, rec.source_type_id) {
                continue;
            }
            let better = match best {
                None => true,
                Some(cur) => {
                    (rec.valid_to_ms, rec.priority, rec.valid_from_ms)
                        > (cur.valid_to_ms, cur.priority, cur.valid_from_ms)
                }
            };
            if better {
                best = Some(rec);
            }
        }
        let rec = best?;
        let identity_source =
            self.classify_identity_source(rec.source_type_id, rec.priority, rec.flags);
        let conf = Self::latest_lease_confidence(identity_source);
        Some(self.materialize_lease(
            tenant,
            rec.ip,
            rec.hostname,
            rec.user,
            rec.source_type_id,
            rec.priority,
            rec.flags,
            rec.valid_from_ms,
            rec.valid_to_ms,
            conf,
            false,
            None,
            Vec::new(),
        ))
    }

    /// Latest RBAC-allowed IP lease observed for `user` (case-insensitive, tenant-isolated).
    pub fn lookup_user_latest(
        &self,
        tenant_id: &str,
        user: &str,
        rbac: Option<&RbacScope>,
    ) -> Option<ResolvedIpLease> {
        let eff_tenant = norm_tenant(tenant_id);
        if let Some(scope) = rbac {
            if !scope.allows_tenant(&eff_tenant) {
                return None;
            }
        }
        let canon = user.trim().to_ascii_lowercase();
        if canon.is_empty() {
            return None;
        }
        let tenant = self.tenant_slice(&eff_tenant)?;
        let pos = tenant
            .user_latest_index
            .binary_search_by(|e| self.get_str(e.key).unwrap_or("").cmp(canon.as_str()))
            .ok()?;
        let range = tenant.user_latest_index[pos];
        let start = range.start as usize;
        let end = start.saturating_add(range.len as usize);
        let candidates = tenant.latest_leases.get(start..end)?;
        let mut best: Option<LatestLeaseRecord> = None;
        for &rec in candidates {
            if !rbac_allows_source(rbac, rec.source_type_id) {
                continue;
            }
            let better = match best {
                None => true,
                Some(cur) => {
                    (rec.valid_to_ms, rec.priority, rec.valid_from_ms)
                        > (cur.valid_to_ms, cur.priority, cur.valid_from_ms)
                }
            };
            if better {
                best = Some(rec);
            }
        }
        let rec = best?;
        let identity_source =
            self.classify_identity_source(rec.source_type_id, rec.priority, rec.flags);
        let conf = Self::latest_lease_confidence(identity_source);
        Some(self.materialize_lease(
            tenant,
            rec.ip,
            rec.hostname,
            rec.user,
            rec.source_type_id,
            rec.priority,
            rec.flags,
            rec.valid_from_ms,
            rec.valid_to_ms,
            conf,
            false,
            None,
            Vec::new(),
        ))
    }

    /// Flatten RBAC-allowed IP intervals for `tenant_id` into strictly non-overlapping
    /// priority-resolved eras sorted by `(ip, lease_start_ms)` for DuckDB `ASOF JOIN`.
    pub fn export_priority_resolved_leases(
        &self,
        tenant_id: &str,
        min_ts_ms: i64,
        max_ts_ms: i64,
        max_lease_age_ms: i64,
        rbac: Option<&RbacScope>,
    ) -> Vec<ExportedIdentityLease> {
        let eff_tenant = norm_tenant(tenant_id);
        if let Some(scope) = rbac {
            if !scope.allows_tenant(&eff_tenant) {
                return Vec::new();
            }
        }
        if max_ts_ms < min_ts_ms {
            return Vec::new();
        }
        let Some(tenant) = self.tenant_slice(&eff_tenant) else {
            return Vec::new();
        };

        let max_age = max_lease_age_ms.max(0);
        let mut out: Vec<ExportedIdentityLease> = Vec::new();
        let mut ip_list: Vec<(String, &[IpLeaseInterval], bool)> =
            Vec::with_capacity(tenant.ip_v4_buckets.len() + tenant.ip_v6_buckets.len());
        for b in &tenant.ip_v4_buckets {
            let start = b.start as usize;
            let end = start.saturating_add(b.len as usize);
            if let Some(ivs) = tenant.ip_intervals.get(start..end) {
                ip_list.push((Ipv4Addr::from(b.ip).to_string(), ivs, b.is_truncated()));
            }
        }
        for b in &tenant.ip_v6_buckets {
            let start = b.start as usize;
            let end = start.saturating_add(b.len as usize);
            if let Some(ivs) = tenant.ip_intervals.get(start..end) {
                ip_list.push((Ipv6Addr::from(b.ip).to_string(), ivs, b.is_truncated()));
            }
        }
        ip_list.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut allowed: Vec<IpLeaseInterval> = Vec::new();
        let mut pts: Vec<i64> = Vec::new();

        for (ip_str, bucket_ivs, bucket_truncated) in ip_list {
            allowed.clear();
            for &iv in bucket_ivs {
                if !rbac_allows_source(rbac, iv.source_type_id) {
                    continue;
                }
                if iv.valid_from_ms > max_ts_ms {
                    continue;
                }
                if !iv.is_static() && iv.valid_to_ms.saturating_add(max_age) < min_ts_ms {
                    continue;
                }
                allowed.push(iv);
            }
            if allowed.is_empty() {
                continue;
            }

            pts.clear();
            let horizon_end = max_ts_ms.saturating_add(1);
            for &iv in &allowed {
                pts.push(iv.valid_from_ms);
                if iv.is_static() {
                    pts.push(horizon_end);
                } else {
                    if iv.valid_to_ms < i64::MAX {
                        pts.push(iv.valid_to_ms.saturating_add(1));
                    }
                    let exp = iv.valid_to_ms.saturating_add(max_age);
                    if exp < i64::MAX {
                        pts.push(exp.saturating_add(1));
                    } else {
                        pts.push(i64::MAX);
                    }
                }
            }
            pts.sort_unstable();
            pts.dedup();

            // Sweep each elementary half-open interval `[t_start, t_end_excl)`.
            #[allow(clippy::type_complexity)]
            let mut per_ip_eras: Vec<(
                i64,
                i64,
                u32,
                u32,
                u16,
                u8,
                u8,
                &'static str,
                bool,
                Option<i64>,
            )> = Vec::new();
            for pair in pts.windows(2) {
                let seg_start = pair[0];
                let seg_end_excl = pair[1];
                if seg_end_excl <= seg_start {
                    continue;
                }
                let seg_end_incl = seg_end_excl - 1;
                if seg_end_incl < min_ts_ms || seg_start > max_ts_ms {
                    continue;
                }

                if self.is_nat_ambiguous_at(bucket_ivs, seg_start, rbac) {
                    continue;
                }

                let mut best: Option<((u8, i64, i64), IpLeaseInterval)> = None;
                for &iv in &allowed {
                    if iv.valid_from_ms > seg_start {
                        continue;
                    }
                    let Some(score) = Self::ip_lease_rank_score(iv, seg_start, max_age) else {
                        continue;
                    };
                    match best {
                        None => best = Some((score, iv)),
                        Some((best_score, _)) if score > best_score => best = Some((score, iv)),
                        _ => {}
                    }
                }

                let Some((_, winner)) = best else {
                    continue;
                };

                let is_active_covering_dhcp = winner.priority >= ENTITY_DIR_PRIORITY_DHCP
                    && winner.valid_from_ms <= seg_start
                    && seg_start <= winner.valid_to_ms;
                if !winner.is_static()
                    && !is_active_covering_dhcp
                    && (self.is_winner_nat_ambiguous(bucket_ivs, winner, rbac)
                        || self.is_truncated_many_host_bucket(
                            bucket_ivs,
                            bucket_truncated,
                            seg_start,
                            rbac,
                        )
                        || self.is_truncated_many_host_bucket(
                            bucket_ivs,
                            bucket_truncated,
                            winner.valid_to_ms,
                            rbac,
                        ))
                {
                    continue;
                }

                let clamped_end = if winner.is_static() {
                    seg_end_incl.min(max_ts_ms)
                } else {
                    seg_end_incl
                };

                let id_src = self.classify_identity_source(
                    winner.source_type_id,
                    winner.priority,
                    winner.flags,
                );
                let gap_ms = interval_gap_ms(winner, seg_start);
                let gap_secs = if winner.is_static() {
                    None
                } else {
                    Some(gap_ms / 1_000)
                };
                let (conf, reass_suspected) =
                    if winner.priority >= ENTITY_DIR_PRIORITY_DHCP && seg_start <= winner.valid_to_ms
                    {
                        ("high", false)
                    } else {
                        let (_, distinct_hosts, other_after_t, min_other_gap_ms) = self
                            .collect_reassignment_clusters(bucket_ivs, seg_start, rbac, Some(winner));
                        if distinct_hosts >= 2 {
                            let covers = !winner.is_static()
                                && winner.valid_from_ms <= seg_start
                                && seg_start <= winner.valid_to_ms;
                            let bracketed = !covers && other_after_t;
                            let dominant = covers
                                || (!bracketed
                                    && !winner.is_static()
                                    && min_other_gap_ms > gap_ms.saturating_add(10 * 60 * 1_000));
                            (if dominant { "low" } else { "ambiguous" }, true)
                        } else if winner.priority >= ENTITY_DIR_PRIORITY_DHCP {
                            let c = if gap_ms <= 60 * 60 * 1_000 {
                                "medium"
                            } else {
                                "low"
                            };
                            (c, false)
                        } else if winner.is_static() {
                            ("low", false)
                        } else {
                            (Self::non_dhcp_single_host_confidence(id_src, gap_ms), false)
                        }
                    };

                if let Some(last) = per_ip_eras.last_mut() {
                    if last.1.saturating_add(1) == seg_start
                        && last.2 == winner.hostname
                        && last.3 == winner.user
                        && last.4 == winner.source_type_id
                        && last.5 == winner.priority
                        && last.6 == winner.flags
                        && last.8 == reass_suspected
                    {
                        last.1 = clamped_end;
                        continue;
                    }
                }
                per_ip_eras.push((
                    seg_start,
                    clamped_end,
                    winner.hostname,
                    winner.user,
                    winner.source_type_id,
                    winner.priority,
                    winner.flags,
                    conf,
                    reass_suspected,
                    gap_secs,
                ));
            }

            // Edge case: `max_ts_ms == i64::MAX` single-point final timestamp.
            if max_ts_ms == i64::MAX && pts.last() == Some(&i64::MAX) {
                let mut best: Option<((bool, u8, i64), IpLeaseInterval)> = None;
                for &iv in &allowed {
                    if iv.valid_from_ms > i64::MAX {
                        continue;
                    }
                    let is_static = iv.is_static();
                    let in_active_window = !is_static && i64::MAX <= iv.valid_to_ms;
                    if !is_static
                        && !in_active_window
                        && i64::MAX.saturating_sub(iv.valid_to_ms) > max_age
                    {
                        continue;
                    }
                    let score = (in_active_window, iv.priority, iv.valid_to_ms);
                    if best.is_none_or(|(bs, _)| score > bs) {
                        best = Some((score, iv));
                    }
                }
                if let Some((_, winner)) = best {
                    let id_src = self.classify_identity_source(
                        winner.source_type_id,
                        winner.priority,
                        winner.flags,
                    );
                    let conf = Self::latest_lease_confidence(id_src);
                    let merged = if let Some(last) = per_ip_eras.last_mut() {
                        if last.1 == i64::MAX - 1
                            && last.2 == winner.hostname
                            && last.3 == winner.user
                            && last.4 == winner.source_type_id
                            && last.5 == winner.priority
                            && last.6 == winner.flags
                        {
                            last.1 = i64::MAX;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !merged {
                        per_ip_eras.push((
                            i64::MAX,
                            i64::MAX,
                            winner.hostname,
                            winner.user,
                            winner.source_type_id,
                            winner.priority,
                            winner.flags,
                            conf,
                            false,
                            None,
                        ));
                    }
                }
            }

            for (
                lease_start_ms,
                valid_to_ms,
                host_idx,
                user_idx,
                src_id,
                priority,
                flags,
                conf,
                reass_suspected,
                gap_secs,
            ) in per_ip_eras
            {
                let hostname = self.get_string(host_idx).unwrap_or_default();
                let user = self.get_string(user_idx).unwrap_or_default();
                let source = self
                    .resolve_source_name(src_id, priority)
                    .unwrap_or_default();
                let identity_source = self
                    .classify_identity_source(src_id, priority, flags)
                    .to_string();
                out.push(ExportedIdentityLease {
                    ip: ip_str.clone(),
                    hostname,
                    user,
                    source,
                    lease_start_ms,
                    valid_to_ms,
                    priority,
                    identity_source,
                    identity_confidence: conf.to_string(),
                    reassignment_suspected: reass_suspected,
                    identity_gap_secs: gap_secs,
                });
            }
        }

        out
    }

    fn validate_after_decode(&self) -> Result<()> {
        if self.string_offsets.is_empty() {
            if !self.string_bytes.is_empty() {
                bail!("corrupt OCSFEDS1 snapshot: non-empty string_bytes with empty string_offsets");
            }
        } else {
            if self.string_offsets[0] != 0 {
                bail!("corrupt OCSFEDS1 snapshot: string_offsets[0] != 0");
            }
            let arena_str = std::str::from_utf8(&self.string_bytes)
                .context("corrupt OCSFEDS1 snapshot: string_bytes is not valid UTF-8")?;
            let total_bytes = self.string_bytes.len();
            let mut prev = 0usize;
            for &off in &self.string_offsets {
                let off_u = off as usize;
                if off_u < prev || off_u > total_bytes {
                    bail!(
                        "corrupt OCSFEDS1 snapshot: invalid string offset {off_u} (prev={prev}, total={total_bytes})"
                    );
                }
                if !arena_str.is_char_boundary(off_u) {
                    bail!("corrupt OCSFEDS1 snapshot: string offset {off_u} splits UTF-8 codepoint");
                }
                prev = off_u;
            }
            if prev != total_bytes {
                bail!(
                    "corrupt OCSFEDS1 snapshot: final string offset {prev} != string_bytes len {total_bytes}"
                );
            }
        }

        let pool_len = self.num_strings();
        let check_idx = |idx: u32, ctx: &str| -> Result<()> {
            if idx != NONE_STR && (idx as usize) >= pool_len {
                bail!("corrupt OCSFEDS1 snapshot: {ctx} string index {idx} >= pool len {pool_len}");
            }
            Ok(())
        };
        let check_req_idx = |idx: u32, ctx: &str| -> Result<()> {
            if idx == NONE_STR || (idx as usize) >= pool_len {
                bail!("corrupt OCSFEDS1 snapshot: required {ctx} string index {idx} invalid (pool len {pool_len})");
            }
            Ok(())
        };

        for prof in &self.directory_profiles {
            check_idx(prof.tenant, "profile.tenant")?;
            check_idx(prof.external_id, "profile.external_id")?;
            check_idx(prof.username, "profile.username")?;
            check_idx(prof.upn, "profile.upn")?;
            check_idx(prof.email, "profile.email")?;
            check_idx(prof.display_name, "profile.display_name")?;
            check_idx(prof.department, "profile.department")?;
            check_idx(prof.title, "profile.title")?;
        }
        let prof_len = self.directory_profiles.len();

        let mut prev_tenant: Option<&str> = None;
        for t in &self.tenants {
            check_req_idx(t.tenant, "tenant")?;
            let t_str = self.get_str(t.tenant).unwrap_or("");
            if let Some(prev) = prev_tenant {
                if t_str <= prev {
                    bail!("corrupt OCSFEDS1 snapshot: unsorted or duplicate tenant slice");
                }
            }
            prev_tenant = Some(t_str);

            let mut prev_key: Option<&str> = None;
            for e in &t.sid_entries {
                check_req_idx(e.key, "sid.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted sid_entries");
                    }
                }
                prev_key = Some(k);
                check_idx(e.record.username, "sid.username")?;
                check_idx(e.record.upn, "sid.upn")?;
                check_idx(e.record.email, "sid.email")?;
                check_idx(e.record.display_name, "sid.display_name")?;
                check_idx(e.record.department, "sid.department")?;
                check_idx(e.record.title, "sid.title")?;
            }

            prev_key = None;
            for e in &t.user_aliases {
                check_req_idx(e.key, "user_alias.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted user_aliases");
                    }
                }
                prev_key = Some(k);
                if (e.profile_idx as usize) >= prof_len {
                    bail!(
                        "corrupt OCSFEDS1 snapshot: user_alias profile_idx {} >= profiles len {prof_len}",
                        e.profile_idx
                    );
                }
            }

            prev_key = None;
            for e in &t.sensor_entries {
                check_req_idx(e.key, "sensor.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted sensor_entries");
                    }
                }
                prev_key = Some(k);
                check_idx(e.record.hostname, "sensor.hostname")?;
                check_idx(e.record.fqdn, "sensor.fqdn")?;
                check_idx(e.record.os_name, "sensor.os_name")?;
            }

            for iv in &t.ip_intervals {
                check_idx(iv.hostname, "ip.hostname")?;
                check_idx(iv.user, "ip.user")?;
            }

            let iv_len = t.ip_intervals.len();
            let mut prev_v4: Option<u32> = None;
            for b in &t.ip_v4_buckets {
                if let Some(prev) = prev_v4 {
                    if b.ip <= prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted/duplicate ip_v4_buckets");
                    }
                }
                prev_v4 = Some(b.ip);
                let start = b.start as usize;
                let end = start
                    .checked_add(b.len as usize)
                    .ok_or_else(|| anyhow!("corrupt OCSFEDS1 snapshot: ip_v4 bucket range overflow"))?;
                if end > iv_len {
                    bail!("corrupt OCSFEDS1 snapshot: ip_v4 bucket range {start}..{end} > {iv_len}");
                }
                let mut prev_from = i64::MIN;
                for iv in &t.ip_intervals[start..end] {
                    if iv.valid_from_ms < prev_from {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted IPv4 timeline interval");
                    }
                    prev_from = iv.valid_from_ms;
                }
            }

            let mut prev_v6: Option<u128> = None;
            for b in &t.ip_v6_buckets {
                if let Some(prev) = prev_v6 {
                    if b.ip <= prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted/duplicate ip_v6_buckets");
                    }
                }
                prev_v6 = Some(b.ip);
                let start = b.start as usize;
                let end = start
                    .checked_add(b.len as usize)
                    .ok_or_else(|| anyhow!("corrupt OCSFEDS1 snapshot: ip_v6 bucket range overflow"))?;
                if end > iv_len {
                    bail!("corrupt OCSFEDS1 snapshot: ip_v6 bucket range {start}..{end} > {iv_len}");
                }
                let mut prev_from = i64::MIN;
                for iv in &t.ip_intervals[start..end] {
                    if iv.valid_from_ms < prev_from {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted IPv6 timeline interval");
                    }
                    prev_from = iv.valid_from_ms;
                }
            }

            let latest_len = t.latest_leases.len();
            for rec in &t.latest_leases {
                check_idx(rec.hostname, "latest.hostname")?;
                check_idx(rec.user, "latest.user")?;
            }

            prev_key = None;
            for e in &t.host_latest_index {
                check_req_idx(e.key, "host_latest.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted host_latest_index");
                    }
                }
                prev_key = Some(k);
                let start = e.start as usize;
                let end = start
                    .checked_add(e.len as usize)
                    .ok_or_else(|| anyhow!("corrupt OCSFEDS1 snapshot: host_latest range overflow"))?;
                if end > latest_len {
                    bail!("corrupt OCSFEDS1 snapshot: host_latest range {start}..{end} > {latest_len}");
                }
            }

            prev_key = None;
            for e in &t.user_latest_index {
                check_req_idx(e.key, "user_latest.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted user_latest_index");
                    }
                }
                prev_key = Some(k);
                let start = e.start as usize;
                let end = start
                    .checked_add(e.len as usize)
                    .ok_or_else(|| anyhow!("corrupt OCSFEDS1 snapshot: user_latest range overflow"))?;
                if end > latest_len {
                    bail!("corrupt OCSFEDS1 snapshot: user_latest range {start}..{end} > {latest_len}");
                }
            }

            prev_key = None;
            for e in &t.host_fqdn_index {
                check_req_idx(e.key, "host_fqdn.key")?;
                let k = self.get_str(e.key).unwrap_or("");
                if let Some(prev) = prev_key {
                    if k < prev {
                        bail!("corrupt OCSFEDS1 snapshot: unsorted host_fqdn_index");
                    }
                }
                prev_key = Some(k);
                check_idx(e.fqdn, "host_fqdn.fqdn")?;
            }
        }
        Ok(())
    }
}

// =============================================================================
// 6. Mutable `EntityDirectoryBuilder` (Coalescing, Caps, PG Sync, GDPR Scrub)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct MutableSidBinding {
    username: String,
    upn: Option<String>,
    email: Option<String>,
    display_name: Option<String>,
    department: Option<String>,
    title: Option<String>,
    source_type_id: u16,
    from_directory: bool,
    observed_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MutableDirectoryProfile {
    external_id: Option<String>,
    username: String,
    upn: Option<String>,
    email: Option<String>,
    display_name: Option<String>,
    department: Option<String>,
    title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MutableSensorBinding {
    hostname: String,
    fqdn: Option<String>,
    os_name: Option<String>,
    source_type_id: u16,
    observed_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MutableIpInterval {
    valid_from_ms: i64,
    valid_to_ms: i64,
    hostname: Option<String>,
    user: Option<String>,
    source_type_id: u16,
    priority: u8,
    flags: u8,
}

impl MutableIpInterval {
    #[inline]
    fn is_static(&self) -> bool {
        self.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET || (self.flags & FLAG_STATIC_ASSET) != 0
    }

    #[inline]
    fn same_identity(&self, other: &Self) -> bool {
        eq_opt_ci(self.hostname.as_deref(), other.hostname.as_deref())
            && eq_opt_ci(self.user.as_deref(), other.user.as_deref())
    }

    #[inline]
    fn same_coalesce_key(&self, other: &Self) -> bool {
        self.priority == other.priority
            && self.source_type_id == other.source_type_id
            && self.flags == other.flags
            && self.same_identity(other)
    }
}

#[inline]
fn eq_opt_ci(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

#[derive(Debug, Clone, Default)]
struct MutableIpBucket {
    intervals: Vec<MutableIpInterval>,
    oldest_retained_ms: i64,
    truncated: bool,
}

impl MutableIpBucket {
    fn recompute_oldest(&mut self) {
        self.oldest_retained_ms = self
            .intervals
            .iter()
            .filter(|iv| !iv.is_static())
            .map(|iv| iv.valid_from_ms)
            .min()
            .unwrap_or(0);
    }

    fn max_activity_ms(&self) -> i64 {
        self.intervals
            .iter()
            .map(|iv| iv.valid_to_ms)
            .max()
            .unwrap_or(i64::MIN)
    }

    fn sort_canonical(&mut self) {
        self.intervals.sort_by(|a, b| {
            a.valid_from_ms
                .cmp(&b.valid_from_ms)
                .then_with(|| a.valid_to_ms.cmp(&b.valid_to_ms))
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.source_type_id.cmp(&b.source_type_id))
                .then_with(|| a.hostname.cmp(&b.hostname))
                .then_with(|| a.user.cmp(&b.user))
        });
    }

    /// Insert one interval idempotently, coalescing contiguous intervals within
    /// [`ENTITY_DIR_COALESCE_GAP_MS`] (`1h`) ONLY when `(hostname, user, priority, source_type_id)`
    /// match AND no intervening conflicting interval of `>= priority` overlaps the gap.
    /// Returns `true` if the bucket actually changed.
    fn insert_and_coalesce(&mut self, incoming: MutableIpInterval, max_intervals: usize) -> bool {
        // Fast idempotency check: already completely covered by an identical-key interval.
        for existing in &self.intervals {
            if existing.same_coalesce_key(&incoming)
                && existing.valid_from_ms <= incoming.valid_from_ms
                && existing.valid_to_ms >= incoming.valid_to_ms
            {
                return false;
            }
        }

        self.intervals.push(incoming);
        self.sort_canonical();
        self.coalesce_pass();

        if self.intervals.len() > max_intervals {
            self.enforce_interval_cap(max_intervals);
        }
        self.recompute_oldest();
        true
    }

    fn coalesce_pass(&mut self) {
        let mut changed = true;
        while changed {
            changed = false;
            let len = self.intervals.len();
            'outer: for i in 0..len {
                if self.intervals[i].is_static() {
                    // Exact duplicate static entries collapse directly.
                    for j in (i + 1)..len {
                        if self.intervals[i].same_coalesce_key(&self.intervals[j]) {
                            let to_j = self.intervals[j].valid_to_ms;
                            let from_j = self.intervals[j].valid_from_ms;
                            self.intervals[i].valid_from_ms =
                                self.intervals[i].valid_from_ms.min(from_j);
                            self.intervals[i].valid_to_ms =
                                self.intervals[i].valid_to_ms.max(to_j);
                            self.intervals.remove(j);
                            changed = true;
                            break 'outer;
                        }
                    }
                    continue;
                }

                for j in (i + 1)..len {
                    if !self.intervals[i].same_coalesce_key(&self.intervals[j]) {
                        continue;
                    }
                    let a_to = self.intervals[i].valid_to_ms;
                    let b_from = self.intervals[j].valid_from_ms;
                    let b_to = self.intervals[j].valid_to_ms;
                    if b_from > a_to.saturating_add(ENTITY_DIR_COALESCE_GAP_MS) {
                        // Intervals are sorted by valid_from_ms ascending, so later j are even farther.
                        break;
                    }
                    let blocked = if b_from > a_to {
                        // Positive gap `(a_to, b_from)`: forbid coalescing across any conflicting
                        // interval of `>= priority` intersecting `[a_to, b_from]`.
                        self.intervals.iter().enumerate().any(|(k, other)| {
                            k != i
                                && k != j
                                && !other.is_static()
                                && other.priority >= self.intervals[i].priority
                                && !other.same_identity(&self.intervals[i])
                                && other.valid_to_ms >= a_to
                                && other.valid_from_ms <= b_from
                        })
                    } else {
                        false
                    };
                    if !blocked {
                        self.intervals[i].valid_to_ms = a_to.max(b_to);
                        self.intervals.remove(j);
                        changed = true;
                        break 'outer;
                    }
                }
            }
        }
        self.sort_canonical();
    }

    fn enforce_interval_cap(&mut self, max_intervals: usize) {
        if self.intervals.len() <= max_intervals {
            return;
        }
        // Keep newest intervals (by `valid_to_ms DESC`, tie-break `priority DESC`, `valid_from_ms DESC`).
        self.intervals.sort_by(|a, b| {
            b.valid_to_ms
                .cmp(&a.valid_to_ms)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| b.valid_from_ms.cmp(&a.valid_from_ms))
        });
        self.intervals.truncate(max_intervals);
        self.truncated = true;
        self.sort_canonical();
    }
}

/// Stateful builder folding `OCSFIDL1` sidecars + Postgres user/asset registries into compact
/// immutable [`EntityDirectorySnapshot`]s.
#[derive(Debug, Clone)]
pub struct EntityDirectoryBuilder {
    retention_days: u16,
    max_ips: usize,
    max_intervals_per_ip: usize,
    max_sids: usize,
    max_sensors: usize,
    max_directory_users: usize,
    max_estimated_bytes: usize,
    sid_to_user: HashMap<String, HashMap<String, MutableSidBinding>>,
    directory_profiles: HashMap<String, Vec<MutableDirectoryProfile>>,
    sensor_to_host: HashMap<String, HashMap<String, MutableSensorBinding>>,
    ip_timelines: HashMap<String, HashMap<IpAddr, MutableIpBucket>>,
    source_type_names: BTreeMap<u16, String>,
    pg_user_registry_synced_at_ms: Option<i64>,
    pg_user_registry_watermark: (i64, i64),
    coverage_start_ms: Option<i64>,
    last_estimated_bytes: usize,
    approx_added_bytes_since_budget_check: usize,
    dirty: bool,
}

fn opt_len(s: &Option<String>) -> usize {
    s.as_ref().map_or(0, String::len)
}

fn sid_row_bytes(sid: &str, rec: &MutableSidBinding) -> usize {
    64 + sid.len()
        + rec.username.len()
        + opt_len(&rec.upn)
        + opt_len(&rec.email)
        + opt_len(&rec.display_name)
        + opt_len(&rec.department)
        + opt_len(&rec.title)
}

fn profile_row_bytes(p: &MutableDirectoryProfile) -> usize {
    160 + 2 * (p.username.len() + opt_len(&p.external_id) + opt_len(&p.upn) + opt_len(&p.email))
        + opt_len(&p.display_name)
        + opt_len(&p.department)
        + opt_len(&p.title)
}

fn sensor_row_bytes(sensor_id: &str, rec: &MutableSensorBinding) -> usize {
    56 + sensor_id.len() + rec.hostname.len() + opt_len(&rec.fqdn) + opt_len(&rec.os_name)
}

fn ip_row_bytes(bucket: &MutableIpBucket) -> usize {
    160 + bucket
        .intervals
        .iter()
        .map(|iv| 48 + 2 * (opt_len(&iv.hostname) + opt_len(&iv.user)))
        .sum::<usize>()
}

/// The largest limit `L` for which `sum(min(size, L)) <= budget` (max-min fairness). Sizes at or
/// below `L` are untouched; `usize::MAX` if everything fits.
fn fair_share_limit(mut sizes: Vec<usize>, budget: usize) -> usize {
    sizes.sort_unstable();
    let mut left = budget;
    for (i, &size) in sizes.iter().enumerate() {
        let share = left / (sizes.len() - i);
        if size > share {
            return share;
        }
        left -= size;
    }
    usize::MAX
}

/// Remove `tenant`'s coldest entries until `excess` bytes are gone. `describe` returns
/// `(keep_longer, last_seen_ms, bytes)` of an entry. Returns the number of removed entries.
fn evict_coldest_bytes<K: Clone + Eq + std::hash::Hash + Ord, V>(
    table: &mut HashMap<String, HashMap<K, V>>,
    tenant: &str,
    excess: usize,
    describe: impl Fn(&K, &V) -> (bool, i64, usize),
) -> usize {
    if excess == 0 {
        return 0;
    }
    let Some(rows) = table.get_mut(tenant) else {
        return 0;
    };
    let mut order: Vec<(bool, i64, K, usize)> = rows
        .iter()
        .map(|(k, v)| {
            let (keep_longer, last_seen, bytes) = describe(k, v);
            (keep_longer, last_seen, k.clone(), bytes)
        })
        .collect();
    order.sort_unstable();
    let (mut freed, mut removed) = (0usize, 0usize);
    for (_, _, key, bytes) in order {
        if freed >= excess {
            break;
        }
        rows.remove(&key);
        freed += bytes;
        removed += 1;
    }
    if rows.is_empty() {
        table.remove(tenant);
    }
    removed
}

impl EntityDirectoryBuilder {
    /// Construct a fresh builder honoring `nano_budget::RuntimeResourceBudget` and env overrides.
    pub fn new(retention_days: u16) -> Self {
        let default_entities = configured_entity_dir_max_entities();
        Self {
            retention_days: retention_days.max(1),
            max_ips: parse_usize_env(ENTITY_DIR_MAX_IPS_ENV, default_entities, 1, 20_000_000),
            max_intervals_per_ip: parse_usize_env(
                ENTITY_DIR_MAX_INTERVALS_PER_IP_ENV,
                DEFAULT_ENTITY_DIR_MAX_INTERVALS_PER_IP,
                1,
                4_096,
            ),
            max_sids: parse_usize_env(ENTITY_DIR_MAX_SIDS_ENV, default_entities, 1, 20_000_000),
            max_sensors: parse_usize_env(
                ENTITY_DIR_MAX_SENSORS_ENV,
                default_entities,
                1,
                20_000_000,
            ),
            max_directory_users: parse_usize_env(
                ENTITY_DIR_MAX_DIRECTORY_USERS_ENV,
                default_entities,
                1,
                20_000_000,
            ),
            max_estimated_bytes: configured_entity_dir_builder_max_bytes(),
            sid_to_user: HashMap::new(),
            directory_profiles: HashMap::new(),
            sensor_to_host: HashMap::new(),
            ip_timelines: HashMap::new(),
            source_type_names: BTreeMap::new(),
            pg_user_registry_synced_at_ms: None,
            pg_user_registry_watermark: (0, 0),
            coverage_start_ms: None,
            last_estimated_bytes: 256,
            approx_added_bytes_since_budget_check: 0,
            dirty: false,
        }
    }

    /// Override bounded-memory caps (useful for deterministic unit tests).
    pub fn with_caps(
        mut self,
        max_ips: usize,
        max_intervals_per_ip: usize,
        max_sids: usize,
        max_sensors: usize,
        max_directory_users: usize,
    ) -> Self {
        self.max_ips = max_ips.max(1);
        self.max_intervals_per_ip = max_intervals_per_ip.max(1);
        self.max_sids = max_sids.max(1);
        self.max_sensors = max_sensors.max(1);
        self.max_directory_users = max_directory_users.max(1);
        self
    }

    /// Override the estimated uncompressed serialized byte budget (clamped `1 KiB..=2 GiB`).
    pub fn with_max_estimated_bytes(mut self, max_bytes: usize) -> Self {
        self.max_estimated_bytes = max_bytes.clamp(1024, MAX_ENTITY_DIR_BUILDER_ESTIMATED_BYTES);
        self
    }

    /// Hydrate a mutable builder losslessly from an existing immutable [`EntityDirectorySnapshot`].
    pub fn from_snapshot(snap: &EntityDirectorySnapshot, retention_days: u16) -> Self {
        let mut b = Self::new(retention_days);
        b.source_type_names = snap.source_type_names.clone();
        b.pg_user_registry_synced_at_ms = snap.pg_user_registry_synced_at_ms;
        b.pg_user_registry_watermark = snap.pg_user_registry_watermark;
        b.coverage_start_ms = snap.coverage_start_ms;

        for prof in &snap.directory_profiles {
            let Some(tenant) = snap.get_string(prof.tenant) else {
                continue;
            };
            let Some(username) = snap.get_string(prof.username) else {
                continue;
            };
            b.directory_profiles
                .entry(tenant)
                .or_default()
                .push(MutableDirectoryProfile {
                    external_id: snap.get_string(prof.external_id),
                    username,
                    upn: snap.get_string(prof.upn),
                    email: snap.get_string(prof.email),
                    display_name: snap.get_string(prof.display_name),
                    department: snap.get_string(prof.department),
                    title: snap.get_string(prof.title),
                });
        }

        for slice in &snap.tenants {
            let Some(tenant) = snap.get_string(slice.tenant) else {
                continue;
            };

            if !slice.sid_entries.is_empty() {
                let mut m = HashMap::with_capacity(slice.sid_entries.len());
                for e in &slice.sid_entries {
                    let Some(sid) = snap.get_string(e.key) else {
                        continue;
                    };
                    let rec = e.record;
                    let Some(username) = snap.get_string(rec.username) else {
                        continue;
                    };
                    m.insert(
                        sid,
                        MutableSidBinding {
                            username,
                            upn: snap.get_string(rec.upn),
                            email: snap.get_string(rec.email),
                            display_name: snap.get_string(rec.display_name),
                            department: snap.get_string(rec.department),
                            title: snap.get_string(rec.title),
                            source_type_id: rec.source_type_id,
                            from_directory: rec.from_directory,
                            observed_at_ms: rec.observed_at_ms,
                        },
                    );
                }
                if !m.is_empty() {
                    b.sid_to_user.insert(tenant.clone(), m);
                }
            }

            if !slice.sensor_entries.is_empty() {
                let mut m = HashMap::with_capacity(slice.sensor_entries.len());
                for e in &slice.sensor_entries {
                    let Some(sensor_id) = snap.get_string(e.key) else {
                        continue;
                    };
                    let rec = e.record;
                    let Some(hostname) = snap.get_string(rec.hostname) else {
                        continue;
                    };
                    m.insert(
                        sensor_id,
                        MutableSensorBinding {
                            hostname,
                            fqdn: snap.get_string(rec.fqdn),
                            os_name: snap.get_string(rec.os_name),
                            source_type_id: rec.source_type_id,
                            observed_at_ms: rec.observed_at_ms,
                        },
                    );
                }
                if !m.is_empty() {
                    b.sensor_to_host.insert(tenant.clone(), m);
                }
            }

            let ip_count = slice.ip_v4_buckets.len() + slice.ip_v6_buckets.len();
            if ip_count > 0 {
                let mut m = HashMap::with_capacity(ip_count);
                for b4 in &slice.ip_v4_buckets {
                    let start = b4.start as usize;
                    let end = start.saturating_add(b4.len as usize);
                    let Some(ivs) = slice.ip_intervals.get(start..end) else {
                        continue;
                    };
                    let intervals: Vec<MutableIpInterval> = ivs
                        .iter()
                        .map(|iv| MutableIpInterval {
                            valid_from_ms: iv.valid_from_ms,
                            valid_to_ms: iv.valid_to_ms,
                            hostname: snap.get_string(iv.hostname),
                            user: snap.get_string(iv.user),
                            source_type_id: iv.source_type_id,
                            priority: iv.priority,
                            flags: iv.flags,
                        })
                        .collect();
                    if !intervals.is_empty() {
                        m.insert(
                            IpAddr::V4(Ipv4Addr::from(b4.ip)),
                            MutableIpBucket {
                                intervals,
                                oldest_retained_ms: b4.oldest_retained_ms,
                                truncated: b4.is_truncated(),
                            },
                        );
                    }
                }
                for b6 in &slice.ip_v6_buckets {
                    let start = b6.start as usize;
                    let end = start.saturating_add(b6.len as usize);
                    let Some(ivs) = slice.ip_intervals.get(start..end) else {
                        continue;
                    };
                    let intervals: Vec<MutableIpInterval> = ivs
                        .iter()
                        .map(|iv| MutableIpInterval {
                            valid_from_ms: iv.valid_from_ms,
                            valid_to_ms: iv.valid_to_ms,
                            hostname: snap.get_string(iv.hostname),
                            user: snap.get_string(iv.user),
                            source_type_id: iv.source_type_id,
                            priority: iv.priority,
                            flags: iv.flags,
                        })
                        .collect();
                    if !intervals.is_empty() {
                        m.insert(
                            IpAddr::V6(Ipv6Addr::from(b6.ip)),
                            MutableIpBucket {
                                intervals,
                                oldest_retained_ms: b6.oldest_retained_ms,
                                truncated: b6.is_truncated(),
                            },
                        );
                    }
                }
                if !m.is_empty() {
                    b.ip_timelines.insert(tenant, m);
                }
            }
        }

        b.last_estimated_bytes = b.estimated_serialized_bytes();
        b.approx_added_bytes_since_budget_check = 0;
        b.dirty = false;
        b
    }

    pub fn pg_user_registry_watermark(&self) -> (i64, i64) {
        self.pg_user_registry_watermark
    }

    pub fn coverage_start_ms(&self) -> Option<i64> {
        self.coverage_start_ms
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    fn total_sids(&self) -> usize {
        self.sid_to_user.values().map(HashMap::len).sum()
    }

    fn total_sensors(&self) -> usize {
        self.sensor_to_host.values().map(HashMap::len).sum()
    }

    fn total_ips(&self) -> usize {
        self.ip_timelines.values().map(HashMap::len).sum()
    }

    fn total_directory_profiles(&self) -> usize {
        self.directory_profiles.values().map(Vec::len).sum()
    }

    fn estimated_sid_bytes(&self) -> usize {
        self.sid_to_user
            .iter()
            .map(|(tenant, rows)| {
                24 + tenant.len() + rows.iter().map(|(k, r)| sid_row_bytes(k, r)).sum::<usize>()
            })
            .sum()
    }

    fn estimated_directory_profile_bytes(&self) -> usize {
        self.directory_profiles
            .iter()
            .map(|(tenant, rows)| {
                24 + tenant.len() + rows.iter().map(profile_row_bytes).sum::<usize>()
            })
            .sum()
    }

    fn estimated_sensor_bytes(&self) -> usize {
        self.sensor_to_host
            .iter()
            .map(|(tenant, rows)| {
                24 + tenant.len() + rows.iter().map(|(k, r)| sensor_row_bytes(k, r)).sum::<usize>()
            })
            .sum()
    }

    fn estimated_ip_bytes(&self) -> usize {
        self.ip_timelines
            .iter()
            .map(|(tenant, rows)| 32 + tenant.len() + rows.values().map(ip_row_bytes).sum::<usize>())
            .sum()
    }

    /// Conservative estimate of uncompressed serialized `OCSFEDS1` snapshot bytes.
    pub fn estimated_serialized_bytes(&self) -> usize {
        let src_bytes: usize = self
            .source_type_names
            .values()
            .map(|n| 16 + n.len())
            .sum();
        256usize
            .saturating_add(src_bytes)
            .saturating_add(self.estimated_sid_bytes())
            .saturating_add(self.estimated_directory_profile_bytes())
            .saturating_add(self.estimated_sensor_bytes())
            .saturating_add(self.estimated_ip_bytes())
    }

    /// Evict entries until `estimated_serialized_bytes() <= max_estimated_bytes`, ensuring
    /// `build_snapshot` + `encode_entity_directory_snapshot_bytes` stays safely below the
    /// configured byte cap. Also updates incremental byte tracking state so small folds avoid O(N)
    /// full scans while below budget.
    pub fn enforce_byte_budget(&mut self) {
        let mut current = self.estimated_serialized_bytes();
        if current > self.max_estimated_bytes {
            // Stop 10% below the cap so the next small fold does not have to evict again.
            let evicted = self.evict_to_bytes(self.max_estimated_bytes / 10 * 9);
            if evicted > 0 {
                self.dirty = true;
            }
            current = self.estimated_serialized_bytes();
        }
        self.last_estimated_bytes = current;
        self.approx_added_bytes_since_budget_check = 0;
    }

    /// Shrink the directory to about `target` bytes and return the number of evicted entries.
    ///
    /// Bytes are shared fairly between tenants: a tenant below its share keeps everything, so a
    /// tenant that floods the directory only loses its own entries (f288). Within a tenant the
    /// share is split the same way over the four tables, and the coldest entries go first.
    fn evict_to_bytes(&mut self, target: usize) -> usize {
        let mut usage: BTreeMap<String, [usize; 4]> = BTreeMap::new();
        for (t, rows) in &self.ip_timelines {
            usage.entry(t.clone()).or_default()[0] =
                32 + t.len() + rows.values().map(ip_row_bytes).sum::<usize>();
        }
        for (t, rows) in &self.sid_to_user {
            usage.entry(t.clone()).or_default()[1] =
                24 + t.len() + rows.iter().map(|(k, r)| sid_row_bytes(k, r)).sum::<usize>();
        }
        for (t, rows) in &self.sensor_to_host {
            usage.entry(t.clone()).or_default()[2] =
                24 + t.len() + rows.iter().map(|(k, r)| sensor_row_bytes(k, r)).sum::<usize>();
        }
        for (t, rows) in &self.directory_profiles {
            usage.entry(t.clone()).or_default()[3] =
                24 + t.len() + rows.iter().map(profile_row_bytes).sum::<usize>();
        }
        let evictable: usize = usage.values().flatten().sum();
        let fixed = self.estimated_serialized_bytes().saturating_sub(evictable);
        let tenant_share = fair_share_limit(
            usage.values().map(|u| u.iter().sum()).collect(),
            target.saturating_sub(fixed),
        );

        let mut evicted = 0usize;
        for (tenant, used) in &usage {
            if used.iter().sum::<usize>() <= tenant_share {
                continue;
            }
            let table_share = fair_share_limit(used.to_vec(), tenant_share);
            let excess = used.map(|bytes| bytes.saturating_sub(table_share));
            evicted += evict_coldest_bytes(&mut self.ip_timelines, tenant, excess[0], |_, b| {
                (false, b.max_activity_ms(), ip_row_bytes(b))
            });
            evicted += evict_coldest_bytes(&mut self.sid_to_user, tenant, excess[1], |k, r| {
                (r.from_directory, r.observed_at_ms, sid_row_bytes(k, r))
            });
            evicted += evict_coldest_bytes(&mut self.sensor_to_host, tenant, excess[2], |k, r| {
                (false, r.observed_at_ms, sensor_row_bytes(k, r))
            });
            if let Some(profiles) = self.directory_profiles.get_mut(tenant) {
                let mut left = excess[3];
                while left > 0 {
                    let Some(p) = profiles.pop() else { break };
                    left = left.saturating_sub(profile_row_bytes(&p));
                    evicted += 1;
                }
                if profiles.is_empty() {
                    self.directory_profiles.remove(tenant);
                }
            }
        }
        if evicted > 0 {
            let total = ENTITY_DIR_EVICTIONS_TOTAL.fetch_add(evicted as u64, Ordering::Relaxed)
                + evicted as u64;
            tracing::warn!(
                evicted,
                total_evictions = total,
                max_estimated_bytes = self.max_estimated_bytes,
                "entity directory evicted the coldest entries of the largest tenants to stay within its byte budget"
            );
        }
        evicted
    }

    fn evict_coldest_sids(&mut self, target_remove: usize) {
        if target_remove == 0 || self.sid_to_user.is_empty() {
            return;
        }
        let active_tenants = self.sid_to_user.len().max(1);
        let fair_share = (self.max_sids / active_tenants).max(1);
        let mut removed = 0usize;

        // Phase 1: Per-tenant fair-share eviction — evict ONLY from over-quota tenants first so
        // a single noisy tenant can NEVER flush another tenant's SID mappings!
        let mut surplus: HashMap<String, usize> = self
            .sid_to_user
            .iter()
            .filter_map(|(t, inner)| {
                let over = inner.len().saturating_sub(fair_share);
                (over > 0).then(|| (t.clone(), over))
            })
            .collect();
        if !surplus.is_empty() {
            let mut over_cands: Vec<(bool, i64, String, String)> = Vec::new();
            for (tenant, inner) in &self.sid_to_user {
                if surplus.contains_key(tenant) {
                    for (sid, rec) in inner {
                        over_cands.push((
                            rec.from_directory,
                            rec.observed_at_ms,
                            tenant.clone(),
                            sid.clone(),
                        ));
                    }
                }
            }
            over_cands.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, _, tenant, sid) in over_cands {
                if removed >= target_remove {
                    break;
                }
                let Some(rem_over) = surplus.get_mut(&tenant) else {
                    continue;
                };
                if *rem_over == 0 {
                    continue;
                }
                if let Some(m) = self.sid_to_user.get_mut(&tenant) {
                    if m.remove(&sid).is_some() {
                        *rem_over -= 1;
                        removed += 1;
                        if m.is_empty() {
                            self.sid_to_user.remove(&tenant);
                        }
                    }
                }
            }
        }

        // Phase 2: Global fallback only if every tenant is already <= fair_share.
        if removed < target_remove {
            let mut candidates: Vec<(bool, i64, String, String)> = Vec::new();
            for (tenant, inner) in &self.sid_to_user {
                for (sid, rec) in inner {
                    candidates.push((
                        rec.from_directory,
                        rec.observed_at_ms,
                        tenant.clone(),
                        sid.clone(),
                    ));
                }
            }
            candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, _, tenant, sid) in candidates.into_iter().take(target_remove - removed) {
                if let Some(m) = self.sid_to_user.get_mut(&tenant) {
                    if m.remove(&sid).is_some() {
                        removed += 1;
                    }
                    if m.is_empty() {
                        self.sid_to_user.remove(&tenant);
                    }
                }
            }
        }
        if removed > 0 {
            let total = ENTITY_DIR_EVICTIONS_TOTAL
                .fetch_add(removed as u64, Ordering::Relaxed)
                + removed as u64;
            tracing::warn!(
                table = "sid_to_user",
                evicted = removed,
                total_evictions = total,
                max_sids = self.max_sids,
                "entity directory evicted coldest SID bindings"
            );
        }
    }

    fn evict_coldest_sensors(&mut self, target_remove: usize) {
        if target_remove == 0 || self.sensor_to_host.is_empty() {
            return;
        }
        let active_tenants = self.sensor_to_host.len().max(1);
        let fair_share = (self.max_sensors / active_tenants).max(1);
        let mut removed = 0usize;

        let mut surplus: HashMap<String, usize> = self
            .sensor_to_host
            .iter()
            .filter_map(|(t, inner)| {
                let over = inner.len().saturating_sub(fair_share);
                (over > 0).then(|| (t.clone(), over))
            })
            .collect();
        if !surplus.is_empty() {
            let mut over_cands: Vec<(i64, String, String)> = Vec::new();
            for (tenant, inner) in &self.sensor_to_host {
                if surplus.contains_key(tenant) {
                    for (sensor_id, rec) in inner {
                        over_cands.push((rec.observed_at_ms, tenant.clone(), sensor_id.clone()));
                    }
                }
            }
            over_cands.sort_unstable_by_key(|c| c.0);
            for (_, tenant, sensor_id) in over_cands {
                if removed >= target_remove {
                    break;
                }
                let Some(rem_over) = surplus.get_mut(&tenant) else {
                    continue;
                };
                if *rem_over == 0 {
                    continue;
                }
                if let Some(m) = self.sensor_to_host.get_mut(&tenant) {
                    if m.remove(&sensor_id).is_some() {
                        *rem_over -= 1;
                        removed += 1;
                        if m.is_empty() {
                            self.sensor_to_host.remove(&tenant);
                        }
                    }
                }
            }
        }

        if removed < target_remove {
            let mut candidates: Vec<(i64, String, String)> = Vec::new();
            for (tenant, inner) in &self.sensor_to_host {
                for (sensor_id, rec) in inner {
                    candidates.push((rec.observed_at_ms, tenant.clone(), sensor_id.clone()));
                }
            }
            candidates.sort_unstable_by_key(|c| c.0);
            for (_, tenant, sensor_id) in candidates.into_iter().take(target_remove - removed) {
                if let Some(m) = self.sensor_to_host.get_mut(&tenant) {
                    if m.remove(&sensor_id).is_some() {
                        removed += 1;
                    }
                    if m.is_empty() {
                        self.sensor_to_host.remove(&tenant);
                    }
                }
            }
        }
        if removed > 0 {
            let total = ENTITY_DIR_EVICTIONS_TOTAL
                .fetch_add(removed as u64, Ordering::Relaxed)
                + removed as u64;
            tracing::warn!(
                table = "sensor_to_host",
                evicted = removed,
                total_evictions = total,
                max_sensors = self.max_sensors,
                "entity directory evicted coldest sensor bindings"
            );
        }
    }

    fn evict_coldest_ips(&mut self, target_remove: usize) {
        if target_remove == 0 || self.ip_timelines.is_empty() {
            return;
        }
        let active_tenants = self.ip_timelines.len().max(1);
        let fair_share = (self.max_ips / active_tenants).max(1);
        let mut removed = 0usize;

        let mut surplus: HashMap<String, usize> = self
            .ip_timelines
            .iter()
            .filter_map(|(t, inner)| {
                let over = inner.len().saturating_sub(fair_share);
                (over > 0).then(|| (t.clone(), over))
            })
            .collect();
        if !surplus.is_empty() {
            let mut over_cands: Vec<(i64, String, IpAddr)> = Vec::new();
            for (tenant, inner) in &self.ip_timelines {
                if surplus.contains_key(tenant) {
                    for (&ip, bucket) in inner {
                        over_cands.push((bucket.max_activity_ms(), tenant.clone(), ip));
                    }
                }
            }
            over_cands.sort_unstable_by_key(|c| c.0);
            for (_, tenant, ip) in over_cands {
                if removed >= target_remove {
                    break;
                }
                let Some(rem_over) = surplus.get_mut(&tenant) else {
                    continue;
                };
                if *rem_over == 0 {
                    continue;
                }
                if let Some(m) = self.ip_timelines.get_mut(&tenant) {
                    if m.remove(&ip).is_some() {
                        *rem_over -= 1;
                        removed += 1;
                        if m.is_empty() {
                            self.ip_timelines.remove(&tenant);
                        }
                    }
                }
            }
        }

        if removed < target_remove {
            let mut candidates: Vec<(i64, String, IpAddr)> = Vec::new();
            for (tenant, inner) in &self.ip_timelines {
                for (&ip, bucket) in inner {
                    candidates.push((bucket.max_activity_ms(), tenant.clone(), ip));
                }
            }
            candidates.sort_unstable_by_key(|c| c.0);
            for (_, tenant, ip) in candidates.into_iter().take(target_remove - removed) {
                if let Some(m) = self.ip_timelines.get_mut(&tenant) {
                    if m.remove(&ip).is_some() {
                        removed += 1;
                    }
                    if m.is_empty() {
                        self.ip_timelines.remove(&tenant);
                    }
                }
            }
        }
        if removed > 0 {
            let total = ENTITY_DIR_EVICTIONS_TOTAL
                .fetch_add(removed as u64, Ordering::Relaxed)
                + removed as u64;
            tracing::warn!(
                table = "ip_timelines",
                evicted = removed,
                total_evictions = total,
                max_ips = self.max_ips,
                "entity directory evicted coldest IP timelines"
            );
        }
    }

    /// Fold one [`SegmentIdentitySidecar`] idempotently into this builder, coalescing contiguous
    /// IP intervals within 1 hour when attributes match and no conflicting `>= priority` interval
    /// intervenes, while enforcing all memory safety caps.
    pub fn fold_sidecar(&mut self, sidecar: &SegmentIdentitySidecar) {
        if sidecar.is_empty() && sidecar.source_type_names.is_empty() {
            return;
        }
        let tenant = norm_tenant(&sidecar.tenant_id).into_owned();

        for (&id, name) in &sidecar.source_type_names {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && self.source_type_names.get(&id).map(String::as_str) != Some(trimmed)
            {
                self.source_type_names.insert(id, trimmed.to_string());
                self.dirty = true;
            }
        }

        // 1. Fold SID bindings
        for obs in &sidecar.sid_bindings {
            let canon_sid = obs.sid.trim().to_ascii_uppercase();
            let username = obs.username.trim();
            if canon_sid.is_empty() || username.is_empty() || username.eq_ignore_ascii_case(&canon_sid)
            {
                continue;
            }
            let upn = obs.upn.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            let email = obs.email.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

            let already_present = self
                .sid_to_user
                .get(&tenant)
                .is_some_and(|m| m.contains_key(&canon_sid));
            if !already_present && self.total_sids() >= self.max_sids {
                let batch = (self.max_sids / 20).max(1);
                self.evict_coldest_sids(batch);
            }

            let entry = self.sid_to_user.entry(tenant.clone()).or_default();
            match entry.get_mut(&canon_sid) {
                Some(existing) => {
                    if existing.from_directory {
                        // PG directory binding is authoritative; only backfill missing upn/email.
                        if existing.upn.is_none() && upn.is_some() {
                            existing.upn = upn;
                            self.dirty = true;
                        }
                        if existing.email.is_none() && email.is_some() {
                            existing.email = email;
                            self.dirty = true;
                        }
                    } else if obs.observed_at_ms > existing.observed_at_ms {
                        let same_user = existing.username.eq_ignore_ascii_case(username);
                        existing.username = username.to_string();
                        if upn.is_some() || !same_user {
                            existing.upn = upn;
                        }
                        if email.is_some() || !same_user {
                            existing.email = email;
                        }
                        existing.source_type_id = obs.source_type_id;
                        existing.observed_at_ms = obs.observed_at_ms;
                        self.dirty = true;
                    } else if obs.observed_at_ms == existing.observed_at_ms {
                        if existing.upn.is_none() && upn.is_some() {
                            existing.upn = upn;
                            self.dirty = true;
                        }
                        if existing.email.is_none() && email.is_some() {
                            existing.email = email;
                            self.dirty = true;
                        }
                    }
                }
                None => {
                    entry.insert(
                        canon_sid,
                        MutableSidBinding {
                            username: username.to_string(),
                            upn,
                            email,
                            display_name: None,
                            department: None,
                            title: None,
                            source_type_id: obs.source_type_id,
                            from_directory: false,
                            observed_at_ms: obs.observed_at_ms,
                        },
                    );
                    self.dirty = true;
                }
            }
        }

        // 2. Fold sensor bindings
        for obs in &sidecar.sensor_bindings {
            let canon_sensor = obs.sensor_id.trim().to_ascii_lowercase();
            let hostname = obs.hostname.trim();
            if canon_sensor.is_empty() || hostname.is_empty() {
                continue;
            }
            let fqdn = obs
                .fqdn
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| hostname.contains('.').then(|| hostname.to_string()));
            let os_name = obs
                .os_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let already_present = self
                .sensor_to_host
                .get(&tenant)
                .is_some_and(|m| m.contains_key(&canon_sensor));
            if !already_present && self.total_sensors() >= self.max_sensors {
                let batch = (self.max_sensors / 20).max(1);
                self.evict_coldest_sensors(batch);
            }

            let entry = self.sensor_to_host.entry(tenant.clone()).or_default();
            match entry.get_mut(&canon_sensor) {
                Some(existing) => {
                    if obs.observed_at_ms > existing.observed_at_ms {
                        let same_host = existing.hostname.eq_ignore_ascii_case(hostname);
                        existing.hostname = hostname.to_string();
                        if fqdn.is_some() || !same_host {
                            existing.fqdn = fqdn;
                        }
                        if os_name.is_some() || !same_host {
                            existing.os_name = os_name;
                        }
                        existing.source_type_id = obs.source_type_id;
                        existing.observed_at_ms = obs.observed_at_ms;
                        self.dirty = true;
                    } else if obs.observed_at_ms == existing.observed_at_ms {
                        if existing.fqdn.is_none() && fqdn.is_some() {
                            existing.fqdn = fqdn;
                            self.dirty = true;
                        }
                        if existing.os_name.is_none() && os_name.is_some() {
                            existing.os_name = os_name;
                            self.dirty = true;
                        }
                    }
                }
                None => {
                    entry.insert(
                        canon_sensor,
                        MutableSensorBinding {
                            hostname: hostname.to_string(),
                            fqdn,
                            os_name,
                            source_type_id: obs.source_type_id,
                            observed_at_ms: obs.observed_at_ms,
                        },
                    );
                    self.dirty = true;
                }
            }
        }

        // 3. Fold IP lease intervals
        for obs in &sidecar.ip_intervals {
            let canon_ip = canonicalize_ip(obs.ip);
            if !is_usable_identity_ip(canon_ip) {
                continue;
            }
            let hostname = obs
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let user = obs
                .user
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if hostname.is_none() && user.is_none() {
                continue;
            }
            let (valid_from_ms, valid_to_ms) = if obs.valid_from_ms <= obs.valid_to_ms {
                (obs.valid_from_ms, obs.valid_to_ms)
            } else {
                (obs.valid_to_ms, obs.valid_from_ms)
            };
            let mut flags = if obs.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET {
                FLAG_STATIC_ASSET
            } else {
                0
            };
            if self
                .source_type_names
                .get(&obs.source_type_id)
                .is_some_and(|n| is_fdr_aidmaster_source_name(n))
            {
                flags |= FLAG_FDR_AIDMASTER;
            }

            let already_present = self
                .ip_timelines
                .get(&tenant)
                .is_some_and(|m| m.contains_key(&canon_ip));
            if !already_present && self.total_ips() >= self.max_ips {
                let batch = (self.max_ips / 20).max(1);
                self.evict_coldest_ips(batch);
            }

            let bucket = self
                .ip_timelines
                .entry(tenant.clone())
                .or_default()
                .entry(canon_ip)
                .or_default();
            let changed = bucket.insert_and_coalesce(
                MutableIpInterval {
                    valid_from_ms,
                    valid_to_ms,
                    hostname,
                    user,
                    source_type_id: obs.source_type_id,
                    priority: obs.priority,
                    flags,
                },
                self.max_intervals_per_ip,
            );
            if changed {
                self.dirty = true;
            }
        }
        // Incremental byte-budget trigger (P1-10): upper-bound bytes added by this sidecar in
        // O(sidecar.len()) so small folds avoid an O(N) full-directory scan while under budget.
        let mut added_est = 64usize;
        for name in sidecar.source_type_names.values() {
            added_est = added_est.saturating_add(16 + name.len());
        }
        for obs in &sidecar.sid_bindings {
            added_est = added_est
                .saturating_add(64 + obs.sid.len() + obs.username.len())
                .saturating_add(obs.upn.as_ref().map_or(0, String::len))
                .saturating_add(obs.email.as_ref().map_or(0, String::len));
        }
        for obs in &sidecar.sensor_bindings {
            added_est = added_est
                .saturating_add(56 + obs.sensor_id.len() + obs.hostname.len())
                .saturating_add(obs.fqdn.as_ref().map_or(0, String::len))
                .saturating_add(obs.os_name.as_ref().map_or(0, String::len));
        }
        for obs in &sidecar.ip_intervals {
            added_est = added_est
                .saturating_add(208)
                .saturating_add(obs.hostname.as_ref().map_or(0, |s| s.len() * 2))
                .saturating_add(obs.user.as_ref().map_or(0, |s| s.len() * 2));
        }
        self.approx_added_bytes_since_budget_check = self
            .approx_added_bytes_since_budget_check
            .saturating_add(added_est);
        if self
            .last_estimated_bytes
            .saturating_add(self.approx_added_bytes_since_budget_check)
            > self.max_estimated_bytes
        {
            self.enforce_byte_budget();
        }
    }

    /// Replace Postgres directory-sourced user profiles for `tenant_id`, refreshing
    /// `user_alias_to_profile` (username, UPN, email, external_id) and populating `sid_to_user`
    /// whenever `external_id` starts with `"S-1-"` (case-insensitive).
    pub fn apply_pg_user_registry(
        &mut self,
        tenant_id: &str,
        rows: Vec<PgUserRegistryInput>,
        watermark: (i64, i64),
        synced_at_ms: i64,
    ) {
        let tenant = norm_tenant(tenant_id).into_owned();

        // Remove stale directory-sourced SID bindings for this tenant (keep telemetry SIDs intact).
        if let Some(sids) = self.sid_to_user.get_mut(&tenant) {
            sids.retain(|_, rec| !rec.from_directory);
            if sids.is_empty() {
                self.sid_to_user.remove(&tenant);
            }
        }

        // Enforce total `max_directory_users` budget across tenants.
        let other_tenants_profiles: usize = self
            .directory_profiles
            .iter()
            .filter(|(t, _)| *t != &tenant)
            .map(|(_, v)| v.len())
            .sum();
        let allowed_for_tenant = self.max_directory_users.saturating_sub(other_tenants_profiles);

        let mut new_profiles: Vec<MutableDirectoryProfile> =
            Vec::with_capacity(rows.len().min(allowed_for_tenant));

        for row in rows {
            if new_profiles.len() >= allowed_for_tenant {
                break;
            }
            let username = row.username.trim().to_string();
            if username.is_empty() {
                continue;
            }
            let external_id = row
                .external_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let upn = row
                .upn
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let email = row
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let display_name = row
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let department = row
                .department
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let title = row
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            // Populate `sid_to_user` whenever `external_id` is a Windows SID (`S-1-...`).
            if let Some(ref ext) = external_id {
                if is_windows_sid(ext) {
                    let canon_sid = ext.to_ascii_uppercase();
                    let already_present = self
                        .sid_to_user
                        .get(&tenant)
                        .is_some_and(|m| m.contains_key(&canon_sid));
                    if !already_present && self.total_sids() >= self.max_sids {
                        let batch = (self.max_sids / 20).max(1);
                        self.evict_coldest_sids(batch);
                    }
                    self.sid_to_user.entry(tenant.clone()).or_default().insert(
                        canon_sid,
                        MutableSidBinding {
                            username: username.clone(),
                            upn: upn.clone(),
                            email: email.clone(),
                            display_name: display_name.clone(),
                            department: department.clone(),
                            title: title.clone(),
                            source_type_id: 0,
                            from_directory: true,
                            observed_at_ms: synced_at_ms,
                        },
                    );
                }
            }

            new_profiles.push(MutableDirectoryProfile {
                external_id,
                username,
                upn,
                email,
                display_name,
                department,
                title,
            });
        }

        if new_profiles.is_empty() {
            self.directory_profiles.remove(&tenant);
        } else {
            self.directory_profiles.insert(tenant, new_profiles);
        }

        self.pg_user_registry_watermark = watermark;
        self.pg_user_registry_synced_at_ms = Some(synced_at_ms);
        self.dirty = true;
        self.enforce_byte_budget();
    }

    /// Replace static Postgres asset IP -> hostname fallback mappings (`priority = 0,
    /// source_type_id = 0`) for `tenant_id`.
    pub fn apply_pg_static_assets(
        &mut self,
        tenant_id: &str,
        rows: Vec<PgAssetIpInput>,
        now_ms: i64,
    ) {
        let tenant = norm_tenant(tenant_id).into_owned();

        let mut incoming: BTreeMap<IpAddr, String> = BTreeMap::new();
        for row in rows {
            let Some(canon_ip) = parse_canonical_identity_ip(&row.ip) else {
                continue;
            };
            let hostname = row.hostname.trim();
            if hostname.is_empty() {
                continue;
            }
            incoming.insert(canon_ip, hostname.to_string());
        }

        // Short-circuit cleanly when the tenant's static IP->hostname set is unchanged.
        let mut existing_statics: BTreeMap<IpAddr, String> = BTreeMap::new();
        if let Some(ips) = self.ip_timelines.get(&tenant) {
            for (&ip, bucket) in ips {
                for iv in &bucket.intervals {
                    if iv.is_static() && iv.source_type_id == 0 {
                        if let Some(ref h) = iv.hostname {
                            existing_statics.insert(ip, h.clone());
                        }
                    }
                }
            }
        }
        if existing_statics == incoming {
            return;
        }

        // Remove stale static asset intervals for this tenant.
        let mut removed_any = false;
        if let Some(ips) = self.ip_timelines.get_mut(&tenant) {
            let mut empty_ips = Vec::new();
            for (&ip, bucket) in ips.iter_mut() {
                let before = bucket.intervals.len();
                bucket.intervals.retain(|iv| {
                    !(iv.is_static() && iv.source_type_id == 0)
                });
                if bucket.intervals.len() != before {
                    removed_any = true;
                    bucket.recompute_oldest();
                }
                if bucket.intervals.is_empty() {
                    empty_ips.push(ip);
                }
            }
            for ip in empty_ips {
                ips.remove(&ip);
            }
            if ips.is_empty() {
                self.ip_timelines.remove(&tenant);
            }
        }
        if removed_any {
            self.dirty = true;
        }

        for (canon_ip, hostname) in incoming {
            let already_present = self
                .ip_timelines
                .get(&tenant)
                .is_some_and(|m| m.contains_key(&canon_ip));
            if !already_present && self.total_ips() >= self.max_ips {
                let batch = (self.max_ips / 20).max(1);
                self.evict_coldest_ips(batch);
            }

            let bucket = self
                .ip_timelines
                .entry(tenant.clone())
                .or_default()
                .entry(canon_ip)
                .or_default();
            let changed = bucket.insert_and_coalesce(
                MutableIpInterval {
                    valid_from_ms: 0,
                    valid_to_ms: now_ms,
                    hostname: Some(hostname),
                    user: None,
                    source_type_id: 0,
                    priority: ENTITY_DIR_PRIORITY_STATIC_ASSET,
                    flags: FLAG_STATIC_ASSET,
                },
                self.max_intervals_per_ip,
            );
            if changed {
                self.dirty = true;
            }
        }
        self.enforce_byte_budget();
    }

    /// Fail-closed GDPR Art. 17 scrubbing across ALL tables (`sid_to_user`, `directory_profiles`,
    /// `sensor_to_host`, `ip_timelines`, and derived `user_alias_to_profile` / `host_to_latest` /
    /// `user_to_latest`). Returns total removed entries/intervals.
    pub fn scrub_gdpr_with<F>(&mut self, value_matches: F) -> usize
    where
        F: Fn(&str, &str) -> bool,
    {
        let mut removed = 0usize;

        // 1. SID bindings
        self.sid_to_user.retain(|tenant, inner| {
            let before = inner.len();
            inner.retain(|sid, rec| {
                !(value_matches(tenant, sid)
                    || value_matches(tenant, &rec.username)
                    || rec.upn.as_deref().is_some_and(|v| value_matches(tenant, v))
                    || rec.email.as_deref().is_some_and(|v| value_matches(tenant, v))
                    || rec
                        .display_name
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v))
                    || rec
                        .department
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v))
                    || rec.title.as_deref().is_some_and(|v| value_matches(tenant, v)))
            });
            removed += before - inner.len();
            !inner.is_empty()
        });

        // 2. Directory profiles (also eliminates all user_alias_to_profile entries on snapshot build)
        self.directory_profiles.retain(|tenant, profiles| {
            let before = profiles.len();
            profiles.retain(|p| {
                !(value_matches(tenant, &p.username)
                    || p.external_id
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v))
                    || p.upn.as_deref().is_some_and(|v| value_matches(tenant, v))
                    || p.email.as_deref().is_some_and(|v| value_matches(tenant, v))
                    || p.display_name
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v))
                    || p.department
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v))
                    || p.title.as_deref().is_some_and(|v| value_matches(tenant, v)))
            });
            removed += before - profiles.len();
            !profiles.is_empty()
        });

        // 3. Sensor bindings
        self.sensor_to_host.retain(|tenant, inner| {
            let before = inner.len();
            inner.retain(|sensor_id, rec| {
                !(value_matches(tenant, sensor_id)
                    || value_matches(tenant, &rec.hostname)
                    || rec.fqdn.as_deref().is_some_and(|v| value_matches(tenant, v))
                    || rec
                        .os_name
                        .as_deref()
                        .is_some_and(|v| value_matches(tenant, v)))
            });
            removed += before - inner.len();
            !inner.is_empty()
        });

        // 4. IP timelines (also removes matching host_to_latest / user_to_latest entries on build)
        self.ip_timelines.retain(|tenant, inner| {
            inner.retain(|ip, bucket| {
                let ip_str = ip.to_string();
                if value_matches(tenant, &ip_str) {
                    removed += bucket.intervals.len().max(1);
                    return false;
                }
                let before = bucket.intervals.len();
                bucket.intervals.retain(|iv| {
                    !(iv.hostname
                        .as_deref()
                        .is_some_and(|h| value_matches(tenant, h))
                        || iv.user.as_deref().is_some_and(|u| value_matches(tenant, u)))
                });
                let diff = before - bucket.intervals.len();
                if diff > 0 {
                    removed += diff;
                    bucket.recompute_oldest();
                }
                !bucket.intervals.is_empty()
            });
            !inner.is_empty()
        });

        if removed > 0 {
            self.dirty = true;
        }
        removed
    }

    /// Prune telemetry-derived SID, sensor, and dynamic IP intervals older than `retention_days`.
    /// Directory-sourced SID profiles and static assets (`priority == 0`) are preserved.
    pub fn prune_expired(&mut self, now_ms: i64) {
        let retention_ms = (self.retention_days.max(1) as i64).saturating_mul(MS_PER_DAY);
        let cutoff_ms = now_ms.saturating_sub(retention_ms);
        let mut removed_any = false;

        self.sid_to_user.retain(|_, inner| {
            let before = inner.len();
            inner.retain(|_, rec| rec.from_directory || rec.observed_at_ms >= cutoff_ms);
            if inner.len() != before {
                removed_any = true;
            }
            !inner.is_empty()
        });

        self.sensor_to_host.retain(|_, inner| {
            let before = inner.len();
            inner.retain(|_, rec| rec.observed_at_ms >= cutoff_ms);
            if inner.len() != before {
                removed_any = true;
            }
            !inner.is_empty()
        });

        let max_intervals = self.max_intervals_per_ip;
        self.ip_timelines.retain(|_, inner| {
            inner.retain(|_, bucket| {
                let before = bucket.intervals.len();
                bucket
                    .intervals
                    .retain(|iv| iv.is_static() || iv.valid_to_ms >= cutoff_ms);
                if bucket.intervals.len() != before {
                    removed_any = true;
                    bucket.recompute_oldest();
                }
                // R2-23: Clear `truncated` once pruning brings the bucket back under its cap
                // so transient historical churn never permanently marks an IP bucket.
                if bucket.truncated && bucket.intervals.len() < max_intervals {
                    bucket.truncated = false;
                    removed_any = true;
                }
                !bucket.intervals.is_empty()
            });
            !inner.is_empty()
        });

        if removed_any {
            self.dirty = true;
        }
    }

    /// Build an immutable, flat-arena compacted `OCSFEDS1` v3 [`EntityDirectorySnapshot`] with
    /// deterministic SHA-256 content digest. Zero scrubbed or orphaned strings survive into the
    /// snapshot arena.
    pub fn build_snapshot(
        &mut self,
        now_ms: i64,
        erasure_generation: u64,
        revision: String,
    ) -> EntityDirectorySnapshot {
        // Ensure builder state fits safely within the configured byte budget before serializing.
        self.enforce_byte_budget();

        // Initialize `coverage_start_ms` ONCE from creation/ingest clock bounds when dynamic IP
        // leases are first observed: clamp to `[now_ms - retention_ms, now_ms]` (falling back to
        // `now_ms` if only older historical backfilled events were folded) so an arbitrarily old
        // backfilled event (e.g. from 2020) NEVER pulls `coverage_start_ms` backwards across years
        // and disables pre-upgrade segment-scan fallback! Once set, subsequent backfills NEVER
        // move `coverage_start_ms` backwards.
        if self.coverage_start_ms.is_none() {
            let retention_ms = (self.retention_days.max(1) as i64).saturating_mul(MS_PER_DAY);
            let retention_floor = now_ms.saturating_sub(retention_ms);
            let mut saw_dynamic = false;
            let mut min_in_retention: Option<i64> = None;
            for tenant_ips in self.ip_timelines.values() {
                for bucket in tenant_ips.values() {
                    for iv in &bucket.intervals {
                        if iv.is_static() {
                            continue;
                        }
                        saw_dynamic = true;
                        if iv.valid_from_ms >= retention_floor {
                            let cand = iv.valid_from_ms.min(now_ms);
                            min_in_retention = Some(match min_in_retention {
                                Some(cur) => cur.min(cand),
                                None => cand,
                            });
                        }
                    }
                }
            }
            if saw_dynamic {
                self.coverage_start_ms = Some(min_in_retention.unwrap_or(now_ms));
            }
        }

        let est_strings = self
            .total_sids()
            .saturating_mul(2)
            .saturating_add(self.total_sensors().saturating_mul(3))
            .saturating_add(self.total_ips().saturating_mul(2))
            .saturating_add(self.total_directory_profiles().saturating_mul(3));
        let mut arena =
            StringArenaBuilder::with_capacity(est_strings.min(4_000_000), est_strings.saturating_mul(20).min(128 * 1024 * 1024));

        let mut hasher = Sha256Hasher::new();
        hasher.update(b"OCSFEDS1-DIGEST-V1\0");
        hasher.update(&erasure_generation.to_le_bytes());
        hasher.update(&self.pg_user_registry_watermark.0.to_le_bytes());
        hasher.update(&self.pg_user_registry_watermark.1.to_le_bytes());
        match self.coverage_start_ms {
            Some(ts) => {
                hasher.update(&[1u8]);
                hasher.update(&ts.to_le_bytes());
            }
            None => hasher.update(&[0u8]),
        }

        // Source type names (BTreeMap is already sorted)
        hasher.update(&(self.source_type_names.len() as u64).to_le_bytes());
        for (&id, name) in &self.source_type_names {
            hasher.update(&id.to_le_bytes());
            hasher.update(&(name.len() as u32).to_le_bytes());
            hasher.update(name.as_bytes());
        }

        let hash_opt_str = |h: &mut Sha256Hasher, opt: Option<&str>| match opt {
            None => h.update(&[0u8]),
            Some(s) => {
                h.update(&[1u8]);
                h.update(&(s.len() as u32).to_le_bytes());
                h.update(s.as_bytes());
            }
        };

        // Pre-create sorted per-tenant slices covering all tables.
        let mut all_tenants: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for t in self
            .sid_to_user
            .keys()
            .chain(self.directory_profiles.keys())
            .chain(self.sensor_to_host.keys())
            .chain(self.ip_timelines.keys())
        {
            all_tenants.insert(t.as_str());
        }
        let mut tenant_slices: BTreeMap<String, TenantDirectorySlice> = BTreeMap::new();
        for t in all_tenants {
            let t_idx = arena.intern(t);
            tenant_slices.insert(
                t.to_string(),
                TenantDirectorySlice {
                    tenant: t_idx,
                    ..Default::default()
                },
            );
        }

        // 1. SID -> user (sorted deterministically by tenant, sid)
        let mut sid_tenants: Vec<&String> = self.sid_to_user.keys().collect();
        sid_tenants.sort_unstable();
        hasher.update(&(sid_tenants.len() as u64).to_le_bytes());
        for tenant in sid_tenants {
            let inner = &self.sid_to_user[tenant];
            let mut sids: Vec<&String> = inner.keys().collect();
            sids.sort_unstable();
            hasher.update(&(tenant.len() as u32).to_le_bytes());
            hasher.update(tenant.as_bytes());
            hasher.update(&(sids.len() as u64).to_le_bytes());
            let mut out_entries = Vec::with_capacity(sids.len());
            for sid in sids {
                let rec = &inner[sid];
                hasher.update(&(sid.len() as u32).to_le_bytes());
                hasher.update(sid.as_bytes());
                hasher.update(&(rec.username.len() as u32).to_le_bytes());
                hasher.update(rec.username.as_bytes());
                hash_opt_str(&mut hasher, rec.upn.as_deref());
                hash_opt_str(&mut hasher, rec.email.as_deref());
                hash_opt_str(&mut hasher, rec.display_name.as_deref());
                hash_opt_str(&mut hasher, rec.department.as_deref());
                hash_opt_str(&mut hasher, rec.title.as_deref());
                hasher.update(&rec.source_type_id.to_le_bytes());
                hasher.update(&[u8::from(rec.from_directory)]);
                hasher.update(&rec.observed_at_ms.to_le_bytes());

                out_entries.push(SidEntry {
                    key: arena.intern(sid),
                    record: SidBindingRecord {
                        username: arena.intern(&rec.username),
                        upn: arena.intern_opt(rec.upn.as_deref()),
                        email: arena.intern_opt(rec.email.as_deref()),
                        display_name: arena.intern_opt(rec.display_name.as_deref()),
                        department: arena.intern_opt(rec.department.as_deref()),
                        title: arena.intern_opt(rec.title.as_deref()),
                        source_type_id: rec.source_type_id,
                        from_directory: rec.from_directory,
                        observed_at_ms: rec.observed_at_ms,
                    },
                });
            }
            if let Some(slice) = tenant_slices.get_mut(tenant) {
                slice.sid_entries = out_entries;
            }
        }

        // 2. Directory profiles & user_aliases (sorted deterministically)
        let mut directory_profiles: Vec<DirectoryProfileRecord> = Vec::new();
        let mut prof_tenants: Vec<&String> = self.directory_profiles.keys().collect();
        prof_tenants.sort_unstable();
        hasher.update(&(prof_tenants.len() as u64).to_le_bytes());
        for tenant in prof_tenants {
            let list = &self.directory_profiles[tenant];
            let mut sorted_idx: Vec<usize> = (0..list.len()).collect();
            sorted_idx.sort_by(|&a, &b| {
                list[a]
                    .username
                    .to_ascii_lowercase()
                    .cmp(&list[b].username.to_ascii_lowercase())
                    .then_with(|| list[a].external_id.cmp(&list[b].external_id))
            });
            hasher.update(&(tenant.len() as u32).to_le_bytes());
            hasher.update(tenant.as_bytes());
            hasher.update(&(sorted_idx.len() as u64).to_le_bytes());
            let tenant_str_idx = arena.intern(tenant);
            let mut alias_map: BTreeMap<String, u32> = BTreeMap::new();

            // First insert secondary aliases (`upn`, `email`, `external_id`) so primary `username`
            // always has precedence on collision.
            let mut primary_usernames: Vec<(String, u32)> = Vec::with_capacity(sorted_idx.len());
            for idx in sorted_idx {
                let p = &list[idx];
                hasher.update(&(p.username.len() as u32).to_le_bytes());
                hasher.update(p.username.as_bytes());
                hash_opt_str(&mut hasher, p.external_id.as_deref());
                hash_opt_str(&mut hasher, p.upn.as_deref());
                hash_opt_str(&mut hasher, p.email.as_deref());
                hash_opt_str(&mut hasher, p.display_name.as_deref());
                hash_opt_str(&mut hasher, p.department.as_deref());
                hash_opt_str(&mut hasher, p.title.as_deref());

                let prof_id = directory_profiles.len() as u32;
                directory_profiles.push(DirectoryProfileRecord {
                    tenant: tenant_str_idx,
                    external_id: arena.intern_opt(p.external_id.as_deref()),
                    username: arena.intern(&p.username),
                    upn: arena.intern_opt(p.upn.as_deref()),
                    email: arena.intern_opt(p.email.as_deref()),
                    display_name: arena.intern_opt(p.display_name.as_deref()),
                    department: arena.intern_opt(p.department.as_deref()),
                    title: arena.intern_opt(p.title.as_deref()),
                });
                if let Some(ref ext) = p.external_id {
                    alias_map
                        .entry(ext.to_ascii_lowercase())
                        .or_insert(prof_id);
                }
                if let Some(ref upn) = p.upn {
                    alias_map
                        .entry(upn.to_ascii_lowercase())
                        .or_insert(prof_id);
                }
                if let Some(ref email) = p.email {
                    alias_map
                        .entry(email.to_ascii_lowercase())
                        .or_insert(prof_id);
                }
                primary_usernames.push((p.username.to_ascii_lowercase(), prof_id));
            }
            for (uname, prof_id) in primary_usernames {
                alias_map.insert(uname, prof_id);
            }
            if let Some(slice) = tenant_slices.get_mut(tenant) {
                slice.user_aliases = alias_map
                    .into_iter()
                    .map(|(k, profile_idx)| UserAliasEntry {
                        key: arena.intern(&k),
                        profile_idx,
                    })
                    .collect();
            }
        }

        // 3. Sensor -> host & host_fqdn_index (sorted deterministically)
        let mut sensor_tenants: Vec<&String> = self.sensor_to_host.keys().collect();
        sensor_tenants.sort_unstable();
        hasher.update(&(sensor_tenants.len() as u64).to_le_bytes());
        for tenant in sensor_tenants {
            let inner = &self.sensor_to_host[tenant];
            let mut sensors: Vec<&String> = inner.keys().collect();
            sensors.sort_unstable();
            hasher.update(&(tenant.len() as u32).to_le_bytes());
            hasher.update(tenant.as_bytes());
            hasher.update(&(sensors.len() as u64).to_le_bytes());
            let mut out_entries = Vec::with_capacity(sensors.len());
            let mut fqdn_map: HashMap<String, u32> = HashMap::new();
            for sensor_id in sensors {
                let rec = &inner[sensor_id];
                hasher.update(&(sensor_id.len() as u32).to_le_bytes());
                hasher.update(sensor_id.as_bytes());
                hasher.update(&(rec.hostname.len() as u32).to_le_bytes());
                hasher.update(rec.hostname.as_bytes());
                hash_opt_str(&mut hasher, rec.fqdn.as_deref());
                hash_opt_str(&mut hasher, rec.os_name.as_deref());
                hasher.update(&rec.source_type_id.to_le_bytes());
                hasher.update(&rec.observed_at_ms.to_le_bytes());

                let host_idx = arena.intern(&rec.hostname);
                let fqdn_idx = arena.intern_opt(rec.fqdn.as_deref());
                if fqdn_idx != NONE_STR {
                    let short = rec
                        .hostname
                        .split('.')
                        .next()
                        .unwrap_or(&rec.hostname)
                        .to_ascii_lowercase();
                    if !short.is_empty() {
                        fqdn_map.insert(short, fqdn_idx);
                    }
                    fqdn_map.insert(rec.hostname.to_ascii_lowercase(), fqdn_idx);
                }

                out_entries.push(SensorEntry {
                    key: arena.intern(sensor_id),
                    record: SensorBindingRecord {
                        hostname: host_idx,
                        fqdn: fqdn_idx,
                        os_name: arena.intern_opt(rec.os_name.as_deref()),
                        source_type_id: rec.source_type_id,
                        observed_at_ms: rec.observed_at_ms,
                    },
                });
            }
            if let Some(slice) = tenant_slices.get_mut(tenant) {
                slice.sensor_entries = out_entries;
                if !fqdn_map.is_empty() {
                    let mut fqdn_pairs: Vec<(String, u32)> = fqdn_map.into_iter().collect();
                    fqdn_pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    slice.host_fqdn_index = fqdn_pairs
                        .into_iter()
                        .map(|(k, fqdn)| HostFqdnEntry {
                            key: arena.intern(&k),
                            fqdn,
                        })
                        .collect();
                }
            }
        }

        // 4. IP timelines + derived per-source `host_latest_index` and `user_latest_index`
        let mut ip_tenants: Vec<&String> = self.ip_timelines.keys().collect();
        ip_tenants.sort_unstable();
        hasher.update(&(ip_tenants.len() as u64).to_le_bytes());
        for tenant in ip_tenants {
            let inner = &self.ip_timelines[tenant];
            let mut ips: Vec<IpAddr> = inner.keys().copied().collect();
            ips.sort_unstable();
            hasher.update(&(tenant.len() as u32).to_le_bytes());
            hasher.update(tenant.as_bytes());
            hasher.update(&(ips.len() as u64).to_le_bytes());

            let slice = tenant_slices
                .get_mut(tenant)
                .expect("tenant slice pre-initialized");
            let mut tenant_host_by_src: HashMap<String, Vec<LatestLeaseRecord>> = HashMap::new();
            let mut tenant_user_by_src: HashMap<String, Vec<LatestLeaseRecord>> = HashMap::new();

            let mut v4_count = 0usize;
            let mut v6_count = 0usize;
            let mut total_ivs = 0usize;
            for &ip in &ips {
                match ip {
                    IpAddr::V4(_) => v4_count += 1,
                    IpAddr::V6(_) => v6_count += 1,
                }
                total_ivs = total_ivs.saturating_add(inner[&ip].intervals.len());
            }
            slice.ip_v4_buckets.reserve(v4_count);
            slice.ip_v6_buckets.reserve(v6_count);
            slice.ip_intervals.reserve(total_ivs);

            for ip in ips {
                let bucket = &inner[&ip];
                match ip {
                    IpAddr::V4(v4) => {
                        hasher.update(&[4u8]);
                        hasher.update(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        hasher.update(&[6u8]);
                        hasher.update(&v6.octets());
                    }
                }
                hasher.update(&bucket.oldest_retained_ms.to_le_bytes());
                hasher.update(&[u8::from(bucket.truncated)]);
                hasher.update(&(bucket.intervals.len() as u64).to_le_bytes());

                let start = slice.ip_intervals.len() as u32;
                let take_len = bucket.intervals.len().min(u16::MAX as usize);
                for iv in &bucket.intervals {
                    hasher.update(&iv.valid_from_ms.to_le_bytes());
                    hasher.update(&iv.valid_to_ms.to_le_bytes());
                    hash_opt_str(&mut hasher, iv.hostname.as_deref());
                    hash_opt_str(&mut hasher, iv.user.as_deref());
                    hasher.update(&iv.source_type_id.to_le_bytes());
                    hasher.update(&[iv.priority, iv.flags]);
                }

                for iv in bucket.intervals.iter().take(take_len) {
                    let host_idx = arena.intern_opt(iv.hostname.as_deref());
                    let user_idx = arena.intern_opt(iv.user.as_deref());
                    slice.ip_intervals.push(IpLeaseInterval {
                        valid_from_ms: iv.valid_from_ms,
                        valid_to_ms: iv.valid_to_ms,
                        hostname: host_idx,
                        user: user_idx,
                        source_type_id: iv.source_type_id,
                        priority: iv.priority,
                        flags: iv.flags,
                    });

                    let candidate = LatestLeaseRecord {
                        ip,
                        hostname: host_idx,
                        user: user_idx,
                        source_type_id: iv.source_type_id,
                        priority: iv.priority,
                        flags: iv.flags,
                        valid_from_ms: iv.valid_from_ms,
                        valid_to_ms: iv.valid_to_ms,
                    };

                    if let Some(ref host) = iv.hostname {
                        let key = host.to_ascii_lowercase();
                        let by_src = tenant_host_by_src.entry(key).or_default();
                        if let Some(cur) =
                            by_src.iter_mut().find(|r| r.source_type_id == iv.source_type_id)
                        {
                            if (candidate.valid_to_ms, candidate.priority, candidate.valid_from_ms)
                                > (cur.valid_to_ms, cur.priority, cur.valid_from_ms)
                            {
                                *cur = candidate;
                            }
                        } else {
                            by_src.push(candidate);
                        }
                    }

                    if let Some(ref user) = iv.user {
                        let key = user.to_ascii_lowercase();
                        let by_src = tenant_user_by_src.entry(key).or_default();
                        if let Some(cur) =
                            by_src.iter_mut().find(|r| r.source_type_id == iv.source_type_id)
                        {
                            if (candidate.valid_to_ms, candidate.priority, candidate.valid_from_ms)
                                > (cur.valid_to_ms, cur.priority, cur.valid_from_ms)
                            {
                                *cur = candidate;
                            }
                        } else {
                            by_src.push(candidate);
                        }
                    }
                }

                let b_flags = if bucket.truncated || bucket.intervals.len() > take_len {
                    BUCKET_FLAG_TRUNCATED
                } else {
                    0
                };
                match ip {
                    IpAddr::V4(v4) => slice.ip_v4_buckets.push(IpV4Bucket {
                        ip: u32::from(v4),
                        start,
                        len: take_len as u16,
                        flags: b_flags,
                        oldest_retained_ms: bucket.oldest_retained_ms,
                    }),
                    IpAddr::V6(v6) => slice.ip_v6_buckets.push(IpV6Bucket {
                        ip: u128::from(v6),
                        start,
                        len: take_len as u16,
                        flags: b_flags,
                        oldest_retained_ms: bucket.oldest_retained_ms,
                    }),
                }
            }

            if !tenant_host_by_src.is_empty() {
                let mut host_entries: Vec<(String, Vec<LatestLeaseRecord>)> =
                    tenant_host_by_src.into_iter().collect();
                host_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                slice.host_latest_index.reserve(host_entries.len());
                for (host_key, mut recs) in host_entries {
                    recs.sort_unstable_by(|a, b| {
                        b.valid_to_ms
                            .cmp(&a.valid_to_ms)
                            .then_with(|| b.priority.cmp(&a.priority))
                            .then_with(|| a.source_type_id.cmp(&b.source_type_id))
                    });
                    let start = slice.latest_leases.len() as u32;
                    let take_len = recs.len().min(u16::MAX as usize);
                    slice.latest_leases.extend_from_slice(&recs[..take_len]);
                    slice.host_latest_index.push(LatestRangeEntry {
                        key: arena.intern(&host_key),
                        start,
                        len: take_len as u16,
                        _reserved: 0,
                    });
                }
            }

            if !tenant_user_by_src.is_empty() {
                let mut user_entries: Vec<(String, Vec<LatestLeaseRecord>)> =
                    tenant_user_by_src.into_iter().collect();
                user_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                slice.user_latest_index.reserve(user_entries.len());
                for (user_key, mut recs) in user_entries {
                    recs.sort_unstable_by(|a, b| {
                        b.valid_to_ms
                            .cmp(&a.valid_to_ms)
                            .then_with(|| b.priority.cmp(&a.priority))
                            .then_with(|| a.source_type_id.cmp(&b.source_type_id))
                    });
                    let start = slice.latest_leases.len() as u32;
                    let take_len = recs.len().min(u16::MAX as usize);
                    slice.latest_leases.extend_from_slice(&recs[..take_len]);
                    slice.user_latest_index.push(LatestRangeEntry {
                        key: arena.intern(&user_key),
                        start,
                        len: take_len as u16,
                        _reserved: 0,
                    });
                }
            }
        }

        let snapshot_sha256 = hex_encode(&hasher.finalize());
        let (string_bytes, string_offsets) = arena.finish();
        let tenants: Vec<TenantDirectorySlice> = tenant_slices.into_values().collect();

        EntityDirectorySnapshot {
            string_bytes,
            string_offsets,
            directory_profiles,
            tenants,
            source_type_names: self.source_type_names.clone(),
            pg_user_registry_synced_at_ms: self.pg_user_registry_synced_at_ms,
            pg_user_registry_watermark: self.pg_user_registry_watermark,
            built_at_ms: now_ms,
            revision,
            snapshot_sha256,
            erasure_generation,
            coverage_start_ms: self.coverage_start_ms,
        }
    }
}

// =============================================================================
// 7. Wire Codec (`OCSFEDS1`), Atomic Local Persistence & GDPR Scrub Helpers
// =============================================================================

fn zstd_decode_entity_dir_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let cap = max_bytes.min(MAX_ENTITY_DIR_SNAPSHOT_OVERRIDE_BYTES);
    // P3-16: verify Zstd frame magic (`0xFD2FB528` LE) before allocating any decoder/buffer.
    if compressed.len() < ZSTD_FRAME_MAGIC.len() || compressed[..4] != ZSTD_FRAME_MAGIC {
        bail!("corrupt OCSFEDS1 snapshot: missing Zstd frame magic");
    }
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .context("init zstd stream decoder for OCSFEDS1")?;

    // P3-16: decode and validate ONLY the 24-byte OCSFEDS1 header first so bad magic or
    // unsupported future versions fail closed before decompressing up to `cap` bytes!
    let mut hdr = [0u8; 24];
    let mut hdr_read = 0usize;
    while hdr_read < hdr.len() {
        let n = decoder
            .read(&mut hdr[hdr_read..])
            .context("read OCSFEDS1 snapshot header from zstd stream")?;
        if n == 0 {
            bail!(
                "corrupt OCSFEDS1 snapshot: truncated header ({hdr_read} < 24 bytes)"
            );
        }
        hdr_read += n;
    }
    let magic: [u8; 8] = hdr[0..8].try_into().unwrap();
    if magic != ENTITY_DIR_SNAPSHOT_MAGIC {
        bail!(
            "invalid OCSFEDS1 snapshot magic: expected {:?}, got {:?}",
            ENTITY_DIR_SNAPSHOT_MAGIC,
            magic
        );
    }
    let version = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let min_reader_version = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
    if version == 0
        || min_reader_version > ENTITY_DIR_SNAPSHOT_VERSION
        || version > ENTITY_DIR_SNAPSHOT_VERSION
    {
        bail!(
            "EntityDirectorySnapshot format v{version} (min_reader v{min_reader_version}) is unsupported; \
             this build reads v1..=v{ENTITY_DIR_SNAPSHOT_VERSION}"
        );
    }

    let body_cap = cap.saturating_sub(24);
    let mut limited = decoder.take((body_cap as u64).saturating_add(1));
    let mut out = Vec::with_capacity(compressed.len().saturating_mul(3).clamp(24, cap.max(24)));
    out.extend_from_slice(&hdr);
    limited
        .read_to_end(&mut out)
        .context("bounded zstd decode OCSFEDS1 snapshot")?;
    if out.len() > cap {
        record_entity_dir_snapshot_oversize_skip();
        bail!("OCSFEDS1 snapshot decompressed stream exceeded safety cap of {cap} bytes");
    }
    Ok(out)
}

/// Encode an [`EntityDirectorySnapshot`] into compressed `OCSFEDS1` wire bytes using an
/// explicit wire version (`2` for N-1 v2.6.1 compatibility, or `3` for compact flat-arena wire).
pub fn encode_entity_directory_snapshot_bytes_with_version(
    snap: &EntityDirectorySnapshot,
    wire_version: u32,
) -> Result<Vec<u8>> {
    let max_bytes = configured_entity_dir_snapshot_max_bytes();
    let bincode_opts = bincode::options()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(max_bytes as u64);
    let (version, min_reader_version, body) = match wire_version {
        ENTITY_DIR_SNAPSHOT_VERSION => {
            let body = bincode_opts
                .serialize(snap)
                .context("bincode-serialize EntityDirectorySnapshot v3")?;
            (
                ENTITY_DIR_SNAPSHOT_VERSION,
                ENTITY_DIR_MIN_READER_VERSION,
                body,
            )
        }
        2 => {
            let v2 = snap.to_v2();
            let body = bincode_opts
                .serialize(&v2)
                .context("bincode-serialize EntityDirectorySnapshot v2")?;
            (2u32, 2u32, body)
        }
        other => bail!(
            "unsupported OCSFEDS1 wire encode version v{other}; supported write versions are v2 and v3"
        ),
    };
    let raw_len = 24usize.saturating_add(body.len());
    if raw_len > max_bytes {
        bail!(
            "EntityDirectorySnapshot uncompressed size {raw_len} exceeds cap {max_bytes}"
        );
    }

    let mut raw = Vec::with_capacity(raw_len);
    raw.extend_from_slice(&ENTITY_DIR_SNAPSHOT_MAGIC);
    raw.extend_from_slice(&version.to_le_bytes());
    raw.extend_from_slice(&min_reader_version.to_le_bytes());
    raw.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&body).to_le_bytes());
    raw.extend_from_slice(&body);

    let compressed = zstd::bulk::compress(&raw, ENTITY_DIR_ZSTD_LEVEL)
        .context("zstd-3 compress EntityDirectorySnapshot")?;
    if compressed.len() > max_bytes {
        bail!(
            "EntityDirectorySnapshot compressed size {} exceeds cap {max_bytes}",
            compressed.len()
        );
    }
    Ok(compressed)
}

/// Encode an [`EntityDirectorySnapshot`] into compressed `OCSFEDS1` wire bytes:
/// Zstd-3 wrapping `[magic:8][version:u32][min_reader_version:u32][xxh3_64:u64][bincode]`.
///
/// Defaults to wire version `2` (N-1 rollback safe for `v2.6.1` nodes) while keeping the
/// compact flat-string-arena v3 layout in memory; set `NANO_ENTITY_DIR_WIRE_VERSION=3` to
/// opt into v3 wire format once all readers support v3.
pub fn encode_entity_directory_snapshot_bytes(snap: &EntityDirectorySnapshot) -> Result<Vec<u8>> {
    encode_entity_directory_snapshot_bytes_with_version(snap, configured_entity_dir_wire_version())
}

/// Decode a compressed `OCSFEDS1` [`EntityDirectorySnapshot`] using an explicit maximum
/// compressed/uncompressed byte cap (`v1`, `v2`, and `v3` supported; `v1`/`v2` are compacted into
/// `v3` on load).
pub fn decode_entity_directory_snapshot_bytes_with_cap(
    compressed: &[u8],
    max_uncompressed_bytes: usize,
) -> Result<EntityDirectorySnapshot> {
    let cap = max_uncompressed_bytes.min(MAX_ENTITY_DIR_SNAPSHOT_OVERRIDE_BYTES);
    if compressed.len() > cap {
        record_entity_dir_snapshot_oversize_skip();
        bail!(
            "EntityDirectorySnapshot compressed size {} exceeds cap {cap}",
            compressed.len()
        );
    }
    let raw = zstd_decode_entity_dir_bounded(compressed, cap)?;
    let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let expected_xxh3 = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let body = &raw[24..];
    let actual_xxh3 = xxhash_rust::xxh3::xxh3_64(body);
    if actual_xxh3 != expected_xxh3 {
        bail!(
            "corrupt OCSFEDS1 snapshot: xxh3_64 mismatch (expected {expected_xxh3:#018x}, actual {actual_xxh3:#018x})"
        );
    }

    let bincode_opts = bincode::options()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(cap as u64);
    let snap: EntityDirectorySnapshot = match version {
        1 => {
            let v1: EntityDirectorySnapshotV1 = bincode_opts
                .deserialize(body)
                .context("bincode-deserialize EntityDirectorySnapshot v1")?;
            let v2: EntityDirectorySnapshotV2 = v1.into();
            v2.validate_indices()?;
            v2.into()
        }
        2 => {
            let v2: EntityDirectorySnapshotV2 = bincode_opts
                .deserialize(body)
                .context("bincode-deserialize EntityDirectorySnapshot v2")?;
            v2.validate_indices()?;
            v2.into()
        }
        ENTITY_DIR_SNAPSHOT_VERSION => bincode_opts
            .deserialize(body)
            .context("bincode-deserialize EntityDirectorySnapshot v3")?,
        other => bail!(
            "EntityDirectorySnapshot format v{other} is unsupported; this build reads v1..=v{ENTITY_DIR_SNAPSHOT_VERSION}"
        ),
    };
    snap.validate_after_decode()?;
    Ok(snap)
}

/// Decode a compressed `OCSFEDS1` [`EntityDirectorySnapshot`] with an explicit byte cap,
/// returning `Result<EntityDirectorySnapshot, String>`.
pub fn decode_entity_directory_snapshot_with_cap(
    bytes: &[u8],
    max_uncompressed_bytes: usize,
) -> std::result::Result<EntityDirectorySnapshot, String> {
    decode_entity_directory_snapshot_bytes_with_cap(bytes, max_uncompressed_bytes)
        .map_err(|e| format!("{e:#}"))
}

/// Decode a compressed `OCSFEDS1` [`EntityDirectorySnapshot`] with bounded Zstd decompression
/// (`configured_entity_dir_snapshot_max_bytes()`), header/version checks, `xxh3_64` verification,
/// bounded `bincode` deserialization, and fail-closed structural index validation.
pub fn decode_entity_directory_snapshot_bytes(compressed: &[u8]) -> Result<EntityDirectorySnapshot> {
    decode_entity_directory_snapshot_bytes_with_cap(
        compressed,
        configured_entity_dir_snapshot_max_bytes(),
    )
}

/// Atomically persist an [`EntityDirectorySnapshot`] to `<dir>/entity_dir.snap` via
/// temp file + `fsync` + atomic rename + parent directory `fsync`.
pub fn save_entity_directory_snapshot(
    dir: &Path,
    snap: &EntityDirectorySnapshot,
) -> Result<PathBuf> {
    fs::create_dir_all(dir)
        .with_context(|| format!("create entity directory dir {}", dir.display()))?;
    let compressed = encode_entity_directory_snapshot_bytes(snap)?;
    let target = dir.join(ENTITY_DIR_DEFAULT_FILE_NAME);
    let seq = ENTITY_DIR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{ENTITY_DIR_DEFAULT_FILE_NAME}.tmp.{}.{seq}",
        std::process::id()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&compressed)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("write temp entity dir snapshot {}", tmp.display()));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| {
            format!(
                "rename entity dir snapshot {} -> {}",
                tmp.display(),
                target.display()
            )
        });
    }
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(target)
}

/// Load `<dir>/entity_dir.snap` if present (`Ok(None)` when absent; fails closed on oversize,
/// unreadable, or corrupt snapshots).
pub fn load_entity_directory_snapshot(dir: &Path) -> Result<Option<EntityDirectorySnapshot>> {
    let path = dir.join(ENTITY_DIR_DEFAULT_FILE_NAME);
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("stat entity dir snapshot {}", path.display()))
        }
    };
    let max_bytes = configured_entity_dir_snapshot_max_bytes();
    if meta.len() > max_bytes as u64 {
        bail!(
            "entity dir snapshot {} size {} exceeds cap {max_bytes}",
            path.display(),
            meta.len()
        );
    }
    let compressed = fs::read(&path)
        .with_context(|| format!("read entity dir snapshot {}", path.display()))?;
    let snap = decode_entity_directory_snapshot_bytes_with_cap(&compressed, max_bytes)
        .with_context(|| format!("decode entity dir snapshot {}", path.display()))?;
    Ok(Some(snap))
}

/// Scrub an immutable [`EntityDirectorySnapshot`] fail-closed under GDPR Art. 17, recompacting the
/// string pool so zero matched bytes survive and bumping `erasure_generation`.
pub fn scrub_entity_directory_snapshot_with<F>(
    snap: &EntityDirectorySnapshot,
    new_erasure_generation: u64,
    value_matches: F,
) -> (EntityDirectorySnapshot, usize)
where
    F: Fn(&str, &str) -> bool,
{
    let mut builder = EntityDirectoryBuilder::from_snapshot(snap, DEFAULT_ENTITY_DIR_RETENTION_DAYS);
    let removed = builder.scrub_gdpr_with(value_matches);
    let base_rev = snap.revision().trim_end_matches("-gdpr");
    let rev = if base_rev.is_empty() {
        format!("gdpr-g{new_erasure_generation}")
    } else {
        format!("{base_rev}-gdpr")
    };
    let scrubbed = builder.build_snapshot(snap.built_at_ms(), new_erasure_generation, rev);
    (scrubbed, removed)
}

/// Encode an empty scrubbed `OCSFEDS1` snapshot carrying `erasure_generation` (for GDPR full-clear
/// object-store markers).
pub fn encode_empty_scrubbed_entity_directory_bytes(erasure_generation: u64) -> Result<Vec<u8>> {
    let mut builder = EntityDirectoryBuilder::new(DEFAULT_ENTITY_DIR_RETENTION_DAYS);
    let now_ms = chrono::Utc::now().timestamp_millis();
    let snap = builder.build_snapshot(
        now_ms,
        erasure_generation,
        format!("gdpr-empty-g{erasure_generation}"),
    );
    encode_entity_directory_snapshot_bytes(&snap)
}

// =============================================================================
// 8. Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_ip_sidecar(
        seg_id: &str,
        tenant: &str,
        src_id: u16,
        src_name: &str,
        intervals: Vec<IdentityIpIntervalObservation>,
    ) -> SegmentIdentitySidecar {
        let min_ts = intervals.iter().map(|i| i.valid_from_ms).min().unwrap_or(0);
        let max_ts = intervals.iter().map(|i| i.valid_to_ms).max().unwrap_or(0);
        let mut source_type_names = BTreeMap::new();
        source_type_names.insert(src_id, src_name.to_string());
        SegmentIdentitySidecar {
            segment_id: seg_id.to_string(),
            tenant_id: tenant.to_string(),
            min_event_time_ms: min_ts,
            max_event_time_ms: max_ts,
            source_type_names,
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals: intervals,
        }
    }

    #[test]
    fn key_helpers_format_with_and_without_prefix() {
        assert_eq!(entity_dir_object_key(""), "entity_directory/entity_dir.snap");
        assert_eq!(
            entity_dir_object_key("/tenant-a/"),
            "tenant-a/entity_directory/entity_dir.snap"
        );
        assert_eq!(entity_dir_gen_marker_key(""), "entity_directory/entity_dir.gen");
        assert_eq!(
            entity_dir_gen_marker_key("prod/s3"),
            "prod/s3/entity_directory/entity_dir.gen"
        );
        assert_eq!(entity_dir_delta_prefix(""), "entity_directory/delta/");
        assert_eq!(
            entity_dir_delta_key("prod", 7, "L2_Seg/01!"),
            "prod/entity_directory/delta/g7_l2_seg-01.idl"
        );
    }

    #[test]
    fn sidecar_ocsfidl1_roundtrip_and_bitflip_rejected() {
        let mut source_type_names = BTreeMap::new();
        source_type_names.insert(10, "windows_dhcp".to_string());
        source_type_names.insert(20, "crowdstrike_edr".to_string());
        let sidecar = SegmentIdentitySidecar {
            segment_id: "seg-idl-001".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            min_event_time_ms: 1_760_000_000_000,
            max_event_time_ms: 1_760_003_600_000,
            source_type_names,
            sid_bindings: vec![IdentitySidObservation {
                sid: "S-1-5-21-100-200-300-1001".to_string(),
                username: "jdoe".to_string(),
                upn: Some("jdoe@corp.local".to_string()),
                email: Some("jdoe@example.com".to_string()),
                source_type_id: 20,
                observed_at_ms: 1_760_000_500_000,
            }],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "aid-99aabbcc".to_string(),
                hostname: "wkstn-01.corp.local".to_string(),
                fqdn: Some("wkstn-01.corp.local".to_string()),
                os_name: Some("Windows 11".to_string()),
                source_type_id: 20,
                observed_at_ms: 1_760_001_000_000,
            }],
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
                    hostname: Some("wkstn-01".to_string()),
                    user: Some("jdoe".to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: 1_760_000_000_000,
                    valid_to_ms: 1_760_003_600_000,
                },
                IdentityIpIntervalObservation {
                    ip: IpAddr::V6("2001:db8:cafe::42".parse::<Ipv6Addr>().unwrap()),
                    hostname: Some("ipv6-host".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 20,
                    valid_from_ms: 1_760_000_100_000,
                    valid_to_ms: 1_760_000_200_000,
                },
            ],
        };
        assert!(!sidecar.is_empty());

        let encoded = encode_identity_sidecar_zstd(&sidecar).expect("encode OCSFIDL1");
        let decoded = decode_identity_sidecar_zstd(&encoded).expect("decode OCSFIDL1");
        assert_eq!(decoded, sidecar);

        // Single-bit flip in compressed bytes must fail closed.
        for idx in [0, encoded.len() / 2, encoded.len() - 1] {
            let mut flipped = encoded.clone();
            flipped[idx] ^= 0x01;
            assert!(
                decode_identity_sidecar_zstd(&flipped).is_err(),
                "bit flip at byte {idx} must be rejected"
            );
        }

        // Uncompressed body bit flip re-compressed must fail xxh3_64 check.
        let mut raw = zstd_decode_stream_bounded(&encoded, MAX_DECOMPRESSED_CHUNK_BYTES).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x80;
        let recompressed = zstd::bulk::compress(&raw, 6).unwrap();
        let err = decode_identity_sidecar_zstd(&recompressed).unwrap_err();
        assert!(err.to_string().contains("xxh3_64 mismatch"), "err={err}");
    }

    #[test]
    fn time_versioned_ip_resolution_across_3_rotating_dhcp_eras_and_coalescing() {
        let base = 1_760_000_000_000i64;
        let h = 3_600_000i64;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 10, 1, 50));

        let mut builder = EntityDirectoryBuilder::new(30);

        // Era 1: [base, base + 2h] split across two segments 30m apart -> must coalesce into 1 interval!
        let s1a = make_ip_sidecar(
            "s1a",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("host-era-1".to_string()),
                user: Some("alice".to_string()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base,
                valid_to_ms: base + 30 * 60_000,
            }],
        );
        let s1b = make_ip_sidecar(
            "s1b",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("host-era-1".to_string()),
                user: Some("alice".to_string()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + 60 * 60_000,
                valid_to_ms: base + 2 * h,
            }],
        );
        // Era 2: [base + 4h, base + 6h] -> host-era-2
        let s2 = make_ip_sidecar(
            "s2",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("host-era-2".to_string()),
                user: Some("bob".to_string()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + 4 * h,
                valid_to_ms: base + 6 * h,
            }],
        );
        // Era 3: [base + 8h, base + 10h] -> host-era-3
        let s3 = make_ip_sidecar(
            "s3",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("host-era-3".to_string()),
                user: Some("carol".to_string()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + 8 * h,
                valid_to_ms: base + 10 * h,
            }],
        );

        builder.fold_sidecar(&s1a);
        builder.fold_sidecar(&s1b);
        builder.fold_sidecar(&s2);
        builder.fold_sidecar(&s3);
        assert!(builder.is_dirty());
        builder.clear_dirty();

        // Folding the exact same sidecar again MUST be idempotent and not dirty!
        builder.fold_sidecar(&s2);
        assert!(!builder.is_dirty(), "idempotent refold must not set dirty");

        let snap = builder.build_snapshot(base + 11 * h, 1, "r1".to_string());
        let t_slice = snap.tenant_slice("tenant-a").expect("tenant-a");
        assert_eq!(
            EntityDirectorySnapshot::bucket_view(t_slice, ip)
                .unwrap()
                .intervals
                .len(),
            3
        );

        // Delayed event from Era 1 (including IPv4-mapped IPv6 `::ffff:10.10.1.50`!)
        let r1 = snap.lookup_ip_at(
            "tenant-a",
            "::ffff:10.10.1.50",
            base + 45 * 60_000,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        );
        match r1 {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.ip, "10.10.1.50");
                assert_eq!(lease.hostname.as_deref(), Some("host-era-1"));
                assert_eq!(lease.user.as_deref(), Some("alice"));
                assert_eq!(lease.source.as_deref(), Some("dhcp"));
            }
            other => panic!("expected Era 1 hit, got {other:?}"),
        }

        // Event during Era 2
        let r2 = snap.lookup_ip_at(
            "tenant-a",
            "10.10.1.50",
            base + 5 * h,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        );
        match r2 {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("host-era-2"));
                assert_eq!(lease.user.as_deref(), Some("bob"));
            }
            other => panic!("expected Era 2 hit, got {other:?}"),
        }

        // Event during Era 3 + carry-forward 1h after Era 3
        let r3 = snap.lookup_ip_at(
            "tenant-a",
            "10.10.1.50",
            base + 11 * h,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        );
        match r3 {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("host-era-3"));
                assert_eq!(lease.user.as_deref(), Some("carol"));
            }
            other => panic!("expected Era 3 hit, got {other:?}"),
        }

        // Beyond max_lease_age_ms (25h after Era 3 ended) -> Miss { fallback_required: false }
        let r_expired = snap.lookup_ip_at(
            "tenant-a",
            "10.10.1.50",
            base + 35 * h,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        );
        assert_eq!(
            r_expired,
            EntityIpLookupResult::Miss {
                fallback_required: false
            }
        );

        // Export priority-resolved leases for DuckDB ASOF JOIN: strictly non-overlapping & sorted.
        let exported = snap.export_priority_resolved_leases(
            "tenant-a",
            base,
            base + 12 * h,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        );
        assert_eq!(exported.len(), 3);
        assert_eq!(exported[0].hostname, "host-era-1");
        assert_eq!(exported[1].hostname, "host-era-2");
        assert_eq!(exported[2].hostname, "host-era-3");
        assert!(exported[0].valid_to_ms < exported[1].lease_start_ms);
        assert!(exported[1].valid_to_ms < exported[2].lease_start_ms);
    }

    #[test]
    fn coalescing_never_bridges_across_intervening_higher_or_equal_priority_conflict() {
        let base = 1_760_000_000_000i64;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1));
        let mut builder = EntityDirectoryBuilder::new(30);

        // Intervening host-B DHCP lease between two host-A leases separated by only 30 min.
        let sc = make_ip_sidecar(
            "seg-conflict",
            "tenant-a",
            10,
            "dhcp",
            vec![
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("host-a".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base,
                    valid_to_ms: base + 10 * 60_000,
                },
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("host-b".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base + 15 * 60_000,
                    valid_to_ms: base + 25 * 60_000,
                },
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("host-a".to_string()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: base + 30 * 60_000,
                    valid_to_ms: base + 40 * 60_000,
                },
            ],
        );
        builder.fold_sidecar(&sc);
        let snap = builder.build_snapshot(base + 50 * 60_000, 1, "r1".to_string());
        let t_slice = snap.tenant_slice("tenant-a").expect("tenant-a");
        assert_eq!(
            EntityDirectorySnapshot::bucket_view(t_slice, ip)
                .unwrap()
                .intervals
                .len(),
            3,
            "must NOT coalesce host-a across intervening host-b of >= priority"
        );
        match snap.lookup_ip_at("tenant-a", "10.50.0.1", base + 20 * 60_000, 3_600_000, None) {
            EntityIpLookupResult::Hit(lease) => assert_eq!(lease.hostname.as_deref(), Some("host-b")),
            other => panic!("expected host-b during conflict window, got {other:?}"),
        }
    }

    #[test]
    fn rbac_filters_before_priority_and_sets_fallback_required_on_denied_or_truncated() {
        let base = 1_760_000_000_000i64;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 7));
        let mut builder = EntityDirectoryBuilder::new(30).with_caps(1000, 2, 1000, 1000, 1000);

        // DHCP (source 10, prio 4) + EDR (source 20, prio 3) overlapping at [base, base + 1h]
        // for the SAME machine (`wkstn-07` shortname vs `wkstn-07.corp.local` FQDN) so same-machine
        // DHCP+EDR does NOT trip overlapping-RFC1918 ambiguity, while DHCP beats EDR when unrestricted
        // and RBAC denying DHCP falls back to the allowed EDR lease!
        builder.fold_sidecar(&make_ip_sidecar(
            "s-dhcp",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("wkstn-07".to_string()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base,
                valid_to_ms: base + 3_600_000,
            }],
        ));
        builder.fold_sidecar(&make_ip_sidecar(
            "s-edr",
            "tenant-a",
            20,
            "edr",
            vec![IdentityIpIntervalObservation {
                ip,
                hostname: Some("wkstn-07.corp.local".to_string()),
                user: Some("edr-user".to_string()),
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                source_type_id: 20,
                valid_from_ms: base,
                valid_to_ms: base + 3_600_000,
            }],
        ));
        let snap = builder.build_snapshot(base + 3_600_000, 1, "r1".to_string());

        // Unrestricted -> DHCP (prio 4, source 10) beats EDR (prio 3, source 20)
        match snap.lookup_ip_at("tenant-a", "10.99.1.7", base + 60_000, 3_600_000, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("wkstn-07"));
                assert_eq!(l.source_type_id, 10);
                assert_eq!(l.priority, ENTITY_DIR_PRIORITY_DHCP);
            }
            other => panic!("expected DHCP lease on same-machine wkstn-07, got {other:?}"),
        }

        // RBAC allows ONLY source 20 (denies DHCP 10) -> MUST fall back to allowed EDR lease!
        let rbac_edr_only = RbacScope::for_tenant_allowlist("tenant-a", vec![20]);
        match snap.lookup_ip_at(
            "tenant-a",
            "10.99.1.7",
            base + 60_000,
            3_600_000,
            Some(&rbac_edr_only),
        ) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("wkstn-07.corp.local"));
                assert_eq!(l.user.as_deref(), Some("edr-user"));
                assert_eq!(l.source_type_id, 20);
            }
            other => panic!("denied DHCP must never mask allowed EDR lease, got {other:?}"),
        }

        // RBAC denies BOTH 10 and 20 -> Miss { fallback_required: true }!
        let rbac_other = RbacScope::for_tenant_allowlist("tenant-a", vec![99]);
        assert_eq!(
            snap.lookup_ip_at("tenant-a", "10.99.1.7", base + 60_000, 3_600_000, Some(&rbac_other)),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );

        // Static asset (source_type_id = 0) MUST be denied when source restriction is active.
        let mut b_static = EntityDirectoryBuilder::new(30);
        b_static.apply_pg_static_assets(
            "tenant-a",
            vec![PgAssetIpInput {
                ip: "10.99.1.8".to_string(),
                hostname: "static-srv".to_string(),
            }],
            base,
        );
        let snap_static = b_static.build_snapshot(base, 1, "r1".to_string());
        assert!(matches!(
            snap_static.lookup_ip_at("tenant-a", "10.99.1.8", base, 3_600_000, None),
            EntityIpLookupResult::Hit(_)
        ));
        assert_eq!(
            snap_static.lookup_ip_at(
                "tenant-a",
                "10.99.1.8",
                base,
                3_600_000,
                Some(&rbac_edr_only),
            ),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );

        // Truncated timeline: 3 intervals into cap=2 drops Era 1 -> lookup before oldest_retained_ms
        // MUST return Miss { fallback_required: true }!
        let mut b_trunc = EntityDirectoryBuilder::new(30).with_caps(1000, 2, 1000, 1000, 1000);
        for era in 0..3i64 {
            let t0 = base + era * 10 * 3_600_000;
            b_trunc.fold_sidecar(&make_ip_sidecar(
                &format!("s-{era}"),
                "tenant-a",
                10,
                "dhcp",
                vec![IdentityIpIntervalObservation {
                    ip,
                    hostname: Some(format!("h-{era}")),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: t0,
                    valid_to_ms: t0 + 3_600_000,
                }],
            ));
        }
        let snap_trunc = b_trunc.build_snapshot(base + 30 * 3_600_000, 1, "r1".to_string());
        assert_eq!(
            snap_trunc.lookup_ip_at("tenant-a", "10.99.1.7", base + 1_000, 3_600_000, None),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );
    }

    #[test]
    fn strict_multi_tenant_isolation_and_pg_user_registry_sync() {
        let now = 1_760_000_000_000i64;
        let mut builder = EntityDirectoryBuilder::new(30);

        builder.apply_pg_user_registry(
            "tenant-a",
            vec![PgUserRegistryInput {
                external_id: Some("s-1-5-21-111-222-333-500".to_string()),
                username: "alice".to_string(),
                upn: Some("alice@tenant-a.corp".to_string()),
                email: Some("alice@tenant-a.com".to_string()),
                display_name: Some("Alice A".to_string()),
                department: Some("SecOps".to_string()),
                title: Some("Lead Hunter".to_string()),
            }],
            (100, 42),
            now,
        );
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-ta".to_string(),
            tenant_id: "tenant-a".to_string(),
            min_event_time_ms: now - 10_000,
            max_event_time_ms: now,
            source_type_names: BTreeMap::from([(20u16, "edr".to_string())]),
            sid_bindings: vec![],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "SENSOR-AAA".to_string(),
                hostname: "wkstn-a".to_string(),
                fqdn: Some("wkstn-a.tenant-a.local".to_string()),
                os_name: Some("Linux".to_string()),
                source_type_id: 20,
                observed_at_ms: now,
            }],
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                hostname: Some("wkstn-a".to_string()),
                user: Some("alice".to_string()),
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                source_type_id: 20,
                valid_from_ms: now - 10_000,
                valid_to_ms: now,
            }],
        });

        let snap = builder.build_snapshot(now, 1, "r1".to_string());
        assert_eq!(snap.pg_user_registry_watermark(), (100, 42));
        assert_eq!(snap.pg_user_registry_synced_at_ms(), Some(now));

        // Tenant A resolves SID, sensor, profile aliases (username/UPN/email/external_id), IP, host, user
        let sid_a = snap
            .lookup_sid("tenant-a", "  s-1-5-21-111-222-333-500 ")
            .expect("SID in tenant-a");
        assert_eq!(sid_a.username, "alice");
        assert_eq!(sid_a.department.as_deref(), Some("SecOps"));

        for alias in [
            "ALICE",
            "alice@tenant-a.corp",
            "alice@tenant-a.com",
            "S-1-5-21-111-222-333-500",
        ] {
            let prof = snap
                .lookup_user_profile("tenant-a", alias)
                .unwrap_or_else(|| panic!("profile lookup failed for alias {alias}"));
            assert_eq!(prof.username, "alice");
            assert_eq!(prof.title.as_deref(), Some("Lead Hunter"));
        }

        let sensor_a = snap.lookup_sensor("tenant-a", "sensor-aaa").expect("sensor-a");
        assert_eq!(sensor_a.hostname, "wkstn-a");
        assert_eq!(sensor_a.fqdn.as_deref(), Some("wkstn-a.tenant-a.local"));

        // Lease also inherits FQDN from sensor binding!
        let host_latest = snap
            .lookup_host_latest("tenant-a", "WKSTN-A", None)
            .expect("host latest");
        assert_eq!(host_latest.ip, "10.1.2.3");
        assert_eq!(host_latest.fqdn.as_deref(), Some("wkstn-a.tenant-a.local"));
        assert!(snap.lookup_user_latest("tenant-a", "ALICE", None).is_some());

        // Tenant B MUST see ZERO leakage from Tenant A!
        assert!(snap.lookup_sid("tenant-b", "S-1-5-21-111-222-333-500").is_none());
        assert!(snap.lookup_sensor("tenant-b", "sensor-aaa").is_none());
        assert!(snap.lookup_user_profile("tenant-b", "alice").is_none());
        assert!(snap.lookup_host_latest("tenant-b", "wkstn-a", None).is_none());
        assert!(snap.lookup_user_latest("tenant-b", "alice", None).is_none());
        assert_eq!(
            snap.lookup_ip_at("tenant-b", "10.1.2.3", now, 3_600_000, None),
            EntityIpLookupResult::Miss {
                fallback_required: false
            }
        );
        assert!(snap
            .export_priority_resolved_leases("tenant-b", now - 20_000, now, 3_600_000, None)
            .is_empty());
    }

    #[test]
    fn gdpr_scrub_removes_all_matches_and_compacts_string_pool_with_zero_traces() {
        let now = 1_760_000_000_000i64;
        let mut builder = EntityDirectoryBuilder::new(30);

        builder.apply_pg_user_registry(
            "tenant-a",
            vec![
                PgUserRegistryInput {
                    external_id: Some("S-1-5-21-999-1001".to_string()),
                    username: "doomed_user".to_string(),
                    upn: Some("doomed_user@corp.test".to_string()),
                    email: Some("doomed@secret.invalid".to_string()),
                    display_name: Some("Doomed Subject".to_string()),
                    department: Some("Finance".to_string()),
                    title: Some("Analyst".to_string()),
                },
                PgUserRegistryInput {
                    external_id: Some("S-1-5-21-999-1002".to_string()),
                    username: "safe_user".to_string(),
                    upn: Some("safe_user@corp.test".to_string()),
                    email: Some("safe@corp.test".to_string()),
                    display_name: Some("Safe User".to_string()),
                    department: Some("Eng".to_string()),
                    title: Some("SRE".to_string()),
                },
            ],
            (1, 2),
            now,
        );
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-gdpr".to_string(),
            tenant_id: "tenant-a".to_string(),
            min_event_time_ms: now - 5_000,
            max_event_time_ms: now,
            source_type_names: BTreeMap::from([(10u16, "dhcp".to_string())]),
            sid_bindings: vec![],
            sensor_bindings: vec![
                IdentitySensorObservation {
                    sensor_id: "sensor-doomed-99".to_string(),
                    hostname: "doomed-laptop.corp.test".to_string(),
                    fqdn: Some("doomed-laptop.corp.test".to_string()),
                    os_name: Some("macOS".to_string()),
                    source_type_id: 10,
                    observed_at_ms: now,
                },
                IdentitySensorObservation {
                    sensor_id: "sensor-safe-01".to_string(),
                    hostname: "safe-box".to_string(),
                    fqdn: None,
                    os_name: None,
                    source_type_id: 10,
                    observed_at_ms: now,
                },
            ],
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 77, 77, 77)),
                    hostname: Some("doomed-laptop".to_string()),
                    user: Some("doomed_user".to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: now - 5_000,
                    valid_to_ms: now,
                },
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 88, 88, 88)),
                    hostname: Some("safe-box".to_string()),
                    user: Some("safe_user".to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: now - 5_000,
                    valid_to_ms: now,
                },
            ],
        });

        let snap = builder.build_snapshot(now, 1, "rev-1".to_string());
        let (scrubbed, removed) = scrub_entity_directory_snapshot_with(&snap, 2, |tenant, val| {
            tenant == "tenant-a"
                && (val.to_ascii_lowercase().contains("doomed") || val == "10.77.77.77")
        });
        assert!(removed >= 4, "expected SID + profile + sensor + IP removed, got {removed}");
        assert_eq!(scrubbed.erasure_generation(), 2);

        // Matched subject completely gone across all lookup surfaces
        assert!(scrubbed.lookup_sid("tenant-a", "S-1-5-21-999-1001").is_none());
        assert!(scrubbed.lookup_user_profile("tenant-a", "doomed_user").is_none());
        assert!(scrubbed.lookup_user_profile("tenant-a", "doomed@secret.invalid").is_none());
        assert!(scrubbed.lookup_sensor("tenant-a", "sensor-doomed-99").is_none());
        assert!(scrubbed.lookup_host_latest("tenant-a", "doomed-laptop", None).is_none());
        assert!(scrubbed.lookup_user_latest("tenant-a", "doomed_user", None).is_none());
        assert_eq!(
            scrubbed.lookup_ip_at("tenant-a", "10.77.77.77", now, 3_600_000, None),
            EntityIpLookupResult::Miss {
                fallback_required: false
            }
        );

        // Unrelated subject intact!
        assert_eq!(
            scrubbed.lookup_sid("tenant-a", "S-1-5-21-999-1002").unwrap().username,
            "safe_user"
        );
        assert_eq!(
            scrubbed.lookup_sensor("tenant-a", "sensor-safe-01").unwrap().hostname,
            "safe-box"
        );
        assert!(matches!(
            scrubbed.lookup_ip_at("tenant-a", "10.88.88.88", now, 3_600_000, None),
            EntityIpLookupResult::Hit(_)
        ));

        // ZERO residual bytes of scrubbed subject anywhere in compacted string arena or wire body!
        for idx in 0..scrubbed.num_strings() {
            let s = scrubbed.get_str(idx as u32).unwrap_or("");
            assert!(
                !s.to_ascii_lowercase().contains("doomed"),
                "scrubbed string leaked in arena: {s:?}"
            );
        }
        assert!(
            !scrubbed
                .string_bytes
                .windows(6)
                .any(|w| w.eq_ignore_ascii_case(b"doomed")),
            "scrubbed bytes leaked in string_bytes"
        );
        let encoded = encode_entity_directory_snapshot_bytes(&scrubbed).unwrap();
        let raw_uncompressed =
            zstd_decode_entity_dir_bounded(&encoded, MAX_ENTITY_DIR_SNAPSHOT_BYTES).unwrap();
        assert!(
            !raw_uncompressed.windows(6).any(|w| w.eq_ignore_ascii_case(b"doomed")),
            "scrubbed bytes must NEVER appear in uncompressed OCSFEDS1 wire body!"
        );
    }

    #[test]
    fn snapshot_ocsfeds1_roundtrip_atomic_persistence_and_corruption_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(load_entity_directory_snapshot(tmp.path()).unwrap().is_none());

        let now = 1_760_000_000_000i64;
        let mut builder = EntityDirectoryBuilder::new(30);
        builder.fold_sidecar(&make_ip_sidecar(
            "seg-1",
            "default",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25)),
                hostname: Some("printer-01".to_string()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: now - 1_000,
                valid_to_ms: now,
            }],
        ));
        let snap = builder.build_snapshot(now, 5, "rev-5".to_string());

        let path = save_entity_directory_snapshot(tmp.path(), &snap).unwrap();
        assert_eq!(path, tmp.path().join(ENTITY_DIR_DEFAULT_FILE_NAME));
        let loaded = load_entity_directory_snapshot(tmp.path())
            .unwrap()
            .expect("loaded snapshot");
        assert_eq!(loaded.snapshot_sha256(), snap.snapshot_sha256());
        assert_eq!(loaded.erasure_generation(), 5);
        assert_eq!(loaded.revision(), "rev-5");
        assert_eq!(loaded.total_entries(), snap.total_entries());

        // Single-bit flip in compressed file fails closed!
        let bytes = fs::read(&path).unwrap();
        for idx in [0, bytes.len() / 2, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[idx] ^= 0x01;
            assert!(
                decode_entity_directory_snapshot_bytes(&bad).is_err(),
                "bit flip at {idx} must be rejected"
            );
        }

        // Uncompressed body bit flip fails xxh3_64 check!
        let mut raw = zstd_decode_entity_dir_bounded(&bytes, MAX_ENTITY_DIR_SNAPSHOT_BYTES).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x04;
        let bad_zstd = zstd::bulk::compress(&raw, 3).unwrap();
        let err = decode_entity_directory_snapshot_bytes(&bad_zstd).unwrap_err();
        assert!(err.to_string().contains("xxh3_64 mismatch"), "err={err}");

        // Empty scrubbed marker encodes & decodes cleanly.
        let empty_bytes = encode_empty_scrubbed_entity_directory_bytes(9).unwrap();
        let empty_snap = decode_entity_directory_snapshot_bytes(&empty_bytes).unwrap();
        assert!(empty_snap.is_empty());
        assert_eq!(empty_snap.erasure_generation(), 9);
    }

    #[test]
    fn fable_p1_p3_coverage_start_expired_ranking_nat_ambiguity_fair_share_budget_and_future_idl() {
        let base = 1_760_000_000_000i64;
        let h = 3_600_000i64;

        // 1. P1: `coverage_start_ms` fallback for pre-upgrade lookups & empty snapshot
        let mut empty_builder = EntityDirectoryBuilder::new(30);
        let empty_snap = empty_builder.build_snapshot(base, 0, "empty".into());
        assert_eq!(empty_snap.coverage_start_ms(), None);
        assert_eq!(
            empty_snap.lookup_ip_at("tenant-a", "10.1.1.1", base, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS, None),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );

        let mut cov_builder = EntityDirectoryBuilder::new(30);
        cov_builder.fold_sidecar(&make_ip_sidecar(
            "s-cov",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
                hostname: Some("h1".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + 10 * h,
                valid_to_ms: base + 11 * h,
            }],
        ));
        let cov_snap = cov_builder.build_snapshot(base + 12 * h, 1, "cov-1".into());
        assert_eq!(cov_snap.coverage_start_ms(), Some(base + 10 * h));
        // Miss BEFORE `coverage_start_ms` -> `fallback_required = true`!
        assert_eq!(
            cov_snap.lookup_ip_at("tenant-a", "10.9.9.9", base + 5 * h, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS, None),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );
        // Miss AFTER `coverage_start_ms` -> `fallback_required = false`!
        assert_eq!(
            cov_snap.lookup_ip_at("tenant-a", "10.9.9.9", base + 11 * h, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS, None),
            EntityIpLookupResult::Miss {
                fallback_required: false
            }
        );

        // 2. P1: Expired carry-forward ranking (recency FIRST, then priority) vs active covering!
        let ip_rank = IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2));
        let mut rank_builder = EntityDirectoryBuilder::new(30);
        // DHCP lease expired 12h ago (valid_to = base + 1h, prio 4)
        rank_builder.fold_sidecar(&make_ip_sidecar(
            "s-dhcp-old",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip: ip_rank,
                hostname: Some("stale-dhcp-host".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base,
                valid_to_ms: base + h,
            }],
        ));
        // Fresher EDR evidence expired 30m ago (valid_to = base + 12h30m, prio 3)
        rank_builder.fold_sidecar(&make_ip_sidecar(
            "s-edr-fresh",
            "tenant-a",
            20,
            "edr",
            vec![IdentityIpIntervalObservation {
                ip: ip_rank,
                hostname: Some("fresh-edr-host".into()),
                user: Some("alice".into()),
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                source_type_id: 20,
                valid_from_ms: base + 12 * h,
                valid_to_ms: base + 12 * h + 1_800_000,
            }],
        ));
        let rank_snap = rank_builder.build_snapshot(base + 13 * h, 1, "rank-1".into());
        match rank_snap.lookup_ip_at(
            "tenant-a",
            "10.2.2.2",
            base + 13 * h,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        ) {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(
                    lease.hostname.as_deref(),
                    Some("fresh-edr-host"),
                    "fresher expired EDR carry-forward must beat 12h-old expired DHCP lease"
                );
            }
            other => panic!("expected fresh-edr-host hit, got {other:?}"),
        }
        // While active covering EDR at base + 12h15m beats expired DHCP, and active covering DHCP
        // beats active covering EDR at the same timestamp!
        match rank_snap.lookup_ip_at(
            "tenant-a",
            "10.2.2.2",
            base + 30 * 60_000,
            DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
            None,
        ) {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("stale-dhcp-host"));
            }
            other => panic!("expected active dhcp hit at 30m, got {other:?}"),
        }

        // 3. P1: NAT-gateway multi-host ambiguity guard (> 4 distinct hosts in 5m window -> Ambiguous)
        let ip_nat = IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3));
        let mut nat_builder = EntityDirectoryBuilder::new(30);
        let nat_ivs: Vec<IdentityIpIntervalObservation> = (0..5i64)
            .map(|i| IdentityIpIntervalObservation {
                ip: ip_nat,
                hostname: Some(format!("nat-client-{i}")),
                user: None,
                priority: ENTITY_DIR_PRIORITY_NETWORK,
                source_type_id: 30,
                valid_from_ms: base + i * 30_000,
                valid_to_ms: base + i * 30_000 + 10_000,
            })
            .collect();
        nat_builder.fold_sidecar(&make_ip_sidecar("s-nat", "tenant-a", 30, "fw", nat_ivs));
        // Non-NAT fast churn IP: 5 distinct hosts spaced 2 minutes apart (max 3 in any 5m window) -> Hit!
        let ip_churn = IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4));
        let churn_ivs: Vec<IdentityIpIntervalObservation> = (0..5i64)
            .map(|i| IdentityIpIntervalObservation {
                ip: ip_churn,
                hostname: Some(format!("churn-host-{i}")),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + i * 120_000,
                valid_to_ms: base + i * 120_000 + 30_000,
            })
            .collect();
        nat_builder.fold_sidecar(&make_ip_sidecar("s-churn", "tenant-a", 10, "dhcp", churn_ivs));
        let nat_snap = nat_builder.build_snapshot(base + h, 1, "nat-1".into());
        assert!(
            matches!(
                nat_snap.lookup_ip_at("tenant-a", "10.3.3.3", base + 60_000, h, None),
                EntityIpLookupResult::Ambiguous {
                    ref candidates,
                    reassignment_suspected: true,
                } if candidates.len() >= 5
            ),
            "5 distinct hosts inside a 5-min window must return Ambiguous with candidates"
        );
        match nat_snap.lookup_ip_at("tenant-a", "10.3.3.4", base + 250_000, h, None) {
            EntityIpLookupResult::Hit(lease) => {
                assert_eq!(lease.hostname.as_deref(), Some("churn-host-2"));
            }
            other => panic!("non-NAT churn (<=3 hosts in 5m) must still return Hit, got {other:?}"),
        }

        // 4. P1: Per-tenant fair-share quota eviction protects quiet tenant from noisy tenant!
        let mut fs_builder = EntityDirectoryBuilder::new(30).with_caps(50, 8, 50, 50, 50);
        // Quiet tenant B inserts 10 older IPs, SIDs, and sensors (timestamps at `base`).
        let mut quiet_sidecar = SegmentIdentitySidecar {
            segment_id: "s-quiet".into(),
            tenant_id: "tenant-quiet".into(),
            min_event_time_ms: base,
            max_event_time_ms: base + 100,
            source_type_names: BTreeMap::from([(10u16, "dhcp".into())]),
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals: Vec::new(),
        };
        for i in 0..10u8 {
            quiet_sidecar.sid_bindings.push(IdentitySidObservation {
                sid: format!("S-1-5-21-999-{i}"),
                username: format!("quiet_u_{i}"),
                upn: None,
                email: None,
                source_type_id: 10,
                observed_at_ms: base + i as i64,
            });
            quiet_sidecar.sensor_bindings.push(IdentitySensorObservation {
                sensor_id: format!("quiet-sensor-{i}"),
                hostname: format!("quiet-host-{i}"),
                fqdn: None,
                os_name: None,
                source_type_id: 10,
                observed_at_ms: base + i as i64,
            });
            quiet_sidecar.ip_intervals.push(IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 70, 0, i + 1)),
                hostname: Some(format!("quiet-host-{i}")),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + i as i64,
                valid_to_ms: base + i as i64 + 1_000,
            });
        }
        fs_builder.fold_sidecar(&quiet_sidecar);

        // Noisy tenant A floods 200 BRAND-NEW IPs, SIDs, and sensors (`base + 10h`).
        let mut noisy_sidecar = SegmentIdentitySidecar {
            segment_id: "s-noisy".into(),
            tenant_id: "tenant-noisy".into(),
            min_event_time_ms: base + 10 * h,
            max_event_time_ms: base + 11 * h,
            source_type_names: BTreeMap::from([(10u16, "dhcp".into())]),
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals: Vec::new(),
        };
        for i in 0..200u16 {
            noisy_sidecar.sid_bindings.push(IdentitySidObservation {
                sid: format!("S-1-5-21-111-{i}"),
                username: format!("noisy_u_{i}"),
                upn: None,
                email: None,
                source_type_id: 10,
                observed_at_ms: base + 10 * h + i as i64,
            });
            noisy_sidecar.sensor_bindings.push(IdentitySensorObservation {
                sensor_id: format!("noisy-sensor-{i}"),
                hostname: format!("noisy-host-{i}"),
                fqdn: None,
                os_name: None,
                source_type_id: 10,
                observed_at_ms: base + 10 * h + i as i64,
            });
            noisy_sidecar.ip_intervals.push(IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 80, (i / 250) as u8, (i % 250 + 1) as u8)),
                hostname: Some(format!("noisy-host-{i}")),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: base + 10 * h + i as i64,
                valid_to_ms: base + 10 * h + i as i64 + 1_000,
            });
        }
        fs_builder.fold_sidecar(&noisy_sidecar);
        let fs_snap = fs_builder.build_snapshot(base + 12 * h, 1, "fs-1".into());
        for i in 0..10u8 {
            assert!(
                fs_snap.lookup_sid("tenant-quiet", &format!("S-1-5-21-999-{i}")).is_some(),
                "quiet tenant SID {i} MUST survive noisy tenant flood"
            );
            assert!(
                fs_snap.lookup_sensor("tenant-quiet", &format!("quiet-sensor-{i}")).is_some(),
                "quiet tenant sensor {i} MUST survive noisy tenant flood"
            );
            assert!(
                matches!(
                    fs_snap.lookup_ip_at("tenant-quiet", &format!("10.70.0.{}", i + 1), base + 500, h, None),
                    EntityIpLookupResult::Hit(_)
                ),
                "quiet tenant IP {i} MUST survive noisy tenant flood"
            );
        }

        // 5. P1: Estimated byte budget keeps builder safely below cap and always serializable!
        let budget_bytes = 16 * 1024usize;
        let mut budget_builder = EntityDirectoryBuilder::new(30).with_max_estimated_bytes(budget_bytes);
        budget_builder.fold_sidecar(&noisy_sidecar);
        assert!(
            budget_builder.estimated_serialized_bytes() <= budget_bytes,
            "builder estimated bytes {} must be <= budget {}",
            budget_builder.estimated_serialized_bytes(),
            budget_bytes
        );
        let budget_snap = budget_builder.build_snapshot(base + 12 * h, 1, "b-1".into());
        let encoded = encode_entity_directory_snapshot_bytes(&budget_snap).unwrap();
        assert!(encoded.len() < MAX_ENTITY_DIR_SNAPSHOT_BYTES);

        // 6. P3: Unknown future `OCSFIDL1` sidecar version returns `StorageError::UnsupportedVersion`.
        let mut raw_future = Vec::new();
        raw_future.extend_from_slice(&ENTITY_DIR_SIDECAR_MAGIC);
        raw_future.extend_from_slice(&(ENTITY_DIR_SIDECAR_VERSION + 1).to_le_bytes());
        raw_future.extend_from_slice(&0u16.to_le_bytes());
        raw_future.extend_from_slice(&0u64.to_le_bytes());
        let zstd_future = zstd::bulk::compress(&raw_future, 3).unwrap();
        let err = decode_identity_sidecar_zstd(&zstd_future).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<crate::storage::StorageError>(),
                Some(crate::storage::StorageError::UnsupportedVersion(v))
                    if *v == (ENTITY_DIR_SIDECAR_VERSION as u32 + 1)
            ),
            "future OCSFIDL1 sidecar version must return StorageError::UnsupportedVersion, got {err:#}"
        );
    }

    #[test]
    fn fable_r2_entity_dir_v1_v2_decode_coverage_backfill_ambiguity_and_default_ip_stamp() {
        use crate::storage::writer::build_identity_sidecar_for_records;
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let now_2026: i64 = 1_797_200_000_000; // 2026-12-13
        let ts_2020: i64 = 1_577_836_800_000; // 2020-01-01
        let h: i64 = 3_600_000;

        // 1. P2 Snapshot Version Bump (v1 -> v2): encode legacy v1 blob without `coverage_start_ms`,
        //    decode seamlessly as `coverage_start_ms = None`, and roundtrip v2 preserving `Some(...)`!
        let mut b = EntityDirectoryBuilder::new(30);
        b.fold_sidecar(&make_ip_sidecar(
            "seg-v2",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
                hostname: Some("wkstn-v2".into()),
                user: Some("alice".into()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: now_2026 - 2 * h,
                valid_to_ms: now_2026 - h,
            }],
        ));
        let snap_v2 = b.build_snapshot(now_2026, 3, "rev-v2".into());
        assert_eq!(snap_v2.coverage_start_ms(), Some(now_2026 - 2 * h));

        // P1-11: Default wire format writes v2 (N-1 rollback safe for v2.6.1), while explicit v3
        // opt-in writes version=3, min_reader_version=3; both roundtrip into compact in-memory v3!
        let default_v2_bytes = encode_entity_directory_snapshot_bytes(&snap_v2).unwrap();
        let default_v2_raw = zstd_decode_entity_dir_bounded(
            &default_v2_bytes,
            configured_entity_dir_snapshot_max_bytes(),
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(default_v2_raw[8..12].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(default_v2_raw[12..16].try_into().unwrap()), 2);
        let decoded_default_v2 = decode_entity_directory_snapshot_bytes(&default_v2_bytes).unwrap();
        assert_eq!(decoded_default_v2.coverage_start_ms(), Some(now_2026 - 2 * h));
        assert_eq!(decoded_default_v2.revision(), "rev-v2");

        // Verify explicit v3 wire opt-in writes `ENTITY_DIR_SNAPSHOT_VERSION == 3` and roundtrips cleanly.
        let v3_bytes = encode_entity_directory_snapshot_bytes_with_version(&snap_v2, 3).unwrap();
        let v3_raw =
            zstd_decode_entity_dir_bounded(&v3_bytes, configured_entity_dir_snapshot_max_bytes())
                .unwrap();
        assert_eq!(u32::from_le_bytes(v3_raw[8..12].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(v3_raw[12..16].try_into().unwrap()), 3);
        let decoded_v2 = decode_entity_directory_snapshot_bytes(&v3_bytes).unwrap();
        assert_eq!(decoded_v2.coverage_start_ms(), Some(now_2026 - 2 * h));
        assert_eq!(decoded_v2.revision(), "rev-v2");

        // Construct authentic v1 AND v2 legacy wire blobs and verify seamless v1->v3 & v2->v3 compaction!
        let legacy_strings: Vec<Box<str>> = vec!["wkstn-v2".into(), "alice".into()];
        let legacy_iv = IpLeaseInterval {
            valid_from_ms: now_2026 - 2 * h,
            valid_to_ms: now_2026 - h,
            hostname: 0,
            user: 1,
            source_type_id: 10,
            priority: ENTITY_DIR_PRIORITY_DHCP,
            flags: 0,
        };
        let legacy_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let mut legacy_timelines: HashMap<String, HashMap<IpAddr, IpTimelineBucket>> =
            HashMap::new();
        legacy_timelines.insert(
            "tenant-a".to_string(),
            HashMap::from([(
                legacy_ip,
                IpTimelineBucket {
                    intervals: vec![legacy_iv],
                    oldest_retained_ms: legacy_iv.valid_from_ms,
                    truncated: false,
                },
            )]),
        );
        let legacy_latest = LatestLeaseRecordV2 {
            ip: legacy_ip,
            hostname: 0,
            user: 1,
            source_type_id: 10,
            priority: ENTITY_DIR_PRIORITY_DHCP,
            valid_from_ms: legacy_iv.valid_from_ms,
            valid_to_ms: legacy_iv.valid_to_ms,
        };
        let v1_struct = EntityDirectorySnapshotV1 {
            strings: legacy_strings.clone(),
            sid_to_user: HashMap::new(),
            directory_profiles: Vec::new(),
            user_alias_to_profile: HashMap::new(),
            sensor_to_host: HashMap::new(),
            ip_timelines: legacy_timelines.clone(),
            host_to_latest: HashMap::from([(
                "tenant-a".to_string(),
                HashMap::from([("wkstn-v2".to_string(), vec![legacy_latest])]),
            )]),
            user_to_latest: HashMap::from([(
                "tenant-a".to_string(),
                HashMap::from([("alice".to_string(), vec![legacy_latest])]),
            )]),
            host_fqdns: HashMap::new(),
            source_type_names: BTreeMap::from([(10u16, "dhcp".to_string())]),
            pg_user_registry_synced_at_ms: None,
            pg_user_registry_watermark: (0, 0),
            built_at_ms: now_2026,
            revision: "rev-legacy-v1".into(),
            snapshot_sha256: snap_v2.snapshot_sha256.clone(),
            erasure_generation: 3,
        };
        let bincode_opts = bincode::options()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .with_limit(MAX_ENTITY_DIR_SNAPSHOT_BYTES as u64);
        let v1_body = bincode_opts.serialize(&v1_struct).unwrap();
        let mut v1_raw = Vec::with_capacity(24 + v1_body.len());
        v1_raw.extend_from_slice(&ENTITY_DIR_SNAPSHOT_MAGIC);
        v1_raw.extend_from_slice(&1u32.to_le_bytes()); // version = 1
        v1_raw.extend_from_slice(&1u32.to_le_bytes()); // min_reader_version = 1
        v1_raw.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&v1_body).to_le_bytes());
        v1_raw.extend_from_slice(&v1_body);
        let v1_bytes = zstd::bulk::compress(&v1_raw, ENTITY_DIR_ZSTD_LEVEL).unwrap();
        let decoded_v1 = decode_entity_directory_snapshot_bytes(&v1_bytes).unwrap();
        assert_eq!(
            decoded_v1.coverage_start_ms(),
            None,
            "legacy v1 snapshot MUST decode cleanly with coverage_start_ms == None"
        );
        assert_eq!(decoded_v1.revision(), "rev-legacy-v1");
        assert!(matches!(
            decoded_v1.lookup_ip_at("tenant-a", "10.20.30.40", now_2026 - 90 * 60_000, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS, None),
            EntityIpLookupResult::Hit(ref l) if l.hostname.as_deref() == Some("wkstn-v2")
        ));

        // Legacy v2 wire blob (version=2, min_reader_version=2) compacts into v3 on load!
        let mut v2_struct = EntityDirectorySnapshotV2::from(v1_struct);
        v2_struct.revision = "rev-legacy-v2".into();
        v2_struct.coverage_start_ms = Some(now_2026 - 2 * h);
        let v2_body = bincode_opts.serialize(&v2_struct).unwrap();
        let mut v2_raw = Vec::with_capacity(24 + v2_body.len());
        v2_raw.extend_from_slice(&ENTITY_DIR_SNAPSHOT_MAGIC);
        v2_raw.extend_from_slice(&2u32.to_le_bytes()); // version = 2
        v2_raw.extend_from_slice(&2u32.to_le_bytes()); // min_reader_version = 2
        v2_raw.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&v2_body).to_le_bytes());
        v2_raw.extend_from_slice(&v2_body);
        let v2_legacy_bytes = zstd::bulk::compress(&v2_raw, ENTITY_DIR_ZSTD_LEVEL).unwrap();
        let decoded_legacy_v2 = decode_entity_directory_snapshot_bytes(&v2_legacy_bytes).unwrap();
        assert_eq!(decoded_legacy_v2.coverage_start_ms(), Some(now_2026 - 2 * h));
        assert_eq!(decoded_legacy_v2.revision(), "rev-legacy-v2");
        assert!(matches!(
            decoded_legacy_v2.lookup_ip_at("tenant-a", "10.20.30.40", now_2026 - 90 * 60_000, DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS, None),
            EntityIpLookupResult::Hit(ref l) if l.hostname.as_deref() == Some("wkstn-v2")
                && l.identity_source == "dhcp"
                && l.identity_confidence == "high"
                && !l.reassignment_suspected
        ));
        assert_eq!(
            decoded_legacy_v2
                .lookup_host_latest("tenant-a", "wkstn-v2", None)
                .unwrap()
                .ip,
            "10.20.30.40"
        );

        // 2. `coverage_start_ms` Backfill Fix: a backfilled 2020 event MUST NOT pull
        //    `coverage_start_ms` back to 2020 (neither after live telemetry nor on fresh builder)!
        let backfill_2020_sidecar = make_ip_sidecar(
            "seg-backfill-2020",
            "tenant-a",
            10,
            "dhcp",
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 99)),
                hostname: Some("ancient-2020-host".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: ts_2020,
                valid_to_ms: ts_2020 + h,
            }],
        );
        // 2a. Hydrated from existing live v2 snapshot + 2020 backfill -> keeps live coverage_start_ms!
        let mut b_after_live = EntityDirectoryBuilder::from_snapshot(&decoded_v2, 30);
        b_after_live.fold_sidecar(&backfill_2020_sidecar);
        let snap_after_backfill = b_after_live.build_snapshot(now_2026 + h, 3, "rev-bf".into());
        assert_eq!(
            snap_after_backfill.coverage_start_ms(),
            Some(now_2026 - 2 * h),
            "backfilled 2020 event MUST NOT drag established coverage_start_ms backwards!"
        );
        // Lookup in 2023 (pre-upgrade) STILL returns `fallback_required = true`!
        let ts_2023 = ts_2020 + 3 * 365 * MS_PER_DAY;
        assert_eq!(
            snap_after_backfill.lookup_ip_at(
                "tenant-a",
                "10.88.88.88",
                ts_2023,
                DEFAULT_ENTITY_DIR_MAX_LEASE_AGE_MS,
                None,
            ),
            EntityIpLookupResult::Miss {
                fallback_required: true
            }
        );

        // 2b. Fresh empty builder receiving ONLY a backfilled 2020 event -> uses snapshot clock `now_2026`!
        let mut b_only_2020 = EntityDirectoryBuilder::new(30);
        b_only_2020.fold_sidecar(&backfill_2020_sidecar);
        let snap_only_2020 = b_only_2020.build_snapshot(now_2026, 1, "rev-only-2020".into());
        assert_eq!(
            snap_only_2020.coverage_start_ms(),
            Some(now_2026),
            "pure 2020 backfill on fresh builder MUST NOT pull coverage_start_ms back to 2020!"
        );

        // 3. Tightened IP Ambiguity Guard (`>= 2` simultaneously overlapping distinct hostnames):
        //    - 2 overlapping distinct hosts -> `EntityIpLookupResult::Ambiguous`!
        //    - Sequential DHCP `5=Ack(host-a)` -> `7=Release(host-a)` -> `5=Ack(host-b)` -> resolves cleanly!
        let mut amb_builder = EntityDirectoryBuilder::new(30);
        amb_builder.fold_sidecar(&make_ip_sidecar(
            "seg-overlap-2",
            "tenant-a",
            10,
            "edr",
            vec![
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
                    hostname: Some("vpc-east-host".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 10,
                    valid_from_ms: now_2026 - 60_000,
                    valid_to_ms: now_2026 + 60_000,
                },
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
                    hostname: Some("vpc-west-host".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 10,
                    valid_from_ms: now_2026 - 30_000,
                    valid_to_ms: now_2026 + 90_000,
                },
            ],
        ));
        let mk_dhcp = |ts: i64, act: u32, host: &str| OcsfRecord {
            id: mint_uuidv8(ts, 4004, 10, ts as u64),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 10,
            source_type: "infoblox_dhcp".into(),
            wire_bytes: 180,
            payload: json!({
                "class_uid": 4004,
                "activity_id": act,
                "src_endpoint": { "ip": "10.66.0.2", "hostname": host }
            }),
            matched_rule_ids: Vec::new(),
        };
        let handoff_records = vec![
            mk_dhcp(now_2026 - 120_000, 5, "handoff-host-a"), // Ack A
            mk_dhcp(now_2026 - 100_000, 5, "handoff-host-a"), // Renew/Ack A -> [t-120s, t-100s]
            mk_dhcp(now_2026 - 80_000, 7, "handoff-host-a"),  // Release A (terminates open interval)
            mk_dhcp(now_2026 - 60_000, 5, "handoff-host-b"),  // Ack B -> [t-60s, t-30s]
            mk_dhcp(now_2026 - 30_000, 5, "handoff-host-b"),
        ];
        let handoff_sidecar =
            build_identity_sidecar_for_records("seg-handoff", "tenant-a", &handoff_records);
        amb_builder.fold_sidecar(&handoff_sidecar);
        let amb_snap = amb_builder.build_snapshot(now_2026, 1, "rev-amb".into());

        // 2 simultaneously overlapping distinct hosts -> Ambiguous with both candidates!
        assert!(
            matches!(
                amb_snap.lookup_ip_at("tenant-a", "10.66.0.1", now_2026, h, None),
                EntityIpLookupResult::Ambiguous {
                    ref candidates,
                    reassignment_suspected: true,
                } if candidates.len() == 2
            ),
            "2 simultaneously overlapping distinct hosts on 10.66.0.1 MUST return Ambiguous with 2 candidates"
        );
        // Sequential Ack -> Release -> Ack handoff on 10.66.0.2 resolves accurately to A then B!
        match amb_snap.lookup_ip_at("tenant-a", "10.66.0.2", now_2026 - 110_000, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("handoff-host-a"));
                assert_eq!(l.priority, ENTITY_DIR_PRIORITY_DHCP);
                assert_eq!(l.identity_source, "dhcp");
                assert_eq!(l.identity_confidence, "high");
                assert!(!l.reassignment_suspected);
            }
            other => panic!("expected handoff-host-a before release, got {other:?}"),
        }
        match amb_snap.lookup_ip_at("tenant-a", "10.66.0.2", now_2026 - 45_000, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("handoff-host-b"));
                assert_eq!(l.priority, ENTITY_DIR_PRIORITY_DHCP);
                assert_eq!(l.identity_source, "dhcp");
                assert_eq!(l.identity_confidence, "high");
                assert!(!l.reassignment_suspected);
            }
            other => panic!("expected handoff-host-b after release+ack, got {other:?}"),
        }

        // 4. Default `NANO_ENTITY_DIR_INGEST_IP_STAMP` is `false` when unset!
        if std::env::var(ENTITY_DIR_INGEST_IP_STAMP_ENV).is_err()
            && std::env::var(ENTITY_DIR_INGEST_IP_STAMP_ENABLED_ENV).is_err()
        {
            assert!(
                !entity_dir_ingest_ip_stamp_enabled(),
                "entity_dir_ingest_ip_stamp_enabled() must default to false"
            );
        }
    }

    #[test]
    fn non_dhcp_reassignment_confidence_guard_and_fdr_aidmaster_provenance() {
        let t0: i64 = 1_797_200_000_000;
        let m: i64 = 60_000;
        let h: i64 = 3_600_000;
        let mut builder = EntityDirectoryBuilder::new(30);

        // 1. Non-DHCP bracketed reassignment: Host A at T-10m + Host B at T+8m (fdr_aidmaster)
        builder.fold_sidecar(&make_ip_sidecar(
            "fdr-reass",
            "tenant-a",
            51,
            FDR_AIDMASTER_SOURCE_NAME,
            vec![
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 10)),
                    hostname: Some("laptop-alpha".into()),
                    user: Some("alice".into()),
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 51,
                    valid_from_ms: t0 - 10 * m,
                    valid_to_ms: t0 - 10 * m,
                },
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 10)),
                    hostname: Some("laptop-beta".into()),
                    user: Some("bob".into()),
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 51,
                    valid_from_ms: t0 + 8 * m,
                    valid_to_ms: t0 + 8 * m,
                },
            ],
        ));

        // 2. Non-DHCP strictly covering Host C [T-5m, T+5m] with Host D later at [T+14m, T+16m] -> "low", reassignment_suspected=true
        builder.fold_sidecar(&make_ip_sidecar(
            "edr-cover",
            "tenant-a",
            52,
            "crowdstrike_edr",
            vec![
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 11)),
                    hostname: Some("host-cover".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 52,
                    valid_from_ms: t0 - 5 * m,
                    valid_to_ms: t0 + 5 * m,
                },
                IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 11)),
                    hostname: Some("host-later".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 52,
                    valid_from_ms: t0 + 14 * m,
                    valid_to_ms: t0 + 16 * m,
                },
            ],
        ));

        // 3. Non-DHCP single host `fdr_aidmaster` gap decay: 4m -> high, 15m -> medium, 45m -> low!
        builder.fold_sidecar(&make_ip_sidecar(
            "fdr-single",
            "tenant-a",
            51,
            FDR_AIDMASTER_SOURCE_NAME,
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 12)),
                hostname: Some("workstation-solo".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                source_type_id: 51,
                valid_from_ms: t0,
                valid_to_ms: t0,
            }],
        ));

        // 4. Exact DHCP lease at T -> identity_source="dhcp", confidence="high", reassignment_suspected=false
        builder.fold_sidecar(&make_ip_sidecar(
            "dhcp-exact",
            "tenant-a",
            10,
            "windows_dhcp",
            vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 40, 1, 13)),
                hostname: Some("dhcp-authoritative".into()),
                user: Some("carol".into()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: t0 - 5 * m,
                valid_to_ms: t0 + 55 * m,
            }],
        ));

        let snap = builder.build_snapshot(t0 + h, 1, "rev-reass".into());

        // Verify bracketed reassignment at t0
        match snap.lookup_ip_at("tenant-a", "10.40.1.10", t0, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("laptop-alpha"));
                assert_eq!(l.identity_source, "fdr_aidmaster");
                assert_eq!(l.identity_confidence, "ambiguous");
                assert!(l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(600));
                assert_eq!(l.identity_candidates.len(), 2);
                let hosts: Vec<Option<&str>> = l
                    .identity_candidates
                    .iter()
                    .map(|c| c.hostname.as_deref())
                    .collect();
                assert!(hosts.contains(&Some("laptop-alpha")));
                assert!(hosts.contains(&Some("laptop-beta")));
                assert_eq!(l.identity_candidates[0].hostname.as_deref(), Some("laptop-beta"));
                assert_eq!(l.identity_candidates[0].gap_secs, 480);
                assert_eq!(l.identity_candidates[1].hostname.as_deref(), Some("laptop-alpha"));
                assert_eq!(l.identity_candidates[1].gap_secs, 600);
            }
            other => panic!("expected Hit with ambiguous reassignment, got {other:?}"),
        }

        // Verify strictly covering host with another host in [+14m, +16m] -> confidence="low", reassignment_suspected=true
        match snap.lookup_ip_at("tenant-a", "10.40.1.11", t0, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("host-cover"));
                assert_eq!(l.identity_source, "edr_observed");
                assert_eq!(l.identity_confidence, "low");
                assert!(l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(0));
                assert_eq!(l.identity_candidates.len(), 2);
            }
            other => panic!("expected Hit with low confidence, got {other:?}"),
        }

        // Verify fdr_aidmaster gap decay: 4m -> high, 15m -> medium, 45m -> low
        match snap.lookup_ip_at("tenant-a", "10.40.1.12", t0 + 4 * m, 2 * h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.identity_source, "fdr_aidmaster");
                assert_eq!(l.identity_confidence, "high");
                assert!(!l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(240));
                assert!(l.identity_candidates.is_empty());
            }
            other => panic!("expected high confidence at 4m, got {other:?}"),
        }
        match snap.lookup_ip_at("tenant-a", "10.40.1.12", t0 + 15 * m, 2 * h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.identity_source, "fdr_aidmaster");
                assert_eq!(l.identity_confidence, "medium");
                assert!(!l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(900));
            }
            other => panic!("expected medium confidence at 15m, got {other:?}"),
        }
        match snap.lookup_ip_at("tenant-a", "10.40.1.12", t0 + 45 * m, 2 * h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.identity_source, "fdr_aidmaster");
                assert_eq!(l.identity_confidence, "low");
                assert!(!l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(2_700));
            }
            other => panic!("expected low confidence at 45m, got {other:?}"),
        }

        // Verify DHCP exact lease
        match snap.lookup_ip_at("tenant-a", "10.40.1.13", t0, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.identity_source, "dhcp");
                assert_eq!(l.identity_confidence, "high");
                assert!(!l.reassignment_suspected);
                assert_eq!(l.identity_gap_secs, Some(0));
                assert!(l.identity_candidates.is_empty());
            }
            other => panic!("expected high confidence dhcp hit, got {other:?}"),
        }

        // Verify `decode_entity_directory_snapshot_with_cap` rejects tight caps cleanly!
        let encoded = encode_entity_directory_snapshot_bytes(&snap).unwrap();
        assert!(decode_entity_directory_snapshot_with_cap(&encoded, 64).is_err());
        let decoded = decode_entity_directory_snapshot_with_cap(&encoded, 1024 * 1024).unwrap();
        assert_eq!(decoded.snapshot_sha256(), snap.snapshot_sha256());
    }

    #[test]
    fn ocsfeds1_v3_600k_assets_compact_scale_roundtrip_and_lookups() {
        // Construct a full 600,000-asset compact v3 snapshot directly (600,000 sensors + 600,000 IPv4
        // timelines) to verify OCSFEDS1 v3 wire footprint, zero per-string Box<str> overhead, and
        // fast O(log N) binary-search lookups at enterprise scale!
        const N: usize = 600_000;
        let now_ms: i64 = 1_797_200_000_000;
        let mut arena = StringArenaBuilder::with_capacity(N * 2 + 16, N * 44);
        let tenant_idx = arena.intern("enterprise");
        let os_win = arena.intern("Windows 11 Enterprise");
        let os_mac = arena.intern("macOS 15");

        let mut sensor_entries = Vec::with_capacity(N);
        let mut ip_intervals = Vec::with_capacity(N);
        let mut ip_v4_buckets = Vec::with_capacity(N);

        let mut sensor_buf = String::with_capacity(20);
        let mut host_buf = String::with_capacity(18);
        for i in 0..N {
            use std::fmt::Write as _;
            sensor_buf.clear();
            let _ = write!(&mut sensor_buf, "aid-{i:08x}");
            host_buf.clear();
            let _ = write!(&mut host_buf, "wkstn-{i:06}");

            let s_key = arena.intern(&sensor_buf);
            let h_idx = arena.intern(&host_buf);
            let os_idx = if i & 1 == 0 { os_win } else { os_mac };

            sensor_entries.push(SensorEntry {
                key: s_key,
                record: SensorBindingRecord {
                    hostname: h_idx,
                    fqdn: NONE_STR,
                    os_name: os_idx,
                    source_type_id: 51,
                    observed_at_ms: now_ms,
                },
            });

            // Monotonic IPv4 keys in 10.0.0.0/8 (`10.<b1>.<b2>.<b3>`, strictly ascending!)
            let ip_u32 = (10u32 << 24) | ((i as u32) + 1);
            ip_intervals.push(IpLeaseInterval {
                valid_from_ms: now_ms - 60_000,
                valid_to_ms: now_ms,
                hostname: h_idx,
                user: NONE_STR,
                source_type_id: 51,
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                flags: FLAG_FDR_AIDMASTER,
            });
            ip_v4_buckets.push(IpV4Bucket {
                ip: ip_u32,
                start: i as u32,
                len: 1,
                flags: 0,
                oldest_retained_ms: now_ms - 60_000,
            });
        }

        let (string_bytes, string_offsets) = arena.finish();
        let snap = EntityDirectorySnapshot {
            string_bytes,
            string_offsets,
            directory_profiles: Vec::new(),
            tenants: vec![TenantDirectorySlice {
                tenant: tenant_idx,
                sid_entries: Vec::new(),
                user_aliases: Vec::new(),
                sensor_entries,
                ip_intervals,
                ip_v4_buckets,
                ip_v6_buckets: Vec::new(),
                latest_leases: Vec::new(),
                host_latest_index: Vec::new(),
                user_latest_index: Vec::new(),
                host_fqdn_index: Vec::new(),
            }],
            source_type_names: BTreeMap::from([(51u16, FDR_AIDMASTER_SOURCE_NAME.to_string())]),
            pg_user_registry_synced_at_ms: None,
            pg_user_registry_watermark: (0, 0),
            built_at_ms: now_ms,
            revision: "scale-600k".into(),
            snapshot_sha256: "scale600k".into(),
            erasure_generation: 1,
            coverage_start_ms: Some(now_ms - 60_000),
        };

        assert_eq!(snap.total_entries(), N * 2);
        // Validate compact in-memory footprint: 600k sensors + 600k IPs < 32 MiB compressed in v3!
        let encoded = encode_entity_directory_snapshot_bytes_with_version(&snap, 3).unwrap();
        assert!(
            encoded.len() < 32 * 1024 * 1024,
            "600k-asset compressed OCSFEDS1 v3 snapshot should be < 32 MiB, got {} bytes",
            encoded.len()
        );
        let decoded =
            decode_entity_directory_snapshot_with_cap(&encoded, 256 * 1024 * 1024).unwrap();
        assert_eq!(decoded.total_entries(), N * 2);

        // Spot-check O(log N) lookups across beginning, middle, and end of 600k fleet
        for idx in [0usize, 123_456, 300_000, 599_999] {
            let sensor = decoded
                .lookup_sensor("enterprise", &format!("aid-{idx:08x}"))
                .expect("sensor hit");
            assert_eq!(sensor.hostname, format!("wkstn-{idx:06}"));

            let ip = Ipv4Addr::from((10u32 << 24) | ((idx as u32) + 1)).to_string();
            match decoded.lookup_ip_at("enterprise", &ip, now_ms, 3_600_000, None) {
                EntityIpLookupResult::Hit(lease) => {
                    assert_eq!(lease.hostname.as_deref(), Some(format!("wkstn-{idx:06}").as_str()));
                    assert_eq!(lease.identity_source, "fdr_aidmaster");
                    assert_eq!(lease.identity_confidence, "high");
                    assert!(!lease.reassignment_suspected);
                }
                other => panic!("expected Hit for 600k asset {idx}, got {other:?}"),
            }
        }
    }

    #[test]
    fn p2_13_nat_guard_catches_carry_forward_truncated_many_hosts_and_expired_dhcp() {
        let t0: i64 = 1_797_200_000_000;
        let m: i64 = 60_000;
        let h: i64 = 3_600_000;

        // 1. Carry-forward 30m after a multi-host snapshot behind shared IP -> MUST return Ambiguous
        //    (evaluating distinct-host density around the winning interval, not just event_time_ms!).
        let mut b = EntityDirectoryBuilder::new(30);
        let shared_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 1));
        b.fold_sidecar(&make_ip_sidecar(
            "nat-snap",
            "tenant-a",
            51,
            FDR_AIDMASTER_SOURCE_NAME,
            vec![
                IdentityIpIntervalObservation {
                    ip: shared_ip,
                    hostname: Some("nat-host-1".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 51,
                    valid_from_ms: t0,
                    valid_to_ms: t0,
                },
                IdentityIpIntervalObservation {
                    ip: shared_ip,
                    hostname: Some("nat-host-2".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 51,
                    valid_from_ms: t0,
                    valid_to_ms: t0,
                },
            ],
        ));
        let snap = b.build_snapshot(t0 + h, 1, "rev-nat".into());
        match snap.lookup_ip_at("tenant-a", "10.77.1.1", t0 + 30 * m, 2 * h, None) {
            EntityIpLookupResult::Ambiguous {
                candidates,
                reassignment_suspected: true,
            } => {
                assert!(
                    candidates.len() >= 2,
                    "expected >=2 candidates around winning interval, got {candidates:?}"
                );
            }
            other => panic!("carry-forward after multi-host snapshot must return Ambiguous, got {other:?}"),
        }

        // 2. Truncated many-host bucket (>4 distinct hosts across non-overlapping times with cap=6) -> Ambiguous!
        let mut b_trunc = EntityDirectoryBuilder::new(30).with_caps(1000, 6, 1000, 1000, 1000);
        let churn_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 2));
        for idx in 0..8i64 {
            let ts = t0 + idx * h;
            b_trunc.fold_sidecar(&make_ip_sidecar(
                &format!("churn-{idx}"),
                "tenant-a",
                52,
                "edr",
                vec![IdentityIpIntervalObservation {
                    ip: churn_ip,
                    hostname: Some(format!("egress-host-{idx}")),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 52,
                    valid_from_ms: ts,
                    valid_to_ms: ts + m,
                }],
            ));
        }
        let snap_trunc = b_trunc.build_snapshot(t0 + 9 * h, 1, "rev-trunc".into());
        assert!(
            matches!(
                snap_trunc.lookup_ip_at("tenant-a", "10.77.1.2", t0 + 7 * h + 10 * m, 2 * h, None),
                EntityIpLookupResult::Ambiguous {
                    reassignment_suspected: true,
                    ..
                }
            ),
            "truncated many-host bucket must return Ambiguous"
        );

        // 3. Expired DHCP winner with a competing host inside [-20m, +20m] runs cluster check -> reassignment_suspected=true!
        let mut b_dhcp = EntityDirectoryBuilder::new(30);
        let dhcp_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 3));
        b_dhcp.fold_sidecar(&make_ip_sidecar(
            "dhcp-exp",
            "tenant-a",
            10,
            "windows_dhcp",
            vec![IdentityIpIntervalObservation {
                ip: dhcp_ip,
                hostname: Some("old-dhcp-host".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: 10,
                valid_from_ms: t0 - 2 * h,
                valid_to_ms: t0 - 10 * m,
            }],
        ));
        b_dhcp.fold_sidecar(&make_ip_sidecar(
            "edr-reassigned",
            "tenant-a",
            52,
            "crowdstrike_edr",
            vec![IdentityIpIntervalObservation {
                ip: dhcp_ip,
                hostname: Some("new-edr-host".into()),
                user: None,
                priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                source_type_id: 52,
                valid_from_ms: t0 + 5 * m,
                valid_to_ms: t0 + 6 * m,
            }],
        ));
        let snap_dhcp = b_dhcp.build_snapshot(t0 + h, 1, "rev-dhcp-exp".into());
        match snap_dhcp.lookup_ip_at("tenant-a", "10.77.1.3", t0, h, None) {
            EntityIpLookupResult::Hit(l) => {
                assert_eq!(l.hostname.as_deref(), Some("old-dhcp-host"));
                assert!(
                    l.reassignment_suspected,
                    "expired DHCP winner bracketed by new host must flag reassignment_suspected"
                );
                assert_eq!(l.identity_confidence, "ambiguous");
                assert_eq!(l.identity_candidates.len(), 2);
            }
            other => panic!("expected Hit with reassignment_suspected=true on expired DHCP, got {other:?}"),
        }
    }

    #[test]
    fn p3_15_p3_16_builder_clamp_and_pre_decompress_magic_header_rejection() {
        // P3-15: `with_max_estimated_bytes` clamps safely below u32::MAX (<= 2 GiB).
        let b = EntityDirectoryBuilder::new(30).with_max_estimated_bytes(usize::MAX);
        assert_eq!(b.max_estimated_bytes, MAX_ENTITY_DIR_BUILDER_ESTIMATED_BYTES);
        assert!(b.max_estimated_bytes < u32::MAX as usize);

        // P3-16: Non-zstd garbage fails immediately on zstd magic check.
        let err = decode_entity_directory_snapshot_bytes(b"NOT_A_ZSTD_FRAME_AT_ALL")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Zstd frame magic"), "unexpected err: {err}");

        // P3-16: Valid zstd frame with wrong OCSFEDS1 magic or future version fails at 24-byte header
        // WITHOUT decompressing a multi-MiB body!
        let mut bad_magic = vec![0u8; 2 * 1024 * 1024];
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        let z_bad = zstd::bulk::compress(&bad_magic, 1).unwrap();
        let err_magic = decode_entity_directory_snapshot_bytes_with_cap(&z_bad, 1024)
            .unwrap_err()
            .to_string();
        assert!(err_magic.contains("invalid OCSFEDS1 snapshot magic"), "{err_magic}");

        let mut future_ver = vec![0u8; 2 * 1024 * 1024];
        future_ver[..8].copy_from_slice(&ENTITY_DIR_SNAPSHOT_MAGIC);
        future_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
        future_ver[12..16].copy_from_slice(&99u32.to_le_bytes());
        let z_future = zstd::bulk::compress(&future_ver, 1).unwrap();
        let err_ver = decode_entity_directory_snapshot_bytes_with_cap(&z_future, 1024)
            .unwrap_err()
            .to_string();
        assert!(err_ver.contains("unsupported"), "{err_ver}");

        // P2-8: Oversize rejection bumps `entity_dir_snapshot_oversize_skips_total()`.
        let before_skips = entity_dir_snapshot_oversize_skips_total();
        let mut valid_hdr_big = vec![0u8; 64 * 1024];
        valid_hdr_big[..8].copy_from_slice(&ENTITY_DIR_SNAPSHOT_MAGIC);
        valid_hdr_big[8..12].copy_from_slice(&2u32.to_le_bytes());
        valid_hdr_big[12..16].copy_from_slice(&2u32.to_le_bytes());
        let z_big = zstd::bulk::compress(&valid_hdr_big, 1).unwrap();
        assert!(decode_entity_directory_snapshot_bytes_with_cap(&z_big, 1024).is_err());
        assert!(entity_dir_snapshot_oversize_skips_total() > before_skips);
    }

    #[test]
    fn r2_23_rotating_dhcp_pool_70_eras_stays_high_confidence_and_prune_clears_truncated() {
        let t0: i64 = 1_797_200_000_000;
        let m: i64 = 60_000;
        let h: i64 = 3_600_000;
        let dhcp_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 4, 21));

        // 1. 70 sequential DHCP eras across 6 distinct hosts on a single rotating DHCP IP
        //    (exceeds the default 64-interval cap, setting `truncated = true`).
        //    Each era is 6 hours long (4 hosts rotate per day, >64 total eras over ~17.5 days).
        let mut b = EntityDirectoryBuilder::new(30);
        for era in 0..70i64 {
            let start = t0 + era * 6 * h;
            let end = start + 6 * h - 1_000;
            let host = format!("dhcp-laptop-{}", era % 6);
            b.fold_sidecar(&make_ip_sidecar(
                &format!("dhcp-era-{era}"),
                "tenant-a",
                10,
                "windows_dhcp",
                vec![IdentityIpIntervalObservation {
                    ip: dhcp_ip,
                    hostname: Some(host),
                    user: Some(format!("user-{}", era % 6)),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: start,
                    valid_to_ms: end,
                }],
            ));
        }
        assert!(
            b.ip_timelines["tenant-a"][&dhcp_ip].truncated,
            "70 sequential DHCP eras must exceed 64-interval cap and set truncated=true"
        );

        let snap = b.build_snapshot(t0 + 70 * 6 * h, 1, "rev-r2-23-dhcp".into());

        // Every lookup inside an active retained DHCP lease (eras 6..70) MUST return Hit with
        // High confidence and reassignment_suspected=false (NOT Ambiguous)!
        for era in [6i64, 35, 68, 69] {
            let probe_ts = t0 + era * 6 * h + 2 * h;
            let expected_host = format!("dhcp-laptop-{}", era % 6);
            match snap.lookup_ip_at("tenant-a", "10.88.4.21", probe_ts, 24 * h, None) {
                EntityIpLookupResult::Hit(lease) => {
                    assert_eq!(
                        lease.hostname.as_deref(),
                        Some(expected_host.as_str()),
                        "era {era} must resolve to {expected_host}"
                    );
                    assert_eq!(
                        lease.identity_confidence, "high",
                        "active covering DHCP lease in era {era} must be High confidence"
                    );
                    assert!(
                        !lease.reassignment_suspected,
                        "active covering DHCP lease in era {era} must not flag reassignment_suspected"
                    );
                }
                other => panic!(
                    "R2-23: active DHCP era {era} on truncated rotating-pool IP must return Hit, got {other:?}"
                ),
            }
        }

        // Exported lease eras for SQL views must also retain the active DHCP eras (not drop all of them).
        let exported = snap.export_priority_resolved_leases(
            "tenant-a",
            t0 + 68 * 6 * h,
            t0 + 70 * 6 * h,
            24 * h,
            None,
        );
        assert!(
            exported.iter().any(|e| e.hostname == "dhcp-laptop-3"),
            "R2-23: export_priority_resolved_leases must retain active DHCP eras on truncated rotating IP: {exported:?}"
        );

        // 2. Genuine concurrent multi-host non-DHCP overlap on a second IP STILL flags Ambiguous!
        let nat_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 4, 99));
        b.fold_sidecar(&make_ip_sidecar(
            "nat-overlap",
            "tenant-a",
            52,
            "crowdstrike_edr",
            vec![
                IdentityIpIntervalObservation {
                    ip: nat_ip,
                    hostname: Some("nat-a".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 52,
                    valid_from_ms: t0 + 70 * 6 * h,
                    valid_to_ms: t0 + 70 * 6 * h + 10 * m,
                },
                IdentityIpIntervalObservation {
                    ip: nat_ip,
                    hostname: Some("nat-b".into()),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: 52,
                    valid_from_ms: t0 + 70 * 6 * h + 2 * m,
                    valid_to_ms: t0 + 70 * 6 * h + 12 * m,
                },
            ],
        ));
        let snap2 = b.build_snapshot(t0 + 70 * 6 * h + 15 * m, 1, "rev-r2-23-nat".into());
        assert!(
            matches!(
                snap2.lookup_ip_at("tenant-a", "10.88.4.99", t0 + 70 * 6 * h + 5 * m, h, None),
                EntityIpLookupResult::Ambiguous {
                    reassignment_suspected: true,
                    ..
                }
            ),
            "genuine concurrent multi-host non-DHCP overlap must still return Ambiguous"
        );

        // 3. Pruning expired intervals bringing the bucket strictly below `max_intervals_per_ip`
        //    MUST clear `truncated = false`!
        //    Retention = 30 days; advance `now_ms` so older DHCP eras expire while newest remain.
        let prune_now = t0 + 30 * 24 * h + 30 * 6 * h;
        b.prune_expired(prune_now);
        let bucket = &b.ip_timelines["tenant-a"][&dhcp_ip];
        assert!(
            bucket.intervals.len() < b.max_intervals_per_ip && !bucket.intervals.is_empty(),
            "expected prune to bring bucket under cap with live tail remaining, len={}",
            bucket.intervals.len()
        );
        assert!(
            !bucket.truncated,
            "R2-23: pruning below max_intervals_per_ip must clear sticky truncated=false"
        );
    }

    #[test]
    fn rc3_ws3_entity_directory_matches_mixed_case_acme_tenant_and_isolates_foreign() {
        let mut b = EntityDirectoryBuilder::new(30);
        let ts = 1_797_300_000_000i64;
        b.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-rc3-acme".into(),
            tenant_id: "Acme".into(),
            min_event_time_ms: ts,
            max_event_time_ms: ts,
            source_type_names: std::collections::BTreeMap::from([(1u16, "edr".into())]),
            sid_bindings: vec![IdentitySidObservation {
                sid: "S-1-5-21-100-200-300-1001".into(),
                username: "alice".into(),
                upn: Some("alice@acme.test".into()),
                email: None,
                source_type_id: 1,
                observed_at_ms: ts,
            }],
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "aid-acme-1".into(),
                hostname: "WKSTN-ACME-1".into(),
                fqdn: None,
                os_name: None,
                source_type_id: 1,
                observed_at_ms: ts,
            }],
            ip_intervals: vec![],
        });
        let snap = b.build_snapshot(ts + 1_000, 0, "rev-rc3".into());
        assert_eq!(
            snap.lookup_sid("acme", "S-1-5-21-100-200-300-1001")
                .map(|r| r.username),
            Some("alice".into()),
            "lowercase 'acme' must match 'Acme' SID binding"
        );
        assert_eq!(
            snap.lookup_sensor("ACME", "aid-acme-1")
                .map(|r| r.hostname),
            Some("WKSTN-ACME-1".into()),
            "uppercase 'ACME' must match 'Acme' sensor binding"
        );
        assert!(
            snap.lookup_sid("globex", "S-1-5-21-100-200-300-1001")
                .is_none(),
            "foreign tenant must remain isolated"
        );
    }

    /// f288: with the byte budget exceeded, only the tenant that uses more than its share loses
    /// entries, also when the other tenants are older and spread over all tables.
    #[test]
    fn f288_byte_budget_eviction_spares_quiet_tenants() {
        let base = 1_760_000_000_000i64;
        let sidecar = |tenant: &str, from: u32, n: u32, at: i64, pad: usize| SegmentIdentitySidecar {
            segment_id: format!("s-{tenant}-{from}"),
            tenant_id: tenant.into(),
            min_event_time_ms: at,
            max_event_time_ms: at + 1_000,
            source_type_names: BTreeMap::from([(10u16, "dhcp".into())]),
            sid_bindings: (from..from + n)
                .map(|i| IdentitySidObservation {
                    sid: format!("S-1-5-21-{i}"),
                    username: format!("{tenant}-user-{i}"),
                    upn: None,
                    email: None,
                    source_type_id: 10,
                    observed_at_ms: at + i as i64,
                })
                .collect(),
            sensor_bindings: (from..from + n)
                .map(|i| IdentitySensorObservation {
                    sensor_id: format!("sensor-{i}"),
                    hostname: format!("{tenant}-host-{i}-{}", "x".repeat(pad)),
                    fqdn: None,
                    os_name: None,
                    source_type_id: 10,
                    observed_at_ms: at + i as i64,
                })
                .collect(),
            ip_intervals: (from..from + n)
                .map(|i| IdentityIpIntervalObservation {
                    ip: IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i)),
                    hostname: Some(format!("{tenant}-host-{i}")),
                    user: None,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: 10,
                    valid_from_ms: at + i as i64,
                    valid_to_ms: at + i as i64 + 1_000,
                })
                .collect(),
        };
        let budget = 256 * 1024;
        let mut b = EntityDirectoryBuilder::new(30).with_max_estimated_bytes(budget);
        for tenant in ["quiet-1", "quiet-2"] {
            b.fold_sidecar(&sidecar(tenant, 1, 40, base, 0));
        }
        for round in 0..20u32 {
            let at = base + 3_600_000 + i64::from(round) * 10_000;
            b.fold_sidecar(&sidecar("noisy", 1 + round * 200, 200, at, 100));
        }
        assert!(b.estimated_serialized_bytes() <= budget);
        for tenant in ["quiet-1", "quiet-2"] {
            assert_eq!(b.sid_to_user[tenant].len(), 40, "{tenant}");
            assert_eq!(b.sensor_to_host[tenant].len(), 40, "{tenant}");
            assert_eq!(b.ip_timelines[tenant].len(), 40, "{tenant}");
        }
        // The noisy tenant keeps its newest entries, and the budget is used, not just emptied.
        assert!(b.sid_to_user["noisy"].contains_key("S-1-5-21-4000"));
        assert!(!b.sid_to_user["noisy"].contains_key("S-1-5-21-1"));
        assert!(b.estimated_serialized_bytes() > budget / 2);
    }
}
