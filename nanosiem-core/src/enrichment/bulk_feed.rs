// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unified Declarative `BulkFeed` Engine (`NANOIPC1` binary CIDR snapshots + IOC feeds).
//!
//! Replaces ad-hoc vendor downloaders and JS sandboxes for bulk IP/CIDR and IOC feeds
//! (IPinfo Lite, ThreatFox, Tor Exit Nodes, Spur Anonymous Residential / DCH / IP Context,
//! and any future first-party declarative feed synced from `nano-rs/nano-enrichments`).
//!
//! Security invariants:
//! - Declarative YAML only (`#[serde(deny_unknown_fields)]`, `<= 1 MiB`): zero executable code.
//! - HTTPS-only egress (except test-only localhost opt-in) restricted to declared `allow` hosts
//!   and path prefixes; no `..` traversal; SSRF + DNS pinning on every hop.
//! - Manual redirect handling (`<= 5` hops, `Policy::none()`) that **strips** `Token`,
//!   `Authorization`, `Cookie`, and all custom auth headers on ANY cross-origin redirect and
//!   requires the redirect host to match `allow[*].redirect_hosts` (e.g. `storage.googleapis.com`).
//! - Bounded streaming decompression (`gzip`, `zstd`, or uncompressed) capped by
//!   `max_decompressed_bytes` (anti-zip-bomb / anti-OOM).
//! - Binary `NANOIPC1` format with 32-byte header, `xxh3_64` checksum, flat UTF-8 string pool,
//!   content-deduplicated attribute records, sibling-coalesced IPv4 + IPv6 CIDR prefix buckets,
//!   and zero-allocation `lookup(&self, ip: IpAddr)`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;
use xxhash_rust::xxh3::{xxh3_64, Xxh3};

use crate::enrichment::nano_feeds::{infer_ioc_type, NanoIocEntry, NanoIocFeedDoc};
use crate::inputlookup::{ProxyPolicy, SsrfConfig, SsrfError, SsrfValidator};

/// Maximum declarative YAML spec size (`1 MiB`).
pub const MAX_BULK_FEED_YAML_BYTES: usize = 1024 * 1024;

/// Maximum manual HTTP redirect hops followed when fetching a bulk feed.
pub const MAX_BULK_FEED_REDIRECTS: usize = 5;

/// Default maximum decompressed stream size (`512 MiB` when no tighter budget applies).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Hard upper bound for `max_decompressed_bytes` in a spec (`2 GiB`).
pub const HARD_MAX_DECOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Smallest fleet consumer `NANOIPC1` cap (`512 MiB`, matching `nano_budget`'s floor).
pub const MIN_CONSUMER_SNAP_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Smallest fleet consumer IOC JSON cap (`128 MiB`, matching `nano_budget`'s floor).
pub const MIN_CONSUMER_IOC_JSON_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Hard upper bound on compiled IP/CIDR rows per feed (prevents unbounded RAM growth).
pub const MAX_BULK_FEED_CIDR_RECORDS: u64 = 10_000_000;

/// Hard upper bound on deduplicated attribute records per IP/CIDR feed.
pub const MAX_BULK_FEED_UNIQUE_RECORDS: usize = 5_000_000;

/// Hard upper bound on compiled IOC entries per feed.
pub const MAX_BULK_FEED_IOC_RECORDS: usize = 2_000_000;

/// Hard upper bound on rows compiled by a `kind: lookup_table` BulkFeed
/// (matches `crate::lookup::MAX_LOOKUP_TABLE_ROWS`).
pub const MAX_BULK_FEED_LOOKUP_ROWS: usize = crate::lookup::MAX_LOOKUP_TABLE_ROWS as usize;

/// Per-line cap (`256 KiB`) for NDJSON / Lines parsing (anti-long-line OOM).
pub const MAX_BULK_FEED_LINE_BYTES: usize = 256 * 1024;

/// Per-record extracted field cap.
pub const MAX_BULK_FEED_FIELDS_PER_RECORD: usize = 64;

/// Per-value string byte cap (`1 KiB`, truncated on UTF-8 boundary).
pub const MAX_BULK_FEED_VALUE_BYTES: usize = 1024;

/// Maximum number of elements in a `StrList` value.
pub const MAX_BULK_FEED_LIST_LEN: usize = 64;

/// Maximum tolerated invalid-row ratio in percent (`5%`) when skipping bad lines/IPs.
pub const MAX_BULK_FEED_INVALID_RATIO_PCT: u64 = 5;

/// Minimum hard-expiry floor for compiled BulkFeed artifacts (`7 days`).
pub const MIN_BULK_FEED_HARD_EXPIRY_DAYS: i64 = 7;

/// Maximum hard-expiry ceiling for compiled BulkFeed artifacts (`365 days`).
pub const MAX_BULK_FEED_HARD_EXPIRY_DAYS: i64 = 365;

/// Binary magic for deduplicated IPv4+IPv6 CIDR snapshots (`NANOIPC1`).
pub const NANOIPC1_MAGIC: [u8; 8] = *b"NANOIPC1";

/// Binary format version for `NANOIPC1`.
pub const NANOIPC1_VERSION: u8 = 1;

/// Fixed 32-byte header size for `NANOIPC1`.
pub const NANOIPC1_HEADER_LEN: usize = 32;

/// Header flag indicating the body after byte 32 is Zstd-compressed.
pub const NANOIPC1_FLAG_ZSTD: u16 = 0x0001;

/// Slot kind tag encoded in byte 9 of the `NANOIPC1` header.
pub const NANOIPC1_SLOT_IP_GEO: u8 = 1;
pub const NANOIPC1_SLOT_IP_CONTEXT: u8 = 2;

/// Fetch timeout for bulk feed downloads (15 minutes).
const BULK_FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Errors returned by `BulkFeed` validation, fetching, compiling, or binary snap decoding.
#[derive(Debug, Error)]
pub enum BulkFeedError {
    #[error("BulkFeed YAML exceeds maximum size ({size} > {max} bytes)")]
    YamlTooLarge { size: usize, max: usize },

    #[error("Invalid BulkFeed YAML: {0}")]
    InvalidYaml(String),

    #[error("BulkFeed validation failed: {0}")]
    Validation(String),

    #[error("BulkFeed URL blocked by SSRF or allowlist policy: {0}")]
    BlockedUrl(String),

    #[error("BulkFeed HTTP fetch failed: {0}")]
    Fetch(String),

    #[error("BulkFeed stream exceeded decompressed cap ({limit} bytes)")]
    DecompressedTooLarge { limit: u64 },

    #[error("BulkFeed parse/compile error: {0}")]
    Compile(String),

    #[error("Invalid NANOIPC1 binary snapshot: {0}")]
    InvalidSnap(String),
}

// =============================================================================
// Declarative YAML Specification
// =============================================================================

/// Kind of bulk feed data compiled by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkFeedKind {
    IpCidr,
    Ioc,
    LookupTable,
}

impl BulkFeedKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IpCidr => "ip_cidr",
            Self::Ioc => "ioc",
            Self::LookupTable => "lookup_table",
        }
    }
}

/// Logical enrichment slot populated by a bulk feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkFeedSlot {
    IpGeo,
    IpContext,
    Ioc,
    LookupTable,
}

impl BulkFeedSlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IpGeo => "ip_geo",
            Self::IpContext => "ip_context",
            Self::Ioc => "ioc",
            Self::LookupTable => "lookup_table",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ip_geo" => Some(Self::IpGeo),
            "ip_context" => Some(Self::IpContext),
            "ioc" => Some(Self::Ioc),
            "lookup_table" => Some(Self::LookupTable),
            _ => None,
        }
    }

    pub const fn snap_slot_kind(self) -> u8 {
        match self {
            Self::IpGeo => NANOIPC1_SLOT_IP_GEO,
            Self::IpContext => NANOIPC1_SLOT_IP_CONTEXT,
            Self::Ioc | Self::LookupTable => 0,
        }
    }
}

/// Allowed outbound endpoint rule (host + path prefixes + explicit cross-origin redirect hosts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedEndpoint {
    pub host: String,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub redirect_hosts: Vec<String>,
}

/// Authentication mechanism for outbound bulk-feed fetches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BulkFeedAuth {
    #[default]
    None,
    ApiKeyHeader {
        header: String,
        #[serde(default)]
        credential: Option<String>,
    },
    Bearer {
        #[serde(default)]
        credential: Option<String>,
    },
    Basic {
        #[serde(default)]
        username_field: Option<String>,
        #[serde(default)]
        password_field: Option<String>,
    },
}

/// Supported bulk feed payload compressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BulkFeedCompression {
    #[default]
    None,
    Gzip,
    Zstd,
    Zip,
}

/// Supported bulk feed source formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkFeedFormat {
    Ndjson,
    Csv,
    Lines,
    Mmdb,
}

/// Source fetch + decoding parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkFeedSource {
    pub url: String,
    #[serde(default)]
    pub compression: BulkFeedCompression,
    pub format: BulkFeedFormat,
    #[serde(default)]
    pub max_decompressed_bytes: Option<u64>,
    #[serde(default)]
    pub delimiter: Option<char>,
    #[serde(default)]
    pub comment_prefix: Option<String>,
    #[serde(default)]
    pub has_header: Option<bool>,
}

/// Key and indicator extraction settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BulkFeedKey {
    /// IP / CIDR key field for `ip_cidr` feeds (e.g. `"ip"`, `"network"`, `"start_ip"`).
    #[serde(default)]
    pub field: Option<String>,
    /// Optional range end IP field for start/end IP range CSV feeds.
    #[serde(default)]
    pub end_field: Option<String>,
    /// Indicator column/path for `ioc` feeds (e.g. `"ioc_value"`).
    #[serde(default)]
    pub indicator_field: Option<String>,
    /// IOC type column/path for `ioc` feeds (e.g. `"ioc_type"`).
    #[serde(default)]
    pub ioc_type_field: Option<String>,
    /// Static IOC type when the source has no type column (e.g. `"ip"` for Tor exit nodes).
    #[serde(default)]
    pub static_ioc_type: Option<String>,
    /// Optional expiry timestamp column/path.
    #[serde(default)]
    pub expires_field: Option<String>,
    /// Optional threat type column/path (for `ioc` feeds).
    #[serde(default)]
    pub threat_type_field: Option<String>,
    /// Static threat type fallback (e.g. `"tor_exit"`).
    #[serde(default)]
    pub static_threat_type: Option<String>,
    /// Optional malware family column/path (for `ioc` feeds).
    #[serde(default)]
    pub malware_field: Option<String>,
    /// Optional confidence column/path (for `ioc` feeds).
    #[serde(default)]
    pub confidence_field: Option<String>,
    /// Static confidence fallback (`0..=100`).
    #[serde(default)]
    pub static_confidence: Option<u8>,
    /// Optional tags column/path (for `ioc` feeds).
    #[serde(default)]
    pub tags_field: Option<String>,
}

/// OCSF ingest-time stamping configuration for `ip_context` / `ip_geo` feeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BulkFeedOcsfStamp {
    #[serde(default = "default_ocsf_endpoints")]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub namespace: String,
}

fn default_ocsf_endpoints() -> Vec<String> {
    vec!["src_endpoint".to_string(), "dst_endpoint".to_string()]
}

fn default_schedule() -> String {
    "0 */6 * * *".to_string()
}

/// Lookup table target specification for `kind: lookup_table` BulkFeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkFeedLookupTableSpec {
    /// Strict target lookup table name (`^[a-z][a-z0-9_]{1,62}$`).
    pub table_name: String,
    /// Optional explicit column names (required for headerless multi-column CSV
    /// feeds such as Tranco `rank,domain`).
    #[serde(default)]
    pub columns: Vec<String>,
    /// Optional primary/indexed lookup key column (must exist in `columns` when
    /// `columns` is non-empty).
    #[serde(default)]
    pub primary_key: Option<String>,
    /// Optional row cap (`1..=1_000_000`).
    #[serde(default)]
    pub max_rows: Option<usize>,
    /// Optional lookup table description persisted in the registry.
    #[serde(default)]
    pub description: Option<String>,
}

/// Top-level declarative `BulkFeed` YAML specification (`version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkFeedSpec {
    pub version: u32,
    pub slug: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub kind: BulkFeedKind,
    pub slot: BulkFeedSlot,
    #[serde(default)]
    pub replaces_slot: Option<BulkFeedSlot>,
    #[serde(default = "default_schedule")]
    pub schedule: String,
    pub allow: Vec<AllowedEndpoint>,
    #[serde(default)]
    pub auth: BulkFeedAuth,
    pub source: BulkFeedSource,
    #[serde(default)]
    pub key: BulkFeedKey,
    #[serde(default)]
    pub extract: BTreeMap<String, String>,
    #[serde(default)]
    pub ocsf_stamp: Option<BulkFeedOcsfStamp>,
    #[serde(default)]
    pub lookup_table: Option<BulkFeedLookupTableSpec>,
}

impl BulkFeedSpec {
    /// Parse and strictly validate a declarative `BulkFeed` YAML specification.
    pub fn from_yaml(yaml: &str) -> Result<Self, BulkFeedError> {
        Self::from_yaml_with_options(yaml, false)
    }

    /// Parse and validate a `BulkFeed` YAML specification, optionally allowing
    /// `http://127.0.0.1` / `localhost` in unit tests ONLY.
    #[cfg(test)]
    pub fn from_yaml_for_test(yaml: &str) -> Result<Self, BulkFeedError> {
        Self::from_yaml_with_options(yaml, true)
    }

    fn from_yaml_with_options(yaml: &str, allow_test_localhost: bool) -> Result<Self, BulkFeedError> {
        if yaml.len() > MAX_BULK_FEED_YAML_BYTES {
            return Err(BulkFeedError::YamlTooLarge {
                size: yaml.len(),
                max: MAX_BULK_FEED_YAML_BYTES,
            });
        }
        let spec: Self = crate::yaml_budget::from_str(yaml)
            .map_err(|e| BulkFeedError::InvalidYaml(e.to_string()))?;
        spec.validate_with_options(allow_test_localhost)?;
        Ok(spec)
    }

    /// Validate all structural, slot, cron, allowlist, and SSRF invariants.
    pub fn validate(&self) -> Result<(), BulkFeedError> {
        self.validate_with_options(false)
    }

    fn validate_with_options(&self, allow_test_localhost: bool) -> Result<(), BulkFeedError> {
        if self.version != 1 {
            return Err(BulkFeedError::Validation(format!(
                "unsupported BulkFeed spec version {} (expected 1)",
                self.version
            )));
        }

        // Validate slug: strict lowercase `[a-z0-9_-]{1,64}`.
        let slug = self.slug.trim();
        if slug.is_empty()
            || slug.len() > 64
            || slug != self.slug
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(BulkFeedError::Validation(format!(
                "invalid slug '{}': must match ^[a-z0-9_-]{{1,64}}$",
                self.slug
            )));
        }

        // Kind <-> slot consistency.
        match (self.kind, self.slot) {
            (BulkFeedKind::IpCidr, BulkFeedSlot::IpGeo | BulkFeedSlot::IpContext) => {}
            (BulkFeedKind::Ioc, BulkFeedSlot::Ioc) => {}
            (BulkFeedKind::LookupTable, BulkFeedSlot::LookupTable) => {}
            _ => {
                return Err(BulkFeedError::Validation(format!(
                    "incompatible kind '{}' and slot '{}'",
                    self.kind.as_str(),
                    self.slot.as_str()
                )));
            }
        }
        if let Some(rep) = self.replaces_slot {
            match (self.kind, rep) {
                (BulkFeedKind::IpCidr, BulkFeedSlot::IpGeo | BulkFeedSlot::IpContext) => {}
                (BulkFeedKind::Ioc, BulkFeedSlot::Ioc) => {}
                _ => {
                    return Err(BulkFeedError::Validation(format!(
                        "incompatible kind '{}' and replaces_slot '{}'",
                        self.kind.as_str(),
                        rep.as_str()
                    )));
                }
            }
        }

        // Validate cron schedule.
        crate::scheduler::validate_cron(&self.schedule).map_err(|e| {
            BulkFeedError::Validation(format!("invalid cron schedule '{}': {e}", self.schedule))
        })?;

        // Validate `allow` rules.
        if self.allow.is_empty() {
            return Err(BulkFeedError::Validation(
                "allow list must contain at least one AllowedEndpoint".to_string(),
            ));
        }
        for ep in &self.allow {
            validate_allowed_host(&ep.host, allow_test_localhost)?;
            for prefix in &ep.path_prefixes {
                if !prefix.starts_with('/') || prefix.contains("..") || prefix.contains('\\') {
                    return Err(BulkFeedError::Validation(format!(
                        "invalid allow path_prefix '{prefix}': must start with '/' and contain no '..'"
                    )));
                }
            }
            for rhost in &ep.redirect_hosts {
                validate_allowed_host(rhost, allow_test_localhost)?;
            }
        }

        // Validate `source.url`.
        if self.source.url.contains("..") {
            return Err(BulkFeedError::BlockedUrl(
                "source.url must not contain '..' path traversal".to_string(),
            ));
        }
        let parsed = Url::parse(&self.source.url)
            .map_err(|e| BulkFeedError::Validation(format!("invalid source.url: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(BulkFeedError::BlockedUrl(
                "source.url must not contain embedded credentials".to_string(),
            ));
        }
        if parsed.scheme() != "https" && !(allow_test_localhost && parsed.scheme() == "http") {
            return Err(BulkFeedError::BlockedUrl(format!(
                "source.url scheme '{}' is not allowed (HTTPS required)",
                parsed.scheme()
            )));
        }
        if !allow_test_localhost {
            SsrfValidator::default_secure()
                .validate_url(&self.source.url)
                .map_err(|e| BulkFeedError::BlockedUrl(e.to_string()))?;
        }
        if !self.url_matches_allow(&parsed) {
            return Err(BulkFeedError::BlockedUrl(format!(
                "source.url '{}' does not match any declared allow host/path_prefix",
                self.source.url
            )));
        }

        // Validate `max_decompressed_bytes`.
        if let Some(max_b) = self.source.max_decompressed_bytes {
            if max_b == 0 || max_b > HARD_MAX_DECOMPRESSED_BYTES {
                return Err(BulkFeedError::Validation(format!(
                    "source.max_decompressed_bytes must be within 1..={HARD_MAX_DECOMPRESSED_BYTES}"
                )));
            }
        }

        // Validate `source.delimiter` (P2-7: reject non-ASCII or control chars other than '\t'
        // so `delim as u8` never silently truncates multi-byte Unicode delimiters).
        if let Some(delim) = self.source.delimiter {
            if !delim.is_ascii() || (delim.is_ascii_control() && delim != '\t') {
                return Err(BulkFeedError::Validation(format!(
                    "invalid source.delimiter {:?}: must be printable ASCII or tab",
                    delim
                )));
            }
        }

        // Validate auth header name when ApiKeyHeader.
        if let BulkFeedAuth::ApiKeyHeader { header, .. } = &self.auth {
            let h = header.trim();
            if h.is_empty()
                || h.len() > 64
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(BulkFeedError::Validation(format!(
                    "invalid auth.header '{header}'"
                )));
            }
        }

        // Validate `key` and `lookup_table` requirements by kind & format.
        match self.kind {
            BulkFeedKind::IpCidr => {
                if self.lookup_table.is_some() {
                    return Err(BulkFeedError::Validation(
                        "lookup_table block is only valid for kind 'lookup_table'".to_string(),
                    ));
                }
                if self.source.format != BulkFeedFormat::Mmdb
                    && self
                        .key
                        .field
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                {
                    return Err(BulkFeedError::Validation(
                        "ip_cidr feed with non-mmdb format must specify key.field".to_string(),
                    ));
                }
            }
            BulkFeedKind::Ioc => {
                if self.lookup_table.is_some() {
                    return Err(BulkFeedError::Validation(
                        "lookup_table block is only valid for kind 'lookup_table'".to_string(),
                    ));
                }
                if self.source.format != BulkFeedFormat::Lines
                    && self
                        .key
                        .indicator_field
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                {
                    return Err(BulkFeedError::Validation(
                        "ioc feed with structured format must specify key.indicator_field"
                            .to_string(),
                    ));
                }
            }
            BulkFeedKind::LookupTable => {
                if self.ocsf_stamp.is_some() {
                    return Err(BulkFeedError::Validation(
                        "lookup_table feed must not specify ocsf_stamp".to_string(),
                    ));
                }
                if self.source.format == BulkFeedFormat::Mmdb {
                    return Err(BulkFeedError::Validation(
                        "lookup_table feed does not support format 'mmdb'".to_string(),
                    ));
                }
                let Some(lt) = &self.lookup_table else {
                    return Err(BulkFeedError::Validation(
                        "lookup_table feed must specify lookup_table configuration".to_string(),
                    ));
                };
                validate_lookup_table_spec(lt, self.source.format, self.source.has_header)?;
            }
        }

        // Validate `ocsf_stamp`.
        if let Some(stamp) = &self.ocsf_stamp {
            if !stamp.namespace.is_empty() {
                let ns = stamp.namespace.trim();
                if ns != stamp.namespace
                    || ns.len() > 64
                    || ns.starts_with("_nano_")
                    || !ns
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(BulkFeedError::Validation(format!(
                        "invalid ocsf_stamp.namespace '{}'",
                        stamp.namespace
                    )));
                }
            }
            for ep in &stamp.endpoints {
                if !matches!(ep.as_str(), "src_endpoint" | "dst_endpoint" | "device") {
                    return Err(BulkFeedError::Validation(format!(
                        "unsupported ocsf_stamp endpoint '{ep}'"
                    )));
                }
            }
        }

        // Reject control characters or empty paths in `extract`.
        for (out_key, path) in &self.extract {
            if out_key.trim().is_empty()
                || out_key.len() > 64
                || out_key.chars().any(char::is_control)
                || path.trim().is_empty()
                || path.chars().any(char::is_control)
            {
                return Err(BulkFeedError::Validation(format!(
                    "invalid extract mapping '{out_key}: {path}'"
                )));
            }
        }

        Ok(())
    }

    /// Return true if `url` matches one of the declared `allow` entries (host + path prefix).
    pub fn url_matches_allow(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let path = url.path();
        if path.contains("..") {
            return false;
        }
        self.allow.iter().any(|ep| {
            ep.host.eq_ignore_ascii_case(host)
                && (ep.path_prefixes.is_empty()
                    || ep.path_prefixes.iter().any(|p| path.starts_with(p.as_str())))
        })
    }

    /// Return true if `host` is explicitly listed in any `allow[*].redirect_hosts`.
    pub fn redirect_host_allowed(&self, host: &str) -> bool {
        self.allow.iter().any(|ep| {
            ep.redirect_hosts
                .iter()
                .any(|rh| rh.eq_ignore_ascii_case(host))
        })
    }

    /// Effective decompressed byte cap for this spec, bounded by BOTH the host's
    /// `nano-budget` ceiling AND any tighter `spec.source.max_decompressed_bytes`
    /// (never inflating a constrained budget back up to `HARD_MAX_DECOMPRESSED_BYTES`).
    pub fn effective_max_decompressed_bytes(&self) -> u64 {
        let budget_bytes =
            nano_budget::RuntimeResourceBudget::detect().mmdb_or_radix_max_file_bytes() as u64;
        compute_effective_max_decompressed_bytes(self.source.max_decompressed_bytes, budget_bytes)
    }

    /// Compute hard-expiry timestamp for artifacts compiled from this feed:
    /// `now + max(3 * schedule_period, 7 days)` (clamped to `<= 365 days`).
    pub fn compute_hard_expiry(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        compute_bulk_feed_hard_expiry(&self.schedule, now)
    }

    /// Effective target slot (honoring `replaces_slot` when set).
    pub fn effective_slot(&self) -> BulkFeedSlot {
        self.replaces_slot.unwrap_or(self.slot)
    }

    /// Namespace used for OCSF `unmapped.<namespace>` stamping (defaults to `slug`).
    pub fn effective_namespace(&self) -> String {
        self.ocsf_stamp
            .as_ref()
            .map(|s| s.namespace.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.slug)
            .to_string()
    }

    /// OCSF endpoint list stamped at ingest time.
    pub fn effective_endpoints(&self) -> Vec<String> {
        self.ocsf_stamp
            .as_ref()
            .filter(|s| !s.endpoints.is_empty())
            .map(|s| s.endpoints.clone())
            .unwrap_or_else(default_ocsf_endpoints)
    }

    /// Collect all allowed outbound domains (primary hosts + redirect hosts) for catalog metadata.
    pub fn allowed_domains(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for ep in &self.allow {
            set.insert(ep.host.to_ascii_lowercase());
            for rh in &ep.redirect_hosts {
                set.insert(rh.to_ascii_lowercase());
            }
        }
        set.into_iter().collect()
    }
}

/// Pure helper for [`BulkFeedSpec::effective_max_decompressed_bytes`]: takes the
/// tighter of `budget_bytes`, `HARD_MAX_DECOMPRESSED_BYTES`, and any explicit
/// `spec_max_bytes` (floor `1024` bytes).
pub fn compute_effective_max_decompressed_bytes(
    spec_max_bytes: Option<u64>,
    budget_bytes: u64,
) -> u64 {
    let budget_cap = budget_bytes.min(HARD_MAX_DECOMPRESSED_BYTES);
    let candidate = match spec_max_bytes {
        Some(spec_cap) => spec_cap.min(budget_cap),
        None => budget_cap.min(HARD_MAX_DECOMPRESSED_BYTES),
    };
    candidate.clamp(1024, HARD_MAX_DECOMPRESSED_BYTES)
}

/// Effective upper bound on compiled `NANOIPC1` `.snap` bytes (raw and compressed),
/// bounded to the smallest consumer floor (`MIN_CONSUMER_SNAP_MAX_BYTES`) so a large
/// jobs/API pod never emits a snapshot that smaller spool pods reject.
pub fn effective_max_snap_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .mmdb_or_radix_max_file_bytes()
        .min(MIN_CONSUMER_SNAP_MAX_BYTES)
}

/// Effective upper bound on compiled BulkFeed IOC JSON bytes.
pub fn effective_max_ioc_json_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .ioc_json_max_file_bytes()
        .min(MIN_CONSUMER_IOC_JSON_MAX_BYTES)
}

/// Parse a 5-field POSIX or 6/7-field Quartz cron schedule into `cron::Schedule`.
/// Handles POSIX Sunday (`dow = 0`, e.g. `"0 3 * * 0"`) cleanly by rewriting
/// standalone `0` in the 5th field to `SUN` when Quartz parsing rejects `0`.
fn parse_bulk_feed_cron(schedule: &str) -> Option<cron::Schedule> {
    let normalized = crate::scheduler::normalize_cron(schedule);
    if let Ok(sched) = cron::Schedule::from_str(&normalized) {
        return Some(sched);
    }
    let parts: Vec<&str> = schedule.split_whitespace().collect();
    if parts.len() == 5 && parts[4].split(',').any(|tok| tok == "0") {
        let fixed_dow = parts[4]
            .split(',')
            .map(|tok| if tok == "0" { "SUN" } else { tok })
            .collect::<Vec<_>>()
            .join(",");
        let fallback = format!(
            "0 {} {} {} {} {}",
            parts[0], parts[1], parts[2], parts[3], fixed_dow
        );
        return cron::Schedule::from_str(&fallback).ok();
    }
    None
}

/// Compute the hard-expiry timestamp for a BulkFeed artifact given its cron schedule:
/// `now + max(3 * schedule_period, 7 days)`, clamped at `<= 365 days`.
pub fn compute_bulk_feed_hard_expiry(schedule: &str, now: DateTime<Utc>) -> DateTime<Utc> {
    let min_ttl = chrono::Duration::days(MIN_BULK_FEED_HARD_EXPIRY_DAYS);
    let max_ttl = chrono::Duration::days(MAX_BULK_FEED_HARD_EXPIRY_DAYS);
    let period = parse_bulk_feed_cron(schedule)
        .and_then(|sched| {
            let mut upcoming = sched.after(&now);
            let first = upcoming.next()?;
            let second = upcoming.next()?;
            let delta = second.signed_duration_since(first);
            (delta > chrono::Duration::zero()).then_some(delta)
        })
        .unwrap_or_else(|| chrono::Duration::hours(24));
    let three_periods = period
        .checked_mul(3)
        .unwrap_or(max_ttl);
    let ttl = three_periods.max(min_ttl).min(max_ttl);
    now + ttl
}

/// Compute the next scheduled run time after `anchor` for a BulkFeed cron expression.
pub fn next_bulk_feed_sync_after(
    schedule: &str,
    anchor: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    parse_bulk_feed_cron(schedule)?.after(&anchor).next()
}

/// Return `true` when an enabled BulkFeed is due for a scheduled refresh at `now`.
///
/// - If `last_sync_at` is `None`, the feed has never completed a sync and is immediately due.
/// - Otherwise, returns `true` when the next cron tick strictly after `last_sync_at` is `<= now`.
pub fn is_bulk_feed_sync_due(
    schedule: &str,
    last_sync_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    let Some(last) = last_sync_at else {
        return true;
    };
    next_bulk_feed_sync_after(schedule, last).is_some_and(|next_at| next_at <= now)
}

/// Resolve a writable sized scratch directory for streaming bulk-feed downloads so large
/// downloads do not exhaust a small `tmpfs` `/tmp` mount (`size=100m` in Compose) or fail
/// on a read-only data volume mount (R2-12).
///
/// Precedence (first writable candidate wins):
/// 1. `NANO_SCRATCH_DIR`
/// 2. `<NANO_OCSF_SCRATCH_DIR>/bulk_feed_tmp`
/// 3. `<NANO_DATA_DIR>/bulk_feed_tmp`
/// 4. `<NANO_OCSF_DATA_DIR>/bulk_feed_tmp`
/// 5. `std::env::temp_dir()`
pub fn resolve_bulk_feed_scratch_dir() -> PathBuf {
    resolve_bulk_feed_scratch_dir_with_probe(
        std::env::var("NANO_SCRATCH_DIR").ok().as_deref(),
        std::env::var("NANO_OCSF_SCRATCH_DIR").ok().as_deref(),
        std::env::var("NANO_DATA_DIR").ok().as_deref(),
        std::env::var("NANO_OCSF_DATA_DIR").ok().as_deref(),
        std::env::temp_dir(),
        probe_dir_writable,
    )
}

fn bulk_feed_scratch_dir_candidates(
    scratch_dir: Option<&str>,
    ocsf_scratch_dir: Option<&str>,
    data_dir: Option<&str>,
    ocsf_data_dir: Option<&str>,
    fallback_temp: PathBuf,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(5);
    if let Some(s) = scratch_dir.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(s));
    }
    if let Some(s) = ocsf_scratch_dir.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(s).join("bulk_feed_tmp"));
    }
    if let Some(d) = data_dir.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(d).join("bulk_feed_tmp"));
    }
    if let Some(d) = ocsf_data_dir.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(d).join("bulk_feed_tmp"));
    }
    out.push(fallback_temp);
    out
}

fn probe_dir_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    tempfile::tempfile_in(dir).is_ok()
}

pub(crate) fn resolve_bulk_feed_scratch_dir_with_probe<F>(
    scratch_dir: Option<&str>,
    ocsf_scratch_dir: Option<&str>,
    data_dir: Option<&str>,
    ocsf_data_dir: Option<&str>,
    fallback_temp: PathBuf,
    mut is_writable: F,
) -> PathBuf
where
    F: FnMut(&Path) -> bool,
{
    let candidates = bulk_feed_scratch_dir_candidates(
        scratch_dir,
        ocsf_scratch_dir,
        data_dir,
        ocsf_data_dir,
        fallback_temp.clone(),
    );
    for dir in candidates {
        if is_writable(&dir) {
            return dir;
        }
    }
    fallback_temp
}

fn create_bulk_feed_staging_tempfile() -> std::io::Result<std::fs::File> {
    let candidates = bulk_feed_scratch_dir_candidates(
        std::env::var("NANO_SCRATCH_DIR").ok().as_deref(),
        std::env::var("NANO_OCSF_SCRATCH_DIR").ok().as_deref(),
        std::env::var("NANO_DATA_DIR").ok().as_deref(),
        std::env::var("NANO_OCSF_DATA_DIR").ok().as_deref(),
        std::env::temp_dir(),
    );
    for dir in &candidates {
        match std::fs::create_dir_all(dir).and_then(|()| tempfile::tempfile_in(dir)) {
            Ok(file) => return Ok(file),
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "Bulk-feed scratch directory candidate is not writable; trying next candidate"
                );
            }
        }
    }
    tempfile::tempfile()
}

/// Strip query strings, fragments, and embedded userinfo before storing a URL or
/// redirect Location in `last_sync_error` (prevents leaking presigned URL tokens).
pub fn sanitize_url_for_error(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    // Strip any userinfo (`user:pass@`) if present after a scheme.
    if let Some((scheme, rest)) = no_query.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(authority_end);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        return format!("{scheme}://{host}{path}");
    }
    no_query.to_string()
}

fn validate_allowed_host(host: &str, allow_test_localhost: bool) -> Result<(), BulkFeedError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(BulkFeedError::Validation(format!(
            "invalid allow host '{host}'"
        )));
    }
    if !allow_test_localhost {
        let probe = format!("https://{trimmed}/");
        SsrfValidator::default_secure()
            .validate_url(&probe)
            .map_err(|e| BulkFeedError::BlockedUrl(format!("allow host '{trimmed}': {e}")))?;
    }
    Ok(())
}

// =============================================================================
// SSRF-Safe Streaming Fetcher with Cross-Origin Credential Stripping
// =============================================================================

/// Auth headers attached ONLY to the initial / same-origin requests of a BulkFeed fetch.
pub fn resolve_bulk_feed_auth_headers(
    auth: &BulkFeedAuth,
    credentials: &HashMap<String, String>,
) -> Result<Vec<(String, String)>, BulkFeedError> {
    match auth {
        BulkFeedAuth::None => Ok(Vec::new()),
        BulkFeedAuth::ApiKeyHeader { header, credential } => {
            let key_name = credential.as_deref().unwrap_or("api_key");
            let val = credentials
                .get(key_name)
                .or_else(|| credentials.get(&key_name.to_ascii_lowercase()))
                .or_else(|| credentials.get(&key_name.to_ascii_uppercase()))
                .or_else(|| credentials.get("token"))
                .or_else(|| credentials.get("api_key"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BulkFeedError::Validation(format!(
                        "missing required credential field '{key_name}' for header '{header}'"
                    ))
                })?;
            Ok(vec![(header.clone(), val.to_string())])
        }
        BulkFeedAuth::Bearer { credential } => {
            let key_name = credential.as_deref().unwrap_or("token");
            let val = credentials
                .get(key_name)
                .or_else(|| credentials.get(&key_name.to_ascii_lowercase()))
                .or_else(|| credentials.get("bearer_token"))
                .or_else(|| credentials.get("token"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BulkFeedError::Validation(format!(
                        "missing required bearer credential field '{key_name}'"
                    ))
                })?;
            let header_val = if val
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
            {
                val.to_string()
            } else {
                format!("Bearer {val}")
            };
            Ok(vec![("Authorization".to_string(), header_val)])
        }
        BulkFeedAuth::Basic {
            username_field,
            password_field,
        } => {
            let u_key = username_field.as_deref().unwrap_or("username");
            let p_key = password_field.as_deref().unwrap_or("password");
            let user = credentials
                .get(u_key)
                .or_else(|| credentials.get("username"))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BulkFeedError::Validation(format!(
                        "missing required basic auth username field '{u_key}'"
                    ))
                })?;
            let pass = credentials
                .get(p_key)
                .or_else(|| credentials.get("password"))
                .map(String::as_str)
                .unwrap_or("");
            let encoded = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("{user}:{pass}").as_bytes(),
            );
            Ok(vec![(
                "Authorization".to_string(),
                format!("Basic {encoded}"),
            )])
        }
    }
}

/// Returns `true` when `a` and `b` share scheme, ASCII-case-insensitive host, and effective port.
pub fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Sensitive headers that MUST NEVER cross an origin boundary on HTTP redirects.
fn is_sensitive_auth_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization" | "token" | "cookie" | "x-api-key" | "auth-key" | "proxy-authorization"
    )
}

/// Fetch a `BulkFeedSpec` URL with per-hop SSRF validation + DNS pinning, manual
/// redirect following (`<= 5` hops), cross-origin credential stripping, and streaming
/// download into a bounded temporary file.
pub async fn fetch_bulk_feed_to_tempfile(
    spec: &BulkFeedSpec,
    credentials: &HashMap<String, String>,
) -> Result<std::fs::File, BulkFeedError> {
    fetch_bulk_feed_to_tempfile_with_options(spec, credentials, false).await
}

#[cfg(test)]
pub(crate) async fn fetch_bulk_feed_to_tempfile_for_test(
    spec: &BulkFeedSpec,
    credentials: &HashMap<String, String>,
) -> Result<std::fs::File, BulkFeedError> {
    fetch_bulk_feed_to_tempfile_with_options(spec, credentials, true).await
}

async fn fetch_bulk_feed_to_tempfile_with_options(
    spec: &BulkFeedSpec,
    credentials: &HashMap<String, String>,
    allow_test_localhost: bool,
) -> Result<std::fs::File, BulkFeedError> {
    spec.validate_with_options(allow_test_localhost)?;

    let auth_headers = resolve_bulk_feed_auth_headers(&spec.auth, credentials)?;
    let validator = if allow_test_localhost {
        SsrfValidator::new(SsrfConfig {
            allow_http: true,
            allow_private_networks: true,
            ..Default::default()
        })
    } else {
        SsrfValidator::default_secure()
    };

    let initial_url = Url::parse(&spec.source.url)
        .map_err(|e| BulkFeedError::Validation(format!("invalid source.url: {e}")))?;
    let mut current_url = initial_url.clone();
    let mut send_auth = true;

    let mut response = None;
    for hop in 0..=MAX_BULK_FEED_REDIRECTS {
        let builder = reqwest::Client::builder()
            .timeout(BULK_FEED_FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_gzip()
            .user_agent("nano-bulkfeed/1.0");

        let (client, pinned_url) = validator
            .build_pinned_client(current_url.as_str(), builder, ProxyPolicy::Direct)
            .await
            .map_err(|e: SsrfError| BulkFeedError::BlockedUrl(e.to_string()))?;

        let mut req = client.get(pinned_url.clone());
        if send_auth {
            for (k, v) in &auth_headers {
                req = req.header(k.as_str(), v.as_str());
            }
        }

        let resp = req.send().await.map_err(|e| {
            BulkFeedError::Fetch(format!("hop {hop} request failed: {}", e.without_url()))
        })?;

        if resp.status().is_redirection() {
            if hop == MAX_BULK_FEED_REDIRECTS {
                return Err(BulkFeedError::Fetch(format!(
                    "exceeded maximum of {MAX_BULK_FEED_REDIRECTS} HTTP redirects"
                )));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    BulkFeedError::Fetch("redirect response missing Location header".to_string())
                })?;

            let next_url = current_url.join(location).map_err(|e| {
                let scrubbed = sanitize_url_for_error(location);
                BulkFeedError::BlockedUrl(format!("invalid redirect Location '{scrubbed}': {e}"))
            })?;

            if !next_url.username().is_empty() || next_url.password().is_some() {
                return Err(BulkFeedError::BlockedUrl(
                    "redirect URL must not contain embedded credentials".to_string(),
                ));
            }
            if next_url.path().contains("..") {
                return Err(BulkFeedError::BlockedUrl(
                    "redirect URL must not contain '..' path traversal".to_string(),
                ));
            }

            // Refuse HTTPS -> HTTP downgrade.
            if current_url.scheme() == "https" && next_url.scheme() != "https" {
                return Err(BulkFeedError::BlockedUrl(format!(
                    "refused HTTPS->{} downgrade redirect",
                    next_url.scheme()
                )));
            }
            if next_url.scheme() != "https"
                && !(allow_test_localhost && next_url.scheme() == "http")
            {
                return Err(BulkFeedError::BlockedUrl(format!(
                    "disallowed redirect scheme '{}'",
                    next_url.scheme()
                )));
            }

            let next_host = next_url.host_str().ok_or_else(|| {
                BulkFeedError::BlockedUrl("redirect URL missing host".to_string())
            })?;
            let same_origin = is_same_origin(&initial_url, &next_url);

            if same_origin {
                // Re-enforce `allow[*].path_prefixes` on same-origin redirects so a redirect
                // cannot escape the declared path prefix while still carrying auth headers.
                if !spec.url_matches_allow(&next_url) {
                    return Err(BulkFeedError::BlockedUrl(format!(
                        "same-origin redirect path '{}' is not allowed by allow[*].path_prefixes",
                        next_url.path()
                    )));
                }
            } else {
                // CRITICAL SECURITY: strip ALL credentials (`Token`, `Authorization`, `Cookie`,
                // and any custom auth headers) on ANY cross-origin redirect, AND require the
                // redirect host to be explicitly listed in `allow[*].redirect_hosts`.
                let _ = is_sensitive_auth_header; // documented contract; we drop EVERY auth header!
                if !spec.redirect_host_allowed(next_host) {
                    return Err(BulkFeedError::BlockedUrl(format!(
                        "cross-origin redirect host '{next_host}' is not listed in allow[*].redirect_hosts"
                    )));
                }
                send_auth = false;
            }

            current_url = next_url;
            continue;
        }

        if !resp.status().is_success() {
            return Err(BulkFeedError::Fetch(format!(
                "upstream returned HTTP {}",
                resp.status()
            )));
        }

        response = Some(resp);
        break;
    }

    let mut resp = response
        .ok_or_else(|| BulkFeedError::Fetch("no HTTP response received".to_string()))?;

    let max_bytes = spec.effective_max_decompressed_bytes();
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(BulkFeedError::DecompressedTooLarge { limit: max_bytes });
        }
    }

    let mut tmp = create_bulk_feed_staging_tempfile()
        .map_err(|e| BulkFeedError::Fetch(format!("create bulk feed staging tempfile: {e}")))?;
    let mut written: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        BulkFeedError::Fetch(format!("stream response chunk failed: {}", e.without_url()))
    })? {
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            return Err(BulkFeedError::DecompressedTooLarge { limit: max_bytes });
        }
        tmp.write_all(&chunk)
            .map_err(|e| BulkFeedError::Fetch(format!("write staging tempfile: {e}")))?;
    }
    tmp.flush()
        .map_err(|e| BulkFeedError::Fetch(format!("flush staging tempfile: {e}")))?;
    std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(0))
        .map_err(|e| BulkFeedError::Fetch(format!("rewind staging tempfile: {e}")))?;
    Ok(tmp)
}

// =============================================================================
// Binary Deduplicated IPv4+IPv6 CIDR Snapshot Format (`NANOIPC1`)
// =============================================================================

/// Typed attribute value inside a `BulkIpCidrSnap` record (wire tags `0..=3`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpFeedValue {
    Str(String),
    Int(i64),
    Bool(bool),
    StrList(Vec<String>),
}

/// Interned attribute record referenced by `record_id: u32`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InternedRecord {
    /// Sorted by `key_str_id` (ascending) for canonical deduplication & lookup.
    fields: Vec<(u32, InternedValue)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum InternedValue {
    Str(u32),
    Int(i64),
    Bool(bool),
    StrList(Vec<u32>),
}

/// Zero-allocation view of one attribute value in [`BulkIpCidrSnap`].
#[derive(Debug, Clone, Copy)]
pub enum IpFeedValueView<'a> {
    Str(&'a str),
    Int(i64),
    Bool(bool),
    StrList(&'a [u32], &'a BulkIpCidrSnap),
}

impl<'a> IpFeedValueView<'a> {
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            Self::Str(s) => Some(*s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Str(s) => serde_json::Value::String((*s).to_string()),
            Self::Int(n) => serde_json::Value::Number((*n).into()),
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::StrList(ids, snap) => serde_json::Value::Array(
                ids.iter()
                    .filter_map(|&id| snap.str_at(id))
                    .map(|s| serde_json::Value::String(s.to_string()))
                    .collect(),
            ),
        }
    }
}

/// Zero-allocation borrowed view of one IP/CIDR attribute record inside [`BulkIpCidrSnap`].
#[derive(Debug, Clone, Copy)]
pub struct IpFeedRecordView<'a> {
    snap: &'a BulkIpCidrSnap,
    rec_idx: usize,
}

impl<'a> IpFeedRecordView<'a> {
    /// Iterate over `(key, value)` pairs without allocating.
    pub fn fields(&self) -> impl Iterator<Item = (&'a str, IpFeedValueView<'a>)> + 'a {
        let snap = self.snap;
        snap.records[self.rec_idx]
            .fields
            .iter()
            .filter_map(move |(k_id, val)| {
                let key = snap.str_at(*k_id)?;
                let view = match val {
                    InternedValue::Str(s_id) => IpFeedValueView::Str(snap.str_at(*s_id)?),
                    InternedValue::Int(n) => IpFeedValueView::Int(*n),
                    InternedValue::Bool(b) => IpFeedValueView::Bool(*b),
                    InternedValue::StrList(ids) => IpFeedValueView::StrList(ids.as_slice(), snap),
                };
                Some((key, view))
            })
    }

    /// Look up one field value by exact key name (zero allocations).
    pub fn get(&self, key: &str) -> Option<IpFeedValueView<'a>> {
        self.fields().find_map(|(k, v)| (k == key).then_some(v))
    }

    pub fn get_str(&self, key: &str) -> Option<&'a str> {
        self.get(key).and_then(|v| v.as_str())
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.as_i64())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|v| v.as_bool())
    }

    pub fn get_str_list(&self, key: &str) -> Option<Vec<&'a str>> {
        match self.get(key)? {
            IpFeedValueView::StrList(ids, snap) => {
                Some(ids.iter().filter_map(|&id| snap.str_at(id)).collect())
            }
            IpFeedValueView::Str(s) => Some(vec![s]),
            _ => None,
        }
    }

    /// Materialize this record as a JSON object map (used when stamping `unmapped.<namespace>`).
    pub fn to_json_map(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        for (k, v) in self.fields() {
            map.insert(k.to_string(), v.to_json());
        }
        map
    }
}

/// Immutable, content-deduplicated IPv4+IPv6 CIDR snapshot (`NANOIPC1`).
#[derive(Debug, Clone)]
pub struct BulkIpCidrSnap {
    pub slug: String,
    pub namespace: String,
    pub slot_kind: u8,
    pub replaces_slot: Option<BulkFeedSlot>,
    pub endpoints: Vec<String>,
    pub created_at_ms: i64,
    pub hard_expiry_ms: i64,
    /// Flat UTF-8 string pool (`string_offsets.len() == string_count + 1`).
    string_bytes: String,
    string_offsets: Vec<u32>,
    /// Deduplicated attribute records (`record_id: u32`).
    records: Vec<InternedRecord>,
    /// Fast `/32` IPv4 host entries (`sorted by ip_u32 ASC`).
    v4_host_entries: Vec<(u32, u32)>,
    /// Remaining IPv4 prefix buckets (`prefix < 32`), sorted by `prefix DESC`.
    v4_buckets: Vec<(u8, Vec<(u32, u32)>)>,
    /// Fast `/128` IPv6 host entries (`sorted by ip_u128 ASC`).
    v6_host_entries: Vec<(u128, u32)>,
    /// Remaining IPv6 prefix buckets (`prefix < 128`), sorted by `prefix DESC`.
    v6_buckets: Vec<(u8, Vec<(u128, u32)>)>,
}

impl BulkIpCidrSnap {
    #[inline]
    fn str_at(&self, id: u32) -> Option<&str> {
        let idx = id as usize;
        let start = *self.string_offsets.get(idx)? as usize;
        let end = *self.string_offsets.get(idx + 1)? as usize;
        self.string_bytes.get(start..end)
    }

    /// Total number of CIDR/IP entries stored (IPv4 + IPv6).
    pub fn cidr_count(&self) -> usize {
        self.v4_host_entries.len()
            + self.v4_buckets.iter().map(|(_, v)| v.len()).sum::<usize>()
            + self.v6_host_entries.len()
            + self.v6_buckets.iter().map(|(_, v)| v.len()).sum::<usize>()
    }

    /// Total number of deduplicated attribute records.
    pub fn unique_record_count(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if `hard_expiry_ms > 0 && now_ms >= hard_expiry_ms`.
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        self.hard_expiry_ms > 0 && now_ms >= self.hard_expiry_ms
    }

    /// Zero-allocation longest-prefix IPv4/IPv6 lookup.
    #[inline]
    pub fn lookup(&self, ip: IpAddr) -> Option<IpFeedRecordView<'_>> {
        let ip = canonicalize_ip(ip);
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                if !self.v4_host_entries.is_empty() {
                    if let Ok(idx) = self.v4_host_entries.binary_search_by_key(&raw, |(k, _)| *k) {
                        let rec_id = self.v4_host_entries[idx].1 as usize;
                        if rec_id < self.records.len() {
                            return Some(IpFeedRecordView {
                                snap: self,
                                rec_idx: rec_id,
                            });
                        }
                    }
                }
                for (prefix, entries) in &self.v4_buckets {
                    let masked = mask_v4(raw, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |(k, _)| *k) {
                        let rec_id = entries[idx].1 as usize;
                        if rec_id < self.records.len() {
                            return Some(IpFeedRecordView {
                                snap: self,
                                rec_idx: rec_id,
                            });
                        }
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                if !self.v6_host_entries.is_empty() {
                    if let Ok(idx) = self.v6_host_entries.binary_search_by_key(&raw, |(k, _)| *k) {
                        let rec_id = self.v6_host_entries[idx].1 as usize;
                        if rec_id < self.records.len() {
                            return Some(IpFeedRecordView {
                                snap: self,
                                rec_idx: rec_id,
                            });
                        }
                    }
                }
                for (prefix, entries) in &self.v6_buckets {
                    let masked = mask_v6(raw, *prefix);
                    if let Ok(idx) = entries.binary_search_by_key(&masked, |(k, _)| *k) {
                        let rec_id = entries[idx].1 as usize;
                        if rec_id < self.records.len() {
                            return Some(IpFeedRecordView {
                                snap: self,
                                rec_idx: rec_id,
                            });
                        }
                    }
                }
                None
            }
        }
    }

    /// Iterate over every IPv4 & IPv6 CIDR entry as `(cidr_string, record_view)` for ClickHouse loading.
    pub fn iter_cidrs(&self) -> impl Iterator<Item = (String, IpFeedRecordView<'_>)> + '_ {
        let v4_hosts = self.v4_host_entries.iter().map(|&(ip, rec)| {
            (
                format!("{}/32", Ipv4Addr::from(ip)),
                IpFeedRecordView {
                    snap: self,
                    rec_idx: rec as usize,
                },
            )
        });
        let v4_nets = self.v4_buckets.iter().flat_map(move |(prefix, entries)| {
            entries.iter().map(move |&(net, rec)| {
                (
                    format!("{}/{prefix}", Ipv4Addr::from(net)),
                    IpFeedRecordView {
                        snap: self,
                        rec_idx: rec as usize,
                    },
                )
            })
        });
        let v6_hosts = self.v6_host_entries.iter().map(|&(ip, rec)| {
            (
                format!("{}/128", Ipv6Addr::from(ip)),
                IpFeedRecordView {
                    snap: self,
                    rec_idx: rec as usize,
                },
            )
        });
        let v6_nets = self.v6_buckets.iter().flat_map(move |(prefix, entries)| {
            entries.iter().map(move |&(net, rec)| {
                (
                    format!("{}/{prefix}", Ipv6Addr::from(net)),
                    IpFeedRecordView {
                        snap: self,
                        rec_idx: rec as usize,
                    },
                )
            })
        });
        v4_hosts.chain(v4_nets).chain(v6_hosts).chain(v6_nets)
    }

    /// Encode this snapshot into the Zstd-framed `NANOIPC1` binary format with 32 B header
    /// & full-image (header-with-zeroed-checksum + body) `xxh3_64`, bounded by the fleet
    /// consumer ceiling ([`effective_max_snap_bytes`]).
    pub fn encode_zstd(&self) -> Result<Vec<u8>, BulkFeedError> {
        self.encode_zstd_bounded(effective_max_snap_bytes())
    }

    /// Encode this snapshot into `NANOIPC1` format enforcing `max_bytes` on both the
    /// uncompressed payload and the final compressed wire image.
    pub fn encode_zstd_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, BulkFeedError> {
        let mut raw = Vec::with_capacity(4096);

        // 1. Metadata
        write_str_u16(&mut raw, &self.slug)?;
        write_str_u16(&mut raw, &self.namespace)?;
        raw.push(self.replaces_slot.map(BulkFeedSlot::snap_slot_kind).unwrap_or(0));
        let ep_count = u8::try_from(self.endpoints.len())
            .map_err(|_| BulkFeedError::InvalidSnap("too many endpoints".to_string()))?;
        raw.push(ep_count);
        for ep in &self.endpoints {
            write_str_u16(&mut raw, ep)?;
        }

        // 2. Flat string pool
        let sb_len = u32::try_from(self.string_bytes.len())
            .map_err(|_| BulkFeedError::InvalidSnap("string pool exceeds 4 GiB".to_string()))?;
        raw.extend_from_slice(&sb_len.to_le_bytes());
        raw.extend_from_slice(self.string_bytes.as_bytes());
        let str_count = self.string_offsets.len().saturating_sub(1);
        let sc_u32 = u32::try_from(str_count)
            .map_err(|_| BulkFeedError::InvalidSnap("string count overflow".to_string()))?;
        raw.extend_from_slice(&sc_u32.to_le_bytes());
        for &off in &self.string_offsets {
            raw.extend_from_slice(&off.to_le_bytes());
        }

        // 3. Deduplicated attribute table
        let rec_count = u32::try_from(self.records.len())
            .map_err(|_| BulkFeedError::InvalidSnap("record count overflow".to_string()))?;
        raw.extend_from_slice(&rec_count.to_le_bytes());
        for rec in &self.records {
            let f_count = u16::try_from(rec.fields.len())
                .map_err(|_| BulkFeedError::InvalidSnap("field count overflow".to_string()))?;
            raw.extend_from_slice(&f_count.to_le_bytes());
            for (k_id, val) in &rec.fields {
                raw.extend_from_slice(&k_id.to_le_bytes());
                match val {
                    InternedValue::Str(s_id) => {
                        raw.push(0);
                        raw.extend_from_slice(&s_id.to_le_bytes());
                    }
                    InternedValue::Int(n) => {
                        raw.push(1);
                        raw.extend_from_slice(&n.to_le_bytes());
                    }
                    InternedValue::Bool(b) => {
                        raw.push(2);
                        raw.push(u8::from(*b));
                    }
                    InternedValue::StrList(ids) => {
                        raw.push(3);
                        let l = u16::try_from(ids.len()).map_err(|_| {
                            BulkFeedError::InvalidSnap("string list overflow".to_string())
                        })?;
                        raw.extend_from_slice(&l.to_le_bytes());
                        for &s_id in ids {
                            raw.extend_from_slice(&s_id.to_le_bytes());
                        }
                    }
                }
            }
        }

        // 4. IPv4 prefix buckets (including `/32` first if non-empty)
        let mut v4_all: Vec<(u8, &[(u32, u32)])> = Vec::new();
        if !self.v4_host_entries.is_empty() {
            v4_all.push((32, &self.v4_host_entries));
        }
        for (p, entries) in &self.v4_buckets {
            if !entries.is_empty() {
                v4_all.push((*p, entries));
            }
        }
        raw.push(v4_all.len() as u8);
        for (prefix, entries) in v4_all {
            raw.push(prefix);
            raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for &(net, rec_id) in entries {
                raw.extend_from_slice(&net.to_le_bytes());
                raw.extend_from_slice(&rec_id.to_le_bytes());
            }
        }

        // 5. IPv6 prefix buckets (including `/128` first if non-empty)
        let mut v6_all: Vec<(u8, &[(u128, u32)])> = Vec::new();
        if !self.v6_host_entries.is_empty() {
            v6_all.push((128, &self.v6_host_entries));
        }
        for (p, entries) in &self.v6_buckets {
            if !entries.is_empty() {
                v6_all.push((*p, entries));
            }
        }
        raw.push(v6_all.len() as u8);
        for (prefix, entries) in v6_all {
            raw.push(prefix);
            raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for &(net, rec_id) in entries {
                raw.extend_from_slice(&net.to_le_bytes());
                raw.extend_from_slice(&rec_id.to_le_bytes());
            }
        }

        if raw.len() > max_bytes {
            return Err(BulkFeedError::InvalidSnap(format!(
                "compiled NANOIPC1 raw payload exceeds consumer cap ({} > {max_bytes} bytes)",
                raw.len()
            )));
        }

        let compressed = zstd::bulk::compress(&raw, 3)
            .map_err(|e| BulkFeedError::InvalidSnap(format!("zstd compress NANOIPC1: {e}")))?;
        drop(raw);

        let total_len = NANOIPC1_HEADER_LEN.saturating_add(compressed.len());
        if total_len > max_bytes {
            return Err(BulkFeedError::InvalidSnap(format!(
                "compiled NANOIPC1 image exceeds consumer cap ({total_len} > {max_bytes} bytes)"
            )));
        }

        let mut header = [0u8; NANOIPC1_HEADER_LEN];
        header[0..8].copy_from_slice(&NANOIPC1_MAGIC);
        header[8] = NANOIPC1_VERSION;
        header[9] = self.slot_kind;
        header[10..12].copy_from_slice(&NANOIPC1_FLAG_ZSTD.to_le_bytes());
        // Bytes 12..20 stay zeroed while computing full-image xxh3_64 checksum.
        header[20..26].copy_from_slice(&encode_u48_ms(self.created_at_ms));
        header[26..32].copy_from_slice(&encode_u48_ms(self.hard_expiry_ms));
        let checksum = compute_nanoipc1_checksum(&header, &compressed);
        header[12..20].copy_from_slice(&checksum.to_le_bytes());

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(&compressed);
        Ok(out)
    }

    /// Decode a Zstd-framed `NANOIPC1` binary snapshot with strict full-image checksum,
    /// allocation DoS guards, ascending key + masked prefix validation, and size cap.
    pub fn decode_zstd(bytes: &[u8], max_bytes: usize) -> Result<Self, BulkFeedError> {
        if bytes.len() < NANOIPC1_HEADER_LEN {
            return Err(BulkFeedError::InvalidSnap(
                "truncated NANOIPC1 header".to_string(),
            ));
        }
        let header: [u8; NANOIPC1_HEADER_LEN] = bytes[0..NANOIPC1_HEADER_LEN].try_into().unwrap();
        if header[0..8] != NANOIPC1_MAGIC {
            return Err(BulkFeedError::InvalidSnap(
                "invalid NANOIPC1 magic".to_string(),
            ));
        }
        let version = header[8];
        if version != NANOIPC1_VERSION {
            return Err(BulkFeedError::InvalidSnap(format!(
                "unsupported NANOIPC1 version {version}"
            )));
        }
        let slot_kind = header[9];
        if slot_kind != NANOIPC1_SLOT_IP_GEO && slot_kind != NANOIPC1_SLOT_IP_CONTEXT {
            return Err(BulkFeedError::InvalidSnap(format!(
                "invalid NANOIPC1 slot_kind {slot_kind}"
            )));
        }
        let flags = u16::from_le_bytes([header[10], header[11]]);
        if (flags & !NANOIPC1_FLAG_ZSTD) != 0 {
            return Err(BulkFeedError::InvalidSnap(format!(
                "unsupported NANOIPC1 flags 0x{flags:04x}"
            )));
        }
        let expected_hash = u64::from_le_bytes(header[12..20].try_into().unwrap());
        let created_at_ms = decode_u48_ms(&header[20..26]);
        let hard_expiry_ms = decode_u48_ms(&header[26..32]);

        let body_wire = &bytes[NANOIPC1_HEADER_LEN..];
        let actual_hash = compute_nanoipc1_checksum(&header, body_wire);
        if actual_hash != expected_hash {
            return Err(BulkFeedError::InvalidSnap(
                "NANOIPC1 xxh3_64 checksum mismatch".to_string(),
            ));
        }

        let raw = if (flags & NANOIPC1_FLAG_ZSTD) != 0 {
            let mut decoder = zstd::stream::read::Decoder::new(body_wire)
                .map_err(|e| BulkFeedError::InvalidSnap(format!("open zstd decoder: {e}")))?;
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((max_bytes as u64).saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| BulkFeedError::InvalidSnap(format!("zstd decode NANOIPC1: {e}")))?;
            if out.len() > max_bytes {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "NANOIPC1 decompressed body exceeds cap ({max_bytes} bytes)"
                )));
            }
            out
        } else {
            if body_wire.len() > max_bytes {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "NANOIPC1 uncompressed body exceeds cap ({max_bytes} bytes)"
                )));
            }
            body_wire.to_vec()
        };

        let mut cur = SliceCursor::new(&raw);

        // 1. Metadata
        let slug = cur.read_str_u16()?;
        let namespace = cur.read_str_u16()?;
        let replaces_slot = match cur.read_u8()? {
            0 => None,
            NANOIPC1_SLOT_IP_GEO => Some(BulkFeedSlot::IpGeo),
            NANOIPC1_SLOT_IP_CONTEXT => Some(BulkFeedSlot::IpContext),
            other => {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "invalid replaces_slot tag {other}"
                )));
            }
        };
        let ep_count = cur.read_u8()? as usize;
        cur.ensure_capacity(ep_count, 2, "endpoints")?;
        let mut endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            endpoints.push(cur.read_str_u16()?);
        }

        // 2. Flat string pool
        let sb_len = cur.read_u32()? as usize;
        let sb_slice = cur.read_bytes(sb_len)?;
        let string_bytes = std::str::from_utf8(sb_slice)
            .map_err(|e| BulkFeedError::InvalidSnap(format!("invalid UTF-8 string pool: {e}")))?
            .to_string();
        let str_count = cur.read_u32()? as usize;
        let offset_count = str_count
            .checked_add(1)
            .ok_or_else(|| BulkFeedError::InvalidSnap("string count overflow".to_string()))?;
        cur.ensure_capacity(offset_count, 4, "string_offsets")?;
        let mut string_offsets = Vec::with_capacity(offset_count);
        let mut prev_off = 0u32;
        for i in 0..=str_count {
            let off = cur.read_u32()?;
            if (i == 0 && off != 0)
                || off < prev_off
                || (off as usize) > string_bytes.len()
                || !string_bytes.is_char_boundary(off as usize)
            {
                return Err(BulkFeedError::InvalidSnap(
                    "invalid string pool offset".to_string(),
                ));
            }
            prev_off = off;
            string_offsets.push(off);
        }

        // 3. Deduplicated attribute table
        let rec_count = cur.read_u32()? as usize;
        cur.ensure_capacity(rec_count, 2, "records")?;
        let mut records = Vec::with_capacity(rec_count);
        for _ in 0..rec_count {
            let f_count = cur.read_u16()? as usize;
            cur.ensure_capacity(f_count, 5, "record fields")?;
            let mut fields = Vec::with_capacity(f_count);
            for _ in 0..f_count {
                let k_id = cur.read_u32()?;
                if (k_id as usize) >= str_count {
                    return Err(BulkFeedError::InvalidSnap(
                        "record key string id out of bounds".to_string(),
                    ));
                }
                let tag = cur.read_u8()?;
                let val = match tag {
                    0 => {
                        let s_id = cur.read_u32()?;
                        if (s_id as usize) >= str_count {
                            return Err(BulkFeedError::InvalidSnap(
                                "record value string id out of bounds".to_string(),
                            ));
                        }
                        InternedValue::Str(s_id)
                    }
                    1 => InternedValue::Int(cur.read_i64()?),
                    2 => InternedValue::Bool(cur.read_u8()? != 0),
                    3 => {
                        let l = cur.read_u16()? as usize;
                        cur.ensure_capacity(l, 4, "record string list")?;
                        let mut ids = Vec::with_capacity(l);
                        for _ in 0..l {
                            let s_id = cur.read_u32()?;
                            if (s_id as usize) >= str_count {
                                return Err(BulkFeedError::InvalidSnap(
                                    "record list string id out of bounds".to_string(),
                                ));
                            }
                            ids.push(s_id);
                        }
                        InternedValue::StrList(ids)
                    }
                    other => {
                        return Err(BulkFeedError::InvalidSnap(format!(
                            "unknown value tag {other}"
                        )));
                    }
                };
                fields.push((k_id, val));
            }
            records.push(InternedRecord { fields });
        }

        // 4. IPv4 prefix buckets
        let v4_bucket_count = cur.read_u8()? as usize;
        if v4_bucket_count > 33 {
            return Err(BulkFeedError::InvalidSnap(format!(
                "invalid IPv4 bucket count {v4_bucket_count}"
            )));
        }
        cur.ensure_capacity(v4_bucket_count, 5, "IPv4 buckets")?;
        let mut seen_v4_prefixes = [false; 33];
        let mut v4_host_entries = Vec::new();
        let mut v4_buckets = Vec::with_capacity(v4_bucket_count);
        for _ in 0..v4_bucket_count {
            let prefix = cur.read_u8()?;
            if prefix > 32 {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "invalid IPv4 prefix {prefix}"
                )));
            }
            if seen_v4_prefixes[prefix as usize] {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "duplicate IPv4 prefix bucket /{prefix}"
                )));
            }
            seen_v4_prefixes[prefix as usize] = true;
            let count = cur.read_u32()? as usize;
            cur.ensure_capacity(count, 8, "IPv4 entries")?;
            let mut entries = Vec::with_capacity(count);
            let mut prev_net: Option<u32> = None;
            for _ in 0..count {
                let net = cur.read_u32()?;
                let rec_id = cur.read_u32()?;
                if mask_v4(net, prefix) != net {
                    return Err(BulkFeedError::InvalidSnap(format!(
                        "unmasked IPv4 network 0x{net:08x} in /{prefix} bucket"
                    )));
                }
                if prev_net.is_some_and(|prev| net <= prev) {
                    return Err(BulkFeedError::InvalidSnap(format!(
                        "IPv4 /{prefix} entries are not strictly ascending"
                    )));
                }
                prev_net = Some(net);
                if (rec_id as usize) >= records.len() {
                    return Err(BulkFeedError::InvalidSnap(
                        "IPv4 entry record_id out of bounds".to_string(),
                    ));
                }
                entries.push((net, rec_id));
            }
            if prefix == 32 {
                v4_host_entries = entries;
            } else {
                v4_buckets.push((prefix, entries));
            }
        }
        v4_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        // 5. IPv6 prefix buckets
        let v6_bucket_count = cur.read_u8()? as usize;
        if v6_bucket_count > 129 {
            return Err(BulkFeedError::InvalidSnap(format!(
                "invalid IPv6 bucket count {v6_bucket_count}"
            )));
        }
        cur.ensure_capacity(v6_bucket_count, 5, "IPv6 buckets")?;
        let mut seen_v6_prefixes = [false; 129];
        let mut v6_host_entries = Vec::new();
        let mut v6_buckets = Vec::with_capacity(v6_bucket_count);
        for _ in 0..v6_bucket_count {
            let prefix = cur.read_u8()?;
            if prefix > 128 {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "invalid IPv6 prefix {prefix}"
                )));
            }
            if seen_v6_prefixes[prefix as usize] {
                return Err(BulkFeedError::InvalidSnap(format!(
                    "duplicate IPv6 prefix bucket /{prefix}"
                )));
            }
            seen_v6_prefixes[prefix as usize] = true;
            let count = cur.read_u32()? as usize;
            cur.ensure_capacity(count, 20, "IPv6 entries")?;
            let mut entries = Vec::with_capacity(count);
            let mut prev_net: Option<u128> = None;
            for _ in 0..count {
                let net = cur.read_u128()?;
                let rec_id = cur.read_u32()?;
                if mask_v6(net, prefix) != net {
                    return Err(BulkFeedError::InvalidSnap(format!(
                        "unmasked IPv6 network in /{prefix} bucket"
                    )));
                }
                if prev_net.is_some_and(|prev| net <= prev) {
                    return Err(BulkFeedError::InvalidSnap(format!(
                        "IPv6 /{prefix} entries are not strictly ascending"
                    )));
                }
                prev_net = Some(net);
                if (rec_id as usize) >= records.len() {
                    return Err(BulkFeedError::InvalidSnap(
                        "IPv6 entry record_id out of bounds".to_string(),
                    ));
                }
                entries.push((net, rec_id));
            }
            if prefix == 128 {
                v6_host_entries = entries;
            } else {
                v6_buckets.push((prefix, entries));
            }
        }
        v6_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        if cur.remaining() != 0 {
            return Err(BulkFeedError::InvalidSnap(format!(
                "unexpected trailing bytes ({}) in NANOIPC1 payload",
                cur.remaining()
            )));
        }

        Ok(Self {
            slug,
            namespace,
            slot_kind,
            replaces_slot,
            endpoints,
            created_at_ms,
            hard_expiry_ms,
            string_bytes,
            string_offsets,
            records,
            v4_host_entries,
            v4_buckets,
            v6_host_entries,
            v6_buckets,
        })
    }
}

/// Builder that interns strings & attribute records and coalesces sibling IPv4/IPv6 CIDRs.
pub struct BulkIpCidrSnapBuilder {
    slug: String,
    namespace: String,
    slot_kind: u8,
    replaces_slot: Option<BulkFeedSlot>,
    endpoints: Vec<String>,
    created_at_ms: i64,
    hard_expiry_ms: i64,
    string_bytes: String,
    string_offsets: Vec<u32>,
    string_index: HashMap<String, u32>,
    records: Vec<InternedRecord>,
    record_index: HashMap<u64, Vec<u32>>,
    v4_by_prefix: BTreeMap<u8, Vec<(u32, u32)>>,
    v6_by_prefix: BTreeMap<u8, Vec<(u128, u32)>>,
    /// Total expanded CIDR entries emitted into `v4_by_prefix`/`v6_by_prefix` (R2-32).
    cidr_entries: u64,
    /// Upper bound on expanded CIDR entries before refusing further insertions (R2-32).
    max_cidr_entries: u64,
}

impl BulkIpCidrSnapBuilder {
    pub fn new(
        slug: impl Into<String>,
        namespace: impl Into<String>,
        slot: BulkFeedSlot,
        replaces_slot: Option<BulkFeedSlot>,
        endpoints: Vec<String>,
        created_at_ms: i64,
        hard_expiry_ms: i64,
    ) -> Self {
        Self {
            slug: slug.into(),
            namespace: namespace.into(),
            slot_kind: slot.snap_slot_kind(),
            replaces_slot,
            endpoints,
            created_at_ms,
            hard_expiry_ms,
            string_bytes: String::new(),
            string_offsets: vec![0],
            string_index: HashMap::new(),
            records: Vec::new(),
            record_index: HashMap::new(),
            v4_by_prefix: BTreeMap::new(),
            v6_by_prefix: BTreeMap::new(),
            cidr_entries: 0,
            max_cidr_entries: MAX_BULK_FEED_CIDR_RECORDS,
        }
    }

    /// Override the maximum number of expanded CIDR entries accepted by this builder.
    pub fn with_max_cidr_entries(mut self, max_cidr_entries: u64) -> Self {
        self.max_cidr_entries = max_cidr_entries;
        self
    }

    /// Total expanded CIDR entries inserted so far (counting every CIDR produced by range expansion).
    pub fn cidr_entry_count(&self) -> u64 {
        self.cidr_entries
    }

    fn reserve_cidr_entry(&mut self) -> Result<(), BulkFeedError> {
        if self.cidr_entries >= self.max_cidr_entries {
            return Err(BulkFeedError::Compile(format!(
                "bulk feed '{}' exceeded max CIDR record cap ({})",
                self.slug, self.max_cidr_entries
            )));
        }
        self.cidr_entries += 1;
        Ok(())
    }

    fn intern_str(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.string_index.get(s) {
            return id;
        }
        let id = (self.string_offsets.len() - 1) as u32;
        self.string_bytes.push_str(s);
        self.string_offsets.push(self.string_bytes.len() as u32);
        self.string_index.insert(s.to_string(), id);
        id
    }

    fn intern_record(&mut self, fields_map: BTreeMap<String, IpFeedValue>) -> Result<u32, BulkFeedError> {
        let mut fields = Vec::with_capacity(fields_map.len());
        for (k, v) in fields_map {
            let k_id = self.intern_str(&k);
            let iv = match v {
                IpFeedValue::Str(s) => InternedValue::Str(self.intern_str(&s)),
                IpFeedValue::Int(n) => InternedValue::Int(n),
                IpFeedValue::Bool(b) => InternedValue::Bool(b),
                IpFeedValue::StrList(list) => {
                    let ids = list.into_iter().map(|s| self.intern_str(&s)).collect();
                    InternedValue::StrList(ids)
                }
            };
            fields.push((k_id, iv));
        }
        fields.sort_unstable_by_key(|(k_id, _)| *k_id);

        // Compute canonical content hash for record interning.
        let mut buf = Vec::with_capacity(fields.len() * 12);
        for (k_id, val) in &fields {
            buf.extend_from_slice(&k_id.to_le_bytes());
            match val {
                InternedValue::Str(s) => {
                    buf.push(0);
                    buf.extend_from_slice(&s.to_le_bytes());
                }
                InternedValue::Int(n) => {
                    buf.push(1);
                    buf.extend_from_slice(&n.to_le_bytes());
                }
                InternedValue::Bool(b) => {
                    buf.push(2);
                    buf.push(u8::from(*b));
                }
                InternedValue::StrList(ids) => {
                    buf.push(3);
                    buf.extend_from_slice(&(ids.len() as u32).to_le_bytes());
                    for s in ids {
                        buf.extend_from_slice(&s.to_le_bytes());
                    }
                }
            }
        }
        let h = xxh3_64(&buf);
        let candidate = InternedRecord { fields };
        if let Some(bucket) = self.record_index.get(&h) {
            for &existing_id in bucket {
                if self.records[existing_id as usize] == candidate {
                    return Ok(existing_id);
                }
            }
        }
        if self.records.len() >= MAX_BULK_FEED_UNIQUE_RECORDS {
            return Err(BulkFeedError::Compile(format!(
                "bulk feed exceeded unique attribute record cap ({MAX_BULK_FEED_UNIQUE_RECORDS})"
            )));
        }
        let new_id = self.records.len() as u32;
        self.records.push(candidate);
        self.record_index.entry(h).or_default().push(new_id);
        Ok(new_id)
    }

    /// Insert a single IP or CIDR string (`"1.2.3.4"`, `"1.2.3.0/24"`, `"2001:db8::/32"`).
    pub fn add_ip_or_cidr(
        &mut self,
        raw: &str,
        fields: BTreeMap<String, IpFeedValue>,
    ) -> Result<bool, BulkFeedError> {
        if fields.is_empty() {
            return Ok(false);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let (ip, prefix_opt) = match trimmed.split_once('/') {
            Some((ip_part, p_part)) => {
                let ip: IpAddr = ip_part.trim().parse().map_err(|_| {
                    BulkFeedError::Compile(format!("invalid IP in CIDR '{trimmed}'"))
                })?;
                let prefix: u8 = p_part.trim().parse().map_err(|_| {
                    BulkFeedError::Compile(format!("invalid prefix in CIDR '{trimmed}'"))
                })?;
                (ip, Some(prefix))
            }
            None => {
                let ip: IpAddr = trimmed
                    .parse()
                    .map_err(|_| BulkFeedError::Compile(format!("invalid IP '{trimmed}'")))?;
                (ip, None)
            }
        };

        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let prefix = prefix_opt.unwrap_or(32);
                if prefix > 32 {
                    return Err(BulkFeedError::Compile(format!(
                        "IPv4 prefix {prefix} > 32 in '{trimmed}'"
                    )));
                }
                self.reserve_cidr_entry()?;
                let rec_id = self.intern_record(fields)?;
                let masked = mask_v4(u32::from(v4), prefix);
                self.v4_by_prefix
                    .entry(prefix)
                    .or_default()
                    .push((masked, rec_id));
            }
            IpAddr::V6(v6) => {
                let prefix = prefix_opt.unwrap_or(128);
                if prefix > 128 {
                    return Err(BulkFeedError::Compile(format!(
                        "IPv6 prefix {prefix} > 128 in '{trimmed}'"
                    )));
                }
                self.reserve_cidr_entry()?;
                let rec_id = self.intern_record(fields)?;
                let masked = mask_v6(u128::from(v6), prefix);
                self.v6_by_prefix
                    .entry(prefix)
                    .or_default()
                    .push((masked, rec_id));
            }
        }
        Ok(true)
    }

    /// Insert an inclusive IPv4 or IPv6 range `[start_ip, end_ip]` decomposed into minimal CIDRs.
    ///
    /// R2-32: Enforces `max_cidr_entries` against every expanded CIDR emitted, not just
    /// raw input lines, so a wide IPv6 range cannot bypass the entry cap.
    pub fn add_ip_range(
        &mut self,
        start_raw: &str,
        end_raw: &str,
        fields: BTreeMap<String, IpFeedValue>,
    ) -> Result<bool, BulkFeedError> {
        if fields.is_empty() {
            return Ok(false);
        }
        let start_ip: IpAddr = start_raw
            .trim()
            .parse()
            .map_err(|_| BulkFeedError::Compile(format!("invalid start_ip '{start_raw}'")))?;
        let end_ip: IpAddr = end_raw
            .trim()
            .parse()
            .map_err(|_| BulkFeedError::Compile(format!("invalid end_ip '{end_raw}'")))?;
        match (canonicalize_ip(start_ip), canonicalize_ip(end_ip)) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let mut cur = u32::from(s);
                let end = u32::from(e);
                if cur > end {
                    return Ok(false);
                }
                let rec_id = self.intern_record(fields)?;
                loop {
                    self.reserve_cidr_entry()?;
                    let tz = cur.trailing_zeros();
                    let rem = (end as u64) - (cur as u64) + 1;
                    let mut shift = tz.min(32);
                    while shift > 0 && (1u64 << shift) > rem {
                        shift -= 1;
                    }
                    let prefix = (32 - shift) as u8;
                    self.v4_by_prefix
                        .entry(prefix)
                        .or_default()
                        .push((cur, rec_id));
                    let step = 1u64 << shift;
                    let next = (cur as u64).saturating_add(step);
                    if next > end as u64 {
                        break;
                    }
                    cur = next as u32;
                }
                Ok(true)
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let mut cur = u128::from(s);
                let end = u128::from(e);
                if cur > end {
                    return Ok(false);
                }
                let rec_id = self.intern_record(fields)?;
                loop {
                    self.reserve_cidr_entry()?;
                    let tz = cur.trailing_zeros();
                    let rem_minus_1 = end - cur;
                    let mut shift = tz.min(127);
                    while shift > 0 && ((1u128 << shift) - 1) > rem_minus_1 {
                        shift -= 1;
                    }
                    let prefix = (128 - shift) as u8;
                    self.v6_by_prefix
                        .entry(prefix)
                        .or_default()
                        .push((cur, rec_id));
                    let step = 1u128 << shift;
                    match cur.checked_add(step) {
                        Some(next) if next <= end => cur = next,
                        _ => break,
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Finalize with bottom-up sibling CIDR coalescing for both IPv4 and IPv6!
    pub fn build(mut self) -> BulkIpCidrSnap {
        // Bottom-up sibling coalescing for IPv4 (from /32 down to /1).
        for prefix in (1u8..=32).rev() {
            let Some(mut entries) = self.v4_by_prefix.remove(&prefix) else {
                continue;
            };
            entries.sort_unstable_by_key(|&(net, _)| net);
            entries.dedup_by_key(|(net, _)| *net);
            let step = 1u32 << (32 - prefix);
            let mut kept = Vec::with_capacity(entries.len());
            let mut promoted = Vec::new();
            let mut i = 0;
            while i < entries.len() {
                let (net, rec) = entries[i];
                if i + 1 < entries.len()
                    && (net & step) == 0
                    && entries[i + 1].0 == (net | step)
                    && entries[i + 1].1 == rec
                {
                    promoted.push((net, rec));
                    i += 2;
                } else {
                    kept.push((net, rec));
                    i += 1;
                }
            }
            if !kept.is_empty() {
                self.v4_by_prefix.insert(prefix, kept);
            }
            if !promoted.is_empty() {
                self.v4_by_prefix
                    .entry(prefix - 1)
                    .or_default()
                    .extend(promoted);
            }
        }

        // Bottom-up sibling coalescing for IPv6 (from /128 down to /1).
        for prefix in (1u8..=128).rev() {
            let Some(mut entries) = self.v6_by_prefix.remove(&prefix) else {
                continue;
            };
            entries.sort_unstable_by_key(|&(net, _)| net);
            entries.dedup_by_key(|(net, _)| *net);
            let step = 1u128 << (128 - prefix);
            let mut kept = Vec::with_capacity(entries.len());
            let mut promoted = Vec::new();
            let mut i = 0;
            while i < entries.len() {
                let (net, rec) = entries[i];
                if i + 1 < entries.len()
                    && (net & step) == 0
                    && entries[i + 1].0 == (net | step)
                    && entries[i + 1].1 == rec
                {
                    promoted.push((net, rec));
                    i += 2;
                } else {
                    kept.push((net, rec));
                    i += 1;
                }
            }
            if !kept.is_empty() {
                self.v6_by_prefix.insert(prefix, kept);
            }
            if !promoted.is_empty() {
                self.v6_by_prefix
                    .entry(prefix - 1)
                    .or_default()
                    .extend(promoted);
            }
        }

        // Ensure `/0` is deduplicated if present.
        if let Some(entries) = self.v4_by_prefix.get_mut(&0) {
            entries.sort_unstable_by_key(|&(net, _)| net);
            entries.dedup_by_key(|(net, _)| *net);
        }
        if let Some(entries) = self.v6_by_prefix.get_mut(&0) {
            entries.sort_unstable_by_key(|&(net, _)| net);
            entries.dedup_by_key(|(net, _)| *net);
        }

        let v4_host_entries = self.v4_by_prefix.remove(&32).unwrap_or_default();
        let mut v4_buckets: Vec<(u8, Vec<(u32, u32)>)> = self.v4_by_prefix.into_iter().collect();
        v4_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let v6_host_entries = self.v6_by_prefix.remove(&128).unwrap_or_default();
        let mut v6_buckets: Vec<(u8, Vec<(u128, u32)>)> = self.v6_by_prefix.into_iter().collect();
        v6_buckets.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        BulkIpCidrSnap {
            slug: self.slug,
            namespace: self.namespace,
            slot_kind: self.slot_kind,
            replaces_slot: self.replaces_slot,
            endpoints: self.endpoints,
            created_at_ms: self.created_at_ms,
            hard_expiry_ms: self.hard_expiry_ms,
            string_bytes: self.string_bytes,
            string_offsets: self.string_offsets,
            records: self.records,
            v4_host_entries,
            v4_buckets,
            v6_host_entries,
            v6_buckets,
        }
    }
}

// =============================================================================
// Streaming Compilers (NDJSON, CSV, Lines, MMDB)
// =============================================================================

/// Result of compiling a declarative `BulkFeed` stream.
#[derive(Debug)]
pub enum CompiledBulkFeed {
    IpCidr {
        snap: BulkIpCidrSnap,
        zstd_bytes: Vec<u8>,
        sha256: String,
        record_count: u64,
    },
    Ioc {
        doc: NanoIocFeedDoc,
        json_bytes: Vec<u8>,
        sha256: String,
        record_count: u64,
    },
    LookupTable {
        table_name: String,
        description: Option<String>,
        columns: Vec<String>,
        rows: Vec<HashMap<String, serde_json::Value>>,
        sha256: String,
        record_count: u64,
    },
}

impl CompiledBulkFeed {
    pub fn sha256(&self) -> &str {
        match self {
            Self::IpCidr { sha256, .. }
            | Self::Ioc { sha256, .. }
            | Self::LookupTable { sha256, .. } => sha256,
        }
    }

    pub fn record_count(&self) -> u64 {
        match self {
            Self::IpCidr { record_count, .. }
            | Self::Ioc { record_count, .. }
            | Self::LookupTable { record_count, .. } => *record_count,
        }
    }
}

fn zip_extensions_for_bulk_feed_format(format: BulkFeedFormat) -> (&'static [&'static str], &'static str) {
    match format {
        BulkFeedFormat::Csv => (&["csv", "tsv", "txt"], "csv"),
        BulkFeedFormat::Ndjson => (&["ndjson", "jsonl", "json"], "ndjson"),
        BulkFeedFormat::Lines => (&["txt", "list", "csv", "dat"], "lines"),
        BulkFeedFormat::Mmdb => (&["mmdb"], "mmdb"),
    }
}

fn compile_zip_archive<R: Read + Seek>(
    spec: &BulkFeedSpec,
    mut seekable: R,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
    max_bytes: u64,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    crate::upload::archive::preflight_zip_reader(&mut seekable)
        .map_err(|e| BulkFeedError::Compile(format!("invalid zip archive: {e}")))?;
    let mut archive = crate::upload::archive::open_zip_archive_strict(seekable)
        .map_err(|e| BulkFeedError::Compile(format!("open zip archive: {e}")))?;
    let (exts, label) = zip_extensions_for_bulk_feed_format(spec.source.format);
    let idx = crate::upload::archive::select_zip_entry(&mut archive, exts, label)
        .map_err(|e| BulkFeedError::Compile(format!("invalid zip archive: {e}")))?;
    let entry = crate::upload::archive::open_zip_entry_strict(&mut archive, idx)
        .map_err(|e| BulkFeedError::Compile(format!("open zip entry #{idx}: {e}")))?;
    if entry.size() > max_bytes {
        return Err(BulkFeedError::DecompressedTooLarge { limit: max_bytes });
    }
    let mut bounded = BoundedReader::new(entry, max_bytes);
    compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
}

/// Compile a seekable compressed or uncompressed reader according to `spec` with
/// bounded decompression (zero extra temp-file copy for `compression: zip`).
pub fn compile_bulk_feed_read_seek<R: Read + Seek>(
    spec: &BulkFeedSpec,
    reader: R,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let max_bytes = spec.effective_max_decompressed_bytes();
    match spec.source.compression {
        BulkFeedCompression::None => {
            let mut bounded = BoundedReader::new(reader, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Gzip => {
            // MultiGzDecoder handles concatenated multi-member gzip streams without truncating.
            let gz = flate2::read::MultiGzDecoder::new(reader);
            let mut bounded = BoundedReader::new(gz, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Zstd => {
            let dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| BulkFeedError::Compile(format!("open zstd stream: {e}")))?;
            let mut bounded = BoundedReader::new(dec, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Zip => compile_zip_archive(spec, reader, now, hard_expiry, max_bytes),
    }
}

/// Compile a compressed or uncompressed reader according to `spec` with bounded decompression.
pub fn compile_bulk_feed_reader<R: Read>(
    spec: &BulkFeedSpec,
    mut reader: R,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let max_bytes = spec.effective_max_decompressed_bytes();
    match spec.source.compression {
        BulkFeedCompression::None => {
            let mut bounded = BoundedReader::new(reader, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Gzip => {
            // MultiGzDecoder handles concatenated multi-member gzip streams without truncating.
            let gz = flate2::read::MultiGzDecoder::new(reader);
            let mut bounded = BoundedReader::new(gz, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Zstd => {
            let dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| BulkFeedError::Compile(format!("open zstd stream: {e}")))?;
            let mut bounded = BoundedReader::new(dec, max_bytes);
            compile_uncompressed_reader(spec, &mut bounded, now, hard_expiry)
        }
        BulkFeedCompression::Zip => {
            // Spool bounded compressed bytes into a scratch tempfile so ZIP central-directory
            // seeks never buffer the full archive in heap memory.
            let mut tmp = create_bulk_feed_staging_tempfile()
                .map_err(|e| BulkFeedError::Compile(format!("create zip staging tempfile: {e}")))?;
            let mut buf = [0u8; 16 * 1024];
            let mut written: u64 = 0;
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| BulkFeedError::Compile(format!("read zip stream: {e}")))?;
                if n == 0 {
                    break;
                }
                written = written.saturating_add(n as u64);
                if written > max_bytes {
                    return Err(BulkFeedError::DecompressedTooLarge { limit: max_bytes });
                }
                tmp.write_all(&buf[..n])
                    .map_err(|e| BulkFeedError::Compile(format!("write zip staging tempfile: {e}")))?;
            }
            tmp.flush()
                .map_err(|e| BulkFeedError::Compile(format!("flush zip staging tempfile: {e}")))?;
            tmp.seek(SeekFrom::Start(0))
                .map_err(|e| BulkFeedError::Compile(format!("rewind zip staging tempfile: {e}")))?;
            compile_zip_archive(spec, tmp, now, hard_expiry, max_bytes)
        }
    }
}

/// Fetch & compile a `BulkFeedSpec` end-to-end (production SSRF-safe path).
pub async fn fetch_and_compile_bulk_feed(
    spec: &BulkFeedSpec,
    credentials: &HashMap<String, String>,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let tmp = fetch_bulk_feed_to_tempfile(spec, credentials).await?;
    let spec_owned = spec.clone();
    tokio::task::spawn_blocking(move || {
        compile_bulk_feed_read_seek(&spec_owned, tmp, now, hard_expiry)
    })
    .await
    .map_err(|e| BulkFeedError::Compile(format!("bulk feed compiler worker failed: {e}")))?
}

enum ReadLineOutcome {
    Eof,
    Line,
    TooLong,
}

/// Read a single newline-delimited line into `raw_buf`, capping memory to `max_line_bytes`.
/// Any line exceeding `max_line_bytes` is drained to its terminator without allocating.
fn read_line_bounded<R: BufRead>(
    br: &mut R,
    raw_buf: &mut Vec<u8>,
    max_line_bytes: usize,
) -> std::io::Result<ReadLineOutcome> {
    raw_buf.clear();
    let mut too_long = false;
    loop {
        let available = br.fill_buf()?;
        if available.is_empty() {
            return Ok(if too_long {
                ReadLineOutcome::TooLong
            } else if raw_buf.is_empty() {
                ReadLineOutcome::Eof
            } else {
                ReadLineOutcome::Line
            });
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let take = nl_pos.map_or(available.len(), |i| i + 1);
        if !too_long {
            if raw_buf.len().saturating_add(take) <= max_line_bytes {
                raw_buf.extend_from_slice(&available[..take]);
            } else {
                too_long = true;
                raw_buf.clear();
            }
        }
        br.consume(take);
        if nl_pos.is_some() {
            return Ok(if too_long {
                ReadLineOutcome::TooLong
            } else {
                ReadLineOutcome::Line
            });
        }
    }
}

fn validate_invalid_row_ratio(
    slug: &str,
    valid_rows: u64,
    invalid_rows: u64,
) -> Result<(), BulkFeedError> {
    if valid_rows == 0 {
        return Err(BulkFeedError::Compile(format!(
            "bulk feed '{slug}' produced 0 valid records ({invalid_rows} invalid rows skipped)"
        )));
    }
    if invalid_rows > 0 {
        let total = valid_rows.saturating_add(invalid_rows);
        if invalid_rows.saturating_mul(100) > total.saturating_mul(MAX_BULK_FEED_INVALID_RATIO_PCT) {
            return Err(BulkFeedError::Compile(format!(
                "bulk feed '{slug}' exceeded invalid row threshold ({invalid_rows}/{total} rows invalid; max {MAX_BULK_FEED_INVALID_RATIO_PCT}%)"
            )));
        }
        tracing::warn!(
            slug = %slug,
            valid_rows,
            invalid_rows,
            "BulkFeed skipped malformed rows within tolerance"
        );
    }
    Ok(())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

struct BoundedReader<R> {
    inner: R,
    read: u64,
    limit: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        if self.read > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "decompressed bulk feed exceeded cap ({} bytes)",
                    self.limit
                ),
            ));
        }
        Ok(n)
    }
}

fn map_io_or_cap_err(err: std::io::Error, limit: u64) -> BulkFeedError {
    if err.kind() == std::io::ErrorKind::InvalidData
        && err.to_string().contains("decompressed bulk feed exceeded cap")
    {
        BulkFeedError::DecompressedTooLarge { limit }
    } else {
        BulkFeedError::Compile(err.to_string())
    }
}

fn compile_uncompressed_reader<R: Read>(
    spec: &BulkFeedSpec,
    reader: &mut BoundedReader<R>,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    match spec.kind {
        BulkFeedKind::IpCidr => compile_ip_cidr(spec, reader, now, hard_expiry),
        BulkFeedKind::Ioc => compile_ioc(spec, reader, now, hard_expiry),
        BulkFeedKind::LookupTable => compile_lookup_table(spec, reader),
    }
}

fn compile_ip_cidr<R: Read>(
    spec: &BulkFeedSpec,
    reader: &mut BoundedReader<R>,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    compile_ip_cidr_with_cap(spec, reader, now, hard_expiry, MAX_BULK_FEED_CIDR_RECORDS)
}

fn compile_ip_cidr_with_cap<R: Read>(
    spec: &BulkFeedSpec,
    reader: &mut BoundedReader<R>,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
    max_cidr_entries: u64,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let max_bytes = reader.limit;
    let mut builder = BulkIpCidrSnapBuilder::new(
        spec.slug.clone(),
        spec.effective_namespace(),
        spec.slot,
        spec.replaces_slot,
        spec.effective_endpoints(),
        now.timestamp_millis(),
        hard_expiry.map(|t| t.timestamp_millis()).unwrap_or(0),
    )
    .with_max_cidr_entries(max_cidr_entries);
    let mut rows_compiled = 0u64;
    let mut invalid_rows = 0u64;

    let check_row_cap = |compiled: u64, expanded_cidrs: u64| -> Result<(), BulkFeedError> {
        if compiled >= max_cidr_entries || expanded_cidrs >= max_cidr_entries {
            return Err(BulkFeedError::Compile(format!(
                "bulk feed '{}' exceeded max CIDR record cap ({max_cidr_entries})",
                spec.slug
            )));
        }
        Ok(())
    };

    let record_add_result = |res: Result<bool, BulkFeedError>,
                             compiled: &mut u64,
                             invalid: &mut u64|
     -> Result<(), BulkFeedError> {
        match res {
            Ok(true) => {
                *compiled += 1;
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(BulkFeedError::Compile(msg)) if msg.contains("record cap") => {
                Err(BulkFeedError::Compile(msg))
            }
            Err(_) => {
                *invalid += 1;
                Ok(())
            }
        }
    };

    match spec.source.format {
        BulkFeedFormat::Ndjson => {
            let key_field = spec
                .key
                .field
                .as_deref()
                .ok_or_else(|| BulkFeedError::Validation("missing key.field".to_string()))?;
            let end_field = spec.key.end_field.as_deref();
            let comment_prefix = spec.source.comment_prefix.as_deref();
            let mut br = BufReader::new(reader);
            let mut raw_line = Vec::new();
            loop {
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || comment_prefix.is_some_and(|p| !p.is_empty() && trimmed.starts_with(p))
                {
                    continue;
                }
                let val: serde_json::Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_rows += 1;
                        continue;
                    }
                };
                let Some(key_str) = extract_json_scalar_string(&val, key_field) else {
                    invalid_rows += 1;
                    continue;
                };
                let fields = extract_json_fields(&val, &spec.extract);
                if fields.is_empty() {
                    continue;
                }
                check_row_cap(rows_compiled, builder.cidr_entry_count())?;
                let res = if let Some(ef) = end_field {
                    if let Some(end_str) = extract_json_scalar_string(&val, ef) {
                        builder.add_ip_range(&key_str, &end_str, fields)
                    } else {
                        builder.add_ip_or_cidr(&key_str, fields)
                    }
                } else {
                    builder.add_ip_or_cidr(&key_str, fields)
                };
                record_add_result(res, &mut rows_compiled, &mut invalid_rows)?;
            }
        }
        BulkFeedFormat::Csv => {
            let key_field = spec
                .key
                .field
                .as_deref()
                .ok_or_else(|| BulkFeedError::Validation("missing key.field".to_string()))?;
            let end_field = spec.key.end_field.as_deref();
            let delim = spec.source.delimiter.unwrap_or(',') as u8;
            let has_header = spec.source.has_header.unwrap_or(true);
            let comment = spec
                .source
                .comment_prefix
                .as_deref()
                .and_then(|s| s.as_bytes().first().copied());
            let mut csv_builder = csv::ReaderBuilder::new();
            csv_builder
                .delimiter(delim)
                .has_headers(has_header)
                .flexible(true)
                .comment(comment);
            let mut rdr = csv_builder.from_reader(reader);
            let headers: Vec<String> = if has_header {
                rdr.headers()
                    .map_err(|e| BulkFeedError::Compile(format!("read CSV header: {e}")))?
                    .iter()
                    .map(|h| h.trim().to_string())
                    .collect()
            } else {
                Vec::new()
            };
            let header_idx: HashMap<String, usize> = headers
                .iter()
                .enumerate()
                .map(|(i, h)| (h.to_ascii_lowercase(), i))
                .collect();

            for rec_res in rdr.records() {
                let rec = match rec_res {
                    Ok(r) => r,
                    Err(e) => {
                        if let csv::ErrorKind::Io(io_err) = e.kind() {
                            if io_err.kind() == std::io::ErrorKind::InvalidData
                                && io_err
                                    .to_string()
                                    .contains("decompressed bulk feed exceeded cap")
                            {
                                return Err(BulkFeedError::DecompressedTooLarge {
                                    limit: max_bytes,
                                });
                            }
                        }
                        invalid_rows += 1;
                        continue;
                    }
                };
                if rec.as_slice().len() > MAX_BULK_FEED_LINE_BYTES {
                    invalid_rows += 1;
                    continue;
                }
                let Some(key_str) = csv_get_field(&rec, &header_idx, key_field) else {
                    invalid_rows += 1;
                    continue;
                };
                let mut fields = BTreeMap::new();
                for (out_k, src_col) in &spec.extract {
                    if fields.len() >= MAX_BULK_FEED_FIELDS_PER_RECORD {
                        break;
                    }
                    if let Some(val) = csv_get_field(&rec, &header_idx, src_col) {
                        fields.insert(out_k.clone(), IpFeedValue::Str(val));
                    }
                }
                if fields.is_empty() {
                    continue;
                }
                check_row_cap(rows_compiled, builder.cidr_entry_count())?;
                let res = if let Some(ef) = end_field {
                    if let Some(end_str) = csv_get_field(&rec, &header_idx, ef) {
                        builder.add_ip_range(&key_str, &end_str, fields)
                    } else {
                        builder.add_ip_or_cidr(&key_str, fields)
                    }
                } else {
                    builder.add_ip_or_cidr(&key_str, fields)
                };
                record_add_result(res, &mut rows_compiled, &mut invalid_rows)?;
            }
        }
        BulkFeedFormat::Lines => {
            let comment_prefix = spec.source.comment_prefix.as_deref().unwrap_or("#");
            let mut br = BufReader::new(reader);
            let mut raw_line = Vec::new();
            loop {
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || (!comment_prefix.is_empty() && trimmed.starts_with(comment_prefix))
                {
                    continue;
                }
                check_row_cap(rows_compiled, builder.cidr_entry_count())?;
                let mut fields = BTreeMap::new();
                fields.insert("feed".to_string(), IpFeedValue::Str(spec.slug.clone()));
                let res = builder.add_ip_or_cidr(trimmed, fields);
                record_add_result(res, &mut rows_compiled, &mut invalid_rows)?;
            }
        }
        BulkFeedFormat::Mmdb => {
            let mut bytes = Vec::new();
            reader
                .read_to_end(&mut bytes)
                .map_err(|e| map_io_or_cap_err(e, max_bytes))?;
            let mmdb = maxminddb::Reader::from_source(bytes)
                .map_err(|e| BulkFeedError::Compile(format!("parse MMDB: {e}")))?;

            let v4: ipnetwork::IpNetwork = "0.0.0.0/0".parse().expect("valid");
            for item in mmdb
                .within(v4, Default::default())
                .map_err(|e| BulkFeedError::Compile(format!("walk MMDB IPv4: {e}")))?
            {
                let item =
                    item.map_err(|e| BulkFeedError::Compile(format!("MMDB IPv4 item: {e}")))?;
                let ipnetwork::IpNetwork::V4(net) = item
                    .network()
                    .map_err(|e| BulkFeedError::Compile(format!("MMDB IPv4 net: {e}")))?
                else {
                    continue;
                };
                let Some(val) = item
                    .decode::<serde_json::Value>()
                    .map_err(|e| BulkFeedError::Compile(format!("decode MMDB record: {e}")))?
                else {
                    continue;
                };
                let fields = extract_mmdb_fields(&val, &spec.extract);
                if !fields.is_empty() {
                    check_row_cap(rows_compiled, builder.cidr_entry_count())?;
                    let res = builder.add_ip_or_cidr(
                        &format!("{}/{}", net.network(), net.prefix()),
                        fields,
                    );
                    record_add_result(res, &mut rows_compiled, &mut invalid_rows)?;
                }
            }

            if mmdb.metadata().ip_version == 6 {
                let v6: ipnetwork::IpNetwork = "::/0".parse().expect("valid");
                for item in mmdb
                    .within(v6, Default::default())
                    .map_err(|e| BulkFeedError::Compile(format!("walk MMDB IPv6: {e}")))?
                {
                    let item = item
                        .map_err(|e| BulkFeedError::Compile(format!("MMDB IPv6 item: {e}")))?;
                    let ipnetwork::IpNetwork::V6(net) = item
                        .network()
                        .map_err(|e| BulkFeedError::Compile(format!("MMDB IPv6 net: {e}")))?
                    else {
                        continue;
                    };
                    // Skip the ::/96 IPv4 alias subtree (already emitted as IPv4 above).
                    if net.prefix() >= 96 && net.network().segments()[..6] == [0u16; 6] {
                        continue;
                    }
                    let Some(val) = item
                        .decode::<serde_json::Value>()
                        .map_err(|e| BulkFeedError::Compile(format!("decode MMDB record: {e}")))?
                    else {
                        continue;
                    };
                    let fields = extract_mmdb_fields(&val, &spec.extract);
                    if !fields.is_empty() {
                        check_row_cap(rows_compiled, builder.cidr_entry_count())?;
                        let res = builder.add_ip_or_cidr(
                            &format!("{}/{}", net.network(), net.prefix()),
                            fields,
                        );
                        record_add_result(res, &mut rows_compiled, &mut invalid_rows)?;
                    }
                }
            }
        }
    }

    validate_invalid_row_ratio(&spec.slug, rows_compiled, invalid_rows)?;

    let snap = builder.build();
    let zstd_bytes = snap.encode_zstd()?;
    let sha256 = sha256_hex(&zstd_bytes);
    let record_count = rows_compiled.max(snap.cidr_count() as u64);
    Ok(CompiledBulkFeed::IpCidr {
        snap,
        zstd_bytes,
        sha256,
        record_count,
    })
}

fn compile_ioc<R: Read>(
    spec: &BulkFeedSpec,
    reader: &mut BoundedReader<R>,
    now: DateTime<Utc>,
    hard_expiry: Option<DateTime<Utc>>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let max_bytes = reader.limit;
    let max_ioc_records = MAX_BULK_FEED_IOC_RECORDS
        .min(nano_budget::RuntimeResourceBudget::detect().ioc_feed_max_indicators());
    let mut entries: Vec<NanoIocEntry> = Vec::new();
    let mut invalid_rows = 0u64;
    let default_threat = spec
        .key
        .static_threat_type
        .clone()
        .unwrap_or_else(|| "malicious".to_string());
    let default_conf = spec.key.static_confidence.unwrap_or(85).min(100);

    match spec.source.format {
        BulkFeedFormat::Lines => {
            let comment_prefix = spec.source.comment_prefix.as_deref().unwrap_or("#");
            let mut br = BufReader::new(reader);
            let mut raw_line = Vec::new();
            loop {
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || (!comment_prefix.is_empty() && trimmed.starts_with(comment_prefix))
                {
                    continue;
                }
                // Handle Tor ExitAddress format ("ExitAddress 185.220.101.1 ...") or bare indicator.
                let indicator = if let Some(rest) = trimmed.strip_prefix("ExitAddress ") {
                    rest.split_whitespace().next().unwrap_or("").trim()
                } else {
                    trimmed.split_whitespace().next().unwrap_or("").trim()
                };
                if indicator.is_empty() {
                    continue;
                }
                if entries.len() >= max_ioc_records {
                    return Err(BulkFeedError::Compile(format!(
                        "bulk IOC feed '{}' exceeded max indicator cap ({max_ioc_records})",
                        spec.slug
                    )));
                }
                let indicator = truncate_utf8_bytes(indicator, MAX_BULK_FEED_VALUE_BYTES);
                let ioc_type = spec
                    .key
                    .static_ioc_type
                    .clone()
                    .unwrap_or_else(|| infer_ioc_type(indicator).to_string());
                entries.push(NanoIocEntry {
                    indicator: indicator.to_string(),
                    ioc_type,
                    provider: spec.slug.clone(),
                    threat_type: default_threat.clone(),
                    confidence: default_conf,
                    malware: None,
                    tags: Vec::new(),
                    risk_score: Some(default_conf),
                    first_seen_at: Some(now.to_rfc3339()),
                    last_seen_at: Some(now.to_rfc3339()),
                    expires_at: hard_expiry.map(|t| t.to_rfc3339()),
                    data: None,
                });
            }
        }
        BulkFeedFormat::Csv => {
            let ind_col = spec
                .key
                .indicator_field
                .as_deref()
                .ok_or_else(|| BulkFeedError::Validation("missing key.indicator_field".to_string()))?;
            let delim = spec.source.delimiter.unwrap_or(',') as u8;
            let has_header = spec.source.has_header.unwrap_or(true);
            let comment = spec
                .source
                .comment_prefix
                .as_deref()
                .and_then(|s| s.as_bytes().first().copied());
            let mut csv_builder = csv::ReaderBuilder::new();
            csv_builder
                .delimiter(delim)
                .has_headers(has_header)
                .flexible(true)
                .comment(comment);
            let mut rdr = csv_builder.from_reader(reader);
            let headers: Vec<String> = if has_header {
                rdr.headers()
                    .map_err(|e| BulkFeedError::Compile(format!("read CSV header: {e}")))?
                    .iter()
                    .map(|h| h.trim().trim_matches('"').to_string())
                    .collect()
            } else {
                Vec::new()
            };
            let header_idx: HashMap<String, usize> = headers
                .iter()
                .enumerate()
                .map(|(i, h)| (h.to_ascii_lowercase(), i))
                .collect();

            for rec_res in rdr.records() {
                let rec = match rec_res {
                    Ok(r) => r,
                    Err(e) => {
                        if let csv::ErrorKind::Io(io_err) = e.kind() {
                            if io_err.kind() == std::io::ErrorKind::InvalidData
                                && io_err
                                    .to_string()
                                    .contains("decompressed bulk feed exceeded cap")
                            {
                                return Err(BulkFeedError::DecompressedTooLarge {
                                    limit: max_bytes,
                                });
                            }
                        }
                        invalid_rows += 1;
                        continue;
                    }
                };
                if rec.as_slice().len() > MAX_BULK_FEED_LINE_BYTES {
                    invalid_rows += 1;
                    continue;
                }
                let Some(indicator) = csv_get_field(&rec, &header_idx, ind_col) else {
                    invalid_rows += 1;
                    continue;
                };
                if entries.len() >= max_ioc_records {
                    return Err(BulkFeedError::Compile(format!(
                        "bulk IOC feed '{}' exceeded max indicator cap ({max_ioc_records})",
                        spec.slug
                    )));
                }
                let ioc_type = spec
                    .key
                    .ioc_type_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c))
                    .or_else(|| spec.key.static_ioc_type.clone())
                    .unwrap_or_else(|| infer_ioc_type(&indicator).to_string());
                let threat_type = spec
                    .key
                    .threat_type_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c))
                    .unwrap_or_else(|| default_threat.clone());
                let malware = spec
                    .key
                    .malware_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c));
                let confidence = spec
                    .key
                    .confidence_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c))
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(default_conf)
                    .min(100);
                let tags = spec
                    .key
                    .tags_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c))
                    .map(|s| {
                        s.split(',')
                            .map(|t| truncate_utf8_bytes(t.trim(), MAX_BULK_FEED_VALUE_BYTES).to_string())
                            .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("none"))
                            .take(MAX_BULK_FEED_LIST_LEN)
                            .collect()
                    })
                    .unwrap_or_default();
                let expires_at = spec
                    .key
                    .expires_field
                    .as_deref()
                    .and_then(|c| csv_get_field(&rec, &header_idx, c))
                    .or_else(|| hard_expiry.map(|t| t.to_rfc3339()));
                entries.push(NanoIocEntry {
                    indicator,
                    ioc_type,
                    provider: spec.slug.clone(),
                    threat_type,
                    confidence,
                    malware,
                    tags,
                    risk_score: Some(confidence),
                    first_seen_at: Some(now.to_rfc3339()),
                    last_seen_at: Some(now.to_rfc3339()),
                    expires_at,
                    data: None,
                });
            }
        }
        BulkFeedFormat::Ndjson => {
            let ind_field = spec
                .key
                .indicator_field
                .as_deref()
                .ok_or_else(|| BulkFeedError::Validation("missing key.indicator_field".to_string()))?;
            let comment_prefix = spec.source.comment_prefix.as_deref();
            let mut br = BufReader::new(reader);
            let mut raw_line = Vec::new();
            loop {
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || comment_prefix.is_some_and(|p| !p.is_empty() && trimmed.starts_with(p))
                {
                    continue;
                }
                let val: serde_json::Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        invalid_rows += 1;
                        continue;
                    }
                };
                let Some(indicator) = extract_json_scalar_string(&val, ind_field) else {
                    invalid_rows += 1;
                    continue;
                };
                if entries.len() >= max_ioc_records {
                    return Err(BulkFeedError::Compile(format!(
                        "bulk IOC feed '{}' exceeded max indicator cap ({max_ioc_records})",
                        spec.slug
                    )));
                }
                let ioc_type = spec
                    .key
                    .ioc_type_field
                    .as_deref()
                    .and_then(|p| extract_json_scalar_string(&val, p))
                    .or_else(|| spec.key.static_ioc_type.clone())
                    .unwrap_or_else(|| infer_ioc_type(&indicator).to_string());
                let threat_type = spec
                    .key
                    .threat_type_field
                    .as_deref()
                    .and_then(|p| extract_json_scalar_string(&val, p))
                    .unwrap_or_else(|| default_threat.clone());
                let malware = spec
                    .key
                    .malware_field
                    .as_deref()
                    .and_then(|p| extract_json_scalar_string(&val, p));
                let confidence = spec
                    .key
                    .confidence_field
                    .as_deref()
                    .and_then(|p| extract_json_scalar_string(&val, p))
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(default_conf)
                    .min(100);
                let tags = spec
                    .key
                    .tags_field
                    .as_deref()
                    .and_then(|p| extract_json_value(&val, p))
                    .map(|v| match v {
                        IpFeedValue::StrList(list) => list,
                        IpFeedValue::Str(s) => s
                            .split(',')
                            .map(|t| truncate_utf8_bytes(t.trim(), MAX_BULK_FEED_VALUE_BYTES).to_string())
                            .filter(|t| !t.is_empty())
                            .take(MAX_BULK_FEED_LIST_LEN)
                            .collect(),
                        _ => Vec::new(),
                    })
                    .unwrap_or_default();
                let expires_at = spec
                    .key
                    .expires_field
                    .as_deref()
                    .and_then(|p| extract_json_scalar_string(&val, p))
                    .or_else(|| hard_expiry.map(|t| t.to_rfc3339()));
                entries.push(NanoIocEntry {
                    indicator,
                    ioc_type,
                    provider: spec.slug.clone(),
                    threat_type,
                    confidence,
                    malware,
                    tags,
                    risk_score: Some(confidence),
                    first_seen_at: Some(now.to_rfc3339()),
                    last_seen_at: Some(now.to_rfc3339()),
                    expires_at,
                    data: None,
                });
            }
        }
        BulkFeedFormat::Mmdb => {
            return Err(BulkFeedError::Validation(
                "mmdb format is only supported for ip_cidr feeds".to_string(),
            ));
        }
    }

    let record_count = entries.len() as u64;
    validate_invalid_row_ratio(&spec.slug, record_count, invalid_rows)?;

    let doc = NanoIocFeedDoc {
        revision: format!("bulk-{}-{}", spec.slug, now.timestamp_millis()),
        provider: spec.slug.clone(),
        is_ioc: Some(true),
        enrichment_id: None,
        namespace: Some(spec.effective_namespace()),
        key_type: spec.key.static_ioc_type.clone(),
        fetched_at: Some(now.to_rfc3339()),
        expires_at: hard_expiry.map(|t| t.to_rfc3339()),
        sources: vec![spec.slug.clone()],
        entries,
    };
    let json_bytes = serde_json::to_vec(&doc)
        .map_err(|e| BulkFeedError::Compile(format!("serialize bulk IOC doc: {e}")))?;
    let max_ioc_bytes = effective_max_ioc_json_bytes();
    if json_bytes.len() > max_ioc_bytes {
        return Err(BulkFeedError::Compile(format!(
            "compiled bulk IOC feed '{}' exceeds consumer cap ({} > {max_ioc_bytes} bytes)",
            spec.slug,
            json_bytes.len()
        )));
    }
    let sha256 = sha256_hex(&json_bytes);
    Ok(CompiledBulkFeed::Ioc {
        doc,
        json_bytes,
        sha256,
        record_count,
    })
}

/// Reserved internal storage columns that declarative lookup_table feeds may not declare.
const RESERVED_LOOKUP_COLUMNS: &[&str] = &[
    "_row_id",
    "row_id",
    "version",
    "deleted",
    "key_lc",
    "lookup_table_name",
];

fn is_valid_lookup_table_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_valid_lookup_column_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !RESERVED_LOOKUP_COLUMNS.contains(&name)
}

fn validate_lookup_table_spec(
    lt: &BulkFeedLookupTableSpec,
    format: BulkFeedFormat,
    has_header: Option<bool>,
) -> Result<(), BulkFeedError> {
    if !is_valid_lookup_table_name(&lt.table_name) {
        return Err(BulkFeedError::Validation(format!(
            "invalid lookup_table.table_name '{}': must match ^[a-z][a-z0-9_]{{1,62}}$",
            lt.table_name
        )));
    }
    if lt.columns.len() > MAX_BULK_FEED_FIELDS_PER_RECORD {
        return Err(BulkFeedError::Validation(format!(
            "lookup_table.columns exceeds maximum of {MAX_BULK_FEED_FIELDS_PER_RECORD} columns"
        )));
    }
    let mut seen_cols = BTreeSet::new();
    for col in &lt.columns {
        if !is_valid_lookup_column_name(col) {
            return Err(BulkFeedError::Validation(format!(
                "invalid lookup_table column name '{col}': must match ^[a-z][a-z0-9_]{{0,62}}$ and not be reserved"
            )));
        }
        if !seen_cols.insert(col.as_str()) {
            return Err(BulkFeedError::Validation(format!(
                "duplicate lookup_table column name '{col}'"
            )));
        }
    }
    if format == BulkFeedFormat::Csv && has_header == Some(false) && lt.columns.is_empty() {
        return Err(BulkFeedError::Validation(
            "headerless CSV lookup_table feed must specify lookup_table.columns".to_string(),
        ));
    }
    if format == BulkFeedFormat::Lines && lt.columns.len() > 1 {
        return Err(BulkFeedError::Validation(
            "lines lookup_table feed accepts at most one column name".to_string(),
        ));
    }
    if let Some(ref pk) = lt.primary_key {
        if !is_valid_lookup_column_name(pk) {
            return Err(BulkFeedError::Validation(format!(
                "invalid lookup_table.primary_key '{pk}'"
            )));
        }
        if !lt.columns.is_empty() && !lt.columns.iter().any(|c| c == pk) {
            return Err(BulkFeedError::Validation(format!(
                "lookup_table.primary_key '{pk}' is not present in lookup_table.columns"
            )));
        }
    }
    if let Some(max_rows) = lt.max_rows {
        if max_rows == 0 || max_rows > MAX_BULK_FEED_LOOKUP_ROWS {
            return Err(BulkFeedError::Validation(format!(
                "lookup_table.max_rows must be within 1..={MAX_BULK_FEED_LOOKUP_ROWS}"
            )));
        }
    }
    if let Some(ref desc) = lt.description {
        if desc.len() > 1024 || desc.chars().any(char::is_control) {
            return Err(BulkFeedError::Validation(
                "invalid lookup_table.description (must be <= 1024 bytes without control chars)"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

struct Sha256Reader<'a, R> {
    inner: &'a mut R,
    hasher: Sha256,
}

impl<'a, R> Sha256Reader<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl<R: Read> Read for Sha256Reader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn infer_lookup_csv_value(raw: &str) -> serde_json::Value {
    let trimmed = truncate_utf8_bytes(raw.trim(), MAX_BULK_FEED_VALUE_BYTES);
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed.eq_ignore_ascii_case("nil")
    {
        return serde_json::Value::Null;
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return serde_json::Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return serde_json::Value::Bool(false);
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return serde_json::Value::Number(n.into());
    }
    if let Ok(f) = trimmed.parse::<f64>() {
        if let Some(num) = serde_json::Number::from_f64(f) {
            return serde_json::Value::Number(num);
        }
    }
    serde_json::Value::String(trimmed.to_string())
}

const CSV_LINE_TOO_LONG_MSG: &str = "CSV line exceeded maximum length";

/// Streaming reader wrapper that bounds the length of any single line (bytes between
/// `\n` delimiters) so `csv::Reader` cannot allocate a multi-megabyte `StringRecord`
/// when fed a newline-free payload (NAN-6430 P1-4).
struct LineLengthBoundedReader<R> {
    inner: R,
    current_line_bytes: usize,
    max_line_bytes: usize,
}

impl<R> LineLengthBoundedReader<R> {
    fn new(inner: R, max_line_bytes: usize) -> Self {
        Self {
            inner,
            current_line_bytes: 0,
            max_line_bytes,
        }
    }
}

impl<R: Read> Read for LineLengthBoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        for &b in &buf[..n] {
            if b == b'\n' {
                self.current_line_bytes = 0;
            } else {
                self.current_line_bytes = self.current_line_bytes.saturating_add(1);
                if self.current_line_bytes > self.max_line_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{CSV_LINE_TOO_LONG_MSG} ({} bytes)", self.max_line_bytes),
                    ));
                }
            }
        }
        Ok(n)
    }
}

fn is_csv_fatal_io_err(err: &csv::Error) -> bool {
    if let csv::ErrorKind::Io(io_err) = err.kind() {
        if io_err.kind() == std::io::ErrorKind::InvalidData {
            let msg = io_err.to_string();
            return msg.contains("decompressed bulk feed exceeded cap")
                || msg.contains(CSV_LINE_TOO_LONG_MSG);
        }
    }
    false
}

fn map_csv_or_cap_err(err: csv::Error, max_bytes: u64) -> BulkFeedError {
    if let csv::ErrorKind::Io(io_err) = err.kind() {
        if io_err.kind() == std::io::ErrorKind::InvalidData
            && io_err
                .to_string()
                .contains("decompressed bulk feed exceeded cap")
        {
            return BulkFeedError::DecompressedTooLarge { limit: max_bytes };
        }
    }
    BulkFeedError::Compile(format!("CSV parse error: {err}"))
}

fn compile_lookup_table<R: Read>(
    spec: &BulkFeedSpec,
    reader: &mut BoundedReader<R>,
) -> Result<CompiledBulkFeed, BulkFeedError> {
    let lt = spec.lookup_table.as_ref().ok_or_else(|| {
        BulkFeedError::Validation("missing lookup_table configuration".to_string())
    })?;
    let max_bytes = reader.limit;
    let max_rows = lt
        .max_rows
        .unwrap_or(MAX_BULK_FEED_LOOKUP_ROWS)
        .min(MAX_BULK_FEED_LOOKUP_ROWS);

    let mut hash_reader = Sha256Reader::new(reader);
    let mut rows: Vec<HashMap<String, serde_json::Value>> = Vec::new();
    let mut invalid_rows = 0u64;
    let resolved_columns: Vec<String>;

    match spec.source.format {
        BulkFeedFormat::Csv => {
            let delim = spec.source.delimiter.unwrap_or(',') as u8;
            let has_header = spec.source.has_header.unwrap_or(true);
            let comment = spec
                .source
                .comment_prefix
                .as_deref()
                .and_then(|s| s.as_bytes().first().copied());
            let mut csv_builder = csv::ReaderBuilder::new();
            csv_builder
                .delimiter(delim)
                .has_headers(has_header)
                .flexible(true)
                .comment(comment);
            let mut line_bounded =
                LineLengthBoundedReader::new(&mut hash_reader, MAX_BULK_FEED_LINE_BYTES);
            let mut rdr = csv_builder.from_reader(&mut line_bounded);

            let (col_names, col_indices): (Vec<String>, Vec<usize>) = if has_header {
                let raw_headers: Vec<String> = rdr
                    .headers()
                    .map_err(|e| map_csv_or_cap_err(e, max_bytes))?
                    .iter()
                    .map(|h| h.trim().trim_matches('"').to_string())
                    .collect();
                if raw_headers.is_empty() {
                    return Err(BulkFeedError::Compile(
                        "CSV lookup_table feed has empty header row".to_string(),
                    ));
                }
                if !lt.columns.is_empty() {
                    // If every declared column matches a CSV header (raw or sanitized), project
                    // those named columns; otherwise map declared columns positionally.
                    let mut by_name: HashMap<String, usize> = HashMap::new();
                    for (idx, h) in raw_headers.iter().enumerate() {
                        by_name.entry(h.to_ascii_lowercase()).or_insert(idx);
                        by_name
                            .entry(crate::lookup::sanitize_identifier(h))
                            .or_insert(idx);
                    }
                    if lt.columns.iter().all(|c| by_name.contains_key(c)) {
                        let idxs = lt.columns.iter().map(|c| by_name[c]).collect();
                        (lt.columns.clone(), idxs)
                    } else {
                        let idxs = (0..lt.columns.len()).collect();
                        (lt.columns.clone(), idxs)
                    }
                } else {
                    // P2-1: Deduplicate/disambiguate duplicate raw CSV headers per positional
                    // column (`domain,domain` -> `domain,domain_2`) so DDL never fails on
                    // duplicate column names.
                    let mut seen_cols: BTreeSet<String> = BTreeSet::new();
                    let mut cols =
                        Vec::with_capacity(raw_headers.len().min(MAX_BULK_FEED_FIELDS_PER_RECORD));
                    let mut idxs =
                        Vec::with_capacity(raw_headers.len().min(MAX_BULK_FEED_FIELDS_PER_RECORD));
                    for (i, h) in raw_headers
                        .iter()
                        .enumerate()
                        .take(MAX_BULK_FEED_FIELDS_PER_RECORD)
                    {
                        let base = {
                            let sanitized = crate::lookup::sanitize_identifier(h);
                            if sanitized.is_empty() {
                                format!("col_{}", i + 1)
                            } else {
                                sanitized
                            }
                        };
                        if RESERVED_LOOKUP_COLUMNS.contains(&base.as_str()) {
                            continue;
                        }
                        let mut candidate = base.clone();
                        let mut suffix = 2usize;
                        while seen_cols.contains(&candidate)
                            || RESERVED_LOOKUP_COLUMNS.contains(&candidate.as_str())
                        {
                            let suffix_str = format!("_{suffix}");
                            let max_base = 63usize.saturating_sub(suffix_str.len());
                            let prefix = truncate_utf8_bytes(&base, max_base);
                            candidate = format!("{prefix}{suffix_str}");
                            suffix += 1;
                        }
                        seen_cols.insert(candidate.clone());
                        cols.push(candidate);
                        idxs.push(i);
                    }
                    (cols, idxs)
                }
            } else {
                let idxs = (0..lt.columns.len()).collect();
                (lt.columns.clone(), idxs)
            };

            if col_names.is_empty() {
                return Err(BulkFeedError::Compile(
                    "lookup_table feed resolved 0 usable columns".to_string(),
                ));
            }
            resolved_columns = col_names;

            for rec_res in rdr.records() {
                if rows.len() >= max_rows {
                    break;
                }
                let rec = match rec_res {
                    Ok(r) => r,
                    Err(e) => {
                        if is_csv_fatal_io_err(&e) {
                            return Err(map_csv_or_cap_err(e, max_bytes));
                        }
                        invalid_rows += 1;
                        continue;
                    }
                };
                if rec.as_slice().len() > MAX_BULK_FEED_LINE_BYTES {
                    invalid_rows += 1;
                    continue;
                }
                let max_needed_idx = col_indices.iter().copied().max().unwrap_or(0);
                if rec.len() <= max_needed_idx {
                    invalid_rows += 1;
                    continue;
                }
                let mut row = HashMap::with_capacity(resolved_columns.len());
                for (col_name, &idx) in resolved_columns.iter().zip(&col_indices) {
                    let raw = rec.get(idx).unwrap_or("");
                    row.insert(col_name.clone(), infer_lookup_csv_value(raw));
                }
                rows.push(row);
            }
        }
        BulkFeedFormat::Ndjson => {
            let comment_prefix = spec.source.comment_prefix.as_deref();
            let mut br = BufReader::new(&mut hash_reader);
            let mut raw_line = Vec::new();
            let mut discovered_cols: BTreeSet<String> = lt.columns.iter().cloned().collect();
            loop {
                if rows.len() >= max_rows {
                    break;
                }
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || comment_prefix.is_some_and(|p| !p.is_empty() && trimmed.starts_with(p))
                {
                    continue;
                }
                let obj = match serde_json::from_str::<serde_json::Value>(trimmed) {
                    Ok(serde_json::Value::Object(obj)) => obj,
                    _ => {
                        invalid_rows += 1;
                        continue;
                    }
                };
                let mut row = HashMap::new();
                if !lt.columns.is_empty() {
                    for col in &lt.columns {
                        let v = obj.get(col).cloned().unwrap_or(serde_json::Value::Null);
                        row.insert(col.clone(), truncate_json_scalar(v));
                    }
                } else {
                    // P2-2: Cap `discovered_cols` to `MAX_BULK_FEED_FIELDS_PER_RECORD` inside
                    // the loop so sparse NDJSON feeds with distinct keys across lines cannot
                    // grow schema state unboundedly.
                    for (k, v) in obj.into_iter().take(MAX_BULK_FEED_FIELDS_PER_RECORD) {
                        let sanitized = crate::lookup::sanitize_identifier(&k);
                        if RESERVED_LOOKUP_COLUMNS.contains(&sanitized.as_str()) {
                            continue;
                        }
                        if discovered_cols.contains(&sanitized) {
                            row.insert(sanitized, truncate_json_scalar(v));
                        } else if discovered_cols.len() < MAX_BULK_FEED_FIELDS_PER_RECORD {
                            discovered_cols.insert(sanitized.clone());
                            row.insert(sanitized, truncate_json_scalar(v));
                        }
                    }
                }
                if row.is_empty() {
                    invalid_rows += 1;
                    continue;
                }
                rows.push(row);
            }
            resolved_columns = if !lt.columns.is_empty() {
                lt.columns.clone()
            } else {
                discovered_cols.into_iter().collect()
            };
        }
        BulkFeedFormat::Lines => {
            let comment_prefix = spec.source.comment_prefix.as_deref().unwrap_or("#");
            let col_name = lt
                .columns
                .first()
                .cloned()
                .unwrap_or_else(|| "value".to_string());
            resolved_columns = vec![col_name.clone()];
            let mut br = BufReader::new(&mut hash_reader);
            let mut raw_line = Vec::new();
            loop {
                if rows.len() >= max_rows {
                    break;
                }
                match read_line_bounded(&mut br, &mut raw_line, MAX_BULK_FEED_LINE_BYTES)
                    .map_err(|e| map_io_or_cap_err(e, max_bytes))?
                {
                    ReadLineOutcome::Eof => break,
                    ReadLineOutcome::TooLong => {
                        invalid_rows += 1;
                        continue;
                    }
                    ReadLineOutcome::Line => {}
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    invalid_rows += 1;
                    continue;
                };
                let trimmed = line_str.trim();
                if trimmed.is_empty()
                    || (!comment_prefix.is_empty() && trimmed.starts_with(comment_prefix))
                {
                    continue;
                }
                let val = truncate_utf8_bytes(trimmed, MAX_BULK_FEED_VALUE_BYTES).to_string();
                let mut row = HashMap::with_capacity(1);
                row.insert(col_name.clone(), serde_json::Value::String(val));
                rows.push(row);
            }
        }
        BulkFeedFormat::Mmdb => {
            return Err(BulkFeedError::Validation(
                "mmdb format is not supported for lookup_table feeds".to_string(),
            ));
        }
    }

    let record_count = rows.len() as u64;
    validate_invalid_row_ratio(&spec.slug, record_count, invalid_rows)?;

    let sha256 = hash_reader.finalize_hex();
    Ok(CompiledBulkFeed::LookupTable {
        table_name: lt.table_name.clone(),
        description: lt.description.clone().or_else(|| spec.description.clone()),
        columns: resolved_columns,
        rows,
        sha256,
        record_count,
    })
}

fn truncate_json_scalar(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) if s.len() > MAX_BULK_FEED_VALUE_BYTES => {
            serde_json::Value::String(truncate_utf8_bytes(&s, MAX_BULK_FEED_VALUE_BYTES).to_string())
        }
        other => other,
    }
}

// =============================================================================
// Nested Dot-Path & Wildcard (`[*]`) JSON / MMDB / CSV Extractors
// =============================================================================

/// Extract a nested dot-path value from JSON, supporting wildcard arrays (`tunnels[*].operator`).
pub fn extract_json_value(root: &serde_json::Value, path: &str) -> Option<IpFeedValue> {
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return None;
    }
    let mut collected = Vec::new();
    collect_json_path(root, &segments, &mut collected);
    if collected.is_empty() {
        return None;
    }

    // If path contains a wildcard (`[*]`) OR collected multiple values, fold into a deduplicated StrList.
    let has_wildcard = path.contains("[*]");
    if has_wildcard || collected.len() > 1 {
        let mut out: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for v in collected {
            push_value_as_strings(v, &mut out, &mut seen);
        }
        return (!out.is_empty()).then_some(IpFeedValue::StrList(out));
    }

    match collected[0] {
        serde_json::Value::String(s) => {
            let trimmed = truncate_utf8_bytes(s.trim(), MAX_BULK_FEED_VALUE_BYTES);
            (!trimmed.is_empty()).then(|| IpFeedValue::Str(trimmed.to_string()))
        }
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(IpFeedValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u)
                    .ok()
                    .map(IpFeedValue::Int)
                    .or_else(|| Some(IpFeedValue::Str(u.to_string())))
            } else {
                Some(IpFeedValue::Str(
                    truncate_utf8_bytes(&n.to_string(), MAX_BULK_FEED_VALUE_BYTES).to_string(),
                ))
            }
        }
        serde_json::Value::Bool(b) => Some(IpFeedValue::Bool(*b)),
        serde_json::Value::Array(arr) => {
            let mut out = Vec::new();
            let mut seen = BTreeSet::new();
            for item in arr {
                if out.len() >= MAX_BULK_FEED_LIST_LEN {
                    break;
                }
                push_value_as_strings(item, &mut out, &mut seen);
            }
            (!out.is_empty()).then_some(IpFeedValue::StrList(out))
        }
        serde_json::Value::Null | serde_json::Value::Object(_) => None,
    }
}

fn collect_json_path<'a>(
    cur: &'a serde_json::Value,
    segments: &[&str],
    out: &mut Vec<&'a serde_json::Value>,
) {
    let Some((&seg, rest)) = segments.split_first() else {
        if !cur.is_null() {
            out.push(cur);
        }
        return;
    };
    if let Some(field) = seg.strip_suffix("[*]") {
        let target = if field.is_empty() {
            Some(cur)
        } else {
            cur.get(field)
        };
        if let Some(serde_json::Value::Array(arr)) = target {
            for elem in arr {
                if out.len() >= MAX_BULK_FEED_LIST_LEN * 2 {
                    break;
                }
                collect_json_path(elem, rest, out);
            }
        }
    } else if let Some(next) = cur.get(seg) {
        collect_json_path(next, rest, out);
    }
}

fn push_value_as_strings(
    v: &serde_json::Value,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    if out.len() >= MAX_BULK_FEED_LIST_LEN {
        return;
    }
    match v {
        serde_json::Value::String(s) => {
            let trimmed = truncate_utf8_bytes(s.trim(), MAX_BULK_FEED_VALUE_BYTES);
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
        serde_json::Value::Number(n) => {
            let s = truncate_utf8_bytes(&n.to_string(), MAX_BULK_FEED_VALUE_BYTES).to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
        serde_json::Value::Bool(b) => {
            let s = b.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
        serde_json::Value::Array(arr) => {
            for elem in arr {
                if out.len() >= MAX_BULK_FEED_LIST_LEN {
                    break;
                }
                push_value_as_strings(elem, out, seen);
            }
        }
        serde_json::Value::Null | serde_json::Value::Object(_) => {}
    }
}

fn extract_json_scalar_string(root: &serde_json::Value, path: &str) -> Option<String> {
    match extract_json_value(root, path)? {
        IpFeedValue::Str(s) => Some(s),
        IpFeedValue::Int(n) => Some(n.to_string()),
        IpFeedValue::Bool(b) => Some(b.to_string()),
        IpFeedValue::StrList(list) => list.into_iter().next(),
    }
}

fn extract_json_fields(
    root: &serde_json::Value,
    extract: &BTreeMap<String, String>,
) -> BTreeMap<String, IpFeedValue> {
    let mut out = BTreeMap::new();
    for (out_key, path) in extract {
        if out.len() >= MAX_BULK_FEED_FIELDS_PER_RECORD {
            break;
        }
        if let Some(val) = extract_json_value(root, path) {
            out.insert(out_key.clone(), val);
        }
    }
    out
}

fn extract_mmdb_fields(
    root: &serde_json::Value,
    extract: &BTreeMap<String, String>,
) -> BTreeMap<String, IpFeedValue> {
    if !extract.is_empty() {
        return extract_json_fields(root, extract);
    }
    // Default IPinfo Lite MMDB extraction when `extract` is omitted.
    let mut out = BTreeMap::new();
    for k in [
        "country_code",
        "country",
        "continent",
        "continent_code",
        "asn",
        "as_name",
        "as_domain",
    ] {
        if let Some(val) = extract_json_value(root, k) {
            out.insert(k.to_string(), val);
        }
    }
    out
}

fn csv_get_field(
    rec: &csv::StringRecord,
    header_idx: &HashMap<String, usize>,
    field: &str,
) -> Option<String> {
    let idx = if let Ok(pos) = field.trim().parse::<usize>() {
        pos
    } else {
        *header_idx.get(&field.trim().to_ascii_lowercase())?
    };
    rec.get(idx)
        .map(|s| {
            let cleaned = s.trim().trim_matches('"').trim();
            truncate_utf8_bytes(cleaned, MAX_BULK_FEED_VALUE_BYTES).to_string()
        })
        .filter(|s| !s.is_empty())
}

// =============================================================================
// Low-level Binary Encoding / IP Helpers
// =============================================================================

#[inline]
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

#[inline]
fn mask_v4(ip: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u32 << (32 - prefix))
    }
}

#[inline]
fn mask_v6(ip: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        ip & (!0u128 << (128 - prefix))
    }
}

#[inline]
fn encode_u48_ms(ms: i64) -> [u8; 6] {
    let v = (ms.max(0) as u64) & 0x0000_FFFF_FFFF_FFFF;
    let b = v.to_le_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

#[inline]
fn decode_u48_ms(b: &[u8]) -> i64 {
    let mut full = [0u8; 8];
    full[..6].copy_from_slice(&b[..6]);
    u64::from_le_bytes(full) as i64
}

fn write_str_u16(out: &mut Vec<u8>, s: &str) -> Result<(), BulkFeedError> {
    let len = u16::try_from(s.len())
        .map_err(|_| BulkFeedError::InvalidSnap("metadata string exceeds u16::MAX".to_string()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Compute the `xxh3_64` checksum over the 32-byte `NANOIPC1` header (with bytes `12..20`
/// zeroed) followed by the wire body, authenticating magic, version, slot_kind, flags,
/// `created_at_ms`, `hard_expiry_ms`, and payload together.
pub(crate) fn compute_nanoipc1_checksum(
    header: &[u8; NANOIPC1_HEADER_LEN],
    body_wire: &[u8],
) -> u64 {
    let mut hdr = *header;
    hdr[12..20].fill(0);
    let mut hasher = Xxh3::new();
    hasher.update(&hdr);
    hasher.update(body_wire);
    hasher.digest()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

struct SliceCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Guard EVERY `Vec::with_capacity(count)` from untrusted binary counts so a
    /// crafted `0xFFFF_FFFF` count returns `Err` instead of triggering allocator abort.
    fn ensure_capacity(
        &self,
        count: usize,
        min_entry_bytes: usize,
        label: &str,
    ) -> Result<(), BulkFeedError> {
        let min_required = count.checked_mul(min_entry_bytes).ok_or_else(|| {
            BulkFeedError::InvalidSnap(format!("NANOIPC1 {label} count overflow ({count})"))
        })?;
        if min_required > self.remaining() {
            return Err(BulkFeedError::InvalidSnap(format!(
                "NANOIPC1 {label} count {count} exceeds remaining payload ({} bytes)",
                self.remaining()
            )));
        }
        Ok(())
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], BulkFeedError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| BulkFeedError::InvalidSnap("offset overflow".to_string()))?;
        if end > self.buf.len() {
            return Err(BulkFeedError::InvalidSnap(
                "unexpected EOF in NANOIPC1 payload".to_string(),
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, BulkFeedError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, BulkFeedError> {
        Ok(u16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, BulkFeedError> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> Result<i64, BulkFeedError> {
        Ok(i64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_u128(&mut self) -> Result<u128, BulkFeedError> {
        Ok(u128::from_le_bytes(self.read_bytes(16)?.try_into().unwrap()))
    }

    fn read_str_u16(&mut self) -> Result<String, BulkFeedError> {
        let len = self.read_u16()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|e| BulkFeedError::InvalidSnap(format!("invalid UTF-8 string: {e}")))
    }
}

// =============================================================================
// Unit & Integration Tests (Simulated Gzipped Spur Feeds + Cross-Origin Redirect)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use wiremock::matchers::{header, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn validates_all_official_bulk_feed_yaml_specs() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let bulk_dir = repo_root.join("nano-connector/bulk_feeds");
        let expected = [
            "ipinfo_lite.yaml",
            "threatfox.yaml",
            "tor_exit_nodes.yaml",
            "spur_anonymous_residential.yaml",
            "spur_dch.yaml",
            "spur_ip_context.yaml",
        ];
        for fname in expected {
            let full = bulk_dir.join(fname);
            let raw = std::fs::read_to_string(&full)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", full.display()));
            let spec = BulkFeedSpec::from_yaml(&raw)
                .unwrap_or_else(|e| panic!("{} failed BulkFeedSpec validation: {e}", fname));
            assert_eq!(spec.version, 1, "{fname}");
            assert!(!spec.allow.is_empty(), "{fname}");
        }
    }

    #[test]
    fn rejects_unknown_script_fields_http_and_ssrf_targets() {
        // Executable/script field rejected (`deny_unknown_fields`).
        let with_script = r#"
version: 1
slug: evil_feed
kind: ioc
slot: ioc
schedule: "0 * * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
source:
  url: "https://feeds.example.com/v1/iocs.txt"
  format: lines
script: "Deno.run(['sh'])"
"#;
        assert!(BulkFeedSpec::from_yaml(with_script).is_err());

        // Plain HTTP rejected.
        let with_http = r#"
version: 1
slug: http_feed
kind: ioc
slot: ioc
schedule: "0 * * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
source:
  url: "http://feeds.example.com/v1/iocs.txt"
  format: lines
"#;
        assert!(BulkFeedSpec::from_yaml(with_http).is_err());

        // Private IP SSRF target rejected.
        let with_ssrf = r#"
version: 1
slug: ssrf_feed
kind: ioc
slot: ioc
schedule: "0 * * * *"
allow:
  - host: 169.254.169.254
    path_prefixes: ["/latest/"]
source:
  url: "https://169.254.169.254/latest/meta-data/"
  format: lines
"#;
        assert!(BulkFeedSpec::from_yaml(with_ssrf).is_err());

        // Path traversal `..` rejected.
        let with_traversal = r#"
version: 1
slug: traversal_feed
kind: ioc
slot: ioc
schedule: "0 * * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
source:
  url: "https://feeds.example.com/v1/../secret.txt"
  format: lines
"#;
        assert!(BulkFeedSpec::from_yaml(with_traversal).is_err());
    }

    #[test]
    fn compiles_simulated_gzipped_spur_feeds_ipv4_and_ipv6_into_nanoipc1_snap() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf();
        let spur_res_yaml =
            std::fs::read_to_string(repo_root.join("nano-connector/bulk_feeds/spur_anonymous_residential.yaml"))
                .unwrap();
        let spur_res_spec = BulkFeedSpec::from_yaml(&spur_res_yaml).unwrap();

        let ndjson = concat!(
            r#"{"ip":"198.51.100.10","organization":"Residential ISP","infrastructure":"RESIDENTIAL","as":{"number":64512,"organization":"ResISP LLC"},"location":{"country":"US","state":"California","city":"Los Angeles"},"client":{"proxies":["LUMINATI_PROXY","OXYLABS_PROXY"],"behaviors":["TOR_PROXY_USER"],"count":12,"concentration":{"country":"US"}},"tunnels":[{"operator":"NORDVPN","type":"VPN","anonymous":true},{"operator":"MULLVAD","type":"VPN","anonymous":true}],"risks":["CALLBACK_PROXY","TUNNEL"],"services":["OPENVPN"]}"#,
            "\n",
            r#"{"ip":"198.51.100.11","organization":"Residential ISP","infrastructure":"RESIDENTIAL","as":{"number":64512,"organization":"ResISP LLC"},"location":{"country":"US","state":"California","city":"Los Angeles"},"client":{"proxies":["LUMINATI_PROXY","OXYLABS_PROXY"],"behaviors":["TOR_PROXY_USER"],"count":12,"concentration":{"country":"US"}},"tunnels":[{"operator":"NORDVPN","type":"VPN","anonymous":true},{"operator":"MULLVAD","type":"VPN","anonymous":true}],"risks":["CALLBACK_PROXY","TUNNEL"],"services":["OPENVPN"]}"#,
            "\n",
            r#"{"ip":"2001:db8:cafe::/48","organization":"IPv6 Anon Net","infrastructure":"DATACENTER","as":{"number":64513,"organization":"V6Host"},"location":{"country":"DE","city":"Frankfurt"},"client":{"proxies":["SOCKS_PROXY"],"behaviors":["FILE_SHARING"]},"tunnels":[{"operator":"PROTONVPN","type":"VPN"}],"risks":["TUNNEL"],"services":["WIREGUARD"]}"#,
            "\n"
        );
        let gz = gzip_bytes(ndjson.as_bytes());
        let now = Utc::now();
        let compiled = compile_bulk_feed_reader(&spur_res_spec, std::io::Cursor::new(gz), now, None)
            .expect("compile simulated gzipped Spur feed");

        let CompiledBulkFeed::IpCidr {
            snap,
            zstd_bytes,
            record_count,
            ..
        } = compiled
        else {
            panic!("expected IpCidr compiled artifact");
        };
        assert!(record_count >= 2);
        // Sibling coalescing merged 198.51.100.10/32 + 198.51.100.11/32 into 198.51.100.10/31!
        assert_eq!(snap.unique_record_count(), 2, "identical IPv4 records deduplicated to 1 record_id");
        assert_eq!(snap.cidr_count(), 2, "sibling /32s coalesced into one /31 + one IPv6 /48");

        // Round-trip through Zstd NANOIPC1 decoder.
        let decoded = BulkIpCidrSnap::decode_zstd(&zstd_bytes, 16 * 1024 * 1024).unwrap();
        assert_eq!(decoded.slug, "spur_anonymous_residential");
        assert_eq!(decoded.namespace, "spur");

        let v4_hit = decoded
            .lookup("198.51.100.10".parse().unwrap())
            .expect("IPv4 hit");
        assert_eq!(v4_hit.get_str("infrastructure"), Some("RESIDENTIAL"));
        assert_eq!(v4_hit.get_str("country"), Some("US"));
        assert_eq!(v4_hit.get_i64("asn"), Some(64512));
        assert_eq!(
            v4_hit.get_str_list("proxies"),
            Some(vec!["LUMINATI_PROXY", "OXYLABS_PROXY"])
        );
        assert_eq!(
            v4_hit.get_str_list("tunnel_operators"),
            Some(vec!["NORDVPN", "MULLVAD"])
        );
        assert_eq!(
            v4_hit.get_str_list("risks"),
            Some(vec!["CALLBACK_PROXY", "TUNNEL"])
        );

        let v6_hit = decoded
            .lookup("2001:db8:cafe::1234".parse().unwrap())
            .expect("IPv6 /48 longest-prefix hit");
        assert_eq!(v6_hit.get_str("country"), Some("DE"));
        assert_eq!(v6_hit.get_str_list("tunnel_operators"), Some(vec!["PROTONVPN"]));

        // Corrupt checksum fails closed.
        let mut tampered = zstd_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(BulkIpCidrSnap::decode_zstd(&tampered, 16 * 1024 * 1024).is_err());
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_token_header_and_enforces_redirect_hosts() {
        // Hop 1 server (`127.0.0.1:<port1>`) requires `Token: spur-secret-key` and redirects to
        // Hop 2 server (`localhost:<port2>` — distinct origin!) which asserts `Token` is ABSENT!
        let hop1 = MockServer::start().await;
        let hop2 = MockServer::start().await;
        let hop2_port = hop2.address().port();
        let hop2_url = format!("http://localhost:{hop2_port}/bucket/latest.json.gz");

        let gz_payload = gzip_bytes(
            br#"{"ip":"203.0.113.55","infrastructure":"DATACENTER","organization":"CloudX","as":{"number":64555,"organization":"CloudX AS"},"location":{"country":"NL"},"risks":["HOSTING"]}"#,
        );

        Mock::given(method("GET"))
            .and(path("/v2/dch/latest.json.gz"))
            .and(header("Token", "spur-secret-key"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", hop2_url.as_str()),
            )
            .expect(2)
            .mount(&hop1)
            .await;

        // Hop 2 MUST receive the request WITHOUT `Token`!
        Mock::given(method("GET"))
            .and(path("/bucket/latest.json.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gz_payload))
            .expect(1)
            .mount(&hop2)
            .await;

        // Negative trap on hop 2: if `Token` were leaked, this high-priority mock returns 500.
        Mock::given(method("GET"))
            .and(path("/bucket/latest.json.gz"))
            .and(header_exists("Token"))
            .respond_with(ResponseTemplate::new(500))
            .with_priority(1)
            .mount(&hop2)
            .await;

        let hop1_host = hop1.address().ip().to_string();
        let spec_yaml = format!(
            r#"
version: 1
slug: spur_dch_test
kind: ip_cidr
slot: ip_context
schedule: "0 */6 * * *"
allow:
  - host: "{hop1_host}"
    path_prefixes: ["/v2/dch/"]
    redirect_hosts: ["localhost"]
auth:
  type: api_key_header
  header: Token
  credential: SPUR_TOKEN
source:
  url: "{}/v2/dch/latest.json.gz"
  compression: gzip
  format: ndjson
key:
  field: ip
extract:
  infrastructure: infrastructure
  country: location.country
  asn: as.number
  risks: risks
ocsf_stamp:
  endpoints: ["src_endpoint", "dst_endpoint"]
  namespace: spur
"#,
            hop1.uri()
        );
        let spec = BulkFeedSpec::from_yaml_for_test(&spec_yaml).unwrap();
        let creds = HashMap::from([("SPUR_TOKEN".to_string(), "spur-secret-key".to_string())]);

        let tmp = fetch_bulk_feed_to_tempfile_for_test(&spec, &creds)
            .await
            .expect("cross-origin redirect to allowed redirect_host must succeed with stripped Token");
        let compiled = compile_bulk_feed_reader(&spec, tmp, Utc::now(), None).unwrap();
        let CompiledBulkFeed::IpCidr { snap, .. } = compiled else {
            panic!("expected IpCidr");
        };
        let hit = snap.lookup("203.0.113.55".parse().unwrap()).unwrap();
        assert_eq!(hit.get_str("infrastructure"), Some("DATACENTER"));
        assert_eq!(hit.get_str("country"), Some("NL"));

        // Verify disallowed cross-origin redirect host is blocked!
        let disallowed_yaml = spec_yaml.replace(r#"redirect_hosts: ["localhost"]"#, "redirect_hosts: []");
        let disallowed_spec = BulkFeedSpec::from_yaml_for_test(&disallowed_yaml).unwrap();
        let err = fetch_bulk_feed_to_tempfile_for_test(&disallowed_spec, &creds)
            .await
            .expect_err("unlisted cross-origin redirect host must be blocked");
        assert!(matches!(err, BulkFeedError::BlockedUrl(_)), "got {err:?}");
    }

    #[test]
    fn p1_7_hard_expiry_and_cron_schedule_due_logic() {
        let now = DateTime::parse_from_rfc3339("2026-12-01T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        // Hourly schedule -> 3 * 1h < 7d floor -> 7 days.
        let exp_hourly = compute_bulk_feed_hard_expiry("0 * * * *", now);
        assert_eq!(exp_hourly - now, chrono::Duration::days(7));

        // Every 6 hours -> 3 * 6h = 18h < 7d floor -> 7 days.
        let exp_6h = compute_bulk_feed_hard_expiry("0 */6 * * *", now);
        assert_eq!(exp_6h - now, chrono::Duration::days(7));

        // Weekly schedule -> 3 * 7d = 21 days > 7d floor -> 21 days.
        let exp_weekly = compute_bulk_feed_hard_expiry("0 3 * * 0", now);
        assert_eq!(exp_weekly - now, chrono::Duration::days(21));

        // Due checks: never synced -> due; synced 10m ago on hourly -> not due; synced 2h ago -> due.
        assert!(is_bulk_feed_sync_due("0 * * * *", None, now));
        assert!(!is_bulk_feed_sync_due(
            "0 * * * *",
            Some(now - chrono::Duration::minutes(10)),
            now
        ));
        assert!(is_bulk_feed_sync_due(
            "0 * * * *",
            Some(now - chrono::Duration::hours(2)),
            now
        ));
    }

    #[test]
    fn p1_8_size_clamp_respects_budget_and_spec_cap_and_scratch_dir() {
        // Spec smaller than budget -> spec wins (NEVER inflated to 2 GiB!).
        assert_eq!(
            compute_effective_max_decompressed_bytes(Some(10 * 1024 * 1024), 512 * 1024 * 1024),
            10 * 1024 * 1024
        );
        // Budget smaller than spec -> budget wins (NEVER inflated to 2 GiB!).
        assert_eq!(
            compute_effective_max_decompressed_bytes(
                Some(2 * 1024 * 1024 * 1024),
                128 * 1024 * 1024
            ),
            128 * 1024 * 1024
        );
        // Spec absent and huge budget -> clamped to HARD_MAX_DECOMPRESSED_BYTES.
        assert_eq!(
            compute_effective_max_decompressed_bytes(None, 64 * 1024 * 1024 * 1024),
            HARD_MAX_DECOMPRESSED_BYTES
        );
        // Bounded zstd encoder rejects oversize output.
        let mut b = BulkIpCidrSnapBuilder::new(
            "cap_test",
            "ns",
            BulkFeedSlot::IpContext,
            None,
            vec!["src_endpoint".to_string()],
            1_770_000_000_000,
            0,
        );
        let mut fields = BTreeMap::new();
        fields.insert("k".to_string(), IpFeedValue::Str("v".to_string()));
        b.add_ip_or_cidr("198.51.100.1", fields).unwrap();
        assert!(b.build().encode_zstd_bounded(16).is_err());

        // Scratch dir precedence (R2-12):
        // NANO_SCRATCH_DIR > NANO_OCSF_SCRATCH_DIR/bulk_feed_tmp > NANO_DATA_DIR/bulk_feed_tmp > NANO_OCSF_DATA_DIR/bulk_feed_tmp > fallback.
        let fb = PathBuf::from("/tmp/fallback");
        assert_eq!(
            resolve_bulk_feed_scratch_dir_with_probe(
                Some("/var/scratch"),
                Some("/var/ocsf-scratch"),
                Some("/var/data"),
                Some("/var/ocsf"),
                fb.clone(),
                |_| true,
            ),
            PathBuf::from("/var/scratch")
        );
        assert_eq!(
            resolve_bulk_feed_scratch_dir_with_probe(
                None,
                Some("/var/ocsf-scratch"),
                Some("/var/data"),
                Some("/var/ocsf"),
                fb.clone(),
                |_| true,
            ),
            PathBuf::from("/var/ocsf-scratch/bulk_feed_tmp")
        );
        assert_eq!(
            resolve_bulk_feed_scratch_dir_with_probe(
                None,
                None,
                Some("/var/data"),
                Some("/var/ocsf"),
                fb.clone(),
                |_| true,
            ),
            PathBuf::from("/var/data/bulk_feed_tmp")
        );
        assert_eq!(
            resolve_bulk_feed_scratch_dir_with_probe(
                None,
                None,
                None,
                Some("/var/ocsf"),
                fb.clone(),
                |_| true,
            ),
            PathBuf::from("/var/ocsf/bulk_feed_tmp")
        );
        assert_eq!(
            resolve_bulk_feed_scratch_dir_with_probe(None, None, None, None, fb.clone(), |_| true),
            fb
        );
    }

    #[test]
    fn p2_18_nanoipc1_rejects_dos_counts_tampered_header_unsorted_and_unmasked() {
        let mut b = BulkIpCidrSnapBuilder::new(
            "test_hardening",
            "testns",
            BulkFeedSlot::IpContext,
            None,
            vec!["src_endpoint".to_string()],
            1_770_000_000_000,
            1_771_000_000_000,
        );
        let mut fields = BTreeMap::new();
        fields.insert("tag".to_string(), IpFeedValue::Str("vpn".to_string()));
        b.add_ip_or_cidr("198.51.100.0/24", fields).unwrap();
        let snap = b.build();
        let encoded = snap.encode_zstd().unwrap();
        assert!(BulkIpCidrSnap::decode_zstd(&encoded, 16 * 1024 * 1024).is_ok());

        // 1. Header-inclusive checksum: tampering `hard_expiry_ms` (bytes 26..32) or `slot_kind` (byte 9) fails!
        let mut bad_expiry = encoded.clone();
        bad_expiry[26] ^= 0x01;
        assert!(BulkIpCidrSnap::decode_zstd(&bad_expiry, 16 * 1024 * 1024).is_err());

        let mut bad_slot = encoded.clone();
        bad_slot[9] = 1;
        assert!(BulkIpCidrSnap::decode_zstd(&bad_slot, 16 * 1024 * 1024).is_err());

        // Helper to re-seal a raw body with a valid header + checksum.
        let seal = |raw: &[u8]| -> Vec<u8> {
            let compressed = zstd::bulk::compress(raw, 3).unwrap();
            let mut header = [0u8; NANOIPC1_HEADER_LEN];
            header[0..8].copy_from_slice(&NANOIPC1_MAGIC);
            header[8] = NANOIPC1_VERSION;
            header[9] = 2; // ip_context
            header[10..12].copy_from_slice(&NANOIPC1_FLAG_ZSTD.to_le_bytes());
            let sum = compute_nanoipc1_checksum(&header, &compressed);
            header[12..20].copy_from_slice(&sum.to_le_bytes());
            let mut out = Vec::with_capacity(header.len() + compressed.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&compressed);
            out
        };

        // 2. `0xFFFF_FFFF` string_count DoS payload must return Err (no allocator abort!).
        let mut dos_raw = Vec::new();
        dos_raw.extend_from_slice(&1u16.to_le_bytes()); // slug len 1
        dos_raw.push(b'a');
        dos_raw.extend_from_slice(&1u16.to_le_bytes()); // ns len 1
        dos_raw.push(b'b');
        dos_raw.push(0); // replaces_slot = None
        dos_raw.push(0); // endpoints = 0
        dos_raw.extend_from_slice(&0u32.to_le_bytes()); // string_bytes_len = 0
        dos_raw.extend_from_slice(&u32::MAX.to_le_bytes()); // string_count = 0xFFFF_FFFF!
        let err = BulkIpCidrSnap::decode_zstd(&seal(&dos_raw), 16 * 1024 * 1024)
            .expect_err("0xFFFFFFFF count must fail safely");
        assert!(matches!(err, BulkFeedError::InvalidSnap(_)), "got {err:?}");

        // 3. Unmasked CIDR (`198.51.100.1` inside `/24` bucket) must be rejected.
        let build_v4_bucket_raw = |entries: &[(u32, u32)], extra_trailing: bool| -> Vec<u8> {
            let mut raw = Vec::new();
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.push(b'a');
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.push(b'b');
            raw.push(0); // replaces_slot
            raw.push(0); // endpoints
            // 1 string: "k"
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.push(b'k');
            raw.extend_from_slice(&1u32.to_le_bytes()); // string_count = 1
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&1u32.to_le_bytes());
            // 1 record: (0, Bool(true))
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.push(2);
            raw.push(1);
            // 1 v4 bucket (/24)
            raw.push(1);
            raw.push(24);
            raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for (net, rec_id) in entries {
                raw.extend_from_slice(&net.to_le_bytes());
                raw.extend_from_slice(&rec_id.to_le_bytes());
            }
            // 0 v6 buckets
            raw.push(0);
            if extra_trailing {
                raw.push(0xAA);
            }
            raw
        };

        let unmasked = build_v4_bucket_raw(&[(u32::from(Ipv4Addr::new(198, 51, 100, 1)), 0)], false);
        assert!(BulkIpCidrSnap::decode_zstd(&seal(&unmasked), 16 * 1024 * 1024).is_err());

        // 4. Unsorted IPv4 keys must be rejected.
        let unsorted = build_v4_bucket_raw(
            &[
                (u32::from(Ipv4Addr::new(198, 51, 101, 0)), 0),
                (u32::from(Ipv4Addr::new(198, 51, 100, 0)), 0),
            ],
            false,
        );
        assert!(BulkIpCidrSnap::decode_zstd(&seal(&unsorted), 16 * 1024 * 1024).is_err());

        // 5. Trailing garbage bytes must be rejected.
        let trailing = build_v4_bucket_raw(&[(u32::from(Ipv4Addr::new(198, 51, 100, 0)), 0)], true);
        assert!(BulkIpCidrSnap::decode_zstd(&seal(&trailing), 16 * 1024 * 1024).is_err());
    }

    #[test]
    fn p2_19_multi_member_gzip_invalid_row_ratio_and_value_caps() {
        let spec_yaml = r#"
version: 1
slug: multi_gz_test
kind: ip_cidr
slot: ip_context
schedule: "0 */6 * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
source:
  url: "https://feeds.example.com/v1/feed.json.gz"
  compression: gzip
  format: ndjson
key:
  field: ip
extract:
  org: org
  tags: tags
ocsf_stamp:
  endpoints: ["src_endpoint"]
  namespace: testns
"#;
        let spec = BulkFeedSpec::from_yaml(spec_yaml).unwrap();

        // Concatenated 2-member gzip stream + 1 invalid IP out of 25 valid rows (4% <= 5% tolerance)
        // + an oversized string (> 1 KiB) + an oversized tag list (> 64 elements).
        let huge_org = "A".repeat(2048);
        let huge_tags: Vec<String> = (0..100).map(|i| format!("tag-{i}")).collect();
        let mut member1 = format!(
            "{}\n",
            serde_json::json!({ "ip": "198.51.100.1", "org": huge_org, "tags": huge_tags })
        );
        for i in 2..=15 {
            member1.push_str(&format!(r#"{{"ip":"198.51.100.{i}","org":"isp"}}"#));
            member1.push('\n');
        }
        member1.push_str(r#"{"ip":"not-an-ip","org":"bad"}"#);
        member1.push('\n');

        let mut member2 = String::new();
        for i in 16..=25 {
            member2.push_str(&format!(r#"{{"ip":"198.51.100.{i}","org":"isp2"}}"#));
            member2.push('\n');
        }
        let mut combined_gz = gzip_bytes(member1.as_bytes());
        combined_gz.extend_from_slice(&gzip_bytes(member2.as_bytes()));

        let compiled = compile_bulk_feed_reader(&spec, std::io::Cursor::new(combined_gz), Utc::now(), None)
            .expect("multi-member gzip within 5% invalid tolerance must succeed");
        let CompiledBulkFeed::IpCidr { snap, record_count, .. } = compiled else {
            panic!("expected IpCidr");
        };
        assert_eq!(record_count, 25, "both gzip members must be decoded");
        let hit1 = snap.lookup("198.51.100.1".parse().unwrap()).unwrap();
        assert_eq!(hit1.get_str("org").unwrap().len(), MAX_BULK_FEED_VALUE_BYTES);
        assert_eq!(hit1.get_str_list("tags").unwrap().len(), MAX_BULK_FEED_LIST_LEN);
        assert!(snap.lookup("198.51.100.25".parse().unwrap()).is_some());

        // > 5% invalid rows (2 invalid out of 10 = 20%) must fail closed!
        let mut bad_stream = String::new();
        for i in 1..=8 {
            bad_stream.push_str(&format!(r#"{{"ip":"198.51.100.{i}","org":"ok"}}"#));
            bad_stream.push('\n');
        }
        bad_stream.push_str(r#"{"ip":"bad-1","org":"x"}"#);
        bad_stream.push('\n');
        bad_stream.push_str(r#"{"ip":"bad-2","org":"x"}"#);
        bad_stream.push('\n');
        let bad_gz = gzip_bytes(bad_stream.as_bytes());
        assert!(
            compile_bulk_feed_reader(&spec, std::io::Cursor::new(bad_gz), Utc::now(), None).is_err(),
            ">5% invalid rows must fail"
        );
    }

    #[tokio::test]
    async fn p3_4_p3_5_sanitizes_query_secrets_and_enforces_path_prefix_on_same_origin_redirect() {
        let sanitized = sanitize_url_for_error(
            "https://user:secret@feeds.example.com/v1/feed.gz?token=topsecret#frag",
        );
        assert!(!sanitized.contains("topsecret"), "query secret leaked: {sanitized}");
        assert!(!sanitized.contains("secret"), "userinfo secret leaked: {sanitized}");
        assert_eq!(sanitized, "https://feeds.example.com/v1/feed.gz");

        // Same-origin redirect outside `path_prefixes: ["/v2/dch/"]` must be rejected (P3-5).
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/dch/latest.json.gz"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/admin/secret.json.gz", server.uri()).as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let host = server.address().ip().to_string();
        let spec_yaml = format!(
            r#"
version: 1
slug: redirect_prefix_test
kind: ip_cidr
slot: ip_context
schedule: "0 */6 * * *"
allow:
  - host: "{host}"
    path_prefixes: ["/v2/dch/"]
source:
  url: "{}/v2/dch/latest.json.gz"
  compression: gzip
  format: ndjson
key:
  field: ip
extract:
  org: org
"#,
            server.uri()
        );
        let spec = BulkFeedSpec::from_yaml_for_test(&spec_yaml).unwrap();
        let err = fetch_bulk_feed_to_tempfile_for_test(&spec, &HashMap::new())
            .await
            .expect_err("same-origin redirect outside path_prefixes must be blocked");
        assert!(matches!(err, BulkFeedError::BlockedUrl(_)), "got {err:?}");
    }

    #[test]
    fn r2_12_scratch_dir_honors_ocsf_scratch_and_falls_back_past_unwritable_candidates() {
        let base = tempfile::tempdir().unwrap();
        // A regular file path cannot be used as a directory even under root, and a
        // read-only directory rejects tempfile creation on normal Unix users.
        let unwritable_file = base.path().join("not_a_dir");
        std::fs::write(&unwritable_file, b"ro").unwrap();
        let writable_ocsf_scratch = base.path().join("ocsf_scratch");
        let writable_fallback = base.path().join("fallback");
        std::fs::create_dir_all(&writable_fallback).unwrap();

        // Candidate 1 (`NANO_SCRATCH_DIR`) is unwritable -> probes and selects `NANO_OCSF_SCRATCH_DIR`.
        let chosen = resolve_bulk_feed_scratch_dir_with_probe(
            Some(unwritable_file.to_str().unwrap()),
            Some(writable_ocsf_scratch.to_str().unwrap()),
            Some(unwritable_file.to_str().unwrap()),
            None,
            writable_fallback.clone(),
            probe_dir_writable,
        );
        assert_eq!(chosen, writable_ocsf_scratch.join("bulk_feed_tmp"));
        assert!(chosen.is_dir(), "chosen scratch dir must be created and writable");

        // When a configured candidate is read-only (0o555), non-root falls back cleanly.
        let ro_dir = base.path().join("ro_dir");
        std::fs::create_dir_all(&ro_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&ro_dir).unwrap().permissions();
            perms.set_mode(0o555);
            std::fs::set_permissions(&ro_dir, perms).unwrap();
        }
        let ro_actually_unwritable = !probe_dir_writable(&ro_dir);
        let chosen_ro = resolve_bulk_feed_scratch_dir_with_probe(
            Some(ro_dir.to_str().unwrap()),
            None,
            Some(unwritable_file.to_str().unwrap()),
            None,
            writable_fallback.clone(),
            probe_dir_writable,
        );
        // Restore permissions before TempDir drop.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&ro_dir).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&ro_dir, perms).unwrap();
        }
        if ro_actually_unwritable {
            assert_eq!(chosen_ro, writable_fallback);
        }

        // All configured candidates unwritable -> falls back cleanly to `fallback_temp`.
        let chosen_fb = resolve_bulk_feed_scratch_dir_with_probe(
            Some(unwritable_file.to_str().unwrap()),
            Some(unwritable_file.to_str().unwrap()),
            Some(unwritable_file.to_str().unwrap()),
            Some(unwritable_file.to_str().unwrap()),
            writable_fallback.clone(),
            probe_dir_writable,
        );
        assert_eq!(chosen_fb, writable_fallback);
    }

    #[test]
    fn r2_32_cidr_cap_enforced_on_expanded_ip_range_entries() {
        // A single wide IPv6 range `::1`..=`ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe`
        // decomposes into 254 minimal CIDRs from ONE input line!
        let mut b = BulkIpCidrSnapBuilder::new(
            "range_cap_test",
            "testns",
            BulkFeedSlot::IpContext,
            None,
            vec!["src_endpoint".to_string()],
            1_770_000_000_000,
            1_771_000_000_000,
        )
        .with_max_cidr_entries(50);

        let mut fields = BTreeMap::new();
        fields.insert("org".to_string(), IpFeedValue::Str("wide".to_string()));
        let err = b
            .add_ip_range("::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", fields)
            .expect_err("single wide IPv6 range expanding > 50 CIDRs must hit record cap");
        assert!(
            matches!(&err, BulkFeedError::Compile(msg) if msg.contains("record cap")),
            "expected record cap error, got {err:?}"
        );
        assert_eq!(b.cidr_entry_count(), 50);

        // End-to-end through `compile_ip_cidr_with_cap`: a 1-line NDJSON feed with that
        // same IPv6 range MUST fail with the CIDR record cap error instead of counting as 1 row!
        let spec_yaml = r#"
version: 1
slug: range_cap_ndjson
kind: ip_cidr
slot: ip_context
schedule: "0 */6 * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
source:
  url: "https://feeds.example.com/v1/ranges.ndjson"
  compression: none
  format: ndjson
key:
  field: start_ip
  end_field: end_ip
extract:
  org: org
"#;
        let spec = BulkFeedSpec::from_yaml(spec_yaml).unwrap();
        let ndjson = "{\"start_ip\":\"::1\",\"end_ip\":\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe\",\"org\":\"wide\"}\n";
        let mut bounded = BoundedReader::new(std::io::Cursor::new(ndjson.as_bytes()), 1024 * 1024);
        let err = compile_ip_cidr_with_cap(&spec, &mut bounded, Utc::now(), None, 50)
            .expect_err("1-line wide IPv6 range must fail expanded CIDR cap during compile");
        assert!(
            matches!(&err, BulkFeedError::Compile(msg) if msg.contains("record cap")),
            "expected record cap error, got {err:?}"
        );

        // With cap >= 254, the exact same 1-line feed compiles cleanly with 254 expanded CIDRs!
        let mut bounded_ok = BoundedReader::new(std::io::Cursor::new(ndjson.as_bytes()), 1024 * 1024);
        let compiled = compile_ip_cidr_with_cap(&spec, &mut bounded_ok, Utc::now(), None, 300)
            .expect("wide IPv6 range within cap must compile cleanly");
        let CompiledBulkFeed::IpCidr { snap, .. } = compiled else {
            panic!("expected IpCidr");
        };
        assert!(snap.cidr_count() >= 250, "expected ~254 expanded CIDRs, got {}", snap.cidr_count());
    }

    fn zip_single_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn nan_6430_validates_lookup_table_zip_bulk_feed_spec_and_rejects_invalid_variants() {
        let valid_tranco = r#"
version: 1
slug: tranco_top_domains
name: "Tranco Top 100k Domains"
description: "Daily Tranco top 100k popular domains for first-seen domain triage"
kind: lookup_table
slot: lookup_table
schedule: "0 4 * * *"
allow:
  - host: tranco-list.eu
    path_prefixes:
      - "/top-1m.csv.zip"
      - "/download/"
auth:
  type: none
source:
  url: "https://tranco-list.eu/top-1m.csv.zip"
  compression: zip
  format: csv
  has_header: false
  max_decompressed_bytes: 67108864
lookup_table:
  table_name: tranco_top_domains
  columns:
    - rank
    - domain
  primary_key: domain
  max_rows: 100000
  description: "Daily Tranco top 100k popular domains for first-seen domain triage"
"#;
        let spec = BulkFeedSpec::from_yaml(valid_tranco).expect("valid Tranco lookup_table spec");
        assert_eq!(spec.kind, BulkFeedKind::LookupTable);
        assert_eq!(spec.slot, BulkFeedSlot::LookupTable);
        assert_eq!(spec.source.compression, BulkFeedCompression::Zip);
        assert_eq!(spec.source.has_header, Some(false));
        let lt = spec.lookup_table.as_ref().expect("lookup_table block");
        assert_eq!(lt.table_name, "tranco_top_domains");
        assert_eq!(lt.columns, vec!["rank", "domain"]);
        assert_eq!(lt.primary_key.as_deref(), Some("domain"));
        assert_eq!(lt.max_rows, Some(100_000));

        // Optional primary_key omitted is also valid.
        let without_pk = valid_tranco.replace("  primary_key: domain\n", "");
        assert!(BulkFeedSpec::from_yaml(&without_pk).is_ok());

        // Slot mismatch (`kind: lookup_table` with `slot: ioc`) rejected.
        let bad_slot = valid_tranco.replace("slot: lookup_table", "slot: ioc");
        assert!(BulkFeedSpec::from_yaml(&bad_slot).is_err());

        // Reverse mismatch (`kind: ioc` with `slot: lookup_table`) rejected.
        let bad_kind = r#"
version: 1
slug: bad_kind
kind: ioc
slot: lookup_table
schedule: "0 4 * * *"
allow:
  - host: tranco-list.eu
    path_prefixes: ["/"]
source:
  url: "https://tranco-list.eu/list.txt"
  format: lines
"#;
        assert!(BulkFeedSpec::from_yaml(bad_kind).is_err());

        // `replaces_slot` on `lookup_table` rejected.
        let with_replaces = valid_tranco.replace(
            "slot: lookup_table",
            "slot: lookup_table\nreplaces_slot: ip_geo",
        );
        assert!(BulkFeedSpec::from_yaml(&with_replaces).is_err());

        // `ocsf_stamp` on `lookup_table` rejected.
        let with_stamp = format!("{valid_tranco}\nocsf_stamp:\n  namespace: tranco\n");
        assert!(BulkFeedSpec::from_yaml(&with_stamp).is_err());

        // Invalid table names rejected.
        for bad_name in ["123_domains", "Upper_Case", "a", "bad-dash", "_leading", "a;drop"] {
            let bad = valid_tranco.replace("table_name: tranco_top_domains", &format!("table_name: \"{bad_name}\""));
            assert!(
                BulkFeedSpec::from_yaml(&bad).is_err(),
                "table_name '{bad_name}' must be rejected"
            );
        }

        // `max_rows` > 1_000_000 or 0 rejected.
        let too_many = valid_tranco.replace("max_rows: 100000", "max_rows: 1000001");
        assert!(BulkFeedSpec::from_yaml(&too_many).is_err());
        let zero_rows = valid_tranco.replace("max_rows: 100000", "max_rows: 0");
        assert!(BulkFeedSpec::from_yaml(&zero_rows).is_err());

        // Missing `lookup_table` block rejected.
        let missing_block = valid_tranco
            .split("lookup_table:\n")
            .next()
            .unwrap();
        assert!(BulkFeedSpec::from_yaml(missing_block).is_err());

        // Headerless CSV with empty `columns` rejected.
        let no_cols = valid_tranco
            .replace("  columns:\n    - rank\n    - domain\n  primary_key: domain\n", "  columns: []\n");
        assert!(BulkFeedSpec::from_yaml(&no_cols).is_err());
    }

    #[test]
    fn nan_6430_compiles_zipped_headerless_tranco_csv_with_max_rows_and_enforces_zip_bomb_cap() {
        let yaml = r#"
version: 1
slug: tranco_top_domains
kind: lookup_table
slot: lookup_table
schedule: "0 4 * * *"
allow:
  - host: tranco-list.eu
    path_prefixes: ["/top-1m.csv.zip", "/download/"]
auth:
  type: none
source:
  url: "https://tranco-list.eu/top-1m.csv.zip"
  compression: zip
  format: csv
  has_header: false
  max_decompressed_bytes: 4096
lookup_table:
  table_name: tranco_top_domains
  columns: [rank, domain]
  primary_key: domain
  max_rows: 2
  description: "Daily Tranco top 100k popular domains for first-seen domain triage"
"#;
        let spec = BulkFeedSpec::from_yaml(yaml).unwrap();
        let csv_payload = b"1,google.com\n2,microsoft.com\n3,cloudflare.com\n4,apple.com\n";
        let zip_bytes = zip_single_entry("top-1m.csv", csv_payload);

        // Compile via `compile_bulk_feed_reader` (streaming spool path).
        let compiled = compile_bulk_feed_reader(
            &spec,
            std::io::Cursor::new(zip_bytes.clone()),
            Utc::now(),
            None,
        )
        .expect("compile zipped headerless CSV into LookupTable");

        let CompiledBulkFeed::LookupTable {
            table_name,
            description,
            columns,
            rows,
            sha256,
            record_count,
        } = compiled
        else {
            panic!("expected CompiledBulkFeed::LookupTable");
        };

        assert_eq!(table_name, "tranco_top_domains");
        assert_eq!(
            description.as_deref(),
            Some("Daily Tranco top 100k popular domains for first-seen domain triage")
        );
        assert_eq!(columns, vec!["rank", "domain"]);
        assert_eq!(record_count, 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("rank"), Some(&serde_json::json!(1)));
        assert_eq!(rows[0].get("domain"), Some(&serde_json::json!("google.com")));
        assert_eq!(rows[1].get("rank"), Some(&serde_json::json!(2)));
        assert_eq!(
            rows[1].get("domain"),
            Some(&serde_json::json!("microsoft.com"))
        );
        assert_eq!(sha256.len(), 64);

        // Compile via `compile_bulk_feed_read_seek` (production tempfile path) produces identical result.
        let compiled_seek = compile_bulk_feed_read_seek(
            &spec,
            std::io::Cursor::new(zip_bytes),
            Utc::now(),
            None,
        )
        .expect("compile_bulk_feed_read_seek");
        assert_eq!(compiled_seek.record_count(), 2);
        assert_eq!(compiled_seek.sha256(), sha256);

        // Tight-cap ZIP bomb (~14 KiB repetitive CSV compressed to < 400 bytes under
        // 4 KiB `max_decompressed_bytes`) fails closed.
        let bomb_csv = "1,example.com\n".repeat(1_000);
        let bomb_zip = zip_single_entry("top-1m.csv", bomb_csv.as_bytes());
        assert!(bomb_zip.len() < 4096, "compressed zip must be smaller than cap");
        let err = compile_bulk_feed_reader(
            &spec,
            std::io::Cursor::new(bomb_zip),
            Utc::now(),
            None,
        )
        .expect_err("zip bomb exceeding max_decompressed_bytes must fail");
        assert!(
            matches!(err, BulkFeedError::DecompressedTooLarge { limit: 4096 }),
            "expected DecompressedTooLarge {{ limit: 4096 }}, got {err:?}"
        );

        // Path-traversal ZIP entry rejected through BulkFeed engine.
        let evil_zip = zip_single_entry("../../etc/passwd", b"1,evil.com\n");
        let err = compile_bulk_feed_reader(
            &spec,
            std::io::Cursor::new(evil_zip),
            Utc::now(),
            None,
        )
        .expect_err("path traversal zip entry must be rejected");
        assert!(matches!(err, BulkFeedError::Compile(_)), "got {err:?}");
    }

    #[test]
    fn nan_6430_fable_hardening_delimiter_dup_headers_ndjson_col_cap_and_giant_csv_line() {
        // P2-7: Non-ASCII and disallowed control delimiters must be rejected at validation time.
        let base_yaml = r#"
version: 1
slug: lookup_hardening
kind: lookup_table
slot: lookup_table
schedule: "0 4 * * *"
allow:
  - host: feeds.example.com
    path_prefixes: ["/v1/"]
auth:
  type: none
source:
  url: "https://feeds.example.com/v1/feed.csv"
  compression: none
  format: csv
  has_header: true
  max_decompressed_bytes: 1048576
lookup_table:
  table_name: lookup_hardening
  max_rows: 100
"#;
        let non_ascii_delim = base_yaml.replace("  has_header: true", "  has_header: true\n  delimiter: \"€\"");
        assert!(
            BulkFeedSpec::from_yaml(&non_ascii_delim).is_err(),
            "non-ASCII CSV delimiter must be rejected"
        );
        let newline_delim = base_yaml.replace("  has_header: true", "  has_header: true\n  delimiter: \"\\n\"");
        assert!(
            BulkFeedSpec::from_yaml(&newline_delim).is_err(),
            "newline CSV delimiter must be rejected"
        );
        let tab_delim = base_yaml.replace("  has_header: true", "  has_header: true\n  delimiter: \"\\t\"");
        assert!(
            BulkFeedSpec::from_yaml(&tab_delim).is_ok(),
            "tab CSV delimiter must be accepted"
        );

        let csv_spec = BulkFeedSpec::from_yaml(base_yaml).unwrap();

        // P2-1: Duplicate raw CSV headers are disambiguated per positional column.
        let dup_csv = b"domain,domain,Domain\nalpha.com,beta.com,gamma.com\n";
        let compiled_dup = compile_bulk_feed_reader(
            &csv_spec,
            std::io::Cursor::new(&dup_csv[..]),
            Utc::now(),
            None,
        )
        .expect("duplicate CSV headers must be disambiguated");
        let CompiledBulkFeed::LookupTable { columns, rows, .. } = compiled_dup else {
            panic!("expected LookupTable");
        };
        assert_eq!(columns, vec!["domain", "domain_2", "domain_3"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("domain"), Some(&serde_json::json!("alpha.com")));
        assert_eq!(rows[0].get("domain_2"), Some(&serde_json::json!("beta.com")));
        assert_eq!(rows[0].get("domain_3"), Some(&serde_json::json!("gamma.com")));

        // P1-4: Newline-free CSV line exceeding MAX_BULK_FEED_LINE_BYTES fails closed immediately.
        let mut giant_csv = b"col_a,col_b\n".to_vec();
        giant_csv.extend(std::iter::repeat_n(b'x', MAX_BULK_FEED_LINE_BYTES + 1024));
        giant_csv.push(b'\n');
        let err = compile_bulk_feed_reader(
            &csv_spec,
            std::io::Cursor::new(giant_csv),
            Utc::now(),
            None,
        )
        .expect_err("newline-free CSV line > 256 KiB must fail closed");
        assert!(
            matches!(&err, BulkFeedError::Compile(msg) if msg.contains(CSV_LINE_TOO_LONG_MSG)),
            "expected CSV line length error, got {err:?}"
        );

        // P2-2: NDJSON lookup_table without explicit columns caps discovered_cols inside loop to 64.
        let ndjson_yaml = base_yaml
            .replace("format: csv", "format: ndjson")
            .replace("  has_header: true\n", "");
        let ndjson_spec = BulkFeedSpec::from_yaml(&ndjson_yaml).unwrap();
        let mut ndjson_body = String::new();
        // 100 lines each introducing a distinct key (`k_000` .. `k_099`) -> must cap at 64 cols.
        for i in 0..100 {
            ndjson_body.push_str(&format!(r#"{{"k_{i:03}":{i},"shared":"ok"}}"#));
            ndjson_body.push('\n');
        }
        let compiled_nd = compile_bulk_feed_reader(
            &ndjson_spec,
            std::io::Cursor::new(ndjson_body.as_bytes()),
            Utc::now(),
            None,
        )
        .expect("sparse NDJSON feed must compile within 64-column budget");
        let CompiledBulkFeed::LookupTable { columns, rows, .. } = compiled_nd else {
            panic!("expected LookupTable");
        };
        assert_eq!(columns.len(), MAX_BULK_FEED_FIELDS_PER_RECORD);
        let col_set: BTreeSet<&str> = columns.iter().map(String::as_str).collect();
        for row in &rows {
            for key in row.keys() {
                assert!(
                    col_set.contains(key.as_str()),
                    "row key '{key}' must be within capped 64-column schema"
                );
            }
        }
    }
}
