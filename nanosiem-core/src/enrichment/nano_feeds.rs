// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared `nanostore` (`nano-ocsf`) enrichment feed persistence, local lookup,
//! and control-plane notification helpers (NAN-6080).
//!
//! Used by `nanosiem-core`, `nanosiem-enterprise`, and `nanosiem-api` so every
//! handler/service in `nano_ocsf` mode agrees on:
//! - mode detection (`NANO_OCSF_DATA_DIR`, `NANO_OCSF_URL`, `NANO_OCSF_INGEST_URL[S]`)
//! - enrichment feeds directory resolution (`NANO_ENRICHMENT_FEEDS_DIR`,
//!   `NANO_OCSF_ENRICHMENT_FEEDS_DIR`, `NANO_OCSF_IPINFO_MMDB`, `NANO_OCSF_IOC_JSON`,
//!   `<data_dir>/enrichment_feeds`)
//! - atomic temp+sync+rename persistence for `ipinfo.mmdb`, `platform_ioc.json`,
//!   `ioc_lists.json`, `custom_<id>.json`, and merged `ioc.json`
//! - local MMDB GeoIP/ASN lookups and local IOC JSON feed lookups (zero ClickHouse)
//! - best-effort `POST {NANO_OCSF_URL}/internal/enrichment/reload` notifications

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

use super::ioc::{canonical_url, IocLookupResult};
use super::types::IpEnrichmentResult;

/// Default local `nanostore` ingest/control origin when `NANO_OCSF_DATA_DIR` is
/// set without explicit `NANO_OCSF_URL` / `NANO_OCSF_INGEST_URL(S)`.
pub const DEFAULT_NANO_OCSF_INGEST_BASE_URL: &str = "http://127.0.0.1:18080";

/// Subdirectory under `<NANO_OCSF_DATA_DIR>` where extracted enrichment feeds
/// (`ipinfo.mmdb`, `ioc.json`, `platform_ioc.json`, `ioc_lists.json`,
/// `custom_<id>.json`) are persisted when no explicit feeds-dir env var is set.
pub const NANO_ENRICHMENT_FEEDS_SUBDIR: &str = "enrichment_feeds";

/// Internal control-plane auth header expected by `nano-spool`'s `/internal/*` routes.
pub const INTERNAL_CONTROL_TOKEN_HEADER: &str = "X-Nano-Internal-Token";

/// Ingest auth header accepted by `nano-spool` ingest routes.
pub const NANO_INGEST_TOKEN_HEADER: &str = "X-Nano-Ingest-Token";

/// Dynamic safety ceiling for reading a local JSON feed file (scaled by `nano-budget`).
pub fn max_feed_json_bytes() -> u64 {
    nano_budget::RuntimeResourceBudget::detect().ioc_json_max_file_bytes() as u64
}

/// Dynamic safety ceiling for reading a local MMDB or `NANOIPC1` CIDR `.snap` file
/// (scaled by `nano-budget`).
pub fn max_mmdb_file_bytes() -> u64 {
    nano_budget::RuntimeResourceBudget::detect().mmdb_or_radix_max_file_bytes() as u64
}

/// Canonical filename for a declarative BulkFeed `ip_geo` slot override snapshot.
pub const BULK_IP_GEO_SNAP_FILENAME: &str = "ip_geo.snap";

/// Canonical filename for a declarative BulkFeed `ip_context` slot snapshot.
pub fn bulk_ip_context_snap_filename(slug: &str) -> String {
    format!("ip_context_{slug}.snap")
}

/// Canonical filename for a declarative BulkFeed `ioc` slot JSON feed.
pub fn bulk_ioc_feed_filename(slug: &str) -> String {
    format!("bulk_ioc_{slug}.json")
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Pure mode detector: true when any `nanostore` environment anchor is configured.
pub fn is_nano_ocsf_mode_from(
    data_dir: Option<&str>,
    ocsf_url: Option<&str>,
    ingest_url: Option<&str>,
    ingest_urls: Option<&str>,
) -> bool {
    [data_dir, ocsf_url, ingest_url, ingest_urls]
        .into_iter()
        .flatten()
        .any(|v| !v.trim().is_empty())
}

/// True when zero-ClickHouse, zero-Vector `nanostore` mode is active.
pub fn is_nano_ocsf_mode() -> bool {
    is_nano_ocsf_mode_from(
        env_non_empty("NANO_OCSF_DATA_DIR").as_deref(),
        env_non_empty("NANO_OCSF_URL").as_deref(),
        env_non_empty("NANO_OCSF_INGEST_URL").as_deref(),
        env_non_empty("NANO_OCSF_INGEST_URLS").as_deref(),
    )
}

/// Normalize a `nanostore` ingest or base URL into a clean HTTP(S) base origin.
///
/// Strips trailing slashes as well as `/ingest`, `/services/collector/event`,
/// `/services/collector/event/1.0`, and `/services/collector/raw` suffixes.
pub fn normalize_nano_ocsf_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let mut base = trimmed;
    for suffix in [
        "/services/collector/event/1.0",
        "/services/collector/event",
        "/services/collector/raw",
        "/ingest",
    ] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.trim_end_matches('/');
            break;
        }
    }
    if base.is_empty() || base == "http://" || base == "https://" {
        None
    } else {
        Some(base.to_string())
    }
}

/// Parse a comma-separated list of `nanostore` URLs into deduplicated base origins.
pub fn parse_nano_ocsf_base_urls(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in raw.split(',') {
        if let Some(norm) = normalize_nano_ocsf_base_url(entry) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

/// Pure resolver for all configured `nanostore` base origins.
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_URLS`
/// 2. `NANO_OCSF_INGEST_URL`
/// 3. `NANO_OCSF_URL`
/// 4. `http://127.0.0.1:18080` when `NANO_OCSF_DATA_DIR` is configured
pub fn resolve_nano_ocsf_base_urls_from(
    ingest_urls: Option<&str>,
    ingest_url: Option<&str>,
    ocsf_url: Option<&str>,
    data_dir: Option<&str>,
) -> Vec<String> {
    for raw in [ingest_urls, ingest_url, ocsf_url].into_iter().flatten() {
        let parsed = parse_nano_ocsf_base_urls(raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if data_dir.is_some_and(|d| !d.trim().is_empty()) {
        return vec![DEFAULT_NANO_OCSF_INGEST_BASE_URL.to_string()];
    }
    Vec::new()
}

/// Resolve all configured `nanostore` base origins from the environment.
pub fn resolve_nano_ocsf_base_urls() -> Vec<String> {
    resolve_nano_ocsf_base_urls_from(
        env_non_empty("NANO_OCSF_INGEST_URLS").as_deref(),
        env_non_empty("NANO_OCSF_INGEST_URL").as_deref(),
        env_non_empty("NANO_OCSF_URL").as_deref(),
        env_non_empty("NANO_OCSF_DATA_DIR").as_deref(),
    )
}

/// Resolve the primary `nanostore` base origin from the environment.
pub fn resolve_nano_ocsf_base_url() -> Option<String> {
    resolve_nano_ocsf_base_urls().into_iter().next()
}

/// Pure resolver for the internal control token (`X-Nano-Internal-Token`).
pub fn resolve_nano_internal_control_token_from(
    primary: Option<&str>,
    alias: Option<&str>,
) -> Option<String> {
    [primary, alias]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|v| !v.is_empty())
        .map(str::to_string)
}

/// Resolve the internal control token from `NANO_INTERNAL_CONTROL_TOKEN`
/// (with `NANO_OCSF_INTERNAL_TOKEN` alias).
pub fn resolve_nano_internal_control_token() -> Option<String> {
    resolve_nano_internal_control_token_from(
        env_non_empty("NANO_INTERNAL_CONTROL_TOKEN").as_deref(),
        env_non_empty("NANO_OCSF_INTERNAL_TOKEN").as_deref(),
    )
}

/// Pure resolver for the `nanostore` ingest token.
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_TOKEN`
/// 2. `NANO_INGEST_TOKEN`
/// 3. First non-empty entry in `NANO_INGEST_TOKENS`
/// 4. `NANO_PLATFORM_INGEST_TOKEN`
pub fn resolve_nano_ingest_token_from(
    ocsf_token: Option<&str>,
    ingest_token: Option<&str>,
    ingest_tokens_csv: Option<&str>,
    platform_token: Option<&str>,
) -> Option<String> {
    for direct in [ocsf_token, ingest_token].into_iter().flatten() {
        let trimmed = direct.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(csv) = ingest_tokens_csv {
        if let Some(first) = csv.split(',').map(str::trim).find(|s| !s.is_empty()) {
            return Some(first.to_string());
        }
    }
    platform_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Resolve the `nanostore` ingest token from the environment.
pub fn resolve_nano_ingest_token() -> Option<String> {
    resolve_nano_ingest_token_from(
        env_non_empty("NANO_OCSF_INGEST_TOKEN").as_deref(),
        env_non_empty("NANO_INGEST_TOKEN").as_deref(),
        env_non_empty("NANO_INGEST_TOKENS").as_deref(),
        env_non_empty("NANO_PLATFORM_INGEST_TOKEN").as_deref(),
    )
}

/// Pure resolver for the writable `nanostore` enrichment feeds directory.
///
/// Precedence:
/// 1. `NANO_ENRICHMENT_FEEDS_DIR`
/// 2. `NANO_OCSF_ENRICHMENT_FEEDS_DIR`
/// 3. Parent directory of `NANO_OCSF_IPINFO_MMDB`
/// 4. Parent directory of `NANO_OCSF_IOC_JSON`
/// 5. `<data_dir>/enrichment_feeds`
pub fn resolve_enrichment_feeds_dir_from(
    data_dir: Option<&Path>,
    enrichment_feeds_dir: Option<&str>,
    legacy_ocsf_enrichment_feeds_dir: Option<&str>,
    ipinfo_mmdb_path: Option<&str>,
    ioc_json_path: Option<&str>,
) -> Option<PathBuf> {
    for explicit in [enrichment_feeds_dir, legacy_ocsf_enrichment_feeds_dir]
        .into_iter()
        .flatten()
    {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    for file_path in [ipinfo_mmdb_path, ioc_json_path].into_iter().flatten() {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            if let Some(parent) = Path::new(trimmed).parent() {
                if !parent.as_os_str().is_empty() {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }
    data_dir.map(|d| d.join(NANO_ENRICHMENT_FEEDS_SUBDIR))
}

/// Resolve the writable `nanostore` enrichment feeds directory from environment
/// variables and an optional `data_dir` override (e.g. `nano.store().data_dir()`).
///
/// Precedence:
/// 1. `NANO_ENRICHMENT_FEEDS_DIR`
/// 2. `NANO_OCSF_ENRICHMENT_FEEDS_DIR`
/// 3. Parent directory of `NANO_OCSF_IPINFO_MMDB`
/// 4. Parent directory of `NANO_OCSF_IOC_JSON`
/// 5. `NANO_ENRICHMENT_FEEDS_CACHE_DIR` (ephemeral Multi-VM emptyDir cache)
/// 6. `<data_dir>/enrichment_feeds`
pub fn resolve_enrichment_feeds_dir(data_dir_override: Option<&Path>) -> Option<PathBuf> {
    let env_data_dir = env_non_empty("NANO_OCSF_DATA_DIR").map(PathBuf::from);
    let data_dir = data_dir_override.or(env_data_dir.as_deref());
    resolve_enrichment_feeds_dir_from(
        None,
        env_non_empty("NANO_ENRICHMENT_FEEDS_DIR").as_deref(),
        env_non_empty("NANO_OCSF_ENRICHMENT_FEEDS_DIR").as_deref(),
        env_non_empty("NANO_OCSF_IPINFO_MMDB").as_deref(),
        env_non_empty("NANO_OCSF_IOC_JSON").as_deref(),
    )
    .or_else(|| env_non_empty("NANO_ENRICHMENT_FEEDS_CACHE_DIR").map(PathBuf::from))
    .or_else(|| data_dir.map(|d| d.join(NANO_ENRICHMENT_FEEDS_SUBDIR)))
}

/// Resolve the local enrichment feeds cache directory for object-store sync
/// (`NANO_ENRICHMENT_FEEDS_CACHE_DIR` > `resolve_enrichment_feeds_dir`).
pub fn resolve_enrichment_feeds_cache_dir(data_dir_override: Option<&Path>) -> Option<PathBuf> {
    env_non_empty("NANO_ENRICHMENT_FEEDS_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| resolve_enrichment_feeds_dir(data_dir_override))
}

/// Resolve the local `ipinfo.mmdb` path (`NANO_OCSF_IPINFO_MMDB` or `<feeds_dir>/ipinfo.mmdb`).
pub fn resolve_ipinfo_mmdb_path(data_dir_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = env_non_empty("NANO_OCSF_IPINFO_MMDB") {
        return Some(PathBuf::from(explicit));
    }
    resolve_enrichment_feeds_dir(data_dir_override).map(|dir| dir.join("ipinfo.mmdb"))
}

/// Resolve the local `ioc.json` path (`NANO_OCSF_IOC_JSON` or `<feeds_dir>/ioc.json`).
pub fn resolve_ioc_json_path(data_dir_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = env_non_empty("NANO_OCSF_IOC_JSON") {
        return Some(PathBuf::from(explicit));
    }
    resolve_enrichment_feeds_dir(data_dir_override).map(|dir| dir.join("ioc.json"))
}

// =============================================================================
// Atomic File Persistence
// =============================================================================

/// Atomically persist `bytes` to `dir/<filename>` via sibling temp file +
/// `sync_all` + `rename` + directory sync so `nano-spool`'s hot-reloading
/// `EnrichmentFeedReloader` never observes a partial write.
pub fn write_file_atomic(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let target = dir.join(filename);
    let tmp_name = format!(".{filename}.tmp.{}", uuid::Uuid::now_v7().simple());
    let tmp_path = dir.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(target)
}

/// Remove `path` if it exists; returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn remove_file_if_exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

// =============================================================================
// Canonical IOC Feed JSON Schema & Merging
// =============================================================================

/// Lean IOC entry matching `nano_spool::ingest::load_ioc_json_file`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeanIocEntry {
    pub indicator: String,
    pub ioc_type: String,
    pub provider: String,
    pub threat_type: String,
    pub confidence: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Lean envelope written to `ioc.json` for `nano-spool`'s `IngestEnricher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeanIocEnvelope {
    pub revision: String,
    pub provider: String,
    pub entries: Vec<LeanIocEntry>,
}

/// Rich indicator entry persisted in `platform_ioc.json`, `ioc_lists.json`, and
/// `custom_<id>.json`. Superset of [`LeanIocEntry`] so every file is also
/// directly readable by `nano_spool::ingest::load_ioc_json_file`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NanoIocEntry {
    #[serde(alias = "key", alias = "value")]
    pub indicator: String,
    #[serde(default, alias = "key_type")]
    pub ioc_type: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub threat_type: String,
    #[serde(default = "default_confidence")]
    pub confidence: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

fn default_confidence() -> u8 {
    80
}

/// Rich feed document persisted in `platform_ioc.json`, `ioc_lists.json`, or
/// `custom_<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoIocFeedDoc {
    #[serde(default)]
    pub revision: String,
    #[serde(default, alias = "feed_id", alias = "enrichment_name")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_ioc: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrichment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Explicit list of source names represented in this file (including empty
    /// published lists/feeds so `searched` still reports them accurately).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, alias = "indicators", alias = "iocs", alias = "records")]
    pub entries: Vec<NanoIocEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlexibleIocDoc {
    Array(Vec<NanoIocEntry>),
    Envelope(NanoIocFeedDoc),
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds safety cap ({} > {})",
                path.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(32 * 1024 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file {} exceeded safety cap during read", path.display()),
        ));
    }
    Ok(bytes)
}

/// Read-only inspection summary of a persisted `nano/spool` JSON feed file
/// (`ioc.json`, `platform_ioc.json`, `ioc_lists.json`, `custom_<id>.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedFileInspection {
    pub active_entries: usize,
    pub total_entries: usize,
    pub fetched_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub provider: String,
}

/// Return the filesystem mtime of `path` as UTC, if readable.
pub fn inspect_file_mtime(path: &Path) -> Option<DateTime<Utc>> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).ok()?;
    DateTime::<Utc>::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())
}

/// Inspect an on-disk `nano/spool` JSON feed file without mutating it.
///
/// Returns `None` when the file is absent, unreadable, or malformed JSON.
pub fn inspect_json_feed_file(path: &Path, now: DateTime<Utc>) -> Option<FeedFileInspection> {
    let modified_at = inspect_file_mtime(path);
    let doc = read_feed_doc(path)?;
    let total_entries = doc.entries.len();
    let active_entries = if is_expired_iso(doc.expires_at.as_deref(), now) {
        0
    } else {
        doc.entries
            .iter()
            .filter(|e| {
                !e.indicator.trim().is_empty() && !is_expired_iso(e.expires_at.as_deref(), now)
            })
            .count()
    };
    let fetched_at = doc
        .fetched_at
        .as_deref()
        .and_then(|raw| DateTime::parse_from_rfc3339(raw.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc));
    Some(FeedFileInspection {
        active_entries,
        total_entries,
        fetched_at,
        modified_at,
        provider: doc.provider,
    })
}

/// Inspect active entry counts grouped by `entry.provider` (e.g. `"threatfox"`,
/// `"tor_exits"`) in an on-disk `nano/spool` JSON feed file.
///
/// Used by platform-feed format-regression guards so a single source dropping to
/// zero rows cannot be masked by another source remaining populated.
pub fn inspect_json_feed_counts_by_source(path: &Path, now: DateTime<Utc>) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    let Some(doc) = read_feed_doc(path) else {
        return counts;
    };
    if is_expired_iso(doc.expires_at.as_deref(), now) {
        return counts;
    }
    for entry in doc.entries {
        if entry.indicator.trim().is_empty() || is_expired_iso(entry.expires_at.as_deref(), now) {
            continue;
        }
        let source = entry.provider.trim();
        let key = if source.is_empty() {
            doc.provider.trim()
        } else {
            source
        };
        if !key.is_empty() {
            *counts.entry(key.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

fn read_feed_doc(path: &Path) -> Option<NanoIocFeedDoc> {
    let bytes = read_bounded_bytes(path, max_feed_json_bytes()).ok()?;
    let parsed: FlexibleIocDoc = serde_json::from_slice(&bytes).ok()?;
    Some(match parsed {
        FlexibleIocDoc::Array(entries) => NanoIocFeedDoc {
            revision: String::new(),
            provider: String::new(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: None,
            expires_at: None,
            sources: Vec::new(),
            entries,
        },
        FlexibleIocDoc::Envelope(doc) => doc,
    })
}

/// Return the earlier RFC3339 timestamp when both document-level and entry-level
/// `expires_at` values are present, preserving per-indicator expiry in `ioc.json`.
fn effective_expires_at_iso(entry_exp: Option<&str>, doc_exp: Option<&str>) -> Option<String> {
    let parse = |raw: Option<&str>| -> Option<DateTime<Utc>> {
        let s = raw?.trim();
        if s.is_empty() {
            return None;
        }
        DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    };
    match (parse(entry_exp), parse(doc_exp)) {
        (Some(a), Some(b)) => Some(a.min(b).to_rfc3339()),
        (Some(a), None) => Some(a.to_rfc3339()),
        (None, Some(b)) => Some(b.to_rfc3339()),
        (None, None) => None,
    }
}

/// Fail-closed RFC3339 expiry check (`H-1`): absent/empty timestamps mean no expiry
/// (`false`), while any non-empty malformed timestamp fails closed (`true` = expired).
fn is_expired_iso(expires_at: Option<&str>, now: DateTime<Utc>) -> bool {
    let Some(raw) = expires_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc) <= now)
        .unwrap_or(true)
}

/// Infer a basic IOC type when an entry omits `ioc_type`.
pub fn infer_ioc_type(indicator: &str) -> &'static str {
    let trimmed = indicator.trim();
    if trimmed.parse::<IpAddr>().is_ok() {
        "ip"
    } else if trimmed.contains("://") {
        "url"
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "sha256"
    } else if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "sha1"
    } else if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        "md5"
    } else {
        "domain"
    }
}

fn normalize_indicator_for_match(ioc_type: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if ioc_type.eq_ignore_ascii_case("url") || trimmed.contains("://") {
        canonical_url(trimmed)
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Process-wide lock serializing merged `ioc.json` rebuilds so concurrent
/// platform-feed, IOC-list, and custom-enrichment writers never clobber one
/// another via interleaved read-merge-rename.
static REBUILD_IOC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Atomically rebuild the consolidated `ioc.json` consumed by `nano-spool`'s
/// `EnrichmentFeedReloader` by merging:
/// 1. `platform_ioc.json` (or preserved baseline entries from `ioc.json` if
///    `platform_ioc.json` has not been created yet),
/// 2. `ioc_lists.json` (published code-free IOC lists), and
/// 3. every `custom_*.json` file whose `is_ioc != Some(false)`.
///
/// Expired entries are excluded. Returns the total count of active entries written.
pub fn rebuild_merged_ioc_json(feeds_dir: &Path, now: DateTime<Utc>) -> std::io::Result<usize> {
    let _guard = REBUILD_IOC_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut merged: BTreeMap<(String, String, String), LeanIocEntry> = BTreeMap::new();

    let mut ingest_doc = |doc: &NanoIocFeedDoc| {
        if doc.is_ioc == Some(false) {
            return;
        }
        if is_expired_iso(doc.expires_at.as_deref(), now) {
            return;
        }
        let fallback_provider = if !doc.provider.trim().is_empty() {
            doc.provider.trim().to_string()
        } else {
            "custom_ioc".to_string()
        };
        let fallback_type = doc
            .key_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        for entry in &doc.entries {
            if is_expired_iso(entry.expires_at.as_deref(), now) {
                continue;
            }
            let raw_ind = entry.indicator.trim();
            if raw_ind.is_empty() {
                continue;
            }
            let ioc_type = {
                let t = entry.ioc_type.trim();
                if !t.is_empty() {
                    t.to_ascii_lowercase()
                } else if let Some(ft) = fallback_type {
                    ft.to_ascii_lowercase()
                } else {
                    infer_ioc_type(raw_ind).to_string()
                }
            };
            let indicator = normalize_indicator_for_match(&ioc_type, raw_ind);
            let provider = {
                let p = entry.provider.trim();
                if p.is_empty() {
                    fallback_provider.clone()
                } else {
                    p.to_string()
                }
            };
            let threat_type = {
                let tt = entry.threat_type.trim();
                if tt.is_empty() {
                    "malicious".to_string()
                } else {
                    tt.to_string()
                }
            };
            let malware = entry
                .malware
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string);
            let confidence = entry.confidence.min(100);
            let expires_at =
                effective_expires_at_iso(entry.expires_at.as_deref(), doc.expires_at.as_deref());

            let key = (
                indicator.to_ascii_lowercase(),
                ioc_type.clone(),
                provider.clone(),
            );
            let replace = match merged.get(&key) {
                Some(existing) => confidence > existing.confidence,
                None => true,
            };
            if replace {
                merged.insert(
                    key,
                    LeanIocEntry {
                        indicator,
                        ioc_type,
                        provider,
                        threat_type,
                        confidence,
                        malware,
                        expires_at,
                    },
                );
            }
        }
    };

    // 1. Platform IOC feeds (prefer dedicated `platform_ioc.json`).
    let platform_path = feeds_dir.join("platform_ioc.json");
    if let Some(doc) = read_feed_doc(&platform_path) {
        ingest_doc(&doc);
    } else if let Some(existing) = read_feed_doc(&feeds_dir.join("ioc.json")) {
        // Preserve pre-existing platform entries when upgrading an existing
        // feeds_dir that only had `ioc.json` (not previously split), and
        // materialize `platform_ioc.json` so subsequent rebuilds keep them.
        if existing.provider == "platform_feeds" {
            if let Ok(encoded) = serde_json::to_vec(&existing) {
                let _ = write_file_atomic(feeds_dir, "platform_ioc.json", &encoded);
            }
            ingest_doc(&existing);
        }
    }

    // 2. Published code-free IOC lists.
    if let Some(doc) = read_feed_doc(&feeds_dir.join("ioc_lists.json")) {
        ingest_doc(&doc);
    }

    // 3. Custom IOC enrichments (`custom_<id>.json`) and declarative BulkFeed IOCs (`bulk_ioc_<slug>.json`).
    if let Ok(read_dir) = std::fs::read_dir(feeds_dir) {
        let mut extra_paths: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    (n.starts_with("custom_") || n.starts_with("bulk_ioc_"))
                        && n.ends_with(".json")
                })
            })
            .collect();
        extra_paths.sort();
        for path in extra_paths {
            if let Some(doc) = read_feed_doc(&path) {
                ingest_doc(&doc);
            }
        }
    }

    let entries: Vec<LeanIocEntry> = merged.into_values().collect();
    let count = entries.len();
    let envelope = LeanIocEnvelope {
        revision: format!("merged-{}", now.timestamp_millis()),
        provider: "nanostore_ioc".to_string(),
        entries,
    };
    let encoded = serde_json::to_vec(&envelope).map_err(std::io::Error::other)?;
    write_file_atomic(feeds_dir, "ioc.json", &encoded)?;
    Ok(count)
}

/// Search all local IOC feed files inside `feeds_dir` (`ioc.json`,
/// `platform_ioc.json`, `ioc_lists.json`, `custom_*.json`) for any candidate
/// value. Returns `(sorted_live_source_names, matching_hits)`.
pub fn lookup_indicators_in_feeds_dir(
    feeds_dir: &Path,
    candidates: &[String],
    now: DateTime<Utc>,
) -> (Vec<String>, Vec<IocLookupResult>) {
    let mut normalized_candidates: BTreeSet<String> = BTreeSet::new();
    for c in candidates {
        let trimmed = c.trim();
        if trimmed.is_empty() {
            continue;
        }
        normalized_candidates.insert(trimmed.to_string());
        normalized_candidates.insert(trimmed.to_ascii_lowercase());
        if trimmed.contains("://") {
            let canon = canonical_url(trimmed);
            normalized_candidates.insert(canon.to_ascii_lowercase());
            normalized_candidates.insert(canon);
        }
    }

    let mut source_names: BTreeSet<String> = BTreeSet::new();
    let mut hits: Vec<IocLookupResult> = Vec::new();
    let mut seen_hits: BTreeSet<(Option<String>, Option<String>, Option<String>, Option<String>, Option<i32>)> =
        BTreeSet::new();
    let mut files: Vec<PathBuf> = Vec::new();

    // Scan rich source files first so tags/timestamps take precedence over the
    // lean merged `ioc.json` copy when deduplicating.
    for name in ["platform_ioc.json", "ioc_lists.json"] {
        let p = feeds_dir.join(name);
        if p.is_file() {
            files.push(p);
        }
    }
    if let Ok(read_dir) = std::fs::read_dir(feeds_dir) {
        let mut extra_paths: Vec<PathBuf> = read_dir
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    (n.starts_with("custom_") || n.starts_with("bulk_ioc_"))
                        && n.ends_with(".json")
                })
            })
            .collect();
        extra_paths.sort();
        files.extend(extra_paths);
    }
    let merged_ioc = feeds_dir.join("ioc.json");
    if merged_ioc.is_file() {
        files.push(merged_ioc);
    }

    for path in files {
        let Some(doc) = read_feed_doc(&path) else {
            continue;
        };
        if doc.is_ioc == Some(false) {
            continue;
        }
        if is_expired_iso(doc.expires_at.as_deref(), now) {
            continue;
        }
        for s in &doc.sources {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                source_names.insert(trimmed.to_string());
            }
        }
        let fallback_provider = {
            let p = doc.provider.trim();
            if p.is_empty() || p == "platform_feeds" || p == "nanostore_ioc" {
                None
            } else {
                Some(p.to_string())
            }
        };
        let fallback_type = doc
            .key_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        for entry in &doc.entries {
            if is_expired_iso(entry.expires_at.as_deref(), now) {
                continue;
            }
            let raw_ind = entry.indicator.trim();
            if raw_ind.is_empty() {
                continue;
            }
            let provider = {
                let p = entry.provider.trim();
                if !p.is_empty() {
                    p.to_string()
                } else if let Some(ref fp) = fallback_provider {
                    fp.clone()
                } else {
                    "Indicator set".to_string()
                }
            };
            source_names.insert(provider.clone());

            let ioc_type = {
                let t = entry.ioc_type.trim();
                if !t.is_empty() {
                    t.to_ascii_lowercase()
                } else if let Some(ft) = fallback_type {
                    ft.to_ascii_lowercase()
                } else {
                    infer_ioc_type(raw_ind).to_string()
                }
            };
            let entry_norm = normalize_indicator_for_match(&ioc_type, raw_ind);
            let matched = normalized_candidates.contains(raw_ind)
                || normalized_candidates.contains(&raw_ind.to_ascii_lowercase())
                || normalized_candidates.contains(&entry_norm)
                || normalized_candidates.contains(&entry_norm.to_ascii_lowercase());
            if matched {
                let threat_type = {
                    let tt = entry.threat_type.trim();
                    (!tt.is_empty()).then(|| tt.to_string())
                };
                let malware = entry
                    .malware
                    .as_deref()
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string);
                let confidence_level = Some(i32::from(entry.confidence.min(100)));
                let dedup_key = (
                    Some(provider.clone()),
                    Some(ioc_type.clone()),
                    threat_type.clone(),
                    malware.clone(),
                    confidence_level,
                );
                if seen_hits.insert(dedup_key) {
                    hits.push(IocLookupResult {
                        found: true,
                        source_id: Some(provider),
                        ioc_type: Some(ioc_type),
                        threat_type,
                        malware,
                        confidence_level,
                        first_seen_at: entry
                            .first_seen_at
                            .clone()
                            .or_else(|| doc.fetched_at.clone()),
                        last_seen_at: entry
                            .last_seen_at
                            .clone()
                            .or_else(|| doc.fetched_at.clone()),
                        tags: entry.tags.clone(),
                    });
                }
            }
        }
    }

    (source_names.into_iter().collect(), hits)
}

// =============================================================================
// Local GeoIP MMDB Lookup (IPinfo Lite + GeoLite2, zero unsafe)
// =============================================================================

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MmdbCountryField {
    Str(String),
    Obj {
        #[serde(default)]
        iso_code: Option<String>,
        #[serde(default)]
        names: Option<HashMap<String, String>>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MmdbContinentField {
    Str(String),
    Obj {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        names: Option<HashMap<String, String>>,
    },
}

#[derive(Debug, Deserialize)]
struct MmdbIpinfoRaw {
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    country: Option<MmdbCountryField>,
    #[serde(default)]
    continent: Option<MmdbContinentField>,
    #[serde(default)]
    continent_code: Option<String>,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    autonomous_system_number: Option<u32>,
    #[serde(default)]
    as_name: Option<String>,
    #[serde(default)]
    autonomous_system_organization: Option<String>,
    #[serde(default)]
    as_domain: Option<String>,
}

impl MmdbIpinfoRaw {
    fn into_result(self) -> Option<IpEnrichmentResult> {
        let non_empty = |s: Option<String>| {
            s.map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        let (country_name, country_iso_from_obj) = match self.country {
            Some(MmdbCountryField::Str(s)) => (non_empty(Some(s)), None),
            Some(MmdbCountryField::Obj { iso_code, names }) => {
                let en = names.and_then(|mut m| m.remove("en"));
                (non_empty(en), non_empty(iso_code))
            }
            None => (None, None),
        };
        let country_code = non_empty(self.country_code)
            .or(country_iso_from_obj)
            .map(|c| c.to_ascii_uppercase());
        let country = country_name.or_else(|| country_code.clone());

        let (continent_name, continent_code_from_obj) = match self.continent {
            Some(MmdbContinentField::Str(s)) => (non_empty(Some(s)), None),
            Some(MmdbContinentField::Obj { code, names }) => {
                let en = names.and_then(|mut m| m.remove("en"));
                (non_empty(en), non_empty(code))
            }
            None => (None, None),
        };
        let continent_code = non_empty(self.continent_code)
            .or(continent_code_from_obj)
            .map(|c| c.to_ascii_uppercase());
        let continent = continent_name.or_else(|| continent_code.clone());

        let asn = non_empty(self.asn).or_else(|| {
            self.autonomous_system_number
                .filter(|&n| n > 0)
                .map(|n| format!("AS{n}"))
        });
        let as_name = non_empty(self.as_name).or_else(|| non_empty(self.autonomous_system_organization));
        let as_domain = non_empty(self.as_domain);

        if country.is_none() && country_code.is_none() && asn.is_none() && as_name.is_none() {
            return None;
        }
        Some(IpEnrichmentResult {
            source_id: Some("ipinfo_lite".to_string()),
            network: None,
            country,
            country_code,
            continent,
            continent_code,
            asn,
            as_name,
            as_domain,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MmdbFileStamp {
    len: u64,
    mtime_nanos: u128,
    inode: u64,
}

struct CachedMmdbReader {
    stamp: MmdbFileStamp,
    reader: Arc<maxminddb::Reader<Vec<u8>>>,
    /// Monotonic LRU access sequence updated lock-free under the read lock (`M-2`).
    last_used_seq: std::sync::atomic::AtomicU64,
}

const MAX_CACHED_MMDB_PATHS: usize = 8;

static MMDB_READER_CACHE: OnceLock<RwLock<HashMap<PathBuf, CachedMmdbReader>>> = OnceLock::new();
static MMDB_LRU_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
static MMDB_DISK_LOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn mmdb_cache() -> &'static RwLock<HashMap<PathBuf, CachedMmdbReader>> {
    MMDB_READER_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn stamp_from_metadata(meta: &std::fs::Metadata) -> MmdbFileStamp {
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0u64;
    MmdbFileStamp {
        len: meta.len(),
        mtime_nanos,
        inode,
    }
}

fn evict_cached_mmdb(path: &Path) {
    if let Ok(mut guard) = mmdb_cache().write() {
        guard.remove(path);
    }
}

/// Load (or fetch from the process-wide `(path, mtime, len, inode)` cache) an
/// `Arc<maxminddb::Reader<Vec<u8>>>`. Automatically refreshes on atomic rename
/// and evicts immediately if the file is removed (e.g. on hard expiry).
fn load_or_get_cached_mmdb(
    mmdb_path: &Path,
) -> Result<Option<Arc<maxminddb::Reader<Vec<u8>>>>, String> {
    let meta = match std::fs::metadata(mmdb_path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            evict_cached_mmdb(mmdb_path);
            return Ok(None);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            evict_cached_mmdb(mmdb_path);
            return Ok(None);
        }
        Err(e) => return Err(format!("stat MMDB {}: {e}", mmdb_path.display())),
    };
    let expected_stamp = stamp_from_metadata(&meta);

    if let Ok(guard) = mmdb_cache().read() {
        if let Some(entry) = guard.get(mmdb_path) {
            if entry.stamp == expected_stamp {
                let tick = MMDB_LRU_CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                entry
                    .last_used_seq
                    .store(tick, std::sync::atomic::Ordering::Relaxed);
                return Ok(Some(Arc::clone(&entry.reader)));
            }
        }
    }

    // Slow path: read and parse outside any cache lock, stamping from the exact
    // opened file descriptor to avoid TOCTOU mismatch with a concurrent rename.
    let file = std::fs::File::open(mmdb_path)
        .map_err(|e| format!("read MMDB {}: {e}", mmdb_path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("stat opened MMDB {}: {e}", mmdb_path.display()))?;
    let max_mmdb = max_mmdb_file_bytes();
    if opened_meta.len() > max_mmdb {
        return Err(format!(
            "read MMDB {}: file exceeds safety cap ({} > {})",
            mmdb_path.display(),
            opened_meta.len(),
            max_mmdb
        ));
    }
    let actual_stamp = stamp_from_metadata(&opened_meta);
    let mut bytes = Vec::with_capacity(opened_meta.len().min(64 * 1024 * 1024) as usize);
    file.take(max_mmdb.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read MMDB {}: {e}", mmdb_path.display()))?;
    if bytes.len() as u64 > max_mmdb {
        return Err(format!(
            "read MMDB {}: file exceeded safety cap during read",
            mmdb_path.display()
        ));
    }
    let reader = Arc::new(
        maxminddb::Reader::from_source(bytes)
            .map_err(|e| format!("parse MMDB {}: {e}", mmdb_path.display()))?,
    );
    #[cfg(test)]
    MMDB_DISK_LOADS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    if let Ok(mut guard) = mmdb_cache().write() {
        if guard.len() >= MAX_CACHED_MMDB_PATHS && !guard.contains_key(mmdb_path) {
            // M-2: Evict ONLY the single least-recently-used path instead of clearing all cached readers.
            if let Some(lru_path) = guard
                .iter()
                .min_by_key(|(_, entry)| {
                    entry
                        .last_used_seq
                        .load(std::sync::atomic::Ordering::Relaxed)
                })
                .map(|(path, _)| path.clone())
            {
                guard.remove(&lru_path);
            }
        }
        let tick = MMDB_LRU_CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        guard.insert(
            mmdb_path.to_path_buf(),
            CachedMmdbReader {
                stamp: actual_stamp,
                reader: Arc::clone(&reader),
                last_used_seq: std::sync::atomic::AtomicU64::new(tick),
            },
        );
    }

    Ok(Some(reader))
}

/// Lookup one IP address in a local IPinfo Lite or MaxMind GeoLite2 `.mmdb`
/// file using the process-wide `(path, mtime, len, inode)` reader cache (100%
/// safe readfile mode — immune to atomic renames and zero `unsafe`).
pub fn lookup_ip_mmdb(
    mmdb_path: &Path,
    ip: IpAddr,
) -> Result<Option<IpEnrichmentResult>, String> {
    let Some(reader) = load_or_get_cached_mmdb(mmdb_path)? else {
        return Ok(None);
    };
    let decoded = reader
        .lookup(ip)
        .map_err(|e| format!("lookup {ip} in MMDB: {e}"))?
        .decode::<MmdbIpinfoRaw>()
        .map_err(|e| format!("decode MMDB record for {ip}: {e}"))?;
    Ok(decoded.and_then(MmdbIpinfoRaw::into_result))
}

/// Bulk lookup multiple IPs in a local `.mmdb` file via the cached MMDB reader.
pub fn lookup_ips_bulk_mmdb(
    mmdb_path: &Path,
    ips: &[&str],
) -> Result<HashMap<String, IpEnrichmentResult>, String> {
    let mut out = HashMap::new();
    if ips.is_empty() {
        return Ok(out);
    }
    let Some(reader) = load_or_get_cached_mmdb(mmdb_path)? else {
        return Ok(out);
    };
    for raw in ips {
        let Ok(ip) = raw.trim().parse::<IpAddr>() else {
            continue;
        };
        if let Ok(res) = reader.lookup(ip) {
            if let Ok(Some(raw_rec)) = res.decode::<MmdbIpinfoRaw>() {
                if let Some(enriched) = raw_rec.into_result() {
                    out.insert((*raw).to_string(), enriched);
                }
            }
        }
    }
    Ok(out)
}

// =============================================================================
// Shared TLS-Aware HTTP Client & Best-Effort `nanostore` Notifications/Lookups
// =============================================================================

static SHARED_NANOSTORE_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

/// Process-wide TLS-aware `reqwest::Client` built via
/// [`crate::internal_tls_client::nanostore_client_builder`] so every internal
/// enrichment reload / lookup call reuses pooled connections and preserves
/// `internalTls` / mTLS client certificates.
pub fn shared_nanostore_http_client() -> &'static reqwest::Client {
    SHARED_NANOSTORE_HTTP_CLIENT.get_or_init(|| {
        crate::internal_tls_client::nanostore_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default()
    })
}

/// Notify every configured `nanostore` ingest node via
/// `POST {base_url}/internal/enrichment/reload` (with `X-Nano-Internal-Token`
/// when configured). Best-effort: returns the count of nodes that responded 2xx.
///
/// Even if a node does not yet expose `/internal/enrichment/reload` (404) or is
/// offline, atomic file rename into `NANO_OCSF_ENRICHMENT_FEEDS_DIR` still
/// triggers `EnrichmentFeedReloader` via `(mtime, inode, len)` polling.
pub async fn notify_nanostore_enrichment_reload(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
) -> usize {
    let mut reloaded = 0usize;
    for base in base_urls {
        let url = format!("{}/internal/enrichment/reload", base.trim_end_matches('/'));
        let mut req = http.post(&url).timeout(Duration::from_secs(5));
        if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                reloaded += 1;
            }
            Ok(resp) => {
                warn!(
                    url = %url,
                    status = %resp.status(),
                    "nanostore enrichment reload endpoint returned non-2xx (mtime hot-reloader remains active)"
                );
            }
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "nanostore enrichment reload notification failed (mtime hot-reloader remains active)"
                );
            }
        }
    }
    reloaded
}

/// Convenience wrapper reading `nanostore` base URLs and internal control token
/// from the environment using the shared TLS-aware HTTP client.
pub async fn notify_nanostore_enrichment_reload_from_env() -> usize {
    let urls = resolve_nano_ocsf_base_urls();
    if urls.is_empty() {
        return 0;
    }
    let token = resolve_nano_internal_control_token();
    let reloaded =
        notify_nanostore_enrichment_reload(shared_nanostore_http_client(), &urls, token.as_deref())
            .await;
    if reloaded < urls.len() {
        warn!(
            reloaded,
            target_count = urls.len(),
            "nanostore enrichment reload notification only succeeded on {reloaded}/{} ingest nodes",
            urls.len()
        );
    }
    reloaded
}

/// Best-effort `GET {base_url}/internal/enrichment/lookup/{ip}` against a live
/// `nanostore` node. Returns `None` if the endpoint is unavailable or returns
/// `found: false`.
pub async fn lookup_ip_on_nanostore(
    http: &reqwest::Client,
    base_url: &str,
    internal_token: Option<&str>,
    ip: &str,
) -> Option<IpEnrichmentResult> {
    let url = format!(
        "{}/internal/enrichment/lookup/{}",
        base_url.trim_end_matches('/'),
        ip
    );
    let mut req = http.get(&url).timeout(Duration::from_secs(3));
    if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    if body.get("found").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let str_opt = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let asn = str_opt("asn").or_else(|| {
        body.get("asn")
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0)
            .map(|n| format!("AS{n}"))
    });
    let country = str_opt("country");
    let country_code = str_opt("country_code");
    let continent = str_opt("continent");
    let continent_code = str_opt("continent_code");
    let as_name = str_opt("as_name");
    let as_domain = str_opt("as_domain");
    if country.is_none() && country_code.is_none() && asn.is_none() && as_name.is_none() {
        return None;
    }
    Some(IpEnrichmentResult {
        source_id: Some("nanostore".to_string()),
        network: str_opt("network"),
        country,
        country_code,
        continent,
        continent_code,
        asn,
        as_name,
        as_domain,
    })
}

/// Best-effort `POST {base_url}/internal/enrichment/lookup` for an IOC indicator
/// against a live `nanostore` node.
pub async fn lookup_indicator_on_nanostore(
    http: &reqwest::Client,
    base_url: &str,
    internal_token: Option<&str>,
    indicator: &str,
    artifact_type: Option<&str>,
) -> Vec<IocLookupResult> {
    let url = format!("{}/internal/enrichment/lookup", base_url.trim_end_matches('/'));
    let mut req = http
        .post(&url)
        .timeout(Duration::from_secs(3))
        .json(&serde_json::json!({
            "indicator": indicator,
            "artifact_type": artifact_type,
        }));
    if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }
    let Ok(resp) = req.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    let Some(items) = body
        .get("matches")
        .or_else(|| body.get("entries"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let source_id = item
                .get("provider")
                .or_else(|| item.get("source"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)?;
            let ioc_type = item
                .get("ioc_type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let threat_type = item
                .get("threat_type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let malware = item
                .get("malware")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let confidence_level = item
                .get("confidence")
                .and_then(|v| v.as_i64())
                .map(|c| c.clamp(0, 100) as i32);
            let tags = item
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| t.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Some(IocLookupResult {
                found: true,
                source_id: Some(source_id),
                ioc_type,
                threat_type,
                malware,
                confidence_level,
                first_seen_at: item
                    .get("first_seen_at")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                last_seen_at: item
                    .get("last_seen_at")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                tags,
            })
        })
        .collect()
}

// =============================================================================
// GCS/S3 Object-Store Multi-VM Platform Enrichment Feed Distribution (D30-7)
// =============================================================================

/// Root key prefix for object-store distributed enrichment feeds.
/// Exempted from orphan-segment sweepers (`D30-10`).
pub const ENRICHMENT_FEEDS_PREFIX: &str = "enrichment_feeds";

/// Small atomic pointer document overwritten ONLY after all referenced immutable
/// blobs have been uploaded.
pub const ENRICHMENT_FEEDS_POINTER_KEY: &str = "enrichment_feeds/pointer.json";

/// Prefix for immutable platform-feed bundle blobs (`enrichment_feeds/platform/seq_<seq>_<sha12>/...`).
pub const ENRICHMENT_FEEDS_PLATFORM_PREFIX: &str = "enrichment_feeds/platform/";

/// Prefix for immutable merged IOC snapshots (`enrichment_feeds/merged/ioc_<gen>_<sha12>.json`).
pub const ENRICHMENT_FEEDS_MERGED_PREFIX: &str = "enrichment_feeds/merged/";

/// Prefix for immutable overlay blobs (`ioc_lists.json`, `custom_<id>.json`).
pub const ENRICHMENT_FEEDS_OVERLAY_PREFIX: &str = "enrichment_feeds/overlays/";

/// Prefix for immutable declarative BulkFeed blobs (`ip_geo.snap`, `ip_context_<slug>.snap`, `bulk_ioc_<slug>.json`).
pub const ENRICHMENT_FEEDS_BULK_PREFIX: &str = "enrichment_feeds/bulk/";

/// Number of prior generations whose blobs stay protected during GC.
pub const ENRICHMENT_FEEDS_RETAINED_GENERATIONS: usize = 2;

/// Minimum age (1 hour) before unreferenced enrichment blobs are eligible for GC.
pub const ENRICHMENT_FEEDS_GC_GRACE_MS: i64 = 3_600_000;

/// PostgreSQL session advisory lock ID (`NSEFPU`) serializing object-store
/// `enrichment_feeds/pointer.json` updates across `api` and `jobs` pods.
pub const ENRICHMENT_FEEDS_PUBLISH_LOCK_ID: i64 = 0x4e53_4546_5055;

/// Local sync bookkeeping file written inside each pod's ephemeral cache dir so
/// pods skip re-downloading unchanged blobs (e.g. 40 MB `ipinfo.mmdb`) when only
/// `ioc.json` changes.
const LOCAL_SYNC_STATE_FILE: &str = ".enrichment_sync_state.json";

/// Minimal object-store metadata returned by [`FeedObjectStore::list_prefix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedObjectMeta {
    pub key: String,
    pub last_modified_ms: Option<i64>,
}

/// Synchronous object-store abstraction for enrichment feed distribution.
///
/// Implemented by adapters wrapping `nano_spool::storage::object_store::ObjectStore`
/// (supporting GCS, S3, R2, RustFS, Azure, and local filesystem identically) and by
/// [`InMemoryFeedObjectStore`] in unit tests.
pub trait FeedObjectStore: Send + Sync {
    /// Optional pre-flight `HEAD` size check returning `Ok(Some(size_bytes))` when
    /// the key exists or `Ok(None)` when absent/unsupported (`M-4`).
    fn head_size_optional(&self, _key: &str) -> Result<Option<u64>, String> {
        Ok(None)
    }

    /// Fetch an object's bytes, returning `Ok(None)` if the key does not exist.
    fn get_optional(&self, key: &str) -> Result<Option<Vec<u8>>, String>;

    /// Unconditionally upload/replace `key` with `data`.
    fn put(&self, key: &str, data: &[u8]) -> Result<(), String>;

    /// Delete `key` (idempotent when missing).
    fn delete(&self, key: &str) -> Result<(), String>;

    /// List objects under `prefix`.
    fn list_prefix(&self, prefix: &str) -> Result<Vec<FeedObjectMeta>, String>;
}

/// Content-addressed immutable blob reference inside [`EnrichmentFeedPointer`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedBlobRef {
    pub key: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expiry: Option<String>,
}

/// Previously published generation's blob keys retained across the grace window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetainedFeedGeneration {
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

/// Atomic pointer document stored at [`ENRICHMENT_FEEDS_POINTER_KEY`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EnrichmentFeedPointer {
    pub generation: u64,
    pub updated_at: String,
    pub sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipinfo_mmdb: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_ioc_json: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_ioc_json: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_txt: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_manifest_json: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ioc_lists_json: Option<FeedBlobRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_ioc_files: BTreeMap<String, FeedBlobRef>,
    /// Optional declarative BulkFeed `NANOIPC1` override for the `ip_geo` slot (`ip_geo.snap`).
    /// When present, overrides `ipinfo_mmdb`; when removed, ingest reverts cleanly to `ipinfo_mmdb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_geo_snap: Option<FeedBlobRef>,
    /// Declarative BulkFeed `NANOIPC1` additive IP context snapshots (`ip_context_<slug>.snap`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ip_context_snaps: BTreeMap<String, FeedBlobRef>,
    /// Declarative BulkFeed IOC JSON files (`bulk_ioc_<slug>.json`) folded into `merged_ioc_json`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bulk_ioc_files: BTreeMap<String, FeedBlobRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub feed_hard_expiries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_generations: Vec<RetainedFeedGeneration>,
}

impl EnrichmentFeedPointer {
    /// Collect all immutable blob keys referenced directly by this generation.
    pub fn referenced_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for blob in [
            self.ipinfo_mmdb.as_ref(),
            self.merged_ioc_json.as_ref(),
            self.platform_ioc_json.as_ref(),
            self.notice_txt.as_ref(),
            self.bundle_manifest_json.as_ref(),
            self.ioc_lists_json.as_ref(),
            self.ip_geo_snap.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            keys.push(blob.key.clone());
        }
        for blob in self
            .custom_ioc_files
            .values()
            .chain(self.ip_context_snaps.values())
            .chain(self.bulk_ioc_files.values())
        {
            keys.push(blob.key.clone());
        }
        keys
    }
}

/// Parameters controlling [`publish_enrichment_feeds_to_object_store`].
#[derive(Debug, Clone, Default)]
pub struct PublishEnrichmentFeedsInput {
    /// Platform bundle sequence number (ignored when `preserve_existing_platform_artifacts = true`).
    pub sequence: u64,
    /// Per-feed hard expiry timestamps from the verified bundle descriptor.
    pub feed_hard_expiries: BTreeMap<String, DateTime<Utc>>,
    /// When `true` (e.g. IOC list or custom enrichment overlay publish from `api`),
    /// preserves existing platform artifacts (`ipinfo_mmdb`, `platform_ioc_json`,
    /// `notice_txt`, `bundle_manifest_json`) from the current pointer while
    /// updating overlays + `merged_ioc_json`.
    pub preserve_existing_platform_artifacts: bool,
}

/// Result of syncing object-store enrichment feeds into a local cache dir.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrichmentFeedSyncOutcome {
    pub pointer_found: bool,
    pub changed: bool,
    pub generation: u64,
    pub sequence: u64,
    pub ipinfo_present: bool,
    pub ioc_present: bool,
    pub blobs_downloaded: usize,
    pub files_removed: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct LocalSyncState {
    generation: u64,
    sequence: u64,
    #[serde(default)]
    ipinfo_sha256: Option<String>,
    #[serde(default)]
    merged_ioc_sha256: Option<String>,
    #[serde(default)]
    platform_ioc_sha256: Option<String>,
    #[serde(default)]
    notice_sha256: Option<String>,
    #[serde(default)]
    bundle_manifest_sha256: Option<String>,
    #[serde(default)]
    ioc_lists_sha256: Option<String>,
    #[serde(default)]
    custom_ioc_shas: BTreeMap<String, String>,
    #[serde(default)]
    ip_geo_snap_sha256: Option<String>,
    #[serde(default)]
    ip_context_snap_shas: BTreeMap<String, String>,
    #[serde(default)]
    bulk_ioc_shas: BTreeMap<String, String>,
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

const MAX_POINTER_JSON_BYTES: u64 = 1024 * 1024;

fn read_pointer(store: &dyn FeedObjectStore) -> Result<Option<EnrichmentFeedPointer>, String> {
    if let Some(size_bytes) = store.head_size_optional(ENRICHMENT_FEEDS_POINTER_KEY)? {
        if size_bytes > MAX_POINTER_JSON_BYTES {
            return Err(format!(
                "{ENRICHMENT_FEEDS_POINTER_KEY} exceeds safety cap ({size_bytes} > {MAX_POINTER_JSON_BYTES})"
            ));
        }
    }
    let Some(bytes) = store.get_optional(ENRICHMENT_FEEDS_POINTER_KEY)? else {
        return Ok(None);
    };
    if bytes.len() as u64 > MAX_POINTER_JSON_BYTES {
        return Err(format!(
            "{ENRICHMENT_FEEDS_POINTER_KEY} exceeds safety cap ({} > {MAX_POINTER_JSON_BYTES})",
            bytes.len()
        ));
    }
    let ptr: EnrichmentFeedPointer = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse {ENRICHMENT_FEEDS_POINTER_KEY}: {e}"))?;
    Ok(Some(ptr))
}

fn push_retained_generation(
    prev: &EnrichmentFeedPointer,
) -> Vec<RetainedFeedGeneration> {
    let mut retained = Vec::with_capacity(ENRICHMENT_FEEDS_RETAINED_GENERATIONS);
    if prev.generation > 0 {
        let keys = prev.referenced_keys();
        if !keys.is_empty() {
            retained.push(RetainedFeedGeneration {
                generation: prev.generation,
                keys,
            });
        }
    }
    for old in &prev.previous_generations {
        if retained.len() >= ENRICHMENT_FEEDS_RETAINED_GENERATIONS {
            break;
        }
        retained.push(old.clone());
    }
    retained
}

fn download_verified_blob(
    store: &dyn FeedObjectStore,
    blob: &FeedBlobRef,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    // M-4: Pre-flight `HEAD` size check BEFORE allocating/downloading blob bytes.
    if let Some(size_bytes) = store.head_size_optional(&blob.key)? {
        if size_bytes > max_bytes {
            return Err(format!(
                "enrichment feed blob {} head size exceeds safety cap ({} > {})",
                blob.key, size_bytes, max_bytes
            ));
        }
    }
    let bytes = store
        .get_optional(&blob.key)?
        .ok_or_else(|| format!("missing enrichment feed blob {}", blob.key))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "enrichment feed blob {} exceeds safety cap ({} > {})",
            blob.key,
            bytes.len(),
            max_bytes
        ));
    }
    let actual = sha256_hex_bytes(&bytes);
    if !actual.eq_ignore_ascii_case(blob.sha256.trim()) {
        return Err(format!(
            "sha256 mismatch for enrichment feed blob {}: expected {}, got {}",
            blob.key, blob.sha256, actual
        ));
    }
    Ok(bytes)
}

fn is_safe_custom_ioc_filename(fname: &str) -> bool {
    fname.starts_with("custom_")
        && fname.ends_with(".json")
        && !fname.contains('/')
        && !fname.contains('\\')
        && !fname.contains("..")
        && !fname.contains('\0')
}

fn is_safe_bulk_ip_context_filename(fname: &str) -> bool {
    fname.starts_with("ip_context_")
        && fname.ends_with(".snap")
        && !fname.contains('/')
        && !fname.contains('\\')
        && !fname.contains("..")
        && !fname.contains('\0')
}

fn is_safe_bulk_ioc_filename(fname: &str) -> bool {
    fname.starts_with("bulk_ioc_")
        && fname.ends_with(".json")
        && !fname.contains('/')
        && !fname.contains('\\')
        && !fname.contains("..")
        && !fname.contains('\0')
}

fn nanoipc1_hard_expiry_rfc3339(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 32 || &bytes[0..8] != b"NANOIPC1" {
        return None;
    }
    let mut full = [0u8; 8];
    full[..6].copy_from_slice(&bytes[26..32]);
    let ms = u64::from_le_bytes(full) as i64;
    if ms <= 0 {
        return None;
    }
    chrono::DateTime::<Utc>::from_timestamp_millis(ms).map(|dt| dt.to_rfc3339())
}

fn local_file_sha256(path: &Path, max_bytes: u64) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    read_bounded_bytes(path, max_bytes)
        .ok()
        .map(|b| sha256_hex_bytes(&b))
}

/// Publish extracted enrichment feeds from `feeds_dir` to the shared Multi-VM
/// object store:
/// 1. Uploads immutable content-addressed blobs FIRST,
/// 2. Atomically overwrites `enrichment_feeds/pointer.json`,
/// 3. Best-effort GCs unreferenced blobs beyond the 2-generation / 1-hour grace window.
///
/// Callers MUST serialize calls across replicas using a PostgreSQL advisory lock
/// ([`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`] or `INSTALL_LOCK_ID`).
pub fn publish_enrichment_feeds_to_object_store(
    store: &dyn FeedObjectStore,
    feeds_dir: &Path,
    input: &PublishEnrichmentFeedsInput,
    now: DateTime<Utc>,
) -> Result<EnrichmentFeedPointer, String> {
    publish_enrichment_feeds_to_object_store_with_removals(
        store,
        feeds_dir,
        input,
        &BTreeSet::new(),
        now,
    )
}

/// Like [`publish_enrichment_feeds_to_object_store`], additionally accepting an explicit set of
/// overlay filenames (`"ioc_lists.json"` or `"custom_<uuid>.json"`) that are being intentionally
/// removed in this publish. Every other overlay present in the previous object-store pointer is
/// preserved and hydrated into `feeds_dir` (comparing SHA-256 against `prev` and `.enrichment_sync_state.json`)
/// so isolated zero-RWX `api` and `jobs` pods never wipe each other's overlays (WS3 P0-2).
pub fn publish_enrichment_feeds_to_object_store_with_removals(
    store: &dyn FeedObjectStore,
    feeds_dir: &Path,
    input: &PublishEnrichmentFeedsInput,
    explicit_removals: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Result<EnrichmentFeedPointer, String> {
    let prev = match read_pointer(store) {
        Ok(Some(p)) => p,
        Ok(None) => EnrichmentFeedPointer::default(),
        Err(err) => {
            warn!(error = %err, "Ignoring corrupt existing enrichment_feeds/pointer.json on publish");
            EnrichmentFeedPointer::default()
        }
    };
    let next_gen = prev.generation.saturating_add(1);
    let previous_generations = push_retained_generation(&prev);

    let mut local_state: LocalSyncState = std::fs::read(feeds_dir.join(LOCAL_SYNC_STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let max_json_bytes = max_feed_json_bytes();
    let max_mmdb_bytes = max_mmdb_file_bytes();

    // Ensure cross-pod consistency in Zero-RWX mode before rebuilding merged `ioc.json` (WS3 P0-2):
    // 1. Honor explicit overlay / BulkFeed removals first.
    // 2. Compare SHA-256 (not just `!is_file()`) against `prev` + `local_state` so:
    //    - `api` publishing `ioc_lists.json` preserves `platform_ioc.json` + all `prev.custom_ioc_files` + BulkFeeds.
    //    - `jobs` publishing `custom_<id>.json` or BulkFeeds preserves all sibling overlays.
    //    - A pod holding an older cached sibling file refreshes it from `prev` instead of
    //      overwriting newer data in object storage with stale local bytes.
    let mut restored_overlay = false;
    for rem in explicit_removals {
        if rem == "ioc_lists.json"
            || is_safe_custom_ioc_filename(rem)
            || is_safe_bulk_ioc_filename(rem)
            || rem == BULK_IP_GEO_SNAP_FILENAME
            || is_safe_bulk_ip_context_filename(rem)
        {
            if remove_file_if_exists(&feeds_dir.join(rem)).unwrap_or(false)
                && (rem == "ioc_lists.json"
                    || is_safe_custom_ioc_filename(rem)
                    || is_safe_bulk_ioc_filename(rem))
            {
                restored_overlay = true;
            }
            if rem == "ioc_lists.json" {
                local_state.ioc_lists_sha256 = None;
            } else if rem == BULK_IP_GEO_SNAP_FILENAME {
                local_state.ip_geo_snap_sha256 = None;
            } else if is_safe_bulk_ip_context_filename(rem) {
                local_state.ip_context_snap_shas.remove(rem);
            } else if is_safe_bulk_ioc_filename(rem) {
                local_state.bulk_ioc_shas.remove(rem);
            } else {
                local_state.custom_ioc_shas.remove(rem);
            }
        }
    }

    if input.preserve_existing_platform_artifacts {
        let plat_path = feeds_dir.join("platform_ioc.json");
        match prev.platform_ioc_json.as_ref() {
            Some(plat_ref) => {
                let local_sha = local_file_sha256(&plat_path, max_json_bytes);
                if local_sha.as_deref() != Some(plat_ref.sha256.as_str()) {
                    if let Ok(bytes) = download_verified_blob(store, plat_ref, max_json_bytes) {
                        let _ = write_file_atomic(feeds_dir, "platform_ioc.json", &bytes);
                        restored_overlay = true;
                    }
                }
            }
            None => {
                if remove_file_if_exists(&plat_path).unwrap_or(false) {
                    restored_overlay = true;
                }
            }
        }
    }

    // Hydrate/refresh sibling `ioc_lists.json` from `prev` when absent locally OR when the local
    // copy is an unmodified stale copy from an earlier generation.
    if !explicit_removals.contains("ioc_lists.json") {
        let lists_path = feeds_dir.join("ioc_lists.json");
        let local_sha = local_file_sha256(&lists_path, max_json_bytes);
        match prev.ioc_lists_json.as_ref() {
            Some(lists_ref) => {
                let local_is_missing = local_sha.is_none();
                let local_differs = local_sha.as_deref() != Some(lists_ref.sha256.as_str());
                let local_is_stale_hydrated = local_sha.is_some()
                    && local_state.ioc_lists_sha256.as_deref() == local_sha.as_deref();
                if local_is_missing
                    || (local_differs
                        && (local_is_stale_hydrated || !input.preserve_existing_platform_artifacts))
                {
                    if let Ok(bytes) = download_verified_blob(store, lists_ref, max_json_bytes) {
                        let _ = write_file_atomic(feeds_dir, "ioc_lists.json", &bytes);
                        restored_overlay = true;
                    }
                }
            }
            None => {
                if local_sha.is_some()
                    && local_state.ioc_lists_sha256.as_deref() == local_sha.as_deref()
                    && remove_file_if_exists(&lists_path).unwrap_or(false)
                {
                    restored_overlay = true;
                }
            }
        }
    }

    // Hydrate/refresh sibling `custom_*.json` files from `prev` when absent locally OR stale.
    for (fname, cref) in &prev.custom_ioc_files {
        if !is_safe_custom_ioc_filename(fname) || explicit_removals.contains(fname) {
            continue;
        }
        let custom_path = feeds_dir.join(fname);
        let local_sha = local_file_sha256(&custom_path, max_json_bytes);
        let local_is_missing = local_sha.is_none();
        let local_differs = local_sha.as_deref() != Some(cref.sha256.as_str());
        let local_is_stale_hydrated = local_sha.is_some()
            && local_state.custom_ioc_shas.get(fname).map(String::as_str) == local_sha.as_deref();
        if local_is_missing
            || (local_differs
                && (local_is_stale_hydrated || !input.preserve_existing_platform_artifacts))
        {
            if let Ok(bytes) = download_verified_blob(store, cref, max_json_bytes) {
                let _ = write_file_atomic(feeds_dir, fname, &bytes);
                restored_overlay = true;
            }
        }
    }

    // Hydrate/refresh sibling `bulk_ioc_*.json` files from `prev` when absent locally OR stale.
    for (fname, bref) in &prev.bulk_ioc_files {
        if !is_safe_bulk_ioc_filename(fname) || explicit_removals.contains(fname) {
            continue;
        }
        let bulk_path = feeds_dir.join(fname);
        let local_sha = local_file_sha256(&bulk_path, max_json_bytes);
        let local_is_missing = local_sha.is_none();
        let local_differs = local_sha.as_deref() != Some(bref.sha256.as_str());
        let local_is_stale_hydrated = local_sha.is_some()
            && local_state.bulk_ioc_shas.get(fname).map(String::as_str) == local_sha.as_deref();
        if local_is_missing
            || (local_differs
                && (local_is_stale_hydrated || !input.preserve_existing_platform_artifacts))
        {
            if let Ok(bytes) = download_verified_blob(store, bref, max_json_bytes) {
                let _ = write_file_atomic(feeds_dir, fname, &bytes);
                restored_overlay = true;
            }
        }
    }

    // Hydrate/refresh `ip_geo.snap` from `prev` (or remove stale hydrated local copy deleted by
    // another pod) so multi-replica pods never re-publish uninstalled snaps (P2-16).
    if !explicit_removals.contains(BULK_IP_GEO_SNAP_FILENAME) {
        let geo_path = feeds_dir.join(BULK_IP_GEO_SNAP_FILENAME);
        let local_sha = local_file_sha256(&geo_path, max_mmdb_bytes);
        match prev.ip_geo_snap.as_ref() {
            Some(geo_ref) => {
                let local_is_missing = local_sha.is_none();
                let local_differs = local_sha.as_deref() != Some(geo_ref.sha256.as_str());
                let local_is_stale_hydrated = local_sha.is_some()
                    && local_state.ip_geo_snap_sha256.as_deref() == local_sha.as_deref();
                if local_is_missing
                    || (local_differs
                        && (local_is_stale_hydrated || !input.preserve_existing_platform_artifacts))
                {
                    if let Ok(bytes) = download_verified_blob(store, geo_ref, max_mmdb_bytes) {
                        let _ = write_file_atomic(feeds_dir, BULK_IP_GEO_SNAP_FILENAME, &bytes);
                    }
                }
            }
            None => {
                if local_sha.is_some()
                    && local_state.ip_geo_snap_sha256.as_deref() == local_sha.as_deref()
                {
                    let _ = remove_file_if_exists(&geo_path);
                }
            }
        }
    }

    // Hydrate/refresh sibling `ip_context_*.snap` files from `prev` when absent locally OR stale (P2-16).
    for (fname, sref) in &prev.ip_context_snaps {
        if !is_safe_bulk_ip_context_filename(fname) || explicit_removals.contains(fname) {
            continue;
        }
        let ctx_path = feeds_dir.join(fname);
        let local_sha = local_file_sha256(&ctx_path, max_mmdb_bytes);
        let local_is_missing = local_sha.is_none();
        let local_differs = local_sha.as_deref() != Some(sref.sha256.as_str());
        let local_is_stale_hydrated = local_sha.is_some()
            && local_state
                .ip_context_snap_shas
                .get(fname)
                .map(String::as_str)
                == local_sha.as_deref();
        if local_is_missing
            || (local_differs
                && (local_is_stale_hydrated || !input.preserve_existing_platform_artifacts))
        {
            if let Ok(bytes) = download_verified_blob(store, sref, max_mmdb_bytes) {
                let _ = write_file_atomic(feeds_dir, fname, &bytes);
            }
        }
    }

    // Remove local `custom_*.json`, `bulk_ioc_*.json`, and `ip_context_*.snap` files that were
    // previously hydrated from an older generation and have since been deleted by another pod.
    if let Ok(rd) = std::fs::read_dir(feeds_dir) {
        let local_files: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| {
                is_safe_custom_ioc_filename(n)
                    || is_safe_bulk_ioc_filename(n)
                    || is_safe_bulk_ip_context_filename(n)
            })
            .collect();
        for fname in local_files {
            if explicit_removals.contains(&fname) {
                continue;
            }
            if is_safe_custom_ioc_filename(&fname) {
                if prev.custom_ioc_files.contains_key(&fname) {
                    continue;
                }
                if let Some(prev_hydrated_sha) = local_state.custom_ioc_shas.get(&fname) {
                    let custom_path = feeds_dir.join(&fname);
                    let local_sha = local_file_sha256(&custom_path, max_json_bytes);
                    if local_sha.as_deref() == Some(prev_hydrated_sha.as_str())
                        && remove_file_if_exists(&custom_path).unwrap_or(false)
                    {
                        restored_overlay = true;
                    }
                }
            } else if is_safe_bulk_ioc_filename(&fname) {
                if prev.bulk_ioc_files.contains_key(&fname) {
                    continue;
                }
                if let Some(prev_hydrated_sha) = local_state.bulk_ioc_shas.get(&fname) {
                    let bulk_path = feeds_dir.join(&fname);
                    let local_sha = local_file_sha256(&bulk_path, max_json_bytes);
                    if local_sha.as_deref() == Some(prev_hydrated_sha.as_str())
                        && remove_file_if_exists(&bulk_path).unwrap_or(false)
                    {
                        restored_overlay = true;
                    }
                }
            } else if is_safe_bulk_ip_context_filename(&fname) {
                if prev.ip_context_snaps.contains_key(&fname) {
                    continue;
                }
                if let Some(prev_hydrated_sha) = local_state.ip_context_snap_shas.get(&fname) {
                    let ctx_path = feeds_dir.join(&fname);
                    let local_sha = local_file_sha256(&ctx_path, max_mmdb_bytes);
                    if local_sha.as_deref() == Some(prev_hydrated_sha.as_str()) {
                        let _ = remove_file_if_exists(&ctx_path);
                    }
                }
            }
        }
    }

    if restored_overlay {
        match rebuild_merged_ioc_json(feeds_dir, now) {
            Ok(0) => {
                let _ = remove_file_if_exists(&feeds_dir.join("ioc.json"));
            }
            Ok(_) | Err(_) => {}
        }
    }

    let (
        sequence,
        ipinfo_mmdb,
        platform_ioc_json,
        notice_txt,
        bundle_manifest_json,
        feed_hard_expiries,
    ) = if input.preserve_existing_platform_artifacts {
        (
            prev.sequence,
            prev.ipinfo_mmdb.clone(),
            prev.platform_ioc_json.clone(),
            prev.notice_txt.clone(),
            prev.bundle_manifest_json.clone(),
            prev.feed_hard_expiries.clone(),
        )
    } else {
        let mmdb_bytes = if feeds_dir.join("ipinfo.mmdb").is_file() {
            Some(
                read_bounded_bytes(&feeds_dir.join("ipinfo.mmdb"), max_mmdb_bytes)
                    .map_err(|e| format!("read local ipinfo.mmdb for publish: {e}"))?,
            )
        } else {
            None
        };
        let plat_bytes = if feeds_dir.join("platform_ioc.json").is_file() {
            Some(
                read_bounded_bytes(&feeds_dir.join("platform_ioc.json"), max_json_bytes)
                    .map_err(|e| format!("read local platform_ioc.json for publish: {e}"))?,
            )
        } else {
            None
        };
        let notice_bytes = if feeds_dir.join("NOTICE.txt").is_file() {
            Some(
                read_bounded_bytes(&feeds_dir.join("NOTICE.txt"), 4 * 1024 * 1024)
                    .map_err(|e| format!("read local NOTICE.txt for publish: {e}"))?,
            )
        } else {
            None
        };
        let manifest_bytes = if feeds_dir.join("bundle_manifest.json").is_file() {
            Some(
                read_bounded_bytes(&feeds_dir.join("bundle_manifest.json"), 4 * 1024 * 1024)
                    .map_err(|e| format!("read local bundle_manifest.json for publish: {e}"))?,
            )
        } else {
            None
        };

        // Compute deterministic content tag for the immutable platform directory.
        let mut dir_hasher = Sha256::new();
        dir_hasher.update(input.sequence.to_be_bytes());
        for part in [
            mmdb_bytes.as_deref(),
            plat_bytes.as_deref(),
            notice_bytes.as_deref(),
            manifest_bytes.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            dir_hasher.update(sha256_hex_bytes(part).as_bytes());
        }
        let dir_tag_full = hex::encode(dir_hasher.finalize());
        let dir_tag = &dir_tag_full[..12];
        let base_prefix = format!(
            "{ENRICHMENT_FEEDS_PLATFORM_PREFIX}seq_{}_{dir_tag}",
            input.sequence
        );

        let hard_expiry_map: BTreeMap<String, String> = input
            .feed_hard_expiries
            .iter()
            .map(|(k, v)| (k.clone(), v.to_rfc3339()))
            .collect();

        let ipinfo_ref = if let Some(bytes) = mmdb_bytes {
            let sha256 = sha256_hex_bytes(&bytes);
            let key = format!("{base_prefix}/ipinfo.mmdb");
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry: hard_expiry_map.get("ipinfo_lite").cloned(),
            })
        } else {
            None
        };

        let plat_ref = if let Some(bytes) = plat_bytes {
            let sha256 = sha256_hex_bytes(&bytes);
            let key = format!("{base_prefix}/platform_ioc.json");
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry: None,
            })
        } else {
            None
        };

        let notice_ref = if let Some(bytes) = notice_bytes {
            let sha256 = sha256_hex_bytes(&bytes);
            let key = format!("{base_prefix}/NOTICE.txt");
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry: None,
            })
        } else {
            None
        };

        let manifest_ref = if let Some(bytes) = manifest_bytes {
            let sha256 = sha256_hex_bytes(&bytes);
            let key = format!("{base_prefix}/bundle_manifest.json");
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry: None,
            })
        } else {
            None
        };

        (
            input.sequence,
            ipinfo_ref,
            plat_ref,
            notice_ref,
            manifest_ref,
            hard_expiry_map,
        )
    };

    // Upload overlay files if present in `feeds_dir` (preserving previous refs if unchanged or
    // absent locally unless explicitly removed — WS3 P0-2).
    let ioc_lists_json = if explicit_removals.contains("ioc_lists.json") {
        None
    } else if feeds_dir.join("ioc_lists.json").is_file() {
        let bytes = read_bounded_bytes(&feeds_dir.join("ioc_lists.json"), max_json_bytes)
            .map_err(|e| format!("read local ioc_lists.json for publish: {e}"))?;
        let sha256 = sha256_hex_bytes(&bytes);
        if prev
            .ioc_lists_json
            .as_ref()
            .is_some_and(|r| r.sha256 == sha256)
        {
            prev.ioc_lists_json.clone()
        } else {
            let key = format!(
                "{ENRICHMENT_FEEDS_OVERLAY_PREFIX}ioc_lists_{next_gen}_{}.json",
                &sha256[..12]
            );
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry: None,
            })
        }
    } else {
        prev.ioc_lists_json.clone()
    };

    let mut custom_ioc_files = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(feeds_dir) {
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| is_safe_custom_ioc_filename(n) && !explicit_removals.contains(n))
            .collect();
        names.sort();
        for fname in names {
            let bytes = read_bounded_bytes(&feeds_dir.join(&fname), max_json_bytes)
                .map_err(|e| format!("read local {fname} for publish: {e}"))?;
            let sha256 = sha256_hex_bytes(&bytes);
            if let Some(existing) = prev
                .custom_ioc_files
                .get(&fname)
                .filter(|r| r.sha256 == sha256)
            {
                custom_ioc_files.insert(fname, existing.clone());
            } else {
                let stem = fname.trim_end_matches(".json");
                let key = format!(
                    "{ENRICHMENT_FEEDS_OVERLAY_PREFIX}{stem}_{next_gen}_{}.json",
                    &sha256[..12]
                );
                store.put(&key, &bytes)?;
                custom_ioc_files.insert(
                    fname,
                    FeedBlobRef {
                        key,
                        sha256,
                        hard_expiry: None,
                    },
                );
            }
        }
    }
    // Safety net: preserve any sibling `prev.custom_ioc_files` entry not explicitly removed even
    // if local hydration could not write it (WS3 P0-2).
    for (fname, cref) in &prev.custom_ioc_files {
        if is_safe_custom_ioc_filename(fname)
            && !explicit_removals.contains(fname)
            && !custom_ioc_files.contains_key(fname)
        {
            custom_ioc_files.insert(fname.clone(), cref.clone());
        }
    }

    // Upload declarative BulkFeed `ip_geo.snap` override if present locally (or preserve previous unless removed).
    let ip_geo_snap = if explicit_removals.contains(BULK_IP_GEO_SNAP_FILENAME) {
        None
    } else if feeds_dir.join(BULK_IP_GEO_SNAP_FILENAME).is_file() {
        let bytes = read_bounded_bytes(&feeds_dir.join(BULK_IP_GEO_SNAP_FILENAME), max_mmdb_bytes)
            .map_err(|e| format!("read local {BULK_IP_GEO_SNAP_FILENAME} for publish: {e}"))?;
        let sha256 = sha256_hex_bytes(&bytes);
        if prev
            .ip_geo_snap
            .as_ref()
            .is_some_and(|r| r.sha256 == sha256)
        {
            prev.ip_geo_snap.clone()
        } else {
            let key = format!(
                "{ENRICHMENT_FEEDS_BULK_PREFIX}ip_geo_{next_gen}_{}.snap",
                &sha256[..12]
            );
            let hard_expiry = nanoipc1_hard_expiry_rfc3339(&bytes);
            store.put(&key, &bytes)?;
            Some(FeedBlobRef {
                key,
                sha256,
                hard_expiry,
            })
        }
    } else {
        prev.ip_geo_snap.clone()
    };

    // Upload declarative BulkFeed `ip_context_<slug>.snap` files.
    let mut ip_context_snaps = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(feeds_dir) {
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| is_safe_bulk_ip_context_filename(n) && !explicit_removals.contains(n))
            .collect();
        names.sort();
        for fname in names {
            let bytes = read_bounded_bytes(&feeds_dir.join(&fname), max_mmdb_bytes)
                .map_err(|e| format!("read local {fname} for publish: {e}"))?;
            let sha256 = sha256_hex_bytes(&bytes);
            if let Some(existing) = prev
                .ip_context_snaps
                .get(&fname)
                .filter(|r| r.sha256 == sha256)
            {
                ip_context_snaps.insert(fname, existing.clone());
            } else {
                let stem = fname.trim_end_matches(".snap");
                let key = format!(
                    "{ENRICHMENT_FEEDS_BULK_PREFIX}{stem}_{next_gen}_{}.snap",
                    &sha256[..12]
                );
                let hard_expiry = nanoipc1_hard_expiry_rfc3339(&bytes);
                store.put(&key, &bytes)?;
                ip_context_snaps.insert(
                    fname,
                    FeedBlobRef {
                        key,
                        sha256,
                        hard_expiry,
                    },
                );
            }
        }
    }
    for (fname, cref) in &prev.ip_context_snaps {
        if is_safe_bulk_ip_context_filename(fname)
            && !explicit_removals.contains(fname)
            && !ip_context_snaps.contains_key(fname)
        {
            ip_context_snaps.insert(fname.clone(), cref.clone());
        }
    }

    // Upload declarative BulkFeed `bulk_ioc_<slug>.json` files.
    let mut bulk_ioc_files = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(feeds_dir) {
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| is_safe_bulk_ioc_filename(n) && !explicit_removals.contains(n))
            .collect();
        names.sort();
        for fname in names {
            let bytes = read_bounded_bytes(&feeds_dir.join(&fname), max_json_bytes)
                .map_err(|e| format!("read local {fname} for publish: {e}"))?;
            let sha256 = sha256_hex_bytes(&bytes);
            if let Some(existing) = prev
                .bulk_ioc_files
                .get(&fname)
                .filter(|r| r.sha256 == sha256)
            {
                bulk_ioc_files.insert(fname, existing.clone());
            } else {
                let stem = fname.trim_end_matches(".json");
                let key = format!(
                    "{ENRICHMENT_FEEDS_BULK_PREFIX}{stem}_{next_gen}_{}.json",
                    &sha256[..12]
                );
                store.put(&key, &bytes)?;
                bulk_ioc_files.insert(
                    fname,
                    FeedBlobRef {
                        key,
                        sha256,
                        hard_expiry: None,
                    },
                );
            }
        }
    }
    for (fname, bref) in &prev.bulk_ioc_files {
        if is_safe_bulk_ioc_filename(fname)
            && !explicit_removals.contains(fname)
            && !bulk_ioc_files.contains_key(fname)
        {
            bulk_ioc_files.insert(fname.clone(), bref.clone());
        }
    }

    // Upload immutable merged `ioc.json` if present & non-empty.
    let merged_ioc_json = if feeds_dir.join("ioc.json").is_file() {
        let bytes = read_bounded_bytes(&feeds_dir.join("ioc.json"), max_json_bytes)
            .map_err(|e| format!("read local ioc.json for publish: {e}"))?;
        let has_entries = serde_json::from_slice::<LeanIocEnvelope>(&bytes)
            .map(|env| !env.entries.is_empty())
            .unwrap_or(true);
        if has_entries {
            let sha256 = sha256_hex_bytes(&bytes);
            if prev
                .merged_ioc_json
                .as_ref()
                .is_some_and(|r| r.sha256 == sha256)
            {
                prev.merged_ioc_json.clone()
            } else {
                let key = format!(
                    "{ENRICHMENT_FEEDS_MERGED_PREFIX}ioc_{next_gen}_{}.json",
                    &sha256[..12]
                );
                store.put(&key, &bytes)?;
                Some(FeedBlobRef {
                    key,
                    sha256,
                    hard_expiry: None,
                })
            }
        } else {
            None
        }
    } else {
        None
    };

    let pointer = EnrichmentFeedPointer {
        generation: next_gen,
        updated_at: now.to_rfc3339(),
        sequence,
        ipinfo_mmdb,
        merged_ioc_json,
        platform_ioc_json,
        notice_txt,
        bundle_manifest_json,
        ioc_lists_json,
        custom_ioc_files,
        ip_geo_snap,
        ip_context_snaps,
        bulk_ioc_files,
        feed_hard_expiries,
        previous_generations,
    };

    // Immutable blobs are already durable; NOW atomically overwrite pointer.json.
    let pointer_bytes = serde_json::to_vec_pretty(&pointer)
        .map_err(|e| format!("serialize enrichment_feeds/pointer.json: {e}"))?;
    store.put(ENRICHMENT_FEEDS_POINTER_KEY, &pointer_bytes)?;

    // Record published/hydrated SHAs in `.enrichment_sync_state.json` so subsequent publishes from
    // this pod can tell unmodified hydrated sibling overlays apart from fresh local edits (WS3 P0-2).
    let next_local_state = LocalSyncState {
        generation: pointer.generation,
        sequence: pointer.sequence,
        ipinfo_sha256: pointer.ipinfo_mmdb.as_ref().map(|b| b.sha256.clone()),
        merged_ioc_sha256: pointer.merged_ioc_json.as_ref().map(|b| b.sha256.clone()),
        platform_ioc_sha256: pointer.platform_ioc_json.as_ref().map(|b| b.sha256.clone()),
        notice_sha256: pointer.notice_txt.as_ref().map(|b| b.sha256.clone()),
        bundle_manifest_sha256: pointer
            .bundle_manifest_json
            .as_ref()
            .map(|b| b.sha256.clone()),
        ioc_lists_sha256: pointer.ioc_lists_json.as_ref().map(|b| b.sha256.clone()),
        custom_ioc_shas: pointer
            .custom_ioc_files
            .iter()
            .map(|(k, v)| (k.clone(), v.sha256.clone()))
            .collect(),
        ip_geo_snap_sha256: pointer.ip_geo_snap.as_ref().map(|b| b.sha256.clone()),
        ip_context_snap_shas: pointer
            .ip_context_snaps
            .iter()
            .map(|(k, v)| (k.clone(), v.sha256.clone()))
            .collect(),
        bulk_ioc_shas: pointer
            .bulk_ioc_files
            .iter()
            .map(|(k, v)| (k.clone(), v.sha256.clone()))
            .collect(),
    };
    if let Ok(state_bytes) = serde_json::to_vec(&next_local_state) {
        let _ = write_file_atomic(feeds_dir, LOCAL_SYNC_STATE_FILE, &state_bytes);
    }

    // Best-effort GC of old unreferenced blobs past the 1h grace window.
    let _ = gc_old_enrichment_blobs(store, &pointer, now, ENRICHMENT_FEEDS_GC_GRACE_MS);

    Ok(pointer)
}

static REGISTERED_FEED_OBJECT_STORE: OnceLock<Arc<dyn FeedObjectStore>> = OnceLock::new();

/// Register the process-wide shared Multi-VM [`FeedObjectStore`] (e.g.
/// `NanoFeedObjectStoreAdapter` built in `nanosiem-api` / `nanosiem-jobs`) so
/// enrichment publishers in `nanosiem-core` and `nanosiem-enterprise` can upload
/// overlay blobs + `enrichment_feeds/pointer.json` under
/// [`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`].
pub fn register_feed_object_store(store: Arc<dyn FeedObjectStore>) {
    let _ = REGISTERED_FEED_OBJECT_STORE.set(store);
}

/// Return the registered process-wide [`FeedObjectStore`], if Multi-VM object
/// storage is configured.
pub fn registered_feed_object_store() -> Option<Arc<dyn FeedObjectStore>> {
    REGISTERED_FEED_OBJECT_STORE.get().cloned()
}

/// Serialize publication of enrichment feeds to `enrichment_feeds/pointer.json`
/// under a PostgreSQL session advisory lock ([`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`])
/// so concurrent `api` overlay updates and `jobs` platform bundle installs never
/// clobber one another.
pub async fn publish_enrichment_feeds_locked(
    pool: &sqlx::PgPool,
    store: &Arc<dyn FeedObjectStore>,
    feeds_dir: &Path,
    input: PublishEnrichmentFeedsInput,
    now: DateTime<Utc>,
) -> Result<EnrichmentFeedPointer, String> {
    publish_enrichment_feeds_locked_with_removals(
        pool,
        store,
        feeds_dir,
        input,
        BTreeSet::new(),
        now,
    )
    .await
}

/// Like [`publish_enrichment_feeds_locked`], accepting explicit overlay filenames to remove
/// atomically under [`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`] (WS3 P0-2).
pub async fn publish_enrichment_feeds_locked_with_removals(
    pool: &sqlx::PgPool,
    store: &Arc<dyn FeedObjectStore>,
    feeds_dir: &Path,
    input: PublishEnrichmentFeedsInput,
    explicit_removals: BTreeSet<String>,
    now: DateTime<Utc>,
) -> Result<EnrichmentFeedPointer, String> {
    use crate::platform_enrichment::consumer::{ConsumerError, InstallLease};

    let lease = {
        let mut last_err = None;
        let mut acquired = None;
        for attempt in 0..5 {
            match InstallLease::acquire_lock(pool, ENRICHMENT_FEEDS_PUBLISH_LOCK_ID).await {
                Ok(lease) => {
                    acquired = Some(lease);
                    break;
                }
                Err(ConsumerError::Busy) if attempt < 4 => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(err) => {
                    last_err = Some(err);
                    break;
                }
            }
        }
        match acquired {
            Some(lease) => lease,
            None => {
                let err = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "lock busy".to_string());
                return Err(format!("acquire enrichment publish lock: {err}"));
            }
        }
    };

    let store_owned = Arc::clone(store);
    let feeds_dir_owned = feeds_dir.to_path_buf();
    let res = tokio::task::spawn_blocking(move || {
        publish_enrichment_feeds_to_object_store_with_removals(
            store_owned.as_ref(),
            &feeds_dir_owned,
            &input,
            &explicit_removals,
            now,
        )
    })
    .await
    .map_err(|e| format!("enrichment object-store publish worker failed: {e}"))?;
    lease.release().await;
    res
}

/// Publish custom enrichment overlay files (`custom_*.json`, `ioc_lists.json`,
/// merged `ioc.json`) to an explicit or process-registered [`FeedObjectStore`]
/// under [`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`], preserving existing platform
/// bundle artifacts (`ipinfo.mmdb`, `platform_ioc.json`, etc.).
///
/// Returns `Ok(None)` on NVMe-only single-VM installs where no object store is
/// configured.
pub async fn publish_custom_enrichment_feeds_with_store(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    feeds_dir: &Path,
    now: DateTime<Utc>,
) -> Result<Option<EnrichmentFeedPointer>, String> {
    let owned_store;
    let store_ref = match store {
        Some(s) => s,
        None => match registered_feed_object_store() {
            Some(s) => {
                owned_store = s;
                &owned_store
            }
            None => return Ok(None),
        },
    };
    publish_enrichment_feeds_locked(
        pool,
        store_ref,
        feeds_dir,
        PublishEnrichmentFeedsInput {
            sequence: 0,
            feed_hard_expiries: BTreeMap::new(),
            preserve_existing_platform_artifacts: true,
        },
        now,
    )
    .await
    .map(Some)
}

/// Convenience wrapper publishing custom enrichment overlay files to the
/// process-registered Multi-VM [`FeedObjectStore`] when configured (`Ok(None)`
/// when object storage is not configured).
pub async fn publish_custom_enrichment_feeds_if_configured(
    pool: &sqlx::PgPool,
    feeds_dir: &Path,
) -> Result<Option<EnrichmentFeedPointer>, String> {
    publish_custom_enrichment_feeds_with_store(pool, None, feeds_dir, Utc::now()).await
}

/// Canonical filename for a custom enrichment's persisted JSON feed in
/// `NANO_OCSF_ENRICHMENT_FEEDS_DIR`.
pub fn custom_enrichment_feed_filename(enrichment_id: uuid::Uuid) -> String {
    format!("custom_{enrichment_id}.json")
}

/// Remove `<feeds_dir>/custom_<id>.json` and rebuild merged `<feeds_dir>/ioc.json`.
pub fn remove_custom_enrichment_feed_from_dir(
    feeds_dir: &Path,
    enrichment_id: uuid::Uuid,
    now: DateTime<Utc>,
) -> Result<bool, String> {
    let target = feeds_dir.join(custom_enrichment_feed_filename(enrichment_id));
    let removed = remove_file_if_exists(&target)
        .map_err(|e| format!("failed removing {}: {e}", target.display()))?;
    if removed {
        rebuild_merged_ioc_json(feeds_dir, now).map_err(|e| {
            format!("failed rebuilding merged ioc.json after custom enrichment removal: {e}")
        })?;
    }
    Ok(removed)
}

/// Clean up a deleted, disabled, or uninstalled custom enrichment's persisted
/// feed in `nano/spool` mode:
/// 1. Sync existing overlays from shared object storage (when configured) so
///    sibling `custom_*.json` and `ioc_lists.json` files from other replicas
///    are preserved.
/// 2. Remove `<feeds_dir>/custom_<id>.json` and rebuild merged `ioc.json`.
/// 3. Publish updated overlays to shared object storage (when configured).
/// 4. Notify `nano-spool` to reload enrichment feeds.
///
/// Returns `true` if a feed file was removed (locally or from object storage).
pub async fn cleanup_custom_enrichment_feed_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    enrichment_id: uuid::Uuid,
) -> bool {
    if data_dir_override.is_none() && !is_nano_ocsf_mode() {
        return false;
    }

    let owned_store;
    let effective_store = match store {
        Some(s) => Some(s),
        None => {
            owned_store = registered_feed_object_store();
            owned_store.as_ref()
        }
    };

    let Some(feeds_dir) = resolve_enrichment_feeds_dir(data_dir_override) else {
        return false;
    };

    let now = Utc::now();
    let custom_fname = custom_enrichment_feed_filename(enrichment_id);
    if let Some(store_ref) = effective_store {
        // Multi-VM / object-store path (WS3 P0-2): perform the removal atomically inside the
        // advisory-locked publish with `explicit_removals` so sibling overlays from other pods
        // are preserved AND the deleted custom feed is never resurrected!
        let mut removals = BTreeSet::new();
        removals.insert(custom_fname.clone());
        match publish_enrichment_feeds_locked_with_removals(
            pool,
            store_ref,
            &feeds_dir,
            PublishEnrichmentFeedsInput {
                sequence: 0,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            removals,
            now,
        )
        .await
        {
            Ok(_) => {
                notify_nanostore_enrichment_reload_from_env().await;
                return true;
            }
            Err(err) => {
                warn!(
                    enrichment_id = %enrichment_id,
                    error = %err,
                    "Failed publishing cleaned custom enrichment feeds to object store"
                );
                return false;
            }
        }
    }

    let dir_for_task = feeds_dir.clone();
    let remove_res = tokio::task::spawn_blocking(move || {
        remove_custom_enrichment_feed_from_dir(&dir_for_task, enrichment_id, now)
    })
    .await;

    match remove_res {
        Ok(Ok(true)) => {
            notify_nanostore_enrichment_reload_from_env().await;
            true
        }
        Ok(Ok(false)) => false,
        Ok(Err(err)) => {
            warn!(
                enrichment_id = %enrichment_id,
                error = %err,
                "Failed cleaning up nanostore custom enrichment feed file"
            );
            false
        }
        Err(err) => {
            warn!(
                enrichment_id = %enrichment_id,
                error = %err,
                "Nanostore custom enrichment cleanup task failed"
            );
            false
        }
    }
}

/// Persist a compiled declarative BulkFeed `NANOIPC1` `.snap` artifact in `nanostore` mode:
/// - Writes `ip_context_<slug>.snap` when `write_ip_context` is true.
/// - Writes `ip_geo.snap` when `write_ip_geo` is true (either `slot == ip_geo` or `replaces_slot == ip_geo`).
/// - Publishes updated pointer/blobs to shared object storage (when configured).
/// - Notifies `nano-spool` nodes to hot-reload.
pub async fn publish_bulk_ip_snap_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    slug: &str,
    write_ip_geo: bool,
    write_ip_context: bool,
    zstd_bytes: Vec<u8>,
) -> Result<bool, String> {
    if data_dir_override.is_none() && !is_nano_ocsf_mode() {
        return Ok(false);
    }
    let Some(feeds_dir) = resolve_enrichment_feeds_dir(data_dir_override) else {
        return Ok(false);
    };

    let slug_owned = slug.to_string();
    let dir_clone = feeds_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        if write_ip_geo {
            write_file_atomic(&dir_clone, BULK_IP_GEO_SNAP_FILENAME, &zstd_bytes)
                .map_err(|e| format!("write {BULK_IP_GEO_SNAP_FILENAME}: {e}"))?;
        }
        if write_ip_context {
            let fname = bulk_ip_context_snap_filename(&slug_owned);
            write_file_atomic(&dir_clone, &fname, &zstd_bytes)
                .map_err(|e| format!("write {fname}: {e}"))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("bulk ip snap write task failed: {e}"))??;

    let _ = publish_custom_enrichment_feeds_with_store(pool, store, &feeds_dir, Utc::now()).await?;
    notify_nanostore_enrichment_reload_from_env().await;
    Ok(true)
}

/// Persist a compiled declarative BulkFeed IOC document (`bulk_ioc_<slug>.json`), rebuild
/// merged `ioc.json`, publish to shared object storage (when configured), and notify `nano-spool`.
pub async fn publish_bulk_ioc_feed_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    slug: &str,
    doc: &NanoIocFeedDoc,
) -> Result<bool, String> {
    if data_dir_override.is_none() && !is_nano_ocsf_mode() {
        return Ok(false);
    }
    let Some(feeds_dir) = resolve_enrichment_feeds_dir(data_dir_override) else {
        return Ok(false);
    };

    let encoded = serde_json::to_vec(doc)
        .map_err(|e| format!("serialize bulk IOC feed '{slug}': {e}"))?;
    let fname = bulk_ioc_feed_filename(slug);
    let now = Utc::now();
    let dir_clone = feeds_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        write_file_atomic(&dir_clone, &fname, &encoded)
            .map_err(|e| format!("write {fname}: {e}"))?;
        rebuild_merged_ioc_json(&dir_clone, now)
            .map_err(|e| format!("rebuild merged ioc.json after bulk IOC write: {e}"))?;
        Ok(())
    })
    .await
    .map_err(|e| format!("bulk IOC write task failed: {e}"))??;

    let _ = publish_custom_enrichment_feeds_with_store(pool, store, &feeds_dir, now).await?;
    notify_nanostore_enrichment_reload_from_env().await;
    Ok(true)
}

/// Remove a declarative BulkFeed's artifacts from `nanostore` (reverting `ip_geo` slot back to
/// `ipinfo.mmdb` cleanly when `clears_ip_geo_snap` is true), rebuild merged `ioc.json`,
/// publish removals to shared object storage (when configured), and notify `nano-spool`.
pub async fn remove_bulk_feed_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    slug: &str,
    clears_ip_geo_snap: bool,
) -> Result<bool, String> {
    remove_bulk_feed_artifacts_nanostore(
        pool,
        store,
        data_dir_override,
        slug,
        true,
        true,
        clears_ip_geo_snap,
    )
    .await
}

/// Remove ONLY the declarative `ip_geo.snap` override from `nanostore` (reverting the `ip_geo`
/// slot back to `ipinfo.mmdb`), keeping the feed's own `ip_context_<slug>.snap` and
/// `bulk_ioc_<slug>.json` artifacts intact (P2-17).
pub async fn remove_bulk_ip_geo_override_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    slug: &str,
) -> Result<bool, String> {
    remove_bulk_feed_artifacts_nanostore(pool, store, data_dir_override, slug, false, false, true)
        .await
}

async fn remove_bulk_feed_artifacts_nanostore(
    pool: &sqlx::PgPool,
    store: Option<&Arc<dyn FeedObjectStore>>,
    data_dir_override: Option<&Path>,
    slug: &str,
    remove_context: bool,
    remove_ioc: bool,
    remove_ip_geo: bool,
) -> Result<bool, String> {
    if data_dir_override.is_none() && !is_nano_ocsf_mode() {
        return Ok(false);
    }
    let Some(feeds_dir) = resolve_enrichment_feeds_dir(data_dir_override) else {
        return Ok(false);
    };

    let owned_store;
    let effective_store = match store {
        Some(s) => Some(s),
        None => {
            owned_store = registered_feed_object_store();
            owned_store.as_ref()
        }
    };

    let now = Utc::now();
    let ctx_fname = bulk_ip_context_snap_filename(slug);
    let ioc_fname = bulk_ioc_feed_filename(slug);

    if let Some(store_ref) = effective_store {
        let mut removals = BTreeSet::new();
        if remove_context {
            removals.insert(ctx_fname);
        }
        if remove_ioc {
            removals.insert(ioc_fname);
        }
        if remove_ip_geo {
            removals.insert(BULK_IP_GEO_SNAP_FILENAME.to_string());
        }
        if removals.is_empty() {
            return Ok(false);
        }
        publish_enrichment_feeds_locked_with_removals(
            pool,
            store_ref,
            &feeds_dir,
            PublishEnrichmentFeedsInput {
                sequence: 0,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            removals,
            now,
        )
        .await?;
        notify_nanostore_enrichment_reload_from_env().await;
        return Ok(true);
    }

    let dir_clone = feeds_dir.clone();
    let removed = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let mut any = false;
        if remove_context
            && remove_file_if_exists(&dir_clone.join(&ctx_fname))
                .map_err(|e| format!("remove {ctx_fname}: {e}"))?
        {
            any = true;
        }
        if remove_ip_geo
            && remove_file_if_exists(&dir_clone.join(BULK_IP_GEO_SNAP_FILENAME))
                .map_err(|e| format!("remove {BULK_IP_GEO_SNAP_FILENAME}: {e}"))?
        {
            any = true;
        }
        if remove_ioc
            && remove_file_if_exists(&dir_clone.join(&ioc_fname))
                .map_err(|e| format!("remove {ioc_fname}: {e}"))?
        {
            any = true;
            let count = rebuild_merged_ioc_json(&dir_clone, now)
                .map_err(|e| format!("rebuild merged ioc.json after bulk IOC removal: {e}"))?;
            if count == 0 {
                let _ = remove_file_if_exists(&dir_clone.join("ioc.json"));
            }
        }
        Ok(any)
    })
    .await
    .map_err(|e| format!("bulk feed cleanup task failed: {e}"))??;

    if removed {
        notify_nanostore_enrichment_reload_from_env().await;
    }
    Ok(removed)
}

/// Withdraw one or more expired platform feeds from BOTH local `feeds_dir` AND
/// the shared object store's `enrichment_feeds/pointer.json`.
///
/// Returns `Ok(Some(updated_pointer))` if `pointer.json` was updated, or
/// `Ok(None)` if no object-store pointer change was required.
pub fn withdraw_expired_feeds_from_object_store(
    store: &dyn FeedObjectStore,
    feeds_dir: &Path,
    expired_feed_ids: &[String],
    now: DateTime<Utc>,
) -> Result<Option<EnrichmentFeedPointer>, String> {
    let expired_set: BTreeSet<String> = expired_feed_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let prev = read_pointer(store)?;
    let mut changed = false;

    // 1. Check ipinfo_lite hard expiry locally AND in pointer.json.
    let ipinfo_expired = expired_set.contains("ipinfo_lite")
        || prev.as_ref().is_some_and(|p| {
            p.ipinfo_mmdb
                .as_ref()
                .is_some_and(|b| is_expired_iso(b.hard_expiry.as_deref(), now))
                || p.feed_hard_expiries
                    .get("ipinfo_lite")
                    .is_some_and(|ts| is_expired_iso(Some(ts.as_str()), now))
        });
    if ipinfo_expired {
        if remove_file_if_exists(&feeds_dir.join("ipinfo.mmdb"))
            .map_err(|e| format!("remove expired local ipinfo.mmdb: {e}"))?
        {
            changed = true;
        }
    }

    // 2. Determine all expired non-ipinfo platform IOC feeds.
    let mut expired_ioc_feeds: BTreeSet<String> = expired_set
        .iter()
        .filter(|id| id.as_str() != "ipinfo_lite")
        .cloned()
        .collect();
    if let Some(ref p) = prev {
        for (feed_id, ts) in &p.feed_hard_expiries {
            if feed_id != "ipinfo_lite" && is_expired_iso(Some(ts.as_str()), now) {
                expired_ioc_feeds.insert(feed_id.to_ascii_lowercase());
            }
        }
    }

    let Some(prev_ptr) = prev else {
        // No object-store pointer exists yet; still strip expired IOC feeds locally.
        if !expired_ioc_feeds.is_empty() {
            let _ = strip_expired_local_platform_iocs(feeds_dir, &expired_ioc_feeds, now)?;
        }
        return Ok(None);
    };

    let mut next_ipinfo = prev_ptr.ipinfo_mmdb.clone();
    if ipinfo_expired && next_ipinfo.is_some() {
        next_ipinfo = None;
        changed = true;
    }

    let mut next_platform_ioc = prev_ptr.platform_ioc_json.clone();
    let mut next_merged_ioc = prev_ptr.merged_ioc_json.clone();
    let next_gen = prev_ptr.generation.saturating_add(1);

    let max_json_bytes = max_feed_json_bytes();

    if !expired_ioc_feeds.is_empty() && (prev_ptr.platform_ioc_json.is_some() || feeds_dir.join("platform_ioc.json").is_file()) {
        // Hydrate local platform_ioc.json and overlays if missing OR stale vs prev SHA-256
        // so we always preserve latest active feeds (WS3 P0-2).
        if let Some(ref plat_ref) = prev_ptr.platform_ioc_json {
            let local_sha = local_file_sha256(&feeds_dir.join("platform_ioc.json"), max_json_bytes);
            if local_sha.as_deref() != Some(plat_ref.sha256.as_str()) {
                if let Ok(bytes) = download_verified_blob(store, plat_ref, max_json_bytes) {
                    let _ = write_file_atomic(feeds_dir, "platform_ioc.json", &bytes);
                }
            }
        }
        if let Some(ref lists_ref) = prev_ptr.ioc_lists_json {
            let local_sha = local_file_sha256(&feeds_dir.join("ioc_lists.json"), max_json_bytes);
            if local_sha.as_deref() != Some(lists_ref.sha256.as_str()) {
                if let Ok(bytes) = download_verified_blob(store, lists_ref, max_json_bytes) {
                    let _ = write_file_atomic(feeds_dir, "ioc_lists.json", &bytes);
                }
            }
        }
        for (fname, cref) in &prev_ptr.custom_ioc_files {
            if is_safe_custom_ioc_filename(fname) {
                let local_sha = local_file_sha256(&feeds_dir.join(fname), max_json_bytes);
                if local_sha.as_deref() != Some(cref.sha256.as_str()) {
                    if let Ok(bytes) = download_verified_blob(store, cref, max_json_bytes) {
                        let _ = write_file_atomic(feeds_dir, fname, &bytes);
                    }
                }
            }
        }
        for (fname, bref) in &prev_ptr.bulk_ioc_files {
            if is_safe_bulk_ioc_filename(fname) {
                let local_sha = local_file_sha256(&feeds_dir.join(fname), max_json_bytes);
                if local_sha.as_deref() != Some(bref.sha256.as_str()) {
                    if let Ok(bytes) = download_verified_blob(store, bref, max_json_bytes) {
                        let _ = write_file_atomic(feeds_dir, fname, &bytes);
                    }
                }
            }
        }

        let (local_changed, remaining_platform_entries, remaining_merged_entries) =
            strip_expired_local_platform_iocs(feeds_dir, &expired_ioc_feeds, now)?;
        if local_changed {
            changed = true;
            if remaining_platform_entries == 0 {
                next_platform_ioc = None;
            } else {
                let bytes = read_bounded_bytes(
                    &feeds_dir.join("platform_ioc.json"),
                    max_json_bytes,
                )
                .map_err(|e| format!("read filtered platform_ioc.json: {e}"))?;
                let sha256 = sha256_hex_bytes(&bytes);
                let key = format!(
                    "{ENRICHMENT_FEEDS_PLATFORM_PREFIX}seq_{}_{}/platform_ioc.json",
                    prev_ptr.sequence,
                    &sha256[..12]
                );
                store.put(&key, &bytes)?;
                next_platform_ioc = Some(FeedBlobRef {
                    key,
                    sha256,
                    hard_expiry: None,
                });
            }

            if remaining_merged_entries == 0 {
                let _ = remove_file_if_exists(&feeds_dir.join("ioc.json"));
                next_merged_ioc = None;
            } else {
                let bytes = read_bounded_bytes(&feeds_dir.join("ioc.json"), max_json_bytes)
                    .map_err(|e| format!("read filtered merged ioc.json: {e}"))?;
                let sha256 = sha256_hex_bytes(&bytes);
                let key = format!(
                    "{ENRICHMENT_FEEDS_MERGED_PREFIX}ioc_{next_gen}_{}.json",
                    &sha256[..12]
                );
                store.put(&key, &bytes)?;
                next_merged_ioc = Some(FeedBlobRef {
                    key,
                    sha256,
                    hard_expiry: None,
                });
            }
        }
    }

    if !changed {
        return Ok(None);
    }

    let previous_generations = push_retained_generation(&prev_ptr);
    let pointer = EnrichmentFeedPointer {
        generation: next_gen,
        updated_at: now.to_rfc3339(),
        sequence: prev_ptr.sequence,
        ipinfo_mmdb: next_ipinfo,
        merged_ioc_json: next_merged_ioc,
        platform_ioc_json: next_platform_ioc,
        notice_txt: prev_ptr.notice_txt,
        bundle_manifest_json: prev_ptr.bundle_manifest_json,
        ioc_lists_json: prev_ptr.ioc_lists_json,
        custom_ioc_files: prev_ptr.custom_ioc_files,
        ip_geo_snap: prev_ptr.ip_geo_snap,
        ip_context_snaps: prev_ptr.ip_context_snaps,
        bulk_ioc_files: prev_ptr.bulk_ioc_files,
        feed_hard_expiries: prev_ptr.feed_hard_expiries,
        previous_generations,
    };

    let pointer_bytes = serde_json::to_vec_pretty(&pointer)
        .map_err(|e| format!("serialize withdrawn enrichment_feeds/pointer.json: {e}"))?;
    store.put(ENRICHMENT_FEEDS_POINTER_KEY, &pointer_bytes)?;
    let _ = gc_old_enrichment_blobs(store, &pointer, now, ENRICHMENT_FEEDS_GC_GRACE_MS);

    Ok(Some(pointer))
}

fn strip_expired_local_platform_iocs(
    feeds_dir: &Path,
    expired_ioc_feeds: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Result<(bool, usize, usize), String> {
    let plat_path = feeds_dir.join("platform_ioc.json");
    let Some(mut doc) = read_feed_doc(&plat_path) else {
        return Ok((false, 0, 0));
    };
    let orig_entries = doc.entries.len();
    let orig_sources = doc.sources.len();
    doc.entries.retain(|e| {
        !expired_ioc_feeds.contains(&e.provider.trim().to_ascii_lowercase())
            && !is_expired_iso(e.expires_at.as_deref(), now)
    });
    doc.sources
        .retain(|s| !expired_ioc_feeds.contains(&s.trim().to_ascii_lowercase()));

    let changed = doc.entries.len() != orig_entries || doc.sources.len() != orig_sources;
    if !changed {
        let merged_count = read_feed_doc(&feeds_dir.join("ioc.json"))
            .map(|d| d.entries.len())
            .unwrap_or(0);
        return Ok((false, doc.entries.len(), merged_count));
    }

    let remaining_platform = doc.entries.len();
    if remaining_platform == 0 {
        remove_file_if_exists(&plat_path)
            .map_err(|e| format!("remove expired platform_ioc.json: {e}"))?;
    } else {
        let encoded = serde_json::to_vec(&doc)
            .map_err(|e| format!("serialize filtered platform_ioc.json: {e}"))?;
        write_file_atomic(feeds_dir, "platform_ioc.json", &encoded)
            .map_err(|e| format!("write filtered platform_ioc.json: {e}"))?;
    }

    let remaining_merged = rebuild_merged_ioc_json(feeds_dir, now)
        .map_err(|e| format!("rebuild merged ioc.json after expiry withdrawal: {e}"))?;
    if remaining_merged == 0 {
        let _ = remove_file_if_exists(&feeds_dir.join("ioc.json"));
    }
    Ok((true, remaining_platform, remaining_merged))
}

/// Sync `enrichment_feeds/pointer.json` from the shared object store into a
/// pod-local cache directory (`cache_dir`).
///
/// - Compares `pointer.json`'s `generation` and per-blob SHA-256 against the
///   local `.enrichment_sync_state.json` so unchanged blobs (such as a 40 MB
///   `ipinfo.mmdb`) are never re-downloaded.
/// - Verifies SHA-256 on every downloaded blob before atomic rename.
/// - **Removes** local `ipinfo.mmdb` / `ioc.json` / `platform_ioc.json` when
///   `pointer.json` clears them OR when `ipinfo_mmdb.hard_expiry <= now`.
pub fn sync_enrichment_feeds_from_object_store_to_dir(
    store: &dyn FeedObjectStore,
    cache_dir: &Path,
    last_generation: Option<u64>,
    now: DateTime<Utc>,
) -> Result<EnrichmentFeedSyncOutcome, String> {
    let Some(pointer) = read_pointer(store)? else {
        return Ok(EnrichmentFeedSyncOutcome {
            pointer_found: false,
            changed: false,
            generation: last_generation.unwrap_or(0),
            sequence: 0,
            ipinfo_present: cache_dir.join("ipinfo.mmdb").is_file(),
            ioc_present: cache_dir.join("ioc.json").is_file(),
            blobs_downloaded: 0,
            files_removed: 0,
        });
    };

    std::fs::create_dir_all(cache_dir)
        .map_err(|e| format!("create enrichment cache dir {}: {e}", cache_dir.display()))?;

    let mut local_state: LocalSyncState = std::fs::read(cache_dir.join(LOCAL_SYNC_STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let ipinfo_active = pointer
        .ipinfo_mmdb
        .as_ref()
        .filter(|b| !is_expired_iso(b.hard_expiry.as_deref(), now));
    let ip_geo_snap_active = pointer
        .ip_geo_snap
        .as_ref()
        .filter(|b| !is_expired_iso(b.hard_expiry.as_deref(), now));

    // Fast path: generation matches AND expected local files are in sync (including expiry check).
    let expected_ipinfo_exists = ipinfo_active.is_some();
    let expected_ioc_exists = pointer.merged_ioc_json.is_some();
    let expected_ip_geo_snap_exists = ip_geo_snap_active.is_some();
    let ipinfo_file_exists = cache_dir.join("ipinfo.mmdb").is_file();
    let ioc_file_exists = cache_dir.join("ioc.json").is_file();
    let ip_geo_snap_file_exists = cache_dir.join(BULK_IP_GEO_SNAP_FILENAME).is_file();
    if last_generation == Some(pointer.generation)
        && local_state.generation == pointer.generation
        && ipinfo_file_exists == expected_ipinfo_exists
        && ioc_file_exists == expected_ioc_exists
        && ip_geo_snap_file_exists == expected_ip_geo_snap_exists
    {
        return Ok(EnrichmentFeedSyncOutcome {
            pointer_found: true,
            changed: false,
            generation: pointer.generation,
            sequence: pointer.sequence,
            ipinfo_present: ipinfo_file_exists || ip_geo_snap_file_exists,
            ioc_present: ioc_file_exists,
            blobs_downloaded: 0,
            files_removed: 0,
        });
    }

    let max_json_bytes = max_feed_json_bytes();
    let max_mmdb_bytes = max_mmdb_file_bytes();
    let mut changed = false;
    let mut blobs_downloaded = 0usize;
    let mut files_removed = 0usize;

    let mut sync_one = |filename: &str,
                        desired: Option<&FeedBlobRef>,
                        cached_sha: &mut Option<String>,
                        max_bytes: u64|
     -> Result<(), String> {
        let local_path = cache_dir.join(filename);
        match desired {
            Some(blob) => {
                if local_path.is_file() && cached_sha.as_deref() == Some(blob.sha256.as_str()) {
                    return Ok(());
                }
                let bytes = download_verified_blob(store, blob, max_bytes)?;
                write_file_atomic(cache_dir, filename, &bytes)
                    .map_err(|e| format!("persist synced {filename}: {e}"))?;
                *cached_sha = Some(blob.sha256.clone());
                blobs_downloaded += 1;
                changed = true;
            }
            None => {
                if remove_file_if_exists(&local_path)
                    .map_err(|e| format!("remove cleared {filename}: {e}"))?
                {
                    files_removed += 1;
                    changed = true;
                }
                if cached_sha.take().is_some() {
                    changed = true;
                }
            }
        }
        Ok(())
    };

    sync_one(
        "ipinfo.mmdb",
        ipinfo_active,
        &mut local_state.ipinfo_sha256,
        max_mmdb_bytes,
    )?;
    sync_one(
        BULK_IP_GEO_SNAP_FILENAME,
        ip_geo_snap_active,
        &mut local_state.ip_geo_snap_sha256,
        max_mmdb_bytes,
    )?;
    sync_one(
        "ioc.json",
        pointer.merged_ioc_json.as_ref(),
        &mut local_state.merged_ioc_sha256,
        max_json_bytes,
    )?;
    sync_one(
        "platform_ioc.json",
        pointer.platform_ioc_json.as_ref(),
        &mut local_state.platform_ioc_sha256,
        max_json_bytes,
    )?;
    sync_one(
        "NOTICE.txt",
        pointer.notice_txt.as_ref(),
        &mut local_state.notice_sha256,
        4 * 1024 * 1024,
    )?;
    sync_one(
        "bundle_manifest.json",
        pointer.bundle_manifest_json.as_ref(),
        &mut local_state.bundle_manifest_sha256,
        4 * 1024 * 1024,
    )?;
    sync_one(
        "ioc_lists.json",
        pointer.ioc_lists_json.as_ref(),
        &mut local_state.ioc_lists_sha256,
        max_json_bytes,
    )?;

    // Sync custom_<id>.json overlays and remove any custom_*.json no longer referenced.
    for (fname, blob) in &pointer.custom_ioc_files {
        if !is_safe_custom_ioc_filename(fname) {
            continue;
        }
        let local_path = cache_dir.join(fname);
        if local_path.is_file()
            && local_state.custom_ioc_shas.get(fname).map(String::as_str)
                == Some(blob.sha256.as_str())
        {
            continue;
        }
        let bytes = download_verified_blob(store, blob, max_json_bytes)?;
        write_file_atomic(cache_dir, fname, &bytes)
            .map_err(|e| format!("persist synced {fname}: {e}"))?;
        local_state
            .custom_ioc_shas
            .insert(fname.clone(), blob.sha256.clone());
        blobs_downloaded += 1;
        changed = true;
    }
    let stale_customs: Vec<String> = local_state
        .custom_ioc_shas
        .keys()
        .filter(|k| !pointer.custom_ioc_files.contains_key(*k))
        .cloned()
        .collect();
    for stale in stale_customs {
        local_state.custom_ioc_shas.remove(&stale);
        if remove_file_if_exists(&cache_dir.join(&stale))
            .map_err(|e| format!("remove stale custom overlay {stale}: {e}"))?
        {
            files_removed += 1;
            changed = true;
        }
    }

    // Sync ip_context_<slug>.snap declarative BulkFeed snapshots and remove stale/expired ones.
    let mut active_ip_ctx_names = BTreeSet::new();
    for (fname, blob) in &pointer.ip_context_snaps {
        if !is_safe_bulk_ip_context_filename(fname)
            || is_expired_iso(blob.hard_expiry.as_deref(), now)
        {
            continue;
        }
        active_ip_ctx_names.insert(fname.clone());
        let local_path = cache_dir.join(fname);
        if local_path.is_file()
            && local_state
                .ip_context_snap_shas
                .get(fname)
                .map(String::as_str)
                == Some(blob.sha256.as_str())
        {
            continue;
        }
        let bytes = download_verified_blob(store, blob, max_mmdb_bytes)?;
        write_file_atomic(cache_dir, fname, &bytes)
            .map_err(|e| format!("persist synced {fname}: {e}"))?;
        local_state
            .ip_context_snap_shas
            .insert(fname.clone(), blob.sha256.clone());
        blobs_downloaded += 1;
        changed = true;
    }
    let stale_ip_ctx: Vec<String> = local_state
        .ip_context_snap_shas
        .keys()
        .filter(|k| !active_ip_ctx_names.contains(*k))
        .cloned()
        .collect();
    for stale in stale_ip_ctx {
        local_state.ip_context_snap_shas.remove(&stale);
        if remove_file_if_exists(&cache_dir.join(&stale))
            .map_err(|e| format!("remove stale ip_context snap {stale}: {e}"))?
        {
            files_removed += 1;
            changed = true;
        }
    }

    // Sync bulk_ioc_<slug>.json declarative BulkFeed IOC overlays and remove stale ones.
    for (fname, blob) in &pointer.bulk_ioc_files {
        if !is_safe_bulk_ioc_filename(fname) {
            continue;
        }
        let local_path = cache_dir.join(fname);
        if local_path.is_file()
            && local_state.bulk_ioc_shas.get(fname).map(String::as_str)
                == Some(blob.sha256.as_str())
        {
            continue;
        }
        let bytes = download_verified_blob(store, blob, max_json_bytes)?;
        write_file_atomic(cache_dir, fname, &bytes)
            .map_err(|e| format!("persist synced {fname}: {e}"))?;
        local_state
            .bulk_ioc_shas
            .insert(fname.clone(), blob.sha256.clone());
        blobs_downloaded += 1;
        changed = true;
    }
    let stale_bulk_iocs: Vec<String> = local_state
        .bulk_ioc_shas
        .keys()
        .filter(|k| !pointer.bulk_ioc_files.contains_key(*k))
        .cloned()
        .collect();
    for stale in stale_bulk_iocs {
        local_state.bulk_ioc_shas.remove(&stale);
        if remove_file_if_exists(&cache_dir.join(&stale))
            .map_err(|e| format!("remove stale bulk_ioc file {stale}: {e}"))?
        {
            files_removed += 1;
            changed = true;
        }
    }

    if local_state.generation != pointer.generation || changed {
        local_state.generation = pointer.generation;
        local_state.sequence = pointer.sequence;
        if let Ok(state_bytes) = serde_json::to_vec(&local_state) {
            let _ = write_file_atomic(cache_dir, LOCAL_SYNC_STATE_FILE, &state_bytes);
        }
    }

    Ok(EnrichmentFeedSyncOutcome {
        pointer_found: true,
        changed,
        generation: pointer.generation,
        sequence: pointer.sequence,
        ipinfo_present: cache_dir.join("ipinfo.mmdb").is_file()
            || cache_dir.join(BULK_IP_GEO_SNAP_FILENAME).is_file(),
        ioc_present: cache_dir.join("ioc.json").is_file(),
        blobs_downloaded,
        files_removed,
    })
}

/// Garbage-collect unreferenced immutable enrichment blobs that are NOT in the
/// active pointer or the retained previous generations AND are older than `grace_ms`.
pub fn gc_old_enrichment_blobs(
    store: &dyn FeedObjectStore,
    active_pointer: &EnrichmentFeedPointer,
    now: DateTime<Utc>,
    grace_ms: i64,
) -> Result<usize, String> {
    let mut protected: BTreeSet<String> = active_pointer.referenced_keys().into_iter().collect();
    protected.insert(ENRICHMENT_FEEDS_POINTER_KEY.to_string());
    for retained in &active_pointer.previous_generations {
        for key in &retained.keys {
            protected.insert(key.clone());
        }
    }

    let now_ms = now.timestamp_millis();
    let mut deleted = 0usize;
    for prefix in [
        ENRICHMENT_FEEDS_PLATFORM_PREFIX,
        ENRICHMENT_FEEDS_MERGED_PREFIX,
        ENRICHMENT_FEEDS_OVERLAY_PREFIX,
        ENRICHMENT_FEEDS_BULK_PREFIX,
    ] {
        let objects = match store.list_prefix(prefix) {
            Ok(list) => list,
            Err(err) => {
                warn!(prefix, error = %err, "Failed listing enrichment feed blobs for GC");
                continue;
            }
        };
        for obj in objects {
            if protected.contains(&obj.key) {
                continue;
            }
            let Some(modified_ms) = obj.last_modified_ms else {
                continue;
            };
            if now_ms.saturating_sub(modified_ms) >= grace_ms {
                match store.delete(&obj.key) {
                    Ok(()) => deleted += 1,
                    Err(err) => {
                        warn!(key = %obj.key, error = %err, "Failed deleting expired enrichment feed blob");
                    }
                }
            }
        }
    }
    Ok(deleted)
}

/// Thread-safe in-memory [`FeedObjectStore`] implementation for unit & integration tests.
#[derive(Debug, Default)]
pub struct InMemoryFeedObjectStore {
    objects: RwLock<BTreeMap<String, (Vec<u8>, Option<i64>)>>,
    put_log: RwLock<Vec<String>>,
}

impl InMemoryFeedObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Put an object with an explicit `last_modified_ms` timestamp (for GC grace tests).
    pub fn put_with_timestamp(&self, key: &str, data: Vec<u8>, last_modified_ms: i64) {
        let mut g = self.objects.write().unwrap_or_else(|e| e.into_inner());
        g.insert(key.to_string(), (data, Some(last_modified_ms)));
    }

    /// Recorded order of `put` keys (proves immutable blobs are uploaded before `pointer.json`).
    pub fn put_order(&self) -> Vec<String> {
        self.put_log
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }
}

impl FeedObjectStore for InMemoryFeedObjectStore {
    fn head_size_optional(&self, key: &str) -> Result<Option<u64>, String> {
        let g = self.objects.read().unwrap_or_else(|e| e.into_inner());
        Ok(g.get(key).map(|(b, _)| b.len() as u64))
    }

    fn get_optional(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let g = self.objects.read().unwrap_or_else(|e| e.into_inner());
        Ok(g.get(key).map(|(b, _)| b.clone()))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<(), String> {
        {
            let mut g = self.objects.write().unwrap_or_else(|e| e.into_inner());
            g.insert(
                key.to_string(),
                (data.to_vec(), Some(Utc::now().timestamp_millis())),
            );
        }
        {
            let mut log = self.put_log.write().unwrap_or_else(|e| e.into_inner());
            log.push(key.to_string());
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let mut g = self.objects.write().unwrap_or_else(|e| e.into_inner());
        g.remove(key);
        Ok(())
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<FeedObjectMeta>, String> {
        let g = self.objects.read().unwrap_or_else(|e| e.into_inner());
        Ok(g.iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, (_, ts))| FeedObjectMeta {
                key: k.clone(),
                last_modified_ms: *ts,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn nano_ocsf_url_normalization_and_precedence() {
        assert_eq!(
            normalize_nano_ocsf_base_url("http://127.0.0.1:18080/ingest/"),
            Some("http://127.0.0.1:18080".to_string())
        );
        assert_eq!(
            normalize_nano_ocsf_base_url("https://ingest.internal:18080/services/collector/event"),
            Some("https://ingest.internal:18080".to_string())
        );
        assert_eq!(normalize_nano_ocsf_base_url("ftp://bad"), None);

        // NANO_OCSF_INGEST_URLS > NANO_OCSF_INGEST_URL > NANO_OCSF_URL > DATA_DIR default
        assert_eq!(
            resolve_nano_ocsf_base_urls_from(
                Some("http://n1:18080/ingest, http://n2:18080/"),
                Some("http://single:18080"),
                Some("http://url:18080"),
                Some("/data"),
            ),
            vec!["http://n1:18080".to_string(), "http://n2:18080".to_string()]
        );
        assert_eq!(
            resolve_nano_ocsf_base_urls_from(None, None, Some("http://nano:18080/ingest"), None),
            vec!["http://nano:18080".to_string()]
        );
        assert_eq!(
            resolve_nano_ocsf_base_urls_from(None, None, None, Some("/var/lib/nano")),
            vec![DEFAULT_NANO_OCSF_INGEST_BASE_URL.to_string()]
        );
        assert!(resolve_nano_ocsf_base_urls_from(None, None, None, None).is_empty());
    }

    #[test]
    fn resolve_ingest_token_precedence_prefers_nano_tokens() {
        assert_eq!(
            resolve_nano_ingest_token_from(
                Some("  ocsf-tok  "),
                Some("std-tok"),
                Some("csv1,csv2"),
                Some("plat-tok"),
            ),
            Some("ocsf-tok".to_string())
        );
        assert_eq!(
            resolve_nano_ingest_token_from(None, Some("std-tok"), Some("csv1,csv2"), Some("plat")),
            Some("std-tok".to_string())
        );
        assert_eq!(
            resolve_nano_ingest_token_from(None, Some("  "), Some(" , csv1 , csv2 "), Some("plat")),
            Some("csv1".to_string())
        );
        assert_eq!(
            resolve_nano_ingest_token_from(None, None, None, Some("plat-tok")),
            Some("plat-tok".to_string())
        );
    }

    #[test]
    fn rebuild_merged_ioc_json_combines_platform_lists_and_custom_iocs_and_skips_expired() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let future = (now + ChronoDuration::hours(12)).to_rfc3339();
        let past = (now - ChronoDuration::hours(1)).to_rfc3339();

        // Platform feed
        let platform_doc = NanoIocFeedDoc {
            revision: "plat-1".into(),
            provider: "platform_feeds".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["threatfox".into()],
            entries: vec![NanoIocEntry {
                indicator: "198.51.100.10".into(),
                ioc_type: "ip".into(),
                provider: "threatfox".into(),
                threat_type: "botnet_cc".into(),
                confidence: 95,
                malware: Some("CobaltStrike".into()),
                tags: vec!["c2".into()],
                risk_score: Some(95),
                first_seen_at: None,
                last_seen_at: None,
                expires_at: Some(future.clone()),
                data: None,
            }],
        };
        write_file_atomic(
            dir.path(),
            "platform_ioc.json",
            &serde_json::to_vec(&platform_doc).unwrap(),
        )
        .unwrap();

        // Published IOC list (one live, one expired)
        let lists_doc = NanoIocFeedDoc {
            revision: "lists-1".into(),
            provider: "ioc_lists".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["Corp Blocklist".into()],
            entries: vec![
                NanoIocEntry {
                    indicator: "evil.example.com".into(),
                    ioc_type: "domain".into(),
                    provider: "Corp Blocklist".into(),
                    threat_type: "c2".into(),
                    confidence: 90,
                    malware: None,
                    tags: vec!["blocked".into()],
                    risk_score: Some(90),
                    first_seen_at: None,
                    last_seen_at: None,
                    expires_at: Some(future.clone()),
                    data: None,
                },
                NanoIocEntry {
                    indicator: "expired.example.com".into(),
                    ioc_type: "domain".into(),
                    provider: "Corp Blocklist".into(),
                    threat_type: "c2".into(),
                    confidence: 90,
                    malware: None,
                    tags: vec![],
                    risk_score: None,
                    first_seen_at: None,
                    last_seen_at: None,
                    expires_at: Some(past),
                    data: None,
                },
            ],
        };
        write_file_atomic(
            dir.path(),
            "ioc_lists.json",
            &serde_json::to_vec(&lists_doc).unwrap(),
        )
        .unwrap();

        // Custom IOC enrichment (is_ioc=true) + non-IOC custom enrichment (is_ioc=false)
        let custom_ioc = NanoIocFeedDoc {
            revision: "custom-1".into(),
            provider: "Custom Feed".into(),
            is_ioc: Some(true),
            enrichment_id: Some("11111111-1111-1111-1111-111111111111".into()),
            namespace: Some("default".into()),
            key_type: Some("ip".into()),
            fetched_at: Some(now.to_rfc3339()),
            expires_at: Some(future.clone()),
            sources: vec!["Custom Feed".into()],
            entries: vec![NanoIocEntry {
                indicator: "203.0.113.9".into(),
                ioc_type: "ip".into(),
                provider: "Custom Feed".into(),
                threat_type: "scanner".into(),
                confidence: 80,
                malware: None,
                tags: vec!["recon".into()],
                risk_score: Some(80),
                first_seen_at: None,
                last_seen_at: None,
                expires_at: Some(future),
                data: None,
            }],
        };
        write_file_atomic(
            dir.path(),
            "custom_11111111-1111-1111-1111-111111111111.json",
            &serde_json::to_vec(&custom_ioc).unwrap(),
        )
        .unwrap();

        let custom_non_ioc = NanoIocFeedDoc {
            revision: "custom-2".into(),
            provider: "Asset Inventory".into(),
            is_ioc: Some(false),
            enrichment_id: Some("22222222-2222-2222-2222-222222222222".into()),
            namespace: Some("default".into()),
            key_type: Some("ip".into()),
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["Asset Inventory".into()],
            entries: vec![NanoIocEntry {
                indicator: "10.0.0.42".into(),
                ioc_type: "ip".into(),
                provider: "Asset Inventory".into(),
                threat_type: String::new(),
                confidence: 50,
                malware: None,
                tags: vec![],
                risk_score: None,
                first_seen_at: None,
                last_seen_at: None,
                expires_at: None,
                data: None,
            }],
        };
        write_file_atomic(
            dir.path(),
            "custom_22222222-2222-2222-2222-222222222222.json",
            &serde_json::to_vec(&custom_non_ioc).unwrap(),
        )
        .unwrap();

        let count = rebuild_merged_ioc_json(dir.path(), now).unwrap();
        assert_eq!(count, 3, "platform + live list + custom IOC, skipping expired and non-IOC");

        let (sources, hits) =
            lookup_indicators_in_feeds_dir(dir.path(), &["EVIL.EXAMPLE.COM".to_string()], now);
        assert_eq!(
            sources,
            vec![
                "Corp Blocklist".to_string(),
                "Custom Feed".to_string(),
                "threatfox".to_string()
            ]
        );
        assert_eq!(hits.len(), 1, "merged ioc.json duplicate must be deduplicated");
        assert_eq!(hits[0].source_id.as_deref(), Some("Corp Blocklist"));
        assert_eq!(hits[0].tags, vec!["blocked".to_string()]);

        // Regression test: upgrading an existing feeds_dir that only had
        // `ioc.json` (provider = "platform_feeds") must materialize
        // `platform_ioc.json` so a second rebuild preserves those entries.
        let upgrade_dir = tempfile::tempdir().unwrap();
        let legacy_platform = LeanIocEnvelope {
            revision: "legacy-1".into(),
            provider: "platform_feeds".into(),
            entries: vec![LeanIocEntry {
                indicator: "192.0.2.99".into(),
                ioc_type: "ip".into(),
                provider: "threatfox".into(),
                threat_type: "botnet_cc".into(),
                confidence: 92,
                malware: Some("QakBot".into()),
                expires_at: None,
            }],
        };
        write_file_atomic(
            upgrade_dir.path(),
            "ioc.json",
            &serde_json::to_vec(&legacy_platform).unwrap(),
        )
        .unwrap();
        assert_eq!(rebuild_merged_ioc_json(upgrade_dir.path(), now).unwrap(), 1);
        assert!(upgrade_dir.path().join("platform_ioc.json").is_file());
        assert_eq!(rebuild_merged_ioc_json(upgrade_dir.path(), now).unwrap(), 1);
        let (_, preserved_hits) =
            lookup_indicators_in_feeds_dir(upgrade_dir.path(), &["192.0.2.99".to_string()], now);
        assert_eq!(preserved_hits.len(), 1);

        let (_, expired_hits) =
            lookup_indicators_in_feeds_dir(dir.path(), &["expired.example.com".to_string()], now);
        assert!(expired_hits.is_empty());

        let (_, non_ioc_hits) =
            lookup_indicators_in_feeds_dir(dir.path(), &["10.0.0.42".to_string()], now);
        assert!(non_ioc_hits.is_empty());
    }

    #[tokio::test]
    async fn notify_nanostore_enrichment_reload_sends_internal_token_header() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/internal/enrichment/reload"))
            .and(header(INTERNAL_CONTROL_TOKEN_HEADER, "ctrl-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"reloaded": true})))
            .expect(1)
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let reloaded = notify_nanostore_enrichment_reload(
            &client,
            &[server.uri()],
            Some("ctrl-secret"),
        )
        .await;
        assert_eq!(reloaded, 1);
    }

    /// Construct a minimal valid MaxMind DB v2 binary containing a single
    /// IPv4 record for `0.0.0.0/0` (or `::/0`) with IPinfo Lite fields.
    fn build_minimal_ipinfo_mmdb(country_code: &str, asn: &str, as_name: &str) -> Vec<u8> {
        fn encode_utf8_string(out: &mut Vec<u8>, s: &str) {
            let b = s.as_bytes();
            assert!(b.len() < 29);
            // Type 2 (UTF8 string) << 5 | len
            out.push((2u8 << 5) | (b.len() as u8));
            out.extend_from_slice(b);
        }
        fn encode_uint16(out: &mut Vec<u8>, v: u16) {
            let bytes = v.to_be_bytes();
            out.push((5u8 << 5) | 2u8);
            out.extend_from_slice(&bytes);
        }
        fn encode_uint32(out: &mut Vec<u8>, v: u32) {
            let bytes = v.to_be_bytes();
            out.push((6u8 << 5) | 4u8);
            out.extend_from_slice(&bytes);
        }
        fn encode_uint64(out: &mut Vec<u8>, v: u64) {
            let bytes = v.to_be_bytes();
            // Extended type 9 -> base=0, size=8, next byte = 9 - 7 = 2
            out.push(8u8);
            out.push(2u8);
            out.extend_from_slice(&bytes);
        }
        fn encode_map_header(out: &mut Vec<u8>, pairs: usize) {
            assert!(pairs < 29);
            // Type 7 (map) << 5 | pairs
            out.push((7u8 << 5) | (pairs as u8));
        }
        fn encode_array_header(out: &mut Vec<u8>, items: usize) {
            assert!(items < 29);
            // Extended type 11 (array) -> base=0, size=items, next byte = 11 - 7 = 4
            out.push(items as u8);
            out.push(4u8);
        }

        // 1 node (24-bit record size => 6 bytes/node). Node 0 left & right both
        // point directly to data offset 0: `node_count (1) + 16 + 0 = 17`.
        let mut out = Vec::new();
        let data_ptr: u32 = 1 + 16;
        out.push(((data_ptr >> 16) & 0xff) as u8);
        out.push(((data_ptr >> 8) & 0xff) as u8);
        out.push((data_ptr & 0xff) as u8);
        out.push(((data_ptr >> 16) & 0xff) as u8);
        out.push(((data_ptr >> 8) & 0xff) as u8);
        out.push((data_ptr & 0xff) as u8);
        // 16-byte null separator
        out.extend_from_slice(&[0u8; 16]);
        // Data section offset 0: IPinfo Lite record map
        encode_map_header(&mut out, 3);
        encode_utf8_string(&mut out, "country_code");
        encode_utf8_string(&mut out, country_code);
        encode_utf8_string(&mut out, "asn");
        encode_utf8_string(&mut out, asn);
        encode_utf8_string(&mut out, "as_name");
        encode_utf8_string(&mut out, as_name);
        // Metadata marker
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        // Metadata map
        encode_map_header(&mut out, 9);
        encode_utf8_string(&mut out, "binary_format_major_version");
        encode_uint16(&mut out, 2);
        encode_utf8_string(&mut out, "binary_format_minor_version");
        encode_uint16(&mut out, 0);
        encode_utf8_string(&mut out, "build_epoch");
        encode_uint64(&mut out, 1_766_000_000);
        encode_utf8_string(&mut out, "database_type");
        encode_utf8_string(&mut out, "ipinfo_lite");
        encode_utf8_string(&mut out, "ip_version");
        encode_uint16(&mut out, 4);
        encode_utf8_string(&mut out, "node_count");
        encode_uint32(&mut out, 1);
        encode_utf8_string(&mut out, "record_size");
        encode_uint16(&mut out, 24);
        encode_utf8_string(&mut out, "languages");
        encode_array_header(&mut out, 1);
        encode_utf8_string(&mut out, "en");
        encode_utf8_string(&mut out, "description");
        encode_map_header(&mut out, 1);
        encode_utf8_string(&mut out, "en");
        encode_utf8_string(&mut out, "test");
        out
    }

    #[test]
    fn mmdb_reader_cache_avoids_rereading_and_invalidates_on_replace_or_delete() {
        let dir = tempfile::tempdir().unwrap();
        let mmdb_path = dir.path().join("ipinfo.mmdb");
        let v1 = build_minimal_ipinfo_mmdb("US", "AS15169", "Google LLC");
        write_file_atomic(dir.path(), "ipinfo.mmdb", &v1).unwrap();

        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let before = MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst);
        let r1 = lookup_ip_mmdb(&mmdb_path, ip).unwrap().unwrap();
        assert_eq!(r1.country_code.as_deref(), Some("US"));
        assert_eq!(r1.asn.as_deref(), Some("AS15169"));
        let after_first = MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(after_first, before + 1);

        // Subsequent lookups must hit the in-memory Arc<Reader> cache with zero disk reads.
        for _ in 0..5 {
            let r = lookup_ip_mmdb(&mmdb_path, ip).unwrap().unwrap();
            assert_eq!(r.country_code.as_deref(), Some("US"));
        }
        assert_eq!(
            MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst),
            after_first,
            "cached MMDB reader must not re-read disk per lookup"
        );

        // Atomic rename replacement (new inode & bytes) must invalidate and reload.
        let v2 = build_minimal_ipinfo_mmdb("DE", "AS24940", "Hetzner Online");
        write_file_atomic(dir.path(), "ipinfo.mmdb", &v2).unwrap();
        let r2 = lookup_ip_mmdb(&mmdb_path, ip).unwrap().unwrap();
        assert_eq!(r2.country_code.as_deref(), Some("DE"));
        assert_eq!(r2.asn.as_deref(), Some("AS24940"));
        assert_eq!(
            MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst),
            after_first + 1
        );

        // Deletion (e.g. hard expiry withdrawal) must evict immediately and return Ok(None).
        remove_file_if_exists(&mmdb_path).unwrap();
        assert!(lookup_ip_mmdb(&mmdb_path, ip).unwrap().is_none());
    }

    #[test]
    fn object_store_publish_sync_overlay_and_expiry_withdrawal_end_to_end() {
        let store = InMemoryFeedObjectStore::new();
        let publisher_dir = tempfile::tempdir().unwrap();
        let pod_cache_dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let ipinfo_expiry = now + ChronoDuration::hours(24);
        let threatfox_expiry = now + ChronoDuration::hours(48);
        let tor_expiry = now + ChronoDuration::hours(12);

        // 1. Stage extracted platform bundle in publisher dir.
        let mmdb_bytes = build_minimal_ipinfo_mmdb("US", "AS13335", "Cloudflare");
        write_file_atomic(publisher_dir.path(), "ipinfo.mmdb", &mmdb_bytes).unwrap();
        write_file_atomic(publisher_dir.path(), "NOTICE.txt", b"IPinfo CC BY-SA 4.0").unwrap();
        write_file_atomic(
            publisher_dir.path(),
            "bundle_manifest.json",
            br#"{"sequence":101}"#,
        )
        .unwrap();

        let platform_doc = NanoIocFeedDoc {
            revision: "nanfeed-seq-101".into(),
            provider: "platform_feeds".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["threatfox".into(), "tor_exit_nodes".into()],
            entries: vec![
                NanoIocEntry {
                    indicator: "198.51.100.10".into(),
                    ioc_type: "ip".into(),
                    provider: "threatfox".into(),
                    threat_type: "c2".into(),
                    confidence: 95,
                    malware: Some("CobaltStrike".into()),
                    tags: vec![],
                    risk_score: Some(95),
                    first_seen_at: None,
                    last_seen_at: None,
                    expires_at: Some(threatfox_expiry.to_rfc3339()),
                    data: None,
                },
                NanoIocEntry {
                    indicator: "185.220.101.42".into(),
                    ioc_type: "ip".into(),
                    provider: "tor_exit_nodes".into(),
                    threat_type: "tor_exit".into(),
                    confidence: 90,
                    malware: None,
                    tags: vec![],
                    risk_score: Some(90),
                    first_seen_at: None,
                    last_seen_at: None,
                    expires_at: Some(tor_expiry.to_rfc3339()),
                    data: None,
                },
            ],
        };
        write_file_atomic(
            publisher_dir.path(),
            "platform_ioc.json",
            &serde_json::to_vec(&platform_doc).unwrap(),
        )
        .unwrap();
        rebuild_merged_ioc_json(publisher_dir.path(), now).unwrap();

        let mut expiries = BTreeMap::new();
        expiries.insert("ipinfo_lite".to_string(), ipinfo_expiry);
        expiries.insert("threatfox".to_string(), threatfox_expiry);
        expiries.insert("tor_exit_nodes".to_string(), tor_expiry);

        let ptr1 = publish_enrichment_feeds_to_object_store(
            &store,
            publisher_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 101,
                feed_hard_expiries: expiries,
                preserve_existing_platform_artifacts: false,
            },
            now,
        )
        .expect("publish generation 1");
        assert_eq!(ptr1.generation, 1);
        assert_eq!(ptr1.sequence, 101);
        assert!(ptr1.ipinfo_mmdb.is_some());
        assert!(ptr1.merged_ioc_json.is_some());

        // Immutable blobs MUST be uploaded before pointer.json is written.
        let put_order = store.put_order();
        assert_eq!(
            put_order.last().map(String::as_str),
            Some(ENRICHMENT_FEEDS_POINTER_KEY),
            "pointer.json must be written last after all immutable blobs"
        );

        // 2. Sync to a fresh pod cache directory.
        let sync1 = sync_enrichment_feeds_from_object_store_to_dir(
            &store,
            pod_cache_dir.path(),
            None,
            now,
        )
        .unwrap();
        assert!(sync1.pointer_found);
        assert!(sync1.changed);
        assert_eq!(sync1.generation, 1);
        assert!(sync1.ipinfo_present);
        assert!(sync1.ioc_present);
        assert_eq!(
            std::fs::read(pod_cache_dir.path().join("ipinfo.mmdb")).unwrap(),
            mmdb_bytes
        );

        // 3. Re-sync at the same generation is a zero-download fast no-op.
        let sync_noop = sync_enrichment_feeds_from_object_store_to_dir(
            &store,
            pod_cache_dir.path(),
            Some(1),
            now,
        )
        .unwrap();
        assert!(!sync_noop.changed);
        assert_eq!(sync_noop.blobs_downloaded, 0);

        // 4. Overlay publish from a separate `api` dir (missing platform_ioc.json locally)
        //    must preserve platform_ioc.json + ipinfo_mmdb and merge the user IOC list!
        let api_dir = tempfile::tempdir().unwrap();
        let list_doc = NanoIocFeedDoc {
            revision: "list-1".into(),
            provider: "ioc_lists".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: Some("ioc_list".into()),
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["Corp Blocklist".into()],
            entries: vec![NanoIocEntry {
                indicator: "203.0.113.55".into(),
                ioc_type: "ip".into(),
                provider: "Corp Blocklist".into(),
                threat_type: "c2".into(),
                confidence: 88,
                malware: None,
                tags: vec![],
                risk_score: Some(88),
                first_seen_at: None,
                last_seen_at: None,
                expires_at: None,
                data: None,
            }],
        };
        write_file_atomic(
            api_dir.path(),
            "ioc_lists.json",
            &serde_json::to_vec(&list_doc).unwrap(),
        )
        .unwrap();
        rebuild_merged_ioc_json(api_dir.path(), now).unwrap();

        let ptr2 = publish_enrichment_feeds_to_object_store(
            &store,
            api_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 0,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now + ChronoDuration::minutes(5),
        )
        .expect("overlay publish generation 2");
        assert_eq!(ptr2.generation, 2);
        assert_eq!(ptr2.sequence, 101);
        assert_eq!(ptr2.ipinfo_mmdb, ptr1.ipinfo_mmdb);

        // Pod sync at gen 2 must skip re-downloading unchanged 40MB ipinfo.mmdb!
        let sync2 = sync_enrichment_feeds_from_object_store_to_dir(
            &store,
            pod_cache_dir.path(),
            Some(1),
            now + ChronoDuration::minutes(5),
        )
        .unwrap();
        assert!(sync2.changed);
        assert_eq!(sync2.generation, 2);
        assert_eq!(sync2.blobs_downloaded, 2, "only ioc.json and ioc_lists.json should download");
        let (_, hits) = lookup_indicators_in_feeds_dir(
            pod_cache_dir.path(),
            &["198.51.100.10".into(), "203.0.113.55".into()],
            now + ChronoDuration::minutes(5),
        );
        assert_eq!(hits.len(), 2, "merged overlay must preserve ThreatFox AND add Corp Blocklist");

        // 5. Withdraw expired ipinfo_lite & tor_exit_nodes past their hard expiry.
        let after_expiry = now + ChronoDuration::hours(30);
        let ptr3 = withdraw_expired_feeds_from_object_store(
            &store,
            publisher_dir.path(),
            &["ipinfo_lite".to_string(), "tor_exit_nodes".to_string()],
            after_expiry,
        )
        .expect("withdraw expired feeds")
        .expect("pointer must advance on withdrawal");
        assert_eq!(ptr3.generation, 3);
        assert!(ptr3.ipinfo_mmdb.is_none(), "expired ipinfo_mmdb must be cleared");
        assert!(ptr3.merged_ioc_json.is_some(), "active threatfox + corp list must remain");

        // Pod sync must REMOVE local ipinfo.mmdb immediately!
        let sync3 = sync_enrichment_feeds_from_object_store_to_dir(
            &store,
            pod_cache_dir.path(),
            Some(2),
            after_expiry,
        )
        .unwrap();
        assert!(sync3.changed);
        assert!(!sync3.ipinfo_present);
        assert!(!pod_cache_dir.path().join("ipinfo.mmdb").exists());
        assert!(sync3.files_removed >= 1);

        let (_, tor_hits) = lookup_indicators_in_feeds_dir(
            pod_cache_dir.path(),
            &["185.220.101.42".into()],
            after_expiry,
        );
        assert!(tor_hits.is_empty(), "withdrawn tor_exit_nodes indicator must be absent");
        let (_, tf_hits) = lookup_indicators_in_feeds_dir(
            pod_cache_dir.path(),
            &["198.51.100.10".into()],
            after_expiry,
        );
        assert_eq!(tf_hits.len(), 1, "unexpired threatfox indicator must survive");
    }

    #[test]
    fn gc_old_enrichment_blobs_retains_two_generations_and_grace_window() {
        let store = InMemoryFeedObjectStore::new();
        let now = Utc::now();
        let old_ts = (now - ChronoDuration::hours(3)).timestamp_millis();
        let fresh_ts = (now - ChronoDuration::minutes(10)).timestamp_millis();

        store.put_with_timestamp("enrichment_feeds/merged/ioc_1_old.json", b"v1".to_vec(), old_ts);
        store.put_with_timestamp("enrichment_feeds/merged/ioc_2_prev2.json", b"v2".to_vec(), old_ts);
        store.put_with_timestamp("enrichment_feeds/merged/ioc_3_prev1.json", b"v3".to_vec(), old_ts);
        store.put_with_timestamp("enrichment_feeds/merged/ioc_4_curr.json", b"v4".to_vec(), old_ts);
        store.put_with_timestamp("enrichment_feeds/merged/ioc_0_fresh_orphan.json", b"tmp".to_vec(), fresh_ts);

        let ptr = EnrichmentFeedPointer {
            generation: 4,
            updated_at: now.to_rfc3339(),
            sequence: 4,
            merged_ioc_json: Some(FeedBlobRef {
                key: "enrichment_feeds/merged/ioc_4_curr.json".into(),
                sha256: sha256_hex_bytes(b"v4"),
                hard_expiry: None,
            }),
            previous_generations: vec![
                RetainedFeedGeneration {
                    generation: 3,
                    keys: vec!["enrichment_feeds/merged/ioc_3_prev1.json".into()],
                },
                RetainedFeedGeneration {
                    generation: 2,
                    keys: vec!["enrichment_feeds/merged/ioc_2_prev2.json".into()],
                },
            ],
            ..Default::default()
        };

        let deleted = gc_old_enrichment_blobs(&store, &ptr, now, ENRICHMENT_FEEDS_GC_GRACE_MS).unwrap();
        assert_eq!(deleted, 1, "only gen 1 unreferenced old blob should be GC'd");
        let remaining = store.keys();
        assert!(!remaining.contains(&"enrichment_feeds/merged/ioc_1_old.json".to_string()));
        assert!(remaining.contains(&"enrichment_feeds/merged/ioc_2_prev2.json".to_string()));
        assert!(remaining.contains(&"enrichment_feeds/merged/ioc_3_prev1.json".to_string()));
        assert!(remaining.contains(&"enrichment_feeds/merged/ioc_4_curr.json".to_string()));
        assert!(remaining.contains(&"enrichment_feeds/merged/ioc_0_fresh_orphan.json".to_string()));
    }

    #[test]
    fn opus_h1_m2_m4_fail_closed_expiry_lru_mmdb_and_head_size_cap() {
        let now = Utc::now();
        // H-1: absent/empty timestamps are not expired; malformed timestamps fail CLOSED (expired).
        assert!(!is_expired_iso(None, now));
        assert!(!is_expired_iso(Some("   "), now));
        assert!(!is_expired_iso(
            Some(&(now + ChronoDuration::hours(1)).to_rfc3339()),
            now
        ));
        assert!(is_expired_iso(
            Some(&(now - ChronoDuration::seconds(1)).to_rfc3339()),
            now
        ));
        assert!(
            is_expired_iso(Some("2026-12-01T00:00:00+00:0"), now),
            "malformed non-empty RFC3339 timestamp must fail closed as expired"
        );
        assert!(is_expired_iso(Some("not-a-timestamp"), now));

        // M-2: inserting a 9th MMDB path evicts ONLY the single least-recently-used path.
        let dir = tempfile::tempdir().unwrap();
        let bytes = build_minimal_ipinfo_mmdb("US", "AS15169", "Google LLC");
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut paths = Vec::new();
        for i in 0..=MAX_CACHED_MMDB_PATHS {
            let p = dir.path().join(format!("mmdb_lru_{i}.mmdb"));
            std::fs::write(&p, &bytes).unwrap();
            paths.push(p);
        }
        // Populate 8 paths (0..8) in order; path 0 is the LRU entry.
        for p in &paths[..MAX_CACHED_MMDB_PATHS] {
            let _ = lookup_ip_mmdb(p, ip).unwrap().unwrap();
        }
        // Touch paths 1..8 so path 0 is strictly oldest even if prior tests left cache entries.
        for p in &paths[1..MAX_CACHED_MMDB_PATHS] {
            let _ = lookup_ip_mmdb(p, ip).unwrap().unwrap();
        }
        // Insert 9th path -> evicts path 0 ONLY, preserving paths 1..8 warm in cache.
        let _ = lookup_ip_mmdb(&paths[MAX_CACHED_MMDB_PATHS], ip)
            .unwrap()
            .unwrap();
        let loads_before_recheck = MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst);
        for p in &paths[1..=MAX_CACHED_MMDB_PATHS] {
            let _ = lookup_ip_mmdb(p, ip).unwrap().unwrap();
        }
        assert_eq!(
            MMDB_DISK_LOADS.load(std::sync::atomic::Ordering::SeqCst),
            loads_before_recheck,
            "recently-used MMDB readers must stay cached when 9th path evicts only LRU entry"
        );

        // M-4: pre-flight HEAD size check rejects oversized blobs BEFORE calling get_optional.
        struct HeadRejectStore {
            get_called: std::sync::atomic::AtomicBool,
        }
        impl FeedObjectStore for HeadRejectStore {
            fn head_size_optional(&self, _key: &str) -> Result<Option<u64>, String> {
                Ok(Some(max_mmdb_file_bytes() + 1))
            }
            fn get_optional(&self, _key: &str) -> Result<Option<Vec<u8>>, String> {
                self.get_called
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(Some(vec![0u8; 4]))
            }
            fn put(&self, _key: &str, _data: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn delete(&self, _key: &str) -> Result<(), String> {
                Ok(())
            }
            fn list_prefix(&self, _prefix: &str) -> Result<Vec<FeedObjectMeta>, String> {
                Ok(Vec::new())
            }
        }
        let guard_store = HeadRejectStore {
            get_called: std::sync::atomic::AtomicBool::new(false),
        };
        let blob = FeedBlobRef {
            key: "enrichment_feeds/platform/huge.mmdb".into(),
            sha256: "00".repeat(32),
            hard_expiry: None,
        };
        let err = download_verified_blob(&guard_store, &blob, max_mmdb_file_bytes())
            .expect_err("oversized blob must fail on HEAD check");
        assert!(err.contains("head size exceeds safety cap"));
        assert!(
            !guard_store
                .get_called
                .load(std::sync::atomic::Ordering::SeqCst),
            "get_optional MUST NOT be invoked when HEAD size exceeds cap"
        );
    }

    #[test]
    fn remove_custom_enrichment_feed_rebuilds_merged_ioc_and_keeps_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let id_removed = uuid::Uuid::now_v7();
        let id_kept = uuid::Uuid::now_v7();

        let mk_doc = |eid: uuid::Uuid, ip: &str, source: &str| {
            serde_json::to_vec(&NanoIocFeedDoc {
                revision: "custom-1".into(),
                provider: source.to_string(),
                is_ioc: Some(true),
                enrichment_id: Some(eid.to_string()),
                namespace: Some("default".into()),
                key_type: Some("ip".into()),
                fetched_at: Some(now.to_rfc3339()),
                expires_at: None,
                sources: vec![source.to_string()],
                entries: vec![NanoIocEntry {
                    indicator: ip.to_string(),
                    ioc_type: "ip".to_string(),
                    provider: source.to_string(),
                    threat_type: "malware".to_string(),
                    confidence: 80,
                    malware: None,
                    tags: vec![],
                    risk_score: Some(80),
                    first_seen_at: None,
                    last_seen_at: None,
                    expires_at: None,
                    data: None,
                }],
            })
            .unwrap()
        };

        write_file_atomic(
            dir.path(),
            &custom_enrichment_feed_filename(id_removed),
            &mk_doc(id_removed, "203.0.113.10", "custom-removed"),
        )
        .unwrap();
        write_file_atomic(
            dir.path(),
            &custom_enrichment_feed_filename(id_kept),
            &mk_doc(id_kept, "203.0.113.20", "custom-kept"),
        )
        .unwrap();
        assert_eq!(rebuild_merged_ioc_json(dir.path(), now).unwrap(), 2);

        let removed =
            remove_custom_enrichment_feed_from_dir(dir.path(), id_removed, now).unwrap();
        assert!(removed);
        assert!(!dir.path().join(custom_enrichment_feed_filename(id_removed)).exists());
        assert!(dir.path().join(custom_enrichment_feed_filename(id_kept)).exists());

        let merged: NanoIocFeedDoc =
            serde_json::from_slice(&std::fs::read(dir.path().join("ioc.json")).unwrap()).unwrap();
        assert_eq!(merged.entries.len(), 1);
        assert_eq!(merged.entries[0].indicator, "203.0.113.20");

        // Removing a second time is a clean no-op
        let removed_again =
            remove_custom_enrichment_feed_from_dir(dir.path(), id_removed, now).unwrap();
        assert!(!removed_again);
    }

    #[test]
    fn ws3_p0_2_zero_rwx_partial_publish_preserves_siblings_and_detects_stale_sha256() {
        let store = InMemoryFeedObjectStore::new();
        let api_dir = tempfile::tempdir().unwrap();
        let jobs_dir = tempfile::tempdir().unwrap();
        let verifier_dir = tempfile::tempdir().unwrap();
        let now = Utc::now();

        let mk_entry = |indicator: &str, provider: &str| NanoIocEntry {
            indicator: indicator.to_string(),
            ioc_type: "ip".to_string(),
            provider: provider.to_string(),
            threat_type: "c2".to_string(),
            confidence: 90,
            malware: None,
            tags: vec![],
            risk_score: Some(90),
            first_seen_at: None,
            last_seen_at: None,
            expires_at: None,
            data: None,
        };
        let mk_doc = |rev: &str, provider: &str, entries: Vec<NanoIocEntry>| {
            serde_json::to_vec(&NanoIocFeedDoc {
                revision: rev.to_string(),
                provider: provider.to_string(),
                is_ioc: Some(true),
                enrichment_id: None,
                namespace: Some("default".into()),
                key_type: Some("ip".into()),
                fetched_at: Some(now.to_rfc3339()),
                expires_at: None,
                sources: vec![provider.to_string()],
                entries,
            })
            .unwrap()
        };

        // 1. Platform + initial IOC list published from api_dir (simulating api pod with local ioc_lists.json).
        write_file_atomic(
            api_dir.path(),
            "platform_ioc.json",
            &mk_doc("plat-1", "threatfox", vec![mk_entry("198.51.100.1", "threatfox")]),
        )
        .unwrap();
        write_file_atomic(
            api_dir.path(),
            "ioc_lists.json",
            &mk_doc("lists-v1", "ioc_lists", vec![mk_entry("198.51.100.10", "ioc_lists")]),
        )
        .unwrap();
        let ptr1 = publish_enrichment_feeds_to_object_store(
            &store,
            api_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: false,
            },
            now,
        )
        .expect("gen 1 publish");
        assert!(ptr1.platform_ioc_json.is_some());
        assert!(ptr1.ioc_lists_json.is_some());
        assert!(ptr1.custom_ioc_files.is_empty());

        // 2. Isolated jobs pod (NO local ioc_lists.json or platform_ioc.json!) publishes custom_a.
        let id_a = uuid::Uuid::now_v7();
        let name_a = custom_enrichment_feed_filename(id_a);
        write_file_atomic(
            jobs_dir.path(),
            &name_a,
            &mk_doc("cust-a", "custom-a", vec![mk_entry("203.0.113.1", "custom-a")]),
        )
        .unwrap();
        let ptr2 = publish_enrichment_feeds_to_object_store(
            &store,
            jobs_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now,
        )
        .expect("gen 2 partial jobs publish");
        assert_eq!(ptr2.ioc_lists_json, ptr1.ioc_lists_json, "jobs pod MUST preserve ioc_lists.json");
        assert_eq!(ptr2.platform_ioc_json, ptr1.platform_ioc_json, "jobs pod MUST preserve platform_ioc.json");
        assert!(ptr2.custom_ioc_files.contains_key(&name_a));
        let merged2: NanoIocFeedDoc = serde_json::from_slice(
            &store
                .get_optional(&ptr2.merged_ioc_json.as_ref().unwrap().key)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let inds2: BTreeSet<&str> = merged2.entries.iter().map(|e| e.indicator.as_str()).collect();
        assert_eq!(
            inds2,
            BTreeSet::from(["198.51.100.1", "198.51.100.10", "203.0.113.1"]),
            "merged ioc.json must retain platform + ioc_lists + custom_a"
        );

        // 3. api_dir updates ioc_lists.json to v2 (2 IOCs). api_dir does NOT have custom_a locally!
        write_file_atomic(
            api_dir.path(),
            "ioc_lists.json",
            &mk_doc(
                "lists-v2",
                "ioc_lists",
                vec![
                    mk_entry("198.51.100.10", "ioc_lists"),
                    mk_entry("198.51.100.11", "ioc_lists"),
                ],
            ),
        )
        .unwrap();
        let ptr3 = publish_enrichment_feeds_to_object_store(
            &store,
            api_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now,
        )
        .expect("gen 3 api publish");
        assert_ne!(ptr3.ioc_lists_json, ptr2.ioc_lists_json, "v2 ioc_lists must replace v1");
        assert_eq!(
            ptr3.custom_ioc_files.get(&name_a),
            ptr2.custom_ioc_files.get(&name_a),
            "api pod publish MUST preserve sibling custom_a feed"
        );

        // 4. jobs_dir STILL has the stale v1 ioc_lists.json hydrated on disk from step 2!
        //    When jobs_dir publishes custom_b, SHA-256 comparison against .enrichment_sync_state.json
        //    MUST detect that jobs_dir's ioc_lists.json is stale unmodified v1 and pull v2 instead
        //    of clobbering v2 back to v1!
        let id_b = uuid::Uuid::now_v7();
        let name_b = custom_enrichment_feed_filename(id_b);
        write_file_atomic(
            jobs_dir.path(),
            &name_b,
            &mk_doc("cust-b", "custom-b", vec![mk_entry("203.0.113.2", "custom-b")]),
        )
        .unwrap();
        let ptr4 = publish_enrichment_feeds_to_object_store(
            &store,
            jobs_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now,
        )
        .expect("gen 4 jobs publish with stale hydrated ioc_lists.json");
        assert_eq!(
            ptr4.ioc_lists_json, ptr3.ioc_lists_json,
            "stale hydrated ioc_lists.json on jobs pod MUST NOT overwrite newer v2 in object store"
        );
        assert!(ptr4.custom_ioc_files.contains_key(&name_a));
        assert!(ptr4.custom_ioc_files.contains_key(&name_b));
        let merged4: NanoIocFeedDoc = serde_json::from_slice(
            &store
                .get_optional(&ptr4.merged_ioc_json.as_ref().unwrap().key)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let inds4: BTreeSet<&str> = merged4.entries.iter().map(|e| e.indicator.as_str()).collect();
        assert_eq!(
            inds4,
            BTreeSet::from([
                "198.51.100.1",
                "198.51.100.10",
                "198.51.100.11",
                "203.0.113.1",
                "203.0.113.2"
            ]),
            "merged ioc.json must contain platform + v2 ioc_lists + custom_a + custom_b"
        );

        // 5. Explicit removal of custom_a from a fresh pod deletes ONLY custom_a while keeping siblings.
        let removals = BTreeSet::from([name_a.clone()]);
        let ptr5 = publish_enrichment_feeds_to_object_store_with_removals(
            &store,
            verifier_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            &removals,
            now,
        )
        .expect("gen 5 explicit removal of custom_a");
        assert!(!ptr5.custom_ioc_files.contains_key(&name_a), "custom_a must be explicitly removed");
        assert!(ptr5.custom_ioc_files.contains_key(&name_b), "custom_b must survive removal of custom_a");
        assert_eq!(ptr5.ioc_lists_json, ptr4.ioc_lists_json);
        let merged5: NanoIocFeedDoc = serde_json::from_slice(
            &store
                .get_optional(&ptr5.merged_ioc_json.as_ref().unwrap().key)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let inds5: BTreeSet<&str> = merged5.entries.iter().map(|e| e.indicator.as_str()).collect();
        assert_eq!(
            inds5,
            BTreeSet::from([
                "198.51.100.1",
                "198.51.100.10",
                "198.51.100.11",
                "203.0.113.2"
            ])
        );
    }

    #[test]
    fn p2_16_p2_17_multi_replica_stale_snap_is_not_resurrected_and_ip_geo_withdraw_preserves_siblings() {
        let store = InMemoryFeedObjectStore::default();
        let pod_a = tempfile::tempdir().unwrap();
        let pod_b = tempfile::tempdir().unwrap();
        let now = Utc::now();

        let mk_snap_bytes = |slug: &str, slot: crate::enrichment::bulk_feed::BulkFeedSlot| {
            let mut b = crate::enrichment::bulk_feed::BulkIpCidrSnapBuilder::new(
                slug,
                "spur",
                slot,
                (slot == crate::enrichment::bulk_feed::BulkFeedSlot::IpGeo)
                    .then_some(crate::enrichment::bulk_feed::BulkFeedSlot::IpGeo),
                vec!["src_endpoint".to_string()],
                now.timestamp_millis(),
                (now + chrono::Duration::days(7)).timestamp_millis(),
            );
            let mut fields = BTreeMap::new();
            fields.insert(
                "country".to_string(),
                crate::enrichment::bulk_feed::IpFeedValue::Str("US".to_string()),
            );
            b.add_ip_or_cidr("198.51.100.0/24", fields).unwrap();
            b.build().encode_zstd().unwrap()
        };

        let geo_bytes = mk_snap_bytes("spur_ctx", crate::enrichment::bulk_feed::BulkFeedSlot::IpGeo);
        let ctx_bytes = mk_snap_bytes("spur_ctx", crate::enrichment::bulk_feed::BulkFeedSlot::IpContext);
        let ctx_name = bulk_ip_context_snap_filename("spur_ctx");
        let ioc_name = bulk_ioc_feed_filename("spur_ctx");
        let ioc_bytes = serde_json::to_vec(&NanoIocFeedDoc {
            revision: "1".to_string(),
            provider: "spur_ctx".to_string(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: Some("spur_ctx".to_string()),
            key_type: Some("ip".to_string()),
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["spur_ctx".to_string()],
            entries: Vec::new(),
        })
        .unwrap();

        // 1. Pod A publishes ip_geo.snap + ip_context_spur_ctx.snap + bulk_ioc_spur_ctx.json.
        write_file_atomic(pod_a.path(), BULK_IP_GEO_SNAP_FILENAME, &geo_bytes).unwrap();
        write_file_atomic(pod_a.path(), &ctx_name, &ctx_bytes).unwrap();
        write_file_atomic(pod_a.path(), &ioc_name, &ioc_bytes).unwrap();

        let ptr1 = publish_enrichment_feeds_to_object_store(
            &store,
            pod_a.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now,
        )
        .expect("gen 1 publish");
        assert!(ptr1.ip_geo_snap.is_some());
        assert!(
            ptr1.ip_geo_snap.as_ref().unwrap().hard_expiry.is_some(),
            "hard_expiry must be extracted from NANOIPC1 header"
        );
        assert!(ptr1.ip_context_snaps.contains_key(&ctx_name));
        assert!(ptr1.bulk_ioc_files.contains_key(&ioc_name));

        // 2. P2-17: Pod B withdraws ONLY ip_geo.snap (e.g. replaces_slot toggled off).
        //    ip_context_spur_ctx.snap and bulk_ioc_spur_ctx.json MUST stay published!
        let removals = BTreeSet::from([BULK_IP_GEO_SNAP_FILENAME.to_string()]);
        let ptr2 = publish_enrichment_feeds_to_object_store_with_removals(
            &store,
            pod_b.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            &removals,
            now,
        )
        .expect("gen 2 ip_geo-only withdraw");
        assert!(ptr2.ip_geo_snap.is_none(), "ip_geo.snap must be withdrawn");
        assert!(
            ptr2.ip_context_snaps.contains_key(&ctx_name),
            "P2-17: ip_context snap must remain intact"
        );
        assert!(
            ptr2.bulk_ioc_files.contains_key(&ioc_name),
            "P2-17: bulk_ioc file must remain intact"
        );

        // 3. P2-16: Pod A STILL has the old local ip_geo.snap on disk from gen 1!
        //    When Pod A publishes an unrelated overlay, stale-vs-hydrated pointer check MUST
        //    remove the stale local ip_geo.snap instead of resurrecting it in object storage!
        assert!(pod_a.path().join(BULK_IP_GEO_SNAP_FILENAME).is_file());
        let ptr3 = publish_enrichment_feeds_to_object_store(
            &store,
            pod_a.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 1,
                feed_hard_expiries: BTreeMap::new(),
                preserve_existing_platform_artifacts: true,
            },
            now,
        )
        .expect("gen 3 pod A publish");
        assert!(
            ptr3.ip_geo_snap.is_none(),
            "P2-16: pod A MUST NOT resurrect Pod B's withdrawn ip_geo.snap"
        );
        assert!(
            !pod_a.path().join(BULK_IP_GEO_SNAP_FILENAME).exists(),
            "stale local ip_geo.snap must be cleaned up on Pod A"
        );
        assert!(ptr3.ip_context_snaps.contains_key(&ctx_name));
    }
}
