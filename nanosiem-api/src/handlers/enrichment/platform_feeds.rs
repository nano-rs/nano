// SPDX-License-Identifier: AGPL-3.0-or-later

//! nano's signed platform feed bundle (NAN-4948; status contract from main's
//! NAN-4759).
//!
//! IPinfo Lite geo/ASN, ThreatFox and the Tor exit list are loaded from ONE
//! signed bundle nano publishes, into the ClickHouse tables the ingest-time
//! dictionaries read. The jobs leader checks for a new bundle on a schedule
//! (`platform_enrichment::consumer`); these endpoints report what is installed,
//! run a check now, and import a bundle file for air-gapped installs.
//!
//! | Method | Path                                     | Permission              |
//! |--------|------------------------------------------|-------------------------|
//! | GET    | `/api/enrichment/platform-feeds`         | `enrichments:view`      |
//! | POST   | `/api/enrichment/platform-feeds/check`   | `enrichments:configure` |
//! | POST   | `/api/enrichment/platform-feeds/import`  | `enrichments:configure` |
//!
//! The status body ([`FeedsStatus`]) keeps main's fields (`available`,
//! `installed`, `bundle_sha256`, `source`, `installed_at`, `stale_after_days`,
//! `feeds[]`, `notice`) so main's marketplace PlatformFeedsCard reads it
//! unchanged; the remaining fields are additive. A refused or failed check
//! never removes the installed bundle: it shows in `last_check_status` /
//! `last_error`.

use std::sync::Arc;

use axum::{
    extract::{Multipart, State},
    http::StatusCode,
    Extension, Json,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, ENRICHMENT_SYNCED};
use nanosiem_core::auth::permissions;
use nanosiem_core::platform_enrichment::consumer::{
    ConsumerConfig, ConsumerError, Outcome, PlatformFeedConsumer, MAX_CONTAINER_BYTES,
};
use nanosiem_core::platform_enrichment::loader::ClickHouseLoader;
use nanosiem_core::platform_enrichment::state::{FeedsStatus, StateRepository};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use utoipa::ToSchema;

use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Upload body bound of the import route: the container bound plus multipart
/// framing.
pub const PLATFORM_FEED_IMPORT_BODY_LIMIT: usize = MAX_CONTAINER_BYTES as usize + 1024 * 1024;

/// The consumer, built from the app's pools and the environment.
pub(crate) fn consumer(state: &AppState) -> PlatformFeedConsumer {
    PlatformFeedConsumer::new(
        StateRepository::new(state.pool.clone()),
        ClickHouseLoader::new(
            state.dual_pool.clickhouse().clone(),
            state.dual_pool.clickhouse_admin().clone(),
        ),
        ConsumerConfig::from_env(!state.config.egress_jobs_enabled()),
    )
}

struct RemoveOnDrop(std::path::PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Result of a check or import.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformFeedInstallResponse {
    /// `installed` (with the sequence and rows loaded per feed) or `current`.
    pub result: Outcome,
    pub status: FeedsStatus,
}

/// Accepted check.
#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformFeedCheckAccepted {
    /// The check runs in the background; poll the status endpoint
    /// (`last_check_status` is `checking` until it ends).
    pub accepted: bool,
}

/// Minimum spacing of check / import requests per principal (user or API
/// key). The install lease already allows one in flight deployment-wide; this
/// stops one caller from hammering the endpoints (NAN-4948 review P2).
const PER_PRINCIPAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

static LAST_REQUEST: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(Default::default);

/// Per-principal limiter for the mutating platform feed endpoints.
fn rate_limit(auth: &AuthContext, endpoint: &str) -> Result<(), ApiError> {
    let principal = match auth.api_key_id {
        Some(key) => format!("{endpoint}:key:{key}"),
        None => format!("{endpoint}:user:{}", auth.user_id()),
    };
    let now = std::time::Instant::now();
    let mut last = LAST_REQUEST.lock().unwrap_or_else(|p| p.into_inner());
    last.retain(|_, at| now.duration_since(*at) < PER_PRINCIPAL_INTERVAL);
    if last.contains_key(&principal) {
        return Err(ApiError::TooManyRequests(format!(
            "Wait {}s between platform feed {endpoint} requests",
            PER_PRINCIPAL_INTERVAL.as_secs()
        )));
    }
    last.insert(principal, now);
    Ok(())
}

fn consumer_error(error: ConsumerError) -> ApiError {
    match error {
        ConsumerError::Refused(_) => ApiError::BadRequest(error.to_string()),
        ConsumerError::Busy => ApiError::Conflict(error.to_string()),
        ConsumerError::Disabled => ApiError::BadRequest(error.to_string()),
        ConsumerError::Fetch(_) => ApiError::ServiceUnavailable(error.to_string()),
        ConsumerError::Install(_) => {
            tracing::warn!(%error, "platform feed install failed");
            ApiError::InternalError("Feed bundle install failed; the installed bundle is kept".to_string())
        }
    }
}

/// Subdirectory under `<NANO_OCSF_DATA_DIR>` where extracted `.nanfeed`
/// enrichment artifacts (`ipinfo.mmdb`, `ioc.json`, `NOTICE.txt`,
/// `bundle_manifest.json`) are atomically persisted for `nano-spool`'s
/// hot-reloading `IngestEnricher` (`NEW-P1-9c`).
pub const NANO_ENRICHMENT_FEEDS_SUBDIR: &str = "enrichment_feeds";

/// Resolve the target directory for extracted `.nanfeed` enrichment artifacts
/// in `nanostore` mode (`NAN-6063` / `W10-P1-3a` / `D30-7`).
///
/// Precedence (highest wins, empty/whitespace values ignored):
/// 1. `NANO_ENRICHMENT_FEEDS_DIR` — primary writable enrichment-feeds volume mount
///    (supports Single-VM and Multi-VM `:ro` `NANO_OCSF_DATA_DIR` deployments).
/// 2. `NANO_OCSF_ENRICHMENT_FEEDS_DIR` — legacy alias for the writable feeds dir.
/// 3. Parent directory of `NANO_OCSF_IPINFO_MMDB` (when non-empty with a valid parent).
/// 4. Parent directory of `NANO_OCSF_IOC_JSON` (when non-empty with a valid parent).
/// 5. `<PLATFORM_FEEDS_WORK_DIR>/extracted` — private leader extract/publish staging dir
///    so the leader never races with `MultiVmCatalogState`'s 30s read-only mirror into
///    `NANO_ENRICHMENT_FEEDS_CACHE_DIR` (Opus 5.5 MEDIUM #2).
/// 6. `NANO_ENRICHMENT_FEEDS_CACHE_DIR` — ephemeral writable `emptyDir` cache fallback.
/// 7. Fallback: `<data_dir>/enrichment_feeds`.
pub(crate) fn resolve_nano_enrichment_feeds_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    let feeds_dir = std::env::var("NANO_ENRICHMENT_FEEDS_DIR").ok();
    let legacy_feeds_dir = std::env::var("NANO_OCSF_ENRICHMENT_FEEDS_DIR").ok();
    let ipinfo_mmdb = std::env::var("NANO_OCSF_IPINFO_MMDB").ok();
    let ioc_json = std::env::var("NANO_OCSF_IOC_JSON").ok();
    let work_dir = std::env::var("PLATFORM_FEEDS_WORK_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cache_dir = std::env::var("NANO_ENRICHMENT_FEEDS_CACHE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolved = resolve_nano_enrichment_feeds_dir_from(
        data_dir,
        feeds_dir.as_deref(),
        legacy_feeds_dir.as_deref(),
        ipinfo_mmdb.as_deref(),
        ioc_json.as_deref(),
    );
    let fallback = data_dir.join(NANO_ENRICHMENT_FEEDS_SUBDIR);
    if resolved == fallback {
        if let Some(work) = work_dir {
            return std::path::PathBuf::from(work).join("extracted");
        }
        if let Some(cache) = cache_dir {
            return std::path::PathBuf::from(cache);
        }
    }
    resolved
}

/// Adapter exposing `nano_spool::storage::object_store::ObjectStore` (GCS, S3,
/// R2, RustFS, Azure, LocalFs) through `nanosiem_core::enrichment::nano_feeds::FeedObjectStore`.
pub(crate) struct NanoFeedObjectStoreAdapter(
    pub Arc<dyn nano_spool::storage::object_store::ObjectStore>,
);

impl nanosiem_core::enrichment::nano_feeds::FeedObjectStore for NanoFeedObjectStoreAdapter {
    fn head_size_optional(&self, key: &str) -> Result<Option<u64>, String> {
        match self.0.head(key) {
            Ok(meta) => Ok(Some(meta.size)),
            Err(nano_spool::storage::StorageError::NotFound { .. }) => Ok(None),
            Err(err) => Err(format!("object store head {key}: {err}")),
        }
    }

    fn get_optional(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        match self.0.get_all(key) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(nano_spool::storage::StorageError::NotFound { .. }) => Ok(None),
            Err(err) => Err(format!("object store get {key}: {err}")),
        }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<(), String> {
        self.0
            .put(key, data)
            .map(|_| ())
            .map_err(|err| format!("object store put {key}: {err}"))
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        self.0
            .delete(key)
            .map_err(|err| format!("object store delete {key}: {err}"))
    }

    fn list_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<nanosiem_core::enrichment::nano_feeds::FeedObjectMeta>, String> {
        self.0
            .list_prefix(prefix)
            .map(|items| {
                items
                    .into_iter()
                    .map(|m| nanosiem_core::enrichment::nano_feeds::FeedObjectMeta {
                        key: m.key,
                        last_modified_ms: m.last_modified_ms,
                    })
                    .collect()
            })
            .map_err(|err| format!("object store list {prefix}: {err}"))
    }
}

/// Build the shared Multi-VM object store from `NANO_COLD_TIER_*` / `NANO_OBJECT_STORE_*`
/// environment variables (returns `None` on NVMe-only single-VM installs).
pub(crate) fn build_enrichment_object_store_from_env(
) -> Option<Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>> {
    let cfg = match nano_spool::storage::object_store::ColdTierConfig::from_lookup(|key| {
        if key == "NANO_COLD_TIER_URI" {
            std::env::var(key)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    std::env::var("NANO_OCSF_OBJECT_STORE_URI")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                })
                .or_else(|| {
                    std::env::var("NANO_OBJECT_STORE_URI")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                })
        } else if key == "NANO_COLD_TIER_PREFIX" {
            std::env::var(key)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    std::env::var("NANO_OBJECT_STORE_PREFIX")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                })
        } else {
            std::env::var(key).ok()
        }
    }) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Invalid object-store configuration for enrichment feeds; falling back to local dir only"
            );
            return None;
        }
    };
    if !cfg.is_enabled() {
        return None;
    }
    match cfg.build_object_store() {
        Ok(Some(store)) => Some(Arc::new(NanoFeedObjectStoreAdapter(store))),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed building enrichment feeds object store; falling back to local dir only"
            );
            None
        }
    }
}

/// Serialize publication of extracted feeds to `enrichment_feeds/pointer.json`
/// under a PostgreSQL session advisory lock (`ENRICHMENT_FEEDS_PUBLISH_LOCK_ID`)
/// so concurrent `api` overlay updates and `jobs` platform bundle installs never clobber.
pub(crate) async fn publish_nano_enrichment_feeds_locked(
    pool: &sqlx::PgPool,
    store: &Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>,
    out_dir: &std::path::Path,
    input: nanosiem_core::enrichment::nano_feeds::PublishEnrichmentFeedsInput,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<nanosiem_core::enrichment::nano_feeds::EnrichmentFeedPointer, String> {
    use nanosiem_core::enrichment::nano_feeds::{
        publish_enrichment_feeds_to_object_store, ENRICHMENT_FEEDS_PUBLISH_LOCK_ID,
    };
    use nanosiem_core::platform_enrichment::consumer::InstallLease;

    let lease = InstallLease::acquire_lock(pool, ENRICHMENT_FEEDS_PUBLISH_LOCK_ID)
        .await
        .map_err(|e| format!("acquire enrichment publish lock: {e}"))?;
    let store_owned = Arc::clone(store);
    let out_dir_owned = out_dir.to_path_buf();
    let res = tokio::task::spawn_blocking(move || {
        publish_enrichment_feeds_to_object_store(store_owned.as_ref(), &out_dir_owned, &input, now)
    })
    .await
    .map_err(|e| format!("enrichment object-store publish worker failed: {e}"))?;
    lease.release().await;
    res
}

/// Keep the legacy `enrichment_sources` row for `ipinfo_lite` aligned with
/// platform-feed installs & hard-expiry withdrawals so legacy enrichment views stay accurate.
async fn sync_ipinfo_enrichment_source_row(
    pool: &sqlx::PgPool,
    active: bool,
    record_count: u64,
    now: chrono::DateTime<chrono::Utc>,
) {
    let res = if active {
        sqlx::query(
            "UPDATE enrichment_sources
             SET enabled = true,
                 last_sync_at = $1,
                 last_sync_status = 'success',
                 last_sync_error = NULL,
                 record_count = $2,
                 updated_at = NOW()
             WHERE id = 'ipinfo_lite' OR source_type = 'ipinfo_lite'",
        )
        .bind(now)
        .bind(i64::try_from(record_count).unwrap_or(i64::MAX))
        .execute(pool)
        .await
    } else {
        sqlx::query(
            "UPDATE enrichment_sources
             SET enabled = false,
                 last_sync_status = 'expired',
                 updated_at = NOW()
             WHERE id = 'ipinfo_lite' OR source_type = 'ipinfo_lite'",
        )
        .execute(pool)
        .await
    };
    if let Err(err) = res {
        tracing::debug!(
            error = %err,
            active,
            "Best-effort enrichment_sources sync for ipinfo_lite skipped"
        );
    }
}

/// Default scheduled check interval for NanoStore platform feeds (6 hours) unless
/// `PLATFORM_FEEDS_POLL_SECS` is explicitly configured.
const NANO_PLATFORM_FEEDS_DEFAULT_POLL_SECS: u64 = 6 * 3600;
/// Retry interval after a transient online check failure (15 minutes).
const NANO_PLATFORM_FEEDS_RETRY_SECS: u64 = 15 * 60;
/// Hard-expiry withdrawal reconciliation cadence (5 minutes; runs in air-gap mode too).
const NANO_PLATFORM_FEEDS_EXPIRY_RECONCILE_SECS: u64 = 300;
/// Initial boot stagger before the first online check after leader election (15 seconds).
const NANO_PLATFORM_FEEDS_INITIAL_DELAY_SECS: u64 = 15;

pub(crate) fn resolve_nano_platform_feeds_poll_interval(
    config: &ConsumerConfig,
    env_override: Option<&str>,
) -> std::time::Duration {
    if env_override.is_some_and(|v| !v.trim().is_empty()) {
        config.poll_interval
    } else {
        std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_DEFAULT_POLL_SECS)
    }
}

pub(crate) fn resolve_nano_enrichment_feeds_dir_from(
    data_dir: &std::path::Path,
    enrichment_feeds_dir: Option<&str>,
    legacy_ocsf_enrichment_feeds_dir: Option<&str>,
    ipinfo_mmdb_path: Option<&str>,
    ioc_json_path: Option<&str>,
) -> std::path::PathBuf {
    for explicit in [enrichment_feeds_dir, legacy_ocsf_enrichment_feeds_dir]
        .into_iter()
        .flatten()
    {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed);
        }
    }
    for file_path in [ipinfo_mmdb_path, ioc_json_path].into_iter().flatten() {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            if let Some(parent) = std::path::Path::new(trimmed).parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.to_path_buf();
                }
            }
        }
    }
    data_dir.join(NANO_ENRICHMENT_FEEDS_SUBDIR)
}

/// Summary of artifacts extracted and atomically persisted from a verified
/// `.nanfeed` container for `nano-spool`'s hot-reloading `IngestEnricher`.
#[derive(Debug, Clone)]
pub(crate) struct ExtractedNanfeedArtifacts {
    pub mmdb_written: bool,
    pub mmdb_bytes: usize,
    pub ioc_written: bool,
    pub ioc_entries: u64,
    pub per_feed_loaded: std::collections::BTreeMap<String, u64>,
    pub feeds: std::collections::BTreeMap<String, nanosiem_core::platform_enrichment::state::FeedInstall>,
    pub output_dir: std::path::PathBuf,
}

#[derive(Debug, Serialize)]
struct NanoIocJsonEntry {
    indicator: String,
    ioc_type: String,
    provider: String,
    threat_type: String,
    confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    malware: Option<String>,
}

/// Atomically persist `bytes` to `dir/<filename>` via a unique sibling temp
/// file + `sync_all` + `rename` so `nano-spool`'s `EnrichmentFeedReloader`
/// never observes a partially written `ipinfo.mmdb` or `ioc.json`.
fn write_file_atomic(
    dir: &std::path::Path,
    filename: &str,
    bytes: &[u8],
) -> std::io::Result<std::path::PathBuf> {
    nanosiem_core::enrichment::nano_feeds::write_file_atomic(dir, filename, bytes)
}

#[derive(Debug)]
enum ExtractNanfeedError {
    FormatRegression {
        feed_id: String,
        display_name: String,
        kind: nanosiem_core::system_health::FeedKind,
        regression: nanosiem_core::system_health::FormatRegression,
    },
    Other(String),
}

impl ExtractNanfeedError {
    fn into_message(self) -> String {
        match self {
            Self::FormatRegression {
                feed_id,
                regression,
                ..
            } => {
                format!("feed bundle refused ({feed_id}): {}", regression.reason)
            }
            Self::Other(msg) => msg,
        }
    }
}

/// Extract a verified `NANPFB01` payload (already opened via
/// `payload::open_verified` so every read comes from the exact inode that was
/// hashed and signature-checked) into `out_dir`:
/// - `ipinfo.mmdb`: raw IPinfo Lite MMDB bytes (when present and unexpired)
/// - `ioc.json`: JSON envelope matching `nano_spool::ingest::load_ioc_json_file`
/// - `NOTICE.txt`: signed redistribution notice
/// - `bundle_manifest.json`: provenance metadata for live operators & status checks
#[allow(dead_code)]
pub(crate) fn extract_verified_nanfeed_to_dir(
    file: Arc<std::fs::File>,
    verified: &nanosiem_core::platform_enrichment::portable::VerifiedBundle,
    out_dir: &std::path::Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ExtractedNanfeedArtifacts, String> {
    extract_verified_nanfeed_to_dir_detailed(file, verified, out_dir, now)
        .map_err(ExtractNanfeedError::into_message)
}

fn extract_verified_nanfeed_to_dir_detailed(
    file: Arc<std::fs::File>,
    verified: &nanosiem_core::platform_enrichment::portable::VerifiedBundle,
    out_dir: &std::path::Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ExtractedNanfeedArtifacts, ExtractNanfeedError> {
    use nanosiem_core::platform_enrichment::payload;

    let d = verified.descriptor();
    let secs = payload::sections(&file, verified)
        .map_err(|e| ExtractNanfeedError::Other(format!("feed payload sections invalid: {e}")))?;

    extract_sections_to_dir_detailed(file, secs, d, out_dir, now)
}

/// Core extractor shared by [`extract_verified_nanfeed_to_dir`] and direct
/// `NANPFB01` unit tests. Validates per-feed format-regression guards BEFORE
/// mutating any artifact on disk, then atomically persists `ipinfo.mmdb`,
/// `ioc.json`, `NOTICE.txt`, and `bundle_manifest.json` into `out_dir`.
#[allow(dead_code)]
pub(crate) fn extract_sections_to_dir(
    file: Arc<std::fs::File>,
    secs: nanosiem_core::platform_enrichment::payload::Sections,
    d: &nanosiem_core::platform_enrichment::portable::Descriptor,
    out_dir: &std::path::Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ExtractedNanfeedArtifacts, String> {
    extract_sections_to_dir_detailed(file, secs, d, out_dir, now)
        .map_err(ExtractNanfeedError::into_message)
}

fn extract_sections_to_dir_detailed(
    file: Arc<std::fs::File>,
    secs: nanosiem_core::platform_enrichment::payload::Sections,
    d: &nanosiem_core::platform_enrichment::portable::Descriptor,
    out_dir: &std::path::Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ExtractedNanfeedArtifacts, ExtractNanfeedError> {
    use nanosiem_core::platform_enrichment::payload;
    use nanosiem_core::platform_enrichment::state::FeedInstall;
    use std::collections::{BTreeMap, BTreeSet};

    let active_feeds: BTreeSet<&str> = d
        .feeds
        .iter()
        .filter(|(_, entry)| entry.hard_expiry > now)
        .map(|(id, _)| id.as_str())
        .collect();
    if d.feeds.is_empty() || active_feeds.is_empty() {
        return Err(ExtractNanfeedError::Other(
            "feed bundle refused: every feed in the bundle has passed hard expiry".to_string(),
        ));
    }

    let mut per_feed_loaded: BTreeMap<String, u64> = BTreeMap::new();
    let mut feeds: BTreeMap<String, FeedInstall> = BTreeMap::new();

    // 1. Read & validate ALL payload sections into memory BEFORE mutating any
    //    file on disk (`ipinfo.mmdb`, `platform_ioc.json`, `ioc.json`, `NOTICE.txt`)
    //    so a format-regression refusal leaves every last-known-good artifact
    //    completely untouched.
    let mmdb_bytes_opt = if secs.mmdb_len > 0 && active_feeds.contains("ipinfo_lite") {
        let bytes = payload::read_mmdb(&file, &secs).map_err(|e| {
            ExtractNanfeedError::Other(format!("failed reading IPinfo MMDB section: {e}"))
        })?;
        Some(bytes)
    } else {
        None
    };

    // Guard active ipinfo_lite against silently dropping from >0 bytes to empty.
    if active_feeds.contains("ipinfo_lite") && mmdb_bytes_opt.is_none() {
        let prev_mmdb_bytes = std::fs::metadata(out_dir.join("ipinfo.mmdb"))
            .map(|m| m.len())
            .unwrap_or(0);
        if let nanosiem_core::system_health::FormatGuardVerdict::PreserveLastGood(reg) =
            nanosiem_core::system_health::check_feed_format_regression(
                nanosiem_core::system_health::FormatGuardInput {
                    feed_id: "ipinfo.mmdb",
                    previous_good_rows: prev_mmdb_bytes,
                    observed_raw_records: 0,
                    observed_valid_rows: 0,
                    schema_error: None,
                    allow_empty_withdrawal: false,
                    now,
                },
            )
        {
            nanosiem_core::system_health::global_feed_freshness_tracker()
                .record_format_regression(
                    "IPinfo Lite",
                    nanosiem_core::system_health::FeedKind::GeoIp,
                    reg.clone(),
                );
            return Err(ExtractNanfeedError::FormatRegression {
                feed_id: "ipinfo.mmdb".to_string(),
                display_name: "IPinfo Lite".to_string(),
                kind: nanosiem_core::system_health::FeedKind::GeoIp,
                regression: reg,
            });
        }
    }

    // Stream IOC rows from the verified inode, tracking BOTH raw rows (before
    // indicator validation) and valid rows per source so a column/format regression
    // producing empty indicators is caught per feed.
    let mut raw_ioc_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut ioc_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut ioc_entries: Vec<NanoIocJsonEntry> = Vec::new();
    if secs.ioc_len > 0 {
        let mut reader = payload::ioc_rows(Arc::clone(&file), &secs);
        while let Some(row) = reader.next_row().map_err(|e| {
            ExtractNanfeedError::Other(format!("failed reading IOC section row: {e}"))
        })? {
            if !d.feeds.contains_key(&row.source_id) {
                return Err(ExtractNanfeedError::Other(format!(
                    "feed payload contains IOC row for undeclared feed '{}'",
                    row.source_id
                )));
            }
            if !active_feeds.contains(row.source_id.as_str()) {
                continue;
            }
            *raw_ioc_counts.entry(row.source_id.clone()).or_insert(0) += 1;
            let indicator = row.ioc_value.trim();
            let ioc_type = row.ioc_type.trim();
            if indicator.is_empty() || ioc_type.is_empty() {
                continue;
            }
            *ioc_counts.entry(row.source_id.clone()).or_insert(0) += 1;
            let threat_type = {
                let trimmed = row.threat_type.trim();
                if trimmed.is_empty() {
                    "ioc".to_string()
                } else {
                    trimmed.to_string()
                }
            };
            let malware = {
                let trimmed = row.malware.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            };
            ioc_entries.push(NanoIocJsonEntry {
                indicator: indicator.to_string(),
                ioc_type: ioc_type.to_string(),
                provider: row.source_id,
                threat_type,
                confidence: row.confidence_level.clamp(0, 100) as u8,
                malware,
            });
        }
    }

    let has_ioc_feed = d.feeds.keys().any(|id| id != "ipinfo_lite");
    let active_ioc_feeds: Vec<&String> = d
        .feeds
        .keys()
        .filter(|id| id.as_str() != "ipinfo_lite" && active_feeds.contains(id.as_str()))
        .collect();
    let any_active_ioc_feed = !active_ioc_feeds.is_empty();
    let ioc_entry_count = ioc_entries.len() as u64;
    let total_raw_ioc_rows: u64 = raw_ioc_counts.values().copied().sum();

    if has_ioc_feed || !ioc_entries.is_empty() {
        let previous_by_source =
            nanosiem_core::enrichment::nano_feeds::inspect_json_feed_counts_by_source(
                &out_dir.join("platform_ioc.json"),
                now,
            );

        // Per-feed regression check: prevents a single broken upstream feed
        // (e.g. ThreatFox dropping from 100k -> 0) from being masked by healthy
        // sibling feeds (e.g. Tor exit nodes staying at 1,200).
        for source_id in &active_ioc_feeds {
            let prev_rows = previous_by_source.get(*source_id).copied().unwrap_or(0);
            let raw_rows = raw_ioc_counts.get(*source_id).copied().unwrap_or(0);
            let valid_rows = ioc_counts.get(*source_id).copied().unwrap_or(0);
            let feed_key = format!("platform_ioc:{source_id}");
            let display_name = format!("Platform IOC Feed ({source_id})");
            if let nanosiem_core::system_health::FormatGuardVerdict::PreserveLastGood(reg) =
                nanosiem_core::system_health::check_feed_format_regression(
                    nanosiem_core::system_health::FormatGuardInput {
                        feed_id: &feed_key,
                        previous_good_rows: prev_rows,
                        observed_raw_records: raw_rows,
                        observed_valid_rows: valid_rows,
                        schema_error: None,
                        allow_empty_withdrawal: false,
                        now,
                    },
                )
            {
                nanosiem_core::system_health::global_feed_freshness_tracker()
                    .record_format_regression(
                        &display_name,
                        nanosiem_core::system_health::FeedKind::Ioc,
                        reg.clone(),
                    );
                return Err(ExtractNanfeedError::FormatRegression {
                    feed_id: feed_key,
                    display_name,
                    kind: nanosiem_core::system_health::FeedKind::Ioc,
                    regression: reg,
                });
            }
        }

        // Aggregate regression check (covers hard-expiry withdrawal vs total wipe).
        let previous_good_rows = previous_by_source.values().copied().sum::<u64>();
        if let nanosiem_core::system_health::FormatGuardVerdict::PreserveLastGood(reg) =
            nanosiem_core::system_health::check_feed_format_regression(
                nanosiem_core::system_health::FormatGuardInput {
                    feed_id: "platform_ioc.json",
                    previous_good_rows,
                    observed_raw_records: total_raw_ioc_rows,
                    observed_valid_rows: ioc_entry_count,
                    schema_error: None,
                    // Intentional hard-expiry withdrawal is permitted when every IOC
                    // feed in the bundle has passed hard_expiry.
                    allow_empty_withdrawal: !any_active_ioc_feed,
                    now,
                },
            )
        {
            nanosiem_core::system_health::global_feed_freshness_tracker()
                .record_format_regression(
                    "Platform IOC Feeds",
                    nanosiem_core::system_health::FeedKind::Ioc,
                    reg.clone(),
                );
            return Err(ExtractNanfeedError::FormatRegression {
                feed_id: "platform_ioc.json".to_string(),
                display_name: "Platform IOC Feeds".to_string(),
                kind: nanosiem_core::system_health::FeedKind::Ioc,
                regression: reg,
            });
        }
    }

    // 2. All format-regression guards passed — now atomically persist artifacts.
    let mut mmdb_written = false;
    let mut mmdb_bytes_len = 0usize;
    if let Some(mmdb_bytes) = mmdb_bytes_opt {
        mmdb_bytes_len = mmdb_bytes.len();
        write_file_atomic(out_dir, "ipinfo.mmdb", &mmdb_bytes)
            .map_err(|e| ExtractNanfeedError::Other(format!("failed persisting ipinfo.mmdb: {e}")))?;
        mmdb_written = true;
    } else if d.feeds.contains_key("ipinfo_lite") && !active_feeds.contains("ipinfo_lite") {
        // Only remove ipinfo.mmdb when ipinfo_lite has passed hard_expiry (portable.rs:41).
        if let Err(err) = std::fs::remove_file(out_dir.join("ipinfo.mmdb")) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(ExtractNanfeedError::Other(format!(
                    "failed removing expired ipinfo.mmdb: {err}"
                )));
            }
        }
    }

    let mut ioc_written = false;
    if has_ioc_feed || !ioc_entries.is_empty() {
        let sha_prefix: String = d.payload.sha256.chars().take(12).collect();
        let revision = format!("nanfeed-seq-{}-{sha_prefix}", d.sequence);
        let platform_sources: Vec<String> = active_ioc_feeds.iter().map(|id| (*id).clone()).collect();
        let platform_doc = nanosiem_core::enrichment::nano_feeds::NanoIocFeedDoc {
            revision: revision.clone(),
            provider: "platform_feeds".to_string(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: None,
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: platform_sources,
            entries: ioc_entries
                .iter()
                .map(|e| nanosiem_core::enrichment::nano_feeds::NanoIocEntry {
                    indicator: e.indicator.clone(),
                    ioc_type: e.ioc_type.clone(),
                    provider: e.provider.clone(),
                    threat_type: e.threat_type.clone(),
                    confidence: e.confidence,
                    malware: e.malware.clone(),
                    tags: Vec::new(),
                    risk_score: Some(e.confidence),
                    first_seen_at: Some(now.to_rfc3339()),
                    last_seen_at: Some(now.to_rfc3339()),
                    expires_at: d
                        .feeds
                        .get(&e.provider)
                        .map(|f| f.hard_expiry.to_rfc3339()),
                    data: None,
                })
                .collect(),
        };
        let platform_encoded = serde_json::to_vec(&platform_doc).map_err(|e| {
            ExtractNanfeedError::Other(format!("failed serializing platform_ioc.json: {e}"))
        })?;
        write_file_atomic(out_dir, "platform_ioc.json", &platform_encoded).map_err(|e| {
            ExtractNanfeedError::Other(format!("failed persisting platform_ioc.json: {e}"))
        })?;

        nanosiem_core::enrichment::nano_feeds::rebuild_merged_ioc_json(out_dir, now).map_err(|e| {
            ExtractNanfeedError::Other(format!("failed rebuilding merged ioc.json: {e}"))
        })?;
        ioc_written = true;
        let tracker = nanosiem_core::system_health::global_feed_freshness_tracker();
        tracker.record_success(
            "platform_ioc.json",
            "Platform IOC Feeds",
            nanosiem_core::system_health::FeedKind::Ioc,
            ioc_entry_count,
            now,
        );
        for source_id in &active_ioc_feeds {
            tracker.record_success(
                &format!("platform_ioc:{source_id}"),
                &format!("Platform IOC Feed ({source_id})"),
                nanosiem_core::system_health::FeedKind::Ioc,
                ioc_counts.get(*source_id).copied().unwrap_or(0),
                now,
            );
        }
    }
    if mmdb_written {
        let mmdb_rows = d
            .feeds
            .get("ipinfo_lite")
            .map(|f| f.row_count)
            .unwrap_or(mmdb_bytes_len as u64);
        nanosiem_core::system_health::global_feed_freshness_tracker().record_success(
            "ipinfo.mmdb",
            "IPinfo Lite",
            nanosiem_core::system_health::FeedKind::GeoIp,
            mmdb_rows,
            now,
        );
    }

    // 3. Persist required third-party NOTICE attribution and manifest metadata.
    write_file_atomic(out_dir, "NOTICE.txt", d.notice.as_bytes())
        .map_err(|e| ExtractNanfeedError::Other(format!("failed persisting NOTICE.txt: {e}")))?;

    for (feed_id, entry) in &d.feeds {
        let active = active_feeds.contains(feed_id.as_str());
        let actual_loaded = if !active {
            0
        } else if feed_id == "ipinfo_lite" {
            if mmdb_written {
                entry.row_count
            } else {
                0
            }
        } else {
            ioc_counts.get(feed_id).copied().unwrap_or(0)
        };
        per_feed_loaded.insert(feed_id.clone(), actual_loaded);
        feeds.insert(
            feed_id.clone(),
            FeedInstall {
                loaded: actual_loaded,
                active,
                detail: if active {
                    Some(format!("extracted to {}", out_dir.display()))
                } else {
                    Some("hard expiry passed; not extracted".to_string())
                },
            },
        );
    }

    let manifest = serde_json::json!({
        "format": d.format,
        "format_version": d.format_version,
        "sequence": d.sequence,
        "produced_at": d.produced_at,
        "installed_at": now,
        "payload_sha256": d.payload.sha256,
        "payload_bytes": d.payload.bytes,
        "artifacts": {
            "ipinfo_mmdb": mmdb_written.then_some("ipinfo.mmdb"),
            "ioc_json": ioc_written.then_some("ioc.json"),
            "notice": "NOTICE.txt",
        },
        "mmdb_bytes": mmdb_bytes_len,
        "ioc_entries": ioc_entry_count,
        "feeds": d.feeds.iter().map(|(id, entry)| {
            (id.clone(), serde_json::json!({
                "revision": entry.revision,
                "hard_expiry": entry.hard_expiry,
                "active": active_feeds.contains(id.as_str()),
                "loaded": per_feed_loaded.get(id).copied().unwrap_or(0),
            }))
        }).collect::<BTreeMap<_, _>>(),
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        ExtractNanfeedError::Other(format!("failed serializing bundle_manifest.json: {e}"))
    })?;
    write_file_atomic(out_dir, "bundle_manifest.json", &manifest_bytes).map_err(|e| {
        ExtractNanfeedError::Other(format!("failed persisting bundle_manifest.json: {e}"))
    })?;

    Ok(ExtractedNanfeedArtifacts {
        mmdb_written,
        mmdb_bytes: mmdb_bytes_len,
        ioc_written,
        ioc_entries: ioc_entry_count,
        per_feed_loaded,
        feeds,
        output_dir: out_dir.to_path_buf(),
    })
}

/// Build `FeedsStatus` cleanly in `nano-ocsf` mode from Postgres metadata + live
/// nanostore enrichment hit counts (zero ClickHouse calls).
pub(crate) fn build_nano_platform_feeds_status(
    row: Option<&nanosiem_core::platform_enrichment::state::StateRow>,
    hits: &nanosiem_search::nano_ocsf::stragglers::NanoEnrichmentHitStats,
    auto_update: bool,
    poll_interval: std::time::Duration,
    now: chrono::DateTime<chrono::Utc>,
) -> FeedsStatus {
    use nanosiem_core::platform_enrichment::consumer::next_check_at;
    use nanosiem_core::platform_enrichment::state::{build_status, StatusContext};

    let mut status = build_status(
        row,
        &StatusContext {
            auto_update,
            now,
        },
    );
    status.next_check_at = next_check_at(&status, poll_interval);
    // Surface observed nanostore enrichment hits on matching feeds when present.
    for feed in &mut status.feeds {
        if let Some(&hit_count) = hits.per_provider_hits.get(&feed.feed_id.to_ascii_lowercase()) {
            if feed.loaded.unwrap_or(0) == 0 && hit_count > 0 {
                feed.loaded = Some(hit_count);
            }
        }
    }
    status
}

/// Installed platform feeds and their freshness
#[utoipa::path(
    get,
    path = "/api/enrichment/platform-feeds",
    tag = "enrichment",
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Installed feed bundle, per-feed revision, age, hard expiry and activity, and the latest check", body = FeedsStatus),
        (status = 403, description = "Forbidden - missing permission"),
    )
)]
pub async fn get_platform_feeds(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<FeedsStatus>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;
    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        let config = ConsumerConfig::from_env(!state.config.egress_jobs_enabled());
        let row = StateRepository::new(state.pool.clone())
            .get()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("platform feed status: {e}")))?;
        let now = chrono::Utc::now();
        // Mythos f027: platform-feed hit stats read only the caller's tenant.
        let hits = if let Some(ref nano) = state.nano_ocsf {
            nano.for_tenant(auth.explicit_tenant_id())
                .enrichment_hit_stats(&auth.effective_viewer_scope(), now)
                .await
                .unwrap_or_default()
        } else {
            Default::default()
        };
        return Ok(Json(build_nano_platform_feeds_status(
            row.as_ref(),
            &hits,
            config.auto_update,
            config.poll_interval,
            now,
        )));
    }
    let status = consumer(&state)
        .status()
        .await
        .map_err(|e| ApiError::InternalError(format!("platform feed status: {e}")))?;
    Ok(Json(status))
}

fn object_store_has_sequence(
    store: Option<&Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>>,
    sequence: u64,
) -> bool {
    let Some(store) = store else {
        return false;
    };
    let Ok(Some(bytes)) =
        store.get_optional(nanosiem_core::enrichment::nano_feeds::ENRICHMENT_FEEDS_POINTER_KEY)
    else {
        return false;
    };
    let Ok(ptr) = serde_json::from_slice::<
        nanosiem_core::enrichment::nano_feeds::EnrichmentFeedPointer,
    >(&bytes) else {
        return false;
    };
    ptr.sequence == sequence && (ptr.ipinfo_mmdb.is_some() || ptr.merged_ioc_json.is_some())
}

/// Execute a real online platform-feed check & atomic extraction into `out_dir`
/// for `nanostore` mode (NAN-6080, D30-7), publish to the configured Multi-VM
/// object store (`enrichment_feeds/pointer.json`), sync `enrichment_sources`,
/// and notify `POST {NANO_OCSF_URL}/internal/enrichment/reload`.
pub(crate) async fn run_nano_platform_feed_check(
    consumer: &PlatformFeedConsumer,
    out_dir: &std::path::Path,
    nanostore_urls: &[String],
    internal_token: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Outcome, ConsumerError> {
    let object_store = build_enrichment_object_store_from_env();
    run_nano_platform_feed_check_with_store(
        consumer,
        out_dir,
        object_store.as_ref(),
        nanostore_urls,
        internal_token,
        now,
    )
    .await
}

pub(crate) async fn run_nano_platform_feed_check_with_store(
    consumer: &PlatformFeedConsumer,
    out_dir: &std::path::Path,
    object_store: Option<&Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>>,
    nanostore_urls: &[String],
    internal_token: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Outcome, ConsumerError> {
    use nanosiem_core::enrichment::nano_feeds::{
        notify_nanostore_enrichment_reload, shared_nanostore_http_client,
        sync_enrichment_feeds_from_object_store_to_dir, PublishEnrichmentFeedsInput,
    };
    use nanosiem_core::platform_enrichment::{
        consumer::{installed_descriptor, is_current},
        payload,
        state::{InstallReceipt, SOURCE_ONLINE},
    };

    let (release, channel) = consumer.fetch_current_release().await?;
    let d = &release.signed.descriptor;
    let existing = consumer
        .state_repo()
        .get()
        .await
        .map_err(|e| ConsumerError::Install(format!("database: {e}")))?;
    let installed = installed_descriptor(
        existing
            .as_ref()
            .and_then(|r| r.signed_descriptor.as_ref()),
    );
    let existing_feeds = existing
        .as_ref()
        .map(|r| r.feeds.clone())
        .unwrap_or_default();

    let manifest_present = out_dir.join("bundle_manifest.json").is_file();
    let store_clone = object_store.cloned();
    let seq_for_check = d.sequence;
    let remote_present = if store_clone.is_some() {
        tokio::task::spawn_blocking(move || {
            object_store_has_sequence(store_clone.as_ref(), seq_for_check)
        })
        .await
        .unwrap_or(false)
    } else {
        false
    };
    // On Multi-VM installs (object store configured), require the pointer in
    // object storage to match `d.sequence` so a pod with local files still
    // publishes them to GCS/S3 if not yet pushed; conversely, a Spot-restarted
    // leader with an empty `emptyDir` avoids re-downloading if GCS already has it.
    let artifacts_ready = if object_store.is_some() {
        remote_present
    } else {
        manifest_present
    };

    if is_current(installed.as_ref(), &existing_feeds, d, now) && artifacts_ready {
        if !manifest_present {
            if let Some(store) = object_store.cloned() {
                let out_dir_sync = out_dir.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || {
                    sync_enrichment_feeds_from_object_store_to_dir(
                        store.as_ref(),
                        &out_dir_sync,
                        None,
                        now,
                    )
                })
                .await;
            }
        }
        consumer
            .state_repo()
            .record_check("current", None, now)
            .await
            .map_err(|e| ConsumerError::Install(format!("database: {e}")))?;
        notify_nanostore_enrichment_reload(
            shared_nanostore_http_client(),
            nanostore_urls,
            internal_token,
        )
        .await;
        return Ok(Outcome::Current {
            sequence: d.sequence,
        });
    }

    if let Some(prev) = &installed {
        if d.sequence < prev.sequence {
            return Err(ConsumerError::Refused(format!(
                "published sequence {} is older than the installed {} (rollback)",
                d.sequence, prev.sequence
            )));
        }
    }
    if d.feeds.values().all(|f| f.hard_expiry <= now) {
        return Err(ConsumerError::Refused(
            "every feed in the published bundle has expired".to_string(),
        ));
    }

    let (dest, container_sha) = consumer.download_release_bundle(&release).await?;
    let _cleanup = RemoveOnDrop(dest.clone());

    let ring = consumer.key_ring().clone();
    let dest_for_verify = dest.clone();
    let (verified_file, verified) = tokio::task::spawn_blocking(move || {
        payload::open_verified(&dest_for_verify, &ring)
    })
    .await
    .map_err(|e| ConsumerError::Install(format!("feed verification worker failed: {e}")))??;

    if verified.signed() != &release.signed {
        return Err(ConsumerError::Refused(
            "downloaded bundle differs from the signed descriptor that announced it".to_string(),
        ));
    }
    verified.accept_after(installed.as_ref(), now)?;
    if verified.descriptor().produced_at > now + chrono::Duration::minutes(10) {
        return Err(ConsumerError::Refused(
            "bundle was produced in the future (check this host's clock)".to_string(),
        ));
    }

    let out_dir_owned = out_dir.to_path_buf();
    let verified_for_extract = verified.clone();
    let extract_res = tokio::task::spawn_blocking(move || {
        extract_verified_nanfeed_to_dir_detailed(
            verified_file,
            &verified_for_extract,
            &out_dir_owned,
            now,
        )
    })
    .await
    .map_err(|e| ConsumerError::Install(format!("feed extraction worker failed: {e}")))?;
    let extracted = match extract_res {
        Ok(ok) => ok,
        Err(ExtractNanfeedError::FormatRegression {
            feed_id,
            display_name,
            kind,
            regression,
        }) => {
            nanosiem_core::system_health::publish_format_regression_event(
                consumer.state_repo().pool(),
                &feed_id,
                &display_name,
                kind,
                &regression,
                "platform_feeds",
            )
            .await;
            return Err(ConsumerError::Refused(format!(
                "feed bundle refused ({feed_id}): {}",
                regression.reason
            )));
        }
        Err(ExtractNanfeedError::Other(e)) => {
            if e.starts_with("feed bundle refused:") {
                return Err(ConsumerError::Refused(e));
            } else {
                return Err(ConsumerError::Install(e));
            }
        }
    };

    // Publish extracted immutable blobs + atomic pointer.json to shared object storage
    // BEFORE recording `installed` in Postgres so a transient GCS/S3 error retries cleanly.
    if let Some(store) = object_store {
        let feed_hard_expiries: std::collections::BTreeMap<String, chrono::DateTime<chrono::Utc>> =
            d.feeds
                .iter()
                .map(|(id, entry)| (id.clone(), entry.hard_expiry))
                .collect();
        let ptr = publish_nano_enrichment_feeds_locked(
            consumer.state_repo().pool(),
            store,
            out_dir,
            PublishEnrichmentFeedsInput {
                sequence: d.sequence,
                feed_hard_expiries,
                preserve_existing_platform_artifacts: false,
            },
            now,
        )
        .await
        .map_err(|e| ConsumerError::Install(format!("publish enrichment feeds to object store: {e}")))?;
        tracing::info!(
            sequence = d.sequence,
            generation = ptr.generation,
            ipinfo_published = ptr.ipinfo_mmdb.is_some(),
            ioc_published = ptr.merged_ioc_json.is_some(),
            "Published platform enrichment feeds to shared object store"
        );
    }

    // Resolve any prior PG format-regression alerts only AFTER disk + object-store
    // publication succeeded.
    if extracted.ioc_written {
        nanosiem_core::system_health::resolve_format_regression_event(
            consumer.state_repo().pool(),
            "platform_ioc.json",
        )
        .await;
        for (feed_id, info) in &extracted.feeds {
            if feed_id != "ipinfo_lite" && info.active {
                nanosiem_core::system_health::resolve_format_regression_event(
                    consumer.state_repo().pool(),
                    &format!("platform_ioc:{feed_id}"),
                )
                .await;
            }
        }
    }
    if extracted.mmdb_written {
        nanosiem_core::system_health::resolve_format_regression_event(
            consumer.state_repo().pool(),
            "ipinfo.mmdb",
        )
        .await;
    }

    tracing::info!(
        sequence = d.sequence,
        channel = channel.as_str(),
        output_dir = %extracted.output_dir.display(),
        mmdb_written = extracted.mmdb_written,
        ioc_written = extracted.ioc_written,
        ioc_entries = extracted.ioc_entries,
        "Installed online platform feed bundle for nanostore IngestEnricher"
    );

    let ipinfo_active = extracted
        .feeds
        .get("ipinfo_lite")
        .is_some_and(|f| f.active);
    let ipinfo_records = extracted
        .per_feed_loaded
        .get("ipinfo_lite")
        .copied()
        .unwrap_or(0);

    let receipt = InstallReceipt {
        signed_descriptor: serde_json::to_value(verified.signed())
            .map_err(|e| ConsumerError::Install(e.to_string()))?,
        sequence: d.sequence,
        payload_sha256: d.payload.sha256.clone(),
        container_sha256: container_sha,
        source: SOURCE_ONLINE.to_string(),
        channel: channel.as_str().to_string(),
        installed_at: now,
        feeds: extracted.feeds,
    };
    consumer
        .state_repo()
        .record_install(&receipt, true)
        .await
        .map_err(|e| ConsumerError::Install(format!("database: {e}")))?;

    sync_ipinfo_enrichment_source_row(
        consumer.state_repo().pool(),
        ipinfo_active,
        ipinfo_records,
        now,
    )
    .await;

    let reloaded = notify_nanostore_enrichment_reload(
        shared_nanostore_http_client(),
        nanostore_urls,
        internal_token,
    )
    .await;
    tracing::debug!(
        reloaded,
        nodes = nanostore_urls.len(),
        "Notified nanostore enrichment reload after platform feed check"
    );

    Ok(Outcome::Installed {
        sequence: d.sequence,
        loaded: extracted.per_feed_loaded,
    })
}

/// Reconcile hard-expired platform feeds in `nanostore` mode (runs every 5 minutes
/// on the leader, INCLUDING in air-gap mode!).
///
/// Whenever any installed platform feed has passed `hard_expiry`:
/// 1. Removes expired artifacts from `out_dir` AND clears them in object-store
///    `enrichment_feeds/pointer.json` (when configured),
/// 2. Updates `platform_feed_state.feeds` in PostgreSQL (`active = false`) and
///    disables `enrichment_sources` for `ipinfo_lite` if expired,
/// 3. Fires best-effort `POST /internal/enrichment/reload` so all `nanostore-ingest`
///    pods immediately drop expired MMDB/IOC snapshots from memory.
pub(crate) async fn reconcile_nano_platform_feed_expiry(
    pool: &sqlx::PgPool,
    out_dir: &std::path::Path,
    object_store: Option<&Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>>,
    nanostore_urls: &[String],
    internal_token: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<String>, String> {
    use nanosiem_core::enrichment::nano_feeds::{
        notify_nanostore_enrichment_reload, remove_file_if_exists, shared_nanostore_http_client,
        withdraw_expired_feeds_from_object_store, ENRICHMENT_FEEDS_PUBLISH_LOCK_ID,
    };
    use nanosiem_core::platform_enrichment::consumer::{
        installed_descriptor, InstallLease, INSTALL_LOCK_ID,
    };

    let repo = StateRepository::new(pool.clone());
    let Some(row) = repo
        .get()
        .await
        .map_err(|e| format!("read platform_feed_state: {e}"))?
    else {
        return Ok(Vec::new());
    };
    let Some(descriptor) = installed_descriptor(row.signed_descriptor.as_ref()) else {
        return Ok(Vec::new());
    };

    let mut expired_active_ids: Vec<String> = Vec::new();
    let mut all_expired_ids: Vec<String> = Vec::new();
    for (feed_id, entry) in &descriptor.feeds {
        if entry.hard_expiry <= now {
            all_expired_ids.push(feed_id.clone());
            if row.feeds.get(feed_id).is_some_and(|f| f.active) {
                expired_active_ids.push(feed_id.clone());
            }
        }
    }
    if all_expired_ids.is_empty() {
        return Ok(Vec::new());
    }

    // Fast path: if PG already marked every expired feed inactive AND local/object-store
    // artifacts are already cleared, skip taking locks on steady-state 5m ticks.
    let local_mmdb_still_present =
        all_expired_ids.iter().any(|id| id == "ipinfo_lite") && out_dir.join("ipinfo.mmdb").is_file();
    if expired_active_ids.is_empty() && !local_mmdb_still_present && object_store.is_none() {
        return Ok(Vec::new());
    }

    let lease = match InstallLease::acquire_lock(pool, INSTALL_LOCK_ID).await {
        Ok(l) => l,
        Err(ConsumerError::Busy) => return Ok(Vec::new()),
        Err(err) => return Err(format!("acquire platform feed expiry lock: {err}")),
    };

    let mut withdrew_any = !expired_active_ids.is_empty() || local_mmdb_still_present;

    let withdraw_res: Result<(), String> = async {
        if let Some(store) = object_store {
            let pub_lease = InstallLease::acquire_lock(pool, ENRICHMENT_FEEDS_PUBLISH_LOCK_ID)
                .await
                .map_err(|e| format!("acquire enrichment publish lock for withdrawal: {e}"))?;
            let store_owned = Arc::clone(store);
            let dir_owned = out_dir.to_path_buf();
            let expired_clone = all_expired_ids.clone();
            let ptr_changed = tokio::task::spawn_blocking(move || {
                withdraw_expired_feeds_from_object_store(
                    store_owned.as_ref(),
                    &dir_owned,
                    &expired_clone,
                    now,
                )
            })
            .await
            .map_err(|e| format!("enrichment expiry withdrawal worker failed: {e}"))??;
            pub_lease.release().await;
            if ptr_changed.is_some() {
                withdrew_any = true;
            }
        } else {
            // Single-VM local-only withdrawal.
            let dir_owned = out_dir.to_path_buf();
            let expired_clone = all_expired_ids.clone();
            let local_removed = tokio::task::spawn_blocking(move || -> Result<bool, String> {
                let mut changed = false;
                if expired_clone.iter().any(|id| id == "ipinfo_lite") {
                    if remove_file_if_exists(&dir_owned.join("ipinfo.mmdb"))
                        .map_err(|e| format!("remove expired ipinfo.mmdb: {e}"))?
                    {
                        changed = true;
                    }
                }
                let ioc_expired: Vec<String> = expired_clone
                    .into_iter()
                    .filter(|id| id != "ipinfo_lite")
                    .collect();
                if !ioc_expired.is_empty() {
                    let dummy = nanosiem_core::enrichment::nano_feeds::InMemoryFeedObjectStore::new();
                    let _ = withdraw_expired_feeds_from_object_store(
                        &dummy,
                        &dir_owned,
                        &ioc_expired,
                        now,
                    )?;
                    changed = true;
                }
                Ok(changed)
            })
            .await
            .map_err(|e| format!("local expiry withdrawal worker failed: {e}"))??;
            if local_removed {
                withdrew_any = true;
            }
        }

        if !expired_active_ids.is_empty() {
            let mut updated_feeds = row.feeds.clone();
            for feed_id in &expired_active_ids {
                let entry = updated_feeds.entry(feed_id.clone()).or_default();
                entry.active = false;
                entry.detail = Some(
                    "Past its hard expiry: withdrawn from nanostore enrichment feeds.".to_string(),
                );
            }
            let feeds_json = serde_json::to_value(&updated_feeds)
                .map_err(|e| format!("serialize updated platform_feed_state.feeds: {e}"))?;
            sqlx::query(
                "UPDATE platform_feed_state SET feeds = $1, updated_at = NOW() WHERE id = TRUE",
            )
            .bind(feeds_json)
            .execute(pool)
            .await
            .map_err(|e| format!("update platform_feed_state after expiry withdrawal: {e}"))?;

            if expired_active_ids.iter().any(|id| id == "ipinfo_lite") {
                sync_ipinfo_enrichment_source_row(pool, false, 0, now).await;
            }
        }

        if withdrew_any {
            let reloaded = notify_nanostore_enrichment_reload(
                shared_nanostore_http_client(),
                nanostore_urls,
                internal_token,
            )
            .await;
            tracing::info!(
                expired_feeds = ?all_expired_ids,
                reloaded_nodes = reloaded,
                "Withdrew hard-expired platform enrichment feed(s) from nanostore"
            );
        }

        Ok(())
    }
    .await;

    lease.release().await;
    withdraw_res?;
    Ok(if withdrew_any {
        all_expired_ids
    } else {
        Vec::new()
    })
}

/// Spawn the leader-only NanoStore platform-feeds background task (D30-7):
/// 1. Runs `run_nano_platform_feed_check` ~15s after leader boot and every
///    `poll_interval` (default 6h; retry 15m on transient failure) when `auto_update = true`,
/// 2. Runs hard-expiry withdrawal reconciliation every 5 minutes (including in air-gap mode!).
pub(crate) fn spawn_nano_platform_feeds_leader_loop(
    state: &AppState,
    out_dir: std::path::PathBuf,
) -> tokio::task::JoinHandle<()> {
    let consumer = Arc::new(consumer(state));
    let pool = state.pool.clone();
    let fence = state.leader_fence.clone();
    let shutdown = state.shutdown_token();
    let poll_interval = resolve_nano_platform_feeds_poll_interval(
        consumer.config(),
        std::env::var("PLATFORM_FEEDS_POLL_SECS").ok().as_deref(),
    );
    let retry_interval =
        poll_interval.min(std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_RETRY_SECS));
    let auto_update = consumer.config().auto_update;
    let object_store = build_enrichment_object_store_from_env();

    tokio::spawn(async move {
        let mut next_online_check = auto_update.then(|| {
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_INITIAL_DELAY_SECS)
        });
        let mut expiry_ticker = tokio::time::interval_at(
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_EXPIRY_RECONCILE_SECS),
            std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_EXPIRY_RECONCILE_SECS),
        );
        expiry_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let online_sleep = async {
                match next_online_check {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                _ = online_sleep => {
                    if !fence.still_leader(&pool).await {
                        next_online_check = Some(tokio::time::Instant::now() + retry_interval);
                        continue;
                    }
                    if !nanosiem_core::settings::DeveloperSettingsRepository::new(pool.clone())
                        .is_enrichment_sync_scheduler_enabled()
                        .await
                        .unwrap_or(true)
                    {
                        tracing::debug!("Leader nanostore platform feed check skipped: enrichment_sync_scheduler_enabled=false");
                        next_online_check = Some(
                            tokio::time::Instant::now()
                                + std::time::Duration::from_secs(NANO_PLATFORM_FEEDS_EXPIRY_RECONCILE_SECS),
                        );
                        continue;
                    }
                    let nanostore_urls = nanosiem_core::enrichment::nano_feeds::resolve_nano_ocsf_base_urls();
                    let internal_token = nanosiem_core::enrichment::nano_feeds::resolve_nano_internal_control_token();
                    match consumer.lease().await {
                        Ok(lease) => {
                            let res = run_nano_platform_feed_check_with_store(
                                &consumer,
                                &out_dir,
                                object_store.as_ref(),
                                &nanostore_urls,
                                internal_token.as_deref(),
                                chrono::Utc::now(),
                            )
                            .await;
                            let delay = match res {
                                Ok(outcome) => {
                                    tracing::info!(?outcome, "Leader nanostore platform feed check finished");
                                    poll_interval
                                }
                                Err(err) => {
                                    consumer.record_check_failure(&err).await;
                                    tracing::warn!(error = %err, retry_secs = retry_interval.as_secs(), "Leader nanostore platform feed check failed; scheduling retry");
                                    retry_interval
                                }
                            };
                            lease.release().await;
                            next_online_check = Some(tokio::time::Instant::now() + delay);
                        }
                        Err(ConsumerError::Busy) => {
                            next_online_check = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(60));
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Failed acquiring platform feed lease on leader tick");
                            next_online_check = Some(tokio::time::Instant::now() + retry_interval);
                        }
                    }
                }
                _ = expiry_ticker.tick() => {
                    if !fence.still_leader(&pool).await {
                        continue;
                    }
                    if !nanosiem_core::settings::DeveloperSettingsRepository::new(pool.clone())
                        .is_enrichment_sync_scheduler_enabled()
                        .await
                        .unwrap_or(true)
                    {
                        tracing::debug!("Leader nanostore platform feed expiry reconcile skipped: enrichment_sync_scheduler_enabled=false");
                        continue;
                    }
                    let nanostore_urls = nanosiem_core::enrichment::nano_feeds::resolve_nano_ocsf_base_urls();
                    let internal_token = nanosiem_core::enrichment::nano_feeds::resolve_nano_internal_control_token();
                    if let Err(err) = reconcile_nano_platform_feed_expiry(
                        &pool,
                        &out_dir,
                        object_store.as_ref(),
                        &nanostore_urls,
                        internal_token.as_deref(),
                        chrono::Utc::now(),
                    )
                    .await
                    {
                        tracing::warn!(error = %err, "Leader nanostore platform feed hard-expiry reconciliation failed");
                    }
                }
            }
        }
    })
}

/// Check for a new platform feed bundle now
///
/// Fetches the signed descriptor from nano (the license-authenticated route
/// when this install holds a signed license artifact, else the open route),
/// and installs the bundle when it is newer. Runs in the background.
#[utoipa::path(
    post,
    path = "/api/enrichment/platform-feeds/check",
    tag = "enrichment",
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 202, description = "Check started; poll GET /api/enrichment/platform-feeds", body = PlatformFeedCheckAccepted),
        (status = 400, description = "Online updates are disabled (air-gap): import a bundle file"),
        (status = 403, description = "Forbidden - missing permission"),
        (status = 409, description = "Another check, import or reconcile is in progress"),
        (status = 429, description = "Too many requests from this user or API key"),
    )
)]
pub async fn check_platform_feeds(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<(StatusCode, Json<PlatformFeedCheckAccepted>), ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;
    let consumer = Arc::new(consumer(&state));
    if !consumer.config().auto_update {
        return Err(consumer_error(ConsumerError::Disabled));
    }
    rate_limit(&auth, "check")?;
    // Single flight: take the install lease BEFORE anything is fetched.
    let lease = consumer.lease().await.map_err(consumer_error)?;
    consumer
        .mark_checking()
        .await
        .map_err(|e| ApiError::InternalError(format!("platform feed status: {e}")))?;
    let audit_state = state.clone();
    let actor = (auth.user_id(), auth.api_key_id, auth.api_key_name.clone());
    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        let out_dir = match state.nano_ocsf.as_ref() {
            Some(nano) => resolve_nano_enrichment_feeds_dir(nano.store().data_dir()),
            None => nanosiem_core::enrichment::nano_feeds::resolve_enrichment_feeds_dir(None)
                .unwrap_or_else(|| std::env::temp_dir().join("nano-enrichment-feeds")),
        };
        let nanostore_urls = nanosiem_core::enrichment::nano_feeds::resolve_nano_ocsf_base_urls();
        let internal_token =
            nanosiem_core::enrichment::nano_feeds::resolve_nano_internal_control_token();
        tokio::spawn(async move {
            let result = run_nano_platform_feed_check(
                &consumer,
                &out_dir,
                &nanostore_urls,
                internal_token.as_deref(),
                chrono::Utc::now(),
            )
            .await;
            if let Err(ref error) = result {
                consumer.record_check_failure(error).await;
            }
            lease.release().await;
            let (success, details) = match &result {
                Ok(outcome) => (true, serde_json::json!({"mode": "nano_ocsf", "outcome": outcome})),
                Err(error) => (false, serde_json::json!({"mode": "nano_ocsf", "error": error.to_string()})),
            };
            audit_state.emit_audit(
                AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_SYNCED)
                    .actor(Some(actor.0), None)
                    .api_key(actor.1, actor.2)
                    .resource("enrichment", None, Some("platform_feeds".to_string()))
                    .client_context(&client)
                    .success(success)
                    .details(details)
                    .build(),
            );
        });
        return Ok((
            StatusCode::ACCEPTED,
            Json(PlatformFeedCheckAccepted { accepted: true }),
        ));
    }
    tokio::spawn(async move {
        let result = consumer.check_online_with(lease).await;
        let (success, details) = match &result {
            Ok(outcome) => (true, serde_json::json!({"outcome": outcome})),
            Err(error) => (false, serde_json::json!({"error": error.to_string()})),
        };
        audit_state.emit_audit(
            AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_SYNCED)
                .actor(Some(actor.0), None)
                .api_key(actor.1, actor.2)
                .resource("enrichment", None, Some("platform_feeds".to_string()))
                .client_context(&client)
                .success(success)
                .details(details)
                .build(),
        );
    });
    Ok((StatusCode::ACCEPTED, Json(PlatformFeedCheckAccepted { accepted: true })))
}

/// Import a platform feed bundle file (air-gap)
///
/// Multipart form with one `file` field: the signed `.nanfeed` container,
/// exactly as `GET …/feeds/v1/open/current`'s `bundle_url` serves it. It is
/// verified (signature against the compiled-in key ring, payload digest and
/// length, format version, rollback, hard expiry) before anything is written;
/// a refused file leaves the installed bundle in place.
#[utoipa::path(
    post,
    path = "/api/enrichment/platform-feeds/import",
    tag = "enrichment",
    security(("bearer_auth" = []), ("api_key" = [])),
    request_body(
        content = inline(PlatformFeedInstallResponse),
        description = "Multipart form with a `file` field: the signed .nanfeed bundle",
        content_type = "multipart/form-data"
    ),
    responses(
        (status = 200, description = "Bundle verified and installed, or already current", body = PlatformFeedInstallResponse),
        (status = 400, description = "Refused: bad signature, untrusted signer, digest/length mismatch, unsupported format, rollback, or every feed expired"),
        (status = 403, description = "Forbidden - missing permission"),
        (status = 409, description = "Another check, import or reconcile is in progress (nothing was uploaded)"),
        (status = 413, description = "Larger than the signed container bound"),
        (status = 429, description = "Too many requests from this user or API key"),
        (status = 500, description = "Load failed; the installed bundle is kept"),
    )
)]
pub async fn import_platform_feeds(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    mut multipart: Multipart,
) -> Result<Json<PlatformFeedInstallResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;
    let consumer = consumer(&state);
    rate_limit(&auth, "import")?;
    // Single flight: take the install lease BEFORE accepting the body, so a
    // concurrent upload is refused instead of staged.
    let lease = consumer.lease().await.map_err(consumer_error)?;
    // Stream the upload into the private work dir (0700 dir, 0600 new file):
    // never buffer ~100 MB, never stage in a shared temp dir.
    let (upload, file) = consumer.create_upload().map_err(consumer_error)?;
    let _cleanup = RemoveOnDrop(upload.clone());
    let mut file = tokio::fs::File::from_std(file);
    let mut found = false;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(format!("multipart: {e}")))?
    {
        if field.name() != Some("file") {
            continue;
        }
        let mut written = 0u64;
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| ApiError::BadRequest(format!("upload: {e}")))?
        {
            written += chunk.len() as u64;
            if written > MAX_CONTAINER_BYTES {
                return Err(ApiError::PayloadTooLarge(
                    "Feed bundle exceeds the container size bound".to_string(),
                ));
            }
            file.write_all(&chunk)
                .await
                .map_err(|e| ApiError::InternalError(format!("upload staging: {e}")))?;
        }
        file.sync_all()
            .await
            .map_err(|e| ApiError::InternalError(format!("upload staging: {e}")))?;
        found = true;
        break;
    }
    drop(file);
    if !found {
        return Err(ApiError::BadRequest("No `file` field in multipart body".to_string()));
    }
    if state.nano_ocsf.is_some() || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode() {
        let now = chrono::Utc::now();
        let repo = StateRepository::new(state.pool.clone());
        let upload_path = upload.clone();
        let out_dir = match state.nano_ocsf.as_ref() {
            Some(nano) => resolve_nano_enrichment_feeds_dir(nano.store().data_dir()),
            None => nanosiem_core::enrichment::nano_feeds::resolve_enrichment_feeds_dir(None)
                .unwrap_or_else(|| std::env::temp_dir().join("nano-enrichment-feeds")),
        };
        let out_dir_for_extract = out_dir.clone();
        let install_res: Result<Outcome, ApiError> = async {
            let (verified_file, verified) = tokio::task::spawn_blocking(move || {
                nanosiem_core::platform_enrichment::payload::open_verified(
                    &upload_path,
                    &nanosiem_core::platform_enrichment::portable::KeyRing::production(),
                )
            })
            .await
            .map_err(|e| ApiError::InternalError(format!("feed verification worker failed: {e}")))?
            .map_err(|e| ApiError::BadRequest(format!("feed bundle refused: {e}")))?;

            let d = verified.descriptor();
            let existing = repo
                .get()
                .await
                .map_err(|e| ApiError::DatabaseError(format!("platform feed status: {e}")))?;
            if let Some(prev) = existing.as_ref() {
                if let Some(prev_signed) = prev
                    .signed_descriptor
                    .as_ref()
                    .and_then(|v| {
                        serde_json::from_value::<
                            nanosiem_core::platform_enrichment::portable::SignedDescriptor,
                        >(v.clone())
                        .ok()
                    })
                {
                    if d.sequence == prev_signed.descriptor.sequence
                        && d.payload.sha256 == prev_signed.descriptor.payload.sha256
                        && out_dir.join("bundle_manifest.json").exists()
                    {
                        return Ok(Outcome::Current {
                            sequence: d.sequence,
                        });
                    }
                    verified
                        .accept_after(Some(&prev_signed.descriptor), now)
                        .map_err(|e| ApiError::BadRequest(format!("feed bundle refused: {e}")))?;
                } else if let Some(prev_seq) = prev.sequence.and_then(|s| u64::try_from(s).ok()) {
                    if d.sequence < prev_seq {
                        return Err(ApiError::BadRequest(format!(
                            "feed bundle refused: rollback sequence {} < installed {}",
                            d.sequence, prev_seq
                        )));
                    }
                    if d.sequence == prev_seq
                        && prev.payload_sha256.as_deref() == Some(d.payload.sha256.as_str())
                        && out_dir.join("bundle_manifest.json").exists()
                    {
                        return Ok(Outcome::Current {
                            sequence: d.sequence,
                        });
                    }
                }
            } else {
                verified
                    .accept_after(None, now)
                    .map_err(|e| ApiError::BadRequest(format!("feed bundle refused: {e}")))?;
            }

            // Extract and atomically persist `ipinfo.mmdb`, `ioc.json`, `NOTICE.txt`,
            // and `bundle_manifest.json` BEFORE recording the install in PostgreSQL so
            // `nano-spool`'s hot-reloading `IngestEnricher` sees the new artifacts
            // immediately and an extraction I/O failure never leaves false PG state.
            let verified_for_extract = verified.clone();
            let extract_res = tokio::task::spawn_blocking(move || {
                extract_verified_nanfeed_to_dir_detailed(
                    verified_file,
                    &verified_for_extract,
                    &out_dir_for_extract,
                    now,
                )
            })
            .await
            .map_err(|e| ApiError::InternalError(format!("feed extraction worker failed: {e}")))?;
            let extracted = match extract_res {
                Ok(ok) => ok,
                Err(ExtractNanfeedError::FormatRegression {
                    feed_id,
                    display_name,
                    kind,
                    regression,
                }) => {
                    nanosiem_core::system_health::publish_format_regression_event(
                        &state.pool,
                        &feed_id,
                        &display_name,
                        kind,
                        &regression,
                        "platform_feeds",
                    )
                    .await;
                    return Err(ApiError::BadRequest(format!(
                        "feed bundle refused ({feed_id}): {}",
                        regression.reason
                    )));
                }
                Err(ExtractNanfeedError::Other(e)) => {
                    if e.starts_with("feed bundle refused:") {
                        return Err(ApiError::BadRequest(e));
                    } else {
                        return Err(ApiError::InternalError(format!(
                            "feed bundle extraction failed: {e}"
                        )));
                    }
                }
            };

            tracing::info!(
                sequence = d.sequence,
                output_dir = %extracted.output_dir.display(),
                mmdb_written = extracted.mmdb_written,
                mmdb_bytes = extracted.mmdb_bytes,
                ioc_written = extracted.ioc_written,
                ioc_entries = extracted.ioc_entries,
                "Extracted verified .nanfeed enrichment bundle for nano/spool IngestEnricher"
            );

            // D30-7: Publish extracted immutable blobs + atomic pointer.json to shared object
            // storage (when configured in Multi-VM mode) BEFORE recording install in PG.
            if let Some(store) = build_enrichment_object_store_from_env() {
                let feed_hard_expiries: std::collections::BTreeMap<
                    String,
                    chrono::DateTime<chrono::Utc>,
                > = d
                    .feeds
                    .iter()
                    .map(|(id, entry)| (id.clone(), entry.hard_expiry))
                    .collect();
                let ptr = publish_nano_enrichment_feeds_locked(
                    &state.pool,
                    &store,
                    &out_dir,
                    nanosiem_core::enrichment::nano_feeds::PublishEnrichmentFeedsInput {
                        sequence: d.sequence,
                        feed_hard_expiries,
                        preserve_existing_platform_artifacts: false,
                    },
                    now,
                )
                .await
                .map_err(|e| {
                    ApiError::InternalError(format!(
                        "publish imported enrichment feeds to object store: {e}"
                    ))
                })?;
                tracing::info!(
                    sequence = d.sequence,
                    generation = ptr.generation,
                    ipinfo_published = ptr.ipinfo_mmdb.is_some(),
                    ioc_published = ptr.merged_ioc_json.is_some(),
                    "Published imported platform enrichment feeds to shared object store"
                );
            }

            if extracted.ioc_written {
                nanosiem_core::system_health::resolve_format_regression_event(
                    &state.pool,
                    "platform_ioc.json",
                )
                .await;
                for (feed_id, info) in &extracted.feeds {
                    if feed_id != "ipinfo_lite" && info.active {
                        nanosiem_core::system_health::resolve_format_regression_event(
                            &state.pool,
                            &format!("platform_ioc:{feed_id}"),
                        )
                        .await;
                    }
                }
            }
            if extracted.mmdb_written {
                nanosiem_core::system_health::resolve_format_regression_event(
                    &state.pool,
                    "ipinfo.mmdb",
                )
                .await;
            }

            let ipinfo_active = extracted
                .feeds
                .get("ipinfo_lite")
                .is_some_and(|f| f.active);
            let ipinfo_records = extracted
                .per_feed_loaded
                .get("ipinfo_lite")
                .copied()
                .unwrap_or(0);

            let receipt = nanosiem_core::platform_enrichment::state::InstallReceipt {
                signed_descriptor: serde_json::to_value(verified.signed()).unwrap_or_default(),
                sequence: d.sequence,
                payload_sha256: d.payload.sha256.clone(),
                container_sha256: d.payload.sha256.clone(),
                source: nanosiem_core::platform_enrichment::state::SOURCE_OFFLINE.to_string(),
                channel: "file".to_string(),
                installed_at: now,
                feeds: extracted.feeds,
            };
            repo.record_install(&receipt, true)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("platform feed install: {e}")))?;
            sync_ipinfo_enrichment_source_row(&state.pool, ipinfo_active, ipinfo_records, now)
                .await;
            nanosiem_core::enrichment::nano_feeds::notify_nanostore_enrichment_reload_from_env()
                .await;
            Ok(Outcome::Installed {
                sequence: d.sequence,
                loaded: extracted.per_feed_loaded,
            })
        }
        .await;

        lease.release().await;

        let (success, details) = match &install_res {
            Ok(outcome) => (
                true,
                serde_json::json!({"outcome": outcome, "source": "offline", "mode": "nano_ocsf"}),
            ),
            Err(error) => (
                false,
                serde_json::json!({"error": error.to_string(), "source": "offline", "mode": "nano_ocsf"}),
            ),
        };
        state.emit_audit(
            AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_SYNCED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("enrichment", None, Some("platform_feeds".to_string()))
                .client_context(&client)
                .success(success)
                .details(details)
                .build(),
        );

        let outcome = install_res?;
        let row = repo
            .get()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("platform feed status: {e}")))?;
        let hits = match state.nano_ocsf.as_ref() {
            Some(nano) => nano
                .for_tenant(auth.explicit_tenant_id())
                .enrichment_hit_stats(&auth.effective_viewer_scope(), now)
                .await
                .unwrap_or_default(),
            None => Default::default(),
        };
        let status = build_nano_platform_feeds_status(
            row.as_ref(),
            &hits,
            consumer.config().auto_update,
            consumer.config().poll_interval,
            now,
        );
        return Ok(Json(PlatformFeedInstallResponse { result: outcome, status }));
    }
    let result = consumer.import_staged(lease, &upload).await;
    let (success, details) = match &result {
        Ok(outcome) => (true, serde_json::json!({"outcome": outcome, "source": "offline"})),
        Err(error) => (false, serde_json::json!({"error": error.to_string(), "source": "offline"})),
    };
    state.emit_audit(
        AuditEvent::builder(AuditSource::Enrichment, ENRICHMENT_SYNCED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("enrichment", None, Some("platform_feeds".to_string()))
            .client_context(&client)
            .success(success)
            .details(details)
            .build(),
    );
    let outcome = result.map_err(consumer_error)?;
    let status = consumer
        .status()
        .await
        .map_err(|e| ApiError::InternalError(format!("platform feed status: {e}")))?;
    Ok(Json(PlatformFeedInstallResponse { result: outcome, status }))
}

// Schemas re-exported for `EnrichmentApiDoc`.
pub use nanosiem_core::platform_enrichment::consumer::Outcome as PlatformFeedOutcome;
pub use nanosiem_core::platform_enrichment::state::{
    FeedState as PlatformFeedState, FeedStatus as PlatformFeedStatus,
    FeedsStatus as PlatformFeedsStatus,
};

#[cfg(test)]
mod nano_ocsf_platform_feeds_tests {
    use super::*;
    use chrono::{Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use serde_json::json;
    use uuid::Uuid;

    #[tokio::test]
    async fn nano_ocsf_platform_feeds_status_reads_live_hits_without_clickhouse() {
        let dir = std::env::temp_dir().join(format!("nano_pfeeds_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(5)).timestamp_millis();

        let payload = json!({
            "class_uid": 4001,
            "src_endpoint": { "ip": "8.8.8.8", "location": { "country": "US" }, "autonomous_system": { "number": 15169 } },
            "enrichments": [{ "name": "ioc", "provider": "threatfox", "ioc_threat_type": "botnet" }]
        });
        let rec = OcsfRecord {
            id: mint_uuidv8(ts, 4001, 1, 1),
            event_time_ms: ts,
            ingest_time_ms: ts + 3,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id("firewall"),
            source_type: "firewall".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("pf.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "pf".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "pf.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let hits = nano
            .enrichment_hit_stats(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();
        assert_eq!(hits.geoip_hits, 1);
        assert_eq!(hits.ioc_hits, 1);

        let status = build_nano_platform_feeds_status(
            None,
            &hits,
            true,
            std::time::Duration::from_secs(3600),
            now,
        );
        assert!(status.available);
        assert!(!status.installed);
        assert!(status.auto_update);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nanfeed_extraction_persists_mmdb_and_loadable_ioc_json_atomically() {
        use nanosiem_core::platform_enrichment::{
            nanpfb::{self, IocSnapshotInput},
            payload::Sections,
            portable::{self, Descriptor, FeedEntry, Payload},
        };
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let payload_path = dir.path().join("bundle.nanpfb");
        let out_dir = dir.path().join(NANO_ENRICHMENT_FEEDS_SUBDIR);
        let now = Utc::now();
        let future_expiry = now + Duration::hours(12);
        let past_expiry = now - Duration::hours(1);

        let mmdb_bytes = b"SYNTHETIC-IPINFO-LITE-MMDB-PAYLOAD-BYTES";
        let ioc_rows = vec![
            IocSnapshotInput {
                ioc_value: "198.51.100.77".to_string(),
                ioc_type: "ip".to_string(),
                source_id: "threatfox".to_string(),
                threat_type: "botnet_cc".to_string(),
                malware: "CobaltStrike".to_string(),
                confidence_level: 95,
                ..Default::default()
            },
            IocSnapshotInput {
                ioc_value: "evil.nanfeed.example".to_string(),
                ioc_type: "domain".to_string(),
                source_id: "threatfox".to_string(),
                threat_type: "c2".to_string(),
                malware: String::new(),
                confidence_level: 85,
                ..Default::default()
            },
            IocSnapshotInput {
                ioc_value: "185.220.101.42".to_string(),
                ioc_type: "ip".to_string(),
                source_id: "tor_exit_nodes".to_string(),
                threat_type: "tor_exit".to_string(),
                malware: String::new(),
                confidence_level: 90,
                ..Default::default()
            },
        ];

        let mut revisions = BTreeMap::new();
        revisions.insert("ipinfo_lite".to_string(), 10);
        revisions.insert("threatfox".to_string(), 22);
        revisions.insert("tor_exit_nodes".to_string(), 5);

        let mut valid_until = BTreeMap::new();
        valid_until.insert("ipinfo_lite".to_string(), future_expiry);
        valid_until.insert("threatfox".to_string(), future_expiry);
        // Mark tor_exit_nodes expired to confirm expired feeds are skipped on extraction.
        valid_until.insert("tor_exit_nodes".to_string(), past_expiry);

        let payload_sha = nanpfb::write(
            &payload_path,
            Some(mmdb_bytes),
            &ioc_rows,
            None,
            revisions.clone(),
            valid_until.clone(),
        )
        .expect("write NANPFB01 payload");

        let raw_bytes = std::fs::read(&payload_path).unwrap();
        let header_len = u64::from_le_bytes(raw_bytes[8..16].try_into().unwrap());
        let header: nanpfb::Header =
            serde_json::from_slice(&raw_bytes[16..16 + header_len as usize]).unwrap();
        let mmdb_offset = 16 + header_len;
        let ioc_offset = mmdb_offset + header.mmdb_len as u64;
        let secs = Sections {
            mmdb_offset,
            mmdb_len: header.mmdb_len as u64,
            ioc_offset,
            ioc_len: header.ioc_len as u64,
        };

        let mut feeds = BTreeMap::new();
        for (id, rev) in &revisions {
            let terms = portable::portable_terms(id).unwrap();
            feeds.insert(
                id.clone(),
                FeedEntry {
                    revision: *rev,
                    license_id: terms.license_id.to_string(),
                    terms_revision: "2026-01-01".to_string(),
                    upstream_at: now - Duration::hours(2),
                    produced_at: now - Duration::hours(1),
                    hard_expiry: valid_until[id],
                    row_count: if id == "ipinfo_lite" { 42 } else { 2 },
                    source_sha256: "a".repeat(64),
                },
            );
        }
        let descriptor = Descriptor {
            format: portable::FORMAT.to_string(),
            format_version: portable::FORMAT_VERSION,
            sequence: 1001,
            produced_at: now,
            payload: Payload {
                format: portable::PAYLOAD_FORMAT.to_string(),
                sha256: payload_sha.clone(),
                bytes: raw_bytes.len() as u64,
            },
            feeds,
            notice: portable::notice_for(["ipinfo_lite", "threatfox", "tor_exit_nodes"]).unwrap(),
            signer_key_id: "test-key".to_string(),
        };

        let file = Arc::new(std::fs::File::open(&payload_path).unwrap());
        let extracted = extract_sections_to_dir(file, secs, &descriptor, &out_dir, now)
            .expect("extract NANPFB01 artifacts");

        assert!(extracted.mmdb_written);
        assert_eq!(extracted.mmdb_bytes, mmdb_bytes.len());
        assert!(extracted.ioc_written);
        assert_eq!(
            extracted.ioc_entries, 2,
            "expired tor_exit_nodes row must be excluded while active threatfox rows are extracted"
        );
        assert_eq!(extracted.per_feed_loaded.get("ipinfo_lite"), Some(&42));
        assert_eq!(extracted.per_feed_loaded.get("threatfox"), Some(&2));
        assert_eq!(extracted.per_feed_loaded.get("tor_exit_nodes"), Some(&0));
        assert!(extracted.feeds["ipinfo_lite"].active);
        assert!(extracted.feeds["threatfox"].active);
        assert!(!extracted.feeds["tor_exit_nodes"].active);

        // Verify raw ipinfo.mmdb bytes on disk match byte-for-byte.
        assert_eq!(std::fs::read(out_dir.join("ipinfo.mmdb")).unwrap(), mmdb_bytes);

        // Verify ioc.json parses cleanly through nano-spool's real hot-reload loader!
        let (matcher, prov) =
            nano_spool::ingest::load_ioc_json_file(out_dir.join("ioc.json"))
                .expect("ioc.json must load cleanly into nano-spool IngestEnricher");
        assert!(!prov.is_empty());
        let ip_hits = matcher
            .lookup("198.51.100.77")
            .expect("active ThreatFox IP must match");
        assert_eq!(ip_hits[0].provider, "threatfox");
        assert_eq!(ip_hits[0].malware.as_deref(), Some("CobaltStrike"));
        assert_eq!(ip_hits[0].confidence, 95);
        assert!(
            matcher.lookup("evil.nanfeed.example").is_some(),
            "active ThreatFox domain must match"
        );
        assert!(
            matcher.lookup("185.220.101.42").is_none(),
            "expired tor_exit_nodes indicator must NOT be loaded"
        );

        // Verify NOTICE.txt and bundle_manifest.json are persisted cleanly with no leftover temps.
        assert_eq!(
            std::fs::read_to_string(out_dir.join("NOTICE.txt")).unwrap(),
            descriptor.notice
        );
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(out_dir.join("bundle_manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["sequence"], 1001);
        assert_eq!(manifest["payload_sha256"], payload_sha);
        assert_eq!(manifest["ioc_entries"], 2);

        let leftover_tmps: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftover_tmps.is_empty(), "atomic persist must leave zero temp files");
    }

    #[test]
    fn resolve_nano_enrichment_feeds_dir_precedence_avoids_ro_data_dir() {
        use std::path::{Path, PathBuf};

        let ro_data_dir = Path::new("/mnt/ro-nanostore");

        // 1. NANO_ENRICHMENT_FEEDS_DIR takes top precedence over every other env var.
        assert_eq!(
            resolve_nano_enrichment_feeds_dir_from(
                ro_data_dir,
                Some("/var/lib/nanosiem/enrichment_feeds"),
                Some("/legacy/feeds"),
                Some("/mmdb/ipinfo.mmdb"),
                Some("/ioc/ioc.json"),
            ),
            PathBuf::from("/var/lib/nanosiem/enrichment_feeds")
        );

        // 2. Legacy NANO_OCSF_ENRICHMENT_FEEDS_DIR wins when primary is unset/blank.
        assert_eq!(
            resolve_nano_enrichment_feeds_dir_from(
                ro_data_dir,
                Some("   "),
                Some("/legacy/feeds"),
                Some("/mmdb/ipinfo.mmdb"),
                Some("/ioc/ioc.json"),
            ),
            PathBuf::from("/legacy/feeds")
        );

        // 3. Parent directory of NANO_OCSF_IPINFO_MMDB wins next.
        assert_eq!(
            resolve_nano_enrichment_feeds_dir_from(
                ro_data_dir,
                None,
                None,
                Some("/var/lib/nanosiem/writable-feeds/ipinfo.mmdb"),
                Some("/other/ioc.json"),
            ),
            PathBuf::from("/var/lib/nanosiem/writable-feeds")
        );

        // 4. Parent directory of NANO_OCSF_IOC_JSON wins if MMDB is unset or bare filename.
        assert_eq!(
            resolve_nano_enrichment_feeds_dir_from(
                ro_data_dir,
                None,
                None,
                Some("ipinfo.mmdb"),
                Some("/var/lib/nanosiem/ioc-vol/ioc.json"),
            ),
            PathBuf::from("/var/lib/nanosiem/ioc-vol")
        );

        // 5. Fallback to <data_dir>/enrichment_feeds when all overrides are absent.
        assert_eq!(
            resolve_nano_enrichment_feeds_dir_from(ro_data_dir, None, Some(""), None, None),
            PathBuf::from("/mnt/ro-nanostore/enrichment_feeds")
        );
    }

    #[tokio::test]
    async fn platform_feed_extraction_preserves_ioc_lists_and_notifies_reload() {
        use axum::{routing::post, Router};
        use nanosiem_core::enrichment::nano_feeds::{
            notify_nanostore_enrichment_reload, write_file_atomic, NanoIocEntry, NanoIocFeedDoc,
            INTERNAL_CONTROL_TOKEN_HEADER,
        };
        use nanosiem_core::platform_enrichment::{
            nanpfb::{self, IocSnapshotInput},
            payload::Sections,
            portable::{self, Descriptor, FeedEntry, Payload},
        };
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join(NANO_ENRICHMENT_FEEDS_SUBDIR);
        let now = Utc::now();
        let future_expiry = now + Duration::hours(12);

        // Pre-seed a user IOC list file before platform feed extraction runs.
        let user_list = NanoIocFeedDoc {
            revision: "list-1".into(),
            provider: "ioc_lists".into(),
            is_ioc: Some(true),
            enrichment_id: None,
            namespace: Some("ioc_list".into()),
            key_type: None,
            fetched_at: Some(now.to_rfc3339()),
            expires_at: None,
            sources: vec!["Corp IOC List".into()],
            entries: vec![NanoIocEntry {
                indicator: "203.0.113.55".into(),
                ioc_type: "ip".into(),
                provider: "Corp IOC List".into(),
                threat_type: "c2".into(),
                confidence: 90,
                malware: None,
                tags: vec![],
                risk_score: Some(90),
                first_seen_at: None,
                last_seen_at: None,
                expires_at: Some(future_expiry.to_rfc3339()),
                data: None,
            }],
        };
        write_file_atomic(&out_dir, "ioc_lists.json", &serde_json::to_vec(&user_list).unwrap())
            .unwrap();

        let payload_path = dir.path().join("bundle.nanpfb");
        let ioc_rows = vec![IocSnapshotInput {
            ioc_value: "198.51.100.77".to_string(),
            ioc_type: "ip".to_string(),
            source_id: "threatfox".to_string(),
            threat_type: "botnet_cc".to_string(),
            malware: "CobaltStrike".to_string(),
            confidence_level: 95,
            ..Default::default()
        }];
        let mut revisions = BTreeMap::new();
        revisions.insert("threatfox".to_string(), 22);
        let mut valid_until = BTreeMap::new();
        valid_until.insert("threatfox".to_string(), future_expiry);

        let payload_sha = nanpfb::write(
            &payload_path,
            None,
            &ioc_rows,
            None,
            revisions.clone(),
            valid_until.clone(),
        )
        .unwrap();
        let raw_bytes = std::fs::read(&payload_path).unwrap();
        let header_len = u64::from_le_bytes(raw_bytes[8..16].try_into().unwrap());
        let header: nanpfb::Header =
            serde_json::from_slice(&raw_bytes[16..16 + header_len as usize]).unwrap();
        let mmdb_offset = 16 + header_len;
        let ioc_offset = mmdb_offset + header.mmdb_len as u64;
        let secs = Sections {
            mmdb_offset,
            mmdb_len: header.mmdb_len as u64,
            ioc_offset,
            ioc_len: header.ioc_len as u64,
        };
        let terms = portable::portable_terms("threatfox").unwrap();
        let mut feeds = BTreeMap::new();
        feeds.insert(
            "threatfox".to_string(),
            FeedEntry {
                revision: 22,
                license_id: terms.license_id.to_string(),
                terms_revision: "2026-01-01".to_string(),
                upstream_at: now - Duration::hours(2),
                produced_at: now - Duration::hours(1),
                hard_expiry: future_expiry,
                row_count: 1,
                source_sha256: "a".repeat(64),
            },
        );
        let descriptor = Descriptor {
            format: portable::FORMAT.to_string(),
            format_version: portable::FORMAT_VERSION,
            sequence: 1002,
            produced_at: now,
            payload: Payload {
                format: portable::PAYLOAD_FORMAT.to_string(),
                sha256: payload_sha,
                bytes: raw_bytes.len() as u64,
            },
            feeds,
            notice: portable::notice_for(["threatfox"]).unwrap(),
            signer_key_id: "test-key".to_string(),
        };

        let file = Arc::new(std::fs::File::open(&payload_path).unwrap());
        extract_sections_to_dir(file, secs, &descriptor, &out_dir, now).unwrap();

        let (matcher, _) =
            nano_spool::ingest::load_ioc_json_file(out_dir.join("ioc.json")).unwrap();
        assert!(matcher.lookup("198.51.100.77").is_some(), "platform ThreatFox IP must be present");
        assert!(matcher.lookup("203.0.113.55").is_some(), "pre-existing user IOC list IP must be preserved");

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/internal/enrichment/reload",
            post(move |headers: axum::http::HeaderMap| {
                let h = Arc::clone(&hits_clone);
                async move {
                    assert_eq!(
                        headers
                            .get(INTERNAL_CONTROL_TOKEN_HEADER)
                            .and_then(|v| v.to_str().ok()),
                        Some("reload-secret")
                    );
                    h.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let count = notify_nanostore_enrichment_reload(
            &reqwest::Client::new(),
            &[format!("http://{addr}")],
            Some("reload-secret"),
        )
        .await;
        assert_eq!(count, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn d30_7_nano_platform_feeds_poll_interval_defaults_to_6h_and_honors_override() {
        let mut cfg = ConsumerConfig::from_env(false);
        cfg.poll_interval = std::time::Duration::from_secs(3600);
        assert_eq!(
            resolve_nano_platform_feeds_poll_interval(&cfg, None),
            std::time::Duration::from_secs(6 * 3600)
        );
        assert_eq!(
            resolve_nano_platform_feeds_poll_interval(&cfg, Some("   ")),
            std::time::Duration::from_secs(6 * 3600)
        );
        cfg.poll_interval = std::time::Duration::from_secs(1800);
        assert_eq!(
            resolve_nano_platform_feeds_poll_interval(&cfg, Some("1800")),
            std::time::Duration::from_secs(1800)
        );
    }

    #[test]
    fn d30_7_object_store_adapter_publishes_and_syncs_via_nano_ocsf_object_store() {
        use nanosiem_core::enrichment::nano_feeds::{
            publish_enrichment_feeds_to_object_store,
            sync_enrichment_feeds_from_object_store_to_dir,
            withdraw_expired_feeds_from_object_store, PublishEnrichmentFeedsInput,
        };
        use std::collections::BTreeMap;

        let mem_store: Arc<dyn nano_spool::storage::object_store::ObjectStore> =
            Arc::new(nano_spool::storage::object_store::InMemoryObjectStore::new());
        let adapter = NanoFeedObjectStoreAdapter(Arc::clone(&mem_store));

        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let mmdb_bytes = b"SYNTHETIC-MMDB-BYTES-FOR-ADAPTER";
        write_file_atomic(src_dir.path(), "ipinfo.mmdb", mmdb_bytes).unwrap();
        write_file_atomic(src_dir.path(), "NOTICE.txt", b"IPinfo attribution").unwrap();
        write_file_atomic(
            src_dir.path(),
            "bundle_manifest.json",
            br#"{"sequence":42}"#,
        )
        .unwrap();

        let mut expiries = BTreeMap::new();
        expiries.insert("ipinfo_lite".to_string(), now + Duration::hours(12));

        let ptr = publish_enrichment_feeds_to_object_store(
            &adapter,
            src_dir.path(),
            &PublishEnrichmentFeedsInput {
                sequence: 42,
                feed_hard_expiries: expiries,
                preserve_existing_platform_artifacts: false,
            },
            now,
        )
        .unwrap();
        assert_eq!(ptr.sequence, 42);
        assert!(object_store_has_sequence(
            Some(&(Arc::new(NanoFeedObjectStoreAdapter(Arc::clone(&mem_store)))
                as Arc<dyn nanosiem_core::enrichment::nano_feeds::FeedObjectStore>)),
            42
        ));

        let synced = sync_enrichment_feeds_from_object_store_to_dir(
            &adapter,
            dst_dir.path(),
            None,
            now,
        )
        .unwrap();
        assert!(synced.ipinfo_present);
        assert_eq!(std::fs::read(dst_dir.path().join("ipinfo.mmdb")).unwrap(), mmdb_bytes);

        // Hard expiry withdrawal clears ipinfo.mmdb from object store + synced pod cache.
        let later = now + Duration::hours(13);
        let withdrawn = withdraw_expired_feeds_from_object_store(
            &adapter,
            src_dir.path(),
            &["ipinfo_lite".to_string()],
            later,
        )
        .unwrap()
        .expect("pointer must advance on withdrawal");
        assert!(withdrawn.ipinfo_mmdb.is_none());

        let synced2 = sync_enrichment_feeds_from_object_store_to_dir(
            &adapter,
            dst_dir.path(),
            Some(ptr.generation),
            later,
        )
        .unwrap();
        assert!(!synced2.ipinfo_present);
        assert!(!dst_dir.path().join("ipinfo.mmdb").exists());
    }

    #[test]
    fn rc8_per_feed_ioc_drop_refuses_bundle_and_leaves_ipinfo_and_ioc_untouched() {
        use nanosiem_core::platform_enrichment::nanpfb::{self, IocSnapshotInput};
        use nanosiem_core::platform_enrichment::payload::Sections;
        use nanosiem_core::platform_enrichment::portable::{
            self, Descriptor, FeedEntry, Payload,
        };
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let now = Utc::now();
        let future_expiry = now + Duration::days(7);

        let build_bundle = |path: &std::path::Path,
                            seq: u64,
                            mmdb_bytes: Option<&[u8]>,
                            ioc_rows: &[IocSnapshotInput]| {
            let mut revisions = BTreeMap::new();
            if mmdb_bytes.is_some() {
                revisions.insert("ipinfo_lite".to_string(), seq as i64);
            }
            revisions.insert("threatfox".to_string(), seq as i64);
            revisions.insert("tor_exit_nodes".to_string(), seq as i64);
            let mut valid_until = BTreeMap::new();
            if mmdb_bytes.is_some() {
                valid_until.insert("ipinfo_lite".to_string(), future_expiry);
            }
            valid_until.insert("threatfox".to_string(), future_expiry);
            valid_until.insert("tor_exit_nodes".to_string(), future_expiry);

            let payload_sha = nanpfb::write(
                path,
                mmdb_bytes,
                ioc_rows,
                None,
                revisions,
                valid_until,
            )
            .unwrap();
            let raw_bytes = std::fs::read(path).unwrap();
            let header_len = u64::from_le_bytes(raw_bytes[8..16].try_into().unwrap());
            let header: nanpfb::Header =
                serde_json::from_slice(&raw_bytes[16..16 + header_len as usize]).unwrap();
            let mmdb_offset = 16 + header_len;
            let ioc_offset = mmdb_offset + header.mmdb_len as u64;
            let secs = Sections {
                mmdb_offset,
                mmdb_len: header.mmdb_len as u64,
                ioc_offset,
                ioc_len: header.ioc_len as u64,
            };
            let mut feeds = BTreeMap::new();
            for feed_id in ["ipinfo_lite", "threatfox", "tor_exit_nodes"] {
                let terms = portable::portable_terms(feed_id).unwrap();
                feeds.insert(
                    feed_id.to_string(),
                    FeedEntry {
                        revision: seq as i64,
                        license_id: terms.license_id.to_string(),
                        terms_revision: "2026-01-01".to_string(),
                        upstream_at: now - Duration::hours(1),
                        produced_at: now,
                        hard_expiry: future_expiry,
                        row_count: 1,
                        source_sha256: "a".repeat(64),
                    },
                );
            }
            let desc = Descriptor {
                format: portable::FORMAT.to_string(),
                format_version: portable::FORMAT_VERSION,
                sequence: seq,
                produced_at: now,
                payload: Payload {
                    format: portable::PAYLOAD_FORMAT.to_string(),
                    sha256: payload_sha,
                    bytes: raw_bytes.len() as u64,
                },
                feeds,
                notice: portable::notice_for(["ipinfo_lite", "threatfox", "tor_exit_nodes"])
                    .unwrap(),
                signer_key_id: "test-key".to_string(),
            };
            (secs, desc)
        };

        // 1. Install healthy baseline bundle with ipinfo.mmdb + ThreatFox + Tor.
        let good_mmdb = b"GOOD-BASELINE-MMDB-V1";
        let good_path = dir.path().join("good.nanpfb");
        let good_rows = vec![
            IocSnapshotInput {
                ioc_value: "198.51.100.10".to_string(),
                ioc_type: "ip".to_string(),
                source_id: "threatfox".to_string(),
                threat_type: "botnet_cc".to_string(),
                confidence_level: 90,
                ..Default::default()
            },
            IocSnapshotInput {
                ioc_value: "203.0.113.20".to_string(),
                ioc_type: "ip".to_string(),
                source_id: "tor_exit_nodes".to_string(),
                threat_type: "anonymizer".to_string(),
                confidence_level: 80,
                ..Default::default()
            },
        ];
        let (good_secs, good_desc) = build_bundle(&good_path, 1, Some(good_mmdb), &good_rows);
        extract_sections_to_dir(
            Arc::new(std::fs::File::open(&good_path).unwrap()),
            good_secs,
            &good_desc,
            &out_dir,
            now,
        )
        .expect("baseline bundle should install cleanly");
        assert_eq!(std::fs::read(out_dir.join("ipinfo.mmdb")).unwrap(), good_mmdb);

        // 2. Attempt regressed bundle where ThreatFox drops to 0 rows while Tor stays
        //    populated AND ipinfo.mmdb carries different bytes. Must refuse AND leave
        //    BOTH ipinfo.mmdb and platform_ioc.json untouched!
        let bad_path = dir.path().join("regressed.nanpfb");
        let bad_rows = vec![IocSnapshotInput {
            ioc_value: "203.0.113.20".to_string(),
            ioc_type: "ip".to_string(),
            source_id: "tor_exit_nodes".to_string(),
            threat_type: "anonymizer".to_string(),
            confidence_level: 80,
            ..Default::default()
        }];
        let (bad_secs, bad_desc) = build_bundle(
            &bad_path,
            2,
            Some(b"MUTATED-MMDB-MUST-NOT-WRITE"),
            &bad_rows,
        );
        let err = extract_sections_to_dir(
            Arc::new(std::fs::File::open(&bad_path).unwrap()),
            bad_secs,
            &bad_desc,
            &out_dir,
            now,
        )
        .expect_err("per-feed ThreatFox drop to 0 must be refused");
        assert!(
            err.contains("feed bundle refused") && err.contains("threatfox"),
            "unexpected refusal error: {err}"
        );
        assert_eq!(
            std::fs::read(out_dir.join("ipinfo.mmdb")).unwrap(),
            good_mmdb,
            "ipinfo.mmdb must NOT be mutated when IOC format-regression guard refuses bundle"
        );
        let (matcher, _) =
            nano_spool::ingest::load_ioc_json_file(out_dir.join("ioc.json")).unwrap();
        assert!(
            matcher.lookup("198.51.100.10").is_some(),
            "last-good ThreatFox indicator must remain preserved on disk"
        );

        // 3. Attempt bundle where active ipinfo_lite drops to empty MMDB (0 bytes)
        //    while IOC feeds are populated -> refused AND both artifacts untouched!
        let missing_mmdb_path = dir.path().join("missing_mmdb.nanpfb");
        let (mm_secs, mm_desc) = build_bundle(&missing_mmdb_path, 3, None, &good_rows);
        let err2 = extract_sections_to_dir(
            Arc::new(std::fs::File::open(&missing_mmdb_path).unwrap()),
            mm_secs,
            &mm_desc,
            &out_dir,
            now,
        )
        .expect_err("active ipinfo_lite dropping to 0 bytes must be refused");
        assert!(
            err2.contains("feed bundle refused") && err2.contains("ipinfo.mmdb"),
            "unexpected error: {err2}"
        );
        assert_eq!(
            std::fs::read(out_dir.join("ipinfo.mmdb")).unwrap(),
            good_mmdb
        );
    }
}
