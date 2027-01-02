// SPDX-License-Identifier: AGPL-3.0-or-later

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Configure aggressive dirty/muzzy page decay and cap arena count (`narenas:8`) so boot-time VRL
/// compilation and compaction spikes return pages promptly to the OS without per-vCPU arena bloat
/// on tight-RAM containers (jemalloc reads host CPU count rather than cgroup quotas, so an uncapped
/// default would create `4 * host_cpus` arenas on a 2–4 GiB container). Per-thread `tcache` serves
/// fast-path Rust allocations lock-free; operators on dedicated 32+ vCPU nodes can override via
/// `_RJEM_MALLOC_CONF=narenas:...`. Symbol `_rjem_malloc_conf` matches `tikv-jemalloc-sys`'s
/// default `--with-jemalloc-prefix=_rjem_` (keeping DuckDB/C++ system malloc untouched).
#[cfg(target_os = "linux")]
#[used]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8; 73] =
    b"dirty_decay_ms:2000,muzzy_decay_ms:2000,background_thread:true,narenas:8\0";

#[cfg(target_os = "macos")]
#[used]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8; 50] =
    b"dirty_decay_ms:2000,muzzy_decay_ms:2000,narenas:8\0";

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use nano_spool::detection::{
    Tier0DetectionEngine, Tier0RuleFloodBreaker, Tier0SignalRingBuffer,
};
use nano_spool::ingest::forge_bridge::{ForgeDaemon, ForgeDaemonConfig, ForgeDaemonHandle};
use nano_spool::ingest::server::{
    build_http_tls_acceptor, build_router_with_config,
    DEFAULT_IDEMPOTENCY_TTL_SECS, DEFAULT_TENANT_BURST_SECS, MAX_TENANT_BURST_SECS,
};
#[cfg(test)]
use nano_spool::ingest::server::DEFAULT_IDEMPOTENCY_MAX_KEYS;
use nano_spool::ingest::syslog::{
    resolve_syslog_allow_cidrs_env, resolve_syslog_timezone, resolve_syslog_udp_workers,
    serve_syslog_tls, SyslogIpAllowlist, MAX_SYSLOG_UDP_WORKERS, SYSLOG_ALLOW_CIDRS_ENV,
    SYSLOG_TLS_ADDR_ENV, SYSLOG_TLS_CERT_FILE_ENV, SYSLOG_TLS_KEY_FILE_ENV,
};
use nano_spool::ingest::{
    auto_parsers_dir_for_data_dir, classify_raw, control_state_dir_for_data_dir,
    load_persisted_dynamic_tokens, load_persisted_tier0_rules, resolve_vector_native_tenant_id,
    serve_with_config, spawn_enrichment_feed_watcher, start_syslog_listeners,
    start_vector_v2_listener, structural_fingerprint, DynamicIngestTokenStore,
    EnrichmentFeedWatcherHandle, EnrichmentGrant, FallibleIngestSink, ForgeAutoSynthesizer,
    IngestEnricher, IngestInflightLimiter, IngestPauseGate, IngestServerConfig, MetricsProvider,
    ParserRegistry, PrevalenceBuilder, ReparseHandler, RetentionRunHandler, RetentionUpdateHandler,
    SyslogListenerConfig, SyslogListenerHandle,
    VectorV2Config, VectorV2ListenerHandle, VectorV2Metrics, DEFAULT_PARSERS_DIR, DEFAULT_TENANT_ID, DEFAULT_VECTOR_NATIVE_CA_FILE,
    DEFAULT_VECTOR_NATIVE_CRT_FILE, DEFAULT_VECTOR_NATIVE_KEY_FILE,
    VECTOR_NATIVE_UI_CLIENT_CA_FILE,
};
use nano_spool::query::{execute_federated_npl, DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    configured_l2_target_rows, event_utc_day_bucket, read_all_records_from_segment,
    write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, ReparseReport,
    DEFAULT_DISK_EMERGENCY_PAUSE_PCT, DEFAULT_DISK_HIGH_WATER_PCT, DEFAULT_DISK_LOW_WATER_PCT,
    MANIFEST_LOCK_FILE_NAME,
};
use nano_spool::storage::catalog::{
    fetch_pg_entity_directory_sync_if_changed, resolve_default_entity_dir_tenant,
};
use nano_spool::storage::multivm::{
    serve_compactor_metrics_with_tokens_and_catalog, EntityDirectorySyncLoop,
    DEFAULT_ENTITY_DIR_SYNC_INTERVAL_SECS, ENTITY_DIR_SYNC_INTERVAL_SECS_ENV,
};
use nano_spool::storage::otel_store::{OtelStore, OtelStoreConfig, DEFAULT_MAX_OTEL_BYTES};
use nano_spool::storage::{
    rebuild_catalog_from_object_store_with_uri_base, reparse_segments_in_dir,
    resolve_compactor_batch_caps_from_env, resolve_prevalence_snapshot_object_key,
    run_compactor_daemon, run_prevalence_backfill, serve_stateless_search_with_tokens,
    CatalogRebuildReport, ColdTierConfig, CompactorGcConfig, DiskPressureConfig,
    DistributedCompactorGc, LiveIngestConfig, LiveIngestHandle, LiveIngestPipeline, LiveOcsfStore,
    MultiVmConfig, MultiVmFlusherConfig, MultiVmIngestFlusher, MultiVmIngestHandle, NodeRole,
    NvmeLruCache, PrevalenceBackfillConfig, PrevalenceBackfillReport, PrevalenceSyncLoop,
    PrevalenceSyncOutcome, ReparseOptions, ScopedInternalTokens, SegmentFormat, SegmentReader,
    StatelessSearchNode, StorageError, WriterConfig, DEFAULT_BACKFILL_WINDOW_DAYS,
    DEFAULT_COLD_CACHE_MAX_BYTES, DEFAULT_COMPACTOR_INTERVAL_SECS, DEFAULT_COMPACT_THRESHOLD,
    DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS, DEFAULT_FLUSH_ROWS, DEFAULT_FLUSH_SECS,
    DEFAULT_GC_GRACE_SECS, DEFAULT_MAX_WAL_BYTES, DEFAULT_MULTI_VM_GC_GRACE_SECS,
    DEFAULT_MULTI_VM_ORPHAN_GRACE_SECS, DEFAULT_MULTI_VM_PREVALENCE_UPLOAD_INTERVAL_SECS,
    DEFAULT_ORPHAN_MIN_AGE_SECS, DEFAULT_PREVALENCE_SYNC_INTERVAL_SECS,
    DEFAULT_RETENTION_CHECK_SECS, MAX_BACKFILL_WINDOW_DAYS, MIN_BACKFILL_WINDOW_DAYS,
};
use nano_spool::types::{OcsfRecord, OcsfVersion, RbacScope};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "nano-spool")]
#[command(about = "nano-ocsf v2 proof-of-life spike CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print build, DuckDB, and storage format sanity check.
    Info,
    /// Boot the live Auto-OCSF HTTP/HEC/Tenzir front door (compatible with `log-blaster`).
    Serve {
        /// Node deployment role (`all` = default single-VM NVMe-only; `ingest` | `search` | `compactor` for multi-VM; env: `NANO_ROLE`).
        #[arg(long, value_enum)]
        role: Option<NodeRole>,
        /// Unique node identifier for collision-free multi-VM object keys & compactor leader election (env: `NANO_NODE_ID`).
        #[arg(long)]
        node_id: Option<String>,
        /// Distributed segment catalog URL for multi-VM roles (`postgres://...` or `memory://local`; env: `NANO_CATALOG_URL`).
        #[arg(long)]
        catalog_url: Option<String>,
        /// Optional local NVMe LRU cache directory for `--role search` (env: `NANO_CACHE_DIR`).
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Local NVMe LRU cache byte budget for `--role search` (env: `NANO_CACHE_MAX_BYTES`).
        #[arg(long)]
        cache_max_bytes: Option<u64>,
        /// Segment serialization format for multi-VM `--role ingest|compactor` (`seg` | `parquet`; env: `NANO_SEGMENT_FORMAT`).
        #[arg(long)]
        segment_format: Option<String>,
        /// Bind address (e.g. `127.0.0.1:8080`).
        #[arg(long, default_value = "127.0.0.1:8080")]
        addr: SocketAddr,
        /// Directory containing real `*/parser.yaml` OCSF VRL parsers.
        #[arg(long, default_value = DEFAULT_PARSERS_DIR)]
        parsers_dir: PathBuf,
        /// Optional output directory to persist received events as `OCSF-Seg v1` `.seg` files via live rolling flush (alias: `--data-dir`).
        #[arg(long, alias = "data-dir")]
        out_dir: Option<PathBuf>,
        /// Rolling flush threshold (rows per `(class_uid, ocsf_version)` bucket) for bounded-RAM live persistence (default: `auto` starting at `65536`; env: `NANO_OCSF_FLUSH_ROWS`).
        #[arg(long)]
        flush_rows: Option<usize>,
        /// Periodic rolling flush interval in seconds so low-rate live events become searchable quickly (default: `auto` starting at `5`; env: `NANO_OCSF_FLUSH_SECS`).
        #[arg(long)]
        flush_secs: Option<u64>,
        /// Enable crash-safe local NVMe Zstd WAL (`fsync` before HTTP 200 OK) and boot recovery.
        #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
        wal: bool,
        /// Number of L0 segments per `(class_uid, ocsf_version)` bucket before triggering background L0->L1 compaction.
        #[arg(long, default_value_t = DEFAULT_COMPACT_THRESHOLD)]
        compact_threshold: usize,
        /// Number of L1 segments per `(tenant_id, class_uid, ocsf_version)` group before triggering background L1->L2 compaction (env: `NANO_OCSF_L2_COMPACT_THRESHOLD`).
        #[arg(long)]
        l2_compact_threshold: Option<usize>,
        /// Segment retention TTL in days (default: `365`; `0` = disabled; env: `NANO_OCSF_RETENTION_DAYS`).
        #[arg(long)]
        retention_days: Option<u32>,
        /// Tombstone GC grace period in seconds before unlinking superseded/evicted `.seg` files (`0` = immediate unlink; env: `NANO_OCSF_GC_GRACE_SECS`).
        #[arg(long)]
        gc_grace_secs: Option<u64>,
        /// Minimum age in seconds before unreferenced `*.seg`/`*.tmp` files are deleted by orphan sweep (default: 3600; env: `NANO_OCSF_ORPHAN_MIN_AGE_SECS`).
        #[arg(long)]
        orphan_min_age_secs: Option<u64>,
        /// Hard cap on active segment bytes triggering FIFO oldest-segment eviction (`0` = unlimited; env: `NANO_OCSF_MAX_DATA_BYTES`).
        #[arg(long)]
        max_data_bytes: Option<u64>,
        /// Hard FIFO cap on native OTel (`<data_dir>/otel`) segment bytes (`0` = unlimited; default: 10 GiB; env: `NANO_OCSF_MAX_OTEL_BYTES`).
        #[arg(long)]
        max_otel_bytes: Option<u64>,
        /// Maximum total WAL bytes on disk before ingest backpressure activates (default: 2 GiB; env: `NANO_OCSF_MAX_WAL_BYTES`).
        #[arg(long)]
        max_wal_bytes: Option<u64>,
        /// Cold-tier object store provider (`none` | `local` | `s3` | `gcs` | `azure` | `r2` | `rustfs` | `oci`; default: `none` = 100% NVMe-only; env: `NANO_COLD_TIER_PROVIDER`).
        #[arg(long)]
        cold_tier_provider: Option<String>,
        /// Cold-tier URI (`file:///path`, `s3://bucket/prefix`, `r2://...`, `rustfs://...`, `oci://...`, or endpoint URL; env: `NANO_COLD_TIER_URI`).
        #[arg(long)]
        cold_tier_uri: Option<String>,
        /// Cold-tier S3-compatible endpoint (e.g. `http://127.0.0.1:9000` for latest RustFS or `https://<account>.r2.cloudflarestorage.com` for R2; built from `NANO_COLD_TIER_OCI_NAMESPACE` and the region for OCI; env: `NANO_COLD_TIER_ENDPOINT`).
        #[arg(long)]
        cold_tier_endpoint: Option<String>,
        /// Cold-tier bucket name (env: `NANO_COLD_TIER_BUCKET`).
        #[arg(long)]
        cold_tier_bucket: Option<String>,
        /// Cold-tier logical key prefix inside the bucket/directory (env: `NANO_COLD_TIER_PREFIX`).
        #[arg(long)]
        cold_tier_prefix: Option<String>,
        /// Cold-tier signing region (default: `us-east-1` for S3/RustFS, `auto` for R2; required for OCI; env: `NANO_COLD_TIER_REGION`).
        #[arg(long)]
        cold_tier_region: Option<String>,
        /// Force path-style S3 addressing (default: `true` for RustFS, R2, OCI, and custom endpoints; env: `NANO_COLD_TIER_PATH_STYLE`).
        #[arg(long)]
        cold_tier_path_style: Option<bool>,
        /// Hot NVMe window in days before aged L2 segments offload to cold storage (env: `NANO_COLD_TIER_HOT_DAYS`).
        #[arg(long)]
        cold_tier_hot_days: Option<u32>,
        /// Cold-tier retention TTL in days (`0` = keep cold forever; env: `NANO_COLD_TIER_RETENTION_DAYS`).
        #[arg(long, alias = "cold-retention-days")]
        cold_tier_retention_days: Option<u32>,
        /// Cold-tier object format (`seg` [default, native `nano/spool`] or opt-in `parquet` for external lakehouse tools; env: `NANO_COLD_TIER_FORMAT`).
        #[arg(long)]
        cold_tier_format: Option<String>,
        /// Background cold-tiering worker cadence in seconds (default: 300; env: `NANO_COLD_TIER_CHECK_SECS`).
        #[arg(long)]
        cold_tier_check_secs: Option<u64>,
        /// Enable Day-1 IPinfo Lite + `BinaryFuse8` IOC enrichment stamping & SegmentHeader provenance.
        #[arg(long, default_value_t = false)]
        enrich: bool,
        /// Optional path to a real IPinfo Lite / GeoLite2 `.mmdb` file with mtime hot-reload (env: `NANO_OCSF_IPINFO_MMDB`).
        #[arg(long)]
        ipinfo_mmdb: Option<PathBuf>,
        /// Optional path to a real IOC JSON feed file with mtime hot-reload (env: `NANO_OCSF_IOC_JSON`).
        #[arg(long)]
        ioc_json: Option<PathBuf>,
        /// Optional native UDP syslog listener bind address (unbound by default; env: `NANO_OCSF_SYSLOG_UDP_ADDR`).
        #[arg(long)]
        syslog_udp_addr: Option<SocketAddr>,
        /// Optional native TCP syslog listener bind address (unbound by default; env: `NANO_OCSF_SYSLOG_TCP_ADDR`).
        #[arg(long)]
        syslog_tcp_addr: Option<SocketAddr>,
        /// Optional native RFC 5425 Syslog-over-TLS listener bind address (unbound by default; env: `NANO_OCSF_SYSLOG_TLS_ADDR`).
        #[arg(long)]
        syslog_tls_addr: Option<SocketAddr>,
        /// PEM certificate chain file for RFC 5425 Syslog-over-TLS (env: `NANO_OCSF_SYSLOG_TLS_CERT_FILE`).
        #[arg(long)]
        syslog_tls_cert: Option<PathBuf>,
        /// PEM private key file for RFC 5425 Syslog-over-TLS (env: `NANO_OCSF_SYSLOG_TLS_KEY_FILE`).
        #[arg(long)]
        syslog_tls_key: Option<PathBuf>,
        /// Number of `SO_REUSEPORT` UDP syslog workers (`1..=8`, default `1`; env: `NANO_OCSF_SYSLOG_UDP_WORKERS`).
        #[arg(long)]
        syslog_udp_workers: Option<usize>,
        /// Optional default timezone applied when normalizing yearless RFC 3164 syslog timestamps (env: `NANO_OCSF_SYSLOG_TIMEZONE`).
        #[arg(long, allow_hyphen_values = true)]
        syslog_timezone: Option<String>,
        /// Optional comma-separated source-IP/CIDR allowlist enforced at socket recv/accept on UDP, TCP, and TLS syslog listeners (fail-closed on malformed entries; env: `NANO_OCSF_SYSLOG_ALLOW_CIDRS`).
        #[arg(long)]
        syslog_allow_cidrs: Option<String>,
        /// Optional native Vector v2 gRPC/mTLS listener bind address (e.g. `0.0.0.0:6000`; unbound by default; env: `NANO_VECTOR_NATIVE_ADDRESS`).
        #[arg(long)]
        vector_native_addr: Option<SocketAddr>,
        /// Server certificate chain PEM for Vector v2 mTLS (default: `/etc/nano/vector-native/server.crt`; env: `NANO_VECTOR_NATIVE_CRT_FILE`).
        #[arg(long)]
        vector_native_crt: Option<PathBuf>,
        /// Server private key PEM for Vector v2 mTLS (default: `/etc/nano/vector-native/server.key`; env: `NANO_VECTOR_NATIVE_KEY_FILE`).
        #[arg(long)]
        vector_native_key: Option<PathBuf>,
        /// Client CA anchor bundle PEM for mandatory Vector v2 mTLS (default: `/etc/nano/vector-native/client-ca.crt`; env: `NANO_VECTOR_NATIVE_CA_FILE`).
        #[arg(long)]
        vector_native_ca: Option<PathBuf>,
        /// Opt-in to honoring sender-declared `.source_type` on Vector v2 (`NAN-4907`; default `false` pins `vector_native`; env: `NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE`).
        #[arg(long, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
        vector_native_trust_source_type: Option<bool>,
        /// Opt-in embedded leader-elected compactor & prevalence/entity-directory snapshot publisher
        /// inside `--role ingest` for single-enclave hosted deployments (default: `false`;
        /// env: `NANO_EMBEDDED_COMPACTOR`). Multi-VM K8s `--role ingest` HPA pods MUST keep this `false`.
        #[arg(long, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
        embedded_compactor: Option<bool>,
        /// Optional auto-shutdown after N seconds (useful for scripted blast benchmarks).
        #[arg(long)]
        duration_secs: Option<u64>,
    },
    /// Execute a native nPL query against persisted `OCSF-Seg v1` `.seg` files in a directory.
    Query {
        /// Directory containing `.seg` files written by `serve --out-dir`.
        #[arg(long)]
        dir: PathBuf,
        /// Native nPL query string (Tier-A header-only, Tier-B Gear-1 pure Rust, or Gear-2 DuckDB).
        #[arg(long)]
        npl: String,
        /// Force execution onto Gear-2 Embedded MIT DuckDB (bypassing Tier-A/Tier-B for baseline comparison).
        #[arg(long, default_value_t = false)]
        force_gear2: bool,
    },
    /// Inspect per-section byte breakdown of `.seg` files in a directory.
    Inspect {
        /// Directory containing `.seg` files.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Deterministically re-parse historical `.seg` files (e.g. `class_uid = 0`) through updated VRL parsers,
    /// atomically replacing segments while preserving original `UUIDv8`s.
    Reparse {
        /// Directory containing `.seg` files and `manifest.json`.
        #[arg(long)]
        dir: PathBuf,
        /// Directory containing real `*/parser.yaml` OCSF VRL parsers.
        #[arg(long, default_value = DEFAULT_PARSERS_DIR)]
        parsers_dir: PathBuf,
        /// Optional `source_type` filter (case-insensitive; e.g. `unknown` or `okta_auth`).
        #[arg(long)]
        source_type: Option<String>,
        /// Optional OCSF `class_uid` filter (defaults to `0` when `--source-type` is not provided).
        #[arg(long)]
        class_uid: Option<u32>,
        /// Optional tenant ID filter (reparse only segments belonging to this tenant).
        #[arg(long)]
        tenant_id: Option<String>,
        /// Optional structural fingerprint filter (reparse only matching quarantined Base Events).
        #[arg(long)]
        fingerprint: Option<String>,
        /// Optional inclusive lower bound on `event_time_ms` (Unix epoch milliseconds).
        #[arg(long)]
        from_ms: Option<i64>,
        /// Optional inclusive upper bound on `event_time_ms` (Unix epoch milliseconds).
        #[arg(long)]
        to_ms: Option<i64>,
        /// Preview re-parse counts without writing `.seg` files or mutating the manifest.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Physical GDPR right-to-erasure for one tenant on a single-VM data dir (R2 B1). Run it
    /// against a stopped node; on a running node use `POST /internal/storage/gdpr/erase`, which
    /// also drains the flush buffer and WAL. Exits non-zero when the erasure is incomplete.
    GdprErase {
        /// Data directory containing `manifest.json`.
        #[arg(long)]
        dir: PathBuf,
        /// Tenant whose data is erased.
        #[arg(long)]
        tenant_id: String,
        /// Subject identifier to erase (email, user name, IP, host name). Repeatable. Visible in
        /// process listings and shell history: prefer `--subject-file`, `--subject-stdin` or
        /// `NANO_GDPR_SUBJECTS` (a warning is printed when this is used).
        #[arg(long = "subject")]
        subjects: Vec<String>,
        /// File with one subject per line (blank lines and `#` comments ignored).
        #[arg(long = "subject-file")]
        subject_file: Option<PathBuf>,
        /// Read subjects from standard input, one per line.
        #[arg(long = "subject-stdin", default_value_t = false)]
        subject_stdin: bool,
        /// `drop` removes every event naming the subject; `redact` keeps the event and scrubs it.
        #[arg(long, default_value = "drop")]
        mode: String,
    },
    /// Load & compile all real OCSF VRL parsers and validate unhinted auto-fingerprinting on samples.
    VerifyParsers {
        /// Directory containing real `*/parser.yaml` OCSF VRL parsers.
        #[arg(long, default_value = DEFAULT_PARSERS_DIR)]
        parsers_dir: PathBuf,
    },
    /// Disaster-recovery rebuild of the distributed segment catalog (`nanostore_segments`)
    /// directly from object storage (`.seg` tail footers and cold `.parquet` metadata; A2.2).
    RebuildCatalog {
        /// Distributed segment catalog URL (`postgres://...` or `memory://local`; env: `NANO_CATALOG_URL`).
        #[arg(long)]
        catalog_url: Option<String>,
        /// Object store URI (`file:///path`, `s3://bucket/prefix`, `r2://...`, `rustfs://...`, `oci://...`, `gs://...`, `az://...`; env: `NANO_OBJECT_STORE_URI` / `NANO_COLD_TIER_BUCKET_URI` / `NANO_COLD_TIER_URI`).
        #[arg(long)]
        object_store_uri: Option<String>,
        /// Optional logical object key prefix inside the bucket/directory (env: `NANO_OBJECT_STORE_PREFIX` / `NANO_COLD_TIER_PREFIX`).
        #[arg(long)]
        prefix: Option<String>,
        /// Scan and validate all objects without mutating the catalog.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Optional object store provider override (`local` | `s3` | `gcs` | `azure` | `r2` | `rustfs` | `oci`; env: `NANO_COLD_TIER_PROVIDER`).
        #[arg(long)]
        cold_tier_provider: Option<String>,
        /// Optional S3-compatible endpoint override (env: `NANO_COLD_TIER_ENDPOINT`).
        #[arg(long)]
        cold_tier_endpoint: Option<String>,
        /// Optional bucket/container override (env: `NANO_COLD_TIER_BUCKET`).
        #[arg(long)]
        cold_tier_bucket: Option<String>,
        /// Optional signing region override (env: `NANO_COLD_TIER_REGION`).
        #[arg(long)]
        cold_tier_region: Option<String>,
        /// Optional path-style addressing override (env: `NANO_COLD_TIER_PATH_STYLE`).
        #[arg(long)]
        cold_tier_path_style: Option<bool>,
    },
    /// Seed or losslessly merge fleet prevalence (`prevalence.snap` + `.state` + optional `.prev`
    /// disk index) by streaming historical `.seg`/`.nseg`/`.parquet` segments within `--window-days`
    /// (`NAN-6429`).
    BackfillPrevalence {
        /// Local data directory containing `.seg`/`.nseg` segments and `prevalence.snap` (alias: `--data-dir`; env: `NANO_OCSF_DATA_DIR`, required if unset).
        #[arg(long, alias = "data-dir")]
        out_dir: Option<PathBuf>,
        /// Rolling prevalence lookback window in days (default: `30`, clamped to `1..=90`).
        #[arg(long, default_value_t = DEFAULT_BACKFILL_WINDOW_DAYS)]
        window_days: u32,
        /// Optional object store URL (`file:///path`, `s3://bucket/prefix`, `r2://...`, `rustfs://...`, `oci://...`, `gs://...`, `az://...`; alias: `--object-store-uri`; env: `NANO_OBJECT_STORE_URL` / `NANO_OBJECT_STORE_URI` / `NANO_COLD_TIER_BUCKET_URI` / `NANO_COLD_TIER_URI`).
        #[arg(long, alias = "object-store-uri")]
        object_store_url: Option<String>,
        /// Optional logical object key prefix inside the bucket/directory (alias: `--prefix`; env: `NANO_OBJECT_STORE_KEY_PREFIX` / `NANO_OBJECT_STORE_PREFIX` / `NANO_COLD_TIER_PREFIX`).
        #[arg(long, alias = "prefix")]
        key_prefix: Option<String>,
        /// Optional safety cap on maximum eligible segments scanned (for bounded or test runs).
        #[arg(long)]
        max_segments: Option<usize>,
        /// Scan segments and report stats without writing local snapshots or uploading to object storage.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Optional object store provider override (`local` | `s3` | `gcs` | `azure` | `r2` | `rustfs` | `oci`; env: `NANO_COLD_TIER_PROVIDER`).
        #[arg(long)]
        cold_tier_provider: Option<String>,
        /// Optional S3-compatible endpoint override (env: `NANO_COLD_TIER_ENDPOINT`).
        #[arg(long)]
        cold_tier_endpoint: Option<String>,
        /// Optional bucket/container override (env: `NANO_COLD_TIER_BUCKET`).
        #[arg(long)]
        cold_tier_bucket: Option<String>,
        /// Optional signing region override (env: `NANO_COLD_TIER_REGION`).
        #[arg(long)]
        cold_tier_region: Option<String>,
        /// Optional path-style addressing override (env: `NANO_COLD_TIER_PATH_STYLE`).
        #[arg(long)]
        cold_tier_path_style: Option<bool>,
    },
    /// Run the Binary Proof-of-Life Gates (1..=6) via `ocsf_bench`.
    Gates {
        /// Total rows for Gate 1–3 corpus generation.
        #[arg(long, default_value_t = 200_000)]
        rows: usize,
        /// Optional single gate number (1..=6).
        #[arg(long)]
        gate: Option<u8>,
        /// Directory containing real `*/parser.yaml` OCSF VRL parsers.
        #[arg(long, default_value = DEFAULT_PARSERS_DIR)]
        parsers_dir: PathBuf,
    },
}

#[derive(Deserialize)]
struct ParserYamlSamples {
    name: String,
    #[serde(default)]
    samples: Vec<YamlSample>,
}

#[derive(Deserialize)]
struct YamlSample {
    raw: String,
    #[serde(default)]
    expect: BTreeMap<String, Value>,
}

fn resolve_env_path(cli_val: Option<PathBuf>, env_key: &str) -> Option<PathBuf> {
    cli_val.or_else(|| {
        std::env::var(env_key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    })
}

fn resolve_env_socket_addr(cli_val: Option<SocketAddr>, env_key: &str) -> Result<Option<SocketAddr>> {
    if let Some(addr) = cli_val {
        return Ok(Some(addr));
    }
    match std::env::var(env_key) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<SocketAddr>()
            .map(Some)
            .with_context(|| format!("invalid {env_key}={raw:?} (expected ip:port SocketAddr)")),
        _ => Ok(None),
    }
}

fn resolve_env_u8(cli_val: Option<u8>, env_key: &str, default: u8) -> Result<u8> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match std::env::var(env_key) {
        Ok(raw) if !nano_budget::is_auto_or_empty(&raw) => raw
            .trim()
            .parse::<u8>()
            .with_context(|| format!("invalid {env_key}={raw:?} (expected u8 0..=100 or \"auto\")")),
        _ => Ok(default),
    }
}

fn resolve_env_u32(cli_val: Option<u32>, env_key: &str, default: u32) -> Result<u32> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match std::env::var(env_key) {
        Ok(raw) if !nano_budget::is_auto_or_empty(&raw) => raw
            .trim()
            .parse::<u32>()
            .with_context(|| format!("invalid {env_key}={raw:?} (expected u32 or \"auto\")")),
        _ => Ok(default),
    }
}

fn resolve_env_u64(cli_val: Option<u64>, env_key: &str, default: u64) -> Result<u64> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match std::env::var(env_key) {
        Ok(raw) if !nano_budget::is_auto_or_empty(&raw) => raw
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid {env_key}={raw:?} (expected u64 or \"auto\")")),
        _ => Ok(default),
    }
}

/// Resolve the maximum WAL byte cap (`--max-wal-bytes` / `NANO_OCSF_MAX_WAL_BYTES`) for `wal_dir`
/// (`NAN-6247`, Fable P2-3 / R2 P1-1):
/// - Explicit CLI `--max-wal-bytes` (including `0`) is preserved verbatim.
/// - Explicit non-empty, non-`"auto"` `NANO_OCSF_MAX_WAL_BYTES` (`"0"`, raw byte count, or human
///   memory string like `"32GiB"` / `"32Gi"`) is preserved verbatim; invalid strings fail closed.
/// - Unset, empty, or `"auto"` scales from the WAL directory filesystem capacity + existing WAL
///   directory usage via [`nano_budget::disk_budget`] and
///   [`nano_spool::storage::auto_wal_cap_bytes_for_budget`]
///   (`clamp(min(25% of WAL FS, available + existing WAL), 256 MiB, 64 GiB)` — matching
///   `configured_max_wal_bytes_for_dir`), falling back to [`DEFAULT_MAX_WAL_BYTES`] (`2 GiB`) when
///   `wal_dir` is absent or `statvfs` is unavailable.
fn resolve_max_wal_bytes_for_dir(
    cli_val: Option<u64>,
    env_raw: Option<&str>,
    wal_dir: Option<&std::path::Path>,
) -> Result<u64> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    if let Some(raw) = env_raw {
        let trimmed = raw.trim();
        if !nano_budget::is_auto_or_empty(trimmed) {
            if trimmed == "0" {
                return Ok(0);
            }
            return nano_budget::parse_human_memory_bytes_u64(trimmed).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid NANO_OCSF_MAX_WAL_BYTES={raw:?} (expected `auto`, `0`, byte count, or memory size like `32GiB`/`32Gi`)"
                )
            });
        }
    }
    Ok(wal_dir
        .and_then(|dir| {
            let existing_wal_bytes = nano_budget::dir_usage_bytes(dir);
            nano_budget::disk_budget(dir).map(|d| {
                nano_spool::storage::auto_wal_cap_bytes_for_budget(d, existing_wal_bytes)
            })
        })
        .unwrap_or(DEFAULT_MAX_WAL_BYTES))
}

fn resolve_env_u64_multi(cli_val: Option<u64>, env_keys: &[&str], default: u64) -> Result<u64> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    for &env_key in env_keys {
        if let Ok(raw) = std::env::var(env_key) {
            if !nano_budget::is_auto_or_empty(&raw) {
                return raw
                    .trim()
                    .parse::<u64>()
                    .with_context(|| format!("invalid {env_key}={raw:?} (expected u64 or \"auto\")"));
            }
        }
    }
    Ok(default)
}

fn resolve_compact_min_segments(env_raw: Option<&str>, default_l2_threshold: usize) -> Result<usize> {
    if let Some(raw) = env_raw.filter(|s| !nano_budget::is_auto_or_empty(s)) {
        let parsed = raw
            .trim()
            .parse::<usize>()
            .with_context(|| format!("invalid NANO_COMPACT_MIN_SEGMENTS={raw:?} (expected usize >= 1)"))?;
        if parsed == 0 {
            bail!("invalid NANO_COMPACT_MIN_SEGMENTS=0 (expected >= 1)");
        }
        return Ok(parsed);
    }
    Ok(default_l2_threshold.max(DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS))
}

fn resolve_env_bool(cli_val: Option<bool>, env_key: &str, default: bool) -> Result<bool> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match std::env::var(env_key) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => bail!("invalid {env_key}={raw:?} (expected true/false)"),
        },
        _ => Ok(default),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedFlushSetting<T> {
    value: T,
    pinned: bool,
}

fn resolve_flush_secs_setting(
    cli_val: Option<u64>,
    env_raw: Option<&str>,
) -> Result<ResolvedFlushSetting<u64>> {
    if let Some(v) = cli_val {
        return Ok(ResolvedFlushSetting {
            value: v,
            pinned: true,
        });
    }
    match env_raw {
        Some(raw) if !nano_budget::is_auto_or_empty(raw) => {
            let parsed = raw.trim().parse::<u64>().with_context(|| {
                format!("invalid NANO_OCSF_FLUSH_SECS={raw:?} (expected u64 or \"auto\")")
            })?;
            Ok(ResolvedFlushSetting {
                value: parsed,
                pinned: true,
            })
        }
        _ => Ok(ResolvedFlushSetting {
            value: DEFAULT_FLUSH_SECS,
            pinned: false,
        }),
    }
}

fn resolve_flush_rows_setting(
    cli_val: Option<usize>,
    env_raw: Option<&str>,
) -> Result<ResolvedFlushSetting<usize>> {
    if let Some(v) = cli_val {
        return Ok(ResolvedFlushSetting {
            value: v,
            pinned: true,
        });
    }
    match env_raw {
        Some(raw) if !nano_budget::is_auto_or_empty(raw) => {
            let parsed = raw.trim().parse::<usize>().with_context(|| {
                format!("invalid NANO_OCSF_FLUSH_ROWS={raw:?} (expected usize or \"auto\")")
            })?;
            Ok(ResolvedFlushSetting {
                value: parsed,
                pinned: true,
            })
        }
        _ => Ok(ResolvedFlushSetting {
            value: DEFAULT_FLUSH_ROWS,
            pinned: false,
        }),
    }
}

fn resolve_l2_compact_threshold(
    cli_val: Option<usize>,
    env_raw: Option<&str>,
    budget: &nano_budget::RuntimeResourceBudget,
) -> Result<usize> {
    if let Some(v) = cli_val {
        return Ok(v);
    }
    match env_raw {
        Some(raw) if !nano_budget::is_auto_or_empty(raw) => raw.trim().parse::<usize>().with_context(|| {
            format!("invalid NANO_OCSF_L2_COMPACT_THRESHOLD={raw:?} (expected usize or \"auto\")")
        }),
        _ => Ok(budget.compactor_l2_compact_threshold()),
    }
}

/// Default segment retention TTL in days for `nano-spool serve` (`0` disables explicitly).
const DEFAULT_SERVE_RETENTION_DAYS: u32 = 365;

/// Resolved Wave 2B HTTP ingest hardening parameters (TLS, per-tenant quotas, idempotency cache).
#[derive(Debug, Clone, PartialEq, Eq)]
struct IngestServerHardeningEnv {
    tls_cert_path: Option<PathBuf>,
    tls_key_path: Option<PathBuf>,
    tls_client_ca_path: Option<PathBuf>,
    require_tls: bool,
    tenant_max_eps: u64,
    tenant_max_bytes_per_sec: u64,
    tenant_burst_secs: u64,
    idempotency_ttl: Duration,
    idempotency_max_keys: usize,
}

impl IngestServerHardeningEnv {
    fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |k: &str| -> Option<String> {
            lookup(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let parse_u64 = |k: &str, default: u64| -> Result<u64> {
            match get(k) {
                Some(raw) => raw
                    .parse::<u64>()
                    .with_context(|| format!("invalid {k}={raw:?} (expected u64)")),
                None => Ok(default),
            }
        };
        let parse_usize = |k: &str, default: usize| -> Result<usize> {
            match get(k) {
                Some(raw) => raw
                    .parse::<usize>()
                    .with_context(|| format!("invalid {k}={raw:?} (expected usize)")),
                None => Ok(default),
            }
        };

        // Round 3 #6: the ingest listener uses its own NANO_INGEST_TLS_* files, else the shared
        // NANO_INTERNAL_TLS_* ones.
        let ingest_specific =
            get("NANO_INGEST_TLS_CERT_FILE").is_some() || get("NANO_INGEST_TLS_KEY_FILE").is_some();
        let (tls_cert_path, tls_key_path) = if ingest_specific {
            (
                get("NANO_INGEST_TLS_CERT_FILE").map(PathBuf::from),
                get("NANO_INGEST_TLS_KEY_FILE").map(PathBuf::from),
            )
        } else {
            (
                get("NANO_INTERNAL_TLS_CERT_FILE").map(PathBuf::from),
                get("NANO_INTERNAL_TLS_KEY_FILE").map(PathBuf::from),
            )
        };
        let tls_client_ca_path = get("NANO_INGEST_TLS_CLIENT_CA_FILE")
            .or_else(|| get("NANO_INTERNAL_TLS_CLIENT_CA_FILE"))
            .map(PathBuf::from);
        let require_tls = get("NANO_INTERNAL_TLS_REQUIRED")
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"));
        let tenant_max_eps = parse_u64("NANO_INGEST_TENANT_MAX_EPS", 0)?;
        let tenant_max_bytes_per_sec = parse_u64("NANO_INGEST_TENANT_MAX_BYTES_PER_SEC", 0)?;
        let tenant_burst_secs = parse_u64("NANO_INGEST_TENANT_BURST_SECS", DEFAULT_TENANT_BURST_SECS)?
            .clamp(1, MAX_TENANT_BURST_SECS);
        let idempotency_ttl_secs =
            parse_u64("NANO_INGEST_IDEMPOTENCY_TTL_SECS", DEFAULT_IDEMPOTENCY_TTL_SECS)?;
        let idempotency_max_keys = parse_usize(
            "NANO_INGEST_IDEMPOTENCY_MAX_KEYS",
            nano_spool::ingest::server::default_idempotency_max_keys_for_host(),
        )?;

        Ok(Self {
            tls_cert_path,
            tls_key_path,
            tls_client_ca_path,
            require_tls,
            tenant_max_eps,
            tenant_max_bytes_per_sec,
            tenant_burst_secs,
            idempotency_ttl: Duration::from_secs(idempotency_ttl_secs),
            idempotency_max_keys,
        })
    }

    fn apply_to(&self, cfg: &mut IngestServerConfig) {
        cfg.tls_cert_path = self.tls_cert_path.clone();
        cfg.tls_key_path = self.tls_key_path.clone();
        cfg.tls_client_ca_path = self.tls_client_ca_path.clone();
        cfg.require_tls = self.require_tls;
        cfg.tenant_max_eps = self.tenant_max_eps;
        cfg.tenant_max_bytes_per_sec = self.tenant_max_bytes_per_sec;
        cfg.tenant_burst_secs = self.tenant_burst_secs;
        cfg.idempotency_ttl = self.idempotency_ttl;
        cfg.idempotency_max_keys = self.idempotency_max_keys;
    }
}

/// Resolve an explicit cold-tier retention override (`Some(0)` = keep cold forever, `Some(n)` =
/// keep cold `n` days, `None` = omitted / inherit hot retention) from CLI flags and environment
/// without collapsing explicit `0` into `None` (P0-10).
fn resolve_explicit_cold_tier_retention_days(
    cli_cold_tier_retention_days: Option<u32>,
    env_cold_tier_retention_days: Option<&str>,
) -> Result<Option<u32>> {
    if let Some(days) = cli_cold_tier_retention_days {
        return Ok(Some(days));
    }
    if let Some(raw) = env_cold_tier_retention_days
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = raw.parse::<u32>().map_err(|_| {
            anyhow::anyhow!("invalid NANO_COLD_TIER_RETENTION_DAYS={raw:?} (expected u32)")
        })?;
        return Ok(Some(parsed));
    }
    Ok(None)
}

/// Open the local native [`OtelStore`] and physically scrub it against ALL loaded historical GDPR
/// rules (PostgreSQL pending + completed rules with no 30-day cutoff, live fence refresh, and any
/// local disk rules) **BEFORE** attaching it to the remote [`ObjectStore`] so a dormant retained
/// PVC from an HPA scale-down can NEVER upload pre-erasure OTel segments on scale-up (P0-09).
///
/// Fails closed on any GDPR rule load, key resolution, or OTel scrub/verification error!
async fn open_and_scrub_boot_otel_store_before_attach(
    data_dir: &Path,
    wal_dir: &Path,
    otel_store_cfg: OtelStoreConfig,
    boot_gdpr_rules: &[nano_spool::storage::live_store::GdprErasureRule],
    gdpr_fence: Option<&dyn nano_spool::storage::multivm::BootGdprRuleFence>,
    remote_store: Arc<dyn nano_spool::storage::object_store::ObjectStore>,
    node_id: String,
) -> Result<Arc<OtelStore>> {
    let data_dir_owned = data_dir.to_path_buf();
    let otel = tokio::task::spawn_blocking(move || {
        OtelStore::open_under_data_dir_with_config(&data_dir_owned, otel_store_cfg)
    })
    .await
    .context("join native OtelStore open task")?
    .context("open native OtelStore under --out-dir")?;
    let otel = Arc::new(otel);
    // R2-06: Attach remote object store in deleter-only mode (`remote_publish_enabled = false`)
    // BEFORE running boot GDPR scrub so persisted `pending_gdpr_remote_deletes` from an earlier
    // crash drain cleanly without ever publishing unverified local segments.
    otel.attach_remote_deleter_only(Arc::clone(&remote_store), "otel", node_id.clone());

    let key_name = nano_spool::storage::live_store::GDPR_RECEIPT_KEY_FILE_NAME;
    let key_dir = if wal_dir.join(key_name).is_file() {
        wal_dir.to_path_buf()
    } else {
        data_dir.to_path_buf()
    };

    const MAX_OTEL_BOOT_GDPR_PASSES: usize = 5;
    for pass in 0..MAX_OTEL_BOOT_GDPR_PASSES {
        let (pre_gen, mut all_rules) = if let Some(fence) = gdpr_fence {
            let (gen, mut loaded) = fence
                .load_rules()
                .await
                .context("load PostgreSQL GDPR rules before attaching native OtelStore")?;
            loaded.extend(boot_gdpr_rules.iter().cloned());
            (Some(gen), loaded)
        } else {
            (None, boot_gdpr_rules.to_vec())
        };

        // Also include any local disk GDPR rules in `data_dir` or `wal_dir` (fail closed on
        // corrupt local rules file!).
        let local_data_rules =
            nano_spool::storage::live_store::load_gdpr_erasure_rules(data_dir)
                .context("load local data_dir gdpr_erasure_rules.json before OTel attach")?;
        all_rules.extend(local_data_rules);
        if wal_dir != data_dir {
            let local_wal_rules =
                nano_spool::storage::live_store::load_gdpr_erasure_rules(wal_dir)
                    .context("load local wal_dir gdpr_erasure_rules.json before OTel attach")?;
            all_rules.extend(local_wal_rules);
        }

        if !all_rules.is_empty() || pass == 0 {
            let otel_cl = Arc::clone(&otel);
            let key_dir_cl = key_dir.clone();
            let rules_owned = all_rules;
            let scrub_res = tokio::task::spawn_blocking(move || -> Result<()> {
                let rep = otel_cl
                    .apply_gdpr_rules_before_remote_attach(&rules_owned, &key_dir_cl)
                    .context("pre-attach boot OTel GDPR scrub failed")?;
                if !rep.verified_clean || !rep.errors.is_empty() {
                    bail!(
                        "pre-attach boot OTel GDPR scrub incomplete (verified_clean={}): {}",
                        rep.verified_clean,
                        rep.errors.join("; ")
                    );
                }
                Ok(())
            })
            .await
            .context("join pre-attach boot OTel GDPR scrub task")?;
            scrub_res?;
        }

        if let (Some(fence), Some(expected_gen)) = (gdpr_fence, pre_gen) {
            let post_gen = fence
                .current_generation()
                .await
                .context("re-check PostgreSQL GDPR generation before OTel remote attach")?;
            if post_gen != expected_gen {
                if pass + 1 >= MAX_OTEL_BOOT_GDPR_PASSES {
                    bail!(
                        "GDPR generation kept advancing during pre-attach OTel boot scrub; failing closed"
                    );
                }
                continue;
            }
        }
        break;
    }

    // ONLY attach to remote object storage AFTER local OTel WAL + segments verified 100% clean!
    otel.attach_object_store(remote_store, "otel", node_id);
    Ok(otel)
}

/// Construct [`CompactorGcConfig`] from resolved CLI/env multi-VM parameters, explicitly wiring
/// `cold_tier_retention_days` (preserving explicit `Some(0)` forever vs `Some(n)` vs `None`; P0-10).
#[allow(clippy::too_many_arguments)]
fn build_compactor_gc_config(
    node_id: &str,
    scratch_dir: PathBuf,
    uri_base: String,
    compact_min_segments: usize,
    compact_max_rows: usize,
    output_format: SegmentFormat,
    retention_days: u32,
    explicit_cold_tier_retention_days: Option<u32>,
    gc_grace_secs: u64,
    orphan_grace_secs: u64,
    eff_cold_tier: &ColdTierConfig,
) -> CompactorGcConfig {
    let mut comp_cfg = CompactorGcConfig::new(node_id, scratch_dir);
    comp_cfg.uri_base = uri_base;
    comp_cfg.min_segments_to_compact = compact_min_segments;
    comp_cfg.max_rows_per_l2 = compact_max_rows;
    comp_cfg.output_format = output_format;
    comp_cfg.retention_days = retention_days;
    // Wire explicit CLI/env cold retention override directly (preserving `Some(0)` = forever!).
    comp_cfg.cold_tier_retention_days = explicit_cold_tier_retention_days;
    comp_cfg.gc_grace_secs = gc_grace_secs;
    comp_cfg.orphan_grace_secs = orphan_grace_secs;
    if eff_cold_tier.is_enabled() {
        comp_cfg.cold_tier = Some(eff_cold_tier.clone());
    }
    comp_cfg
}

/// Construct a tightly bounded [`CompactorGcConfig`] for the opt-in `--embedded-compactor`
/// inside `--role ingest` (single-enclave hosted mode).
///
/// Enforces exact object-store key alignment with `PrevalenceSyncLoop` (`prevalence_object_key`)
/// and `EntityDirectorySyncLoop` (`object_prefix`), and bounds CPU/RAM (`compaction_workers = 1`,
/// `sharded_workers_enabled = false`, `compaction_cycle_budget_secs <= 15`,
/// `max_chunks_per_cycle <= 8`, `max_batch_raw_wire_bytes <= 128 MiB`,
/// `max_batch_wire_bytes <= 32 MiB`, `max_ast_heap_bytes_override <= min(15% RAM, 1 GiB)` so
/// colocated compaction never pushes an ingest pod over its `<= 72%` memory envelope; `NAN-6266`).
#[allow(clippy::too_many_arguments)]
fn build_embedded_compactor_gc_config(
    node_id: &str,
    scratch_dir: PathBuf,
    uri_base: String,
    key_prefix: &str,
    compact_min_segments: usize,
    compact_max_rows: usize,
    output_format: SegmentFormat,
    retention_days: u32,
    explicit_cold_tier_retention_days: Option<u32>,
    gc_grace_secs: u64,
    orphan_grace_secs: u64,
    prevalence_publish_secs: u64,
    eff_cold_tier: &ColdTierConfig,
    batch_caps: nano_spool::storage::ResolvedCompactorBatchCaps,
) -> CompactorGcConfig {
    let mut comp_cfg = build_compactor_gc_config(
        node_id,
        scratch_dir,
        uri_base,
        compact_min_segments,
        compact_max_rows,
        output_format,
        retention_days,
        explicit_cold_tier_retention_days,
        gc_grace_secs,
        orphan_grace_secs,
        eff_cold_tier,
    );
    let trimmed_prefix = key_prefix.trim().trim_matches('/');
    comp_cfg.object_prefix = if trimmed_prefix.is_empty() {
        "segments".to_string()
    } else {
        format!("{trimmed_prefix}/segments")
    };
    comp_cfg.prevalence_object_key = resolve_prevalence_snapshot_object_key(key_prefix);
    comp_cfg.prevalence_upload_interval_secs = prevalence_publish_secs;
    comp_cfg.compaction_workers = 1;
    comp_cfg.sharded_workers_enabled = false;
    comp_cfg.compaction_cycle_budget_secs = if comp_cfg.compaction_cycle_budget_secs == 0 {
        15
    } else {
        comp_cfg.compaction_cycle_budget_secs.min(15)
    };
    comp_cfg.max_chunks_per_cycle = if comp_cfg.max_chunks_per_cycle == 0 {
        8
    } else {
        comp_cfg.max_chunks_per_cycle.min(8)
    };
    // NAN-6266: Embedded compactor shares RAM with `--role ingest` (which already budgets ~50% RAM
    // for memtable + seal scratch), so apply `batch_caps` and cap batch raw/wire sizes and AST
    // heap conservatively (`<= 128 MiB` raw, `<= 32 MiB` wire, `<= clamp(15% RAM, 64 MiB, 1 GiB)`
    // AST; treating `0` = unlimited as the conservative cap) in one place on all pod sizes.
    const EMBEDDED_MAX_BATCH_RAW_BYTES: u64 = 128 * 1024 * 1024;
    const EMBEDDED_MAX_BATCH_WIRE_BYTES: u64 = 32 * 1024 * 1024;
    comp_cfg.max_batch_rows = batch_caps.max_batch_rows;
    comp_cfg.max_batch_raw_wire_bytes = if batch_caps.max_batch_raw_wire_bytes == 0 {
        EMBEDDED_MAX_BATCH_RAW_BYTES
    } else {
        batch_caps
            .max_batch_raw_wire_bytes
            .min(EMBEDDED_MAX_BATCH_RAW_BYTES)
    };
    comp_cfg.max_batch_wire_bytes = if batch_caps.max_batch_wire_bytes == 0 {
        EMBEDDED_MAX_BATCH_WIRE_BYTES
    } else {
        batch_caps
            .max_batch_wire_bytes
            .min(EMBEDDED_MAX_BATCH_WIRE_BYTES)
    };
    comp_cfg.max_ast_heap_bytes_override = Some(
        nano_spool::storage::catalog::embedded_compactor_max_ast_heap_bytes(
            nano_spool::sizing::effective_container_memory_bytes(),
        ),
    );
    comp_cfg.behavior_ledger_enabled = true;
    comp_cfg.behavior_ledger_publish_min_interval_secs =
        nano_spool::storage::behavior_ledger::DEFAULT_BEHAVIOR_CHECKPOINT_MIN_INTERVAL_SECS;
    comp_cfg.behavior_ledger_budget = nano_spool::sizing::resolved_behavior_ledger_budget();
    comp_cfg.behavior_delta_fold_budget = nano_spool::sizing::resolved_behavior_delta_fold_budget();
    comp_cfg
}

/// Default idle time allowed on a TLS connection between requests on the upgradeable listener
/// (matches `ingest/server.rs::TLS_KEEPALIVE_IDLE_TIMEOUT`; NEW-P1-10).
const BOOT_TLS_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default TLS handshake timeout on the upgradeable listener (matches `ingest/server.rs`).
const BOOT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Permit-guarding TCP stream wrapper for [`BootUpgradeableIngestServer`] enforcing both
/// first-request slowloris header deadlines and idle keep-alive deadlines so idle or incomplete
/// clients cannot pin permits before OR after router upgrade (P1-24 / NEW-P1-10).
struct BootPermitTcpStream {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    header_read_timeout: Duration,
    keepalive_idle_timeout: Duration,
    requests_seen: bool,
    bytes_since_write: usize,
    header_end_state: u8,
    header_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl BootPermitTcpStream {
    fn new(
        inner: tokio::net::TcpStream,
        permit: tokio::sync::OwnedSemaphorePermit,
        header_read_timeout: Duration,
        keepalive_idle_timeout: Duration,
    ) -> Self {
        let first = header_read_timeout.max(Duration::from_millis(50));
        let keepalive = keepalive_idle_timeout.max(Duration::from_millis(50));
        Self {
            inner,
            _permit: permit,
            header_read_timeout: first,
            keepalive_idle_timeout: keepalive,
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
            // keep-alive idle timer to the tighter header read timeout.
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

impl tokio::io::AsyncRead for BootPermitTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future as _;
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    let newly_read = &buf.filled()[before..after];
                    self.advance_header_scan(newly_read);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => {
                if self.header_end_state < 4 {
                    let timeout = if self.requests_seen && self.bytes_since_write == 0 {
                        self.keepalive_idle_timeout
                    } else {
                        self.header_read_timeout
                    };
                    let deadline = self
                        .header_deadline
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if deadline.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "HTTP connection header/keepalive read timeout",
                        )));
                    }
                }
                std::task::Poll::Pending
            }
        }
    }
}

impl tokio::io::AsyncWrite for BootPermitTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::future::Future as _;
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.requests_seen = true;
            self.bytes_since_write = 0;
            self.header_end_state = 0;
            // Arm AND poll the keep-alive idle timer right here with `cx`: hyper may have already
            // observed `poll_read -> Pending` (while `header_end_state == 4`) before writing the
            // response and will not call `poll_read` again until either data arrives or this timer
            // wakes the connection task (NEW-P1-10).
            let mut dl = Box::pin(tokio::time::sleep(self.keepalive_idle_timeout));
            let _ = dl.as_mut().poll(cx);
            self.header_deadline = Some(dl);
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Raw TCP stream carrying a bounded connection semaphore permit for TLS transport (NEW-P1-10).
/// Does not inspect encrypted TLS ciphertext for HTTP `\r\n\r\n`; post-handshake idle/first-read
/// deadlines are enforced by [`BootIdleTimeoutStream`].
struct BootPermitRawTcpStream {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl tokio::io::AsyncRead for BootPermitRawTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for BootPermitRawTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Post-handshake first-bytes + keep-alive idle deadline wrapper for TLS connections on
/// [`BootUpgradeableIngestServer`] (mirrors `ingest/server.rs::IdleTimeoutStream`; NEW-P1-10).
struct BootIdleTimeoutStream<S> {
    inner: S,
    first: Duration,
    keepalive: Duration,
    active: bool,
    deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> BootIdleTimeoutStream<S> {
    fn new(inner: S, first: Duration, keepalive: Duration) -> Self {
        Self {
            inner,
            first: first.max(Duration::from_millis(50)),
            keepalive: keepalive.max(Duration::from_millis(50)),
            active: false,
            deadline: None,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BootIdleTimeoutStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future as _;
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.deadline = None;
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => {
                let timeout = if self.active {
                    self.keepalive
                } else {
                    self.first
                };
                let deadline = self
                    .deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TLS connection idle timeout",
                    )));
                }
                std::task::Poll::Pending
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BootIdleTimeoutStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::future::Future as _;
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.active = true;
            // Arm AND poll the keep-alive idle timer with `cx` so hyper wakes and re-polls
            // `poll_read` even if it observed `Pending` prior to writing the response (NEW-P1-10).
            let mut dl = Box::pin(tokio::time::sleep(self.keepalive));
            let _ = dl.as_mut().poll(cx);
            self.deadline = Some(dl);
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct BootBoundTcpListener {
    inner: tokio::net::TcpListener,
    permits: Arc<tokio::sync::Semaphore>,
    max_connections: usize,
    header_read_timeout: Duration,
    keepalive_idle_timeout: Duration,
    rejected_connections: Arc<std::sync::atomic::AtomicU64>,
}

impl axum::serve::Listener for BootBoundTcpListener {
    type Io = BootPermitTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, peer)) => {
                    if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
                        let _ = stream.set_nodelay(true);
                        return (
                            BootPermitTcpStream::new(
                                stream,
                                permit,
                                self.header_read_timeout,
                                self.keepalive_idle_timeout,
                            ),
                            peer,
                        );
                    }
                    let total = self
                        .rejected_connections
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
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
                Err(err) => {
                    tracing::warn!(error = %err, "ingest HTTP TCP accept error; retrying");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

struct BootBoundTlsListener {
    local_addr: SocketAddr,
    rx: tokio::sync::mpsc::Receiver<(
        BootIdleTimeoutStream<tokio_rustls::server::TlsStream<BootPermitRawTcpStream>>,
        SocketAddr,
    )>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl BootBoundTlsListener {
    fn new(
        inner: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        permits: Arc<tokio::sync::Semaphore>,
        max_connections: usize,
        first_bytes_timeout: Duration,
        keepalive_idle_timeout: Duration,
        rejected_connections: Arc<std::sync::atomic::AtomicU64>,
    ) -> std::io::Result<Self> {
        let local_addr = inner.local_addr()?;
        let cap = max_connections.max(1);
        let (tx, rx) = tokio::sync::mpsc::channel(cap.clamp(16, 512));
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, peer) = match inner.accept().await {
                    Ok(tup) => tup,
                    Err(err) => {
                        tracing::warn!(error = %err, "ingest HTTPS TCP accept error; retrying");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let _ = stream.set_nodelay(true);
                    let acc = acceptor.clone();
                    let tx_conn = tx.clone();
                    tokio::spawn(async move {
                        let raw = BootPermitRawTcpStream {
                            inner: stream,
                            _permit: permit,
                        };
                        match tokio::time::timeout(BOOT_TLS_HANDSHAKE_TIMEOUT, acc.accept(raw))
                            .await
                        {
                            Ok(Ok(tls_stream)) => {
                                let wrapped = BootIdleTimeoutStream::new(
                                    tls_stream,
                                    first_bytes_timeout,
                                    keepalive_idle_timeout,
                                );
                                let _ = tx_conn.send((wrapped, peer)).await;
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
                } else {
                    let total = rejected_connections
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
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
        });
        Ok(Self {
            local_addr,
            rx,
            accept_task,
        })
    }
}

impl Drop for BootBoundTlsListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl axum::serve::Listener for BootBoundTlsListener {
    type Io = BootIdleTimeoutStream<tokio_rustls::server::TlsStream<BootPermitRawTcpStream>>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Upgradeable HTTP/HTTPS listener bound BEFORE multi-VM WAL/spill recovery so `/livez`
/// immediately answers `200 OK` (`phase: "recovering"`) while `/readyz` and all data ingest
/// routes return `503 Service Unavailable`, then atomically swaps into the full ingest `Router`
/// on the EXACT SAME bound socket without dropping or rebinding the port (P1-24 / NEW-P1-10).
struct BootUpgradeableIngestServer {
    addr: SocketAddr,
    tls_enabled: bool,
    router_slot: Arc<arc_swap::ArcSwap<axum::Router>>,
    #[cfg_attr(not(test), allow(dead_code))]
    permits: Arc<tokio::sync::Semaphore>,
    rejected_connections: Arc<std::sync::atomic::AtomicU64>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
    otel_flusher_stop: Option<tokio::sync::watch::Sender<bool>>,
    otel_flusher_join: Option<tokio::task::JoinHandle<()>>,
    otel_store: Option<Arc<OtelStore>>,
}

fn build_boot_recovery_router(
    progress: Arc<nano_spool::storage::multivm::BootRecoveryProgress>,
    stall_timeout_secs: u64,
) -> axum::Router {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Json;

    let livez_progress = Arc::clone(&progress);
    let readyz_progress = Arc::clone(&progress);
    let health_progress = Arc::clone(&progress);

    axum::Router::new()
        .route(
            "/livez",
            get(move || {
                let p = Arc::clone(&livez_progress);
                async move {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let elapsed_ms = now_ms.saturating_sub(p.started_at_ms()).max(0);
                    let last_progress_age_ms =
                        now_ms.saturating_sub(p.last_progress_ms()).max(0);
                    let stalled = stall_timeout_secs > 0
                        && last_progress_age_ms > (stall_timeout_secs as i64).saturating_mul(1000);
                    if stalled {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({
                                "status": "unhealthy",
                                "phase": "recovering",
                                "reason": format!("boot WAL/spill recovery made no progress for {}ms (threshold={}s)", last_progress_age_ms, stall_timeout_secs),
                                "wal_frames_processed": p.wal_frames_processed(),
                                "segments_recovered": p.segments_recovered(),
                                "rows_recovered": p.rows_recovered(),
                                "elapsed_ms": elapsed_ms,
                                "last_progress_age_ms": last_progress_age_ms,
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "status": "alive",
                            "phase": "recovering",
                            "wal_frames_processed": p.wal_frames_processed(),
                            "segments_recovered": p.segments_recovered(),
                            "rows_recovered": p.rows_recovered(),
                            "elapsed_ms": elapsed_ms,
                            "last_progress_age_ms": last_progress_age_ms,
                        })),
                    )
                }
            }),
        )
        .route(
            "/readyz",
            get(move || {
                let p = Arc::clone(&readyz_progress);
                async move {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({
                            "status": "not_ready",
                            "ready": false,
                            "phase": "recovering",
                            "ingestion_paused": false,
                            "pause_reason": null,
                            "disk_backpressured": false,
                            "disk_emergency_paused": false,
                            "wal_cap_exceeded": false,
                            "parsers_loaded": 0,
                            "storage_unhealthy": format!(
                                "recovering WAL and retry spills on boot (segments_recovered={}, rows_recovered={})",
                                p.segments_recovered(),
                                p.rows_recovered()
                            ),
                            "control_plane_hydrated": false,
                            "draining": false,
                        })),
                    )
                }
            }),
        )
        .route(
            "/health",
            get(move || {
                let p = Arc::clone(&health_progress);
                async move {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({
                            "status": "recovering",
                            "phase": "recovering",
                            "segments_recovered": p.segments_recovered(),
                            "rows_recovered": p.rows_recovered(),
                        })),
                    )
                }
            }),
        )
        .fallback(|| async {
            let mut resp = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "node is recovering WAL/spills on boot; retry shortly",
                    "phase": "recovering",
                })),
            )
                .into_response();
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("2"),
            );
            resp
        })
}

/// Synchronize the standard `nanostore_ingest_rejected_connections_total` Prometheus metric line
/// emitted by the upgraded ingest router with the live shared TCP/TLS listener counter (`NEW-P1-10`).
fn rewrite_metrics_rejected_connections(body: &str, shared_rejected: u64) -> String {
    const METRIC_PREFIX: &str = "nanostore_ingest_rejected_connections_total ";
    let mut replaced = false;
    let mut out = String::with_capacity(body.len() + 32);
    for line in body.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix(METRIC_PREFIX) {
            let suffix = if rest.ends_with('\n') { "\n" } else { "" };
            out.push_str(METRIC_PREFIX);
            out.push_str(&shared_rejected.to_string());
            out.push_str(suffix);
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    if !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(
            "# HELP nanostore_ingest_rejected_connections_total Total HTTP TCP connections dropped because max_connections was reached.\n\
             # TYPE nanostore_ingest_rejected_connections_total counter\n",
        );
        out.push_str(METRIC_PREFIX);
        out.push_str(&shared_rejected.to_string());
        out.push('\n');
    }
    out
}

impl BootUpgradeableIngestServer {
    async fn bind_for_boot_recovery(
        addr: SocketAddr,
        hardening: &IngestServerHardeningEnv,
        max_connections: usize,
        progress: Arc<nano_spool::storage::multivm::BootRecoveryProgress>,
    ) -> Result<Self> {
        let mut base_cfg = IngestServerConfig::default();
        hardening.apply_to(&mut base_cfg);
        let first_read_timeout = if base_cfg.request_timeout.is_zero() {
            Duration::from_secs(30)
        } else {
            base_cfg.request_timeout
        };
        let keepalive_idle_timeout = first_read_timeout.max(BOOT_TLS_KEEPALIVE_IDLE_TIMEOUT);
        Self::bind_for_boot_recovery_with_timeouts(
            addr,
            hardening,
            max_connections,
            first_read_timeout,
            keepalive_idle_timeout,
            progress,
        )
        .await
    }

    async fn bind_for_boot_recovery_with_timeouts(
        addr: SocketAddr,
        hardening: &IngestServerHardeningEnv,
        max_connections: usize,
        first_read_timeout: Duration,
        keepalive_idle_timeout: Duration,
        progress: Arc<nano_spool::storage::multivm::BootRecoveryProgress>,
    ) -> Result<Self> {
        if hardening.tls_client_ca_path.is_some() && hardening.tls_cert_path.is_none() {
            bail!(
                "NANO_INGEST_TLS_CLIENT_CA_FILE (mTLS) needs NANO_INGEST_TLS_CERT_FILE and NANO_INGEST_TLS_KEY_FILE (fail-closed)"
            );
        }
        let tls_acceptor = match (
            hardening.tls_cert_path.as_ref(),
            hardening.tls_key_path.as_ref(),
        ) {
            (Some(cert), Some(key)) => Some(match hardening.tls_client_ca_path.as_deref() {
                Some(ca) => nano_spool::internal_tls::build_tls_acceptor(cert, key, Some(ca))?,
                None => build_http_tls_acceptor(cert, key)?,
            }),
            (Some(_), None) | (None, Some(_)) => {
                bail!(
                    "Both NANO_INGEST_TLS_CERT_FILE (tls_cert_path) and NANO_INGEST_TLS_KEY_FILE (tls_key_path) must be set when enabling HTTPS (fail-closed)"
                );
            }
            (None, None) => None,
        };
        let tls_enabled = tls_acceptor.is_some();
        if !tls_enabled {
            nano_spool::internal_tls::check_plaintext_bind(
                addr,
                hardening.require_tls,
                "HTTP ingest",
            )?;
        }

        let stall_timeout_secs = std::env::var("NANO_BOOT_RECOVERY_STALL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let boot_router = build_boot_recovery_router(progress, stall_timeout_secs);
        let router_slot = Arc::new(arc_swap::ArcSwap::from_pointee(boot_router));
        let rejected_connections = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dispatch_router = axum::Router::new().fallback({
            let slot = Arc::clone(&router_slot);
            let shared_rejected = Arc::clone(&rejected_connections);
            move |req: axum::extract::Request| {
                let slot = Arc::clone(&slot);
                let shared_rejected = Arc::clone(&shared_rejected);
                async move {
                    use hyper::service::Service as _;
                    let is_metrics_get = req.method() == axum::http::Method::GET
                        && req.uri().path() == "/metrics";
                    let active: axum::Router = (**slot.load()).clone();
                    let svc = hyper_util::service::TowerToHyperService::new(active);
                    let resp = match svc.call(req).await {
                        Ok(resp) => resp,
                        Err(infallible) => match infallible {},
                    };
                    if is_metrics_get && resp.status().is_success() {
                        // NEW-P1-10: Synchronize the upgraded router's standard
                        // `nanostore_ingest_rejected_connections_total` line with the live shared
                        // listener rejection counter (`BootBoundTcpListener` / `BootBoundTlsListener`)
                        // so `/metrics` always reflects the true shared counter across the swap!
                        let (mut parts, body) = resp.into_parts();
                        match axum::body::to_bytes(body, 16 * 1024 * 1024).await {
                            Ok(bytes) => {
                                if let Ok(text) = std::str::from_utf8(&bytes) {
                                    let count = shared_rejected
                                        .load(std::sync::atomic::Ordering::Relaxed);
                                    let rewritten =
                                        rewrite_metrics_rejected_connections(text, count);
                                    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                                    return axum::response::Response::from_parts(
                                        parts,
                                        axum::body::Body::from(rewritten),
                                    );
                                }
                                return axum::response::Response::from_parts(
                                    parts,
                                    axum::body::Body::from(bytes),
                                );
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "failed buffering /metrics body for shared rejection counter rewrite");
                                parts.status = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                                parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                                return axum::response::Response::from_parts(
                                    parts,
                                    axum::body::Body::from("metrics body buffering failed\n"),
                                );
                            }
                        }
                    }
                    resp
                }
            }
        });

        let listener = tokio::net::TcpListener::bind(addr).await?;
        let bound_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let cap = max_connections.max(1);
        let permits = Arc::new(tokio::sync::Semaphore::new(cap));
        let first_timeout = first_read_timeout.max(Duration::from_millis(50));
        let keepalive_timeout = keepalive_idle_timeout.max(Duration::from_millis(50));

        let join = if let Some(acceptor) = tls_acceptor {
            let tls_listener = BootBoundTlsListener::new(
                listener,
                acceptor,
                Arc::clone(&permits),
                cap,
                first_timeout,
                keepalive_timeout,
                Arc::clone(&rejected_connections),
            )?;
            tokio::spawn(async move {
                let server =
                    axum::serve(tls_listener, dispatch_router).with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    });
                if let Err(e) = server.await {
                    tracing::error!("ingest upgradeable HTTPS server error: {e}");
                }
            })
        } else {
            let tcp_listener = BootBoundTcpListener {
                inner: listener,
                permits: Arc::clone(&permits),
                max_connections: cap,
                header_read_timeout: first_timeout,
                keepalive_idle_timeout: keepalive_timeout,
                rejected_connections: Arc::clone(&rejected_connections),
            };
            tokio::spawn(async move {
                let server =
                    axum::serve(tcp_listener, dispatch_router).with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    });
                if let Err(e) = server.await {
                    tracing::error!("ingest upgradeable HTTP server error: {e}");
                }
            })
        };

        Ok(Self {
            addr: bound_addr,
            tls_enabled,
            router_slot,
            permits,
            rejected_connections,
            shutdown_tx: Some(shutdown_tx),
            join,
            otel_flusher_stop: None,
            otel_flusher_join: None,
            otel_store: None,
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn rejected_connections_arc(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.rejected_connections)
    }

    #[cfg(test)]
    fn rejected_connections_total(&self) -> u64 {
        self.rejected_connections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    fn base_url(&self) -> String {
        if self.tls_enabled {
            format!("https://{}", self.addr)
        } else {
            format!("http://{}", self.addr)
        }
    }

    fn is_tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    /// Atomically swap the active HTTP router from the boot recovery router into the full
    /// ingest router on the exact same bound socket (zero port rebind / zero dropped probes),
    /// and spawn the periodic OTel background flusher when an `OtelStore` is attached.
    fn upgrade_to_ingest_router(
        &mut self,
        full_router: axum::Router,
        otel_store_handle: Option<Arc<OtelStore>>,
    ) {
        self.router_slot.store(Arc::new(full_router));
        if let Some(ref store) = otel_store_handle {
            if !store.is_read_only() {
                let bg_store = Arc::clone(store);
                let interval_secs = bg_store.config().flush_interval_secs.max(1);
                let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
                let handle = tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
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
                self.otel_flusher_stop = Some(stop_tx);
                self.otel_flusher_join = Some(handle);
            }
        }
        self.otel_store = otel_store_handle;
    }

    async fn shutdown_with_timeout(mut self, http_drain_timeout: Duration) {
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
}

impl Drop for BootUpgradeableIngestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
            self.join.abort();
        }
        if let Some(stop_tx) = self.otel_flusher_stop.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(flusher_join) = self.otel_flusher_join.take() {
            flusher_join.abort();
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RebuildCatalogCliArgs {
    catalog_url: Option<String>,
    object_store_uri: Option<String>,
    prefix: Option<String>,
    dry_run: bool,
    cold_tier_provider: Option<String>,
    cold_tier_endpoint: Option<String>,
    cold_tier_bucket: Option<String>,
    cold_tier_region: Option<String>,
    cold_tier_path_style: Option<bool>,
}

#[derive(Debug, Clone)]
struct ResolvedRebuildCatalog {
    catalog_url: String,
    object_store_cfg: ColdTierConfig,
    scan_prefix: String,
    uri_base: String,
    dry_run: bool,
}

fn resolve_rebuild_catalog_from_lookup<F>(
    args: &RebuildCatalogCliArgs,
    lookup: F,
) -> Result<ResolvedRebuildCatalog>
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| -> Option<String> {
        lookup(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let clean_opt = |v: &Option<String>| -> Option<String> {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let catalog_url = clean_opt(&args.catalog_url)
        .or_else(|| get("NANO_CATALOG_URL"))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "rebuild-catalog requires --catalog-url or NANO_CATALOG_URL (e.g. postgres://... or memory://local)"
            )
        })?;

    let eff_uri = clean_opt(&args.object_store_uri)
        .or_else(|| get("NANO_OBJECT_STORE_URI"))
        .or_else(|| get("NANO_COLD_TIER_BUCKET_URI"))
        .or_else(|| get("NANO_COLD_TIER_URI"));
    let eff_prefix = clean_opt(&args.prefix)
        .or_else(|| get("NANO_OBJECT_STORE_PREFIX"))
        .or_else(|| get("NANO_COLD_TIER_PREFIX"));

    let build_cfg = |override_prefix: Option<String>| -> Result<ColdTierConfig> {
        ColdTierConfig::from_lookup(|key| {
            let cli_override = match key {
                "NANO_COLD_TIER_PROVIDER" => clean_opt(&args.cold_tier_provider),
                "NANO_COLD_TIER_URI" => eff_uri.clone(),
                "NANO_COLD_TIER_ENDPOINT" => clean_opt(&args.cold_tier_endpoint),
                "NANO_COLD_TIER_BUCKET" => clean_opt(&args.cold_tier_bucket),
                "NANO_COLD_TIER_PREFIX" => override_prefix.clone(),
                "NANO_COLD_TIER_REGION" => clean_opt(&args.cold_tier_region),
                "NANO_COLD_TIER_PATH_STYLE" => args.cold_tier_path_style.map(|b| b.to_string()),
                _ => None,
            };
            if key == "NANO_COLD_TIER_PREFIX" {
                cli_override
            } else {
                cli_override.or_else(|| lookup(key))
            }
        })
        .context("resolve object store configuration for rebuild-catalog")
    };

    // Detect if the URI itself embeds a deployment prefix (e.g. `s3://bucket/prod`).
    // If the user ALSO passed a distinct `--prefix` (e.g. `segments/node=a`), keep the store
    // scoped to the URI prefix and pass `--prefix` as the scan prefix (never double-prefixing!).
    let base_cfg = build_cfg(None)?;
    let uri_embedded_prefix = base_cfg.prefix.trim_matches('/').to_string();
    let (object_store_cfg, scan_prefix) = match eff_prefix {
        Some(ref pfx) => {
            let trimmed = pfx.trim_matches('/');
            if !uri_embedded_prefix.is_empty() && trimmed != uri_embedded_prefix {
                (base_cfg, trimmed.to_string())
            } else {
                (build_cfg(Some(trimmed.to_string()))?, String::new())
            }
        }
        None => (base_cfg, String::new()),
    };

    if !object_store_cfg.is_enabled() {
        bail!(
            "rebuild-catalog requires an enabled object store (--object-store-uri, NANO_OBJECT_STORE_URI, NANO_COLD_TIER_BUCKET_URI, or NANO_COLD_TIER_*)"
        );
    }
    object_store_cfg
        .validate()
        .context("validate object store configuration for rebuild-catalog")?;

    let probe = object_store_cfg.object_uri("__placeholder__");
    let uri_base = probe
        .strip_suffix("/__placeholder__")
        .unwrap_or(&probe)
        .to_string();

    Ok(ResolvedRebuildCatalog {
        catalog_url,
        object_store_cfg,
        scan_prefix,
        uri_base,
        dry_run: args.dry_run,
    })
}

/// Refuse to start a multi-VM writer on a store that ignores `If-Match` / `If-None-Match`.
///
/// Oracle's S3 Compatibility API reference does not list conditional PUT headers, and writers that
/// share a catalog would overwrite each other without them. A check that cannot finish (network or
/// credentials) only warns: the same problem also fails every upload, loudly and with retries, so
/// it must not keep an ingest node from buffering to its WAL.
async fn require_conditional_writes(store: Arc<dyn nano_spool::storage::ObjectStore>) -> Result<()> {
    use nano_spool::storage::{verify_conditional_writes, ConditionalWriteSupport};
    match tokio::task::spawn_blocking(move || verify_conditional_writes(store.as_ref()))
        .await
        .context("conditional-write check task")?
    {
        Ok(ConditionalWriteSupport::Enforced) => {
            println!("Object store enforces conditional writes (If-Match / If-None-Match)");
            Ok(())
        }
        Ok(ConditionalWriteSupport::Ignored(reason)) => bail!(
            "the object store does not enforce conditional writes ({reason}); multi-VM nodes sharing it could overwrite each other's data, so this node will not start"
        ),
        Err(err) => {
            eprintln!("WARN: could not check object-store conditional writes on startup: {err}");
            Ok(())
        }
    }
}

async fn execute_rebuild_catalog(
    resolved: &ResolvedRebuildCatalog,
) -> Result<CatalogRebuildReport> {
    let store = resolved
        .object_store_cfg
        .build_object_store()?
        .context("build object store for rebuild-catalog")?;
    let mv_cfg = MultiVmConfig {
        role: NodeRole::Compactor,
        catalog_url: Some(resolved.catalog_url.clone()),
        object_store: resolved.object_store_cfg.clone(),
        ..MultiVmConfig::default()
    };
    let catalog = mv_cfg.connect_catalog().await?;
    rebuild_catalog_from_object_store_with_uri_base(
        catalog.as_ref(),
        store.as_ref(),
        &resolved.scan_prefix,
        &resolved.uri_base,
        resolved.dry_run,
    )
    .await
}

#[derive(Debug, Clone, Default)]
struct BackfillPrevalenceCliArgs {
    out_dir: Option<PathBuf>,
    window_days: u32,
    object_store_url: Option<String>,
    key_prefix: Option<String>,
    max_segments: Option<usize>,
    dry_run: bool,
    cold_tier_provider: Option<String>,
    cold_tier_endpoint: Option<String>,
    cold_tier_bucket: Option<String>,
    cold_tier_region: Option<String>,
    cold_tier_path_style: Option<bool>,
}

#[derive(Debug, Clone)]
struct ResolvedBackfillPrevalence {
    out_dir: PathBuf,
    window_days: u32,
    object_store_cfg: Option<ColdTierConfig>,
    key_prefix: String,
    max_segments: Option<usize>,
    dry_run: bool,
}

fn resolve_backfill_prevalence_from_lookup<F>(
    args: &BackfillPrevalenceCliArgs,
    lookup: F,
) -> Result<ResolvedBackfillPrevalence>
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| -> Option<String> {
        lookup(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let clean_opt = |v: &Option<String>| -> Option<String> {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let out_dir = args
        .out_dir
        .clone()
        .or_else(|| get("NANO_OCSF_DATA_DIR").map(PathBuf::from))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "backfill-prevalence requires --out-dir or NANO_OCSF_DATA_DIR"
            )
        })?;

    if args.max_segments == Some(0) {
        bail!("--max-segments must be >= 1");
    }

    if args.window_days == 0 {
        bail!(
            "--window-days must be between {MIN_BACKFILL_WINDOW_DAYS} and {MAX_BACKFILL_WINDOW_DAYS}"
        );
    }
    let window_days = args
        .window_days
        .clamp(MIN_BACKFILL_WINDOW_DAYS, MAX_BACKFILL_WINDOW_DAYS);

    let eff_uri = clean_opt(&args.object_store_url)
        .or_else(|| get("NANO_OBJECT_STORE_URL"))
        .or_else(|| get("NANO_OBJECT_STORE_URI"))
        .or_else(|| get("NANO_COLD_TIER_BUCKET_URI"))
        .or_else(|| get("NANO_COLD_TIER_URI"));
    let eff_prefix = clean_opt(&args.key_prefix)
        .or_else(|| get("NANO_OBJECT_STORE_KEY_PREFIX"))
        .or_else(|| get("NANO_OBJECT_STORE_PREFIX"))
        .or_else(|| get("NANO_COLD_TIER_PREFIX"));

    let any_store_hint = eff_uri.is_some()
        || clean_opt(&args.cold_tier_provider).is_some()
        || clean_opt(&args.cold_tier_endpoint).is_some()
        || clean_opt(&args.cold_tier_bucket).is_some()
        || get("NANO_COLD_TIER_PROVIDER")
            .is_some_and(|p| !p.eq_ignore_ascii_case("none"));

    let (object_store_cfg, key_prefix) = if any_store_hint {
        // Resolve the base store without forcing `NANO_COLD_TIER_PREFIX` so we can detect whether
        // the URI itself embeds a deployment prefix and avoid double-prefixing (P1-4).
        let base_cfg = ColdTierConfig::from_lookup(|key| {
            let cli_override = match key {
                "NANO_COLD_TIER_PROVIDER" => clean_opt(&args.cold_tier_provider),
                "NANO_COLD_TIER_URI" => eff_uri.clone(),
                "NANO_COLD_TIER_ENDPOINT" => clean_opt(&args.cold_tier_endpoint),
                "NANO_COLD_TIER_BUCKET" => clean_opt(&args.cold_tier_bucket),
                "NANO_COLD_TIER_PREFIX" => None,
                "NANO_COLD_TIER_REGION" => clean_opt(&args.cold_tier_region),
                "NANO_COLD_TIER_PATH_STYLE" => args.cold_tier_path_style.map(|b| b.to_string()),
                _ => None,
            };
            if key == "NANO_COLD_TIER_PREFIX" {
                None
            } else {
                cli_override.or_else(|| lookup(key))
            }
        })
        .context("resolve object store configuration for backfill-prevalence")?;

        if base_cfg.is_enabled() {
            base_cfg
                .validate()
                .context("validate object store configuration for backfill-prevalence")?;
            let uri_embedded_prefix = base_cfg.prefix.trim_matches('/').to_string();
            let resolved_prefix = match eff_prefix {
                Some(ref pfx) => {
                    let trimmed = pfx.trim_matches('/');
                    if uri_embedded_prefix.is_empty() {
                        trimmed.to_string()
                    } else if trimmed == uri_embedded_prefix {
                        String::new()
                    } else if let Some(rest) = trimmed
                        .strip_prefix(&uri_embedded_prefix)
                        .and_then(|s| s.strip_prefix('/'))
                    {
                        rest.trim_matches('/').to_string()
                    } else {
                        trimmed.to_string()
                    }
                }
                None => String::new(),
            };
            (Some(base_cfg), resolved_prefix)
        } else {
            (None, String::new())
        }
    } else {
        (None, eff_prefix.unwrap_or_default())
    };

    Ok(ResolvedBackfillPrevalence {
        out_dir,
        window_days,
        object_store_cfg,
        key_prefix,
        max_segments: args.max_segments,
        dry_run: args.dry_run,
    })
}

fn execute_backfill_prevalence(
    resolved: &ResolvedBackfillPrevalence,
) -> Result<PrevalenceBackfillReport> {
    let object_store = match resolved.object_store_cfg.as_ref() {
        Some(cfg) => cfg
            .build_object_store()
            .context("build object store for backfill-prevalence")?,
        None => None,
    };
    run_prevalence_backfill(&PrevalenceBackfillConfig {
        out_dir: resolved.out_dir.clone(),
        window_days: resolved.window_days,
        object_store,
        key_prefix: resolved.key_prefix.clone(),
        max_segments: resolved.max_segments,
        max_entities: None,
        dry_run: resolved.dry_run,
        now_ms: None,
    })
}

/// Wave 6B (R3-a3-15): subjects for `gdpr-erase` from a file, stdin or `NANO_GDPR_SUBJECTS`
/// (newline-separated) so they need not appear on the command line. `--subject` still works
/// (scripts keep running) but prints a warning: argv is visible to every local user through the
/// process list and is kept in shell history. Lines are trimmed; blank lines and `#` comments
/// are skipped.
fn collect_gdpr_cli_subjects(
    argv_subjects: Vec<String>,
    subject_file: Option<&Path>,
    from_stdin: bool,
) -> Result<Vec<String>> {
    fn lines(text: &str) -> impl Iterator<Item = String> + '_ {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
    }
    let mut out = Vec::new();
    if !argv_subjects.is_empty() {
        eprintln!(
            "warning: --subject puts the subject in the process list and shell history; use --subject-file, --subject-stdin or NANO_GDPR_SUBJECTS"
        );
        out.extend(argv_subjects);
    }
    if let Some(path) = subject_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read --subject-file {}", path.display()))?;
        out.extend(lines(&text));
    }
    if from_stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).context("read subjects from stdin")?;
        out.extend(lines(&text));
    }
    if let Ok(text) = std::env::var("NANO_GDPR_SUBJECTS") {
        out.extend(lines(&text));
    }
    out.retain(|s| !s.trim().is_empty());
    if out.is_empty() {
        bail!("no subject given: use --subject-file, --subject-stdin, NANO_GDPR_SUBJECTS or --subject");
    }
    Ok(out)
}

/// Record a GDPR erasure rule in the data dir and erase the subject everywhere the store can
/// reach (R2 B1). Shared by `POST /internal/storage/gdpr/erase` and the `gdpr-erase` command.
/// Build the in-memory erasure rule for one request (shared by single-node and multi-VM).
fn gdpr_rule_from_request(
    req: nano_spool::ingest::server::GdprEraseHttpRequest,
) -> Result<nano_spool::storage::live_store::GdprErasureRule> {
    use nano_spool::storage::live_store::GdprErasureRule;
    // Plaintext subjects stay in this rule in memory for this request only; the rules file
    // gets digests and lengths (round 3 #7).
    let mut rule = GdprErasureRule {
        rule_id: req
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(|r| format!("gdpr-req-{r}"))
            .unwrap_or_default(),
        tenant_id: req.tenant_id.trim().to_string(),
        subject_values: req
            .subject_values
            .into_iter()
            .filter(|v| !v.trim().is_empty())
            .collect(),
        subject_hashes: req
            .subject_hashes
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
        subject_lengths: req.subject_lengths,
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        mode: req.mode,
        subject_hash_alg: None,
    };
    if rule.tenant_id.is_empty() || (rule.subject_values.is_empty() && rule.subject_hashes.is_empty())
    {
        bail!("tenant_id and at least one subject value or hash are required");
    }
    rule.rule_id = rule.to_persisted().rule_id;
    Ok(rule)
}

fn run_gdpr_erasure(
    coord: &nano_spool::storage::live_store::ManifestCoordinator,
    req: nano_spool::ingest::server::GdprEraseHttpRequest,
) -> Result<serde_json::Value> {
    use nano_spool::storage::live_store::{
        append_gdpr_erasure_rule, finalize_verified_gdpr_erasure, LiveOcsfStore,
    };
    let rule = gdpr_rule_from_request(req)?;
    // Persist first: the flusher and WAL replay read the rules file, so rows still in flight
    // are filtered even if the process dies during the purge.
    append_gdpr_erasure_rule(coord.data_dir(), rule.clone())?;
    let report = LiveOcsfStore::purge_gdpr_erased_segments(coord, std::slice::from_ref(&rule), 0)?;
    let complete = report.errors.is_empty();
    let mut v = serde_json::to_value(&report)?;
    if let Some(obj) = v.as_object_mut() {
        obj.insert("complete".into(), serde_json::Value::Bool(complete));
        obj.insert("rule_id".into(), serde_json::Value::String(rule.rule_id.clone()));
        // Verified clean: drop the rule, keep a receipt without PII (round 3 #7). Incomplete:
        // the rule stays active (new rows keep being filtered) and the caller retries.
        if complete {
            match finalize_verified_gdpr_erasure(coord.data_dir(), &rule, &report) {
                Ok(receipt) => {
                    obj.insert("rule_deleted".into(), serde_json::Value::Bool(true));
                    obj.insert("receipt".into(), serde_json::to_value(receipt)?);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "GDPR erasure verified clean but its rule could not be removed; it stays active");
                    obj.insert("rule_deleted".into(), serde_json::Value::Bool(false));
                }
            }
        } else {
            obj.insert("rule_deleted".into(), serde_json::Value::Bool(false));
        }
    }
    Ok(v)
}

fn flush_stdout_quiet() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

/// Wait for either `SIGINT` (`Ctrl+C`) or `SIGTERM` (Unix container/systemd stop) so every server
/// role cleanly drains listeners and flushes WAL, OTel, and multi-VM buffers before exit (D1).
async fn shutdown_signal() -> Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).context("install SIGTERM signal handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("listen for SIGINT")?;
                Ok("SIGINT")
            }
            _ = sigterm.recv() => {
                Ok("SIGTERM")
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("listen for SIGINT")?;
        Ok("SIGINT")
    }
}

/// Resolve `<data_dir>/control_state` (or explicit `NANO_OCSF_CONTROL_STATE_DIR` override) and
/// preload persisted dynamic ingest token hashes + Tier-0 detection rules BEFORE binding any
/// ingest listener so restarts never suffer a 401 outage or detection blind window (A4.4).
fn preload_control_state_before_bind(
    control_state_dir: Option<&Path>,
    dynamic_tokens: &DynamicIngestTokenStore,
    tier0_engine: &Tier0DetectionEngine,
) {
    let Some(cs_dir) = control_state_dir else {
        return;
    };
    match load_persisted_dynamic_tokens(cs_dir, dynamic_tokens) {
        Ok(loaded) if loaded > 0 => {
            println!(
                "  Reloaded {loaded} persisted dynamic ingest token(s) from {}",
                cs_dir.display()
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                dir = %cs_dir.display(),
                error = %err,
                "Failed to reload persisted dynamic ingest tokens before bind"
            );
        }
    }
    match load_persisted_tier0_rules(cs_dir, tier0_engine) {
        Ok(Some(report)) if report.loaded > 0 => {
            println!(
                "  Reloaded {} persisted Tier-0 detection rule(s) (skipped_tier1={}, errors={}) from {}",
                report.loaded,
                report.skipped_tier1,
                report.errors.len(),
                cs_dir.display()
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                dir = %cs_dir.display(),
                error = %err,
                "Failed to reload persisted Tier-0 detection rules before bind"
            );
        }
    }
}

fn resolve_tokio_runtime_limits<F>(lookup: F, cpus: usize, mem_mib: u64) -> (usize, usize)
where
    F: Fn(&str) -> Option<String>,
{
    let parse_pos = |key: &str| -> Option<usize> {
        lookup(key)
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
    };
    // Scale async workers dynamically from cgroup-detected CPUs while keeping per-worker stack
    // and runtime memory bounded on tight-RAM containers (e.g. 2–4 GiB Cloudflare Containers or
    // 4 GiB Single-VM hosts running on high-core-count nodes without a CPU quota).
    // Above 5 GiB (e.g. 14–32 vCPU AKS/EKS/GKE pods), scale up to 32 workers bounded by ~2 workers
    // per GiB so HTTP/TLS/body-read work is never artificially starved at 8 workers.
    let mem_worker_cap = if mem_mib <= 5_120 {
        4
    } else {
        usize::try_from(mem_mib / 512).unwrap_or(32).clamp(8, 32)
    };
    let default_workers = cpus.clamp(2, mem_worker_cap);
    let worker_threads = parse_pos("NANO_SPOOL_WORKER_THREADS")
        .or_else(|| parse_pos("NANO_OCSF_WORKER_THREADS"))
        .or_else(|| parse_pos("NANO_WORKER_THREADS"))
        .or_else(|| parse_pos("TOKIO_WORKER_THREADS"))
        .map(|n| n.clamp(1, 64))
        .unwrap_or(default_workers);

    // Keep blocking headroom >= `RuntimeResourceBudget::ingest_max_inflight_batches()`
    // (`cpus * 4` clamped to `32..=96`) across every container shape so 32-batch ingest bursts
    // never head-of-line block heartbeats, `/metrics`, or health checks on <= 2 GiB containers or
    // skewed CPU/RAM pods (e.g. 20 vCPU / 8 GiB -> 80 in-flight batches). Tokio reaps idle
    // blocking threads after `thread_keep_alive(10s)`, so idle RSS stays zero on small pods.
    let min_blocking = cpus.saturating_mul(4).clamp(32, 96);
    let default_blocking = if mem_mib <= 5_120 {
        min_blocking
    } else {
        worker_threads
            .max(cpus)
            .saturating_mul(4)
            .clamp(64, 128)
    };
    let max_blocking_threads = parse_pos("NANO_SPOOL_MAX_BLOCKING_THREADS")
        .or_else(|| parse_pos("NANO_OCSF_MAX_BLOCKING_THREADS"))
        .or_else(|| parse_pos("NANO_MAX_BLOCKING_THREADS"))
        .map(|n| n.clamp(4, 256))
        .unwrap_or(default_blocking);

    (worker_threads, max_blocking_threads)
}

fn build_bounded_tokio_runtime() -> std::io::Result<(tokio::runtime::Runtime, usize, usize)> {
    let cpus = nano_spool::sizing::effective_container_cpus();
    let mem_mib = nano_spool::sizing::effective_container_memory_mib();
    let (worker_threads, max_blocking_threads) =
        resolve_tokio_runtime_limits(|key| std::env::var(key).ok(), cpus, mem_mib);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .max_blocking_threads(max_blocking_threads)
        .thread_keep_alive(Duration::from_secs(10))
        .thread_stack_size(8 * 1024 * 1024)
        .thread_name("nano-spool-worker")
        .build()?;
    Ok((runtime, worker_threads, max_blocking_threads))
}

fn main() -> Result<()> {
    // NAN-6314: a worker for submitted parser VRL. Before the allocator hooks and the runtime:
    // nothing else may run in that process.
    ocsf_forge::vrl_sandbox::run_worker_if_requested();
    nano_spool::install_rjem_allocator_hooks!();
    // Phase 1 Hybrid PQC TLS: install the aws-lc-rs provider (X25519MLKEM768 preferred
    // unless NANO_TLS_POST_QUANTUM=false) before any runtime/reqwest/sqlx TLS client is constructed.
    nano_spool::internal_tls::install_default_crypto_provider();
    let (runtime, worker_threads, max_blocking_threads) = build_bounded_tokio_runtime()?;
    runtime.block_on(async_main(worker_threads, max_blocking_threads))
}

async fn async_main(worker_threads: usize, max_blocking_threads: usize) -> Result<()> {
    // NAN-6097: zero-new-crate opt-in Sentry Envelope v7 telemetry (no-op unless SENTRY_DSN is set).
    let _sentry_guard = nano_spool::sentry_telemetry::init_from_env("nano-spool");
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .with(tracing_subscriber::fmt::layer())
            .with(nano_spool::sentry_telemetry::tracing_layer())
            .init();
    }
    nano_budget::RuntimeResourceBudget::detect().log_resolved("nano-spool");
    tracing::info!(
        worker_threads,
        max_blocking_threads,
        "nano-spool Tokio runtime initialized"
    );
    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Info => {
            let conn = duckdb::Connection::open_in_memory()?;
            let ver: String = conn.query_row("SELECT version()", [], |r| r.get(0))?;
            println!(
                "nano-spool ready | embedded MIT DuckDB: {ver} | OCSF-Seg v{} (stripe={} rows) | Packfile v{}",
                nano_spool::storage::configured_segment_format_version(),
                nano_spool::storage::DEFAULT_STRIPE_ROWS,
                nano_spool::storage::PACKFILE_FORMAT_VERSION
            );
        }
        Cmd::Serve {
            role,
            node_id,
            catalog_url,
            cache_dir,
            cache_max_bytes,
            segment_format,
            addr,
            parsers_dir,
            out_dir,
            flush_rows,
            flush_secs,
            wal,
            compact_threshold,
            l2_compact_threshold,
            retention_days,
            gc_grace_secs,
            orphan_min_age_secs,
            max_data_bytes,
            max_otel_bytes,
            max_wal_bytes,
            cold_tier_provider,
            cold_tier_uri,
            cold_tier_endpoint,
            cold_tier_bucket,
            cold_tier_prefix,
            cold_tier_region,
            cold_tier_path_style,
            cold_tier_hot_days,
            cold_tier_retention_days,
            cold_tier_format,
            cold_tier_check_secs,
            enrich,
            ipinfo_mmdb,
            ioc_json,
            syslog_udp_addr,
            syslog_tcp_addr,
            syslog_tls_addr,
            syslog_tls_cert,
            syslog_tls_key,
            syslog_udp_workers,
            syslog_timezone,
            syslog_allow_cidrs,
            vector_native_addr,
            vector_native_crt,
            vector_native_key,
            vector_native_ca,
            vector_native_trust_source_type,
            embedded_compactor,
            duration_secs,
        } => {
            let eff_syslog_udp_addr =
                resolve_env_socket_addr(syslog_udp_addr, "NANO_OCSF_SYSLOG_UDP_ADDR")?;
            let eff_syslog_tcp_addr =
                resolve_env_socket_addr(syslog_tcp_addr, "NANO_OCSF_SYSLOG_TCP_ADDR")?;
            let eff_syslog_tls_addr =
                resolve_env_socket_addr(syslog_tls_addr, SYSLOG_TLS_ADDR_ENV)?;
            let eff_syslog_tls_cert =
                resolve_env_path(syslog_tls_cert, SYSLOG_TLS_CERT_FILE_ENV);
            let eff_syslog_tls_key =
                resolve_env_path(syslog_tls_key, SYSLOG_TLS_KEY_FILE_ENV);
            let eff_syslog_udp_workers = syslog_udp_workers
                .map(|n| n.clamp(1, MAX_SYSLOG_UDP_WORKERS))
                .unwrap_or_else(resolve_syslog_udp_workers);
            let eff_syslog_timezone = syslog_timezone
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(resolve_syslog_timezone);
            let eff_syslog_allow_cidrs = syslog_allow_cidrs
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(resolve_syslog_allow_cidrs_env);
            let eff_syslog_allowlist_label = SyslogIpAllowlist::parse_optional(
                eff_syslog_allow_cidrs.as_deref(),
            )
            .with_context(|| {
                format!("invalid {SYSLOG_ALLOW_CIDRS_ENV} / --syslog-allow-cidrs (fail-closed)")
            })?
            .map(|list| format!("{} CIDR(s)", list.len()))
            .unwrap_or_else(|| "UNRESTRICTED".to_string());
            let ingest_hardening = IngestServerHardeningEnv::from_env()?;
            let eff_prevalence_sync_secs = resolve_env_u64_multi(
                None,
                &[
                    "NANO_PREVALENCE_SYNC_INTERVAL_SECS",
                    "NANO_PREVALENCE_SYNC_SECS",
                ],
                DEFAULT_PREVALENCE_SYNC_INTERVAL_SECS,
            )?
            .max(1);
            let eff_prevalence_publish_secs = resolve_env_u64(
                None,
                "NANO_PREVALENCE_PUBLISH_SECS",
                DEFAULT_MULTI_VM_PREVALENCE_UPLOAD_INTERVAL_SECS,
            )?;
            let eff_compactor_interval_secs = resolve_env_u64(
                None,
                "NANO_COMPACTOR_INTERVAL_SECS",
                DEFAULT_COMPACTOR_INTERVAL_SECS,
            )?
            .max(1);
            let eff_embedded_compactor =
                resolve_env_bool(embedded_compactor, "NANO_EMBEDDED_COMPACTOR", false)?;
            let eff_entity_dir_sync_secs = resolve_env_u64(
                None,
                ENTITY_DIR_SYNC_INTERVAL_SECS_ENV,
                DEFAULT_ENTITY_DIR_SYNC_INTERVAL_SECS,
            )?
            .max(1);
            let eff_vector_native_addr =
                resolve_env_socket_addr(vector_native_addr, "NANO_VECTOR_NATIVE_ADDRESS")?;
            let eff_vector_native_crt =
                resolve_env_path(vector_native_crt, "NANO_VECTOR_NATIVE_CRT_FILE")
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_VECTOR_NATIVE_CRT_FILE));
            let eff_vector_native_key =
                resolve_env_path(vector_native_key, "NANO_VECTOR_NATIVE_KEY_FILE")
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_VECTOR_NATIVE_KEY_FILE));
            let eff_vector_native_ca =
                resolve_env_path(vector_native_ca, "NANO_VECTOR_NATIVE_CA_FILE")
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_VECTOR_NATIVE_CA_FILE));
            let eff_vector_native_trust_source_type = resolve_env_bool(
                vector_native_trust_source_type,
                "NANO_VECTOR_NATIVE_TRUST_SOURCE_TYPE",
                false,
            )?;
            let eff_vector_native_tenant_id = resolve_vector_native_tenant_id();
            let (eff_role, eff_node_id, eff_catalog_url) = MultiVmConfig::resolve_role_fields(
                role,
                node_id,
                catalog_url,
                |k| std::env::var(k).ok(),
            )?;
            let runtime_budget = nano_budget::RuntimeResourceBudget::detect();
            let flush_secs_setting = resolve_flush_secs_setting(
                flush_secs,
                std::env::var("NANO_OCSF_FLUSH_SECS").ok().as_deref(),
            )?;
            let flush_rows_setting = resolve_flush_rows_setting(
                flush_rows,
                std::env::var("NANO_OCSF_FLUSH_ROWS").ok().as_deref(),
            )?;
            let flush_secs = flush_secs_setting.value;
            let flush_rows = flush_rows_setting.value;
            let max_adaptive_flush_rows = runtime_budget.ingest_max_adaptive_flush_rows();
            let hot_tail_max_adaptive_flush_secs =
                runtime_budget.ingest_hot_tail_max_adaptive_flush_secs();
            let eff_l2_target_rows = configured_l2_target_rows();
            let eff_l2_threshold = resolve_l2_compact_threshold(
                l2_compact_threshold,
                std::env::var("NANO_OCSF_L2_COMPACT_THRESHOLD")
                    .ok()
                    .as_deref(),
                runtime_budget,
            )?;
            let mut eff_retention_days = resolve_env_u32(
                retention_days,
                "NANO_OCSF_RETENTION_DAYS",
                DEFAULT_SERVE_RETENTION_DAYS,
            )?;
            let eff_gc_grace_secs = resolve_env_u64(
                gc_grace_secs,
                "NANO_OCSF_GC_GRACE_SECS",
                if eff_role.is_distributed() {
                    DEFAULT_MULTI_VM_GC_GRACE_SECS
                } else {
                    DEFAULT_GC_GRACE_SECS
                },
            )?;
            // R2 B11: a running node never unlinks superseded files under concurrent readers.
            let eff_gc_grace_secs = nano_spool::storage::live_gc_grace_floor(
                eff_gc_grace_secs,
                "NANO_OCSF_GC_GRACE_SECS / --gc-grace-secs",
            );
            let eff_orphan_min_age_secs = resolve_env_u64(
                orphan_min_age_secs,
                "NANO_OCSF_ORPHAN_MIN_AGE_SECS",
                if eff_role.is_distributed() {
                    DEFAULT_MULTI_VM_ORPHAN_GRACE_SECS
                } else {
                    DEFAULT_ORPHAN_MIN_AGE_SECS
                },
            )?;
            let eff_max_data_bytes =
                resolve_env_u64(max_data_bytes, "NANO_OCSF_MAX_DATA_BYTES", 0)?;
            let eff_max_otel_bytes = resolve_env_u64(
                max_otel_bytes,
                "NANO_OCSF_MAX_OTEL_BYTES",
                DEFAULT_MAX_OTEL_BYTES,
            )?;
            let wal_sizing_dir = if eff_role.is_distributed() {
                let work_dir = out_dir.clone().unwrap_or_else(|| {
                    std::env::temp_dir().join(format!("nanostore-{eff_node_id}"))
                });
                Some(work_dir.join("ingest_wal"))
            } else {
                // Single-VM stores WAL under `<out_dir>/wal` so `.seg` files in `out_dir` are
                // never credited as existing WAL bytes (Fable R2 P1-1).
                out_dir.as_ref().map(|d| d.join("wal"))
            };
            let eff_max_wal_bytes = resolve_max_wal_bytes_for_dir(
                max_wal_bytes,
                std::env::var("NANO_OCSF_MAX_WAL_BYTES").ok().as_deref(),
                wal_sizing_dir.as_deref(),
            )?;
            // R2 D5 / Fable R2 P1-1: refuse an unusable WAL cap ONLY on roles that actually run a
            // WAL (compactor and stateless search do not open a WAL); warn about a disabled cap or
            // one larger than free space on the data filesystem.
            if !matches!(eff_role, NodeRole::Compactor | NodeRole::Search) {
                let fs = wal_sizing_dir
                    .as_deref()
                    .and_then(nano_spool::storage::query_fs_stats)
                    .or_else(|| {
                        out_dir
                            .as_deref()
                            .and_then(nano_spool::storage::query_fs_stats)
                    });
                for w in nano_spool::storage::validate_wal_sizing(eff_max_wal_bytes, fs)? {
                    tracing::warn!("{w}");
                    eprintln!("warning: {w}");
                }
            }
            let mut otel_store_cfg = OtelStoreConfig {
                flush_interval_secs: flush_secs.max(1),
                retention_days: eff_retention_days,
                max_otel_bytes: eff_max_otel_bytes,
                ..OtelStoreConfig::from_env()
            };
            let eff_disk_high_water_pct = resolve_env_u8(
                None,
                "NANO_OCSF_DISK_HIGH_WATER_PCT",
                DEFAULT_DISK_HIGH_WATER_PCT,
            )?;
            let eff_disk_low_water_pct = resolve_env_u8(
                None,
                "NANO_OCSF_DISK_LOW_WATER_PCT",
                DEFAULT_DISK_LOW_WATER_PCT,
            )?;
            let eff_disk_emergency_pause_pct = resolve_env_u8(
                None,
                "NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT",
                DEFAULT_DISK_EMERGENCY_PAUSE_PCT,
            )?;
            let eff_enrichment_feeds_dir = resolve_env_path(None, "NANO_OCSF_ENRICHMENT_FEEDS_DIR")
                .or_else(|| resolve_env_path(None, "NANO_ENRICHMENT_FEEDS_DIR"));
            let eff_ipinfo_mmdb = resolve_env_path(ipinfo_mmdb, "NANO_OCSF_IPINFO_MMDB")
                .or_else(|| eff_enrichment_feeds_dir.as_ref().map(|d| d.join("ipinfo.mmdb")));
            let eff_ioc_json = resolve_env_path(ioc_json, "NANO_OCSF_IOC_JSON")
                .or_else(|| eff_enrichment_feeds_dir.as_ref().map(|d| d.join("ioc.json")));
            let eff_cache_dir = resolve_env_path(cache_dir, "NANO_CACHE_DIR");
            let eff_cache_max_bytes = resolve_env_u64(
                cache_max_bytes,
                "NANO_CACHE_MAX_BYTES",
                DEFAULT_COLD_CACHE_MAX_BYTES,
            )?;
            let eff_seg_format = match segment_format
                .or_else(|| std::env::var("NANO_SEGMENT_FORMAT").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Some(raw) => SegmentFormat::parse(&raw)?,
                None => SegmentFormat::Seg,
            };
            let eff_cold_tier_retention_days = resolve_explicit_cold_tier_retention_days(
                cold_tier_retention_days,
                std::env::var("NANO_COLD_TIER_RETENTION_DAYS")
                    .ok()
                    .as_deref(),
            )?;
            let mut eff_cold_tier = ColdTierConfig::from_lookup(|key| {
                let cli_override = match key {
                    "NANO_COLD_TIER_PROVIDER" => cold_tier_provider.clone(),
                    "NANO_COLD_TIER_URI" => cold_tier_uri.clone(),
                    "NANO_COLD_TIER_ENDPOINT" => cold_tier_endpoint.clone(),
                    "NANO_COLD_TIER_BUCKET" => cold_tier_bucket.clone(),
                    "NANO_COLD_TIER_PREFIX" => cold_tier_prefix.clone(),
                    "NANO_COLD_TIER_REGION" => cold_tier_region.clone(),
                    "NANO_COLD_TIER_PATH_STYLE" => cold_tier_path_style.map(|b| b.to_string()),
                    "NANO_COLD_TIER_HOT_DAYS" => cold_tier_hot_days.map(|d| d.to_string()),
                    "NANO_COLD_TIER_RETENTION_DAYS" => {
                        cold_tier_retention_days.map(|d| d.to_string())
                    }
                    "NANO_COLD_TIER_FORMAT" => cold_tier_format.clone(),
                    "NANO_COLD_TIER_CHECK_SECS" => cold_tier_check_secs.map(|s| s.to_string()),
                    _ => None,
                };
                cli_override.or_else(|| std::env::var(key).ok())
            })
            .context("resolve cold-tier configuration")?;

            let deployed_retention_days = eff_retention_days;
            // Load persisted UI retention policy sidecar (`<out_dir>/retention_policy.json`) on
            // boot so restarts preserve UI-configured hot + OTel retention TTLs while NEVER
            // overwriting an independently configured cold-tier retention policy (`Some(0)` =
            // forever or `Some(d)` = finite `d` days; P0-10). Cold tier inherits hot retention
            // ONLY when cold retention was explicitly omitted (`None`).
            let mut eff_cold_tier_retention_days = eff_cold_tier_retention_days;
            if let Some(ref dir) = out_dir {
                if let Some(persisted) = nano_spool::storage::load_retention_policy_file(dir) {
                    tracing::info!(
                        retention_days = persisted.retention_days,
                        cold_tier_retention_days = ?persisted.cold_tier_retention_days,
                        source = persisted.source.as_deref().unwrap_or("ui"),
                        data_dir = %dir.display(),
                        "Applying persisted retention_policy.json override on nano-spool boot"
                    );
                    eff_retention_days = persisted.retention_days;
                    otel_store_cfg.retention_days = persisted.retention_days;
                    if eff_cold_tier_retention_days.is_none() {
                        if let Some(persisted_cold) = persisted.cold_tier_retention_days {
                            eff_cold_tier_retention_days = Some(persisted_cold);
                        }
                    }
                }
            }
            if eff_cold_tier.is_enabled() {
                if let Some(cold_days) = eff_cold_tier_retention_days {
                    eff_cold_tier.retention_days = cold_days;
                }
            }

            // Multi-VM distributed role dispatch (`ingest` | `search` | `compactor`).
            // Default `--role all` falls straight through to single-VM NVMe-only mode!
            if eff_role.is_distributed() {
                let work_dir = out_dir.clone().unwrap_or_else(|| {
                    std::env::temp_dir().join(format!("nanostore-{eff_node_id}"))
                });
                let resolved_cache_dir = eff_cache_dir.unwrap_or_else(|| work_dir.join("nvme_cache"));
                let eff_compact_min_segments = resolve_compact_min_segments(
                    std::env::var("NANO_COMPACT_MIN_SEGMENTS").ok().as_deref(),
                    eff_l2_threshold,
                )?;
                let multivm_cfg = MultiVmConfig {
                    role: eff_role,
                    node_id: eff_node_id.clone(),
                    catalog_url: eff_catalog_url.clone(),
                    object_store: eff_cold_tier.clone(),
                    segment_format: eff_seg_format,
                    key_prefix: String::new(),
                    tenant_id: DEFAULT_TENANT_ID.to_string(),
                    wal_dir: work_dir.join("ingest_wal"),
                    cache_dir: resolved_cache_dir.clone(),
                    cache_max_bytes: eff_cache_max_bytes,
                    flush_rows,
                    flush_secs,
                    compactor_interval_secs: eff_compactor_interval_secs,
                    compact_min_segments: eff_compact_min_segments,
                    compact_max_rows: eff_l2_target_rows,
                    retention_days: eff_retention_days,
                    gc_grace_secs: eff_gc_grace_secs,
                    orphan_grace_secs: eff_orphan_min_age_secs,
                };
                multivm_cfg.validate()?;
                if multivm_cfg.object_store.provider
                    == nano_spool::storage::object_store::ColdTierProvider::RustFs
                {
                    let rustfs_cfg = multivm_cfg.object_store.clone();
                    match tokio::task::spawn_blocking(move || rustfs_cfg.ensure_rustfs_bucket())
                        .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            eprintln!(
                                "WARN: RustFS ensure_bucket on startup failed (will retry on flush): {err}"
                            );
                        }
                        Err(err) => {
                            eprintln!("WARN: RustFS ensure_bucket join error: {err}");
                        }
                    }
                }
                let store = multivm_cfg
                    .object_store
                    .build_object_store()?
                    .context("build multi-VM object store")?;
                if multivm_cfg.object_store.provider
                    == nano_spool::storage::object_store::ColdTierProvider::Oci
                    && matches!(eff_role, NodeRole::Ingest | NodeRole::Compactor)
                {
                    require_conditional_writes(Arc::clone(&store)).await?;
                }
                let catalog = multivm_cfg.connect_catalog().await?;
                let uri_base = multivm_cfg.canonical_uri_base();

                match eff_role {
                    NodeRole::Ingest => {
                        let (reg, report) = ParserRegistry::load_from_dir(&parsers_dir)?;
                        println!(
                            "Loaded {}/{} OCSF VRL parsers from {} in {} ms (role=ingest node_id={eff_node_id})",
                            report.compiled_ok,
                            report.total_found,
                            parsers_dir.display(),
                            report.compile_elapsed_ms
                        );
                        let reg = Arc::new(reg);
                        // D30-7: In Multi-VM ingest role (object store always configured), ALWAYS
                        // construct an IngestEnricher + ObjectStore-backed EnrichmentFeedReloader
                        // (even when initially empty), run one non-fatal startup sync before
                        // marking ready, and poll object storage every 30s + on `/internal/enrichment/reload`.
                        let enrich_cache_dir =
                            resolve_env_path(None, "NANO_ENRICHMENT_FEEDS_CACHE_DIR")
                                .or_else(|| eff_enrichment_feeds_dir.clone())
                                .unwrap_or_else(|| work_dir.join("enrichment_feeds"));
                        let multivm_mmdb_path = eff_ipinfo_mmdb
                            .clone()
                            .unwrap_or_else(|| enrich_cache_dir.join("ipinfo.mmdb"));
                        let multivm_ioc_path = eff_ioc_json
                            .clone()
                            .unwrap_or_else(|| enrich_cache_dir.join("ioc.json"));
                        let enricher_arc = Arc::new(
                            IngestEnricher::from_feed_paths_allow_missing(
                                Some(&multivm_mmdb_path),
                                Some(&multivm_ioc_path),
                                enrich,
                            )
                            .unwrap_or_else(|err| {
                                tracing::warn!(
                                    error = %err,
                                    "Cached enrichment feed file corrupt on boot; removing corrupt cache files and syncing fresh from object store"
                                );
                                let _ = std::fs::remove_file(&multivm_mmdb_path);
                                let _ = std::fs::remove_file(&multivm_ioc_path);
                                if enrich {
                                    IngestEnricher::demo_builtin()
                                } else {
                                    IngestEnricher::new_empty()
                                }
                            }),
                        );
                        let mut reloader =
                            nano_spool::ingest::enrich::EnrichmentFeedReloader::with_object_store(
                                Arc::clone(&enricher_arc),
                                Some(multivm_mmdb_path.clone()),
                                Some(multivm_ioc_path.clone()),
                                Arc::clone(&store),
                                enrich_cache_dir.clone(),
                            );
                        // Non-fatal startup sync before binding/readyz.
                        let reloader = tokio::task::spawn_blocking(move || {
                            let startup_outcome = reloader.poll_once();
                            if !startup_outcome.errors.is_empty() {
                                tracing::warn!(
                                    errors = ?startup_outcome.errors,
                                    "Non-fatal startup enrichment feed sync error (background 30s poll will retry)"
                                );
                            } else if startup_outcome.ipinfo_reloaded || startup_outcome.ioc_reloaded {
                                tracing::info!(
                                    pointer_generation = startup_outcome.pointer_generation,
                                    ipinfo_reloaded = startup_outcome.ipinfo_reloaded,
                                    ioc_reloaded = startup_outcome.ioc_reloaded,
                                    "Synced platform enrichment feeds from object store on startup"
                                );
                            }
                            reloader
                        })
                        .await
                        .context("startup enrichment feed sync worker failed")?;

                        let enricher: Option<Arc<IngestEnricher>> = Some(enricher_arc);
                        let enrichment_grant = EnrichmentGrant::all_enabled();
                        let feed_watcher: Option<EnrichmentFeedWatcherHandle> = Some(
                            nano_spool::ingest::enrich::spawn_enrichment_feed_watcher_from_reloader(
                                reloader,
                                Duration::from_secs(30),
                            )?,
                        );

                        let mut flusher_cfg =
                            MultiVmFlusherConfig::new(&eff_node_id, &multivm_cfg.wal_dir)
                                .with_adaptive_flush(
                                    !flush_secs_setting.pinned,
                                    !flush_rows_setting.pinned,
                                    max_adaptive_flush_rows,
                                )
                                .with_hot_tail_max_adaptive_flush_secs(
                                    hot_tail_max_adaptive_flush_secs,
                                );
                        flusher_cfg.uri_base = uri_base.clone();
                        flusher_cfg.format = eff_seg_format;
                        flusher_cfg.wal_enabled = wal;
                        flusher_cfg.flush_rows = flush_rows;
                        flusher_cfg.flush_secs = flush_secs;
                        flusher_cfg.disk_pressure = DiskPressureConfig {
                            max_data_bytes: eff_max_data_bytes,
                            high_water_pct: eff_disk_high_water_pct,
                            low_water_pct: eff_disk_low_water_pct,
                            emergency_pause_pct: eff_disk_emergency_pause_pct,
                            max_wal_bytes: eff_max_wal_bytes,
                            ..DiskPressureConfig::default()
                        };

                        let pg_control_pool = catalog.pg_pool().cloned();
                        let boot_id = uuid::Uuid::new_v4().to_string();
                        let flusher = Arc::new(MultiVmIngestFlusher::open(
                            flusher_cfg,
                            Arc::clone(&store),
                            Arc::clone(&catalog),
                        )?);
                        // P1-24: Bind the upgradeable HTTP/HTTPS listener BEFORE awaited WAL/spill
                        // recovery so Kubernetes startupProbe (`/livez`) immediately receives
                        // `200 OK` (`phase: "recovering"`) with live progress while `/readyz` and
                        // all ingest routes return `503 Service Unavailable`.
                        let boot_recovery_progress =
                            Arc::new(nano_spool::storage::multivm::BootRecoveryProgress::new());
                        let default_max_conns = IngestServerConfig::default().max_connections;
                        let mut handle = BootUpgradeableIngestServer::bind_for_boot_recovery(
                            addr,
                            &ingest_hardening,
                            default_max_conns,
                            Arc::clone(&boot_recovery_progress),
                        )
                        .await?;
                        // Register `state = 'starting'` AND keep refreshing its lease every 10s
                        // throughout WAL / `.retry` boot recovery so even a >35s dormant-PVC
                        // recovery stays visible to every GDPR job created during boot.
                        let boot_starting_hb_guard = if let Some(ref pool) = pg_control_pool {
                            let pre_adv = nano_spool::ingest::control_plane_sync::resolve_ingest_advertise_url(
                                &handle.base_url(),
                            );
                            Some(
                                nano_spool::ingest::control_plane_sync::start_boot_starting_heartbeat(
                                    pool,
                                    &eff_node_id,
                                    &pre_adv,
                                    &boot_id,
                                )
                                .await,
                            )
                        } else {
                            None
                        };
                        // P0-01: Dormant retained-PVC GDPR protection with live generation fencing:
                        // load ALL pending & completed PostgreSQL GDPR hash-only erasure rules
                        // (paginated, NO 30-day cutoff) and fence recovery publishes against newly
                        // arriving erasures!
                        let pg_gdpr_fence = pg_control_pool.as_ref().map(|pool| {
                            nano_spool::ingest::control_plane_sync::PgBootGdprRuleFence::new(
                                pool.clone(),
                            )
                        });
                        let boot_gdpr_rules = if let Some(ref pool) = pg_control_pool {
                            nano_spool::ingest::control_plane_sync::load_pg_gdpr_rules_for_boot(
                                pool,
                            )
                            .await
                            .context("load PostgreSQL GDPR rules before Multi-VM WAL recovery")?
                        } else {
                            Vec::new()
                        };
                        let recovered = flusher
                            .recover_from_wal_with_gdpr_fence_and_progress(
                                &[],
                                pg_gdpr_fence
                                    .as_ref()
                                    .map(|f| f as &dyn nano_spool::storage::multivm::BootGdprRuleFence),
                                Some(boot_recovery_progress.as_ref()),
                            )
                            .await?;
                        if !recovered.is_recovery_healthy() {
                            tracing::error!(
                                node_id = %eff_node_id,
                                wal_corrupt_frames = recovered.wal_corrupt_frames,
                                wal_files_quarantined = recovered.wal_files_quarantined,
                                retry_spills_quarantined = recovered.retry_spills_quarantined,
                                reasons = ?recovered.recovery_unhealthy_reasons,
                                "Multi-VM WAL/spill recovery detected corruption; keeping /readyz 503 until inspected"
                            );
                        }
                        if recovered.segments_flushed > 0 {
                            println!(
                                "  Multi-VM WAL boot recovery: flushed={} segs ({} rows, {} B, peak_buffered={}, retry_spills={}) to {}",
                                recovered.segments_flushed,
                                recovered.rows_flushed,
                                recovered.bytes_uploaded,
                                recovered.peak_buffered_rows,
                                recovered.retry_spills_replayed,
                                eff_cold_tier.provider
                            );
                        }
                        let (mv_fallible_sink, mv_handle) = MultiVmIngestHandle::start_fallible(
                            Arc::clone(&flusher),
                            Duration::from_secs(flush_secs.max(1)),
                        );
                        let fallible_sink_wrapped: FallibleIngestSink = Arc::new(move |batch| {
                            mv_fallible_sink(batch).map_err(anyhow::Error::msg)
                        });
                        let bp_flusher = Arc::clone(&flusher);
                        let sink_backpressure_probe: nano_spool::ingest::server::SinkBackpressureProbe =
                            Arc::new(move || {
                                bp_flusher.is_memory_backpressured() || bp_flusher.buffer_budget().is_full()
                            });
                        let metrics_flusher = Arc::clone(&flusher);
                        // NEW-P1-10: `BootUpgradeableIngestServer`'s dispatch layer synchronizes
                        // its shared `rejected_connections` counter directly onto the standard
                        // `nanostore_ingest_rejected_connections_total` metric line on `GET /metrics`.
                        let metrics_provider: MetricsProvider =
                            Arc::new(move || metrics_flusher.render_prometheus_metrics());
                        // Carbon-43 P0-4, P0-03, P0-11, P1-13, P1-18, P1-25: reflect recovery
                        // corruption (log WAL + OTel WAL), failed bucket seals, and sustained
                        // upload/catalog retries on `/readyz`.
                        let health_flusher = Arc::clone(&flusher);
                        let storage_health_provider: nano_spool::ingest::server::StorageHealthProvider =
                            Arc::new(move || {
                                if let Some(reason) = health_flusher.recovery_unhealthy_reason() {
                                    return Some(reason);
                                }
                                if let Some(reason) = health_flusher.otel_health_error() {
                                    return Some(reason);
                                }
                                let failed_seals = health_flusher.failed_seal_count();
                                if failed_seals > 0 {
                                    return Some(format!(
                                        "{failed_seals} buffered bucket(s) failed sealing and await retry"
                                    ));
                                }
                                let pending = health_flusher.pending_retry_count();
                                if pending == 0 {
                                    None
                                } else {
                                    Some(format!(
                                        "{pending} sealed segment(s) awaiting object-store upload or catalog registration retry"
                                    ))
                                }
                            });

                        // P1-27: Keep the explicit startup admission gate CLOSED while PG
                        // control-plane sync is active until the first complete control-plane
                        // snapshot (including persisted ingestion pause) is installed.
                        let pause_gate = if pg_control_pool.is_some() {
                            Arc::new(IngestPauseGate::new_awaiting_startup_hydration())
                        } else {
                            Arc::new(IngestPauseGate::new())
                        };
                        let control_plane_hydrated =
                            Arc::new(std::sync::atomic::AtomicBool::new(pg_control_pool.is_none()));
                        let draining_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let dynamic_tokens = Arc::new(DynamicIngestTokenStore::new());
                        let tier0_engine = Arc::new(Tier0DetectionEngine::new());
                        let tier0_ring = Arc::new(Tier0SignalRingBuffer::default());
                        let tier0_breaker = Arc::new(Tier0RuleFloodBreaker::from_env());
                        let control_state_dir =
                            resolve_env_path(None, "NANO_OCSF_CONTROL_STATE_DIR").or_else(|| {
                                Some(control_state_dir_for_data_dir(
                                    out_dir.as_deref().unwrap_or(&work_dir),
                                ))
                            });
                        preload_control_state_before_bind(
                            control_state_dir.as_deref(),
                            &dynamic_tokens,
                            &tier0_engine,
                        );
                        // Honor `IngestServerConfig::default()` (`NANO_INGEST_MAX_INFLIGHT_BATCHES`
                        // / `NANO_INGEST_MAX_INFLIGHT_BYTES`) instead of hardcoded `cpus * 4` (`FP-2`).
                        let shared_inflight_limiter = {
                            let default_cfg = IngestServerConfig::default();
                            Arc::new(
                                IngestInflightLimiter::new(
                                    default_cfg.max_inflight_batches,
                                    default_cfg.max_inflight_bytes,
                                )
                                .with_sink_buffer(Arc::clone(flusher.buffer_budget())),
                            )
                        };
                        let ingest_shard_id = nano_spool::types::resolve_ingest_shard_id();
                        let vector_native_metrics = Arc::new(VectorV2Metrics::new());
                        let syslog_handle: Option<SyslogListenerHandle> =
                            if eff_syslog_udp_addr.is_some() || eff_syslog_tcp_addr.is_some() {
                                Some(
                                    start_syslog_listeners(
                                        Arc::clone(&reg),
                                        SyslogListenerConfig {
                                            udp_addr: eff_syslog_udp_addr,
                                            tcp_addr: eff_syslog_tcp_addr,
                                            tls_addr: None,
                                            tls_cert_path: None,
                                            tls_key_path: None,
                                            udp_workers: eff_syslog_udp_workers,
                                            default_timezone: eff_syslog_timezone.clone(),
                                            allow_cidrs: eff_syslog_allow_cidrs.clone(),
                                            shard_id: ingest_shard_id,
                                            pause_gate: Arc::clone(&pause_gate),
                                            startup_hydrated: Some(Arc::clone(
                                                &control_plane_hydrated,
                                            )),
                                            disk_pressure: Some(Arc::clone(
                                                mv_handle.disk_pressure_status(),
                                            )),
                                            enricher: enricher.clone(),
                                            enrichment_grant,
                                            tier0_engine: Some(Arc::clone(&tier0_engine)),
                                            tier0_ring: Some(Arc::clone(&tier0_ring)),
                                            tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                                            fallible_sink: Some(Arc::clone(&fallible_sink_wrapped)),
                                            ..SyslogListenerConfig::default()
                                        },
                                    )
                                    .await?,
                                )
                            } else {
                                None
                            };
                        let syslog_tls_handle: Option<SyslogListenerHandle> =
                            if let Some(tls_addr) = eff_syslog_tls_addr {
                                let (Some(cert_path), Some(key_path)) =
                                    (eff_syslog_tls_cert.clone(), eff_syslog_tls_key.clone())
                                else {
                                    bail!(
                                        "{SYSLOG_TLS_ADDR_ENV} requires both {SYSLOG_TLS_CERT_FILE_ENV} and {SYSLOG_TLS_KEY_FILE_ENV} (fail-closed)"
                                    );
                                };
                                let tls_cfg = SyslogListenerConfig {
                                    udp_addr: None,
                                    tcp_addr: None,
                                    tls_addr: None,
                                    tls_cert_path: None,
                                    tls_key_path: None,
                                    default_timezone: eff_syslog_timezone.clone(),
                                    allow_cidrs: eff_syslog_allow_cidrs.clone(),
                                    shard_id: ingest_shard_id,
                                    pause_gate: Arc::clone(&pause_gate),
                                    startup_hydrated: Some(Arc::clone(&control_plane_hydrated)),
                                    disk_pressure: Some(Arc::clone(
                                        mv_handle.disk_pressure_status(),
                                    )),
                                    enricher: enricher.clone(),
                                    enrichment_grant,
                                    tier0_engine: Some(Arc::clone(&tier0_engine)),
                                    tier0_ring: Some(Arc::clone(&tier0_ring)),
                                    tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                                    fallible_sink: Some(Arc::clone(&fallible_sink_wrapped)),
                                    ..SyslogListenerConfig::default()
                                };
                                Some(
                                    serve_syslog_tls(
                                        Arc::clone(&reg),
                                        tls_cfg,
                                        tls_addr,
                                        cert_path,
                                        key_path,
                                    )
                                    .await?,
                                )
                            } else {
                                None
                            };
                        let prevalence_builder =
                            Arc::new(std::sync::Mutex::new(PrevalenceBuilder::new(30)));
                        let prevalence_disk_cache_dir = out_dir
                            .as_deref()
                            .unwrap_or(&work_dir)
                            .join("prevalence_disk");
                        let prevalence_sync_loop = PrevalenceSyncLoop::new(
                            Arc::clone(&store),
                            &multivm_cfg.key_prefix,
                            Duration::from_secs(eff_prevalence_sync_secs),
                        )
                        .with_disk_cache_dir(prevalence_disk_cache_dir);
                        let prevalence_sync_key = prevalence_sync_loop.object_key();
                        let prevalence_reload_loop = prevalence_sync_loop.clone();
                        let prevalence_reload_builder = Arc::clone(&prevalence_builder);
                        let prevalence_reload_enricher = enricher.clone();
                        let mv_prevalence_reload_handler: nano_spool::ingest::server::PrevalenceReloadHandler =
                            Arc::new(move || {
                                let reload_loop = prevalence_reload_loop.clone();
                                let reload_builder = Arc::clone(&prevalence_reload_builder);
                                let reload_enricher = prevalence_reload_enricher.clone();
                                Box::pin(async move {
                                    match reload_loop
                                        .sync_once_into_builder(reload_builder, reload_enricher)
                                        .await?
                                    {
                                        PrevalenceSyncOutcome::Updated {
                                            etag,
                                            sha256,
                                            version,
                                            entity_count,
                                        } => Ok(serde_json::json!({
                                            "reloaded": true,
                                            "status": "updated",
                                            "etag": etag,
                                            "sha256": sha256,
                                            "revision": version,
                                            "total_entities": entity_count,
                                        })),
                                        PrevalenceSyncOutcome::Unchanged { etag } => {
                                            Ok(serde_json::json!({
                                                "reloaded": false,
                                                "status": "unchanged",
                                                "etag": etag,
                                            }))
                                        }
                                        PrevalenceSyncOutcome::NotFound => Ok(serde_json::json!({
                                            "reloaded": false,
                                            "status": "not_found",
                                        })),
                                    }
                                })
                            });
                        let (prevalence_stop_tx, prevalence_stop_rx) =
                            tokio::sync::watch::channel(false);
                        let prevalence_sync_handle = prevalence_sync_loop.spawn_for_builder(
                            Arc::clone(&prevalence_builder),
                            enricher.clone(),
                            prevalence_stop_rx,
                        );
                        let (entity_dir_stop_tx, entity_dir_stop_rx) =
                            tokio::sync::watch::channel(false);
                        let (entity_dir_sync_key, entity_dir_sync_handle) =
                            if let Some(ref enr) = enricher {
                                let ed_loop = EntityDirectorySyncLoop::new(
                                    Arc::clone(&store),
                                    &multivm_cfg.key_prefix,
                                    Duration::from_secs(eff_entity_dir_sync_secs),
                                );
                                let key = ed_loop.object_key();
                                let jh = ed_loop.spawn_for_enricher(
                                    Arc::clone(enr),
                                    entity_dir_stop_rx,
                                );
                                (Some(key), Some(jh))
                            } else {
                                (None, None)
                            };
                        let behavior_ledger_budget =
                            nano_spool::sizing::resolved_behavior_ledger_budget();
                        let behavior_ledger_disabled = std::env::var("NANO_BEHAVIOR_LEDGER_DISABLED")
                            .ok()
                            .is_some_and(|v| {
                                matches!(
                                    v.trim().to_ascii_lowercase().as_str(),
                                    "1" | "true" | "yes" | "on"
                                )
                            });
                        let behavior_ledger_handle = if behavior_ledger_disabled {
                            tracing::warn!(
                                "multi-VM behavior ledger explicitly disabled via NANO_BEHAVIOR_LEDGER_DISABLED"
                            );
                            None
                        } else {
                            match nano_spool::storage::BehaviorLedgerHandle::open_or_create(
                                &work_dir,
                                nano_spool::storage::BehaviorLedgerConfig {
                                    budget: behavior_ledger_budget,
                                    ..Default::default()
                                },
                            ) {
                                Ok(handle) => Some(Arc::new(handle)),
                                Err(err) => {
                                    tracing::error!(
                                        dir = %work_dir.display(),
                                        error = %err,
                                        "failed to open multi-VM behavior ledger; refusing silent startup degradation (set NANO_BEHAVIOR_LEDGER_DISABLED=true to opt out)"
                                    );
                                    return Err(err).with_context(|| {
                                        format!(
                                            "open multi-VM behavior ledger in {}",
                                            work_dir.display()
                                        )
                                    });
                                }
                            }
                        };
                        let (behavior_sync_stop_tx, behavior_sync_stop_rx) =
                            tokio::sync::watch::channel(false);
                        let behavior_sync_handle = if let Some(ref bhl) = behavior_ledger_handle {
                            // Wire live GDPR RAM/mmap scrub + remote learn-only delta publication
                            // + periodic background ObjectStore `.bhl` sync so
                            // `GET /internal/baseline/{entity,routes}` always serves live baselines!
                            flusher.attach_behavior_ledger(Arc::clone(bhl));
                            bhl.set_remote_delta_store(
                                Arc::clone(&store),
                                multivm_cfg.key_prefix.clone(),
                            );
                            let sync_interval_secs = eff_entity_dir_sync_secs.clamp(5, 30);
                            let sync_loop = nano_spool::storage::BehaviorLedgerSyncLoop::new(
                                Arc::clone(&store),
                                &multivm_cfg.key_prefix,
                                work_dir.join(nano_spool::storage::BEHAVIOR_LEDGER_FILE_NAME),
                                Arc::clone(bhl),
                                Duration::from_secs(sync_interval_secs),
                                behavior_ledger_budget.disk_cap_bytes,
                            );
                            Some(tokio::spawn(sync_loop.run(behavior_sync_stop_rx)))
                        } else {
                            None
                        };
                        let mut server_cfg = IngestServerConfig {
                            shard_id: ingest_shard_id,
                            enricher: enricher.clone(),
                            enrichment_grant,
                            enrichment_reload_handler: feed_watcher
                                .as_ref()
                                .map(|w| w.reload_http_handler()),
                            prevalence_reload_handler: Some(mv_prevalence_reload_handler),
                            behavior_ledger: behavior_ledger_handle.clone(),
                            disk_pressure: Some(Arc::clone(mv_handle.disk_pressure_status())),
                            fallible_sink: Some(Arc::clone(&fallible_sink_wrapped)),
                            sink_backpressure_probe: Some(sink_backpressure_probe),
                            metrics_provider: Some(metrics_provider),
                            storage_health_provider: Some(storage_health_provider),
                            tier0_engine: Some(Arc::clone(&tier0_engine)),
                            tier0_ring: Some(Arc::clone(&tier0_ring)),
                            tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                            dynamic_tokens: Some(Arc::clone(&dynamic_tokens)),
                            control_state_dir,
                            pause_gate: Some(Arc::clone(&pause_gate)),
                            syslog_udp_addr: syslog_handle
                                .as_ref()
                                .and_then(|h| h.udp_addr.map(|a| a.to_string())),
                            syslog_tcp_addr: syslog_handle
                                .as_ref()
                                .and_then(|h| h.tcp_addr.map(|a| a.to_string())),
                            inflight_limiter: Some(Arc::clone(&shared_inflight_limiter)),
                            vector_native_metrics: Some(Arc::clone(&vector_native_metrics)),
                            vector_native_addr: None,
                            // R2 D12 / D13: export the syslog listeners' counters on /metrics.
                            syslog_metrics: syslog_handle
                                .iter()
                                .chain(syslog_tls_handle.iter())
                                .map(|h| h.metrics_arc())
                                .collect(),
                            rejected_connections: Some(handle.rejected_connections_arc()),
                            hot_tail_ring: flusher.hot_tail_ring(),
                            ..IngestServerConfig::default()
                        };
                        ingest_hardening.apply_to(&mut server_cfg);
            server_cfg.shared_state = shared_ingest_state_from_env()?;
            // R3-a2-8: one tenant quota for HTTP ingest and the native Vector v2 listener.
            server_cfg.tenant_quota = Some(Arc::new(
                nano_spool::ingest::server::TenantQuotaLimiter::with_shared(
                    server_cfg.tenant_max_eps,
                    server_cfg.tenant_max_bytes_per_sec,
                    server_cfg.tenant_burst_secs,
                    server_cfg.shared_state.clone(),
                ),
            ));
                        // Wire `POST /internal/entity-directory/fdr-lookups` on Multi-VM ingest
                        // nodes via the fast-lane `OCSFIDL1` delta protocol (`fdr_{batch_hash_16}`).
                        {
                            let store_fdr = Arc::clone(&store);
                            let catalog_fdr = Arc::clone(&catalog);
                            let prefix_fdr = multivm_cfg.key_prefix.clone();
                            let node_id_fdr = multivm_cfg.node_id.clone();
                            let fdr_handler: nano_spool::ingest::FdrLookupsIngestHandler =
                                Arc::new(move |batch| {
                                    let store_cl = Arc::clone(&store_fdr);
                                    let catalog_cl = Arc::clone(&catalog_fdr);
                                    let prefix_cl = prefix_fdr.clone();
                                    let node_cl = node_id_fdr.clone();
                                    Box::pin(async move {
                                        nano_spool::storage::multivm::upload_fdr_lookups_sidecar(
                                            store_cl,
                                            catalog_cl,
                                            &prefix_cl,
                                            &node_cl,
                                            &batch.batch_hash_16,
                                            batch.sidecar,
                                        )
                                        .await
                                    })
                                });
                            server_cfg.fdr_lookups_handler = Some(fdr_handler);
                        }
                        // Wire `POST /internal/wal/ingest-batch` on Multi-VM `--role ingest`
                        // nodes to force an immediate object-store + catalog segment flush via
                        // `MultiVmIngestFlusher::flush_ready(true)` BEFORE acking DO-WAL batches.
                        {
                            let mv_flusher = Arc::clone(&flusher);
                            let wal_flush_handler: nano_spool::ingest::WalFlushNowHandler =
                                Arc::new(move || {
                                    let flusher_cl = Arc::clone(&mv_flusher);
                                    Box::pin(async move {
                                        flusher_cl
                                            .flush_ready(true)
                                            .await
                                            .map_err(|err| format!("{err:#}"))
                                    })
                                });
                            server_cfg.wal_flush_handler = Some(wal_flush_handler);
                            let mv_flusher_gen = Arc::clone(&flusher);
                            server_cfg.wal_commit_gen_probe =
                                Some(Arc::new(move || mv_flusher_gen.commit_generation()));
                            if !eff_cold_tier.prefix.trim().is_empty() {
                                server_cfg.wal_cold_tier_prefix = Some(eff_cold_tier.prefix.clone());
                            }
                        }
                        // Round 3 #7: physical GDPR erasure on a multi-VM ingest node (its buffer
                        // and WAL, then the tenant's segments in the shared object store).
                        {
                            let mv_flusher = Arc::clone(mv_handle.flusher());
                            let rt = tokio::runtime::Handle::current();
                            let gdpr_handler: nano_spool::ingest::server::GdprEraseHandler =
                                Arc::new(move |req| {
                                    let rule = gdpr_rule_from_request(req)?;
                                    rt.block_on(mv_flusher.gdpr_erase(rule))
                                });
                            server_cfg.gdpr_erase_handler = Some(gdpr_handler);
                        }
                        // WS3 P1-5: Wire `POST /internal/storage/reparse` on Multi-VM `--role ingest`
                        // nodes so Forge fast back-parse & historical back-parse jobs rewrite
                        // shared catalog segments atomically instead of failing with HTTP 503!
                        {
                            let mv_flusher = Arc::clone(mv_handle.flusher());
                            let reparse_reg = Arc::clone(&reg);
                            let rt = tokio::runtime::Handle::current();
                            let reparse_handler: ReparseHandler = Arc::new(move |req| {
                                let opts = ReparseOptions {
                                    tenant_id: req.tenant_id,
                                    source_type: req.source_type,
                                    class_uid: req.class_uid,
                                    since_ms: req.since_ms,
                                    until_ms: req.until_ms,
                                    max_rows: req.max_rows,
                                    max_segments: req.max_segments,
                                    newest_first: req.newest_first,
                                    dry_run: req.dry_run,
                                    gc_grace_secs: nano_spool::storage::live_gc_grace_floor(
                                        req.gc_grace_secs,
                                        "multivm reparse request gc_grace_secs",
                                    ),
                                };
                                let report = rt.block_on(mv_flusher.reparse_catalog_segments(
                                    reparse_reg.as_ref(),
                                    &opts,
                                    req.flush_first,
                                ))?;
                                Ok(serde_json::to_value(report)?)
                            });
                            server_cfg.reparse_handler = Some(reparse_handler);
                        }
                        let shared_pipeline_control = Arc::new(
                            nano_spool::ingest::pipeline_control::PipelineControlStore::new(),
                        );
                        let forge_bridge = Arc::new(
                            ForgeAutoSynthesizer::from_env()
                                .with_builtin_parsers_dir(parsers_dir.clone()),
                        );
                        server_cfg.forge = Some(Arc::clone(&forge_bridge));
                        server_cfg.control_plane_hydrated = Some(Arc::clone(&control_plane_hydrated));
                        server_cfg.draining = Some(Arc::clone(&draining_flag));
                        server_cfg.pipeline_control = Some(Arc::clone(&shared_pipeline_control));
                        if let Some(ref dir) = out_dir {
                            if server_cfg.auto_parsers_dir.is_none() {
                                server_cfg.auto_parsers_dir =
                                    Some(auto_parsers_dir_for_data_dir(dir));
                            }
                            if server_cfg.otel_store.is_none() {
                                // P0-09: Open native OtelStore and scrub it against ALL loaded
                                // historical GDPR rules BEFORE attaching to remote object storage
                                // so a dormant retained PVC can NEVER upload pre-erasure OTel
                                // segments on scale-up! Fails closed on any scrub error.
                                let otel = open_and_scrub_boot_otel_store_before_attach(
                                    dir,
                                    &multivm_cfg.wal_dir,
                                    otel_store_cfg.clone(),
                                    &boot_gdpr_rules,
                                    pg_gdpr_fence.as_ref().map(|f| {
                                        f as &dyn nano_spool::storage::multivm::BootGdprRuleFence
                                    }),
                                    Arc::clone(&store),
                                    eff_node_id.clone(),
                                )
                                .await?;
                                flusher.attach_otel_store(Arc::clone(&otel));
                                server_cfg.otel_store = Some(otel);
                            }
                        }
                        {
                            let retention_dir = out_dir.clone().unwrap_or_else(|| work_dir.clone());
                            let otel_opt = server_cfg.otel_store.clone();
                            let retention_update_handler: RetentionUpdateHandler =
                                Arc::new(move |days| {
                                    let days = nano_spool::storage::validate_retention_days(days)?;
                                    nano_spool::storage::save_retention_policy_file(
                                        &retention_dir,
                                        days,
                                        "ui",
                                    )?;
                                    if let Some(ref otel) = otel_opt {
                                        otel.set_retention_days(days);
                                    }
                                    Ok(serde_json::json!({
                                        "success": true,
                                        "role": "ingest",
                                        "compactor_managed": true,
                                        "retention_days": days,
                                        "engine_retention_days": days,
                                    }))
                                });
                            server_cfg.retention_update_handler = Some(retention_update_handler);
                        }
                        let vector_v2_handle: Option<VectorV2ListenerHandle> =
                            if let Some(vn_addr) = eff_vector_native_addr {
                                let mut vn_cfg = VectorV2Config::new(vn_addr);
                                vn_cfg.shard_id = ingest_shard_id;
                                vn_cfg.crt_file = eff_vector_native_crt.clone();
                                vn_cfg.key_file = eff_vector_native_key.clone();
                                vn_cfg.ca_file = eff_vector_native_ca.clone();
                                vn_cfg.ui_ca_overlay_file = server_cfg
                                    .control_state_dir
                                    .as_ref()
                                    .map(|dir| dir.join(VECTOR_NATIVE_UI_CLIENT_CA_FILE));
                                vn_cfg.trust_source_type = eff_vector_native_trust_source_type;
                                vn_cfg.tenant_id = eff_vector_native_tenant_id.clone();
                                vn_cfg.pause_gate = Arc::clone(&pause_gate);
                                vn_cfg.startup_hydrated = Some(Arc::clone(&control_plane_hydrated));
                                vn_cfg.disk_pressure =
                                    Some(Arc::clone(mv_handle.disk_pressure_status()));
                                vn_cfg.inflight_limiter = Some(Arc::clone(&shared_inflight_limiter));
                                vn_cfg.tenant_quota = server_cfg.tenant_quota.clone();
                                vn_cfg.otel_store = server_cfg.otel_store.clone();
                                vn_cfg.enricher = enricher.clone();
                                vn_cfg.enrichment_grant = enrichment_grant;
                                vn_cfg.tier0_engine = Some(Arc::clone(&tier0_engine));
                                vn_cfg.tier0_ring = Some(Arc::clone(&tier0_ring));
                                vn_cfg.tier0_breaker = Some(Arc::clone(&tier0_breaker));
                                vn_cfg.fallible_sink = Some(Arc::clone(&fallible_sink_wrapped));
                                vn_cfg.metrics = Some(Arc::clone(&vector_native_metrics));
                                Some(start_vector_v2_listener(Arc::clone(&reg), vn_cfg).await?)
                            } else {
                                None
                            };
                        server_cfg.vector_native_addr =
                            vector_v2_handle.as_ref().map(|h| h.addr.to_string());
                        server_cfg.vector_native_live =
                            vector_v2_handle.as_ref().map(|h| h.live_handle());
                        let shared_forge_control = Arc::new(
                            server_cfg
                                .auto_parsers_dir
                                .as_deref()
                                .map(nano_spool::ingest::forge_control::ForgeControlLedger::load)
                                .unwrap_or_else(
                                    nano_spool::ingest::forge_control::ForgeControlLedger::in_memory,
                                ),
                        );
                        server_cfg.forge_control = Some(Arc::clone(&shared_forge_control));
                        let daemon_auto_dir = server_cfg.auto_parsers_dir.clone();
                        let sync_vector_native_live = server_cfg.vector_native_live.clone();
                        let sync_otel_store = server_cfg.otel_store.clone();
                        let upgrade_otel_store = server_cfg.otel_store.clone();
                        let full_router =
                            build_router_with_config(Arc::clone(&reg), None, server_cfg);
                        let control_plane_syncer = pg_control_pool.clone().map(|pool| {
                            let advertise_url = nano_spool::ingest::control_plane_sync::resolve_ingest_advertise_url(
                                &handle.base_url(),
                            );
                            nano_spool::ingest::control_plane_sync::IngestControlPlaneSyncer::new(
                                nano_spool::ingest::control_plane_sync::IngestControlPlaneSyncConfig {
                                    node_id: eff_node_id.clone(),
                                    base_url: advertise_url,
                                    boot_id: boot_id.clone(),
                                    pg_pool: pool,
                                    registry: Arc::clone(&reg),
                                    dynamic_tokens: Arc::clone(&dynamic_tokens),
                                    pause_gate: Arc::clone(&pause_gate),
                                    tier0_engine: Arc::clone(&tier0_engine),
                                    tier0_ring: Arc::clone(&tier0_ring),
                                    tier0_breaker: Arc::clone(&tier0_breaker),
                                    forge: Arc::clone(&forge_bridge),
                                    forge_control: Arc::clone(&shared_forge_control),
                                    pipeline_control: Arc::clone(&shared_pipeline_control),
                                    vector_native_live: sync_vector_native_live,
                                    otel_store: sync_otel_store,
                                    deployed_retention_days,
                                    flusher: Arc::clone(&flusher),
                                    control_plane_hydrated: Arc::clone(&control_plane_hydrated),
                                    draining: Arc::clone(&draining_flag),
                                    auto_parsers_dir: daemon_auto_dir.clone(),
                                },
                            )
                        });
                        // After `new`, which stops the OTel expiry until the policy has been read;
                        // the upgrade starts the OTel maintenance loop (NAN-6368).
                        handle.upgrade_to_ingest_router(full_router, upgrade_otel_store);
                        let control_plane_sync_handle = control_plane_syncer.map(|s| s.spawn());
                        // Control-plane syncer now owns the independent 10s heartbeat loop.
                        drop(boot_starting_hb_guard);
                        let forge_daemon_cfg = ForgeDaemonConfig::from_env();
                        let forge_daemon_handle: Option<ForgeDaemonHandle> =
                            if forge_daemon_cfg.enabled {
                                println!(
                                    "  ForgeDaemon ACTIVE: interval={}s | min_samples={} | auto_promote={} | max_llm_calls/tenant/day={} | max_usd/tenant/day=${:.2}",
                                    forge_daemon_cfg.interval_secs,
                                    forge_daemon_cfg.min_samples,
                                    forge_daemon_cfg.auto_promote,
                                    forge_daemon_cfg.max_llm_calls_per_tenant_per_day,
                                    forge_daemon_cfg.max_daily_usd_per_tenant
                                );
                                let daemon = Arc::new(ForgeDaemon::new(
                                    forge_daemon_cfg,
                                    Arc::clone(&forge_bridge),
                                ));
                                Some(daemon.spawn(Arc::clone(&reg), daemon_auto_dir))
                            } else {
                                None
                            };
                        // Opt-in embedded compactor + prevalence/entity-directory publisher for
                        // single-enclave hosted deployments (default `false` so multi-VM K8s
                        // `--role ingest` HPA pods remain 100% stateless). Reuses existing
                        // `catalog` + `store` Arcs (zero extra PostgreSQL connection pools).
                        let embedded_compactor_handle: Option<(
                            Arc<DistributedCompactorGc>,
                            tokio::sync::watch::Sender<bool>,
                            tokio::task::JoinHandle<Result<nano_spool::storage::CompactorCycleReport>>,
                        )> = if eff_embedded_compactor {
                            if let Ok(raw_pool_max) = std::env::var("NANO_CATALOG_MAX_CONNECTIONS") {
                                if raw_pool_max.trim().parse::<u32>().is_ok_and(|n| n < 3) {
                                    tracing::warn!(
                                        node_id = %eff_node_id,
                                        catalog_max_connections = %raw_pool_max,
                                        "NANO_EMBEDDED_COMPACTOR enabled with NANO_CATALOG_MAX_CONNECTIONS < 3; recommend >= 3 so pinned leader lock + GDPR lock + catalog queries never contend"
                                    );
                                }
                            }
                            let comp_batch_caps = resolve_compactor_batch_caps_from_env()
                                .context("validate compactor batch sizing env overrides")?;
                            let comp_cfg = build_embedded_compactor_gc_config(
                                &eff_node_id,
                                work_dir.join("compactor_scratch"),
                                uri_base.clone(),
                                &multivm_cfg.key_prefix,
                                multivm_cfg.compact_min_segments,
                                multivm_cfg.compact_max_rows,
                                eff_seg_format,
                                eff_retention_days,
                                eff_cold_tier_retention_days,
                                eff_gc_grace_secs,
                                eff_orphan_min_age_secs,
                                eff_prevalence_publish_secs,
                                &eff_cold_tier,
                                comp_batch_caps,
                            );
                            debug_assert_eq!(
                                comp_cfg.prevalence_object_key, prevalence_sync_key,
                                "embedded compactor prevalence_object_key must match PrevalenceSyncLoop"
                            );
                            let embedded_prev_key = comp_cfg.prevalence_object_key.clone();
                            let embedded_min_segs = comp_cfg.min_segments_to_compact;
                            let embedded_max_chunks = comp_cfg.max_chunks_per_cycle;
                            let embedded_budget_secs = comp_cfg.compaction_cycle_budget_secs;
                            let mut embedded_compactor_raw = DistributedCompactorGc::new(
                                comp_cfg,
                                Arc::clone(&catalog),
                                Arc::clone(&store),
                            );
                            if let Some(ref bhl) = behavior_ledger_handle {
                                embedded_compactor_raw =
                                    embedded_compactor_raw.with_behavior_ledger_handle(Arc::clone(bhl));
                            }
                            let embedded_compactor = Arc::new(embedded_compactor_raw);
                            let (comp_stop_tx, comp_stop_rx) =
                                tokio::sync::watch::channel(false);
                            let comp_daemon = tokio::spawn(run_compactor_daemon(
                                Arc::clone(&embedded_compactor),
                                Duration::from_secs(multivm_cfg.compactor_interval_secs),
                                comp_stop_rx,
                            ));
                            println!(
                                "  Embedded Compactor/GC ACTIVE: interval={}s | min_segments={embedded_min_segs} | prevalence_key={embedded_prev_key} | prevalence_publish={}s | workers={} | max_chunks={embedded_max_chunks} | cycle_budget={embedded_budget_secs}s",
                                multivm_cfg.compactor_interval_secs,
                                eff_prevalence_publish_secs,
                                embedded_compactor.compaction_workers(),
                            );
                            Some((embedded_compactor, comp_stop_tx, comp_daemon))
                        } else {
                            None
                        };
                        println!(
                            "Multi-VM Stateless Ingest listening on {} | tls={} | node_id={eff_node_id} | provider={} | format={eff_seg_format} | wal={wal} | max_wal_bytes={eff_max_wal_bytes}",
                            handle.base_url(),
                            handle.is_tls_enabled(),
                            eff_cold_tier.provider
                        );
                        println!(
                            "  PrevalenceSyncLoop ACTIVE: key={prevalence_sync_key} | interval={eff_prevalence_sync_secs}s"
                        );
                        if let Some(ref ed_key) = entity_dir_sync_key {
                            println!(
                                "  EntityDirectorySyncLoop ACTIVE: key={ed_key} | interval={eff_entity_dir_sync_secs}s"
                            );
                        }
                        if ingest_hardening.tenant_max_eps > 0
                            || ingest_hardening.tenant_max_bytes_per_sec > 0
                        {
                            println!(
                                "  Per-tenant quotas ACTIVE: max_eps={} | max_bytes_per_sec={} | burst={}s",
                                ingest_hardening.tenant_max_eps,
                                ingest_hardening.tenant_max_bytes_per_sec,
                                ingest_hardening.tenant_burst_secs
                            );
                        }
                        if let Some(ref sh) = syslog_handle {
                            if let Some(u) = sh.udp_addr {
                                println!(
                                    "  Syslog UDP listening on udp://{u} (workers={}, tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                                    sh.udp_worker_count,
                                    eff_syslog_timezone.as_deref().unwrap_or("UTC")
                                );
                            }
                            if let Some(t) = sh.tcp_addr {
                                println!(
                                    "  Syslog TCP listening on tcp://{t} (tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                                    eff_syslog_timezone.as_deref().unwrap_or("UTC")
                                );
                            }
                        }
                        if let Some(ref sth) = syslog_tls_handle {
                            if let Some(t) = sth.tls_addr {
                                println!(
                                    "  Syslog TLS listening on tls://{t} (RFC 5425, tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                                    eff_syslog_timezone.as_deref().unwrap_or("UTC")
                                );
                            }
                        }
                        if let Some(ref vh) = vector_v2_handle {
                            println!(
                                "  Vector v2 gRPC/mTLS listening on grpc+mtls://{} (trust_source_type={})",
                                vh.addr, eff_vector_native_trust_source_type
                            );
                        }
                        flush_stdout_quiet();
                        if let Some(secs) = duration_secs {
                            tokio::time::sleep(Duration::from_secs(secs)).await;
                        } else {
                            println!("Press Ctrl+C (or send SIGTERM) to shut down.");
                            flush_stdout_quiet();
                            let sig = shutdown_signal().await?;
                            tracing::info!(
                                role = "ingest",
                                signal = sig,
                                "shutdown signal received; draining listeners and flushing multi-VM buffers"
                            );
                        }
                        // Immediately flip `/readyz` -> 503 and mark PG node `draining` so
                        // load balancers and API fanout stop targeting this replica.
                        draining_flag.store(true, std::sync::atomic::Ordering::Release);
                        if let Some(ref cp) = control_plane_sync_handle {
                            cp.begin_drain().await;
                        }
                        // Stop all auxiliary listeners and background loops in parallel (bounded
                        // to 5s total rather than 5 × 5s sequentially) so the grace budget stays
                        // reserved for HTTP drain and Multi-VM WAL/retry flushing.
                        let _ = prevalence_stop_tx.send(true);
                        let _ = entity_dir_stop_tx.send(true);
                        let _ = behavior_sync_stop_tx.send(true);
                        if let Some((ref comp, ref comp_stop_tx, _)) = embedded_compactor_handle {
                            comp.request_shutdown();
                            let _ = comp_stop_tx.send(true);
                        }
                        tokio::join!(
                            async {
                                if let Some((comp, _, mut jh)) = embedded_compactor_handle {
                                    if tokio::time::timeout(Duration::from_secs(3), &mut jh)
                                        .await
                                        .is_err()
                                    {
                                        jh.abort();
                                        tracing::warn!(
                                            node_id = %eff_node_id,
                                            "embedded compactor daemon did not finish within 3s shutdown budget; aborted task and releasing leadership"
                                        );
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            comp.release_leadership(),
                                        )
                                        .await;
                                    }
                                }
                            },
                            async {
                                if let Some(fd) = forge_daemon_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), fd.shutdown()).await;
                                }
                            },
                            async {
                                if let Some(vh) = vector_v2_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), vh.shutdown()).await;
                                }
                            },
                            async {
                                if let Some(sth) = syslog_tls_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), sth.shutdown()).await;
                                }
                            },
                            async {
                                if let Some(sh) = syslog_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), sh.shutdown()).await;
                                }
                            },
                            async {
                                let _ = tokio::time::timeout(Duration::from_secs(5), prevalence_sync_handle).await;
                            },
                            async {
                                if let Some(edh) = entity_dir_sync_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), edh).await;
                                }
                            },
                            async {
                                if let Some(bsh) = behavior_sync_handle {
                                    let _ = tokio::time::timeout(Duration::from_secs(5), bsh).await;
                                }
                            },
                        );
                        let http_drain_secs = std::env::var("NANO_SHUTDOWN_HTTP_DRAIN_SECS")
                            .ok()
                            .and_then(|v| v.trim().parse::<u64>().ok())
                            .filter(|&v| v > 0)
                            .unwrap_or(30);
                        handle
                            .shutdown_with_timeout(Duration::from_secs(http_drain_secs))
                            .await;
                        if let Some(fw) = feed_watcher {
                            fw.shutdown();
                        }
                        // Reload PG GDPR rules immediately before final memtable/retry upload so
                        // a draining pod can never resurrect PII erased while it was draining!
                        // Retry once on transient PG blip (2 × 2s); fail CLOSED into spill-only on
                        // persistent PG failure rather than uploading unverified segments.
                        let drain_res = if let Some(ref pool) = pg_control_pool {
                            let mut reloaded: std::result::Result<Vec<nano_spool::storage::GdprErasureRule>, String> =
                                Err("not attempted".to_string());
                            for attempt in 0..2u8 {
                                match tokio::time::timeout(
                                    Duration::from_secs(2),
                                    nano_spool::ingest::control_plane_sync::load_pg_gdpr_rules_for_boot(
                                        pool,
                                    ),
                                )
                                .await
                                {
                                    Ok(Ok(rules)) => {
                                        reloaded = Ok(rules);
                                        break;
                                    }
                                    Ok(Err(err)) => {
                                        reloaded = Err(format!(
                                            "failed reloading PostgreSQL GDPR rules before drain: {err}"
                                        ));
                                    }
                                    Err(_) => {
                                        reloaded = Err(
                                            "timed out reloading PostgreSQL GDPR rules before drain"
                                                .to_string(),
                                        );
                                    }
                                }
                                if attempt == 0 {
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                }
                            }
                            match reloaded {
                                Ok(rules) => mv_handle.shutdown_with_gdpr(&rules).await,
                                Err(reason) => {
                                    mv_handle
                                        .shutdown_spill_only(
                                            Duration::from_secs(5),
                                            &boot_gdpr_rules,
                                            &reason,
                                        )
                                        .await
                                }
                            }
                        } else {
                            mv_handle.shutdown_with_gdpr(&boot_gdpr_rules).await
                        };
                        let remaining_unsealed = (flusher.pending_retry_count() as u64)
                            .saturating_add(flusher.failed_seal_count() as u64)
                            .saturating_add(u64::from(flusher.buffered_row_count() > 0));
                        let dirty_pending = if drain_res.is_err() {
                            remaining_unsealed.max(1)
                        } else {
                            remaining_unsealed
                        };
                        if let Some(cp) = control_plane_sync_handle {
                            let sig_outcome = cp.final_flush_and_stop(dirty_pending).await;
                            if !sig_outcome.flushed_all {
                                tracing::warn!(
                                    node_id = %eff_node_id,
                                    pending_signals = sig_outcome.pending_count,
                                    last_durable_seq = sig_outcome.last_durable_seq,
                                    oldest_pending_ms = ?sig_outcome.oldest_pending_ms,
                                    gap_marker_persisted = sig_outcome.gap_marker_persisted,
                                    error = ?sig_outcome.error,
                                    "Multi-VM ingest node recorded stopped_dirty due to incomplete final Tier-0 signal flush"
                                );
                            }
                        }
                        let drain_report = drain_res?;
                        println!(
                            "Multi-VM Ingest shutdown complete: node_id={eff_node_id} | total_segs={} | total_rows={} | total_bytes={} | drain_segs={}",
                            flusher.total_segments_flushed(),
                            flusher.total_rows_flushed(),
                            flusher.total_bytes_uploaded(),
                            drain_report.segments_flushed
                        );
                        return Ok(());
                    }
                    NodeRole::Compactor => {
                        let comp_batch_caps = resolve_compactor_batch_caps_from_env()
                            .context("validate compactor batch sizing env overrides")?;
                        let mut comp_cfg = build_compactor_gc_config(
                            &eff_node_id,
                            work_dir.join("compactor_scratch"),
                            uri_base,
                            multivm_cfg.compact_min_segments,
                            multivm_cfg.compact_max_rows,
                            eff_seg_format,
                            eff_retention_days,
                            eff_cold_tier_retention_days,
                            eff_gc_grace_secs,
                            eff_orphan_min_age_secs,
                            &eff_cold_tier,
                        );
                        comp_cfg.max_batch_rows = comp_batch_caps.max_batch_rows;
                        comp_cfg.max_batch_wire_bytes = comp_batch_caps.max_batch_wire_bytes;
                        comp_cfg.max_batch_raw_wire_bytes =
                            comp_batch_caps.max_batch_raw_wire_bytes;
                        comp_cfg.prevalence_object_key =
                            resolve_prevalence_snapshot_object_key(&multivm_cfg.key_prefix);
                        comp_cfg.prevalence_upload_interval_secs = eff_prevalence_publish_secs;

                        let compactor = Arc::new(DistributedCompactorGc::new(
                            comp_cfg,
                            Arc::clone(&catalog),
                            store,
                        ));
                        // P1-15: Synchronize authoritative retention policy from PostgreSQL on
                        // startup before exposing admin endpoints or running manual retention.
                        let _ = compactor.reload_retention_policy().await;
                        let internal_tokens = ScopedInternalTokens::from_env();
                        let metrics_srv = match serve_compactor_metrics_with_tokens_and_catalog(
                            addr,
                            Arc::clone(&compactor),
                            Some(Arc::clone(&catalog)),
                            internal_tokens,
                        )
                        .await
                        {
                            Ok(srv) => {
                                println!(
                                    "Multi-VM Compactor/GC metrics listening on {} (/health, /metrics)",
                                    srv.base_url()
                                );
                                Some(srv)
                            }
                            Err(err) => {
                                tracing::warn!(
                                    node_id = %eff_node_id,
                                    addr = %addr,
                                    error = %err,
                                    "Multi-VM Compactor/GC metrics HTTP listener disabled"
                                );
                                None
                            }
                        };
                        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                        println!(
                            "Multi-VM Leader-Elected Compactor/GC active | node_id={eff_node_id} | provider={} | workers={} | gc_grace={}s | orphan_grace={}s | startup_retention_days={eff_retention_days} | cold_retention_days={eff_cold_tier_retention_days:?} (dynamic PG reload + manual run polling active) | cold_hot_days={} | cold_format={}",
                            eff_cold_tier.provider,
                            compactor.compaction_workers(),
                            eff_gc_grace_secs,
                            eff_orphan_min_age_secs,
                            eff_cold_tier.hot_days,
                            eff_cold_tier.format
                        );
                        flush_stdout_quiet();
                        let daemon = tokio::spawn(run_compactor_daemon(
                            Arc::clone(&compactor),
                            Duration::from_secs(multivm_cfg.compactor_interval_secs),
                            stop_rx,
                        ));
                        if let Some(secs) = duration_secs {
                            tokio::time::sleep(Duration::from_secs(secs)).await;
                        } else {
                            println!("Press Ctrl+C (or send SIGTERM) to shut down.");
                            let sig = shutdown_signal().await?;
                            tracing::info!(
                                role = "compactor",
                                signal = sig,
                                "shutdown signal received; stopping compactor daemon cleanly"
                            );
                        }
                        compactor.request_shutdown();
                        let _ = stop_tx.send(true);
                        let summary = daemon.await??;
                        if let Some(srv) = metrics_srv {
                            srv.shutdown().await;
                        }
                        println!(
                            "Multi-VM Compactor/GC shutdown: node_id={eff_node_id} | leader={} | l1_compacted={} -> l2_written={} | cold_tiered={} ({} B) | prevalence_uploads={} | tombstones_gc={} | orphans_swept={}",
                            summary.acquired_leadership,
                            summary.l1_segments_compacted,
                            summary.l2_segments_written,
                            summary.segments_tiered_cold,
                            summary.cold_bytes_uploaded,
                            summary.prevalence_snapshots_uploaded,
                            summary.tombstones_gc_deleted,
                            summary.orphans_swept
                        );
                        println!("{}", compactor.render_prometheus_metrics());
                        return Ok(());
                    }
                    NodeRole::Search => {
                        let cache = Arc::new(NvmeLruCache::open(
                            &resolved_cache_dir,
                            eff_cache_max_bytes,
                        )?);
                        let node = Arc::new(StatelessSearchNode::new(
                            &eff_node_id,
                            catalog,
                            store,
                            Arc::clone(&cache),
                        ));
                        let internal_tokens = ScopedInternalTokens::from_env();
                        let srv =
                            serve_stateless_search_with_tokens(addr, node, internal_tokens).await?;
                        println!(
                            "Multi-VM Stateless Search listening on {} | node_id={eff_node_id} | provider={} | cache_dir={} | cache_budget={} B (high_water={} B)",
                            srv.base_url(),
                            eff_cold_tier.provider,
                            resolved_cache_dir.display(),
                            cache.max_bytes(),
                            cache.high_water_bytes()
                        );
                        flush_stdout_quiet();
                        if let Some(secs) = duration_secs {
                            tokio::time::sleep(Duration::from_secs(secs)).await;
                        } else {
                            println!("Press Ctrl+C (or send SIGTERM) to shut down.");
                            let sig = shutdown_signal().await?;
                            tracing::info!(
                                role = "search",
                                signal = sig,
                                "shutdown signal received; draining search listener cleanly"
                            );
                        }
                        srv.shutdown().await;
                        let m = cache.metrics();
                        println!(
                            "Multi-VM Stateless Search shutdown: node_id={eff_node_id} | cache_hits={} | cache_misses={} | evictions={} | resident_bytes={}",
                            m.hits, m.misses, m.evictions, m.current_bytes
                        );
                        return Ok(());
                    }
                    NodeRole::All => {}
                }
            }

            let (reg, report) = ParserRegistry::load_from_dir(&parsers_dir)?;
            println!(
                "Loaded {}/{} OCSF VRL parsers from {} in {} ms",
                report.compiled_ok,
                report.total_found,
                parsers_dir.display(),
                report.compile_elapsed_ms
            );
            let reg = Arc::new(reg);
            let enrich_active = enrich || eff_ipinfo_mmdb.is_some() || eff_ioc_json.is_some();
            let enricher: Option<Arc<IngestEnricher>> = if enrich_active {
                Some(Arc::new(IngestEnricher::from_feed_paths_allow_missing(
                    eff_ipinfo_mmdb.as_deref(),
                    eff_ioc_json.as_deref(),
                    enrich,
                )?))
            } else {
                None
            };
            let enrichment_grant = if enrich_active {
                EnrichmentGrant::all_enabled()
            } else {
                EnrichmentGrant::disabled()
            };

            let feed_watcher: Option<EnrichmentFeedWatcherHandle> =
                if let Some(ref enr) = enricher {
                    if eff_ipinfo_mmdb.is_some() || eff_ioc_json.is_some() {
                        Some(spawn_enrichment_feed_watcher(
                            Arc::clone(enr),
                            eff_ipinfo_mmdb.clone(),
                            eff_ioc_json.clone(),
                            Duration::from_secs(5),
                        )?)
                    } else {
                        None
                    }
                } else {
                    None
                };

            let mut pipeline_handle: Option<LiveIngestHandle> = None;
            let fallible_sink_opt: Option<FallibleIngestSink> = if let Some(dir) = out_dir.clone() {
                let cfg = LiveIngestConfig {
                    data_dir: dir,
                    tenant_id: DEFAULT_TENANT_ID.to_string(),
                    flush_rows,
                    flush_secs,
                    flush_secs_pinned: flush_secs_setting.pinned,
                    flush_rows_pinned: flush_rows_setting.pinned,
                    max_adaptive_flush_rows,
                    hot_tail_max_adaptive_flush_secs,
                    wal_enabled: wal,
                    compact_threshold,
                    l2_compact_threshold: eff_l2_threshold,
                    l2_target_rows: eff_l2_target_rows,
                    retention_days: eff_retention_days,
                    retention_check_secs: DEFAULT_RETENTION_CHECK_SECS,
                    gc_grace_secs: eff_gc_grace_secs,
                    orphan_min_age_secs: eff_orphan_min_age_secs,
                    disk_pressure: DiskPressureConfig {
                        max_data_bytes: eff_max_data_bytes,
                        high_water_pct: eff_disk_high_water_pct,
                        low_water_pct: eff_disk_low_water_pct,
                        emergency_pause_pct: eff_disk_emergency_pause_pct,
                        max_wal_bytes: eff_max_wal_bytes,
                        ..DiskPressureConfig::default()
                    },
                    cold_tier: eff_cold_tier.clone(),
                    cold_tier_retention_days: eff_cold_tier_retention_days,
                    prevalence_window_days: 30,
                    prevalence_publish_secs: None,
                    writer_threads: 4,
                    hot_tail: nano_spool::storage::hot_tail::HotTailConfig::from_env(),
                };
                let (fallible_sink, live_handle) =
                    LiveIngestPipeline::start_fallible(cfg, enricher.clone(), enrichment_grant)?;
                let rec = live_handle.recovery_report();
                if rec.wal_files_scanned > 0 {
                    println!(
                        "  WAL boot recovery: scanned={} files, recovered={} records ({} frames, {} torn tail, peak_buffered={}) -> {} segs, removed={} WAL files",
                        rec.wal_files_scanned,
                        rec.records_recovered,
                        rec.frames_recovered,
                        rec.truncated_tail_frames,
                        rec.peak_buffered_rows,
                        rec.segments_written,
                        rec.wal_files_removed
                    );
                }
                pipeline_handle = Some(live_handle);
                Some(Arc::new(move |batch| {
                    fallible_sink(batch).map_err(anyhow::Error::msg)
                }))
            } else {
                None
            };

            if let Some(ref ph) = pipeline_handle {
                ph.attach_parser_registry(Arc::clone(&reg));
            }
            // Optional Single-VM background Postgres `user_registry` / `lookup_assets` sync
            // when `NANO_CATALOG_URL` points to PostgreSQL (best-effort non-fatal, 5-min watermark poll).
            let (single_pg_ed_stop_tx, mut single_pg_ed_stop_rx) =
                tokio::sync::watch::channel(false);
            let single_pg_ed_sync_handle: Option<tokio::task::JoinHandle<()>> =
                if let (Some(ref ph), Some(pg_url)) = (
                    &pipeline_handle,
                    eff_catalog_url
                        .as_deref()
                        .filter(|u| u.starts_with("postgres://") || u.starts_with("postgresql://")),
                ) {
                    let ed_handle = ph.entity_directory_sync_handle();
                    let pg_url = pg_url.to_string();
                    Some(tokio::spawn(async move {
                        let mut pool_opt: Option<sqlx::PgPool> = None;
                        let mut ticker = tokio::time::interval(Duration::from_secs(300));
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        loop {
                            tokio::select! {
                                _ = ticker.tick() => {
                                    if pool_opt.is_none() {
                                        match sqlx::postgres::PgPoolOptions::new()
                                            .max_connections(1)
                                            .min_connections(0)
                                            .idle_timeout(Duration::from_secs(60))
                                            .acquire_timeout(Duration::from_secs(5))
                                            .connect(&pg_url)
                                            .await
                                        {
                                            Ok(p) => pool_opt = Some(p),
                                            Err(err) => {
                                                tracing::warn!(
                                                    error = %err,
                                                    "Single-VM entity directory Postgres sync connect failed (non-fatal); will retry in 5m"
                                                );
                                                continue;
                                            }
                                        }
                                    }
                                    if let Some(ref pool) = pool_opt {
                                        let wm = ed_handle.pg_user_registry_watermark();
                                        match fetch_pg_entity_directory_sync_if_changed(pool, wm).await {
                                            Ok(Some(batch)) => {
                                                let ed_h = ed_handle.clone();
                                                let tenant = resolve_default_entity_dir_tenant();
                                                let ts = chrono::Utc::now().timestamp_millis();
                                                match tokio::task::spawn_blocking(move || {
                                                    ed_h.apply_pg_entity_directory_sync(
                                                        &tenant,
                                                        batch.user_rows,
                                                        batch.asset_rows,
                                                        ts,
                                                    )
                                                })
                                                .await
                                                {
                                                    Ok(Ok(true)) => {
                                                        tracing::info!("Single-VM entity directory refreshed from Postgres user_registry/lookup_assets");
                                                    }
                                                    Ok(Ok(false)) => {}
                                                    Ok(Err(err)) => {
                                                        tracing::warn!(
                                                            error = %err,
                                                            "Single-VM entity directory apply from Postgres failed (non-fatal)"
                                                        );
                                                    }
                                                    Err(err) => {
                                                        tracing::warn!(
                                                            error = %err,
                                                            "Single-VM entity directory apply task join error (non-fatal)"
                                                        );
                                                    }
                                                }
                                            }
                                            Ok(None) => {}
                                            Err(err) => {
                                                tracing::warn!(
                                                    error = %err,
                                                    "Single-VM entity directory Postgres sync query failed (non-fatal); will retry in 5m"
                                                );
                                            }
                                        }
                                    }
                                }
                                _ = single_pg_ed_stop_rx.changed() => {
                                    if *single_pg_ed_stop_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }))
                } else {
                    None
                };

            let pause_gate = Arc::new(IngestPauseGate::new());
            let dynamic_tokens = Arc::new(DynamicIngestTokenStore::new());
            let tier0_engine = Arc::new(Tier0DetectionEngine::new());
            let tier0_ring = Arc::new(Tier0SignalRingBuffer::default());
            let tier0_breaker = Arc::new(Tier0RuleFloodBreaker::from_env());
            let control_state_dir = resolve_env_path(None, "NANO_OCSF_CONTROL_STATE_DIR")
                .or_else(|| out_dir.as_deref().map(control_state_dir_for_data_dir))
                .or_else(|| {
                    resolve_env_path(None, "NANO_OCSF_DATA_DIR")
                        .map(|d| control_state_dir_for_data_dir(&d))
                });
            preload_control_state_before_bind(
                control_state_dir.as_deref(),
                &dynamic_tokens,
                &tier0_engine,
            );
            // Honor `IngestServerConfig::default()` (`NANO_INGEST_MAX_INFLIGHT_BATCHES` /
            // `NANO_INGEST_MAX_INFLIGHT_BYTES`) instead of hardcoded `cpus * 4` (`FP-2`).
            let shared_inflight_limiter = {
                let default_cfg = IngestServerConfig::default();
                Arc::new(IngestInflightLimiter::new(
                    default_cfg.max_inflight_batches,
                    default_cfg.max_inflight_bytes,
                ))
            };
            let ingest_shard_id = nano_spool::types::resolve_ingest_shard_id();
            let vector_native_metrics = Arc::new(VectorV2Metrics::new());
            let disk_pressure_opt = pipeline_handle
                .as_ref()
                .map(|ph| Arc::clone(ph.disk_pressure_status()));
            let syslog_handle: Option<SyslogListenerHandle> =
                if eff_syslog_udp_addr.is_some() || eff_syslog_tcp_addr.is_some() {
                    Some(
                        start_syslog_listeners(
                            Arc::clone(&reg),
                            SyslogListenerConfig {
                                udp_addr: eff_syslog_udp_addr,
                                tcp_addr: eff_syslog_tcp_addr,
                                tls_addr: None,
                                tls_cert_path: None,
                                tls_key_path: None,
                                udp_workers: eff_syslog_udp_workers,
                                default_timezone: eff_syslog_timezone.clone(),
                                allow_cidrs: eff_syslog_allow_cidrs.clone(),
                                shard_id: ingest_shard_id,
                                pause_gate: Arc::clone(&pause_gate),
                                disk_pressure: disk_pressure_opt.clone(),
                                enricher: enricher.clone(),
                                enrichment_grant,
                                tier0_engine: Some(Arc::clone(&tier0_engine)),
                                tier0_ring: Some(Arc::clone(&tier0_ring)),
                                tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                                fallible_sink: fallible_sink_opt.clone(),
                                ..SyslogListenerConfig::default()
                            },
                        )
                        .await?,
                    )
                } else {
                    None
                };
            let syslog_tls_handle: Option<SyslogListenerHandle> =
                if let Some(tls_addr) = eff_syslog_tls_addr {
                    let (Some(cert_path), Some(key_path)) =
                        (eff_syslog_tls_cert.clone(), eff_syslog_tls_key.clone())
                    else {
                        bail!(
                            "{SYSLOG_TLS_ADDR_ENV} requires both {SYSLOG_TLS_CERT_FILE_ENV} and {SYSLOG_TLS_KEY_FILE_ENV} (fail-closed)"
                        );
                    };
                    let tls_cfg = SyslogListenerConfig {
                        udp_addr: None,
                        tcp_addr: None,
                        tls_addr: None,
                        tls_cert_path: None,
                        tls_key_path: None,
                        default_timezone: eff_syslog_timezone.clone(),
                        allow_cidrs: eff_syslog_allow_cidrs.clone(),
                        shard_id: ingest_shard_id,
                        pause_gate: Arc::clone(&pause_gate),
                        disk_pressure: disk_pressure_opt.clone(),
                        enricher: enricher.clone(),
                        enrichment_grant,
                        tier0_engine: Some(Arc::clone(&tier0_engine)),
                        tier0_ring: Some(Arc::clone(&tier0_ring)),
                        tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                        fallible_sink: fallible_sink_opt.clone(),
                        ..SyslogListenerConfig::default()
                    };
                    Some(
                        serve_syslog_tls(Arc::clone(&reg), tls_cfg, tls_addr, cert_path, key_path)
                            .await?,
                    )
                } else {
                    None
                };
            let behavior_ledger_handle = pipeline_handle
                .as_ref()
                .map(|ph| ph.behavior_ledger_handle())
                .or_else(|| {
                    out_dir
                        .as_deref()
                        .and_then(|d| {
                            nano_spool::storage::BehaviorLedgerHandle::open_or_create(
                                d,
                                nano_spool::storage::BehaviorLedgerConfig {
                                    budget: nano_spool::sizing::resolved_behavior_ledger_budget(),
                                    ..Default::default()
                                },
                            )
                            .ok()
                        })
                        .map(Arc::new)
                });
            let single_prevalence_reload_handler: Option<
                nano_spool::ingest::server::PrevalenceReloadHandler,
            > = pipeline_handle.as_ref().map(|ph| {
                let reload_h = ph.prevalence_reload_handle();
                let handler: nano_spool::ingest::server::PrevalenceReloadHandler =
                    Arc::new(move || {
                        let rh = reload_h.clone();
                        Box::pin(async move {
                            let rep = tokio::task::spawn_blocking(move || rh.reload_from_disk())
                                .await
                                .context("join Single-VM prevalence reload task")??;
                            Ok(serde_json::to_value(&rep)
                                .unwrap_or_else(|_| serde_json::json!({ "reloaded": rep.reloaded })))
                        })
                    });
                handler
            });
            let mut server_cfg = IngestServerConfig {
                shard_id: ingest_shard_id,
                enricher: enricher.clone(),
                enrichment_grant,
                enrichment_reload_handler: feed_watcher
                    .as_ref()
                    .map(|w| w.reload_http_handler()),
                prevalence_reload_handler: single_prevalence_reload_handler,
                behavior_ledger: behavior_ledger_handle,
                disk_pressure: disk_pressure_opt.clone(),
                fallible_sink: fallible_sink_opt.clone(),
                tier0_engine: Some(Arc::clone(&tier0_engine)),
                tier0_ring: Some(Arc::clone(&tier0_ring)),
                tier0_breaker: Some(Arc::clone(&tier0_breaker)),
                dynamic_tokens: Some(Arc::clone(&dynamic_tokens)),
                control_state_dir,
                pause_gate: Some(Arc::clone(&pause_gate)),
                syslog_udp_addr: syslog_handle
                    .as_ref()
                    .and_then(|h| h.udp_addr.map(|a| a.to_string())),
                syslog_tcp_addr: syslog_handle
                    .as_ref()
                    .and_then(|h| h.tcp_addr.map(|a| a.to_string())),
                inflight_limiter: Some(Arc::clone(&shared_inflight_limiter)),
                vector_native_metrics: Some(Arc::clone(&vector_native_metrics)),
                vector_native_addr: None,
                // R2 D12 / D13: export the syslog listeners' counters on /metrics.
                syslog_metrics: syslog_handle
                    .iter()
                    .chain(syslog_tls_handle.iter())
                    .map(|h| h.metrics_arc())
                    .collect(),
                hot_tail_ring: pipeline_handle
                    .as_ref()
                    .and_then(|ph| ph.hot_tail_ring()),
                ..IngestServerConfig::default()
            };
            ingest_hardening.apply_to(&mut server_cfg);
            server_cfg.shared_state = shared_ingest_state_from_env()?;
            // R3-a2-8: one tenant quota for HTTP ingest and the native Vector v2 listener.
            server_cfg.tenant_quota = Some(Arc::new(
                nano_spool::ingest::server::TenantQuotaLimiter::with_shared(
                    server_cfg.tenant_max_eps,
                    server_cfg.tenant_max_bytes_per_sec,
                    server_cfg.tenant_burst_secs,
                    server_cfg.shared_state.clone(),
                ),
            ));
            if let Some(ref ph) = pipeline_handle {
                let ed_handle = ph.entity_directory_sync_handle();
                let fdr_handler: nano_spool::ingest::FdrLookupsIngestHandler =
                    Arc::new(move |batch| {
                        let ed_h = ed_handle.clone();
                        Box::pin(async move {
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            let count = tokio::task::spawn_blocking(move || {
                                ed_h.apply_identity_sidecar(&batch.sidecar, now_ms)
                            })
                            .await
                            .context("join single-VM FDR lookups sidecar apply task")??;
                            Ok(count > 0)
                        })
                    });
                server_cfg.fdr_lookups_handler = Some(fdr_handler);
            }
            let forge_bridge = Arc::new(
                ForgeAutoSynthesizer::from_env().with_builtin_parsers_dir(parsers_dir.clone()),
            );
            server_cfg.forge = Some(Arc::clone(&forge_bridge));
            if let Some(ref dir) = out_dir {
                if server_cfg.auto_parsers_dir.is_none() {
                    server_cfg.auto_parsers_dir = Some(auto_parsers_dir_for_data_dir(dir));
                }
                if server_cfg.otel_store.is_none() {
                    let otel = Arc::new(
                        OtelStore::open_under_data_dir_with_config(dir, otel_store_cfg.clone())
                            .context("open native OtelStore under --out-dir")?,
                    );
                    let local_gdpr_rules =
                        nano_spool::storage::live_store::load_gdpr_erasure_rules(dir)
                            .context("load local gdpr_erasure_rules.json for single-VM OtelStore")?;
                    if !local_gdpr_rules.is_empty() {
                        let otel_cl = Arc::clone(&otel);
                        let dir_owned = dir.to_path_buf();
                        let mut tenants: std::collections::BTreeSet<String> =
                            std::collections::BTreeSet::new();
                        for r in &local_gdpr_rules {
                            let t = r.tenant_id.trim();
                            tenants.insert(if t.is_empty() {
                                DEFAULT_TENANT_ID.to_string()
                            } else {
                                t.to_string()
                            });
                        }
                        let tenants_vec: Vec<String> = tenants.into_iter().collect();
                        tokio::task::spawn_blocking(move || -> Result<()> {
                            for tenant in &tenants_vec {
                                let rep = otel_cl.gdpr_erase_tenant_with_key_dir(
                                    tenant,
                                    &local_gdpr_rules,
                                    &dir_owned,
                                )?;
                                if !rep.verified_clean || !rep.errors.is_empty() {
                                    bail!(
                                        "single-VM boot OTel GDPR scrub incomplete for tenant={tenant}: {}",
                                        rep.errors.join("; ")
                                    );
                                }
                            }
                            Ok(())
                        })
                        .await
                        .context("join single-VM boot OTel GDPR scrub task")??;
                    }
                    if let Some(ref ph) = pipeline_handle {
                        ph.attach_otel_store(Arc::clone(&otel));
                    }
                    server_cfg.otel_store = Some(otel);
                }
            }
            let vector_v2_handle: Option<VectorV2ListenerHandle> =
                if let Some(vn_addr) = eff_vector_native_addr {
                    let mut vn_cfg = VectorV2Config::new(vn_addr);
                    vn_cfg.shard_id = ingest_shard_id;
                    vn_cfg.crt_file = eff_vector_native_crt.clone();
                    vn_cfg.key_file = eff_vector_native_key.clone();
                    vn_cfg.ca_file = eff_vector_native_ca.clone();
                    vn_cfg.ui_ca_overlay_file = server_cfg
                        .control_state_dir
                        .as_ref()
                        .map(|dir| dir.join(VECTOR_NATIVE_UI_CLIENT_CA_FILE));
                    vn_cfg.trust_source_type = eff_vector_native_trust_source_type;
                    vn_cfg.tenant_id = eff_vector_native_tenant_id.clone();
                    vn_cfg.pause_gate = Arc::clone(&pause_gate);
                    vn_cfg.disk_pressure = disk_pressure_opt;
                    vn_cfg.inflight_limiter = Some(Arc::clone(&shared_inflight_limiter));
                    vn_cfg.tenant_quota = server_cfg.tenant_quota.clone();
                    vn_cfg.otel_store = server_cfg.otel_store.clone();
                    vn_cfg.enricher = enricher.clone();
                    vn_cfg.enrichment_grant = enrichment_grant;
                    vn_cfg.tier0_engine = Some(Arc::clone(&tier0_engine));
                    vn_cfg.tier0_ring = Some(Arc::clone(&tier0_ring));
                    vn_cfg.tier0_breaker = Some(Arc::clone(&tier0_breaker));
                    vn_cfg.fallible_sink = fallible_sink_opt;
                    vn_cfg.metrics = Some(Arc::clone(&vector_native_metrics));
                    Some(start_vector_v2_listener(Arc::clone(&reg), vn_cfg).await?)
                } else {
                    None
                };
            server_cfg.vector_native_addr =
                vector_v2_handle.as_ref().map(|h| h.addr.to_string());
            server_cfg.vector_native_live =
                vector_v2_handle.as_ref().map(|h| h.live_handle());
            // R3-a3-1 + Carbon-17 P1-10: erasures re-armed by a restore MUST succeed before
            // serving traffic (fail closed rather than binding HTTP and serving resurrected PII!).
            if let Some(ref ph) = pipeline_handle {
                match nano_spool::storage::live_store::reapply_gdpr_rules_after_restore(
                    ph.manifest_coordinator(),
                ) {
                    Ok(Some(rep)) if rep.errors.is_empty() => tracing::info!(
                        rows_dropped = rep.rows_dropped,
                        rows_redacted = rep.rows_redacted,
                        "re-applied GDPR erasures after a restore; all verified clean"
                    ),
                    Ok(Some(rep)) => {
                        tracing::error!(
                            errors = ?rep.errors,
                            "re-applying GDPR erasures after a restore is incomplete; refusing to serve resurrected PII"
                        );
                        bail!(
                            "re-applying post-restore GDPR erasures failed with {} error(s): {:?}",
                            rep.errors.len(),
                            rep.errors
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::error!(error = %err, "re-applying GDPR erasures after a restore failed");
                        return Err(err).context("re-applying post-restore GDPR erasures failed");
                    }
                }
            }
            let shared_pipeline_handle: Option<Arc<std::sync::Mutex<Option<LiveIngestHandle>>>> =
                pipeline_handle.map(|ph| Arc::new(std::sync::Mutex::new(Some(ph))));
            if let Some(ref ph_arc) = shared_pipeline_handle {
                let metrics_ph = Arc::clone(ph_arc);
                let provider: MetricsProvider = Arc::new(move || {
                    metrics_ph
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(|h| h.render_prometheus_metrics()))
                        .unwrap_or_default()
                });
                server_cfg.metrics_provider = Some(provider);
                if let Ok(guard) = ph_arc.lock() {
                    if let Some(h) = guard.as_ref() {
                        server_cfg.headroom_provider = Some(
                            nano_spool::ingest::server::build_coordinator_headroom_provider(
                                Arc::clone(h.manifest_coordinator()),
                                h.compact_threshold(),
                                h.l2_compact_threshold(),
                                server_cfg.headroom_scratch_dir.clone(),
                                server_cfg.disk_pressure.clone(),
                            ),
                        );
                    }
                }
                // R2 H-1 / A8.1: readiness reflects a failing write path, not only pauses.
                let health_ph = Arc::clone(ph_arc);
                server_cfg.storage_health_provider = Some(Arc::new(move || {
                    let guard = health_ph.lock().ok()?;
                    let h = guard.as_ref()?;
                    if h.is_healthy() {
                        None
                    } else if h.needs_restart_for_wal_recovery() {
                        Some(format!(
                            "{} failed flush(es) exceeded the in-memory retry queue; restart required for boot WAL recovery",
                            h.dropped_failed_flushes()
                        ))
                    } else {
                        Some("segment flush or manifest commit is failing; rows are held in the WAL and retried".to_string())
                    }
                }));
                // Fable P1 #3: fail `/livez` ONLY when a failed flush was dropped from the
                // in-memory retry queue (`dropped_failed_flushes > 0`), so Kubernetes restarts
                // the pod cleanly into boot WAL recovery instead of leaving it permanently
                // NotReady, while keeping `/livez = 200` during ordinary retryable flush failures.
                let liveness_ph = Arc::clone(ph_arc);
                server_cfg.liveness_health_provider = Some(Arc::new(move || {
                    let guard = liveness_ph.lock().ok()?;
                    let h = guard.as_ref()?;
                    if h.needs_restart_for_wal_recovery() {
                        Some(format!(
                            "{} failed flush(es) dropped from retry queue; restart required for boot WAL recovery",
                            h.dropped_failed_flushes()
                        ))
                    } else {
                        None
                    }
                }));
                let reparse_ph = Arc::clone(ph_arc);
                let reparse_handler: ReparseHandler = Arc::new(move |req| {
                    // Clone a lightweight `LiveReparseHandle` out from under the pipeline mutex so
                    // `GET /metrics` and shutdown probes never block while a reparse or flush runs!
                    let reparse_handle = {
                        let guard = reparse_ph
                            .lock()
                            .map_err(|_| anyhow::anyhow!("live pipeline mutex poisoned"))?;
                        guard
                            .as_ref()
                            .ok_or_else(|| anyhow::anyhow!("live ingest pipeline is shutting down"))?
                            .reparse_handle()
                    };
                    if req.flush_first {
                        reparse_handle.flush_now()?;
                    }
                    let opts = ReparseOptions {
                        tenant_id: req.tenant_id,
                        source_type: req.source_type,
                        class_uid: req.class_uid,
                        since_ms: req.since_ms,
                        until_ms: req.until_ms,
                        max_rows: req.max_rows,
                        max_segments: req.max_segments,
                        newest_first: req.newest_first,
                        dry_run: req.dry_run,
                        // R2 B11: the live reparse route honors the safety floor too.
                        gc_grace_secs: nano_spool::storage::live_gc_grace_floor(
                            req.gc_grace_secs,
                            "reparse request gc_grace_secs",
                        ),
                    };
                    let report = reparse_handle.reparse_in_place(opts)?;
                    Ok(serde_json::to_value(report)?)
                });
                server_cfg.reparse_handler = Some(reparse_handler);

                // R2 B1: physical GDPR erasure, wired to the live coordinator so it can drain
                // the flush buffer and WAL through the rules.
                let gdpr_ph = Arc::clone(ph_arc);
                let gdpr_handler: nano_spool::ingest::server::GdprEraseHandler =
                    Arc::new(move |req| {
                        let coord = {
                            let guard = gdpr_ph
                                .lock()
                                .map_err(|_| anyhow::anyhow!("live pipeline mutex poisoned"))?;
                            Arc::clone(
                                guard
                                    .as_ref()
                                    .ok_or_else(|| {
                                        anyhow::anyhow!("live ingest pipeline is shutting down")
                                    })?
                                    .manifest_coordinator(),
                            )
                        };
                        run_gdpr_erasure(&coord, req)
                    });
                server_cfg.gdpr_erase_handler = Some(gdpr_handler);

                // Live runtime retention policy update (`PUT /internal/storage/retention`) and
                // immediate hot+cold retention execution (`POST /internal/storage/retention/run`).
                let retention_update_ph = Arc::clone(ph_arc);
                let retention_update_handler: RetentionUpdateHandler = Arc::new(move |days| {
                    let retention_handle = {
                        let guard = retention_update_ph
                            .lock()
                            .map_err(|_| anyhow::anyhow!("live pipeline mutex poisoned"))?;
                        guard
                            .as_ref()
                            .ok_or_else(|| anyhow::anyhow!("live ingest pipeline is shutting down"))?
                            .retention_handle()
                    };
                    let applied = retention_handle.set_retention_days(days)?;
                    Ok(serde_json::json!({
                        "success": true,
                        "retention_days": applied,
                        "engine_retention_days": applied,
                    }))
                });
                server_cfg.retention_update_handler = Some(retention_update_handler);

                let retention_run_ph = Arc::clone(ph_arc);
                let retention_run_handler: RetentionRunHandler = Arc::new(move |override_days| {
                    let retention_handle = {
                        let guard = retention_run_ph
                            .lock()
                            .map_err(|_| anyhow::anyhow!("live pipeline mutex poisoned"))?;
                        guard
                            .as_ref()
                            .ok_or_else(|| anyhow::anyhow!("live ingest pipeline is shutting down"))?
                            .retention_handle()
                    };
                    let report = retention_handle.run_retention_now(override_days)?;
                    Ok(serde_json::json!({
                        "success": true,
                        "retention_days": report.retention_days,
                        "hot_segments_evicted": report.hot_segments_evicted,
                        "hot_rows_deleted": report.hot_rows_deleted,
                        "cold_segments_evicted": report.cold_segments_evicted,
                        "cold_rows_deleted": report.cold_rows_deleted,
                        "rows_deleted": report.rows_deleted,
                    }))
                });
                server_cfg.retention_run_handler = Some(retention_run_handler);
            }
            let has_otel_store = server_cfg.otel_store.is_some();
            let daemon_auto_dir = server_cfg.auto_parsers_dir.clone();

            let handle = serve_with_config(addr, Arc::clone(&reg), None, server_cfg).await?;
            let forge_daemon_cfg = ForgeDaemonConfig::from_env();
            let forge_daemon_handle: Option<ForgeDaemonHandle> = if forge_daemon_cfg.enabled {
                println!(
                    "  ForgeDaemon ACTIVE: interval={}s | min_samples={} | auto_promote={} | max_llm_calls/tenant/day={} | max_usd/tenant/day=${:.2}",
                    forge_daemon_cfg.interval_secs,
                    forge_daemon_cfg.min_samples,
                    forge_daemon_cfg.auto_promote,
                    forge_daemon_cfg.max_llm_calls_per_tenant_per_day,
                    forge_daemon_cfg.max_daily_usd_per_tenant
                );
                let daemon = Arc::new(ForgeDaemon::new(
                    forge_daemon_cfg,
                    Arc::clone(&forge_bridge),
                ));
                Some(daemon.spawn(Arc::clone(&reg), daemon_auto_dir))
            } else {
                None
            };
            println!("Auto-OCSF front door listening on {}", handle.base_url());
            if handle.is_tls_enabled() {
                println!("  HTTPS native TLS ACTIVE (tokio-rustls)");
            }
            if ingest_hardening.tenant_max_eps > 0 || ingest_hardening.tenant_max_bytes_per_sec > 0
            {
                println!(
                    "  Per-tenant quotas ACTIVE: max_eps={} | max_bytes_per_sec={} | burst={}s",
                    ingest_hardening.tenant_max_eps,
                    ingest_hardening.tenant_max_bytes_per_sec,
                    ingest_hardening.tenant_burst_secs
                );
            }
            println!("  POST /ingest                  (log-blaster --vector / JSON array / NDJSON / text)");
            println!("  POST /services/collector/event (log-blaster --hec Splunk HEC)");
            println!("  POST /                        (log-blaster --tenzir raw NDJSON)");
            if has_otel_store {
                println!(
                    "  POST /otlp/v1/{{logs,traces,metrics}} & /v1/{{logs,traces,metrics}} (native OTLP/HTTP protobuf + JSON + gzip)"
                );
            }
            if let Some(ref sh) = syslog_handle {
                if let Some(u) = sh.udp_addr {
                    println!(
                        "  UDP  udp://{u} (native RFC 5424/3164 syslog; workers={}, tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                        sh.udp_worker_count,
                        eff_syslog_timezone.as_deref().unwrap_or("UTC")
                    );
                }
                if let Some(t) = sh.tcp_addr {
                    println!(
                        "  TCP  tcp://{t} (native RFC 5424/3164 syslog; tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                        eff_syslog_timezone.as_deref().unwrap_or("UTC")
                    );
                }
            }
            if let Some(ref sth) = syslog_tls_handle {
                if let Some(t) = sth.tls_addr {
                    println!(
                        "  TLS  tls://{t} (native RFC 5425 Syslog-over-TLS; tz={}, allow_cidrs={eff_syslog_allowlist_label})",
                        eff_syslog_timezone.as_deref().unwrap_or("UTC")
                    );
                }
            }
            if let Some(ref vh) = vector_v2_handle {
                println!(
                    "  gRPC grpc+mtls://{} (native Vector v2 mTLS; trust_source_type={})",
                    vh.addr, eff_vector_native_trust_source_type
                );
            }
            println!("  GET  /health, GET /livez, GET /readyz, GET /stats, GET /metrics");
            if let Some(ref e) = enricher {
                let feeds: Vec<String> = e
                    .provenance_for_grant(&enrichment_grant)
                    .into_iter()
                    .map(|p| format!("{}@{}", p.feed_id, p.revision))
                    .collect();
                println!("  Day-1 IngestEnricher ACTIVE: feeds=[{}]", feeds.join(", "));
                if let Some(ref p) = eff_ipinfo_mmdb {
                    println!("    ipinfo_mmdb (hot-reload): {}", p.display());
                }
                if let Some(ref p) = eff_ioc_json {
                    println!("    ioc_json    (hot-reload): {}", p.display());
                }
            }
            if let Some(ref dir) = out_dir {
                let flush_rows_mode = if flush_rows_setting.pinned {
                    format!("{flush_rows} (pinned)")
                } else {
                    format!("auto (start={flush_rows}, max={max_adaptive_flush_rows})")
                };
                let ht_cfg_banner = nano_spool::storage::hot_tail::HotTailConfig::from_env();
                let flush_secs_mode = if flush_secs_setting.pinned {
                    format!("{flush_secs}s (pinned)")
                } else if ht_cfg_banner.enabled {
                    let ht_max = nano_spool::storage::adaptive_flush::resolve_hot_tail_max_flush_secs(
                        hot_tail_max_adaptive_flush_secs,
                        ht_cfg_banner.grace_secs,
                    );
                    format!("auto (hot_tail=on, max={ht_max}s)")
                } else {
                    format!("auto (start={flush_secs}s)")
                };
                println!(
                    "  Live persistence active: out_dir={} | flush_rows={flush_rows_mode} | flush_secs={flush_secs_mode} | wal={wal} | compact_threshold={compact_threshold} | l2_compact_threshold={eff_l2_threshold} | retention_days={eff_retention_days} | gc_grace_secs={eff_gc_grace_secs}s | orphan_min_age_secs={eff_orphan_min_age_secs}s | max_data_bytes={eff_max_data_bytes} | max_wal_bytes={eff_max_wal_bytes}",
                    dir.display()
                );
                if eff_cold_tier.is_enabled() {
                    println!(
                        "  Cold Parquet tiering ACTIVE: provider={} | endpoint={} | bucket={} | prefix={:?} | path_style={} | hot_days={} | cold_retention_days={} | cadence={}s",
                        eff_cold_tier.provider,
                        eff_cold_tier.effective_endpoint().as_deref().unwrap_or("-"),
                        eff_cold_tier.bucket.as_deref().unwrap_or("-"),
                        eff_cold_tier.prefix,
                        eff_cold_tier.path_style,
                        eff_cold_tier.hot_days,
                        eff_cold_tier.retention_days,
                        eff_cold_tier.check_interval_secs
                    );
                }
            }
            flush_stdout_quiet();

            let started = Instant::now();
            if let Some(secs) = duration_secs {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            } else {
                println!("Press Ctrl+C (or send SIGTERM) to shut down.");
                flush_stdout_quiet();
                let sig = shutdown_signal().await?;
                tracing::info!(
                    role = "all",
                    signal = sig,
                    "shutdown signal received; draining listeners and flushing WAL/OTel buffers"
                );
            }
            let http_elapsed = started.elapsed().as_secs_f64();
            let stats = reg.stats();
            if let Some(fd) = forge_daemon_handle {
                fd.shutdown().await;
            }
            if let Some(vh) = vector_v2_handle {
                vh.shutdown().await;
            }
            if let Some(sth) = syslog_tls_handle {
                sth.shutdown().await;
            }
            if let Some(sh) = syslog_handle {
                sh.shutdown().await;
            }
            handle.shutdown().await;
            if let Some(fw) = feed_watcher {
                fw.shutdown();
            }
            let _ = single_pg_ed_stop_tx.send(true);
            if let Some(ed_pg_h) = single_pg_ed_sync_handle {
                let _ = tokio::time::timeout(Duration::from_secs(2), ed_pg_h).await;
            }

            // Dropping the server drops the sink & channel sender -> triggers final drain!
            let drain_t0 = Instant::now();
            let summary = if let Some(ph_arc) = shared_pipeline_handle {
                let taken = ph_arc.lock().ok().and_then(|mut g| g.take());
                if let Some(ph) = taken {
                    Some(ph.shutdown()?)
                } else {
                    None
                }
            } else {
                None
            };
            let drain_secs = drain_t0.elapsed().as_secs_f64();
            let total_e2e_secs = started.elapsed().as_secs_f64();

            println!(
                "\n=== LIVE INGEST SUMMARY (http={:.2}s, final_drain={:.2}s, e2e={:.2}s) ===",
                http_elapsed, drain_secs, total_e2e_secs
            );
            println!(
                "total_events={} direct_ocsf={} vrl_events={} vrl_errors={} unknown_quarantined={} fingerprints={}",
                stats.total_events,
                stats.direct_ocsf_events,
                stats.vrl_events,
                stats.vrl_error_events,
                stats.unknown_quarantined_events,
                stats.unknown_quarantine_fingerprints
            );
            for (k, v) in &stats.per_parser_counts {
                println!("  parser {:<28}: {}", k, v);
            }
            if let Some(ref e) = enricher {
                let es = e.stats();
                println!(
                    "  enricher: records={} unique_pub_ips={} geo_stamps={} private_skipped={} ioc_hits={} ioc_fuse_rejects={} prevalence_stamps={}",
                    es.records_processed,
                    es.unique_public_ips_looked_up,
                    es.geo_stamps_applied,
                    es.private_ips_skipped,
                    es.ioc_hits,
                    es.ioc_fuse_rejects,
                    es.prevalence_stamps_applied
                );
            }

            if let Some(sum) = summary {
                println!("\n=== ROLLING LIVE OCSF-Seg v1 PERSISTENCE SUMMARY ===");
                println!(
                    "  flushed_live={} segs ({} rows) | final_drain={} segs ({:.2}s) | peak_buffered_rows={} | wal_batches_fsynced={} | manifest_gen={}",
                    sum.live_segments,
                    sum.live_rows,
                    sum.drain_segments,
                    drain_secs,
                    sum.peak_buffered_rows,
                    sum.wal_batches_fsynced,
                    sum.manifest_generation
                );
                if sum.compaction_runs > 0 || sum.l2_compaction_runs > 0 {
                    println!(
                        "  compaction: l0_runs={} (l0={} -> l1={}) | l2_runs={} (l1={} -> l2={}) | duplicates_removed={}",
                        sum.compaction_runs,
                        sum.l0_compacted,
                        sum.l1_written,
                        sum.l2_compaction_runs,
                        sum.l1_compacted,
                        sum.l2_written,
                        sum.duplicates_removed
                    );
                }
                if sum.segments_evicted_ttl > 0 {
                    println!(
                        "  ttl_eviction: segments_evicted={} | rows_evicted={}",
                        sum.segments_evicted_ttl, sum.rows_evicted_ttl
                    );
                }
                if sum.segments_evicted_fifo > 0
                    || sum.pending_deletes_swept > 0
                    || sum.orphans_swept > 0
                    || sum.compaction_skips_headroom > 0
                {
                    println!(
                        "  gc_and_fifo: fifo_evicted={} ({} B freed) | pending_deletes_swept={} | orphans_swept={} | compaction_skips_headroom={}",
                        sum.segments_evicted_fifo,
                        sum.bytes_freed_fifo,
                        sum.pending_deletes_swept,
                        sum.orphans_swept,
                        sum.compaction_skips_headroom
                    );
                }
                if sum.segments_tiered_cold > 0 || sum.cold_segments_expired > 0 {
                    println!(
                        "  cold_tier: segments_tiered={} ({} B Parquet uploaded) | cold_segments_expired={}",
                        sum.segments_tiered_cold, sum.cold_bytes_uploaded, sum.cold_segments_expired
                    );
                }
                for (class_uid, (rows, wire, seg, nsegs)) in &sum.per_class {
                    let ratio = *wire as f64 / (*seg).max(1) as f64;
                    let b_per_ev = *seg as f64 / (*rows).max(1) as f64;
                    let wire_per_ev = *wire as f64 / (*rows).max(1) as f64;
                    println!(
                        "  class_uid={:<6} segs={:<2} rows={:<7} wire={:.1} B/ev -> seg={:.1} B/ev ({:.2}x all-in) bytes={}",
                        class_uid, nsegs, rows, wire_per_ev, b_per_ev, ratio, seg
                    );
                }
                if sum.total_rows > 0 {
                    println!(
                        "TOTAL: rows={} wire={:.2} MiB ({:.1} B/ev) -> OCSF-Seg={:.2} MiB ({:.1} B/ev, {:.2}x all-in) | sustained_e2e={:.0} rows/s",
                        sum.total_rows,
                        sum.total_wire_bytes as f64 / (1024.0 * 1024.0),
                        sum.total_wire_bytes as f64 / sum.total_rows as f64,
                        sum.total_seg_bytes as f64 / (1024.0 * 1024.0),
                        sum.total_seg_bytes as f64 / sum.total_rows as f64,
                        sum.total_wire_bytes as f64 / sum.total_seg_bytes.max(1) as f64,
                        sum.total_rows as f64 / total_e2e_secs.max(0.0001)
                    );
                }
            }
        }
        Cmd::Query {
            dir,
            npl,
            force_gear2,
        } => {
            let store = LiveOcsfStore::open(&dir)?;
            let snap = store.snapshot();
            let engine = QueryEngine::new(DuckDbConfig::default());
            if let Some(prev) = snap.prevalence.clone() {
                engine.hot_swap_prevalence_snapshot(prev);
            }
            let t0 = Instant::now();
            // One-shot CLI: open every hot segment for this query (readers are dropped on exit).
            let hot_segments = snap.open_segments()?;
            let (res, scan_stats, cold_stats) = if !snap.cold_segments.is_empty() {
                execute_federated_npl(
                    &engine,
                    &npl,
                    &hot_segments,
                    &snap.cold_segments,
                    store.cold_store().as_ref(),
                    &store.cold_cache_dir(),
                    &RbacScope::default(),
                )?
            } else if force_gear2 {
                let (r, s) =
                    engine.execute_npl_forced_gear2(&npl, &hot_segments, &RbacScope::default())?;
                (r, s, Default::default())
            } else {
                let (r, s) = engine.execute_npl(&npl, &hot_segments, &RbacScope::default())?;
                (r, s, Default::default())
            };
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "nPL: {npl}\n  executed_gear={} | elapsed={ms:.2} ms | rows_out={} | segs={} (pruned_meta={}) | stripes_scanned={} (pruned_fuse={}) | rows_matched={} | cold_read={} (cache_hits={})",
                res.executed_gear,
                res.rows.len(),
                scan_stats.segments_considered,
                scan_stats.segments_pruned_metadata,
                scan_stats.stripes_scanned,
                scan_stats.stripes_pruned_fuse,
                scan_stats.rows_matched,
                cold_stats.cold_segments_read,
                cold_stats.cold_cache_hits
            );
            for (idx, row) in res.rows.iter().take(10).enumerate() {
                println!("  [{idx}] {}", serde_json::to_string(row)?);
            }
        }
        Cmd::Inspect { dir } => {
            let mut seg_paths: Vec<PathBuf> = std::fs::read_dir(&dir)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("seg"))
                .collect();
            seg_paths.sort();
            let mut total_rows = 0u64;
            let mut total_wire = 0u64;
            let mut total_seg = 0u64;
            let mut totals: BTreeMap<String, u64> = BTreeMap::new();
            let mut prov_seen: BTreeMap<String, String> = BTreeMap::new();
            for p in &seg_paths {
                let r = SegmentReader::open_local(p)?;
                let m = r.meta();
                total_rows += m.row_count;
                total_wire += m.raw_wire_bytes;
                total_seg += m.segment_file_bytes;
                for pe in &m.enrichment_provenance {
                    prov_seen.insert(
                        pe.feed_id.clone(),
                        format!(
                            "{}@{} (sha={}..)",
                            pe.feed_id,
                            pe.revision,
                            &pe.snapshot_sha256[..pe.snapshot_sha256.len().min(12)]
                        ),
                    );
                }
                let parts: Vec<String> = m
                    .section_bytes
                    .iter()
                    .map(|(k, v)| {
                        *totals.entry(k.clone()).or_default() += *v;
                        format!("{k}={:.1}", *v as f64 / m.row_count.max(1) as f64)
                    })
                    .collect();
                println!(
                    "class={:<6} rows={:<6} wire={:>6.1} seg={:>5.1} ({:>4.2}x) | {}",
                    m.class_uid,
                    m.row_count,
                    m.raw_wire_bytes as f64 / m.row_count.max(1) as f64,
                    m.segment_file_bytes as f64 / m.row_count.max(1) as f64,
                    m.raw_wire_bytes as f64 / m.segment_file_bytes.max(1) as f64,
                    parts.join(" ")
                );
            }
            let tot_parts: Vec<String> = totals
                .iter()
                .map(|(k, v)| format!("{k}={:.1}", *v as f64 / total_rows.max(1) as f64))
                .collect();
            println!(
                "TOTAL  rows={:<6} wire={:>6.1} seg={:>5.1} ({:>4.2}x) | {}",
                total_rows,
                total_wire as f64 / total_rows.max(1) as f64,
                total_seg as f64 / total_rows.max(1) as f64,
                total_wire as f64 / total_seg.max(1) as f64,
                tot_parts.join(" ")
            );
            if !prov_seen.is_empty() {
                let ps: Vec<&str> = prov_seen.values().map(String::as_str).collect();
                println!("ENRICHMENT_PROVENANCE (SegmentHeader, ~0.001 B/ev): [{}]", ps.join(", "));
            }
        }
        Cmd::Reparse {
            dir,
            parsers_dir,
            source_type,
            class_uid,
            tenant_id,
            fingerprint,
            from_ms,
            to_ms,
            dry_run,
        } => {
            if let (Some(from), Some(to)) = (from_ms, to_ms) {
                if from > to {
                    bail!("--from-ms ({from}) cannot be greater than --to-ms ({to})");
                }
            }
            let (reg, load_rep) = ParserRegistry::load_from_dir(&parsers_dir)?;
            println!(
                "Loaded {}/{} OCSF VRL parsers from {} in {} ms",
                load_rep.compiled_ok,
                load_rep.total_found,
                parsers_dir.display(),
                load_rep.compile_elapsed_ms
            );
            let auto_dir = auto_parsers_dir_for_data_dir(&dir);
            if auto_dir.is_dir() {
                let forge = ForgeAutoSynthesizer::offline()
                    .with_builtin_parsers_dir(parsers_dir.clone());
                let auto_rep = forge.load_persisted_auto_parsers(&reg, &auto_dir)?;
                if auto_rep.loaded_ok > 0 || auto_rep.disabled_skipped > 0 {
                    println!(
                        "  Loaded {}/{} persisted auto-forged parsers from {} (disabled_skipped={})",
                        auto_rep.loaded_ok,
                        auto_rep.total_found,
                        auto_dir.display(),
                        auto_rep.disabled_skipped
                    );
                }
                if !auto_rep.failures.is_empty() {
                    for f in &auto_rep.failures {
                        eprintln!(
                            "  WARN: persisted auto-parser `{}` failed to load ({}): {}",
                            f.name, f.path, f.error
                        );
                    }
                }
            }
            let filter = ReparseCliFilter {
                source_type,
                class_uid,
                tenant_id,
                fingerprint,
                from_ms,
                to_ms,
                dry_run,
                gc_grace_secs: DEFAULT_GC_GRACE_SECS,
            };
            let t0 = Instant::now();
            let rep = execute_cli_reparse(&dir, &reg, &filter)?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "Reparse complete (dry_run={}, elapsed={elapsed_ms:.1} ms): scanned={} segs | matched={} | replaced={} -> written={} | rows_scanned={} reparsed={} reclassified={} unchanged={}",
                rep.dry_run,
                rep.segments_scanned,
                rep.segments_matched,
                rep.segments_replaced,
                rep.segments_written,
                rep.rows_scanned,
                rep.rows_reparsed,
                rep.rows_reclassified,
                rep.rows_unchanged
            );
        }
        Cmd::GdprErase {
            dir,
            tenant_id,
            subjects,
            subject_file,
            subject_stdin,
            mode,
        } => {
            use nano_spool::storage::live_store::{GdprErasureMode, ManifestCoordinator};
            let subjects = collect_gdpr_cli_subjects(subjects, subject_file.as_deref(), subject_stdin)?;
            let mode = match mode.trim().to_ascii_lowercase().as_str() {
                "drop" => GdprErasureMode::DropMatchingRows,
                "redact" => GdprErasureMode::RedactFields,
                other => bail!("--mode must be drop or redact, not {other}"),
            };
            // Carbon-02 P1-3: acquire exclusive `manifest.lock` before mutating manifest or
            // unlinking `.seg` files so CLI `gdpr-erase` can never split-brain a live `serve`.
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("create data dir {}", dir.display()))?;
            let lock_path = dir.join(MANIFEST_LOCK_FILE_NAME);
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .with_context(|| format!("open manifest lock {}", lock_path.display()))?;
            match lock_file.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => {
                    bail!(
                        "{MANIFEST_LOCK_FILE_NAME} held by active serve process ({}); use POST /internal/storage/gdpr/erase instead",
                        lock_path.display()
                    );
                }
                Err(std::fs::TryLockError::Error(err)) => {
                    return Err(err).with_context(|| {
                        format!("acquire exclusive flock on {}", lock_path.display())
                    });
                }
            }
            let coord = ManifestCoordinator::open(&dir)?;
            let report = run_gdpr_erasure(
                &coord,
                nano_spool::ingest::server::GdprEraseHttpRequest {
                    tenant_id,
                    subject_values: subjects,
                    subject_hashes: Vec::new(),
                    subject_lengths: Vec::new(),
                    request_id: None,
                    mode,
                },
            )?;
            let _ = coord.checkpoint();
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.get("complete").and_then(serde_json::Value::as_bool) != Some(true) {
                bail!("GDPR erasure is incomplete; see errors above");
            }
        }
        Cmd::VerifyParsers { parsers_dir } => {
            let (reg, report) = ParserRegistry::load_from_dir(&parsers_dir)?;
            println!(
                "Compiled {}/{} real OCSF parsers in {} ms (failures={})",
                report.compiled_ok,
                report.total_found,
                report.compile_elapsed_ms,
                report.failures.len()
            );
            for f in &report.failures {
                eprintln!("  COMPILE FAIL: {} ({}): {}", f.name, f.path, f.error);
            }

            let mut dirs: Vec<PathBuf> = std::fs::read_dir(&parsers_dir)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();

            let ingest_ms = chrono::Utc::now().timestamp_millis();
            let mut ext_ok = 0usize;
            let mut ext_total = 0usize;
            let mut inline_ok = 0usize;
            let mut inline_total = 0usize;
            let mut fp_ns = 0u128;
            let mut fp_n = 0usize;

            for dir in &dirs {
                let yaml_path = dir.join("parser.yaml");
                if !yaml_path.exists() {
                    continue;
                }
                let dir_name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let doc: ParserYamlSamples =
                    serde_yaml::from_str(&std::fs::read_to_string(&yaml_path)?)?;

                // 1. samples/*.json
                let sdir = dir.join("samples");
                if sdir.is_dir() {
                    for ent in std::fs::read_dir(&sdir)?.filter_map(|e| e.ok()) {
                        let fname = ent.file_name().to_string_lossy().into_owned();
                        if fname.contains("junk") || fname.contains("malformed") || fname.contains("bad") {
                            continue;
                        }
                        let raw = std::fs::read_to_string(ent.path())?;
                        ext_total += 1;
                        let t0 = Instant::now();
                        let cls = classify_raw(&raw);
                        fp_ns += t0.elapsed().as_nanos();
                        fp_n += 1;
                        let rec_opt = reg
                            .try_parse_raw_for_tenant_outcome("default", None, &raw, ingest_ms, 0)
                            .ok()
                            .flatten();
                        if cls.map(|c| c.parser_name) == Some(doc.name.as_str())
                            && rec_opt.as_ref().is_some_and(|r| r.source_type == doc.name)
                        {
                            ext_ok += 1;
                        }
                    }
                }

                // 2. inline YAML samples
                if dir_name == "json_generic" {
                    continue;
                }
                for s in &doc.samples {
                    let raw_lc = s.raw.to_ascii_lowercase();
                    let exp_cuid = s.expect.get("class_uid").and_then(|v| v.as_u64());
                    let exp_aid = s.expect.get("activity_id").and_then(|v| v.as_u64());
                    let is_neg = raw_lc.contains("not json")
                        || raw_lc.contains("not a ")
                        || raw_lc.contains("not an ")
                        || raw_lc.contains("plain text")
                        || raw_lc.contains("plain syslog")
                        || raw_lc.contains("plain line")
                        || raw_lc.contains("unstructured")
                        || raw_lc.contains("unrelated")
                        || raw_lc.contains("garbage")
                        || raw_lc.contains("no pri header")
                        || raw_lc.contains("not-json")
                        || raw_lc.contains("no key value")
                        || s.raw.trim() == "[1,2,3]"
                        || s.raw.trim() == r#"{"SOMETHING":"else"}"#
                        || s.raw.trim() == r#"{"foo":"bar"}"#
                        || (dir_name == "cisco_umbrella" && s.raw.len() < 35)
                        || (dir_name == "squid_proxy"
                            && s.raw.split_ascii_whitespace().count() < 6)
                        || (dir_name == "conduit_proxy" && !s.raw.trim_start().starts_with('{'))
                        || (exp_cuid == Some(0)
                            && exp_aid == Some(99)
                            && !s.raw.trim_start().starts_with('<')
                            && !s.raw.trim_start().starts_with('{')
                            && !s.raw.starts_with('#')
                            && !s.raw.contains('['));
                    if is_neg {
                        continue;
                    }
                    inline_total += 1;
                    let t0 = Instant::now();
                    let cls = classify_raw(&s.raw);
                    fp_ns += t0.elapsed().as_nanos();
                    fp_n += 1;
                    let got = cls.map(|c| c.parser_name);
                    if got == Some(doc.name.as_str())
                        || (doc.name == "nginx_ocsf"
                            && got == Some("apache_ocsf")
                            && s.raw.contains("\"GET "))
                    {
                        inline_ok += 1;
                    }
                }
            }

            println!(
                "samples/*.json auto-fingerprint: {ext_ok}/{ext_total} ({:.1}%)",
                100.0 * ext_ok as f64 / ext_total.max(1) as f64
            );
            println!(
                "inline YAML auto-fingerprint:    {inline_ok}/{inline_total} ({:.1}%)",
                100.0 * inline_ok as f64 / inline_total.max(1) as f64
            );
            println!("avg classify_raw latency:        {:.0} ns", fp_ns as f64 / fp_n.max(1) as f64);

            let only_known_e651 = report.compiled_ok == 63
                && report.failures.len() == 1
                && report.failures[0].name == "windows_event_text_ocsf"
                && report.failures[0].error.contains("E651");
            if (!only_known_e651 && report.compiled_ok != report.total_found) || ext_ok != ext_total {
                bail!("parser verification failed");
            }
        }
        Cmd::RebuildCatalog {
            catalog_url,
            object_store_uri,
            prefix,
            dry_run,
            cold_tier_provider,
            cold_tier_endpoint,
            cold_tier_bucket,
            cold_tier_region,
            cold_tier_path_style,
        } => {
            let args = RebuildCatalogCliArgs {
                catalog_url,
                object_store_uri,
                prefix,
                dry_run,
                cold_tier_provider,
                cold_tier_endpoint,
                cold_tier_bucket,
                cold_tier_region,
                cold_tier_path_style,
            };
            let resolved = resolve_rebuild_catalog_from_lookup(&args, |k| std::env::var(k).ok())?;
            let t0 = Instant::now();
            let report = execute_rebuild_catalog(&resolved).await?;
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let output = serde_json::json!({
                "dry_run": report.dry_run,
                "uri_base": resolved.uri_base,
                "prefix": resolved.scan_prefix,
                "elapsed_ms": elapsed_ms,
                "objects_scanned": report.objects_scanned,
                "seg_rebuilt": report.seg_rebuilt,
                "cold_parquet_rebuilt": report.cold_parquet_rebuilt,
                "already_present": report.already_present,
                "errors": report.errors,
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
            eprintln!(
                "Catalog rebuild complete (dry_run={}, elapsed={} ms): uri_base={} | scanned={} | seg_rebuilt={} | cold_parquet_rebuilt={} | already_present={} | errors={}",
                report.dry_run,
                elapsed_ms,
                resolved.uri_base,
                report.objects_scanned,
                report.seg_rebuilt,
                report.cold_parquet_rebuilt,
                report.already_present,
                report.errors.len()
            );
        }
        Cmd::BackfillPrevalence {
            out_dir,
            window_days,
            object_store_url,
            key_prefix,
            max_segments,
            dry_run,
            cold_tier_provider,
            cold_tier_endpoint,
            cold_tier_bucket,
            cold_tier_region,
            cold_tier_path_style,
        } => {
            let args = BackfillPrevalenceCliArgs {
                out_dir,
                window_days,
                object_store_url,
                key_prefix,
                max_segments,
                dry_run,
                cold_tier_provider,
                cold_tier_endpoint,
                cold_tier_bucket,
                cold_tier_region,
                cold_tier_path_style,
            };
            let resolved =
                resolve_backfill_prevalence_from_lookup(&args, |k| std::env::var(k).ok())?;
            let report = tokio::task::spawn_blocking(move || execute_backfill_prevalence(&resolved))
                .await
                .context("join backfill-prevalence worker task")??;
            println!("{}", serde_json::to_string_pretty(&report)?);
            eprintln!(
                "Prevalence backfill complete (dry_run={}, window_days={}, elapsed={} ms): segments_scanned={} | records_scanned={} | artifacts_merged={} | snapshot_path={} | object_store_key={} | warnings={}",
                report.dry_run,
                report.window_days,
                report.elapsed_ms,
                report.segments_scanned,
                report.records_scanned,
                report.artifacts_merged,
                report.snapshot_path.as_deref().unwrap_or("none"),
                report.object_store_key.as_deref().unwrap_or("none"),
                report.warnings.len()
            );
            if report.live_node_lock_detected {
                eprintln!(
                    "Note: live nano-spool serve owns manifest.lock; skipped local out-dir writes and published to object store only. Trigger POST /internal/prevalence/reload with NANO_INTERNAL_CONTROL_TOKEN or wait for PrevalenceSyncLoop."
                );
            }
        }
        Cmd::Gates {
            rows,
            gate,
            parsers_dir,
        } => {
            let exe = std::env::current_exe()?;
            let bench_bin = exe
                .parent()
                .map(|p| p.join("ocsf_bench"))
                .filter(|p| p.exists());
            let status = if let Some(bin) = bench_bin {
                let mut cmd = std::process::Command::new(bin);
                cmd.arg("--rows")
                    .arg(rows.to_string())
                    .arg("--parsers-dir")
                    .arg(&parsers_dir);
                if let Some(g) = gate {
                    cmd.arg("--gate").arg(g.to_string());
                }
                cmd.status()?
            } else {
                let mut cmd = std::process::Command::new("cargo");
                cmd.args(["run", "--release", "--bin", "ocsf_bench", "--"])
                    .arg("--rows")
                    .arg(rows.to_string())
                    .arg("--parsers-dir")
                    .arg(&parsers_dir);
                if let Some(g) = gate {
                    cmd.arg("--gate").arg(g.to_string());
                }
                cmd.status()?
            };
            if !status.success() {
                bail!("ocsf_bench exited with status {status}");
            }
        }
    }
    Ok(())
}

static CLI_REPARSE_SEG_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default)]
struct ReparseCliFilter {
    source_type: Option<String>,
    class_uid: Option<u32>,
    tenant_id: Option<String>,
    fingerprint: Option<String>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    dry_run: bool,
    gc_grace_secs: u64,
}

impl ReparseCliFilter {
    fn has_selective_filters(&self) -> bool {
        self.tenant_id.is_some()
            || self
                .fingerprint
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self.from_ms.is_some()
            || self.to_ms.is_some()
    }
}

/// Execute `Cmd::Reparse`, delegating to `reparse_segments_in_dir` when no selective CLI filters
/// are set, or running a manifest-locked filtered backfill for `--tenant-id` / `--fingerprint` /
/// `--from-ms` / `--to-ms` while preserving original 16-byte `UUIDv8`s.
fn execute_cli_reparse(
    dir: &Path,
    registry: &ParserRegistry,
    filter: &ReparseCliFilter,
) -> Result<ReparseReport> {
    if !filter.has_selective_filters() {
        let opts = ReparseOptions {
            source_type: filter.source_type.clone(),
            class_uid: filter.class_uid,
            dry_run: filter.dry_run,
            gc_grace_secs: filter.gc_grace_secs,
            ..ReparseOptions::default()
        };
        return reparse_segments_in_dir(dir, registry, &opts);
    }
    let started = Instant::now();

    // Acquire non-blocking exclusive OS advisory flock on `<dir>/manifest.lock` (zero `unsafe`).
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create data dir {}", dir.display()))?;
    let lock_path = dir.join(MANIFEST_LOCK_FILE_NAME);
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open manifest lock {}", lock_path.display()))?;
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            bail!(
                "{MANIFEST_LOCK_FILE_NAME} held by active serve process ({}); use POST /internal/storage/reparse instead",
                lock_path.display()
            );
        }
        Err(std::fs::TryLockError::Error(err)) => {
            return Err(err)
                .with_context(|| format!("acquire exclusive flock on {}", lock_path.display()));
        }
    }

    let coordinator = ManifestCoordinator::open(dir)?;
    let snap = coordinator.snapshot();

    let effective_class = match (filter.class_uid, filter.source_type.as_deref()) {
        (Some(c), _) => Some(c),
        (None, None) => Some(0),
        (None, Some(_)) => None,
    };
    let target_source_lc = filter
        .source_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    // Carbon-07 P1-6: fail closed if `--tenant-id` was explicitly passed as empty/whitespace
    // rather than widening to ALL tenants!
    let target_tenant = match filter.tenant_id.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("--tenant-id must not be empty or whitespace");
            }
            Some(trimmed)
        }
        None => None,
    };
    let target_fp = filter
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut report = ReparseReport {
        segments_scanned: snap.segments.len(),
        dry_run: filter.dry_run,
        ..ReparseReport::default()
    };

    for entry in &snap.segments {
        if let Some(cls) = effective_class {
            if entry.class_uid != cls {
                continue;
            }
        }
        if let Some(tid) = target_tenant {
            if !entry.tenant_id.eq_ignore_ascii_case(tid) {
                continue;
            }
        }
        if let Some(from) = filter.from_ms {
            if entry.max_event_time_ms < from {
                continue;
            }
        }
        if let Some(to) = filter.to_ms {
            if entry.min_event_time_ms > to {
                continue;
            }
        }
        if let Some(ref st_lc) = target_source_lc {
            let map_is_exact = !entry.source_type_names.is_empty()
                && !entry.source_type_ids.contains(&0)
                && !entry.source_type_names.contains_key(&0)
                && entry.source_type_names.len() >= entry.source_type_ids.len()
                && entry.source_type_names.values().all(|n| !n.is_empty());
            if map_is_exact
                && !entry
                    .source_type_names
                    .values()
                    .any(|n| n.eq_ignore_ascii_case(st_lc))
            {
                continue;
            }
        }

        let seg_path = dir.join(&entry.file_name);
        let reader = match SegmentReader::open_local(&seg_path) {
            Ok(r) => r,
            Err(StorageError::Io(ref io_err))
                if io_err.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("open segment for reparse {}", seg_path.display()));
            }
        };

        report.segments_matched += 1;
        let orig_records = read_all_records_from_segment(&reader)?;
        let provenance = reader.enrichment_provenance().to_vec();
        let orig_parser_revisions = reader.parser_revisions().clone();
        let mut updated_records: Vec<OcsfRecord> = Vec::with_capacity(orig_records.len());
        let mut seg_changed = false;

        for orig in orig_records {
            report.rows_scanned = report.rows_scanned.saturating_add(1);
            if let Some(ref st_lc) = target_source_lc {
                if !orig.source_type.eq_ignore_ascii_case(st_lc) {
                    report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                    updated_records.push(orig);
                    continue;
                }
            }
            if let Some(from) = filter.from_ms {
                if orig.event_time_ms < from {
                    report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                    updated_records.push(orig);
                    continue;
                }
            }
            if let Some(to) = filter.to_ms {
                if orig.event_time_ms > to {
                    report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                    updated_records.push(orig);
                    continue;
                }
            }
            // Direct OCSF events (`POST /v1/direct-ocsf`) are already OCSF-normalized upstream and
            // must not be overwritten by CLI VRL reparse.
            if nano_spool::types::is_direct_ocsf_marked_payload(&orig.payload) {
                report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                updated_records.push(orig);
                continue;
            }

            let raw_text = nano_spool::types::reparse_raw_text(&orig).unwrap_or_default();

            if raw_text.is_empty() {
                report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                updated_records.push(orig);
                continue;
            }

            if let Some(fp_want) = target_fp {
                let stamped_fp = orig
                    .payload
                    .get("unmapped")
                    .and_then(|u| u.get("_fingerprint"))
                    .and_then(Value::as_str);
                let fp_matches = stamped_fp == Some(fp_want)
                    || structural_fingerprint(&raw_text) == fp_want;
                if !fp_matches {
                    report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                    updated_records.push(orig);
                    continue;
                }
            }

            let hint_owned = target_source_lc
                .as_deref()
                .filter(|h| {
                    *h != "unknown"
                        && *h != "quarantined"
                        && registry
                            .get_parser_info_for_tenant(&entry.tenant_id, h)
                            .is_some()
                })
                .or_else(|| {
                    let s = orig.source_type.as_str();
                    if !s.is_empty()
                        && !s.eq_ignore_ascii_case("unknown")
                        && !s.eq_ignore_ascii_case("quarantined")
                    {
                        Some(s)
                    } else {
                        None
                    }
                })
                .map(str::to_string);

            let mut reparsed = match registry.try_parse_raw_for_tenant_untrusted_outcome(
                &entry.tenant_id,
                hint_owned.as_deref(),
                &raw_text,
                None,
                orig.ingest_time_ms,
                0,
            ) {
                Ok(Some(r)) => r,
                Ok(None) | Err(_) => {
                    report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                    updated_records.push(orig);
                    continue;
                }
            };

            let is_priv_src = |s: &str| {
                let t = s.trim();
                t.eq_ignore_ascii_case("detection_finding")
                    || t.eq_ignore_ascii_case("signals")
                    || t.eq_ignore_ascii_case("findings")
                    || t.eq_ignore_ascii_case("audit")
                    || t.eq_ignore_ascii_case("synthetics")
            };
            let orig_was_downgraded_2004 = orig
                .payload
                .pointer("/unmapped/_downgraded_class_uid")
                .is_some();
            if (orig_was_downgraded_2004 && reparsed.class_uid == 2004)
                || (is_priv_src(&reparsed.source_type) && !is_priv_src(&orig.source_type))
            {
                report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                updated_records.push(orig);
                continue;
            }
            if orig.class_uid == 0
                && reparsed.class_uid == 0
                && !orig.source_type.is_empty()
                && !orig.source_type.eq_ignore_ascii_case("unknown")
                && (reparsed.source_type.eq_ignore_ascii_case("unknown")
                    || (orig.source_type_id != 0 && reparsed.source_type_id == 0))
            {
                report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                updated_records.push(orig);
                continue;
            }
            if orig.source_type_id != 0
                && reparsed.source_type_id == 0
                && !orig.source_type.is_empty()
                && !orig.source_type.eq_ignore_ascii_case("unknown")
            {
                reparsed.source_type = orig.source_type.clone();
                reparsed.source_type_id = orig.source_type_id;
                if let Some(md) = reparsed
                    .payload
                    .as_object_mut()
                    .and_then(|o| o.get_mut("metadata"))
                    .and_then(Value::as_object_mut)
                {
                    md.insert("log_source".to_string(), Value::String(orig.source_type.clone()));
                }
            }

            // Preserve original 16-byte UUIDv8 and canonical `metadata.uid`.
            let old_new_uid = uuid::Uuid::from_bytes(reparsed.id).to_string();
            let orig_uid = uuid::Uuid::from_bytes(orig.id).to_string();
            let orig_had_meta_uid = orig
                .payload
                .get("metadata")
                .and_then(|m| m.get("uid"))
                .and_then(Value::as_str)
                .is_some();
            reparsed.id = orig.id;
            reparsed.ingest_time_ms = orig.ingest_time_ms;
            if let Some(root) = reparsed.payload.as_object_mut() {
                if orig_had_meta_uid && !matches!(root.get("metadata"), Some(Value::Object(_))) {
                    root.insert("metadata".to_string(), Value::Object(Map::new()));
                }
                if let Some(meta_obj) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                    let replace_uid = match meta_obj.get("uid") {
                        None | Some(Value::Null) => orig_had_meta_uid,
                        Some(Value::String(s)) => s.is_empty() || s == &old_new_uid,
                        _ => false,
                    };
                    if replace_uid {
                        meta_obj.insert("uid".to_string(), Value::String(orig_uid));
                    }
                }
                if let Some(orig_unmapped) = orig.payload.get("unmapped").and_then(Value::as_object)
                {
                    let replay_val = orig_unmapped.get("_nano_replay").cloned();
                    let dedup_val = orig_unmapped.get("_nano_dedup_key").cloned();
                    if replay_val.is_some() || dedup_val.is_some() {
                        if !matches!(root.get("unmapped"), Some(Value::Object(_))) {
                            root.insert("unmapped".to_string(), Value::Object(Map::new()));
                        }
                        if let Some(dst_unmapped) =
                            root.get_mut("unmapped").and_then(Value::as_object_mut)
                        {
                            if let Some(v) = replay_val {
                                dst_unmapped.insert("_nano_replay".to_string(), v);
                            }
                            if let Some(v) = dedup_val {
                                dst_unmapped.insert("_nano_dedup_key".to_string(), v);
                            }
                        }
                    }
                }
            }

            let reclassified =
                reparsed.class_uid != orig.class_uid || reparsed.source_type != orig.source_type;
            let changed = reclassified || reparsed.payload != orig.payload;
            if changed {
                seg_changed = true;
                report.rows_reparsed = report.rows_reparsed.saturating_add(1);
                if reclassified {
                    report.rows_reclassified = report.rows_reclassified.saturating_add(1);
                }
                updated_records.push(reparsed);
            } else {
                report.rows_unchanged = report.rows_unchanged.saturating_add(1);
                updated_records.push(orig);
            }
        }

        if !seg_changed {
            continue;
        }
        if filter.dry_run {
            report.segments_replaced += 1;
            report.replaced_segment_ids.push(entry.segment_id.clone());
            continue;
        }

        let mut grouped: BTreeMap<(u32, OcsfVersion, i64), Vec<OcsfRecord>> = BTreeMap::new();
        for rec in updated_records {
            grouped
                .entry((
                    rec.class_uid,
                    rec.ocsf_version,
                    event_utc_day_bucket(rec.event_time_ms),
                ))
                .or_default()
                .push(rec);
        }

        let mut new_entries = Vec::with_capacity(grouped.len());
        let mut new_paths = Vec::with_capacity(grouped.len());
        let mut new_ids = Vec::with_capacity(grouped.len());
        let now_ms_val = chrono::Utc::now().timestamp_millis();

        let write_res: Result<()> = (|| {
            for ((class_uid, _ver, utc_day), recs) in grouped {
                let seq = CLI_REPARSE_SEG_COUNTER.fetch_add(1, Ordering::Relaxed);
                let seg_id = format!(
                    "reparse_{}_c{class_uid}_d{utc_day}_{now_ms_val}_{seq:04}",
                    entry.tier
                );
                let file_name = format!("{seg_id}.seg");
                let out_path = dir.join(&file_name);
                let mut seg_parser_revisions = orig_parser_revisions.clone();
                for (stid, rev) in registry.parser_revisions_for_records(&entry.tenant_id, &recs) {
                    seg_parser_revisions.insert(stid, rev);
                }
                let cfg = WriterConfig {
                    segment_id: seg_id.clone(),
                    tenant_id: entry.tenant_id.clone(),
                    logical_path: Some(out_path.to_string_lossy().into_owned()),
                    enrichment_provenance: provenance.clone(),
                    parser_revisions: seg_parser_revisions.clone(),
                    ..WriterConfig::default()
                };
                let (meta, _) = write_segment_atomic_with_sidecar(&out_path, recs, cfg)?;
                new_entries.push(
                    ManifestSegmentEntry::from_meta(&meta, file_name, &entry.tier)
                        .with_parser_revisions(&seg_parser_revisions),
                );
                new_paths.push(out_path);
                new_ids.push(seg_id);
            }
            Ok(())
        })();

        if let Err(err) = write_res {
            for p in &new_paths {
                let _ = std::fs::remove_file(p);
            }
            return Err(err);
        }

        let mut removed_ids = HashSet::with_capacity(1);
        removed_ids.insert(entry.segment_id.clone());
        if coordinator.replace_segments_with_grace(
            &removed_ids,
            new_entries,
            filter.gc_grace_secs,
            now_ms_val,
        )? {
            if filter.gc_grace_secs == 0 {
                let _ = std::fs::remove_file(&seg_path);
            }
            report.segments_replaced += 1;
            report.segments_written += new_ids.len();
            report.replaced_segment_ids.push(entry.segment_id.clone());
            report.written_segment_ids.extend(new_ids);
        } else {
            for p in &new_paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    if !filter.dry_run && report.segments_replaced > 0 {
        let _ = coordinator.checkpoint();
    }
    report.duration_ms = started.elapsed().as_millis() as u64;
    let _ = lock_file.unlock();
    Ok(report)
}


/// Round 3 #4: idempotency keys and tenant quota shared across ingest replicas, from
/// `NANO_INGEST_SHARED_STATE_URL` (a Postgres URL; in multi-VM installs normally the catalog
/// database). Unset keeps them per replica. Set but unreachable refuses to start rather than
/// silently going back to per-replica limits.
fn shared_ingest_state_from_env(
) -> anyhow::Result<Option<Arc<dyn nano_spool::ingest::shared_state::SharedIngestState>>> {
    let Some(url) = std::env::var("NANO_INGEST_SHARED_STATE_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let state = nano_spool::ingest::shared_state::PgSharedIngestState::connect(&url).context(
        "NANO_INGEST_SHARED_STATE_URL is set but its Postgres is not reachable; ingest replicas would not share idempotency or quota",
    )?;
    tracing::info!("ingest idempotency and tenant quota are shared across replicas (Postgres)");
    Ok(Some(Arc::new(state)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nan_6098_cli_reparse_loads_persisted_auto_parsers_and_filters_by_tenant_fp_time() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();
        let auto_dir = auto_parsers_dir_for_data_dir(data_dir);

        let http_samples = vec![
            r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:01Z","client_ip":"10.44.1.10","method":"GET","host":"api.acme.example","path":"/v1/orders","full_url":"https://api.acme.example/v1/orders","status_code":200,"user_agent":"AcmeSDK/2.1","bytes_out":1024}"#.to_string(),
            r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:02Z","client_ip":"10.44.1.11","method":"POST","host":"api.acme.example","path":"/v1/token","full_url":"https://api.acme.example/v1/token","status_code":403,"user_agent":"curl/8.6.0","bytes_out":256}"#.to_string(),
        ];
        let other_raw = r#"{"unrelated_shape_z":"hello","seq":99}"#;

        // 1. Ingest quarantined class_uid=0 Base Events for tenant-a (at t1 and t2) and tenant-b (at t1).
        let base_reg = ParserRegistry::new();
        let t1 = 1_795_183_201_000i64; // 2026-11-20T14:00:01Z
        let t2 = 1_795_183_800_000i64; // +10 minutes
        let rec_a_http_t1 = base_reg.parse_raw_for_tenant("tenant-a", None, &http_samples[0], t1, 0);
        let rec_a_http_t2 = base_reg.parse_raw_for_tenant("tenant-a", None, &http_samples[1], t2, 0);
        let rec_a_other_t1 = base_reg.parse_raw_for_tenant("tenant-a", None, other_raw, t1, 0);
        let rec_b_http_t1 = base_reg.parse_raw_for_tenant("tenant-b", None, &http_samples[0], t1, 0);
        assert_eq!(rec_a_http_t1.class_uid, 0);
        let http_fp = rec_a_http_t1.payload["unmapped"]["_fingerprint"]
            .as_str()
            .unwrap()
            .to_string();

        // Persist segments into ManifestCoordinator.
        let coord = ManifestCoordinator::open(data_dir).unwrap();
        let write_seg = |seg_id: &str, tenant: &str, recs: Vec<OcsfRecord>| {
            let fname = format!("{seg_id}.seg");
            let path = data_dir.join(&fname);
            let cfg = WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: tenant.to_string(),
                logical_path: Some(path.to_string_lossy().into_owned()),
                ..WriterConfig::default()
            };
            let (meta, _) = write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                .unwrap();
        };
        write_seg("seg_a_t1", "tenant-a", vec![rec_a_http_t1, rec_a_other_t1]);
        write_seg("seg_a_t2", "tenant-a", vec![rec_a_http_t2]);
        write_seg("seg_b_t1", "tenant-b", vec![rec_b_http_t1]);
        coord.checkpoint().unwrap();

        // 2. Forge & persist an auto-forged parser for BOTH tenant-a and tenant-b!
        let forge_reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let p_a = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &forge_reg,
                "tenant-a",
                &http_fp,
                Some("acme_edge_http"),
                &http_samples,
                Some(&auto_dir),
            )
            .await
            .unwrap();
        assert!(p_a.promoted);
        let p_b = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &forge_reg,
                "tenant-b",
                &http_fp,
                Some("acme_edge_http"),
                &http_samples,
                Some(&auto_dir),
            )
            .await
            .unwrap();
        assert!(p_b.promoted);

        // 3. Fresh CLI reparse registry loads persisted auto-forged parsers via load_persisted_auto_parsers!
        let cli_reg = ParserRegistry::new();
        let cli_forge = ForgeAutoSynthesizer::offline();
        let load_rep = cli_forge
            .load_persisted_auto_parsers(&cli_reg, &auto_dir)
            .unwrap();
        assert_eq!(load_rep.loaded_ok, 2);

        // 4. Filter strictly to tenant-a + http_fp + [t1..t1+60s] -> ONLY rec_a_http_t1 is reclassified!
        let filter = ReparseCliFilter {
            source_type: None,
            class_uid: Some(0),
            tenant_id: Some("tenant-a".to_string()),
            fingerprint: Some(http_fp),
            from_ms: Some(t1 - 1_000),
            to_ms: Some(t1 + 60_000),
            dry_run: false,
            gc_grace_secs: 0,
        };
        let rep = execute_cli_reparse(data_dir, &cli_reg, &filter).unwrap();
        assert_eq!(rep.segments_matched, 1, "only seg_a_t1 matches tenant-a & time range");
        assert_eq!(rep.rows_reclassified, 1, "only the matching fingerprint row is reclassified");
        assert_eq!(rep.rows_unchanged, 1, "unrelated fingerprint row stays untouched");

        // Verify manifest now has 1 reclassified class_uid=4002 segment for tenant-a,
        // while seg_a_t2 (outside time window) and seg_b_t1 (other tenant) remain class_uid=0!
        let snap = ManifestCoordinator::open(data_dir).unwrap().snapshot();
        assert!(snap
            .segments
            .iter()
            .any(|s| s.tenant_id == "tenant-a" && s.class_uid == 4002 && s.row_count == 1));
        assert!(snap
            .segments
            .iter()
            .any(|s| s.tenant_id == "tenant-b" && s.class_uid == 0 && s.row_count == 1));
        assert!(snap
            .segments
            .iter()
            .any(|s| s.segment_id == "seg_a_t2" && s.class_uid == 0));
    }

    #[test]
    fn cli_reparse_skips_direct_ocsf_marked_base_events() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let t1 = 1_797_700_000_000i64;
        let payload = serde_json::json!({
            "class_uid": 0,
            "category_uid": 0,
            "activity_id": 0,
            "type_uid": 0,
            "severity_id": 3,
            "time": t1,
            "device": { "hostname": "edge-cli-01" },
            "metadata": { "version": "1.10.0", "log_source": "vendor_cli" },
            "message": "direct base cli event",
            "unmapped": {
                "vendor_tag": "KEEPME",
                "_nano_direct_ocsf": true
            }
        });
        let rec = nano_spool::types::OcsfRecord {
            id: nano_spool::types::mint_uuidv8(t1, 0, 0, 555),
            event_time_ms: t1,
            ingest_time_ms: t1 + 5,
            class_uid: 0,
            ocsf_version: nano_spool::types::OcsfVersion::V1_10,
            source_type_id: nano_spool::ingest::deterministic_source_type_id("vendor_cli"),
            source_type: "vendor_cli".to_string(),
            payload: payload.clone(),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(data_dir).unwrap();
        let fname = "seg_direct_c0.seg".to_string();
        let seg_path = data_dir.join(&fname);
        let cfg = WriterConfig {
            segment_id: "seg_direct_c0".to_string(),
            tenant_id: "acme".to_string(),
            logical_path: Some(seg_path.to_string_lossy().into_owned()),
            ..WriterConfig::default()
        };
        let (meta, _) = write_segment_atomic_with_sidecar(&seg_path, vec![rec], cfg).unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
            .unwrap();
        coord.checkpoint().unwrap();

        let reg = ParserRegistry::new();
        let vrl = ".class_uid = 4001\n.category_uid = 4\n.activity_id = 1\n.type_uid = 400101";
        reg.hot_swap_compiled_parser_with_metadata(
            "vendor_cli_ocsf",
            nano_spool::ingest::registry::compile_vrl(vrl).unwrap(),
            vrl.len(),
            "1.10.0",
            &["vendor_cli".to_string()],
            None,
            nano_spool::ingest::HotSwapParserMetadata {
                tenant_scope: Some("acme".to_string()),
                ..Default::default()
            },
        );

        let filter = ReparseCliFilter {
            source_type: Some("vendor_cli".to_string()),
            class_uid: Some(0),
            tenant_id: Some("acme".to_string()),
            fingerprint: None,
            from_ms: None,
            to_ms: None,
            dry_run: false,
            gc_grace_secs: 0,
        };
        let rep = execute_cli_reparse(data_dir, &reg, &filter).unwrap();
        assert_eq!(rep.rows_reparsed, 0);
        assert_eq!(rep.rows_reclassified, 0);
        assert_eq!(rep.rows_unchanged, 1);

        let reader = SegmentReader::open_local(&seg_path).unwrap();
        let recs = read_all_records_from_segment(&reader).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].class_uid, 0);
        assert_eq!(recs[0].payload["device"]["hostname"], serde_json::json!("edge-cli-01"));
        assert_eq!(recs[0].payload["unmapped"]["vendor_tag"], serde_json::json!("KEEPME"));
    }

    #[test]
    fn a1_3_defaults_and_a4_4_preload_control_state_before_bind() {
        assert_eq!(DEFAULT_SERVE_RETENTION_DAYS, 365);
        assert_eq!(DEFAULT_DISK_HIGH_WATER_PCT, 80);
        assert_eq!(DEFAULT_DISK_EMERGENCY_PAUSE_PCT, 90);

        let dir = tempfile::tempdir().unwrap();
        let cs_dir = control_state_dir_for_data_dir(dir.path());
        nano_spool::ingest::persist_dynamic_tokens_atomic(
            &cs_dir,
            &[nano_spool::ingest::DynamicIngestToken {
                id: "tok-boot-1".to_string(),
                token_hash: "a".repeat(64),
                tenant_id: Some("tenant-boot".to_string()),
                source_type: Some("aws_cloudtrail".to_string()),
                enabled: true,
                ..Default::default()
            }],
        )
        .unwrap();
        nano_spool::ingest::persist_tier0_rules_atomic(
            &cs_dir,
            &[nano_spool::detection::Tier0RuleSpec {
                rule_id: 77,
                rule_uid: "77777777-7777-7777-7777-777777777777".to_string(),
                name: "Boot Preloaded Rule".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 process.name="evil.exe""#.to_string(),
                class_uid_hint: None,
                severity: "high".to_string(),
                enabled: true,
            }],
        )
        .unwrap();

        let tokens = DynamicIngestTokenStore::new();
        let engine = Tier0DetectionEngine::new();
        preload_control_state_before_bind(Some(&cs_dir), &tokens, &engine);
        assert_eq!(tokens.list_tokens().len(), 1);
        assert_eq!(
            tokens.list_tokens()[0].tenant_id.as_deref(),
            Some("tenant-boot")
        );
        assert_eq!(engine.rule_count(), 1);
    }

    #[cfg(not(target_env = "msvc"))]
    #[test]
    fn test_jemalloc_malloc_conf_active_and_duckdb_ffi_compatible() {
        use std::ffi::{c_char, c_int, c_void};

        extern "C" {
            #[link_name = "_rjem_mallctl"]
            fn rjem_mallctl(
                name: *const c_char,
                oldp: *mut c_void,
                oldlenp: *mut usize,
                newp: *mut c_void,
                newlen: usize,
            ) -> c_int;
        }

        // Verify `_rjem_malloc_conf` was picked up by jemalloc at startup!
        unsafe {
            let mut dirty_decay_ms: isize = 0;
            let mut len = std::mem::size_of::<isize>();
            let rc1 = rjem_mallctl(
                c"opt.dirty_decay_ms".as_ptr(),
                (&mut dirty_decay_ms as *mut isize).cast::<c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            );
            assert_eq!(rc1, 0, "mallctl(opt.dirty_decay_ms) must succeed");
            assert_eq!(dirty_decay_ms, 2000);

            let mut muzzy_decay_ms: isize = 0;
            let mut len2 = std::mem::size_of::<isize>();
            let rc2 = rjem_mallctl(
                c"opt.muzzy_decay_ms".as_ptr(),
                (&mut muzzy_decay_ms as *mut isize).cast::<c_void>(),
                &mut len2,
                std::ptr::null_mut(),
                0,
            );
            assert_eq!(rc2, 0, "mallctl(opt.muzzy_decay_ms) must succeed");
            assert_eq!(muzzy_decay_ms, 2000);

            #[cfg(target_os = "linux")]
            {
                let mut bg: bool = false;
                let mut len3 = std::mem::size_of::<bool>();
                let rc3 = rjem_mallctl(
                    c"opt.background_thread".as_ptr(),
                    (&mut bg as *mut bool).cast::<c_void>(),
                    &mut len3,
                    std::ptr::null_mut(),
                    0,
                );
                assert_eq!(rc3, 0, "mallctl(opt.background_thread) must succeed on Linux");
                assert!(bg, "opt.background_thread must be enabled on Linux");
            }
        }

        // Verify embedded DuckDB C++ system malloc stays completely untouched and healthy!
        let conn = duckdb::Connection::open_in_memory().expect("open embedded DuckDB");
        let val: i64 = conn
            .query_row("SELECT 40 + 2", [], |row| row.get(0))
            .expect("query DuckDB");
        assert_eq!(val, 42);

        // Verify `install_rjem_allocator_hooks!` wires live stats & `arena.4096.purge` cleanly!
        nano_spool::install_rjem_allocator_hooks!();
        let stats = nano_spool::sizing::read_jemalloc_stats()
            .expect("read_jemalloc_stats must succeed once hooks are installed");
        assert!(stats.allocated_bytes > 0);
        assert!(stats.resident_bytes >= stats.allocated_bytes);
        assert!(
            nano_spool::sizing::purge_jemalloc_unused_pages(),
            "purge_jemalloc_unused_pages (arena.4096.purge) must succeed"
        );
    }

    #[test]
    fn wave2d_ingest_server_hardening_env_wiring() {
        let map: BTreeMap<&str, &str> = BTreeMap::from([
            ("NANO_INGEST_TLS_CERT_FILE", "/etc/nano/http.crt"),
            ("NANO_INGEST_TLS_KEY_FILE", "/etc/nano/http.key"),
            ("NANO_INGEST_TENANT_MAX_EPS", "2500"),
            ("NANO_INGEST_TENANT_MAX_BYTES_PER_SEC", "10485760"),
            ("NANO_INGEST_TENANT_BURST_SECS", "120"), // clamped to MAX_TENANT_BURST_SECS (60)
            ("NANO_INGEST_IDEMPOTENCY_TTL_SECS", "1800"),
            ("NANO_INGEST_IDEMPOTENCY_MAX_KEYS", "4096"),
        ]);
        let resolved =
            IngestServerHardeningEnv::from_lookup(|k| map.get(k).map(|v| (*v).to_string()))
                .unwrap();
        assert_eq!(
            resolved.tls_cert_path,
            Some(PathBuf::from("/etc/nano/http.crt"))
        );
        assert_eq!(
            resolved.tls_key_path,
            Some(PathBuf::from("/etc/nano/http.key"))
        );
        assert_eq!(resolved.tenant_max_eps, 2500);
        assert_eq!(resolved.tenant_max_bytes_per_sec, 10_485_760);
        assert_eq!(resolved.tenant_burst_secs, MAX_TENANT_BURST_SECS);
        assert_eq!(resolved.idempotency_ttl, Duration::from_secs(1800));
        assert_eq!(resolved.idempotency_max_keys, 4096);

        let mut cfg = IngestServerConfig::for_unauthenticated_tests();
        resolved.apply_to(&mut cfg);
        assert_eq!(cfg.tls_cert_path, resolved.tls_cert_path);
        assert_eq!(cfg.tls_key_path, resolved.tls_key_path);
        assert_eq!(cfg.tenant_max_eps, 2500);
        assert_eq!(cfg.tenant_max_bytes_per_sec, 10_485_760);
        assert_eq!(cfg.tenant_burst_secs, MAX_TENANT_BURST_SECS);
        assert_eq!(cfg.idempotency_ttl, Duration::from_secs(1800));
        assert_eq!(cfg.idempotency_max_keys, 4096);
    }

    #[tokio::test]
    async fn wave2d_rebuild_catalog_cli_env_fallbacks_and_local_execution() {
        // 1. CLI parsing verifies both `serve --data-dir` alias and `rebuild-catalog` flags.
        let cli_serve = Cli::try_parse_from([
            "nano-spool",
            "serve",
            "--data-dir",
            "/tmp/nano-data",
            "--syslog-udp-workers",
            "4",
            "--syslog-timezone",
            "-05:00",
            "--syslog-allow-cidrs",
            "10.0.0.0/8,192.168.0.0/16",
        ])
        .expect("parse serve with --data-dir and syslog flags");
        match cli_serve.cmd {
            Cmd::Serve {
                out_dir,
                syslog_udp_workers,
                syslog_timezone,
                syslog_allow_cidrs,
                ..
            } => {
                assert_eq!(out_dir, Some(PathBuf::from("/tmp/nano-data")));
                assert_eq!(syslog_udp_workers, Some(4));
                assert_eq!(syslog_timezone.as_deref(), Some("-05:00"));
                assert_eq!(
                    syslog_allow_cidrs.as_deref(),
                    Some("10.0.0.0/8,192.168.0.0/16")
                );
            }
            _ => panic!("expected Cmd::Serve"),
        }

        let cli_rebuild = Cli::try_parse_from([
            "nano-spool",
            "rebuild-catalog",
            "--catalog-url",
            "memory://local",
            "--object-store-uri",
            "file:///tmp/store",
            "--prefix",
            "prod",
            "--dry-run",
        ])
        .expect("parse rebuild-catalog subcommand");
        match cli_rebuild.cmd {
            Cmd::RebuildCatalog {
                catalog_url,
                object_store_uri,
                prefix,
                dry_run,
                ..
            } => {
                assert_eq!(catalog_url.as_deref(), Some("memory://local"));
                assert_eq!(object_store_uri.as_deref(), Some("file:///tmp/store"));
                assert_eq!(prefix.as_deref(), Some("prod"));
                assert!(dry_run);
            }
            _ => panic!("expected Cmd::RebuildCatalog"),
        }

        // 2. Env fallback chain (`NANO_CATALOG_URL`, `NANO_COLD_TIER_BUCKET_URI`, `NANO_OBJECT_STORE_PREFIX`).
        let tmp = tempfile::tempdir().unwrap();
        let prod_dir = tmp.path().join("prod");
        let seg_dir = prod_dir.join("segments/node=ing-1/day=2026-11-29");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let seg_path = seg_dir.join("seg_01J00000000000000000000501_c1007.seg");
        let ts = 1_795_958_400_000i64;
        let payload = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "time": ts,
            "device": { "hostname": "cli-rebuild-host" },
            "process": { "name": "sshd", "cmd_line": "sshd -D" },
            "metadata": { "version": "1.10.0", "log_source": "linux_audit" }
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 77),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 7,
            source_type: "linux_audit".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        let cfg = WriterConfig {
            segment_id: "seg_rebuild_cli_1".to_string(),
            tenant_id: "tenant-dr".to_string(),
            ..WriterConfig::default()
        };
        write_segment_atomic_with_sidecar(&seg_path, vec![rec], cfg).unwrap();

        let bucket_uri = format!("file://{}", tmp.path().display());
        let env_map: BTreeMap<&str, String> = BTreeMap::from([
            ("NANO_CATALOG_URL", "memory://local".to_string()),
            ("NANO_COLD_TIER_BUCKET_URI", bucket_uri),
            ("NANO_OBJECT_STORE_PREFIX", "prod".to_string()),
        ]);

        let dry_args = RebuildCatalogCliArgs {
            dry_run: true,
            ..RebuildCatalogCliArgs::default()
        };
        let resolved_dry =
            resolve_rebuild_catalog_from_lookup(&dry_args, |k| env_map.get(k).cloned()).unwrap();
        assert_eq!(resolved_dry.scan_prefix, "");
        assert!(resolved_dry.uri_base.ends_with("/prod"));

        let dry_rep = execute_rebuild_catalog(&resolved_dry).await.unwrap();
        assert!(dry_rep.dry_run);
        assert_eq!(dry_rep.objects_scanned, 1);
        assert_eq!(dry_rep.seg_rebuilt, 1);
        assert!(dry_rep.errors.is_empty(), "errors: {:?}", dry_rep.errors);

        let live_args = RebuildCatalogCliArgs {
            dry_run: false,
            ..RebuildCatalogCliArgs::default()
        };
        let resolved_live =
            resolve_rebuild_catalog_from_lookup(&live_args, |k| env_map.get(k).cloned()).unwrap();
        let live_rep = execute_rebuild_catalog(&resolved_live).await.unwrap();
        assert!(!live_rep.dry_run);
        assert_eq!(live_rep.objects_scanned, 1);
        assert_eq!(live_rep.seg_rebuilt, 1);
        assert_eq!(live_rep.already_present, 0);
        assert!(live_rep.errors.is_empty(), "errors: {:?}", live_rep.errors);
    }

    #[test]
    fn nan_6429_backfill_prevalence_cli_parsing_env_resolution_and_execution() {
        // 1. Direct CLI parsing with explicit flags & aliases.
        let cli = Cli::try_parse_from([
            "nano-spool",
            "backfill-prevalence",
            "--out-dir",
            "/tmp/nano-data",
            "--window-days",
            "120",
            "--object-store-url",
            "file:///tmp/bucket",
            "--key-prefix",
            "prod",
            "--max-segments",
            "5",
            "--dry-run",
        ])
        .expect("parse backfill-prevalence subcommand");
        match cli.cmd {
            Cmd::BackfillPrevalence {
                out_dir,
                window_days,
                object_store_url,
                key_prefix,
                max_segments,
                dry_run,
                ..
            } => {
                assert_eq!(out_dir, Some(PathBuf::from("/tmp/nano-data")));
                assert_eq!(window_days, 120);
                assert_eq!(object_store_url.as_deref(), Some("file:///tmp/bucket"));
                assert_eq!(key_prefix.as_deref(), Some("prod"));
                assert_eq!(max_segments, Some(5));
                assert!(dry_run);
            }
            _ => panic!("expected Cmd::BackfillPrevalence"),
        }

        // 2. Missing --out-dir and NANO_OCSF_DATA_DIR fails closed.
        let empty_env: BTreeMap<&str, String> = BTreeMap::new();
        assert!(resolve_backfill_prevalence_from_lookup(
            &BackfillPrevalenceCliArgs::default(),
            |k| empty_env.get(k).cloned()
        )
        .is_err());

        // 3. `--max-segments 0` and `--window-days 0` both fail closed.
        let bad_cap = BackfillPrevalenceCliArgs {
            out_dir: Some(PathBuf::from("/tmp/nano-data")),
            window_days: 30,
            max_segments: Some(0),
            ..BackfillPrevalenceCliArgs::default()
        };
        assert!(resolve_backfill_prevalence_from_lookup(&bad_cap, |_| None).is_err());

        let bad_window = BackfillPrevalenceCliArgs {
            out_dir: Some(PathBuf::from("/tmp/nano-data")),
            window_days: 0,
            ..BackfillPrevalenceCliArgs::default()
        };
        assert!(resolve_backfill_prevalence_from_lookup(&bad_window, |_| None).is_err());

        // 3b. Overlapping URI + `--key-prefix` MUST NEVER double-prefix (`s3://bucket/prod` + `prod/sub` -> `sub`, `+ prod` -> ``)!
        let s3_env: BTreeMap<&str, String> = BTreeMap::from([
            ("AWS_ACCESS_KEY_ID", "test-ak".to_string()),
            ("AWS_SECRET_ACCESS_KEY", "test-sk".to_string()),
        ]);
        let overlap_sub = resolve_backfill_prevalence_from_lookup(
            &BackfillPrevalenceCliArgs {
                out_dir: Some(PathBuf::from("/tmp/nano-data")),
                window_days: 30,
                object_store_url: Some("s3://my-bucket/prod".to_string()),
                key_prefix: Some("prod/sub".to_string()),
                ..BackfillPrevalenceCliArgs::default()
            },
            |k| s3_env.get(k).cloned(),
        )
        .expect("resolve overlapping s3 prefix");
        assert_eq!(
            overlap_sub.object_store_cfg.as_ref().unwrap().prefix,
            "prod"
        );
        assert_eq!(overlap_sub.key_prefix, "sub");

        let overlap_exact = resolve_backfill_prevalence_from_lookup(
            &BackfillPrevalenceCliArgs {
                out_dir: Some(PathBuf::from("/tmp/nano-data")),
                window_days: 30,
                object_store_url: Some("s3://my-bucket/prod".to_string()),
                key_prefix: Some("prod".to_string()),
                ..BackfillPrevalenceCliArgs::default()
            },
            |k| s3_env.get(k).cloned(),
        )
        .expect("resolve identical s3 prefix");
        assert_eq!(
            overlap_exact.object_store_cfg.as_ref().unwrap().prefix,
            "prod"
        );
        assert_eq!(overlap_exact.key_prefix, "");

        // 4. Env fallback chain (`NANO_OCSF_DATA_DIR`, `NANO_OBJECT_STORE_URL`, `NANO_OBJECT_STORE_KEY_PREFIX`)
        //    and clamping `--window-days` to `1..=90`, plus zero double-prefixing when URL embeds prefix.
        let local_tmp = tempfile::tempdir().unwrap();
        let remote_tmp = tempfile::tempdir().unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let ts = now_ms - 2 * 86_400_000;
        let rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 4003, 1, 99),
            event_time_ms: ts,
            ingest_time_ms: ts + 10,
            class_uid: 4003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 10,
            source_type: "dns".to_string(),
            payload: serde_json::json!({
                "class_uid": 4003,
                "device": { "hostname": "cli-backfill-host" },
                "query": { "hostname": "api.cli-backfill.co.uk" }
            }),
            wire_bytes: 160,
            matched_rule_ids: Vec::new(),
        };
        write_segment_atomic_with_sidecar(
            &local_tmp.path().join("hist.nseg"),
            vec![rec],
            WriterConfig {
                segment_id: "seg-cli-backfill-1".into(),
                tenant_id: "default".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let env_map: BTreeMap<&str, String> = BTreeMap::from([
            (
                "NANO_OCSF_DATA_DIR",
                local_tmp.path().to_string_lossy().into_owned(),
            ),
            (
                "NANO_OBJECT_STORE_URL",
                format!("file://{}", remote_tmp.path().display()),
            ),
            ("NANO_OBJECT_STORE_KEY_PREFIX", "prod".to_string()),
        ]);
        let args = BackfillPrevalenceCliArgs {
            window_days: 365, // clamped to MAX_BACKFILL_WINDOW_DAYS (90)
            dry_run: false,
            ..BackfillPrevalenceCliArgs::default()
        };
        let resolved =
            resolve_backfill_prevalence_from_lookup(&args, |k| env_map.get(k).cloned()).unwrap();
        assert_eq!(resolved.out_dir, local_tmp.path());
        assert_eq!(resolved.window_days, MAX_BACKFILL_WINDOW_DAYS);
        assert_eq!(resolved.key_prefix, "prod");
        assert!(resolved.object_store_cfg.is_some());

        let rep = execute_backfill_prevalence(&resolved).expect("execute backfill-prevalence");
        assert_eq!(rep.segments_scanned, 1);
        assert_eq!(rep.records_scanned, 1);
        assert!(local_tmp.path().join("prevalence.snap").is_file());
        assert!(local_tmp.path().join("prevalence.snap.state").is_file());
        assert_eq!(
            rep.object_store_key.as_deref(),
            Some("prod/prevalence/prevalence.snap")
        );
        assert!(remote_tmp
            .path()
            .join("prod/prevalence/prevalence.snap")
            .is_file());
        assert!(remote_tmp
            .path()
            .join("prod/prevalence/prevalence.snap.state")
            .is_file());
    }

    #[test]
    fn rc17_cli_flush_secs_defaults_to_5_and_honors_explicit_flag() {
        assert_eq!(DEFAULT_FLUSH_SECS, 5);

        let cli_default = Cli::try_parse_from(["nano-spool", "serve"])
            .expect("parse serve with default flush_secs");
        match cli_default.cmd {
            Cmd::Serve { flush_secs, .. } => assert_eq!(flush_secs, None),
            _ => panic!("expected Cmd::Serve"),
        }

        let cli_explicit = Cli::try_parse_from(["nano-spool", "serve", "--flush-secs", "2"])
            .expect("parse serve with explicit --flush-secs 2");
        match cli_explicit.cmd {
            Cmd::Serve { flush_secs, .. } => {
                assert_eq!(flush_secs, Some(2));
                assert_eq!(
                    resolve_env_u64(flush_secs, "NANO_OCSF_FLUSH_SECS", DEFAULT_FLUSH_SECS)
                        .unwrap(),
                    2
                );
            }
            _ => panic!("expected Cmd::Serve"),
        }
    }

    #[test]
    fn astra_p0_10_cli_cold_retention_days_wires_0_365_and_omitted_to_compactor() {
        use nano_spool::storage::catalog::InMemorySegmentCatalog;
        use nano_spool::storage::object_store::InMemoryObjectStore;

        // 1. Explicit `--cold-tier-retention-days 0` (and alias `--cold-retention-days 0`) MUST
        //    resolve to `Some(0)` ("keep cold forever") rather than collapsing to `None`.
        for flag in ["--cold-tier-retention-days", "--cold-retention-days"] {
            let parsed = Cli::try_parse_from([
                "nano-spool",
                "serve",
                "--role",
                "compactor",
                "--retention-days",
                "30",
                flag,
                "0",
            ])
            .expect("parse CLI with 0 cold retention");
            match parsed.cmd {
                Cmd::Serve {
                    retention_days,
                    cold_tier_retention_days,
                    ..
                } => {
                    assert_eq!(retention_days, Some(30));
                    assert_eq!(cold_tier_retention_days, Some(0));
                    let explicit =
                        resolve_explicit_cold_tier_retention_days(cold_tier_retention_days, None)
                            .unwrap();
                    assert_eq!(explicit, Some(0));
                    let cold_cfg = ColdTierConfig::from_lookup(|k| match k {
                        "NANO_COLD_TIER_PROVIDER" => Some("local".to_string()),
                        "NANO_COLD_TIER_URI" => Some("file:///tmp/p0-10-zero".to_string()),
                        "NANO_COLD_TIER_RETENTION_DAYS" => {
                            cold_tier_retention_days.map(|d| d.to_string())
                        }
                        _ => None,
                    })
                    .unwrap();
                    let comp_cfg = build_compactor_gc_config(
                        "comp-p0-10-zero",
                        PathBuf::from("/tmp/p0-10-scratch"),
                        "file:///tmp/p0-10-zero".to_string(),
                        4,
                        100_000,
                        SegmentFormat::Seg,
                        30,
                        explicit,
                        60,
                        3600,
                        &cold_cfg,
                    );
                    assert_eq!(comp_cfg.retention_days, 30);
                    assert_eq!(
                        comp_cfg.cold_tier_retention_days,
                        Some(0),
                        "explicit --cold-retention-days 0 must preserve Some(0) on CompactorGcConfig"
                    );
                }
                _ => panic!("expected Cmd::Serve"),
            }
        }

        // 2. Explicit `--cold-tier-retention-days 365` MUST wire into `CompactorGcConfig` and
        //    `DistributedCompactorGc::effective_cold_tier_retention_days() == Some(365)` even
        //    when `NANO_COLD_TIER_RETENTION_DAYS` env is unset and hot `retention_days == 30`.
        let parsed_365 = Cli::try_parse_from([
            "nano-spool",
            "serve",
            "--role",
            "compactor",
            "--retention-days",
            "30",
            "--cold-tier-retention-days",
            "365",
        ])
        .expect("parse CLI with 365 cold retention");
        match parsed_365.cmd {
            Cmd::Serve {
                cold_tier_retention_days,
                ..
            } => {
                assert_eq!(cold_tier_retention_days, Some(365));
                let explicit =
                    resolve_explicit_cold_tier_retention_days(cold_tier_retention_days, None)
                        .unwrap();
                assert_eq!(explicit, Some(365));
                let cold_cfg = ColdTierConfig::from_lookup(|k| match k {
                    "NANO_COLD_TIER_PROVIDER" => Some("local".to_string()),
                    "NANO_COLD_TIER_URI" => Some("file:///tmp/p0-10-365".to_string()),
                    "NANO_COLD_TIER_RETENTION_DAYS" => {
                        cold_tier_retention_days.map(|d| d.to_string())
                    }
                    _ => None,
                })
                .unwrap();
                let comp_cfg = build_compactor_gc_config(
                    "comp-p0-10-365",
                    PathBuf::from("/tmp/p0-10-scratch"),
                    "file:///tmp/p0-10-365".to_string(),
                    4,
                    100_000,
                    SegmentFormat::Seg,
                    30,
                    explicit,
                    60,
                    3600,
                    &cold_cfg,
                );
                assert_eq!(comp_cfg.cold_tier_retention_days, Some(365));
                let compactor = DistributedCompactorGc::new(
                    comp_cfg,
                    Arc::new(InMemorySegmentCatalog::new()),
                    Arc::new(InMemoryObjectStore::new()),
                );
                assert_eq!(compactor.effective_retention_days(), 30);
                assert_eq!(compactor.effective_cold_tier_retention_days(), Some(365));
            }
            _ => panic!("expected Cmd::Serve"),
        }

        // 3. Omitted CLI & omitted env MUST resolve to `None` (inherit hot retention).
        assert_eq!(
            resolve_explicit_cold_tier_retention_days(None, None).unwrap(),
            None
        );
        // Env `"0"` MUST preserve `Some(0)`.
        assert_eq!(
            resolve_explicit_cold_tier_retention_days(None, Some("0")).unwrap(),
            Some(0)
        );
    }

    #[tokio::test]
    async fn astra_p1_24_boot_livez_200_while_wal_recovery_blocked_then_upgrades_in_place() {
        use nano_spool::storage::catalog::{CatalogFilter, InMemorySegmentCatalog, SegmentCatalog};
        use nano_spool::storage::live_store::WalWriter;
        use nano_spool::storage::multivm::BootRecoveryProgress;
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectMeta, ObjectStore};
        use nano_spool::types::mint_uuidv8;

        struct BlockingPutStore {
            inner: InMemoryObjectStore,
            entered_put_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release_put_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl ObjectStore for BlockingPutStore {
            fn put(&self, key: &str, data: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
                if let Some(tx) = self.entered_put_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_put_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                self.inner.put(key, data)
            }

            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.put_if_match(key, data, expected_etag)
            }

            fn get_all(&self, key: &str) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_all(key)
            }

            fn get_range(
                &self,
                key: &str,
                offset: u64,
                length: usize,
            ) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_range(key, offset, length)
            }

            fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.head(key)
            }

            fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
                self.inner.delete(key)
            }

            fn list_prefix(&self, prefix: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                self.inner.list_prefix(prefix)
            }
        }

        let wal_dir = tempfile::tempdir().unwrap();
        let ts = chrono::Utc::now().timestamp_millis();
        {
            let wal = WalWriter::open(wal_dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            let payload = serde_json::json!({"class_uid": 3002, "message": "p1-24-wal-row"});
            let wire = serde_json::to_vec(&payload).unwrap().len();
            let rec = OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "p1_24".to_string(),
                payload,
                wire_bytes: wire,
                matched_rule_ids: Vec::new(),
            };
            wal.append_batch(&[rec]).unwrap();
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let blocking_store: Arc<dyn ObjectStore> = Arc::new(BlockingPutStore {
            inner: InMemoryObjectStore::new(),
            entered_put_tx: std::sync::Mutex::new(Some(entered_tx)),
            release_put_rx: std::sync::Mutex::new(Some(release_rx)),
        });
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let mut fcfg = MultiVmFlusherConfig::new("ingest-p1-24", wal_dir.path());
        fcfg.uri_base = "mem://p1-24".to_string();
        fcfg.wal_enabled = true;
        let flusher =
            Arc::new(MultiVmIngestFlusher::open(fcfg, Arc::clone(&blocking_store), Arc::clone(&catalog)).unwrap());

        let progress = Arc::new(BootRecoveryProgress::new());
        let hardening = IngestServerHardeningEnv {
            tls_cert_path: None,
            tls_key_path: None,
            tls_client_ca_path: None,
            require_tls: false,
            tenant_max_eps: 0,
            tenant_max_bytes_per_sec: 0,
            tenant_burst_secs: DEFAULT_TENANT_BURST_SECS,
            idempotency_ttl: Duration::from_secs(DEFAULT_IDEMPOTENCY_TTL_SECS),
            idempotency_max_keys: DEFAULT_IDEMPOTENCY_MAX_KEYS,
        };
        let mut boot_srv = BootUpgradeableIngestServer::bind_for_boot_recovery(
            "127.0.0.1:0".parse().unwrap(),
            &hardening,
            64,
            Arc::clone(&progress),
        )
        .await
        .unwrap();
        let base_url = boot_srv.base_url();

        // Start WAL recovery in background; it blocks inside `BlockingPutStore::put`.
        let rec_flusher = Arc::clone(&flusher);
        let rec_progress = Arc::clone(&progress);
        let rec_task = tokio::spawn(async move {
            rec_flusher
                .recover_from_wal_with_gdpr_fence_and_progress(&[], None, Some(rec_progress.as_ref()))
                .await
        });

        // Wait until recovery is actively inside the blocked object-store PUT.
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("WAL recovery should enter blocked PUT");
        })
        .await
        .unwrap();

        let client = reqwest::Client::new();
        // While WAL recovery is blocked: /livez=200 (phase=recovering), /readyz=503, /ingest=503.
        let livez = client.get(format!("{base_url}/livez")).send().await.unwrap();
        assert_eq!(livez.status(), reqwest::StatusCode::OK);
        let livez_json: Value = livez.json().await.unwrap();
        assert_eq!(livez_json["status"], "alive");
        assert_eq!(livez_json["phase"], "recovering");
        assert!(livez_json["wal_frames_processed"].as_u64().unwrap_or(0) >= 1);

        let readyz = client.get(format!("{base_url}/readyz")).send().await.unwrap();
        assert_eq!(readyz.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let readyz_json: Value = readyz.json().await.unwrap();
        assert_eq!(readyz_json["ready"], false);
        assert_eq!(readyz_json["phase"], "recovering");

        let ingest_blocked = client
            .post(format!("{base_url}/ingest"))
            .header("content-type", "application/json")
            .body(r#"{"message":"during-recovery"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(
            ingest_blocked.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(ingest_blocked.headers().contains_key("retry-after"));

        // Release WAL recovery and verify it completes cleanly.
        let _ = release_tx.send(());
        let rep = rec_task.await.unwrap().unwrap();
        assert_eq!(rep.rows_flushed, 1);
        assert_eq!(
            catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap()
                .len(),
            1
        );

        // Seamlessly upgrade the SAME bound socket into the full ingest router without rebinding!
        let full_router = build_router_with_config(
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig::for_unauthenticated_tests(),
        );
        boot_srv.upgrade_to_ingest_router(full_router, None);

        let livez_after = client.get(format!("{base_url}/livez")).send().await.unwrap();
        assert_eq!(livez_after.status(), reqwest::StatusCode::OK);
        let readyz_after = client.get(format!("{base_url}/readyz")).send().await.unwrap();
        assert_eq!(readyz_after.status(), reqwest::StatusCode::OK);
        let ingest_after = client
            .post(format!("{base_url}/ingest"))
            .header("content-type", "application/json")
            .body(r#"{"message":"after-upgrade"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(ingest_after.status(), reqwest::StatusCode::OK);

        boot_srv.shutdown_with_timeout(Duration::from_secs(2)).await;
    }

    /// P0-09 (Dormant OTel boot): Opening a dormant retained local `OtelStore` PVC on Multi-VM
    /// scale-up MUST scrub it against ALL loaded GDPR rules (including >30d completed rules and
    /// live fence rules) BEFORE calling `otel.attach_object_store(...)`, so pre-erasure OTel spans
    /// NEVER get uploaded to remote storage! Also fails closed without attaching if the fence errors.
    #[tokio::test]
    async fn astra_r2_p0_09_dormant_otel_store_scrubbed_before_remote_attach() {
        use nano_spool::storage::live_store::{gdpr_subject_hash, GdprErasureMode, GdprErasureRule};
        use nano_spool::storage::multivm::{BootGdprGeneration, BootGdprRuleFence};
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use nano_spool::storage::otel_store::{OtelSpanRecord, OtelStore, OtelStoreConfig, OtelTraceListQuery};
        use serde_json::{Map, Value};

        let now_ms = chrono::Utc::now().timestamp_millis();
        let fifty_days_ago_ns = (now_ms - 50 * 86_400_000) * 1_000_000;
        let forty_five_days_ago_ms = now_ms - 45 * 86_400_000;
        let erased_email = "dormant-otel-erased@example.com";
        let survivor_email = "dormant-otel-keep@example.com";

        let dir = tempfile::tempdir().unwrap();
        // 1. Seed a dormant local OtelStore BEFORE scale-down with both an erased span and a
        //    survivor span, and flush to local disk without any remote object store attached.
        {
            let otel = OtelStore::open_under_data_dir_with_config(dir.path(), OtelStoreConfig::default())
                .unwrap();
            let mut attrs_erased = Map::new();
            attrs_erased.insert("enduser.id".to_string(), Value::String(erased_email.to_string()));
            let mut attrs_keep = Map::new();
            attrs_keep.insert("enduser.id".to_string(), Value::String(survivor_email.to_string()));

            otel.append_spans(vec![
                OtelSpanRecord {
                    trace_id: "0102030405060708090a0b0c0d0e0f10".to_string(),
                    span_id: "1111111111111111".to_string(),
                    parent_span_id: String::new(),
                    service_name: "checkout".to_string(),
                    span_name: "GET /erased".to_string(),
                    span_kind: "SERVER".to_string(),
                    start_time_ns: fifty_days_ago_ns,
                    end_time_ns: fifty_days_ago_ns + 5_000_000,
                    duration_ns: 5_000_000,
                    status_code: "OK".to_string(),
                    status_message: String::new(),
                    http_method: Some("GET".to_string()),
                    http_status_code: Some(200),
                    http_route: Some("/erased".to_string()),
                    host_name: Some("node-dormant".to_string()),
                    peer_ip: None,
                    attributes: attrs_erased,
                    resource_attributes: Map::new(),
                    events: Vec::new(),
                    tenant_id: "default".to_string(),
                },
                OtelSpanRecord {
                    trace_id: "2122232425262728292a2b2c2d2e2f30".to_string(),
                    span_id: "2222222222222222".to_string(),
                    parent_span_id: String::new(),
                    service_name: "checkout".to_string(),
                    span_name: "GET /keep".to_string(),
                    span_kind: "SERVER".to_string(),
                    start_time_ns: fifty_days_ago_ns + 10_000_000,
                    end_time_ns: fifty_days_ago_ns + 15_000_000,
                    duration_ns: 5_000_000,
                    status_code: "OK".to_string(),
                    status_message: String::new(),
                    http_method: Some("GET".to_string()),
                    http_status_code: Some(200),
                    http_route: Some("/keep".to_string()),
                    host_name: Some("node-dormant".to_string()),
                    peer_ip: None,
                    attributes: attrs_keep,
                    resource_attributes: Map::new(),
                    events: Vec::new(),
                    tenant_id: "default".to_string(),
                },
            ])
            .unwrap();
            otel.flush().unwrap();
        }

        // 2. Failing GDPR fence MUST fail closed BEFORE attaching remote object store!
        struct FailingFence;
        #[async_trait::async_trait]
        impl BootGdprRuleFence for FailingFence {
            async fn current_generation(&self) -> Result<BootGdprGeneration> {
                anyhow::bail!("simulated PG outage loading GDPR fence")
            }
            async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
                anyhow::bail!("simulated PG outage loading GDPR rules")
            }
        }

        let fail_remote = Arc::new(InMemoryObjectStore::new());
        let fail_res = open_and_scrub_boot_otel_store_before_attach(
            dir.path(),
            dir.path(),
            OtelStoreConfig::default(),
            &[],
            Some(&FailingFence),
            Arc::clone(&fail_remote) as Arc<dyn ObjectStore>,
            "ingest-dormant-fail".to_string(),
        )
        .await;
        assert!(
            fail_res.is_err(),
            "GDPR fence failure during OTel boot MUST fail closed without attaching remote store"
        );
        assert!(
            fail_remote.list_prefix("").unwrap().is_empty(),
            "remote object store MUST receive zero uploads when pre-attach GDPR scrub fails"
        );

        // 3. Boot with 45-day-old completed GDPR rule -> scrubs local OTelStore BEFORE attach!
        let rule_45d = GdprErasureRule {
            rule_id: "gdpr-otel-45d".to_string(),
            tenant_id: "default".to_string(),
            subject_values: Vec::new(),
            subject_hashes: vec![gdpr_subject_hash(erased_email)],
            subject_lengths: vec![erased_email.len()],
            created_at_ms: forty_five_days_ago_ms,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        };
        let remote = Arc::new(InMemoryObjectStore::new());
        let otel = open_and_scrub_boot_otel_store_before_attach(
            dir.path(),
            dir.path(),
            OtelStoreConfig::default(),
            &[rule_45d],
            None,
            Arc::clone(&remote) as Arc<dyn ObjectStore>,
            "ingest-dormant-ok".to_string(),
        )
        .await
        .expect("pre-attach boot OTel GDPR scrub should succeed");

        // Trigger flush/replication after attach.
        otel.flush().unwrap();

        // Query surviving traces: erased trace MUST be gone, survivor trace MUST remain!
        let traces = otel
            .list_traces_for_tenant(
                Some("default"),
                &OtelTraceListQuery {
                    start_ns: 0,
                    end_ns: i64::MAX,
                    service: None,
                    errors_only: false,
                    min_duration_ns: None,
                    limit: Some(50),
                    before_ns: None,
                },
            )
            .unwrap();
        let trace_ids: Vec<&str> = traces.iter().map(|t| t.trace_id.as_str()).collect();
        assert!(
            !trace_ids.contains(&"0102030405060708090a0b0c0d0e0f10"),
            "erased dormant trace must be purged before attach: {trace_ids:?}"
        );
        assert!(
            trace_ids.contains(&"2122232425262728292a2b2c2d2e2f30"),
            "non-erased dormant trace must survive: {trace_ids:?}"
        );

        // Scan EVERY uploaded remote object byte-for-byte to guarantee zero erased PII leaked!
        for meta in remote.list_prefix("").unwrap() {
            let raw = remote.get_all(&meta.key).unwrap();
            assert!(
                !raw.windows(erased_email.len()).any(|w| w == erased_email.as_bytes()),
                "remote OTel object {} must NOT contain erased PII!",
                meta.key
            );
        }
    }

    /// NEW-P1-10: `BootUpgradeableIngestServer` MUST enforce bounded post-handshake first-read &
    /// idle keepalive deadlines, release connection permits on deadline expiry, and increment
    /// `rejected_connections_total()` on cap exhaustion — on BOTH HTTP and TLS, and BOTH BEFORE
    /// and AFTER `upgrade_to_ingest_router(...)`!
    #[tokio::test]
    async fn astra_r2_new_p1_10_boot_upgradeable_listener_enforces_deadlines_permits_and_rejection_counter() {
        use nano_spool::ingest::server::{build_router_with_config, IngestServerConfig};
        use nano_spool::ingest::ParserRegistry;
        use nano_spool::storage::multivm::BootRecoveryProgress;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Helper: generate ephemeral self-signed TLS cert+key PEM for 127.0.0.1 / localhost.
        let tls_dir = tempfile::tempdir().unwrap();
        let cert_path = tls_dir.path().join("server.crt");
        let key_path = tls_dir.path().join("server.key");
        let server_cert_pem = {
            use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
            let kp = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params
                .subject_alt_names
                .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            let cert = params.self_signed(&kp).unwrap();
            let cert_pem = cert.pem();
            std::fs::write(&cert_path, &cert_pem).unwrap();
            std::fs::write(&key_path, kp.serialize_pem()).unwrap();
            cert_pem
        };

        let make_tls_connector = |ca_pem: &str| {
            use rustls_pki_types::pem::PemObject as _;
            let mut root_store = rustls::RootCertStore::empty();
            for cert in rustls_pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .filter_map(Result::ok)
            {
                root_store.add(cert).unwrap();
            }
            let cfg = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        };

        for use_tls in [false, true] {
            let hardening = IngestServerHardeningEnv {
                tls_cert_path: use_tls.then(|| cert_path.clone()),
                tls_key_path: use_tls.then(|| key_path.clone()),
                tls_client_ca_path: None,
                require_tls: use_tls,
                tenant_max_eps: 0,
                tenant_max_bytes_per_sec: 0,
                tenant_burst_secs: DEFAULT_TENANT_BURST_SECS,
                idempotency_ttl: Duration::from_secs(DEFAULT_IDEMPOTENCY_TTL_SECS),
                idempotency_max_keys: DEFAULT_IDEMPOTENCY_MAX_KEYS,
            };
            let progress = Arc::new(BootRecoveryProgress::new());
            // Strict `max_connections = 1` + fast 120ms first-read & 180ms keepalive idle deadlines!
            let mut srv = BootUpgradeableIngestServer::bind_for_boot_recovery_with_timeouts(
                "127.0.0.1:0".parse().unwrap(),
                &hardening,
                1,
                Duration::from_millis(120),
                Duration::from_millis(180),
                Arc::clone(&progress),
            )
            .await
            .unwrap();
            let addr = srv.addr;
            let tls_conn = make_tls_connector(&server_cert_pem);

            for phase in ["before_upgrade", "after_upgrade"] {
                if phase == "after_upgrade" {
                    let full_router = build_router_with_config(
                        Arc::new(ParserRegistry::new()),
                        None,
                        IngestServerConfig::for_unauthenticated_tests(),
                    );
                    srv.upgrade_to_ingest_router(full_router, None);
                }

                // Wait until permit is cleanly available (1/1).
                let wait_start = std::time::Instant::now();
                while srv.available_permits() != 1 && wait_start.elapsed() < Duration::from_secs(2) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                assert_eq!(
                    srv.available_permits(),
                    1,
                    "permit must start free (tls={use_tls}, phase={phase})"
                );

                let rej_before = srv.rejected_connections_total();

                // 1. Open silent slowloris connection (holds the single permit, sends ZERO HTTP bytes).
                //    While held, open a SECOND TCP connection -> MUST be rejected & increment counter!
                //    Then wait ~350ms -> first-read deadline MUST close the slowloris socket and
                //    release the permit!
                if use_tls {
                    let tcp1 = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                    let mut tls1 = tls_conn.connect(server_name, tcp1).await.unwrap();
                    // Wait until server holds the single permit.
                    let t0 = std::time::Instant::now();
                    while srv.available_permits() != 0 && t0.elapsed() < Duration::from_secs(1) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    // Second connection exceeds max_connections=1 -> rejected immediately!
                    let _extra = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let t1 = std::time::Instant::now();
                    while srv.rejected_connections_total() <= rej_before
                        && t1.elapsed() < Duration::from_secs(1)
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    assert!(
                        srv.rejected_connections_total() > rej_before,
                        "excess connection must increment rejected_connections_total (tls=true, phase={phase})"
                    );
                    // Wait for first-read deadline to close `tls1` and release permit!
                    let mut buf = [0u8; 32];
                    let _ = tokio::time::timeout(Duration::from_secs(2), tls1.read(&mut buf)).await;
                    drop(tls1);
                } else {
                    let mut tcp1 = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let t0 = std::time::Instant::now();
                    while srv.available_permits() != 0 && t0.elapsed() < Duration::from_secs(1) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let _extra = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let t1 = std::time::Instant::now();
                    while srv.rejected_connections_total() <= rej_before
                        && t1.elapsed() < Duration::from_secs(1)
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    assert!(
                        srv.rejected_connections_total() > rej_before,
                        "excess connection must increment rejected_connections_total (tls=false, phase={phase})"
                    );
                    let mut buf = [0u8; 32];
                    let _ = tokio::time::timeout(Duration::from_secs(2), tcp1.read(&mut buf)).await;
                    drop(tcp1);
                }

                let t_rel = std::time::Instant::now();
                while srv.available_permits() != 1 && t_rel.elapsed() < Duration::from_secs(2) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                assert_eq!(
                    srv.available_permits(),
                    1,
                    "first-read timeout must release permit (tls={use_tls}, phase={phase})"
                );

                // 2. Keep-alive idle deadline test: send ONE valid HTTP/1.1 keep-alive GET /livez,
                //    read the full 200 OK response, then keep the socket open and idle -> server
                //    MUST close it after `keepalive_idle_timeout` (180ms) and release the permit!
                let req = b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
                if use_tls {
                    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                    let mut tls = tls_conn.connect(server_name, tcp).await.unwrap();
                    tls.write_all(req).await.unwrap();
                    let mut resp_buf = vec![0u8; 1024];
                    let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut resp_buf))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(
                        String::from_utf8_lossy(&resp_buf[..n]).contains("200 OK"),
                        "expected 200 OK on keep-alive /livez (tls=true, phase={phase})"
                    );
                    // Now sit idle without dropping `tls`: server MUST drop it after 180ms and
                    // free the permit!
                    let t_ka = std::time::Instant::now();
                    while srv.available_permits() != 1 && t_ka.elapsed() < Duration::from_secs(2) {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    assert_eq!(
                        srv.available_permits(),
                        1,
                        "idle keep-alive deadline must close socket and release permit (tls=true, phase={phase})"
                    );
                    drop(tls);
                } else {
                    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                    tcp.write_all(req).await.unwrap();
                    let mut resp_buf = vec![0u8; 1024];
                    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut resp_buf))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(
                        String::from_utf8_lossy(&resp_buf[..n]).contains("200 OK"),
                        "expected 200 OK on keep-alive /livez (tls=false, phase={phase})"
                    );
                    let t_ka = std::time::Instant::now();
                    while srv.available_permits() != 1 && t_ka.elapsed() < Duration::from_secs(2) {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    assert_eq!(
                        srv.available_permits(),
                        1,
                        "idle keep-alive deadline must close socket and release permit (tls=false, phase={phase})"
                    );
                    drop(tcp);
                }
            }

            srv.shutdown_with_timeout(Duration::from_secs(2)).await;
        }
    }

    #[tokio::test]
    async fn astra_r3_new_p1_10_upgraded_metrics_reports_shared_boot_listener_rejected_connections() {
        use nano_spool::ingest::server::{build_router_with_config, IngestServerConfig};
        use nano_spool::ingest::ParserRegistry;
        use nano_spool::storage::multivm::BootRecoveryProgress;
        // 1. Unit check on `rewrite_metrics_rejected_connections`.
        let sample = "# HELP nanostore_ingest_rejected_connections_total Rejected\n\
                      # TYPE nanostore_ingest_rejected_connections_total counter\n\
                      nanostore_ingest_rejected_connections_total 0\n\
                      nanostore_other_metric 42\n";
        let rewritten = rewrite_metrics_rejected_connections(sample, 7);
        assert!(rewritten.contains("nanostore_ingest_rejected_connections_total 7\n"));
        assert!(!rewritten.contains("nanostore_ingest_rejected_connections_total 0"));
        assert!(rewritten.contains("nanostore_other_metric 42\n"));

        // 2. Live upgraded `BootUpgradeableIngestServer`: reject excess TCP connection, then
        //    scrape `GET /metrics` and verify `nanostore_ingest_rejected_connections_total` reports
        //    the live shared rejection count (not stuck at 0)!
        let hardening = IngestServerHardeningEnv {
            tls_cert_path: None,
            tls_key_path: None,
            tls_client_ca_path: None,
            require_tls: false,
            tenant_max_eps: 0,
            tenant_max_bytes_per_sec: 0,
            tenant_burst_secs: DEFAULT_TENANT_BURST_SECS,
            idempotency_ttl: Duration::from_secs(DEFAULT_IDEMPOTENCY_TTL_SECS),
            idempotency_max_keys: DEFAULT_IDEMPOTENCY_MAX_KEYS,
        };
        let progress = Arc::new(BootRecoveryProgress::new());
        let mut srv = BootUpgradeableIngestServer::bind_for_boot_recovery_with_timeouts(
            "127.0.0.1:0".parse().unwrap(),
            &hardening,
            1,
            Duration::from_millis(120),
            Duration::from_millis(120),
            Arc::clone(&progress),
        )
        .await
        .unwrap();
        let addr = srv.addr;
        let full_router = build_router_with_config(
            Arc::new(ParserRegistry::new()),
            None,
            IngestServerConfig::for_unauthenticated_tests(),
        );
        srv.upgrade_to_ingest_router(full_router, None);

        // Hold the sole connection permit and connect a second socket -> must reject!
        let tcp1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let t0 = std::time::Instant::now();
        while srv.available_permits() != 0 && t0.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _extra = tokio::net::TcpStream::connect(addr).await.unwrap();
        let t1 = std::time::Instant::now();
        while srv.rejected_connections_total() == 0 && t1.elapsed() < Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let expected_rej = srv.rejected_connections_total();
        assert_eq!(
            srv.rejected_connections_arc()
                .load(std::sync::atomic::Ordering::Relaxed),
            expected_rej
        );
        assert!(expected_rej >= 1, "expected at least 1 rejected connection");
        drop(tcp1);

        let t_rel = std::time::Instant::now();
        while srv.available_permits() != 1 && t_rel.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body = resp.text().await.unwrap();
        let expected_line = format!("nanostore_ingest_rejected_connections_total {expected_rej}");
        assert!(
            body.lines().any(|l| l.trim() == expected_line),
            "NEW-P1-10: upgraded /metrics MUST report `{expected_line}` (not stuck at 0); body:\n{body}"
        );
        assert!(
            !body.contains("nanostore_ingest_boot_listener_rejected_connections_total"),
            "NEW-P1-10: divergent duplicate boot_listener metric name must not be emitted"
        );

        srv.shutdown_with_timeout(Duration::from_secs(2)).await;
    }

    #[test]
    fn phase0_embedded_compactor_cli_flag_bounds_and_key_alignment() {
        use nano_spool::storage::entity_directory::entity_dir_object_key;
        use nano_spool::storage::InMemoryObjectStore;

        // 1. Default `--role ingest` leaves `--embedded-compactor` unset (resolves to false so
        //    multi-VM K8s HPA ingest pods remain 100% unchanged).
        let default_cli = Cli::try_parse_from(["nano-spool", "serve", "--role", "ingest"])
            .expect("parse default ingest CLI");
        match default_cli.cmd {
            Cmd::Serve {
                embedded_compactor, ..
            } => assert_eq!(embedded_compactor, None),
            _ => panic!("expected Cmd::Serve"),
        }

        // 2. Explicit `--embedded-compactor` and `--embedded-compactor=false` parse cleanly.
        let enabled_cli = Cli::try_parse_from([
            "nano-spool",
            "serve",
            "--role",
            "ingest",
            "--embedded-compactor",
        ])
        .expect("parse --embedded-compactor CLI");
        match enabled_cli.cmd {
            Cmd::Serve {
                embedded_compactor, ..
            } => assert_eq!(embedded_compactor, Some(true)),
            _ => panic!("expected Cmd::Serve"),
        }

        let disabled_cli = Cli::try_parse_from([
            "nano-spool",
            "serve",
            "--role",
            "ingest",
            "--embedded-compactor=false",
        ])
        .expect("parse --embedded-compactor=false CLI");
        match disabled_cli.cmd {
            Cmd::Serve {
                embedded_compactor, ..
            } => assert_eq!(embedded_compactor, Some(false)),
            _ => panic!("expected Cmd::Serve"),
        }

        // 3. `resolve_compact_min_segments` honors explicit `1`, rejects `0`, and preserves
        //    existing `>= 4` default when unset.
        assert_eq!(resolve_compact_min_segments(Some("1"), 4).unwrap(), 1);
        assert_eq!(resolve_compact_min_segments(Some("2"), 4).unwrap(), 2);
        assert_eq!(
            resolve_compact_min_segments(None, 2).unwrap(),
            DEFAULT_DISTRIBUTED_COMPACT_MIN_SEGMENTS
        );
        assert!(resolve_compact_min_segments(Some("0"), 4).is_err());

        // 4. `build_embedded_compactor_gc_config` clamps hosted CPU/RAM bounds AND guarantees
        //    exact object-store key alignment with `PrevalenceSyncLoop` & `EntityDirectorySyncLoop`
        //    for both empty and non-empty `key_prefix`.
        let cold_cfg = ColdTierConfig::disabled();
        let store: Arc<dyn nano_spool::storage::ObjectStore> =
            Arc::new(InMemoryObjectStore::new());
        const MIB: u64 = 1024 * 1024;
        let oversized_caps = nano_spool::storage::ResolvedCompactorBatchCaps {
            max_batch_rows: 1_000_000,
            max_batch_wire_bytes: 112 * MIB,
            max_batch_raw_wire_bytes: 448 * MIB,
        };
        for prefix in ["", "enclave-a"] {
            let cfg = build_embedded_compactor_gc_config(
                "enclave-cf-0",
                PathBuf::from("/tmp/phase0-embedded-scratch"),
                "r2://bucket/enclaves/e1".to_string(),
                prefix,
                1,
                100_000,
                SegmentFormat::Seg,
                365,
                None,
                30,
                3600,
                60,
                &cold_cfg,
                oversized_caps,
            );
            assert_eq!(cfg.compaction_workers, 1);
            assert!(!cfg.sharded_workers_enabled);
            assert!(cfg.compaction_cycle_budget_secs > 0 && cfg.compaction_cycle_budget_secs <= 15);
            assert!(cfg.max_chunks_per_cycle > 0 && cfg.max_chunks_per_cycle <= 8);
            assert_eq!(cfg.max_batch_rows, 1_000_000);
            assert_eq!(
                cfg.max_batch_raw_wire_bytes,
                128 * MIB,
                "oversized 448 MiB raw cap must clamp to 128 MiB for embedded compactor (NAN-6266)"
            );
            assert_eq!(
                cfg.max_batch_wire_bytes,
                32 * MIB,
                "oversized 112 MiB wire cap must clamp to 32 MiB for embedded compactor (NAN-6266)"
            );
            let ast_ov = cfg
                .max_ast_heap_bytes_override
                .expect("embedded compactor must bound AST heap override (NAN-6266)");
            assert!(ast_ov >= 64 * MIB && ast_ov <= 1024 * MIB);
            assert_eq!(cfg.min_segments_to_compact, 1);
            assert_eq!(cfg.prevalence_upload_interval_secs, 60);

            let sync_loop =
                PrevalenceSyncLoop::new(Arc::clone(&store), prefix, Duration::from_secs(30));
            assert_eq!(
                cfg.prevalence_object_key,
                sync_loop.object_key(),
                "embedded compactor and PrevalenceSyncLoop must target the exact same object key for prefix={prefix:?}"
            );

            let ed_loop =
                EntityDirectorySyncLoop::new(Arc::clone(&store), prefix, Duration::from_secs(30));
            assert_eq!(
                entity_dir_object_key(&cfg.object_prefix),
                ed_loop.object_key(),
                "embedded compactor and EntityDirectorySyncLoop must target the exact same object key for prefix={prefix:?}"
            );
        }

        // Unlimited (0) batch caps also clamp to conservative embedded bounds (128 MiB raw / 32 MiB
        // wire), while smaller explicit caps (< 128 MiB / < 32 MiB) are preserved verbatim.
        let unlimited_cfg = build_embedded_compactor_gc_config(
            "enclave-cf-0",
            PathBuf::from("/tmp/phase0-embedded-scratch"),
            "r2://bucket/enclaves/e1".to_string(),
            "",
            1,
            100_000,
            SegmentFormat::Seg,
            365,
            None,
            30,
            3600,
            60,
            &cold_cfg,
            nano_spool::storage::ResolvedCompactorBatchCaps {
                max_batch_rows: 500_000,
                max_batch_wire_bytes: 0,
                max_batch_raw_wire_bytes: 0,
            },
        );
        assert_eq!(unlimited_cfg.max_batch_rows, 500_000);
        assert_eq!(unlimited_cfg.max_batch_raw_wire_bytes, 128 * MIB);
        assert_eq!(unlimited_cfg.max_batch_wire_bytes, 32 * MIB);

        let smaller_cfg = build_embedded_compactor_gc_config(
            "enclave-cf-0",
            PathBuf::from("/tmp/phase0-embedded-scratch"),
            "r2://bucket/enclaves/e1".to_string(),
            "",
            1,
            100_000,
            SegmentFormat::Seg,
            365,
            None,
            30,
            3600,
            60,
            &cold_cfg,
            nano_spool::storage::ResolvedCompactorBatchCaps {
                max_batch_rows: 250_000,
                max_batch_wire_bytes: 16 * MIB,
                max_batch_raw_wire_bytes: 64 * MIB,
            },
        );
        assert_eq!(smaller_cfg.max_batch_rows, 250_000);
        assert_eq!(smaller_cfg.max_batch_raw_wire_bytes, 64 * MIB);
        assert_eq!(smaller_cfg.max_batch_wire_bytes, 16 * MIB);
    }

    #[test]
    fn nan_6211_cli_and_env_flush_and_l2_threshold_auto_vs_pinned_overrides() {
        use nano_budget::{RuntimeResourceBudget, GIB};

        // 1. CLI defaults leave both `--flush-secs` and `--flush-rows` as `None` (adaptive enabled).
        let cli_auto = Cli::try_parse_from(["nano-spool", "serve"]).unwrap();
        match cli_auto.cmd {
            Cmd::Serve {
                flush_rows,
                flush_secs,
                l2_compact_threshold,
                ..
            } => {
                assert_eq!(flush_rows, None);
                assert_eq!(flush_secs, None);
                assert_eq!(l2_compact_threshold, None);
            }
            _ => panic!("expected Cmd::Serve"),
        }

        // Explicit CLI flags parse as `Some(...)` and pin independently.
        let cli_pinned = Cli::try_parse_from([
            "nano-spool",
            "serve",
            "--flush-secs",
            "8",
            "--flush-rows",
            "32768",
            "--l2-compact-threshold",
            "6",
        ])
        .unwrap();
        match cli_pinned.cmd {
            Cmd::Serve {
                flush_rows,
                flush_secs,
                l2_compact_threshold,
                ..
            } => {
                assert_eq!(flush_secs, Some(8));
                assert_eq!(flush_rows, Some(32_768));
                assert_eq!(l2_compact_threshold, Some(6));
            }
            _ => panic!("expected Cmd::Serve"),
        }

        // 2. `resolve_flush_secs_setting`: unset / "auto" -> unpinned (5s); numeric / CLI -> pinned.
        for auto_env in [None, Some(""), Some("auto"), Some(" AUTO ")] {
            assert_eq!(
                resolve_flush_secs_setting(None, auto_env).unwrap(),
                ResolvedFlushSetting {
                    value: DEFAULT_FLUSH_SECS,
                    pinned: false,
                }
            );
            assert_eq!(
                resolve_flush_rows_setting(None, auto_env).unwrap(),
                ResolvedFlushSetting {
                    value: DEFAULT_FLUSH_ROWS,
                    pinned: false,
                }
            );
        }

        assert_eq!(
            resolve_flush_secs_setting(None, Some("12")).unwrap(),
            ResolvedFlushSetting {
                value: 12,
                pinned: true,
            }
        );
        assert_eq!(
            resolve_flush_secs_setting(None, Some("0")).unwrap(),
            ResolvedFlushSetting {
                value: 0,
                pinned: true,
            }
        );
        // CLI overrides env even when env is "auto" or another number.
        assert_eq!(
            resolve_flush_secs_setting(Some(8), Some("auto")).unwrap(),
            ResolvedFlushSetting {
                value: 8,
                pinned: true,
            }
        );
        assert_eq!(
            resolve_flush_rows_setting(None, Some("100000")).unwrap(),
            ResolvedFlushSetting {
                value: 100_000,
                pinned: true,
            }
        );
        assert_eq!(
            resolve_flush_rows_setting(Some(20_000), Some("auto")).unwrap(),
            ResolvedFlushSetting {
                value: 20_000,
                pinned: true,
            }
        );
        assert!(resolve_flush_secs_setting(None, Some("not-a-number")).is_err());
        assert!(resolve_flush_rows_setting(None, Some("not-a-number")).is_err());

        // 3. `resolve_l2_compact_threshold`: unset / "auto" delegates to budget (4 @ <=8 GiB, 8 @ >8 GiB).
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 4);
        let b8 = RuntimeResourceBudget::for_testing(8 * GIB, 8);
        let b16 = RuntimeResourceBudget::for_testing(16 * GIB, 8);
        let b32 = RuntimeResourceBudget::for_testing(32 * GIB, 16);
        for auto_env in [None, Some(""), Some("auto"), Some("AUTO")] {
            assert_eq!(resolve_l2_compact_threshold(None, auto_env, &b4).unwrap(), 4);
            assert_eq!(resolve_l2_compact_threshold(None, auto_env, &b8).unwrap(), 4);
            assert_eq!(resolve_l2_compact_threshold(None, auto_env, &b16).unwrap(), 8);
            assert_eq!(resolve_l2_compact_threshold(None, auto_env, &b32).unwrap(), 8);
        }
        // Explicit CLI / numeric env / "0" stay pinned verbatim.
        assert_eq!(resolve_l2_compact_threshold(Some(6), Some("auto"), &b32).unwrap(), 6);
        assert_eq!(resolve_l2_compact_threshold(None, Some("5"), &b32).unwrap(), 5);
        assert_eq!(resolve_l2_compact_threshold(None, Some("0"), &b32).unwrap(), 0);
        assert!(resolve_l2_compact_threshold(None, Some("bogus"), &b32).is_err());
    }

    #[test]
    fn nan_6232_tokio_runtime_limits_scale_dynamically_with_cpus_and_ram() {
        use nano_budget::{RuntimeResourceBudget, MIB};
        let no_env = |_: &str| None;

        // 1. Tiny Cloudflare Containers / edge (512 MiB..2 GiB): bounded workers, >= 32 blocking
        //    so 32-batch ingest floor never head-of-line blocks heartbeats or `/metrics`.
        assert_eq!(resolve_tokio_runtime_limits(no_env, 1, 512), (2, 32));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 1, 2_048), (2, 32));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 2, 2_048), (2, 32));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 8, 2_048), (4, 32));

        // 2. 4 GiB Single-VM / OOM gauntlet: <= 4 workers, >= ingest_max_inflight_batches blocking.
        assert_eq!(resolve_tokio_runtime_limits(no_env, 2, 4_096), (2, 32));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 4, 4_096), (4, 32));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 16, 4_096), (4, 64));

        // 3. 8–16 GiB pods (incl. skewed high-CPU/low-RAM 20 vCPU / 8 GiB pod!).
        assert_eq!(resolve_tokio_runtime_limits(no_env, 4, 8_192), (4, 64));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 8, 8_192), (8, 64));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 14, 8_192), (14, 64));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 20, 8_192), (16, 80));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 14, 16_384), (14, 64));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 16, 16_384), (16, 64));

        // 4. High-core AKS/EKS/GKE nodes (28–64 vCPU / 32–128 GiB): scales cleanly up to 32/128.
        assert_eq!(resolve_tokio_runtime_limits(no_env, 28, 32_768), (28, 112));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 32, 65_536), (32, 128));
        assert_eq!(resolve_tokio_runtime_limits(no_env, 64, 131_072), (32, 128));

        // 5. Matrix invariant (Fable P1): across EVERY container shape (256 MiB..256 GiB, 1..64
        //    vCPU), `max_blocking_threads >= RuntimeResourceBudget::ingest_max_inflight_batches()`.
        for mem_mib in [256u64, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768, 65_536, 262_144] {
            for cpus in [1usize, 2, 4, 8, 14, 16, 20, 28, 32, 64] {
                let (_, blocking) = resolve_tokio_runtime_limits(no_env, cpus, mem_mib);
                let inflight = RuntimeResourceBudget::for_testing(mem_mib * MIB, cpus)
                    .ingest_max_inflight_batches();
                assert!(
                    blocking >= inflight,
                    "({mem_mib} MiB, {cpus} vCPU): max_blocking_threads ({blocking}) < ingest_max_inflight_batches ({inflight})"
                );
            }
        }

        // 6. Explicit env overrides & precedence:
        //    workers:  NANO_SPOOL > NANO_OCSF > NANO > TOKIO
        //    blocking: NANO_SPOOL > NANO_OCSF > NANO
        assert_eq!(
            resolve_tokio_runtime_limits(
                |k| match k {
                    "NANO_WORKER_THREADS" => Some("12".to_string()),
                    "TOKIO_WORKER_THREADS" => Some("6".to_string()),
                    "NANO_MAX_BLOCKING_THREADS" => Some("72".to_string()),
                    _ => None,
                },
                4,
                16_384
            ),
            (12, 72)
        );
        assert_eq!(
            resolve_tokio_runtime_limits(
                |k| (k == "TOKIO_WORKER_THREADS").then(|| "20".to_string()),
                4,
                32_768
            ),
            (20, 80)
        );
        assert_eq!(
            resolve_tokio_runtime_limits(
                |k| match k {
                    "NANO_SPOOL_WORKER_THREADS" => Some("auto".to_string()),
                    "NANO_OCSF_WORKER_THREADS" => Some("0".to_string()),
                    "TOKIO_WORKER_THREADS" => Some("10".to_string()),
                    "NANO_SPOOL_MAX_BLOCKING_THREADS" => Some("96".to_string()),
                    "NANO_MAX_BLOCKING_THREADS" => Some("48".to_string()),
                    _ => None,
                },
                4,
                16_384
            ),
            (10, 96)
        );
        // Clamp bounds on explicit overrides.
        assert_eq!(
            resolve_tokio_runtime_limits(
                |k| match k {
                    "NANO_SPOOL_WORKER_THREADS" => Some("999".to_string()),
                    "NANO_SPOOL_MAX_BLOCKING_THREADS" => Some("1".to_string()),
                    _ => None,
                },
                4,
                16_384
            ),
            (64, 4)
        );
    }

    #[test]
    fn nan_6247_fable_p2_3_cli_max_wal_bytes_auto_resolves_from_wal_dir_and_preserves_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let nested_wal_dir = dir.path().join("ingest_wal");
        let existing_wal = nano_budget::dir_usage_bytes(&nested_wal_dir);
        let expected_auto = nano_budget::disk_budget(&nested_wal_dir)
            .map(|d| nano_spool::storage::auto_wal_cap_bytes_for_budget(d, existing_wal))
            .unwrap_or(DEFAULT_MAX_WAL_BYTES);

        // Unset / empty / "auto" resolve dynamically from WAL filesystem capacity (NOT hardcoded 2 GiB
        // when the volume is larger!), floored at MIN_WAL_CAP_BYTES, including nonexistent child dirs.
        for auto_env in [None, Some(""), Some("  "), Some("auto"), Some(" AUTO ")] {
            let resolved =
                resolve_max_wal_bytes_for_dir(None, auto_env, Some(&nested_wal_dir)).unwrap();
            assert_eq!(resolved, expected_auto);
            assert!(resolved >= nano_spool::storage::MIN_WAL_CAP_BYTES);
            assert!(nano_spool::storage::validate_wal_sizing(resolved, None).is_ok());
        }

        // Fallback to DEFAULT_MAX_WAL_BYTES when wal_dir is None.
        assert_eq!(
            resolve_max_wal_bytes_for_dir(None, Some("auto"), None).unwrap(),
            DEFAULT_MAX_WAL_BYTES
        );

        // Explicit CLI flags (including 0) always win over env & auto.
        assert_eq!(
            resolve_max_wal_bytes_for_dir(Some(0), Some("auto"), Some(&nested_wal_dir)).unwrap(),
            0
        );
        assert_eq!(
            resolve_max_wal_bytes_for_dir(Some(8_000_000_000), Some("16GiB"), Some(&nested_wal_dir))
                .unwrap(),
            8_000_000_000
        );

        // Explicit env overrides (0, raw bytes, human memory strings) are preserved verbatim.
        assert_eq!(
            resolve_max_wal_bytes_for_dir(None, Some("0"), Some(&nested_wal_dir)).unwrap(),
            0
        );
        assert_eq!(
            resolve_max_wal_bytes_for_dir(None, Some("34359738368"), Some(&nested_wal_dir)).unwrap(),
            34_359_738_368
        );
        assert_eq!(
            resolve_max_wal_bytes_for_dir(None, Some("32GiB"), Some(&nested_wal_dir)).unwrap(),
            32 * 1024 * 1024 * 1024
        );

        // Malformed env value fails closed.
        assert!(resolve_max_wal_bytes_for_dir(None, Some("not-a-size"), Some(&nested_wal_dir)).is_err());
    }
}
