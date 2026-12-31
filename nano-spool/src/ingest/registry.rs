// SPDX-License-Identifier: AGPL-3.0-or-later

//! Embedded `vrl 0.38` parser registry behind lock-free `ArcSwap`.
//!
//! - Loads & compiles all 64 bundled `deploy/parsers-ocsf/*/parser.yaml` parsers
//! - Atomic `< 1 ms` `ArcSwap` hot-swap (`hot_swap_parser` & `hot_swap_parser_for_fingerprint`)
//! - Direct OCSF fast path (`>50k EPS/core`, skips VRL when incoming JSON already carries
//!   `class_uid` + `metadata.version`)
//! - Auto-fingerprinting when `source_hint` is `None`
//! - Zero-drop unknown/drifted source quarantine (`class_uid = 0` + [`UnknownQuarantine`])
//! - Self-routing RFC 9562 `UUIDv8` minting on every emitted [`OcsfRecord`]

use crate::ingest::fingerprint::{
    classify_raw, classify_raw_inner, is_direct_ocsf_json, normalize_quarantine_source_hint,
    structural_fingerprint, structural_fingerprint_inner, unwrap_transport, UnknownQuarantine,
    DEFAULT_TENANT_ID,
};
pub use crate::ingest::residual_spill::{CompiledResidualSpill, CompiledVrlProgram};
use crate::ingest::shape_catalog::{ShapeCatalogBatch, SourceShapeCatalog};
use crate::types::{mint_uuidv8, DirtyDataPolicy, OcsfRecord, OcsfVersion};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};
use vrl::compiler::runtime::Runtime as VrlRuntime;
use vrl::compiler::{Function, Program, TargetValue, TimeZone};
use vrl::diagnostic::Formatter as VrlFormatter;
use vrl::value::{KeyString, Secrets, Value as VrlValue};
use xxhash_rust::xxh3::xxh3_64;

/// Default production path to the bundled built-in OCSF VRL parsers (NEW-P0-3).
pub const DEFAULT_PARSERS_DIR: &str = "/etc/nanosiem/parsers";

/// Default upper bound on concurrent VRL compiler worker threads during boot/reload so high-CPU
/// hosts do not spike boot heap with 16+ simultaneous VRL AST compilations.
pub const DEFAULT_MAX_BOOT_COMPILE_WORKERS: usize = 4;

/// Environment variable overriding [`DEFAULT_MAX_BOOT_COMPILE_WORKERS`] (clamped to `1..=16`).
pub const ENV_PARSER_COMPILE_WORKERS: &str = "NANO_OCSF_PARSER_COMPILE_WORKERS";

const MIN_BOOT_COMPILE_WORKERS: usize = 1;
const MAX_BOOT_COMPILE_WORKERS: usize = 16;

/// Resolve bounded VRL boot/reload compile concurrency from an optional environment override,
/// available host CPU count, and total parser count.
pub fn resolve_boot_compile_workers(
    env_val: Option<&str>,
    available_cpus: usize,
    total_parsers: usize,
) -> usize {
    let configured_cap = env_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<usize>().ok())
        .map(|n| n.clamp(MIN_BOOT_COMPILE_WORKERS, MAX_BOOT_COMPILE_WORKERS))
        .unwrap_or(DEFAULT_MAX_BOOT_COMPILE_WORKERS);
    configured_cap
        .min(available_cpus.max(1))
        .min(total_parsers.max(1))
        .max(1)
}

/// Returns true iff `dir` is an existing directory containing at least one `*/parser.yaml`.
fn dir_has_parser_yamls(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let p = e.path();
        p.is_dir() && p.join("parser.yaml").is_file()
    })
}

/// Resolve the built-in OCSF parsers directory in strict priority order (NEW-P0-3, B12):
/// 1. `NANO_PARSERS_DIR` environment variable (when set and non-empty),
/// 2. `/etc/nanosiem/parsers` (when directory exists and contains `*/parser.yaml`),
/// 3. `<repo>/deploy/parsers-ocsf` (checked relative to `CARGO_MANIFEST_DIR` and CWD),
/// 4. Canonical `/etc/nanosiem/parsers`.
pub fn resolve_default_parsers_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("NANO_PARSERS_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    let prod = Path::new(DEFAULT_PARSERS_DIR);
    if dir_has_parser_yamls(prod) {
        return prod.to_path_buf();
    }

    // Check `<repo>/deploy/parsers-ocsf` relative to crate manifest dir and current working dir.
    let mut deploy_candidates: Vec<PathBuf> = Vec::with_capacity(3);
    if let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() {
        deploy_candidates.push(repo_root.join("deploy").join("parsers-ocsf"));
    }
    deploy_candidates.push(PathBuf::from("deploy/parsers-ocsf"));
    deploy_candidates.push(PathBuf::from("../deploy/parsers-ocsf"));
    for cand in deploy_candidates {
        if dir_has_parser_yamls(&cand) {
            return cand;
        }
    }

    prod.to_path_buf()
}

/// Dedicated stack size for compiling large VRL programs (matches `nanosiem-core`'s
/// `vrl_guard.rs` so complex parsers like `cisco_asa` / `sysmon_xml` never overflow
/// a 2 MiB tokio/test thread stack).
const COMPILE_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Threshold above which VRL compilation runs on a 32 MiB stack scoped thread.
const LARGE_VRL_BYTES: usize = 8 * 1024;

/// Cached safe VRL 0.38 function registry (`ocsf_forge::safe_vrl_functions()`, stripping
/// host/network-exfiltration functions like `get_env_var` & `http_request`) so compiling and
/// hot-swapping never allocates hundreds of boxed function definitions on every call.
static VRL_STDLIB: LazyLock<Vec<Box<dyn Function>>> = LazyLock::new(ocsf_forge::safe_vrl_functions);

// Fast lock-free thread-local SplitMix64 PRNG for minting the 62-bit tail of UUIDv8
// without syscall or mutex overhead on the ingest hot path.
thread_local! {
    static RNG_STATE: Cell<u64> = Cell::new(rand::random::<u64>() | 1);
    static TL_VRL_RUNTIME: RefCell<VrlRuntime> = RefCell::new(VrlRuntime::default());
}

#[inline]
fn next_rand62() -> u64 {
    RNG_STATE.with(|cell| {
        let mut z = cell.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
        cell.set(z);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) & 0x3FFF_FFFF_FFFF_FFFF
    })
}

/// Raw `parser.yaml` schema from `../parsers/parsers-ocsf/*/parser.yaml`.
#[derive(Debug, Clone, Deserialize)]
pub struct ParserYaml {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default = "default_ocsf_version")]
    pub ocsf_version: String,
    #[serde(default)]
    pub match_values: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    pub parser_vrl: String,
    #[serde(default)]
    pub samples: Vec<serde_yaml::Value>,
    /// Optional explicit marker indicating this parser intentionally emits OCSF Base Event
    /// (`class_uid == 0`) for non-security operational logs (also inferred automatically when
    /// any entry in `samples` expects `class_uid: 0`).
    #[serde(default)]
    pub allow_base_event: bool,
    /// Optional default timezone for normalizing RFC3164 & naive timestamps without an explicit
    /// offset (D10; e.g. `"+02:00"`, `"-05:00"`, `"America/New_York"`, `"EST"`, `"UTC"`).
    #[serde(default)]
    pub default_timezone: Option<String>,
    /// Opt-in automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) so custom parsers only map core fields without enum/profile/cleanup
    /// boilerplate.
    #[serde(default)]
    pub ocsf_auto_normalize: bool,
}

fn parser_yaml_allows_base_event(yaml: &ParserYaml) -> bool {
    if yaml.allow_base_event {
        return true;
    }
    yaml.samples.iter().any(|sample| {
        sample
            .get("expect")
            .and_then(|exp| exp.get("class_uid"))
            .and_then(|v| v.as_u64())
            == Some(0)
            || sample.get("expect_class_uid").and_then(|v| v.as_u64()) == Some(0)
            || sample.get("class_uid").and_then(|v| v.as_u64()) == Some(0)
    })
}

fn default_ocsf_version() -> String {
    "1.10.0".to_string()
}

/// Maximum raw drifted samples buffered per parser in its rolling drift ring buffer.
pub const MAX_DRIFT_SAMPLES: usize = 20;
/// Default global retained-bytes budget across ALL drift sample buffers (`NEW-P2-03`).
pub const DEFAULT_DRIFT_MAX_TOTAL_SAMPLE_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable overriding [`DEFAULT_DRIFT_MAX_TOTAL_SAMPLE_BYTES`].
pub const ENV_DRIFT_MAX_SAMPLE_BYTES: &str = "NANO_DRIFT_MAX_SAMPLE_BYTES";
/// Default response byte cap for `drift_snapshots_for_tenant` (`NEW-P2-03`).
pub const DEFAULT_DRIFT_SNAPSHOT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TRACKED_BASELINE_KEYS: usize = 512;
const MAX_TRACKED_NOVEL_KEYS: usize = 128;
/// Maximum UTF-8 byte length stored/exported for any single baseline or novel unmapped key name
/// (`NEW-P2-03`) so oversized keys cannot blow up drift metadata memory or snapshot JSON size.
const MAX_TRACKED_KEY_LEN: usize = 128;
/// Conservative fixed JSON overhead for a single serialized [`ParserDriftSnapshot`] object with
/// empty vectors and short numeric counters (measured ~460 bytes).
const MIN_SNAPSHOT_JSON_ENVELOPE_BYTES: usize = 460;

#[inline]
fn truncate_drift_key_str(key: &str) -> &str {
    if key.len() <= MAX_TRACKED_KEY_LEN {
        return key;
    }
    let mut end = MAX_TRACKED_KEY_LEN;
    while end > 0 && !key.is_char_boundary(end) {
        end -= 1;
    }
    &key[..end]
}

fn truncate_drift_key(key: &str) -> String {
    truncate_drift_key_str(key).to_string()
}

/// Zero-allocation exact JSON-encoded byte length for a UTF-8 string literal (including quotes).
#[inline]
fn json_string_encoded_len(s: &str) -> usize {
    let mut len = 2usize; // opening + closing quotes
    for b in s.bytes() {
        len += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0x00..=0x1f => 6, // \u00XX
            _ => 1,
        };
    }
    len
}

/// Zero-allocation `std::io::Write` counter for measuring exact `serde_json` serialized bytes.
struct JsonByteCounter(usize);

impl std::io::Write for JsonByteCounter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_serialized_len<T: Serialize>(value: &T) -> usize {
    let mut counter = JsonByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, value);
    counter.0
}
/// Default number of healthy warmup events used to reservoir-sample a parser's baseline
/// `unmapped` key distribution before flagging novel keys as schema drift.
pub const DEFAULT_BASELINE_WARMUP_EVENTS: usize = 500;
const WARMUP_RESERVOIR_CAPACITY: usize = 64;
const WINDOW_1H_BUCKETS: usize = 60;
const BUCKET_1M_MS: i64 = 60_000;
const WINDOW_24H_BUCKETS: usize = 24;
const BUCKET_1H_MS: i64 = 3_600_000;

fn default_warmup_target() -> usize {
    DEFAULT_BASELINE_WARMUP_EVENTS
}

/// Public metadata for one loaded & compiled parser.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserInfo {
    pub name: String,
    pub ocsf_version: String,
    pub match_values: Vec<String>,
    pub category: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub source_type_id: u16,
    pub vrl_bytes: usize,
    /// True when this parser was synthesized/promoted via `ocsf-forge` (`auto_parsers/`).
    #[serde(default)]
    pub auto_forged: bool,
    /// True when this parser is a tenant-scoped Nano Pipe / Log Source pipeline override.
    #[serde(default)]
    pub is_pipeline: bool,
    /// True when a persisted tenant pipeline failed to compile on startup and this entry is a
    /// fail-closed quarantine stub withholding raw payloads until a valid version is reconciled.
    #[serde(default)]
    pub pipeline_load_failed: bool,
    /// Optional tenant scope when this parser is namespaced to a specific tenant (always set for
    /// `auto_forged` and `is_pipeline` parsers so tenants can never overwrite global built-ins or each other).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<String>,
    /// Optional default timezone for normalizing RFC3164 & naive timestamps without an explicit offset (D10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_timezone: Option<String>,
    /// Deterministic parser revision stamp (`"builtin:<sha256_8>"` for bundled directory parsers,
    /// `"v<rev>:<sha256_8>"` for forged/hot-swapped parsers; B7/D15).
    #[serde(default)]
    pub parser_revision: String,
    /// True when automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) is enabled for this parser.
    #[serde(default)]
    pub ocsf_auto_normalize: bool,
}

/// Optional metadata supplied when hot-swapping a compiled parser (used by `forge_bridge` and `pipeline_control`).
#[derive(Debug, Clone, Default)]
pub struct HotSwapParserMetadata {
    pub tenant_scope: Option<String>,
    pub category: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub auto_forged: bool,
    /// True when installing a tenant-scoped Nano Pipe / Log Source pipeline override.
    /// Pipeline overrides live strictly in `by_tenant_pipeline_name`/`by_tenant_pipeline_match`
    /// for `tenant_scope` and may shadow global built-in parsers for THAT tenant ONLY without
    /// triggering `builtin_collision` or mutating global `by_name`/`by_match`.
    pub is_pipeline: bool,
    pub baseline_unmapped_keys: Option<HashSet<String>>,
    /// Optional per-parser override for reservoir warmup event count (`None` uses registry default).
    pub baseline_warmup_events: Option<usize>,
    /// Explicitly authorizes an `auto_forged: true` tenant-scoped repair of an existing built-in
    /// parser (`tenant_scope: Some(tid)`) to live in `by_tenant_name`/`by_tenant_match` ONLY for
    /// `tid`, without mutating global `by_name`/`by_match` (NEW-P0-1).
    ///
    /// MUST stay `false` for all non-repair auto-forged parser creations/promotions so `P0-4`
    /// built-in collision protection remains strictly enforced.
    pub allow_tenant_builtin_override: bool,
    /// Enable automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) on events produced by this parser.
    pub ocsf_auto_normalize: bool,
}

/// Rolling per-parser schema-drift telemetry snapshot exposed by [`ParserRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserDriftSnapshot {
    pub parser_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<String>,
    pub auto_forged: bool,
    pub total_events: u64,
    pub base_event_fallbacks: u64,
    pub unmapped_key_spike_events: u64,
    /// Active sliding-window fallback ratio (1h window preferred, else 24h window).
    pub fallback_ratio: f64,
    /// Active sliding-window novel-unmapped-key spike ratio (1h window preferred, else 24h window).
    pub unmapped_spike_ratio: f64,
    pub baseline_initialized: bool,
    pub baseline_unmapped_keys: Vec<String>,
    pub novel_unmapped_keys: Vec<String>,
    /// Ring buffer (up to [`MAX_DRIFT_SAMPLES`] = 20) of raw novel-unmapped-key spike log lines
    /// (falls back to `fallback_samples` only when no unmapped-spike lines are buffered, for
    /// backward compatibility with older control-plane callers).
    pub unmapped_key_spike_samples: Vec<String>,
    /// Dedicated ring buffer (up to [`MAX_DRIFT_SAMPLES`] = 20) of true parse-fallback log lines
    /// (kept separate from `unmapped_key_spike_samples` so fallback and unmapped-key drift
    /// samples never contaminate each other).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_samples: Vec<String>,
    /// Epoch milliseconds of the last event observed by this parser's sliding drift windows
    /// (`None` when no events have been recorded yet or on legacy snapshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_ms: Option<i64>,
    /// Sliding 1-hour window event count (60 x 1-minute buckets).
    #[serde(default)]
    pub window_1h_events: u64,
    /// Sliding 1-hour window Base Event fallback count.
    #[serde(default)]
    pub window_1h_fallbacks: u64,
    /// Sliding 1-hour window novel-unmapped-key spike count.
    #[serde(default)]
    pub window_1h_spikes: u64,
    /// Sliding 24-hour window event count (24 x 1-hour buckets).
    #[serde(default)]
    pub window_24h_events: u64,
    /// Sliding 24-hour window Base Event fallback count.
    #[serde(default)]
    pub window_24h_fallbacks: u64,
    /// Sliding 24-hour window novel-unmapped-key spike count.
    #[serde(default)]
    pub window_24h_spikes: u64,
    /// Configured reservoir warmup target for this parser.
    #[serde(default = "default_warmup_target")]
    pub warmup_target: usize,
    /// Number of warmup events observed so far (capped at `warmup_target`).
    #[serde(default)]
    pub warmup_events_seen: usize,
}

impl ParserInfo {
    pub fn primary_source_type(&self) -> &str {
        self.match_values
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| strip_ocsf_suffix_ci(&self.name).unwrap_or(&self.name))
    }
}

/// Record of a parser YAML that failed to parse or compile during directory load.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileFailure {
    pub path: String,
    pub name: String,
    pub error: String,
}

/// Summary returned by [`ParserRegistry::load_from_dir`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadReport {
    pub total_found: usize,
    pub compiled_ok: usize,
    pub failures: Vec<CompileFailure>,
    pub compile_elapsed_ms: u64,
}

/// Error returned when a single incoming event exceeds [`DirtyDataPolicy::max_event_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OversizeEventError {
    pub event_bytes: usize,
    pub max_event_bytes: usize,
}

impl std::fmt::Display for OversizeEventError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "event payload size {} bytes exceeds max_event_bytes limit of {} bytes",
            self.event_bytes, self.max_event_bytes
        )
    }
}

impl std::error::Error for OversizeEventError {}

/// Snapshot of runtime counters exposed by [`ParserRegistry::stats`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryStats {
    pub total_events: u64,
    pub direct_ocsf_events: u64,
    pub vrl_events: u64,
    pub unknown_events: u64,
    pub vrl_error_events: u64,
    pub parsers_loaded: usize,
    pub per_parser_counts: BTreeMap<String, u64>,
    pub unknown_quarantine_fingerprints: usize,
    pub unknown_quarantined_events: u64,
    pub hot_reload_gen: u64,
    /// Events whose `event_time_ms` was clamped to `ingest_time_ms` due to future/past clock skew.
    #[serde(default)]
    pub clock_skew_clamped_events: u64,
    /// Individual events rejected at ingest because they exceeded `max_event_bytes`.
    #[serde(default)]
    pub oversize_rejected_events: u64,
    /// Accepted events whose `raw_data` (or oversized `message`) was truncated to `max_raw_data_bytes`.
    #[serde(default)]
    pub raw_data_truncated_events: u64,
    /// R2 D7: events whose VRL run took longer than the slow threshold.
    #[serde(default)]
    pub vrl_slow_events: u64,
    /// R2 D7: events kept raw in quarantine because their parser's slow-VRL breaker was open.
    #[serde(default)]
    pub vrl_breaker_skipped_events: u64,
    /// R2 D7: times a parser's slow-VRL breaker opened.
    #[serde(default)]
    pub vrl_breaker_trips: u64,
    /// Events intentionally discarded by a pipeline `filter` or `sample` step (`. = []` / `null`).
    #[serde(default)]
    pub pipeline_dropped_events: u64,
}

/// Outcome of parsing a single raw event through [`ParserRegistry`].
#[derive(Debug, Clone)]
pub enum PipelineParseOutcome {
    /// Parsed (or quarantined) OCSF record ready to be indexed.
    Record(OcsfRecord),
    /// Event was intentionally discarded by a pipeline `filter` or `sample` step (`. = []` or `null`).
    Dropped,
}

#[derive(Debug, Clone, Copy)]
struct DriftWindowBucket {
    bucket_id: i64,
    total: u64,
    fallbacks: u64,
    spikes: u64,
}

impl Default for DriftWindowBucket {
    fn default() -> Self {
        Self {
            bucket_id: i64::MIN,
            total: 0,
            fallbacks: 0,
            spikes: 0,
        }
    }
}

struct SlidingDriftWindows {
    last_observed_ms: i64,
    buckets_1h: [DriftWindowBucket; WINDOW_1H_BUCKETS],
    buckets_24h: [DriftWindowBucket; WINDOW_24H_BUCKETS],
}

impl Default for SlidingDriftWindows {
    fn default() -> Self {
        Self {
            last_observed_ms: i64::MIN,
            buckets_1h: [DriftWindowBucket::default(); WINDOW_1H_BUCKETS],
            buckets_24h: [DriftWindowBucket::default(); WINDOW_24H_BUCKETS],
        }
    }
}

impl SlidingDriftWindows {
    fn record(&mut self, ts_ms: i64, total_inc: u64, fallback_inc: u64, spike_inc: u64) {
        if self.last_observed_ms == i64::MIN || ts_ms > self.last_observed_ms {
            self.last_observed_ms = ts_ms;
        }

        let min_id = ts_ms.div_euclid(BUCKET_1M_MS);
        let min_slot = min_id.rem_euclid(WINDOW_1H_BUCKETS as i64) as usize;
        let b1 = &mut self.buckets_1h[min_slot];
        if min_id > b1.bucket_id {
            *b1 = DriftWindowBucket {
                bucket_id: min_id,
                total: total_inc,
                fallbacks: fallback_inc,
                spikes: spike_inc,
            };
        } else if min_id == b1.bucket_id {
            b1.total = b1.total.saturating_add(total_inc);
            b1.fallbacks = b1.fallbacks.saturating_add(fallback_inc);
            b1.spikes = b1.spikes.saturating_add(spike_inc);
        }

        let hr_id = ts_ms.div_euclid(BUCKET_1H_MS);
        let hr_slot = hr_id.rem_euclid(WINDOW_24H_BUCKETS as i64) as usize;
        let b24 = &mut self.buckets_24h[hr_slot];
        if hr_id > b24.bucket_id {
            *b24 = DriftWindowBucket {
                bucket_id: hr_id,
                total: total_inc,
                fallbacks: fallback_inc,
                spikes: spike_inc,
            };
        } else if hr_id == b24.bucket_id {
            b24.total = b24.total.saturating_add(total_inc);
            b24.fallbacks = b24.fallbacks.saturating_add(fallback_inc);
            b24.spikes = b24.spikes.saturating_add(spike_inc);
        }
    }

    fn totals_1h(&self, now_ms: i64) -> (u64, u64, u64) {
        if self.last_observed_ms == i64::MIN {
            return (0, 0, 0);
        }
        // Anchor on wall-clock `now_ms` (clamped at `last_observed_ms` to tolerate minor future
        // clock skew) so idle parsers decay cleanly after 1 hour instead of staying frozen.
        let anchor = now_ms.max(self.last_observed_ms).div_euclid(BUCKET_1M_MS);
        let cutoff = anchor - (WINDOW_1H_BUCKETS as i64 - 1);
        let mut total = 0u64;
        let mut fallbacks = 0u64;
        let mut spikes = 0u64;
        for b in &self.buckets_1h {
            if b.bucket_id >= cutoff && b.bucket_id <= anchor {
                total = total.saturating_add(b.total);
                fallbacks = fallbacks.saturating_add(b.fallbacks);
                spikes = spikes.saturating_add(b.spikes);
            }
        }
        (total, fallbacks, spikes)
    }

    fn totals_24h(&self, now_ms: i64) -> (u64, u64, u64) {
        if self.last_observed_ms == i64::MIN {
            return (0, 0, 0);
        }
        let anchor = now_ms.max(self.last_observed_ms).div_euclid(BUCKET_1H_MS);
        let cutoff = anchor - (WINDOW_24H_BUCKETS as i64 - 1);
        let mut total = 0u64;
        let mut fallbacks = 0u64;
        let mut spikes = 0u64;
        for b in &self.buckets_24h {
            if b.bucket_id >= cutoff && b.bucket_id <= anchor {
                total = total.saturating_add(b.total);
                fallbacks = fallbacks.saturating_add(b.fallbacks);
                spikes = spikes.saturating_add(b.spikes);
            }
        }
        (total, fallbacks, spikes)
    }

    /// Add another copy's counts. In each slot the newer bucket wins, as in [`Self::record`].
    fn merge(&mut self, other: &Self) {
        self.last_observed_ms = self.last_observed_ms.max(other.last_observed_ms);
        let mine = self.buckets_1h.iter_mut().chain(&mut self.buckets_24h);
        for (a, b) in mine.zip(other.buckets_1h.iter().chain(&other.buckets_24h)) {
            if b.bucket_id > a.bucket_id {
                *a = *b;
            } else if b.bucket_id == a.bucket_id {
                a.total = a.total.saturating_add(b.total);
                a.fallbacks = a.fallbacks.saturating_add(b.fallbacks);
                a.spikes = a.spikes.saturating_add(b.spikes);
            }
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// [`SlidingDriftWindows`] split by thread (NAN-6178): every parsed event updates it, and one lock
/// for all of them was the most contended in the server. Merged when read, so the totals are
/// exactly those of a single copy.
#[derive(Default)]
struct StripedDriftWindows([Mutex<SlidingDriftWindows>; 4]);

impl StripedDriftWindows {
    fn record(&self, ts_ms: i64, total_inc: u64, fallback_inc: u64, spike_inc: u64) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        thread_local! {
            static STRIPE: usize = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        self.0[STRIPE.with(|s| s % self.0.len())]
            .lock()
            .expect("drift windows lock poisoned")
            .record(ts_ms, total_inc, fallback_inc, spike_inc);
    }

    fn merged(&self) -> SlidingDriftWindows {
        let mut all = SlidingDriftWindows::default();
        for stripe in &self.0 {
            all.merge(&stripe.lock().expect("drift windows lock poisoned"));
        }
        all
    }

    fn reset(&self) {
        for stripe in &self.0 {
            stripe.lock().expect("drift windows lock poisoned").reset();
        }
    }
}

struct WarmupReservoir {
    seen: u64,
    rng_state: u64,
    slots: Vec<Vec<String>>,
}

impl WarmupReservoir {
    fn new() -> Self {
        Self {
            seen: 0,
            rng_state: 0x9E37_79B9_7F4A_7C15,
            slots: Vec::with_capacity(WARMUP_RESERVOIR_CAPACITY),
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        // SplitMix64 deterministic PRNG for Algorithm R reservoir sampling.
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn observe(&mut self, keys: Vec<String>) {
        self.seen += 1;
        if self.slots.len() < WARMUP_RESERVOIR_CAPACITY {
            self.slots.push(keys);
        } else {
            let idx = (self.next_u64() % self.seen) as usize;
            if idx < WARMUP_RESERVOIR_CAPACITY {
                self.slots[idx] = keys;
            }
        }
    }

    fn drain_union_keys(&mut self) -> HashSet<String> {
        let mut out = HashSet::new();
        for slot in self.slots.drain(..) {
            for k in slot {
                if out.len() >= MAX_TRACKED_BASELINE_KEYS {
                    return out;
                }
                out.insert(k);
            }
        }
        out
    }

    fn clear(&mut self) {
        self.seen = 0;
        self.slots.clear();
    }
}

fn is_truthy_parse_fallback_marker(val: &JsonValue) -> bool {
    match val {
        JsonValue::Bool(b) => *b,
        JsonValue::Number(n) => n
            .as_i64()
            .map(|i| i != 0)
            .or_else(|| n.as_u64().map(|u| u != 0))
            .or_else(|| n.as_f64().map(|f| f != 0.0 && !f.is_nan()))
            .unwrap_or(false),
        JsonValue::String(s) => {
            let trimmed = s.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("false")
                && !trimmed.eq_ignore_ascii_case("null")
                && trimmed != "0"
        }
        _ => false,
    }
}

fn has_truthy_parse_fallback(payload: &JsonValue) -> bool {
    if payload
        .get("unmapped")
        .and_then(JsonValue::as_object)
        .and_then(|u| u.get("parse_fallback"))
        .is_some_and(is_truthy_parse_fallback_marker)
    {
        return true;
    }
    payload
        .get("unmapped.parse_fallback")
        .is_some_and(is_truthy_parse_fallback_marker)
}

/// Distinguish a genuine parse failure / fallback from an intentional OCSF Base Event
/// (`class_uid == 0`) emitted cleanly by a parser for non-security operational logs.
///
/// Built-in parsers (`nano-platform-api_ocsf`, `nano_operational`, `syslog`, etc.) intentionally
/// emit `class_uid == 0` with e.g. `metadata.event_code == "application_log"` and reserve
/// `unmapped.parse_fallback`, `metadata.event_code == "unparsed"`, VRL error, or `payload.is_none()`
/// for real fallbacks.
fn is_base_event_parse_fallback(
    class_uid: u32,
    payload: Option<&JsonValue>,
    allows_base_event: bool,
) -> bool {
    let Some(p) = payload else {
        return true;
    };
    // Explicit `unmapped.parse_fallback` marker ALWAYS wins (even when class_uid != 0 or
    // router fallback preserved real event time via `_hoisted_time_ms`).
    if has_truthy_parse_fallback(p) {
        return true;
    }
    if class_uid != 0 {
        return false;
    }
    let event_code = p
        .get("metadata")
        .and_then(|m| m.get("event_code"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if event_code.is_some_and(|c| c.eq_ignore_ascii_case("unparsed")) {
        return true;
    }
    if let Some(um) = p.get("unmapped").and_then(JsonValue::as_object) {
        if um.contains_key("_vrl_error") || um.contains_key("_fingerprint") {
            return true;
        }
    }
    if event_code.is_some() {
        return false;
    }
    if allows_base_event {
        let has_time = p
            .get("time")
            .and_then(JsonValue::as_i64)
            .is_some_and(|t| t > 0);
        let has_msg = p
            .get("message")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        return !(has_time || has_msg);
    }
    true
}

/// Global retained-bytes budget across all parser drift sample ring buffers (`NEW-P2-03`).
///
/// Hot path (when retained bytes < max) is a single lock-free atomic CAS. When saturated,
/// oldest buffered drift samples are evicted FIFO across all active counters without ever
/// holding two locks at once.
struct DriftSampleBudget {
    retained_bytes: AtomicUsize,
    max_bytes: AtomicUsize,
    eviction_queue: Mutex<VecDeque<Weak<ParserDriftCounters>>>,
}

fn atomic_saturating_sub(atom: &AtomicUsize, delta: usize) {
    if delta == 0 {
        return;
    }
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

impl DriftSampleBudget {
    fn from_env() -> Self {
        let max_bytes = std::env::var(ENV_DRIFT_MAX_SAMPLE_BYTES)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_DRIFT_MAX_TOTAL_SAMPLE_BYTES);
        Self::new(max_bytes)
    }

    fn new(max_bytes: usize) -> Self {
        Self {
            retained_bytes: AtomicUsize::new(0),
            max_bytes: AtomicUsize::new(max_bytes.max(1)),
            eviction_queue: Mutex::new(VecDeque::new()),
        }
    }

    fn max_bytes(&self) -> usize {
        self.max_bytes.load(Ordering::Relaxed)
    }

    fn set_max_bytes(&self, max_bytes: usize) {
        self.max_bytes.store(max_bytes.max(1), Ordering::Relaxed);
    }

    fn retained_bytes(&self) -> usize {
        self.retained_bytes.load(Ordering::Relaxed)
    }

    fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let max = self.max_bytes.load(Ordering::Relaxed);
        let mut cur = self.retained_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > max {
                return false;
            }
            match self.retained_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        atomic_saturating_sub(&self.retained_bytes, bytes);
    }

    fn add_unchecked(&self, bytes: usize) {
        if bytes > 0 {
            self.retained_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn note_nonempty(&self, counter: &Arc<ParserDriftCounters>) {
        if !counter.queued_for_eviction.swap(true, Ordering::AcqRel) {
            if let Ok(mut q) = self.eviction_queue.lock() {
                q.push_back(Arc::downgrade(counter));
            }
        }
    }

    /// Reserve `bytes` within the global drift sample budget, evicting oldest buffered drift
    /// samples across counters if needed. Never holds `eviction_queue` while touching any
    /// counter's sample mutex.
    fn reserve_or_evict(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        if bytes > self.max_bytes.load(Ordering::Relaxed) {
            return false;
        }
        if self.try_reserve(bytes) {
            return true;
        }
        // Bound eviction iterations so contention cannot spin forever.
        for _ in 0..1_024 {
            let weak_opt = {
                let Ok(mut q) = self.eviction_queue.lock() else {
                    break;
                };
                q.pop_front()
            };
            let Some(weak) = weak_opt else {
                break;
            };
            let Some(counter) = weak.upgrade() else {
                continue;
            };
            let (freed, still_nonempty) = counter.evict_one_oldest_sample();
            if still_nonempty {
                if let Ok(mut q) = self.eviction_queue.lock() {
                    q.push_back(weak);
                }
            } else {
                counter.queued_for_eviction.store(false, Ordering::Release);
            }
            if freed > 0 && self.try_reserve(bytes) {
                return true;
            }
        }
        self.try_reserve(bytes)
    }
}

struct ParserDriftCounters {
    total_events: AtomicU64,
    base_event_fallbacks: AtomicU64,
    unmapped_key_spike_events: AtomicU64,
    allows_base_event: AtomicBool,
    baseline_initialized: AtomicBool,
    baseline_warmup_count: AtomicUsize,
    warmup_target: usize,
    warmup_reservoir: Mutex<WarmupReservoir>,
    windows: StripedDriftWindows,
    /// Wait-free lock-free snapshot of baseline unmapped keys for hot-path reads (`NAN-6235`).
    baseline_unmapped_keys: ArcSwap<HashSet<String>>,
    /// Serializes cold-path baseline mutations (`warmup`, `set_baseline`, `scrub_for_gdpr`).
    baseline_write_lock: Mutex<()>,
    novel_unmapped_keys: RwLock<BTreeSet<String>>,
    unmapped_samples: Mutex<VecDeque<String>>,
    fallback_samples: Mutex<VecDeque<String>>,
    /// Rate-limit timestamp (epoch ms) for replacing already-full drift sample rings so
    /// drifting oversized-JSON streams do not re-compact every event on the hot path (`Fable P1-4`).
    last_unmapped_replace_ms: AtomicI64,
    last_fallback_replace_ms: AtomicI64,
    budget: Arc<DriftSampleBudget>,
    own_sample_bytes: AtomicUsize,
    queued_for_eviction: AtomicBool,
}

impl Drop for ParserDriftCounters {
    fn drop(&mut self) {
        let rem = self.own_sample_bytes.swap(0, Ordering::AcqRel);
        self.budget.release(rem);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DriftRecordOutcome {
    fallback: bool,
    unmapped_spike: bool,
}

impl ParserDriftCounters {
    #[cfg(test)]
    fn new(baseline: Option<HashSet<String>>, warmup_target: usize) -> Self {
        Self::new_with_budget(
            baseline,
            warmup_target,
            false,
            Arc::new(DriftSampleBudget::new(DEFAULT_DRIFT_MAX_TOTAL_SAMPLE_BYTES)),
        )
    }

    #[cfg(test)]
    fn new_with_base_event(
        baseline: Option<HashSet<String>>,
        warmup_target: usize,
        allows_base_event: bool,
    ) -> Self {
        Self::new_with_budget(
            baseline,
            warmup_target,
            allows_base_event,
            Arc::new(DriftSampleBudget::new(DEFAULT_DRIFT_MAX_TOTAL_SAMPLE_BYTES)),
        )
    }

    fn new_with_budget(
        baseline: Option<HashSet<String>>,
        warmup_target: usize,
        allows_base_event: bool,
        budget: Arc<DriftSampleBudget>,
    ) -> Self {
        let target = warmup_target.max(1);
        let (initialized, keys) = match baseline {
            Some(set) => (
                true,
                set.into_iter()
                    .filter(|k| !k.starts_with('_'))
                    .take(MAX_TRACKED_BASELINE_KEYS)
                    .collect(),
            ),
            None => (false, HashSet::new()),
        };
        Self {
            total_events: AtomicU64::new(0),
            base_event_fallbacks: AtomicU64::new(0),
            unmapped_key_spike_events: AtomicU64::new(0),
            allows_base_event: AtomicBool::new(allows_base_event),
            baseline_initialized: AtomicBool::new(initialized),
            baseline_warmup_count: AtomicUsize::new(if initialized { target } else { 0 }),
            warmup_target: target,
            warmup_reservoir: Mutex::new(WarmupReservoir::new()),
            windows: StripedDriftWindows::default(),
            baseline_unmapped_keys: ArcSwap::from_pointee(keys),
            baseline_write_lock: Mutex::new(()),
            novel_unmapped_keys: RwLock::new(BTreeSet::new()),
            unmapped_samples: Mutex::new(VecDeque::with_capacity(MAX_DRIFT_SAMPLES)),
            fallback_samples: Mutex::new(VecDeque::with_capacity(MAX_DRIFT_SAMPLES)),
            last_unmapped_replace_ms: AtomicI64::new(0),
            last_fallback_replace_ms: AtomicI64::new(0),
            budget,
            own_sample_bytes: AtomicUsize::new(0),
            queued_for_eviction: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    fn record_outcome(&self, raw: &str, class_uid: u32, payload: Option<&JsonValue>, ts_ms: i64) -> DriftRecordOutcome {
        self.record_outcome_inner(Some(raw), None, class_uid, payload, ts_ms)
    }

    fn insert_baseline_keys<I>(&self, keys: I)
    where
        I: IntoIterator<Item = String>,
    {
        let _write = self
            .baseline_write_lock
            .lock()
            .expect("drift baseline lock poisoned");
        let current = self.baseline_unmapped_keys.load();
        if current.len() >= MAX_TRACKED_BASELINE_KEYS {
            return;
        }
        let mut to_add: Vec<String> = Vec::new();
        for k in keys {
            if current.len() + to_add.len() >= MAX_TRACKED_BASELINE_KEYS {
                break;
            }
            if !current.contains(&k) && !to_add.contains(&k) {
                to_add.push(k);
            }
        }
        if to_add.is_empty() {
            return;
        }
        let mut next = (**current).clone();
        for k in to_add {
            if next.len() >= MAX_TRACKED_BASELINE_KEYS {
                break;
            }
            next.insert(k);
        }
        self.baseline_unmapped_keys.store(Arc::new(next));
    }

    fn record_novel_keys_and_sample(
        &self,
        novel: Vec<String>,
        raw_line: &str,
        ts_ms: i64,
        self_arc: Option<&Arc<Self>>,
    ) {
        {
            let mut seen = self
                .novel_unmapped_keys
                .write()
                .expect("drift novel keys lock poisoned");
            for k in novel {
                if seen.len() >= MAX_TRACKED_NOVEL_KEYS {
                    break;
                }
                seen.insert(k);
            }
        }
        self.push_unmapped_sample(raw_line, ts_ms, self_arc);
    }

    /// Update strictly numeric counters and sliding windows WITHOUT learning tenant payload keys
    /// into `baseline_unmapped_keys`/`warmup_reservoir` and WITHOUT storing raw lines or novel
    /// keys (`P0-08`: shared global built-in parsers must NEVER retain tenant-derived strings).
    fn record_outcome_counters_only_prechecked(
        &self,
        is_fallback: bool,
        unmapped_obj: Option<&Map<String, JsonValue>>,
        ts_ms: i64,
    ) -> DriftRecordOutcome {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        if is_fallback {
            self.base_event_fallbacks.fetch_add(1, Ordering::Relaxed);
            self.windows.record(ts_ms, 1, 1, 0);
            return DriftRecordOutcome {
                fallback: true,
                unmapped_spike: false,
            };
        }
        // Only evaluate numeric unmapped-key spikes against STATIC parser metadata baseline
        // (never learn payload keys from live tenant traffic into shared global state!).
        let has_novel = if self.baseline_initialized.load(Ordering::Acquire) {
            unmapped_obj.is_some_and(|map| {
                if map.is_empty() {
                    return false;
                }
                let base = self.baseline_unmapped_keys.load();
                map.keys()
                    .any(|k| !k.starts_with('_') && !base.contains(truncate_drift_key_str(k)))
            })
        } else {
            false
        };
        if has_novel {
            self.unmapped_key_spike_events
                .fetch_add(1, Ordering::Relaxed);
            self.windows.record(ts_ms, 1, 0, 1);
            DriftRecordOutcome {
                fallback: false,
                unmapped_spike: true,
            }
        } else {
            self.windows.record(ts_ms, 1, 0, 0);
            DriftRecordOutcome::default()
        }
    }

    #[cfg(test)]
    fn record_outcome_inner(
        &self,
        raw: Option<&str>,
        self_arc: Option<&Arc<Self>>,
        class_uid: u32,
        payload: Option<&JsonValue>,
        ts_ms: i64,
    ) -> DriftRecordOutcome {
        let allows_base = self.allows_base_event.load(Ordering::Relaxed);
        let is_fallback = is_base_event_parse_fallback(class_uid, payload, allows_base);
        let unmapped_obj = (!is_fallback)
            .then(|| {
                payload
                    .and_then(|p| p.get("unmapped"))
                    .and_then(JsonValue::as_object)
            })
            .flatten();
        self.record_outcome_inner_prechecked(raw, self_arc, is_fallback, unmapped_obj, ts_ms)
    }

    fn record_outcome_inner_prechecked(
        &self,
        raw: Option<&str>,
        self_arc: Option<&Arc<Self>>,
        is_fallback: bool,
        unmapped_obj: Option<&Map<String, JsonValue>>,
        ts_ms: i64,
    ) -> DriftRecordOutcome {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        if is_fallback {
            self.base_event_fallbacks.fetch_add(1, Ordering::Relaxed);
            self.windows.record(ts_ms, 1, 1, 0);
            if let Some(raw_line) = raw {
                self.push_fallback_sample(raw_line, ts_ms, self_arc);
            }
            return DriftRecordOutcome {
                fallback: true,
                unmapped_spike: false,
            };
        }

        if !self.baseline_initialized.load(Ordering::Acquire) {
            let event_keys: Vec<String> = unmapped_obj
                .map(|map| {
                    map.keys()
                        .filter(|k| !k.starts_with('_'))
                        .take(MAX_TRACKED_BASELINE_KEYS)
                        .map(|k| truncate_drift_key(k))
                        .collect()
                })
                .unwrap_or_default();

            let mut reservoir = self
                .warmup_reservoir
                .lock()
                .expect("drift warmup reservoir lock poisoned");
            reservoir.observe(event_keys.clone());

            if !event_keys.is_empty() {
                self.insert_baseline_keys(event_keys);
            }

            let seen = self.baseline_warmup_count.fetch_add(1, Ordering::AcqRel) + 1;
            if seen >= self.warmup_target {
                let sampled_keys = reservoir.drain_union_keys();
                drop(reservoir);
                if !sampled_keys.is_empty() {
                    self.insert_baseline_keys(sampled_keys);
                }
                self.baseline_initialized.store(true, Ordering::Release);
            }
            self.windows.record(ts_ms, 1, 0, 0);
            return DriftRecordOutcome::default();
        }

        let Some(map) = unmapped_obj else {
            self.windows.record(ts_ms, 1, 0, 0);
            return DriftRecordOutcome::default();
        };
        if map.is_empty() {
            self.windows.record(ts_ms, 1, 0, 0);
            return DriftRecordOutcome::default();
        }

        let base = self.baseline_unmapped_keys.load();
        let has_novel = map
            .keys()
            .any(|k| !k.starts_with('_') && !base.contains(truncate_drift_key_str(k)));

        if has_novel {
            self.unmapped_key_spike_events
                .fetch_add(1, Ordering::Relaxed);
            self.windows.record(ts_ms, 1, 0, 1);
            if let Some(raw_line) = raw {
                let novel: Vec<String> = map
                    .keys()
                    .filter(|k| !k.starts_with('_'))
                    .map(|k| truncate_drift_key_str(k))
                    .filter(|k| !base.contains(*k))
                    .take(MAX_TRACKED_NOVEL_KEYS)
                    .map(str::to_owned)
                    .collect();
                self.record_novel_keys_and_sample(novel, raw_line, ts_ms, self_arc);
            }
            DriftRecordOutcome {
                fallback: false,
                unmapped_spike: true,
            }
        } else {
            self.windows.record(ts_ms, 1, 0, 0);
            DriftRecordOutcome::default()
        }
    }

    fn record_historical_bulk(&self, total: u64, fallbacks: u64, spikes: u64, ts_ms: i64) {
        self.total_events.fetch_add(total, Ordering::Relaxed);
        self.base_event_fallbacks
            .fetch_add(fallbacks, Ordering::Relaxed);
        self.unmapped_key_spike_events
            .fetch_add(spikes, Ordering::Relaxed);
        self.windows.record(ts_ms, total, fallbacks, spikes);
    }

    fn evict_one_oldest_sample(&self) -> (usize, bool) {
        let mut freed = 0usize;
        if let Ok(mut buf) = self.fallback_samples.try_lock() {
            if let Some(old) = buf.pop_front() {
                freed = old.len();
            }
        }
        if freed == 0 {
            if let Ok(mut buf) = self.unmapped_samples.try_lock() {
                if let Some(old) = buf.pop_front() {
                    freed = old.len();
                }
            }
        }
        if freed > 0 {
            atomic_saturating_sub(&self.own_sample_bytes, freed);
            self.budget.release(freed);
        }
        let still_nonempty = self.own_sample_bytes.load(Ordering::Acquire) > 0;
        (freed, still_nonempty)
    }

    fn push_sample_into(
        &self,
        ring: &Mutex<VecDeque<String>>,
        last_replace_ms: &AtomicI64,
        ts_ms: i64,
        raw: &str,
        self_arc: Option<&Arc<Self>>,
    ) {
        /// Minimum interval between replacing entries in an already-full drift sample ring
        /// so high-rate drifting streams do not re-compact oversized JSON on every event (`Fable P1-4`).
        const DRIFT_SAMPLE_REPLACE_INTERVAL_MS: i64 = 5_000;

        // Fable P1-4 + R2 P3: rate-limit whenever the ring is already full OR after a recent
        // budget reservation failure (`last_replace_ms > 0`) so high-rate drifting streams do
        // not re-compact oversized JSON on every event.
        let (ring_full, oldest_len) = {
            let buf = ring.lock().expect("drift samples lock poisoned");
            (
                buf.len() >= MAX_DRIFT_SAMPLES,
                buf.front().map(String::len).unwrap_or(0),
            )
        };
        let prev = last_replace_ms.load(Ordering::Acquire);
        if prev > 0 && ts_ms.saturating_sub(prev) < DRIFT_SAMPLE_REPLACE_INTERVAL_MS {
            return;
        }
        if ring_full {
            if last_replace_ms
                .compare_exchange(prev, ts_ms.max(1), Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        }

        let sample = truncate_drift_sample(raw);
        let new_len = sample.len();
        if new_len > self.budget.max_bytes() {
            last_replace_ms.store(ts_ms.max(1), Ordering::Release);
            return;
        }

        // Reserve any incremental bytes BEFORE popping the oldest sample so a failed
        // reserve never loses an existing buffered drift sample (`Fable R2 P3`).
        let mut pre_reserved = 0usize;
        if ring_full {
            if new_len > oldest_len {
                let delta = new_len - oldest_len;
                if !self.budget.reserve_or_evict(delta) {
                    last_replace_ms.store(ts_ms.max(1), Ordering::Release);
                    return;
                }
                pre_reserved = delta;
            }
        } else if !self.budget.reserve_or_evict(new_len) {
            last_replace_ms.store(ts_ms.max(1), Ordering::Release);
            return;
        } else {
            pre_reserved = new_len;
        }

        let mut need_full_reserve: Option<String> = None;
        {
            let mut buf = ring.lock().expect("drift samples lock poisoned");
            if buf.len() >= MAX_DRIFT_SAMPLES {
                let actual_old_len = buf.front().map(String::len).unwrap_or(0);
                if actual_old_len.saturating_add(pre_reserved) >= new_len {
                    if let Some(old) = buf.pop_front() {
                        let old_len = old.len();
                        let excess = old_len.saturating_add(pre_reserved) - new_len;
                        if excess > 0 {
                            self.budget.release(excess);
                        }
                        if new_len >= old_len {
                            self.own_sample_bytes
                                .fetch_add(new_len - old_len, Ordering::AcqRel);
                        } else {
                            atomic_saturating_sub(&self.own_sample_bytes, old_len - new_len);
                        }
                        buf.push_back(sample);
                    }
                } else {
                    // Concurrent eviction replaced `front` with a smaller sample while we
                    // dropped the lock; release our partial delta and preserve existing samples.
                    if pre_reserved > 0 {
                        self.budget.release(pre_reserved);
                    }
                    last_replace_ms.store(ts_ms.max(1), Ordering::Release);
                    return;
                }
            } else if pre_reserved >= new_len {
                if pre_reserved > new_len {
                    self.budget.release(pre_reserved - new_len);
                }
                buf.push_back(sample);
                self.own_sample_bytes.fetch_add(new_len, Ordering::AcqRel);
            } else {
                // Ring shrank concurrently while we only held `delta < new_len`.
                if pre_reserved > 0 {
                    self.budget.release(pre_reserved);
                }
                need_full_reserve = Some(sample);
            }
        }

        if let Some(sample) = need_full_reserve {
            if !self.budget.reserve_or_evict(new_len) {
                last_replace_ms.store(ts_ms.max(1), Ordering::Release);
                return;
            }
            let mut buf = ring.lock().expect("drift samples lock poisoned");
            while buf.len() >= MAX_DRIFT_SAMPLES {
                if let Some(old) = buf.pop_front() {
                    let old_len = old.len();
                    atomic_saturating_sub(&self.own_sample_bytes, old_len);
                    self.budget.release(old_len);
                }
            }
            buf.push_back(sample);
            self.own_sample_bytes.fetch_add(new_len, Ordering::AcqRel);
        }
        if let Some(arc) = self_arc {
            self.budget.note_nonempty(arc);
        }
    }

    fn push_unmapped_sample(&self, raw: &str, ts_ms: i64, self_arc: Option<&Arc<Self>>) {
        self.push_sample_into(
            &self.unmapped_samples,
            &self.last_unmapped_replace_ms,
            ts_ms,
            raw,
            self_arc,
        );
    }

    fn push_fallback_sample(&self, raw: &str, ts_ms: i64, self_arc: Option<&Arc<Self>>) {
        self.push_sample_into(
            &self.fallback_samples,
            &self.last_fallback_replace_ms,
            ts_ms,
            raw,
            self_arc,
        );
    }

    fn scrub_for_gdpr(
        &self,
        tenant_id: &str,
        scrub: &dyn Fn(&str, &mut String) -> bool,
    ) -> usize {
        let mut count = 0usize;
        for ring in [&self.unmapped_samples, &self.fallback_samples] {
            let Ok(mut buf) = ring.lock() else { continue };
            let old_bytes: usize = buf.iter().map(String::len).sum();
            let mut ring_changed = false;
            for sample in buf.iter_mut() {
                if scrub(tenant_id, sample) {
                    count += 1;
                    ring_changed = true;
                }
            }
            if ring_changed {
                let new_bytes: usize = buf.iter().map(String::len).sum();
                if new_bytes >= old_bytes {
                    let diff = new_bytes - old_bytes;
                    self.own_sample_bytes.fetch_add(diff, Ordering::AcqRel);
                    self.budget.add_unchecked(diff);
                } else {
                    let diff = old_bytes - new_bytes;
                    atomic_saturating_sub(&self.own_sample_bytes, diff);
                    self.budget.release(diff);
                }
            }
        }
        if let Ok(mut novel) = self.novel_unmapped_keys.write() {
            let mut updated = BTreeSet::new();
            let mut changed = false;
            for mut k in std::mem::take(&mut *novel) {
                if scrub(tenant_id, &mut k) {
                    count += 1;
                    changed = true;
                }
                updated.insert(k);
            }
            *novel = updated;
            let _ = changed;
        }
        if let Ok(_write) = self.baseline_write_lock.lock() {
            let base = self.baseline_unmapped_keys.load();
            let mut updated = HashSet::with_capacity(base.len());
            let mut changed = false;
            for k in base.iter() {
                let mut cloned = k.clone();
                if scrub(tenant_id, &mut cloned) {
                    count += 1;
                    changed = true;
                }
                updated.insert(cloned);
            }
            if changed {
                self.baseline_unmapped_keys.store(Arc::new(updated));
            }
        }
        if let Ok(mut res) = self.warmup_reservoir.lock() {
            for slot in &mut res.slots {
                for k in slot.iter_mut() {
                    if scrub(tenant_id, k) {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    fn set_baseline(&self, keys: HashSet<String>) {
        let mut next = HashSet::new();
        for k in keys
            .into_iter()
            .filter(|k| !k.starts_with('_'))
            .take(MAX_TRACKED_BASELINE_KEYS)
            .map(|k| truncate_drift_key(&k))
        {
            next.insert(k);
        }
        {
            let _write = self
                .baseline_write_lock
                .lock()
                .expect("drift baseline lock poisoned");
            self.baseline_unmapped_keys.store(Arc::new(next));
        }
        self.warmup_reservoir
            .lock()
            .expect("drift warmup reservoir lock poisoned")
            .clear();
        self.baseline_warmup_count
            .store(self.warmup_target, Ordering::Relaxed);
        self.baseline_initialized.store(true, Ordering::Release);
    }

    fn reset(&self) {
        self.total_events.store(0, Ordering::Relaxed);
        self.base_event_fallbacks.store(0, Ordering::Relaxed);
        self.unmapped_key_spike_events.store(0, Ordering::Relaxed);
        self.windows.reset();
        self.novel_unmapped_keys
            .write()
            .expect("drift novel keys lock poisoned")
            .clear();
        let mut freed = 0usize;
        {
            let mut buf = self
                .unmapped_samples
                .lock()
                .expect("drift unmapped samples lock poisoned");
            freed += buf.iter().map(String::len).sum::<usize>();
            buf.clear();
        }
        {
            let mut buf = self
                .fallback_samples
                .lock()
                .expect("drift fallback samples lock poisoned");
            freed += buf.iter().map(String::len).sum::<usize>();
            buf.clear();
        }
        let prev_own = self.own_sample_bytes.swap(0, Ordering::AcqRel);
        self.budget.release(prev_own.max(freed));
    }

    fn window_summary(&self, now_ms: i64) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64, Option<i64>, f64, f64) {
        let total = self.total_events.load(Ordering::Relaxed);
        let fallbacks = self.base_event_fallbacks.load(Ordering::Relaxed);
        let spikes = self.unmapped_key_spike_events.load(Ordering::Relaxed);
        let (
            w1h_total,
            w1h_fallbacks,
            w1h_spikes,
            w24h_total,
            w24h_fallbacks,
            w24h_spikes,
            last_observed_ms,
        ) = {
            let win = self.windows.merged();
            let (t1, f1, s1) = win.totals_1h(now_ms);
            let (t24, f24, s24) = win.totals_24h(now_ms);
            let last_obs = (win.last_observed_ms != i64::MIN).then_some(win.last_observed_ms);
            (t1, f1, s1, t24, f24, s24, last_obs)
        };
        let (eff_total, eff_fallbacks, eff_spikes) = if w1h_total > 0 {
            (w1h_total, w1h_fallbacks, w1h_spikes)
        } else if w24h_total > 0 {
            (w24h_total, w24h_fallbacks, w24h_spikes)
        } else if last_observed_ms.is_some() {
            // Sliding windows have aged past 24h while idle: decay cleanly to zero instead of
            // resurrecting stale lifetime fallback/spike ratios.
            (0, 0, 0)
        } else {
            (total, fallbacks, spikes)
        };
        let eff_denom = eff_total.max(1) as f64;
        let fallback_ratio = if eff_total == 0 {
            0.0
        } else {
            eff_fallbacks as f64 / eff_denom
        };
        let unmapped_spike_ratio = if eff_total == 0 {
            0.0
        } else {
            eff_spikes as f64 / eff_denom
        };
        (
            total,
            fallbacks,
            spikes,
            w1h_total,
            w1h_fallbacks,
            w1h_spikes,
            w24h_total,
            w24h_fallbacks,
            w24h_spikes,
            last_observed_ms,
            fallback_ratio,
            unmapped_spike_ratio,
        )
    }

    fn snapshot(
        &self,
        parser_name: &str,
        tenant_scope: Option<String>,
        auto_forged: bool,
    ) -> ParserDriftSnapshot {
        self.snapshot_at(
            parser_name,
            tenant_scope,
            auto_forged,
            chrono::Utc::now().timestamp_millis(),
        )
    }

    fn snapshot_at(
        &self,
        parser_name: &str,
        tenant_scope: Option<String>,
        auto_forged: bool,
        now_ms: i64,
    ) -> ParserDriftSnapshot {
        self.snapshot_at_with_byte_budget(parser_name, tenant_scope, auto_forged, now_ms, None)
            .expect("unbounded drift snapshot always constructs")
    }

    fn snapshot_at_with_byte_budget(
        &self,
        parser_name: &str,
        tenant_scope: Option<String>,
        auto_forged: bool,
        now_ms: i64,
        mut remaining_bytes: Option<&mut usize>,
    ) -> Option<ParserDriftSnapshot> {
        // NEW-P2-03: Check base serialized envelope budget BEFORE locking or cloning any key sets
        // or sample buffers so once remaining budget hits zero we do zero allocation work!
        if let Some(rem) = remaining_bytes.as_deref_mut() {
            let base_envelope = MIN_SNAPSHOT_JSON_ENVELOPE_BYTES
                .saturating_add(json_string_encoded_len(parser_name))
                .saturating_add(
                    tenant_scope
                        .as_deref()
                        .map_or(4, json_string_encoded_len),
                );
            if *rem < base_envelope {
                return None;
            }
            *rem -= base_envelope;
        }

        let (
            total,
            fallbacks,
            spikes,
            w1h_total,
            w1h_fallbacks,
            w1h_spikes,
            w24h_total,
            w24h_fallbacks,
            w24h_spikes,
            last_observed_ms,
            fallback_ratio,
            unmapped_spike_ratio,
        ) = self.window_summary(now_ms);

        // NEW-P2-03: Bound and budget-check `novel_unmapped_keys` and `baseline_unmapped_keys`
        // BEFORE cloning any key strings! Prioritize `novel_unmapped_keys` ahead of baseline keys.
        let mut novel_keys: Vec<String> = Vec::new();
        {
            let guard = self
                .novel_unmapped_keys
                .read()
                .expect("drift novel keys lock poisoned");
            for k in guard.iter().take(MAX_TRACKED_NOVEL_KEYS) {
                let capped = truncate_drift_key_str(k);
                if let Some(rem) = remaining_bytes.as_deref_mut() {
                    let cost = json_string_encoded_len(capped).saturating_add(1);
                    if *rem < cost {
                        break;
                    }
                    *rem -= cost;
                }
                novel_keys.push(capped.to_string());
            }
        }

        let mut baseline_keys: Vec<String> = Vec::new();
        {
            let guard = self.baseline_unmapped_keys.load();
            let mut key_refs: Vec<&str> = guard
                .iter()
                .map(String::as_str)
                .take(MAX_TRACKED_BASELINE_KEYS)
                .collect();
            key_refs.sort_unstable();
            for k in key_refs {
                let capped = truncate_drift_key_str(k);
                if let Some(rem) = remaining_bytes.as_deref_mut() {
                    let cost = json_string_encoded_len(capped).saturating_add(1);
                    if *rem < cost {
                        break;
                    }
                    *rem -= cost;
                }
                baseline_keys.push(capped.to_string());
            }
        }

        // NEW-P2-03: Never duplicate `fallback_samples` into `unmapped_key_spike_samples`!
        // Each buffer is cloned at most once and strictly obeys `remaining_bytes`.
        let mut unmapped_samples = Vec::new();
        if remaining_bytes.as_deref().is_none_or(|&rem| rem > 0) {
            let buf = self
                .unmapped_samples
                .lock()
                .expect("drift unmapped samples lock poisoned");
            for s in buf.iter() {
                if let Some(rem) = remaining_bytes.as_deref_mut() {
                    let cost = json_string_encoded_len(s).saturating_add(1);
                    if *rem < cost {
                        break;
                    }
                    *rem -= cost;
                }
                unmapped_samples.push(s.clone());
            }
        }
        let mut fallback_samples = Vec::new();
        if remaining_bytes.as_deref().is_none_or(|&rem| rem > 0) {
            let buf = self
                .fallback_samples
                .lock()
                .expect("drift fallback samples lock poisoned");
            for s in buf.iter() {
                if let Some(rem) = remaining_bytes.as_deref_mut() {
                    let cost = json_string_encoded_len(s).saturating_add(1);
                    if *rem < cost {
                        break;
                    }
                    *rem -= cost;
                }
                fallback_samples.push(s.clone());
            }
        }
        Some(ParserDriftSnapshot {
            parser_name: parser_name.to_string(),
            tenant_scope,
            auto_forged,
            total_events: total,
            base_event_fallbacks: fallbacks,
            unmapped_key_spike_events: spikes,
            fallback_ratio,
            unmapped_spike_ratio,
            baseline_initialized: self.baseline_initialized.load(Ordering::Acquire),
            baseline_unmapped_keys: baseline_keys,
            novel_unmapped_keys: novel_keys,
            unmapped_key_spike_samples: unmapped_samples,
            fallback_samples,
            last_observed_ms,
            window_1h_events: w1h_total,
            window_1h_fallbacks: w1h_fallbacks,
            window_1h_spikes: w1h_spikes,
            window_24h_events: w24h_total,
            window_24h_fallbacks: w24h_fallbacks,
            window_24h_spikes: w24h_spikes,
            warmup_target: self.warmup_target,
            warmup_events_seen: self
                .baseline_warmup_count
                .load(Ordering::Relaxed)
                .min(self.warmup_target),
        })
    }

    fn snapshot_counters_only(
        &self,
        parser_name: &str,
        tenant_scope: Option<String>,
        auto_forged: bool,
    ) -> ParserDriftSnapshot {
        self.snapshot_counters_only_at(
            parser_name,
            tenant_scope,
            auto_forged,
            chrono::Utc::now().timestamp_millis(),
        )
    }

    /// P0-08: Strict allowlist of numeric/boolean aggregate fields ONLY for shared global
    /// built-in parsers (`tenant_scope == None`). NEVER exports `baseline_unmapped_keys`,
    /// `novel_unmapped_keys`, `unmapped_key_spike_samples`, or `fallback_samples`.
    fn snapshot_counters_only_at(
        &self,
        parser_name: &str,
        tenant_scope: Option<String>,
        auto_forged: bool,
        now_ms: i64,
    ) -> ParserDriftSnapshot {
        let (
            total,
            fallbacks,
            spikes,
            w1h_total,
            w1h_fallbacks,
            w1h_spikes,
            w24h_total,
            w24h_fallbacks,
            w24h_spikes,
            last_observed_ms,
            fallback_ratio,
            unmapped_spike_ratio,
        ) = self.window_summary(now_ms);
        ParserDriftSnapshot {
            parser_name: parser_name.to_string(),
            tenant_scope,
            auto_forged,
            total_events: total,
            base_event_fallbacks: fallbacks,
            unmapped_key_spike_events: spikes,
            fallback_ratio,
            unmapped_spike_ratio,
            baseline_initialized: self.baseline_initialized.load(Ordering::Acquire),
            baseline_unmapped_keys: Vec::new(),
            novel_unmapped_keys: Vec::new(),
            unmapped_key_spike_samples: Vec::new(),
            fallback_samples: Vec::new(),
            last_observed_ms,
            window_1h_events: w1h_total,
            window_1h_fallbacks: w1h_fallbacks,
            window_1h_spikes: w1h_spikes,
            window_24h_events: w24h_total,
            window_24h_fallbacks: w24h_fallbacks,
            window_24h_spikes: w24h_spikes,
            warmup_target: self.warmup_target,
            warmup_events_seen: self
                .baseline_warmup_count
                .load(Ordering::Relaxed)
                .min(self.warmup_target),
        }
    }
}

/// Maximum per-tenant drift trackers retained per global built-in parser to bound memory (`P0-08`).
const MAX_GLOBAL_BUILTIN_TENANT_DRIFT: usize = 256;

fn truncate_drift_sample(raw: &str) -> String {
    super::fingerprint::truncate_sample(raw)
}

struct CompiledParser {
    info: ParserInfo,
    ocsf_version: OcsfVersion,
    default_tz_offset: Option<IngestTimeZone>,
    revision: u64,
    program: Arc<CompiledVrlProgram>,
    parsed_count: AtomicU64,
    drift: Arc<ParserDriftCounters>,
    /// Static parser-metadata baseline unmapped keys ONLY (NEVER learned from tenant traffic,
    /// `P0-08`). Used to seed isolated `per_tenant_drift` trackers for shared global built-ins.
    static_baseline_unmapped_keys: RwLock<Option<HashSet<String>>>,
    /// Shared global drift sample byte budget (`NEW-P2-03`).
    drift_budget: Arc<DriftSampleBudget>,
    /// Strictly tenant-keyed drift trackers for shared global built-in parsers (`tenant_scope == None`),
    /// ensuring Tenant A's raw fallback / unmapped-spike samples can NEVER be stored in or served
    /// from global telemetry to Tenant B or `default` (`P0-08`).
    per_tenant_drift: RwLock<HashMap<String, Arc<ParserDriftCounters>>>,
    /// R2 D7 (Wave 6C): slow-event breaker for this parser's VRL program.
    vrl_guard: VrlTimeGuard,
}

impl CompiledParser {
    fn get_tenant_drift(&self, tenant_id: &str) -> Option<Arc<ParserDriftCounters>> {
        self.per_tenant_drift
            .read()
            .expect("per_tenant_drift lock poisoned")
            .get(tenant_id)
            .cloned()
    }

    fn get_or_create_tenant_drift(&self, tenant_id: &str) -> Option<Arc<ParserDriftCounters>> {
        if let Some(existing) = self.get_tenant_drift(tenant_id) {
            return Some(existing);
        }
        let mut map = self
            .per_tenant_drift
            .write()
            .expect("per_tenant_drift lock poisoned");
        if let Some(existing) = map.get(tenant_id) {
            return Some(Arc::clone(existing));
        }
        if map.len() >= MAX_GLOBAL_BUILTIN_TENANT_DRIFT {
            return None;
        }
        // P0-08: Initialize per-tenant trackers STRICTLY from static parser metadata (NEVER
        // inheriting keys learned from another tenant's payloads on the shared global tracker!).
        let baseline = self
            .static_baseline_unmapped_keys
            .read()
            .expect("static_baseline_unmapped_keys lock poisoned")
            .clone();
        let counters = Arc::new(ParserDriftCounters::new_with_budget(
            baseline,
            self.drift.warmup_target,
            self.drift.allows_base_event.load(Ordering::Relaxed),
            Arc::clone(&self.drift_budget),
        ));
        map.insert(tenant_id.to_string(), Arc::clone(&counters));
        Some(counters)
    }

    fn record_drift_for_tenant(
        &self,
        tenant_id: &str,
        raw: &str,
        class_uid: u32,
        payload: Option<&JsonValue>,
        ts_ms: i64,
    ) -> DriftRecordOutcome {
        let allows_base = self.drift.allows_base_event.load(Ordering::Relaxed);
        let is_fallback = is_base_event_parse_fallback(class_uid, payload, allows_base);
        let unmapped_obj = (!is_fallback)
            .then(|| {
                payload
                    .and_then(|p| p.get("unmapped"))
                    .and_then(JsonValue::as_object)
            })
            .flatten();
        if self.info.tenant_scope.is_some() {
            self.drift.record_outcome_inner_prechecked(
                Some(raw),
                Some(&self.drift),
                is_fallback,
                unmapped_obj,
                ts_ms,
            )
        } else {
            // P0-08: global built-in keeps strictly counters-only aggregate telemetry; raw
            // fallback / unmapped-spike samples and learned keys live exclusively in
            // `(tenant_id, parser_name)`.
            let global_out = self
                .drift
                .record_outcome_counters_only_prechecked(is_fallback, unmapped_obj, ts_ms);
            if let Some(td) = self.get_or_create_tenant_drift(tenant_id) {
                td.record_outcome_inner_prechecked(
                    Some(raw),
                    Some(&td),
                    is_fallback,
                    unmapped_obj,
                    ts_ms,
                )
            } else {
                global_out
            }
        }
    }
}

/// Per-parser drift accumulator inside [`ParseBatchContext`] (`NAN-6235`).
///
/// Resolves `per_tenant_drift` and steady-state baseline `Arc<HashSet<String>>` snapshots ONCE
/// per parser per batch and flushes `total_events` / `base_event_fallbacks` /
/// `unmapped_key_spike_events` / `StripedDriftWindows` / `parsed_count` ONCE per batch.
struct CachedParserDriftBatch {
    compiled: Arc<CompiledParser>,
    tenant_drift: Option<Arc<ParserDriftCounters>>,
    global_baseline: Option<Arc<HashSet<String>>>,
    tenant_baseline: Option<Arc<HashSet<String>>>,
    is_tenant_scoped: bool,
    global_total: u64,
    global_fallbacks: u64,
    global_spikes: u64,
    tenant_total: u64,
    tenant_fallbacks: u64,
    tenant_spikes: u64,
    parsed_count: u64,
    ts_ms: i64,
}

impl CachedParserDriftBatch {
    fn new(compiled: &Arc<CompiledParser>, tenant_id: &str, ts_ms: i64) -> Self {
        let is_tenant_scoped = compiled.info.tenant_scope.is_some();
        let tenant_drift = if is_tenant_scoped {
            None
        } else {
            compiled.get_or_create_tenant_drift(tenant_id)
        };
        let global_baseline = if compiled.drift.baseline_initialized.load(Ordering::Acquire) {
            Some(compiled.drift.baseline_unmapped_keys.load_full())
        } else {
            None
        };
        let tenant_baseline = if is_tenant_scoped {
            global_baseline.clone()
        } else {
            tenant_drift.as_ref().and_then(|td| {
                td.baseline_initialized
                    .load(Ordering::Acquire)
                    .then(|| td.baseline_unmapped_keys.load_full())
            })
        };
        Self {
            compiled: Arc::clone(compiled),
            tenant_drift,
            global_baseline,
            tenant_baseline,
            is_tenant_scoped,
            global_total: 0,
            global_fallbacks: 0,
            global_spikes: 0,
            tenant_total: 0,
            tenant_fallbacks: 0,
            tenant_spikes: 0,
            parsed_count: 0,
            ts_ms,
        }
    }

    fn flush_drift_counts(&mut self) {
        if self.global_total > 0 {
            self.compiled.drift.record_historical_bulk(
                self.global_total,
                self.global_fallbacks,
                self.global_spikes,
                self.ts_ms,
            );
            self.global_total = 0;
            self.global_fallbacks = 0;
            self.global_spikes = 0;
        }
        if self.tenant_total > 0 {
            if let Some(ref td) = self.tenant_drift {
                td.record_historical_bulk(
                    self.tenant_total,
                    self.tenant_fallbacks,
                    self.tenant_spikes,
                    self.ts_ms,
                );
            }
            self.tenant_total = 0;
            self.tenant_fallbacks = 0;
            self.tenant_spikes = 0;
        }
    }

    fn flush_all(&mut self) {
        if self.parsed_count > 0 {
            self.compiled
                .parsed_count
                .fetch_add(self.parsed_count, Ordering::Relaxed);
            self.parsed_count = 0;
        }
        self.flush_drift_counts();
    }

    fn record_drift(
        &mut self,
        raw: &str,
        class_uid: u32,
        payload: Option<&JsonValue>,
        ts_ms: i64,
    ) -> DriftRecordOutcome {
        if (self.global_total > 0 || self.tenant_total > 0) && self.ts_ms != ts_ms {
            self.flush_drift_counts();
        }
        self.ts_ms = ts_ms;

        let allows_base = self.compiled.drift.allows_base_event.load(Ordering::Relaxed);
        let is_fallback = is_base_event_parse_fallback(class_uid, payload, allows_base);

        if is_fallback {
            self.global_total += 1;
            self.global_fallbacks += 1;
            if self.is_tenant_scoped {
                self.compiled.drift.push_fallback_sample(
                    raw,
                    ts_ms,
                    Some(&self.compiled.drift),
                );
            } else if let Some(ref td) = self.tenant_drift {
                self.tenant_total += 1;
                self.tenant_fallbacks += 1;
                td.push_fallback_sample(raw, ts_ms, Some(td));
            }
            return DriftRecordOutcome {
                fallback: true,
                unmapped_spike: false,
            };
        }

        let unmapped_obj = payload
            .and_then(|p| p.get("unmapped"))
            .and_then(JsonValue::as_object);

        if self.is_tenant_scoped {
            if self.tenant_baseline.is_none() {
                if self.compiled.drift.baseline_initialized.load(Ordering::Acquire) {
                    self.tenant_baseline =
                        Some(self.compiled.drift.baseline_unmapped_keys.load_full());
                } else {
                    self.flush_drift_counts();
                    return self.compiled.drift.record_outcome_inner_prechecked(
                        Some(raw),
                        Some(&self.compiled.drift),
                        false,
                        unmapped_obj,
                        ts_ms,
                    );
                }
            }
            let base = self.tenant_baseline.as_ref().expect("baseline loaded above");
            let has_novel = unmapped_obj.is_some_and(|map| {
                !map.is_empty()
                    && map
                        .keys()
                        .any(|k| !k.starts_with('_') && !base.contains(truncate_drift_key_str(k)))
            });
            self.global_total += 1;
            if has_novel {
                self.global_spikes += 1;
                if let Some(map) = unmapped_obj {
                    let novel: Vec<String> = map
                        .keys()
                        .filter(|k| !k.starts_with('_'))
                        .map(|k| truncate_drift_key_str(k))
                        .filter(|k| !base.contains(*k))
                        .take(MAX_TRACKED_NOVEL_KEYS)
                        .map(str::to_owned)
                        .collect();
                    self.compiled.drift.record_novel_keys_and_sample(
                        novel,
                        raw,
                        ts_ms,
                        Some(&self.compiled.drift),
                    );
                }
                DriftRecordOutcome {
                    fallback: false,
                    unmapped_spike: true,
                }
            } else {
                DriftRecordOutcome::default()
            }
        } else {
            // Shared global built-in: counters-only aggregate telemetry on `compiled.drift`
            // (P0-08: NEVER learns tenant keys), plus full per-tenant drift on `tenant_drift`.
            if self.global_baseline.is_none()
                && self.compiled.drift.baseline_initialized.load(Ordering::Acquire)
            {
                self.global_baseline =
                    Some(self.compiled.drift.baseline_unmapped_keys.load_full());
            }
            let global_spike = self.global_baseline.as_ref().is_some_and(|base| {
                unmapped_obj.is_some_and(|map| {
                    !map.is_empty()
                        && map.keys().any(|k| {
                            !k.starts_with('_') && !base.contains(truncate_drift_key_str(k))
                        })
                })
            });
            self.global_total += 1;
            if global_spike {
                self.global_spikes += 1;
            }

            let Some(ref td) = self.tenant_drift else {
                return DriftRecordOutcome {
                    fallback: false,
                    unmapped_spike: global_spike,
                };
            };

            if self.tenant_baseline.is_none() {
                if td.baseline_initialized.load(Ordering::Acquire) {
                    self.tenant_baseline = Some(td.baseline_unmapped_keys.load_full());
                } else {
                    if self.tenant_total > 0 {
                        td.record_historical_bulk(
                            self.tenant_total,
                            self.tenant_fallbacks,
                            self.tenant_spikes,
                            self.ts_ms,
                        );
                        self.tenant_total = 0;
                        self.tenant_fallbacks = 0;
                        self.tenant_spikes = 0;
                    }
                    return td.record_outcome_inner_prechecked(
                        Some(raw),
                        Some(td),
                        false,
                        unmapped_obj,
                        ts_ms,
                    );
                }
            }

            let base = self.tenant_baseline.as_ref().expect("baseline loaded above");
            let has_novel = unmapped_obj.is_some_and(|map| {
                !map.is_empty()
                    && map
                        .keys()
                        .any(|k| !k.starts_with('_') && !base.contains(truncate_drift_key_str(k)))
            });
            self.tenant_total += 1;
            if has_novel {
                self.tenant_spikes += 1;
                if let Some(map) = unmapped_obj {
                    let novel: Vec<String> = map
                        .keys()
                        .filter(|k| !k.starts_with('_'))
                        .map(|k| truncate_drift_key_str(k))
                        .filter(|k| !base.contains(*k))
                        .take(MAX_TRACKED_NOVEL_KEYS)
                        .map(str::to_owned)
                        .collect();
                    td.record_novel_keys_and_sample(novel, raw, ts_ms, Some(td));
                }
                DriftRecordOutcome {
                    fallback: false,
                    unmapped_spike: true,
                }
            } else {
                DriftRecordOutcome::default()
            }
        }
    }
}

struct ParseBatchState<'a> {
    tenant_id: String,
    shape_batch: ShapeCatalogBatch<'a>,
    drift_entries: Vec<CachedParserDriftBatch>,
    total_events: u64,
    vrl_events: u64,
    direct_ocsf_events: u64,
}

impl<'a> ParseBatchState<'a> {
    fn entry_for(
        &mut self,
        compiled: &Arc<CompiledParser>,
        tenant_id: &str,
        ts_ms: i64,
    ) -> &mut CachedParserDriftBatch {
        debug_assert_eq!(
            self.tenant_id, tenant_id,
            "ParseBatchState must never be reused across tenants"
        );
        let idx = if let Some(pos) = self
            .drift_entries
            .iter()
            .position(|e| Arc::ptr_eq(&e.compiled, compiled))
        {
            pos
        } else {
            self.drift_entries
                .push(CachedParserDriftBatch::new(compiled, &self.tenant_id, ts_ms));
            self.drift_entries.len() - 1
        };
        &mut self.drift_entries[idx]
    }

    fn flush(&mut self, registry: &ParserRegistry) {
        self.shape_batch.flush();
        for entry in &mut self.drift_entries {
            entry.flush_all();
        }
        if self.total_events > 0 {
            registry
                .total_events
                .fetch_add(self.total_events, Ordering::Relaxed);
            self.total_events = 0;
        }
        if self.vrl_events > 0 {
            registry
                .vrl_events
                .fetch_add(self.vrl_events, Ordering::Relaxed);
            self.vrl_events = 0;
        }
        if self.direct_ocsf_events > 0 {
            registry
                .direct_ocsf_events
                .fetch_add(self.direct_ocsf_events, Ordering::Relaxed);
            self.direct_ocsf_events = 0;
        }
    }
}

/// Batch-scoped parser execution context (`NAN-6235`).
///
/// Pins one `Arc<RegistrySnapshot>` and `DirtyDataPolicy` for the batch and accumulates
/// `SourceShapeCatalog` healthy-event skips, `ParserDriftCounters` numeric/window deltas,
/// and per-parser/registry counters locally before flushing once at batch completion.
pub struct ParseBatchContext<'a> {
    registry: &'a ParserRegistry,
    tenant_id: String,
    snap: Arc<RegistrySnapshot>,
    policy: DirtyDataPolicy,
    state: ParseBatchState<'a>,
}

impl<'a> ParseBatchContext<'a> {
    /// Active [`DirtyDataPolicy`] pinned for this batch.
    #[inline]
    pub fn policy(&self) -> DirtyDataPolicy {
        self.policy
    }

    /// Trusted batch-scoped equivalent of
    /// [`ParserRegistry::try_parse_raw_for_tenant_with_envelope_time_outcome`].
    #[inline]
    pub fn try_parse_raw_with_envelope_time_outcome(
        &mut self,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        self.try_parse_raw_outcome(
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
            true,
        )
    }

    /// Untrusted batch-scoped equivalent of
    /// [`ParserRegistry::try_parse_raw_for_tenant_untrusted_outcome`].
    #[inline]
    pub fn try_parse_raw_untrusted_outcome(
        &mut self,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        self.try_parse_raw_outcome(
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
            false,
        )
    }

    #[inline]
    fn try_parse_raw_outcome(
        &mut self,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
        allow_direct_ocsf: bool,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        if self.policy.max_event_bytes > 0 && raw.len() > self.policy.max_event_bytes {
            self.registry
                .oversize_rejected_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(OversizeEventError {
                event_bytes: raw.len(),
                max_event_bytes: self.policy.max_event_bytes,
            });
        }
        Ok(match self.registry.parse_raw_for_tenant_inner(
            &self.tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
            &self.policy,
            allow_direct_ocsf,
            &self.snap,
            Some(&mut self.state),
            &mut false,
        ) {
            PipelineParseOutcome::Record(rec) => Some(rec),
            PipelineParseOutcome::Dropped => None,
        })
    }

    /// Flush all accumulated shape-catalog, parser-drift, and registry counters immediately.
    pub fn flush(&mut self) {
        self.state.flush(self.registry);
    }
}

impl Drop for ParseBatchContext<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// R2 D7 (Wave 6C): a VRL program cannot be preempted mid-event, so the bound is a per-parser
/// breaker. An event whose VRL run takes longer than the slow threshold
/// (`NANO_OCSF_VRL_SLOW_EVENT_MS`, default 250 ms, 0 disables) counts as slow; a parser with
/// [`VRL_BREAKER_SLOW_EVENTS`] slow events inside one [`VRL_BREAKER_WINDOW_MS`] window stops
/// running VRL for [`VRL_BREAKER_COOLDOWN_MS`]: its events are kept raw in the unknown-source
/// quarantine (zero drop, the parser's source type kept) instead of tying up ingest workers.
///
/// f298: a built-in parser is shared by every tenant, so each tenant has its own breaker on it.
/// Within a tenant the parser is shared by every sender of the source, and VRL time grows with
/// event size: an open breaker skips only events at least a quarter as large as the slow ones
/// were, so one sender's huge events do not stop the parser for normal events. A parser that is
/// slow on small events too brings the limit down to them within the next 20 slow runs.
#[derive(Default)]
struct VrlTimeGuard {
    /// Latest end of any tenant's open breaker: all that is read while no breaker is open.
    any_open_until_ms: AtomicI64,
    /// Tenants with recent slow events, at most [`MAX_VRL_BREAKER_TENANTS`].
    tenants: RwLock<HashMap<String, VrlBreaker>>,
}

/// One tenant's breaker on one parser. Changed only under the write lock, so a window's events and
/// bytes are always reset together.
#[derive(Default)]
struct VrlBreaker {
    window_start_ms: i64,
    slow_in_window: u32,
    /// Raw bytes of the slow events counted in this window.
    slow_bytes_in_window: u64,
    open_until_ms: i64,
    /// While open, only events of at least this many raw bytes are skipped.
    open_min_bytes: u64,
}

const MAX_VRL_BREAKER_TENANTS: usize = 1_024;

/// Slow VRL events in one window that open a parser's breaker.
pub const VRL_BREAKER_SLOW_EVENTS: u32 = 20;
/// Window over which slow VRL events are counted.
pub const VRL_BREAKER_WINDOW_MS: i64 = 60_000;
/// How long an open breaker skips the parser's VRL.
pub const VRL_BREAKER_COOLDOWN_MS: i64 = 60_000;
/// An open breaker skips events of at least 1/4 of the average size of the slow ones.
const VRL_BREAKER_SIZE_DIVISOR: u64 = 4;
/// Env var: per-event VRL time (ms) that counts as slow; 0 disables the guard.
pub const VRL_SLOW_EVENT_MS_ENV: &str = "NANO_OCSF_VRL_SLOW_EVENT_MS";
const DEFAULT_VRL_SLOW_EVENT_MS: u64 = 250;

fn vrl_slow_event_threshold() -> Option<std::time::Duration> {
    static T: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ms = *T.get_or_init(|| {
        std::env::var(VRL_SLOW_EVENT_MS_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_VRL_SLOW_EVENT_MS)
    });
    (ms > 0).then(|| std::time::Duration::from_millis(ms))
}

/// Monotonic millisecond clock anchored at process start so VRL slow-event breaker cooldowns are
/// immune to wall-clock NTP jumps and client-supplied backdated/future timestamps (Carbon-06 P0-3).
fn monotonic_ms() -> i64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let base = EPOCH.get_or_init(std::time::Instant::now);
    base.elapsed().as_millis().min(i64::MAX as u128) as i64 + 1
}

impl VrlTimeGuard {
    /// Whether an event of `raw_bytes` from `tenant_id` must skip the parser now.
    #[inline]
    fn skips(&self, tenant_id: &str, now_ms: i64, raw_bytes: usize) -> bool {
        self.any_open_until_ms.load(Ordering::Acquire) > now_ms
            && self
                .tenants
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(tenant_id)
                .is_some_and(|b| b.open_until_ms > now_ms && raw_bytes as u64 >= b.open_min_bytes)
    }

    /// Record one VRL run over `raw_bytes`; returns true when this run opened the breaker.
    fn record(
        &self,
        tenant_id: &str,
        elapsed: std::time::Duration,
        threshold: std::time::Duration,
        now_ms: i64,
        raw_bytes: usize,
    ) -> bool {
        if elapsed < threshold {
            return false;
        }
        let mut tenants = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        if tenants.len() >= MAX_VRL_BREAKER_TENANTS && !tenants.contains_key(tenant_id) {
            tenants.retain(|_, b| {
                b.open_until_ms > now_ms || now_ms.saturating_sub(b.window_start_ms) <= VRL_BREAKER_WINDOW_MS
            });
            if tenants.len() >= MAX_VRL_BREAKER_TENANTS {
                // Closed breakers go first, then the one that closes soonest.
                let first = tenants.iter().min_by_key(|(_, b)| (b.open_until_ms, b.window_start_ms));
                if let Some(tenant) = first.map(|(t, _)| t.clone()) {
                    tenants.remove(&tenant);
                }
            }
        }
        let b = tenants.entry(tenant_id.to_string()).or_default();
        if b.slow_in_window == 0 || now_ms.saturating_sub(b.window_start_ms) > VRL_BREAKER_WINDOW_MS {
            (b.window_start_ms, b.slow_in_window, b.slow_bytes_in_window) = (now_ms, 0, 0);
        }
        b.slow_in_window += 1;
        b.slow_bytes_in_window += raw_bytes as u64;
        if b.slow_in_window < VRL_BREAKER_SLOW_EVENTS {
            return false;
        }
        // The average, not the smallest: a normal event that was slow only because the host was
        // busy must not pull the limit down.
        let min_bytes = b.slow_bytes_in_window / u64::from(b.slow_in_window) / VRL_BREAKER_SIZE_DIVISOR;
        b.slow_in_window = 0;
        if b.open_until_ms > now_ms {
            b.open_min_bytes = b.open_min_bytes.min(min_bytes);
            return false;
        }
        b.open_min_bytes = min_bytes;
        b.open_until_ms = now_ms.saturating_add(VRL_BREAKER_COOLDOWN_MS);
        self.any_open_until_ms.fetch_max(b.open_until_ms, Ordering::AcqRel);
        true
    }
}

/// Feed-scoped parser binding for a structural fingerprint (`P1-10`).
///
/// Keyed by `(source_type_id, normalized_source_hint, parser_name)` inside a deterministic
/// `BTreeSet` per `(tenant_id, fingerprint)` so distinct feeds sharing an identical JSON keyset
/// NEVER overwrite each other in HashMap iteration order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FingerprintBinding {
    source_type_id: u16,
    normalized_source_hint: String,
    parser_name: String,
}

fn binding_for_parser(parser: &CompiledParser, name_lc: &str) -> FingerprintBinding {
    let primary_hint = parser
        .info
        .match_values
        .iter()
        .find_map(|mv| normalize_quarantine_source_hint(Some(mv)))
        .or_else(|| normalize_quarantine_source_hint(Some(name_lc)))
        .unwrap_or_default();
    FingerprintBinding {
        source_type_id: parser.info.source_type_id,
        normalized_source_hint: primary_hint,
        parser_name: name_lc.to_string(),
    }
}

fn eviction_hints_for_parser(parser: &CompiledParser) -> Vec<String> {
    let mut hints = parser.info.match_values.clone();
    if !hints.iter().any(|h| h.eq_ignore_ascii_case(&parser.info.name)) {
        hints.push(parser.info.name.clone());
    }
    if let Some(stripped) = parser.info.name.strip_suffix("_ocsf") {
        if !stripped.is_empty() && !hints.iter().any(|h| h.eq_ignore_ascii_case(stripped)) {
            hints.push(stripped.to_string());
        }
    }
    hints
}

fn scrub_drift_samples_in_snapshot(
    snap: &RegistrySnapshot,
    scrub: &dyn Fn(&str, &mut String) -> bool,
) -> usize {
    let mut total = 0usize;
    for p in snap.by_name.values() {
        let entries: Vec<(String, Arc<ParserDriftCounters>)> = p
            .per_tenant_drift
            .read()
            .expect("per_tenant_drift lock poisoned")
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        for (tid, td) in entries {
            total += td.scrub_for_gdpr(&tid, scrub);
        }
    }
    for ((tid, _), p) in &snap.by_tenant_name {
        total += p.drift.scrub_for_gdpr(tid, scrub);
    }
    for ((tid, _), p) in &snap.by_tenant_pipeline_name {
        total += p.drift.scrub_for_gdpr(tid, scrub);
    }
    for ((tid, _), stashed) in &snap.disabled_tenant_parsers {
        total += stashed.parser.drift.scrub_for_gdpr(tid, scrub);
    }
    total
}

#[derive(Clone)]
struct DisabledTenantParser {
    parser: Arc<CompiledParser>,
    fingerprints: Vec<(String, FingerprintBinding)>,
}

#[derive(Clone, Default)]
struct RegistrySnapshot {
    generation: u64,
    /// Global canonical parser name (lowercased) -> compiled parser (built-ins & global parsers).
    by_name: HashMap<String, Arc<CompiledParser>>,
    /// Global match value / alias (lowercased) -> 1+ compiled parsers (disambiguated by payload shape).
    by_match: HashMap<String, Vec<Arc<CompiledParser>>>,
    /// Tenant-scoped `(tenant_id, canonical_parser_name_lc)` -> compiled parser (P0-4).
    /// All `auto_forged: true` parsers live exclusively here and can NEVER overwrite built-ins or
    /// leak into other tenants.
    by_tenant_name: HashMap<(String, String), Arc<CompiledParser>>,
    /// Tenant-scoped `(tenant_id, match_alias_lc)` -> 1+ compiled parsers.
    by_tenant_match: HashMap<(String, String), Vec<Arc<CompiledParser>>>,
    /// Tenant-scoped `(tenant_id, pipeline_name_lc)` -> compiled Nano Pipe / Log Source override.
    /// Checked BEFORE forged parsers and global built-ins so an active pipeline override for a
    /// tenant always wins for THAT tenant only without mutating global built-ins or other tenants.
    by_tenant_pipeline_name: HashMap<(String, String), Arc<CompiledParser>>,
    /// Tenant-scoped `(tenant_id, match_alias_lc)` -> 1+ compiled pipeline overrides.
    by_tenant_pipeline_match: HashMap<(String, String), Vec<Arc<CompiledParser>>>,
    /// Set of tenants that have at least one active pipeline override (O(1) fast bail-out on
    /// direct-OCSF and OTLP hot paths when a tenant has no active pipelines).
    pipeline_tenants: HashSet<String>,
    /// Tenant-scoped disabled auto-forged parsers stashed off live routing so re-enable swaps back
    /// atomically in `< 1 ms` without recompiling VRL.
    disabled_tenant_parsers: HashMap<(String, String), DisabledTenantParser>,
    /// Global structural fingerprint -> deterministic set of feed-scoped parser bindings (`P1-10`).
    by_fingerprint: HashMap<String, BTreeSet<FingerprintBinding>>,
    /// Tenant-scoped `(tenant_id, structural_fingerprint)` -> deterministic set of feed-scoped
    /// parser bindings (`P1-10`). Guarantees promoting a forged parser for Tenant A NEVER leaks
    /// routing into Tenant B and NEVER overwrites another feed's binding for the same keyset!
    by_tenant_fingerprint: HashMap<(String, String), BTreeSet<FingerprintBinding>>,
    /// Assigned pinned `source_type_id` -> canonical parser name (detects rare 16-bit hash collisions).
    id_to_name: HashMap<u16, String>,
}

impl RegistrySnapshot {
    fn new() -> Self {
        Self {
            generation: 0,
            by_name: HashMap::new(),
            by_match: HashMap::new(),
            by_tenant_name: HashMap::new(),
            by_tenant_match: HashMap::new(),
            by_tenant_pipeline_name: HashMap::new(),
            by_tenant_pipeline_match: HashMap::new(),
            pipeline_tenants: HashSet::new(),
            disabled_tenant_parsers: HashMap::new(),
            by_fingerprint: HashMap::new(),
            by_tenant_fingerprint: HashMap::new(),
            id_to_name: HashMap::new(),
        }
    }

    /// Insert or replace a tenant-scoped pipeline override, purging any stale match aliases from
    /// an earlier version of the same `(tenant_id, name)` so removed aliases never linger.
    fn insert_tenant_pipeline(&mut self, tenant_id: &str, parser: Arc<CompiledParser>) {
        let name_key = parser.info.name.to_ascii_lowercase();
        let tid = tenant_id.trim().to_ascii_lowercase();

        // Purge any previous match aliases owned by this `(tenant_id, name_key)`.
        self.by_tenant_pipeline_match.retain(|(t, _), bucket| {
            if t != &tid {
                return true;
            }
            bucket.retain(|p| !p.info.name.eq_ignore_ascii_case(&name_key));
            !bucket.is_empty()
        });

        self.by_tenant_pipeline_name
            .insert((tid.clone(), name_key.clone()), Arc::clone(&parser));
        self.pipeline_tenants.insert(tid.clone());

        let mut aliases: Vec<String> = parser
            .info
            .match_values
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        if !aliases.iter().any(|a| a == &name_key) {
            aliases.push(name_key.clone());
        }
        if let Some(stripped) = name_key.strip_suffix("_ocsf") {
            if !stripped.is_empty() && !aliases.iter().any(|a| a == stripped) {
                aliases.push(stripped.to_string());
            }
        }
        for alias in aliases {
            let bucket = self
                .by_tenant_pipeline_match
                .entry((tid.clone(), alias))
                .or_default();
            if let Some(existing) = bucket
                .iter_mut()
                .find(|p| p.info.name.eq_ignore_ascii_case(&parser.info.name))
            {
                *existing = Arc::clone(&parser);
            } else {
                bucket.push(Arc::clone(&parser));
            }
        }
    }

    /// Remove ONLY `(tenant_id, name_lc)` from the tenant pipeline layer, leaving global built-ins,
    /// forged parsers, and all other tenants untouched.
    fn remove_tenant_pipeline(
        &mut self,
        tenant_id: &str,
        name_lc: &str,
    ) -> Option<Arc<CompiledParser>> {
        let tid = tenant_id.trim().to_ascii_lowercase();
        let key = (tid.clone(), name_lc.to_string());
        let removed = self.by_tenant_pipeline_name.remove(&key)?;
        self.by_tenant_pipeline_match.retain(|(t, _), bucket| {
            if t != &tid {
                return true;
            }
            bucket.retain(|p| !p.info.name.eq_ignore_ascii_case(name_lc));
            !bucket.is_empty()
        });
        let still_has = self
            .by_tenant_pipeline_name
            .keys()
            .any(|(t, _)| t == &tid);
        if !still_has {
            self.pipeline_tenants.remove(&tid);
        }
        Some(removed)
    }

    #[inline]
    fn tenant_has_any_pipeline(&self, tenant_id: &str) -> bool {
        let tid = tenant_id.trim();
        if tid.bytes().any(|b| b.is_ascii_uppercase()) {
            self.pipeline_tenants.contains(&tid.to_ascii_lowercase())
        } else {
            self.pipeline_tenants.contains(tid)
        }
    }

    /// Look up an active tenant-scoped pipeline override for `(tenant_id, hint)`, also matching
    /// `_ocsf`-stripped stems so a pipeline registered under `"okta"` matches hints `"okta"` and
    /// `"okta_ocsf"` (and vice versa).
    fn resolve_tenant_pipeline(
        &self,
        tenant_id: &str,
        hint: &str,
        raw: &str,
    ) -> Option<&Arc<CompiledParser>> {
        if !self.tenant_has_any_pipeline(tenant_id) {
            return None;
        }
        let key = hint.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let tid = tenant_id.trim().to_ascii_lowercase();
        if let Some(exact) = self.by_tenant_pipeline_name.get(&(tid.clone(), key.clone())) {
            return Some(exact);
        }
        if let Some(candidates) = self.by_tenant_pipeline_match.get(&(tid.clone(), key.clone())) {
            return if candidates.len() == 1 {
                candidates.first()
            } else {
                disambiguate_candidates(candidates, raw)
            };
        }
        if let Some(stripped) = key.strip_suffix("_ocsf") {
            if !stripped.is_empty() {
                if let Some(exact) = self
                    .by_tenant_pipeline_name
                    .get(&(tid.clone(), stripped.to_string()))
                {
                    return Some(exact);
                }
                if let Some(candidates) = self
                    .by_tenant_pipeline_match
                    .get(&(tid, stripped.to_string()))
                {
                    return if candidates.len() == 1 {
                        candidates.first()
                    } else {
                        disambiguate_candidates(candidates, raw)
                    };
                }
            }
        }
        None
    }

    /// Remove a tenant-scoped parser from active routing (`by_tenant_name`, `by_tenant_match`,
    /// `by_tenant_fingerprint`), returning the removed parser and its feed-scoped fingerprint bindings.
    fn remove_tenant_parser_routing(
        &mut self,
        tenant_id: &str,
        name_lc: &str,
    ) -> Option<(Arc<CompiledParser>, Vec<(String, FingerprintBinding)>)> {
        let tid = tenant_id.trim().to_ascii_lowercase();
        let key = (tid.clone(), name_lc.to_string());
        let parser = self.by_tenant_name.remove(&key)?;
        self.by_tenant_match.retain(|(t, _), bucket| {
            if t != &tid {
                return true;
            }
            bucket.retain(|p| !p.info.name.eq_ignore_ascii_case(name_lc));
            !bucket.is_empty()
        });
        let mut removed_fps = Vec::new();
        self.by_tenant_fingerprint.retain(|(t, fp), bindings| {
            if t != &tid {
                return true;
            }
            bindings.retain(|b| {
                if b.parser_name == name_lc {
                    removed_fps.push((fp.clone(), b.clone()));
                    false
                } else {
                    true
                }
            });
            !bindings.is_empty()
        });
        removed_fps.sort();
        Some((parser, removed_fps))
    }

    /// Return `Some(reason)` if an `auto_forged: true` parser with `name_lc` and `match_values`
    /// would collide with a non-`auto_forged` built-in parser in `by_name` or `by_match`.
    fn builtin_collision(&self, name_lc: &str, match_values: &[String]) -> Option<String> {
        if let Some(existing) = self.by_name.get(name_lc) {
            if !existing.info.auto_forged {
                return Some(format!(
                    "auto-forged parser `{name_lc}` cannot overwrite built-in parser `{}`",
                    existing.info.name
                ));
            }
        }
        let mut aliases: Vec<String> = match_values
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        if let Some(stripped) = name_lc.strip_suffix("_ocsf") {
            if !aliases.iter().any(|a| a == stripped) {
                aliases.push(stripped.to_string());
            }
        }
        if !aliases.iter().any(|a| a == name_lc) {
            aliases.push(name_lc.to_string());
        }
        for alias in aliases {
            if let Some(existing) = self.by_name.get(&alias) {
                if !existing.info.auto_forged {
                    return Some(format!(
                        "auto-forged match alias `{alias}` cannot shadow built-in parser `{}`",
                        existing.info.name
                    ));
                }
            }
            if let Some(bucket) = self.by_match.get(&alias) {
                if let Some(builtin) = bucket.iter().find(|p| !p.info.auto_forged) {
                    return Some(format!(
                        "auto-forged match alias `{alias}` cannot shadow built-in parser `{}`",
                        builtin.info.name
                    ));
                }
            }
        }
        None
    }

    /// Collision guard for authorized tenant-scoped built-in repair overrides (`NEW-P0-1`).
    ///
    /// Permits overriding ONLY the matching built-in parser `name_lc` inside `by_tenant_name` /
    /// `by_tenant_match` for that tenant, while still rejecting any alias that belongs to a
    /// *different* built-in parser (or when `name_lc` is not a loaded global built-in).
    fn builtin_collision_for_override(
        &self,
        name_lc: &str,
        match_values: &[String],
    ) -> Option<String> {
        let Some(target_builtin) = self.by_name.get(name_lc).filter(|p| !p.info.auto_forged) else {
            return self.builtin_collision(name_lc, match_values);
        };
        let target_canonical_lc = target_builtin.info.name.to_ascii_lowercase();

        let mut aliases: Vec<String> = match_values
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        if let Some(stripped) = name_lc.strip_suffix("_ocsf") {
            if !aliases.iter().any(|a| a == stripped) {
                aliases.push(stripped.to_string());
            }
        }
        if !aliases.iter().any(|a| a == name_lc) {
            aliases.push(name_lc.to_string());
        }
        for alias in aliases {
            if let Some(existing) = self.by_name.get(&alias) {
                if !existing.info.auto_forged
                    && existing.info.name.to_ascii_lowercase() != target_canonical_lc
                {
                    return Some(format!(
                        "tenant built-in override `{name_lc}` cannot shadow unrelated built-in parser `{}` via alias `{alias}`",
                        existing.info.name
                    ));
                }
            }
            if let Some(bucket) = self.by_match.get(&alias) {
                if let Some(other_builtin) = bucket.iter().find(|p| {
                    !p.info.auto_forged
                        && p.info.name.to_ascii_lowercase() != target_canonical_lc
                }) {
                    return Some(format!(
                        "tenant built-in override `{name_lc}` cannot shadow unrelated built-in parser `{}` via alias `{alias}`",
                        other_builtin.info.name
                    ));
                }
            }
        }
        None
    }

    fn insert_tenant_parser(&mut self, tenant_id: &str, parser: Arc<CompiledParser>) {
        let name_key = parser.info.name.to_ascii_lowercase();
        let tid = tenant_id.trim().to_ascii_lowercase();
        self.by_tenant_name
            .insert((tid.clone(), name_key.clone()), Arc::clone(&parser));

        let mut aliases: Vec<String> = parser
            .info
            .match_values
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        if let Some(stripped) = name_key.strip_suffix("_ocsf") {
            if !aliases.iter().any(|a| a == stripped) {
                aliases.push(stripped.to_string());
            }
        }
        for alias in aliases {
            let bucket = self
                .by_tenant_match
                .entry((tid.clone(), alias))
                .or_default();
            if let Some(existing) = bucket
                .iter_mut()
                .find(|p| p.info.name.eq_ignore_ascii_case(&parser.info.name))
            {
                *existing = Arc::clone(&parser);
            } else {
                bucket.push(Arc::clone(&parser));
            }
        }
    }

    /// Return a deterministic, restart-stable `source_type_id` pinned to `canonical_name_lc`.
    /// Never shifts when other parsers are added, removed, or loaded in a different directory order.
    fn allocate_pinned_id(&mut self, canonical_name_lc: &str) -> u16 {
        if let Some(existing) = self.by_name.get(canonical_name_lc) {
            return existing.info.source_type_id;
        }
        let mut candidate = deterministic_source_type_id(canonical_name_lc);
        if candidate == 0 {
            return 0;
        }
        for _ in 0..65534u16 {
            match self.id_to_name.get(&candidate) {
                None => {
                    self.id_to_name
                        .insert(candidate, canonical_name_lc.to_string());
                    return candidate;
                }
                Some(owner) if owner == canonical_name_lc => return candidate,
                Some(_) => {
                    candidate = if candidate >= 65534 { 1 } else { candidate + 1 };
                }
            }
        }
        candidate
    }

    /// Read-only pinned 16-bit `source_type_id` resolver with linear collision probing against
    /// `id_to_name` so direct-OCSF events can NEVER collide onto another registered parser's ID!
    fn resolve_pinned_id_readonly(&self, canonical_name_lc: &str) -> u16 {
        if let Some(existing) = self.by_name.get(canonical_name_lc) {
            return existing.info.source_type_id;
        }
        let mut candidate = deterministic_source_type_id(canonical_name_lc);
        if candidate == 0 {
            return 0;
        }
        for _ in 0..65534u16 {
            match self.id_to_name.get(&candidate) {
                None => return candidate,
                Some(owner) if owner == canonical_name_lc => return candidate,
                Some(_) => {
                    candidate = (candidate % 65534) + 1;
                }
            }
        }
        candidate
    }

    fn insert_parser(&mut self, parser: Arc<CompiledParser>, dir_stem: Option<&str>) {
        let name_key = parser.info.name.to_ascii_lowercase();
        self.by_name.insert(name_key.clone(), Arc::clone(&parser));

        // Register all explicit `match_values` plus stripped `_ocsf` stem and directory stem.
        let mut aliases: Vec<String> = parser
            .info
            .match_values
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        if let Some(stripped) = name_key.strip_suffix("_ocsf") {
            if !aliases.iter().any(|a| a == stripped) {
                aliases.push(stripped.to_string());
            }
        }
        if let Some(stem) = dir_stem {
            let stem_lc = stem.to_ascii_lowercase();
            if !aliases.iter().any(|a| a == &stem_lc) {
                aliases.push(stem_lc);
            }
        }
        for alias in aliases {
            let bucket = self.by_match.entry(alias).or_default();
            if let Some(existing) = bucket
                .iter_mut()
                .find(|p| p.info.name.eq_ignore_ascii_case(&parser.info.name))
            {
                *existing = Arc::clone(&parser);
            } else {
                bucket.push(Arc::clone(&parser));
            }
        }
    }

    /// Resolve a `source_hint` (parser name or `match_values` alias) checking `tenant_id`'s
    /// namespaced parsers (`by_tenant_name` / `by_tenant_match`) FIRST and then falling back to
    /// global built-ins (`by_name` / `by_match`).
    ///
    /// Security invariant (`P0-4` + `NEW-P0-1`):
    /// - Non-repair auto-forged parsers are still blocked from colliding with built-in names or
    ///   aliases at registration time (`builtin_collision`).
    /// - Authorized tenant-scoped built-in repairs live ONLY in `by_tenant_name`/`by_tenant_match`
    ///   for that tenant, overriding the global built-in ONLY for `tenant_id` while every other
    ///   tenant continues using the untouched global built-in in `by_name`/`by_match`.
    fn resolve_hint_for_tenant(
        &self,
        tenant_id: &str,
        hint: &str,
        raw: &str,
    ) -> Option<&Arc<CompiledParser>> {
        let key = hint.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        // Highest precedence: tenant-scoped pipeline overrides (Nano Pipe / Log Source custom VRL).
        if let Some(pipe) = self.resolve_tenant_pipeline(tenant_id, &key, raw) {
            return Some(pipe);
        }
        let tid = tenant_id.trim().to_ascii_lowercase();
        if let Some(exact) = self.by_tenant_name.get(&(tid.clone(), key.clone())) {
            return Some(exact);
        }
        if let Some(candidates) = self.by_tenant_match.get(&(tid, key.clone())) {
            return if candidates.len() == 1 {
                candidates.first()
            } else {
                disambiguate_candidates(candidates, raw)
            };
        }
        if let Some(exact) = self.by_name.get(&key) {
            return Some(exact);
        }
        let candidates = self.by_match.get(&key)?;
        if candidates.len() == 1 {
            return candidates.first();
        }
        disambiguate_candidates(candidates, raw)
    }

    /// Resolve a `source_hint` strictly against global `by_name` / `by_match` (ignoring tenant overrides).
    fn resolve_global_hint(&self, hint: &str, raw: &str) -> Option<&Arc<CompiledParser>> {
        let key = hint.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        if let Some(exact) = self.by_name.get(&key) {
            return Some(exact);
        }
        let candidates = self.by_match.get(&key)?;
        if candidates.len() == 1 {
            return candidates.first();
        }
        disambiguate_candidates(candidates, raw)
    }

    /// Resolve a global `source_hint` (parser name or `match_values` alias), falling back to a
    /// tenant-scoped parser ONLY when either `DEFAULT_TENANT_ID` owns it or exactly one tenant
    /// defines it (used by legacy single-tenant inspection helpers).
    fn resolve_hint(&self, hint: &str, raw: &str) -> Option<&Arc<CompiledParser>> {
        let key = hint.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        if let Some(exact) = self.by_name.get(&key) {
            return Some(exact);
        }
        if let Some(candidates) = self.by_match.get(&key) {
            return if candidates.len() == 1 {
                candidates.first()
            } else {
                disambiguate_candidates(candidates, raw)
            };
        }
        if let Some(default_p) = self
            .by_tenant_name
            .get(&(DEFAULT_TENANT_ID.to_string(), key.clone()))
        {
            return Some(default_p);
        }
        let mut tenant_exact = self
            .by_tenant_name
            .iter()
            .filter(|((_, pname), _)| pname == &key)
            .map(|(_, p)| p);
        if let Some(first) = tenant_exact.next() {
            if tenant_exact.next().is_none() {
                return Some(first);
            }
        }
        if let Some(candidates) = self
            .by_tenant_match
            .get(&(DEFAULT_TENANT_ID.to_string(), key.clone()))
        {
            return if candidates.len() == 1 {
                candidates.first()
            } else {
                disambiguate_candidates(candidates, raw)
            };
        }
        let mut tenant_alias = self
            .by_tenant_match
            .iter()
            .filter(|((_, alias), _)| alias == &key)
            .map(|(_, bucket)| bucket);
        if let Some(first_bucket) = tenant_alias.next() {
            if tenant_alias.next().is_none() {
                return if first_bucket.len() == 1 {
                    first_bucket.first()
                } else {
                    disambiguate_candidates(first_bucket, raw)
                };
            }
        }
        None
    }
}

fn disambiguate_candidates<'a>(
    candidates: &'a [Arc<CompiledParser>],
    raw: &str,
) -> Option<&'a Arc<CompiledParser>> {
    let trimmed = raw.trim_start();
    let is_json = trimmed.starts_with('{');
    let has_xml_envelope = |s: &str| {
        crate::ingest::fingerprint::find_event_open_tag(s).is_some_and(|ev_pos| {
            crate::ingest::fingerprint::has_valid_windows_xml_envelope(&s[ev_pos..])
        })
    };
    let is_xml = !is_json
        && (crate::ingest::fingerprint::starts_with_event_open_tag(trimmed)
            || trimmed.starts_with("<?xml")
            || has_xml_envelope(trimmed));

    if is_xml {
        if let Some(c) = candidates
            .iter()
            .find(|p| p.info.name.contains("_xml"))
        {
            return Some(c);
        }
    } else if is_json {
        if let Some(c) = candidates
            .iter()
            .find(|p| !p.info.name.contains("_xml") && !p.info.name.contains("_text"))
        {
            return Some(c);
        }
    } else if let Some(c) = candidates
        .iter()
        .find(|p| p.info.name.contains("_text"))
    {
        return Some(c);
    }
    candidates.first()
}

/// Lock-free Auto-OCSF VRL parser registry backed by [`ArcSwap`].
pub struct ParserRegistry {
    snapshot: Arc<ArcSwap<RegistrySnapshot>>,
    quarantine: Arc<UnknownQuarantine>,
    shape_catalog: Arc<SourceShapeCatalog>,
    drift_sample_budget: Arc<DriftSampleBudget>,
    dirty_data_policy: ArcSwap<DirtyDataPolicy>,
    baseline_warmup_events: AtomicUsize,
    total_events: AtomicU64,
    direct_ocsf_events: AtomicU64,
    vrl_events: AtomicU64,
    unknown_events: AtomicU64,
    vrl_error_events: AtomicU64,
    vrl_slow_events: AtomicU64,
    vrl_breaker_skipped_events: AtomicU64,
    vrl_breaker_trips: AtomicU64,
    pipeline_dropped_events: AtomicU64,
    clock_skew_clamped_events: AtomicU64,
    oversize_rejected_events: AtomicU64,
    raw_data_truncated_events: AtomicU64,
    /// Round 3 #13 (R2 D10): per-source device-clock zones pushed by the API from
    /// `log_sources.timezone`, keyed by lowercased source type. Takes precedence over the
    /// parser YAML's `default_timezone`; only zone-less timestamps are affected.
    source_timezones: ArcSwap<HashMap<String, IngestTimeZone>>,
}

impl Default for ParserRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ParserRegistry {
    /// Create an empty registry (ready for `load_from_dir` or `hot_swap_parser`).
    pub fn new() -> Self {
        // Warm cached VRL stdlib registry upfront so the first `hot_swap_parser`
        // call never pays one-time stdlib table initialization latency.
        let _ = &*VRL_STDLIB;
        let snapshot = Arc::new(ArcSwap::from_pointee(RegistrySnapshot::new()));
        let quarantine = Arc::new(UnknownQuarantine::default());
        let shape_catalog = Arc::new(SourceShapeCatalog::from_env());
        let weak_snap = Arc::downgrade(&snapshot);
        let weak_catalog = Arc::downgrade(&shape_catalog);
        quarantine.set_extra_scrub_hook(Arc::new(move |scrub| {
            let mut scrubbed = 0usize;
            if let Some(snap_arc) = weak_snap.upgrade() {
                let snap = snap_arc.load();
                scrubbed += scrub_drift_samples_in_snapshot(&snap, scrub);
            }
            if let Some(cat_arc) = weak_catalog.upgrade() {
                scrubbed += cat_arc.scrub_with_mutator(scrub);
            }
            scrubbed
        }));
        Self {
            snapshot,
            quarantine,
            shape_catalog,
            drift_sample_budget: Arc::new(DriftSampleBudget::from_env()),
            dirty_data_policy: ArcSwap::from_pointee(DirtyDataPolicy::default()),
            baseline_warmup_events: AtomicUsize::new(DEFAULT_BASELINE_WARMUP_EVENTS),
            total_events: AtomicU64::new(0),
            direct_ocsf_events: AtomicU64::new(0),
            vrl_events: AtomicU64::new(0),
            unknown_events: AtomicU64::new(0),
            vrl_error_events: AtomicU64::new(0),
            vrl_slow_events: AtomicU64::new(0),
            vrl_breaker_skipped_events: AtomicU64::new(0),
            vrl_breaker_trips: AtomicU64::new(0),
            pipeline_dropped_events: AtomicU64::new(0),
            clock_skew_clamped_events: AtomicU64::new(0),
            oversize_rejected_events: AtomicU64::new(0),
            raw_data_truncated_events: AtomicU64::new(0),
            source_timezones: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// Return current globally retained bytes across all parser drift sample buffers (`NEW-P2-03`).
    pub fn drift_retained_sample_bytes(&self) -> usize {
        self.drift_sample_budget.retained_bytes()
    }

    /// Return configured global max retained bytes across all parser drift sample buffers (`NEW-P2-03`).
    pub fn drift_max_sample_bytes(&self) -> usize {
        self.drift_sample_budget.max_bytes()
    }

    /// Override global max retained bytes across all parser drift sample buffers (tests/tuning).
    pub fn set_drift_max_sample_bytes(&self, max_bytes: usize) {
        self.drift_sample_budget.set_max_bytes(max_bytes);
    }

    /// P0-09: Scrub resident per-tenant parser drift sample rings and keys for GDPR erasure.
    pub fn scrub_drift_samples(&self, scrub: &dyn Fn(&str, &mut String) -> bool) -> usize {
        let snap = self.snapshot.load();
        scrub_drift_samples_in_snapshot(&snap, scrub)
    }

    /// Access the strictly tenant-isolated, bounded live [`SourceShapeCatalog`] (`NAN-6207`).
    pub fn shape_catalog(&self) -> &Arc<SourceShapeCatalog> {
        &self.shape_catalog
    }

    /// Scrub ALL in-memory raw sample stores owned by this registry (unknown quarantine,
    /// per-tenant drift sample rings, and [`SourceShapeCatalog`]) for GDPR Art. 17 erasure.
    pub fn scrub_for_gdpr(&self, scrub: &dyn Fn(&str, &mut String) -> bool) -> usize {
        // `quarantine.scrub_samples` invokes the registered extra hook which also scrubs drift
        // rings and `shape_catalog`; keeping this unified entrypoint ensures complete erasure.
        self.quarantine.scrub_samples(scrub)
    }

    /// Replace the per-source timezone map (round 3 #13). Every spec is validated first; when
    /// any is unrecognized nothing is applied and the bad entries are returned, so a typo never
    /// silently reverts a source to UTC.
    pub fn set_source_timezones(
        &self,
        specs: &HashMap<String, String>,
    ) -> std::result::Result<usize, Vec<(String, String)>> {
        let mut next = HashMap::with_capacity(specs.len());
        let mut bad = Vec::new();
        for (source_type, spec) in specs {
            let key = source_type.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            match parse_ingest_timezone(spec) {
                Some(tz) => {
                    next.insert(key, tz);
                }
                None => bad.push((source_type.clone(), spec.clone())),
            }
        }
        if !bad.is_empty() {
            bad.sort();
            return Err(bad);
        }
        let n = next.len();
        self.source_timezones.store(Arc::new(next));
        Ok(n)
    }

    /// The configured device-clock zone for `source_type`, if the API pushed one. A source
    /// type that is an alias (a `match_values` entry) of a loaded parser resolves through that
    /// parser (round 3 a6-8): the zone of the alias itself first, then the parser's name, then
    /// its other aliases.
    pub fn source_timezone(&self, source_type: &str) -> Option<IngestTimeZone> {
        let key = source_type.trim().to_ascii_lowercase();
        let map = self.source_timezones.load();
        if map.is_empty() {
            return None;
        }
        if let Some(tz) = map.get(&key) {
            return Some(*tz);
        }
        let info = self.get_parser_info(&key)?;
        Self::zone_for_parser_in(&map, None, &info)
    }

    /// The zone for an event parsed by `info`, sent with `source_hint` (round 3 a6-8). Order:
    /// the hint the event came with (often the log source's own source type, possibly an alias),
    /// the parser's name, then its aliases in `match_values` order. Cheap when no zone is set.
    pub fn source_timezone_for_parser(
        &self,
        source_hint: Option<&str>,
        info: &ParserInfo,
    ) -> Option<IngestTimeZone> {
        let map = self.source_timezones.load();
        if map.is_empty() {
            return None;
        }
        Self::zone_for_parser_in(&map, source_hint, info)
    }

    fn zone_for_parser_in(
        map: &HashMap<String, IngestTimeZone>,
        source_hint: Option<&str>,
        info: &ParserInfo,
    ) -> Option<IngestTimeZone> {
        // Hot path (every parsed event once any zone is set): keys are stored lowercased, so a
        // name that is already trimmed lowercase is looked up without allocating.
        fn get_ci(map: &HashMap<String, IngestTimeZone>, k: &str) -> Option<IngestTimeZone> {
            let t = k.trim();
            if t.is_empty() {
                return None;
            }
            if t.bytes().any(|b| b.is_ascii_uppercase()) {
                map.get(&t.to_ascii_lowercase()).copied()
            } else {
                map.get(t).copied()
            }
        }
        if let Some(tz) = source_hint.and_then(|h| get_ci(map, h)) {
            return Some(tz);
        }
        std::iter::once(info.name.as_str())
            .chain(info.match_values.iter().map(String::as_str))
            .find_map(|k| get_ci(map, k))
    }

    /// The pushed source-type -> zone map, as zone specs (for persistence, round 3 a6-16).
    pub fn source_timezone_specs(&self) -> HashMap<String, String> {
        self.source_timezones
            .load()
            .iter()
            .map(|(k, tz)| (k.clone(), tz.spec()))
            .collect()
    }

    /// Builder helper to configure reservoir-sampled drift baseline warmup events (default `500`).
    pub fn with_baseline_warmup_events(self, warmup_events: usize) -> Self {
        self.baseline_warmup_events
            .store(warmup_events.max(1), Ordering::Relaxed);
        self
    }

    /// Return the configured baseline warmup event target for newly loaded/swapped parsers.
    #[inline]
    pub fn baseline_warmup_events(&self) -> usize {
        self.baseline_warmup_events.load(Ordering::Relaxed)
    }

    /// Update the baseline warmup event target for newly loaded/swapped parsers.
    pub fn set_baseline_warmup_events(&self, warmup_events: usize) {
        self.baseline_warmup_events
            .store(warmup_events.max(1), Ordering::Relaxed);
    }

    /// Builder helper to configure a custom [`DirtyDataPolicy`] on this registry.
    pub fn with_dirty_data_policy(self, policy: DirtyDataPolicy) -> Self {
        self.dirty_data_policy.store(Arc::new(policy));
        self
    }

    /// Return the currently active [`DirtyDataPolicy`].
    #[inline]
    pub fn dirty_data_policy(&self) -> DirtyDataPolicy {
        **self.dirty_data_policy.load()
    }

    /// Atomically update the active [`DirtyDataPolicy`] via lock-free `ArcSwap`.
    pub fn set_dirty_data_policy(&self, policy: DirtyDataPolicy) {
        self.dirty_data_policy.store(Arc::new(policy));
    }

    /// Increment the atomic `oversize_rejected_events` counter (used by HTTP front-door fast-path
    /// line-size rejection before JSON decoding).
    #[inline]
    pub fn record_oversize_rejected(&self) {
        self.oversize_rejected_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Load and compile all `*/parser.yaml` files under `dir` (default: [`DEFAULT_PARSERS_DIR`]).
    pub fn load_from_dir<P: AsRef<Path>>(dir: P) -> anyhow::Result<(Self, LoadReport)> {
        let reg = Self::new();
        let report = reg.reload_from_dir(dir)?;
        Ok((reg, report))
    }

    /// Load and compile all `*/parser.yaml` files from `dir` and atomically swap them in.
    pub fn reload_from_dir<P: AsRef<Path>>(&self, dir: P) -> anyhow::Result<LoadReport> {
        let started = std::time::Instant::now();
        let raw_dir = dir.as_ref();
        let resolved_buf;
        let dir = if raw_dir == Path::new(DEFAULT_PARSERS_DIR) && !dir_has_parser_yamls(raw_dir) {
            resolved_buf = resolve_default_parsers_dir();
            resolved_buf.as_path()
        } else {
            raw_dir
        };
        let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                let yaml_path = path.join("parser.yaml");
                if yaml_path.is_file() {
                    let stem = entry.file_name().to_string_lossy().into_owned();
                    entries.push((stem, yaml_path));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let total_found = entries.len();
        // Warm VRL stdlib once before spawning parallel compile workers.
        let _ = &*VRL_STDLIB;

        enum CompiledOutcome {
            Ok(Box<(String, ParserYaml, CompiledVrlProgram)>),
            Err(CompileFailure),
        }

        let available_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(DEFAULT_MAX_BOOT_COMPILE_WORKERS);
        let env_workers = std::env::var(ENV_PARSER_COMPILE_WORKERS).ok();
        let worker_count =
            resolve_boot_compile_workers(env_workers.as_deref(), available_cpus, total_found);
        let chunk_size = total_found.div_ceil(worker_count).max(1);

        let outcomes: Vec<CompiledOutcome> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in entries.chunks(chunk_size) {
                let handle = std::thread::Builder::new()
                    .name("vrl-load-worker".to_string())
                    .stack_size(COMPILE_STACK_BYTES)
                    .spawn_scoped(scope, move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for (dir_stem, yaml_path) in chunk {
                            let content = match std::fs::read_to_string(yaml_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    local.push(CompiledOutcome::Err(CompileFailure {
                                        path: yaml_path.display().to_string(),
                                        name: dir_stem.clone(),
                                        error: format!("read error: {e}"),
                                    }));
                                    continue;
                                }
                            };
                            let parsed_yaml: ParserYaml = match serde_yaml::from_str(&content) {
                                Ok(y) => y,
                                Err(e) => {
                                    local.push(CompiledOutcome::Err(CompileFailure {
                                        path: yaml_path.display().to_string(),
                                        name: dir_stem.clone(),
                                        error: format!("YAML parse error: {e}"),
                                    }));
                                    continue;
                                }
                            };
                            match compile_vrl_program_on_current_thread(&parsed_yaml.parser_vrl) {
                                Ok(compiled_prog) => local.push(CompiledOutcome::Ok(Box::new((
                                    dir_stem.clone(),
                                    parsed_yaml,
                                    compiled_prog,
                                )))),
                                Err(err) => local.push(CompiledOutcome::Err(CompileFailure {
                                    path: yaml_path.display().to_string(),
                                    name: parsed_yaml.name,
                                    error: err,
                                })),
                            }
                        }
                        local
                    })
                    .expect("spawn vrl-load-worker thread");
                handles.push(handle);
            }
            let mut all = Vec::with_capacity(total_found);
            for h in handles {
                all.extend(h.join().expect("vrl-load-worker thread panicked"));
            }
            all
        });

        let mut failures = Vec::new();
        let mut next_snap = (**self.snapshot.load()).clone();
        next_snap.generation += 1;

        let mut compiled_ok = 0usize;
        let mut native_residual_spill_ok = 0usize;
        for outcome in outcomes {
            match outcome {
                CompiledOutcome::Ok(boxed) => {
                    let (dir_stem, parsed_yaml, program) = *boxed;
                    if program.has_native_residual_spill() {
                        native_residual_spill_ok += 1;
                    }
                    let name_lc = parsed_yaml.name.to_ascii_lowercase();
                    let source_type_id = next_snap.allocate_pinned_id(&name_lc);
                    let ocsf_version = OcsfVersion::parse(&parsed_yaml.ocsf_version);
                    let allows_base_event = parser_yaml_allows_base_event(&parsed_yaml);
                    let default_timezone = parsed_yaml
                        .default_timezone
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let default_tz_offset = default_timezone
                        .as_deref()
                        .and_then(parse_ingest_timezone);
                    let parser_revision =
                        format_builtin_parser_revision(parsed_yaml.parser_vrl.as_bytes());
                    let info = ParserInfo {
                        name: parsed_yaml.name,
                        ocsf_version: parsed_yaml.ocsf_version,
                        match_values: parsed_yaml.match_values,
                        category: parsed_yaml.category,
                        vendor: parsed_yaml.vendor,
                        product: parsed_yaml.product,
                        source_type_id,
                        vrl_bytes: parsed_yaml.parser_vrl.len(),
                        auto_forged: false,
                        is_pipeline: false,
                        pipeline_load_failed: false,
                        tenant_scope: None,
                        default_timezone,
                        parser_revision,
                        ocsf_auto_normalize: parsed_yaml.ocsf_auto_normalize,
                    };
                    let warmup_target = self.baseline_warmup_events();
                    let compiled = Arc::new(CompiledParser {
                        info,
                        ocsf_version,
                        default_tz_offset,
                        revision: 0,
                        program: Arc::new(program),
                        parsed_count: AtomicU64::new(0),
                        drift: Arc::new(ParserDriftCounters::new_with_budget(
                            None,
                            warmup_target,
                            allows_base_event,
                            Arc::clone(&self.drift_sample_budget),
                        )),
                        static_baseline_unmapped_keys: RwLock::new(None),
                        drift_budget: Arc::clone(&self.drift_sample_budget),
                        per_tenant_drift: RwLock::new(HashMap::new()),
                        vrl_guard: VrlTimeGuard::default(),
                    });
                    next_snap.insert_parser(compiled, Some(&dir_stem));
                    compiled_ok += 1;
                }
                CompiledOutcome::Err(fail) => failures.push(fail),
            }
        }

        self.snapshot.store(Arc::new(next_snap));
        if native_residual_spill_ok > 0 {
            tracing::debug!(
                compiled_ok,
                native_residual_spill_ok,
                "lowered NAN-2421 residual spill blocks to native Rust executor"
            );
        }

        Ok(LoadReport {
            total_found,
            compiled_ok,
            failures,
            compile_elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Atomically compile and hot-swap (or install) a VRL parser via `ArcSwap`
    /// with zero dropped events and `< 1 ms` swap latency.
    ///
    /// Returns the new hot-reload generation number.
    pub fn hot_swap_parser(
        &self,
        name: &str,
        vrl_src: &str,
        ocsf_version: &str,
    ) -> Result<u64, String> {
        self.hot_swap_parser_with_options(name, vrl_src, ocsf_version, &[], None)
    }

    /// Atomically compile and hot-swap a VRL parser AND optionally bind a
    /// quarantined structural fingerprint so future unhinted logs matching that
    /// unknown shape route immediately to the newly promoted parser!
    pub fn hot_swap_parser_with_options(
        &self,
        name: &str,
        vrl_src: &str,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
    ) -> Result<u64, String> {
        let program = compile_vrl_program(vrl_src)?;
        self.hot_swap_compiled_parser_inner(
            name,
            program,
            vrl_src.len(),
            Some(vrl_src.as_bytes()),
            ocsf_version,
            match_values,
            promote_fingerprint,
            HotSwapParserMetadata::default(),
        )
    }

    /// Atomically compile and hot-swap a VRL parser scoped to `tenant_id` (removes ONLY
    /// `tenant_id`'s quarantine bucket for `promote_fingerprint`!).
    pub fn hot_swap_parser_for_tenant(
        &self,
        tenant_id: &str,
        name: &str,
        vrl_src: &str,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
    ) -> Result<u64, String> {
        // Carbon-06 P0-2: refuse empty/whitespace tenant_id so a tenant-scoped hot-swap can
        // never silently escalate to global scope (`tenant_scope: None`) and overwrite built-ins!
        let tid = tenant_id.trim();
        if tid.is_empty() {
            return Err("tenant_id must not be empty for tenant-scoped parser hot-swap".to_string());
        }
        let program = compile_vrl_program(vrl_src)?;
        self.hot_swap_compiled_parser_inner(
            name,
            program,
            vrl_src.len(),
            Some(vrl_src.as_bytes()),
            ocsf_version,
            match_values,
            promote_fingerprint,
            HotSwapParserMetadata {
                tenant_scope: Some(tid.to_string()),
                ..HotSwapParserMetadata::default()
            },
        )
    }

    /// Check whether an `auto_forged: true` parser with `name` and `match_values` would collide
    /// with any loaded non-`auto_forged` built-in parser in global `by_name` or `by_match`.
    pub fn would_auto_forged_collide_with_builtin(
        &self,
        name: &str,
        match_values: &[String],
    ) -> Option<String> {
        let snap = self.snapshot.load();
        let name_lc = name.trim().to_ascii_lowercase();
        let mv: Vec<String> = if match_values.is_empty() {
            vec![name.strip_suffix("_ocsf").unwrap_or(name).to_string()]
        } else {
            match_values.to_vec()
        };
        snap.builtin_collision(&name_lc, &mv)
    }

    /// Fallible variant of [`Self::hot_swap_compiled_parser_with_metadata`] that explicitly returns
    /// `Err` if an `auto_forged: true` hot-swap attempts to overwrite or shadow a non-`auto_forged`
    /// built-in parser in `by_name`/`by_match`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_hot_swap_compiled_parser_with_metadata(
        &self,
        name: &str,
        program: Program,
        vrl_bytes: usize,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
        meta: HotSwapParserMetadata,
    ) -> Result<u64, String> {
        self.try_hot_swap_compiled_vrl_program_with_metadata(
            name,
            CompiledVrlProgram::from_raw_program(program),
            vrl_bytes,
            None,
            ocsf_version,
            match_values,
            promote_fingerprint,
            meta,
        )
    }

    /// Variant of [`Self::try_hot_swap_compiled_parser_with_metadata`] accepting a lowered
    /// [`CompiledVrlProgram`] (with optional native Rust `# NAN-2421` residual spill).
    #[allow(clippy::too_many_arguments)]
    pub fn try_hot_swap_compiled_vrl_program_with_metadata(
        &self,
        name: &str,
        program: CompiledVrlProgram,
        vrl_bytes: usize,
        vrl_source_bytes: Option<&[u8]>,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
        meta: HotSwapParserMetadata,
    ) -> Result<u64, String> {
        self.hot_swap_compiled_parser_inner(
            name,
            program,
            vrl_bytes,
            vrl_source_bytes,
            ocsf_version,
            match_values,
            promote_fingerprint,
            meta,
        )
    }

    /// Atomically hot-swap an ALREADY-COMPILED VRL [`Program`] with full [`HotSwapParserMetadata`]
    /// (tenant scope, vendor/product metadata, `auto_forged` badge, and pre-seeded baseline
    /// unmapped keys for immediate schema-drift monitoring).
    ///
    /// Note: if `meta.auto_forged` is `true` and would collide with a non-`auto_forged` built-in
    /// parser, the swap is refused (returning the unchanged generation) rather than overwriting
    /// built-in parsers. Prefer [`Self::try_hot_swap_compiled_parser_with_metadata`] when callers
    /// need the structured rejection error.
    #[allow(clippy::too_many_arguments)]
    pub fn hot_swap_compiled_parser_with_metadata(
        &self,
        name: &str,
        program: Program,
        vrl_bytes: usize,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
        meta: HotSwapParserMetadata,
    ) -> u64 {
        match self.hot_swap_compiled_parser_inner(
            name,
            CompiledVrlProgram::from_raw_program(program),
            vrl_bytes,
            None,
            ocsf_version,
            match_values,
            promote_fingerprint,
            meta,
        ) {
            Ok(gen) => gen,
            Err(err) => {
                tracing::warn!(parser = name, error = %err, "refused auto-forged hot-swap");
                self.generation()
            }
        }
    }

    /// Atomically hot-swap an ALREADY-COMPILED VRL [`Program`] via lock-free `ArcSwap`
    /// (`< 100 µs`, zero redundant recompilation) and optionally promote a quarantined fingerprint
    /// globally.
    pub fn hot_swap_compiled_parser_with_options(
        &self,
        name: &str,
        program: Program,
        vrl_bytes: usize,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
    ) -> u64 {
        self.hot_swap_compiled_parser_inner(
            name,
            CompiledVrlProgram::from_raw_program(program),
            vrl_bytes,
            None,
            ocsf_version,
            match_values,
            promote_fingerprint,
            HotSwapParserMetadata::default(),
        )
        .unwrap_or_else(|_| self.generation())
    }

    /// Atomically hot-swap an ALREADY-COMPILED VRL [`Program`] scoped to `tenant_id` —
    /// binds `promote_fingerprint` and removes ONLY `tenant_id`'s quarantine bucket so other
    /// tenants' quarantine samples and routing remain strictly isolated!
    #[allow(clippy::too_many_arguments)]
    pub fn hot_swap_compiled_parser_for_tenant(
        &self,
        tenant_id: &str,
        name: &str,
        program: Program,
        vrl_bytes: usize,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
    ) -> u64 {
        // Carbon-06 P0-2: refuse blank tenant_id so a tenant-scoped hot-swap never escalates to
        // global scope and overwrites built-in parsers.
        let tid = tenant_id.trim();
        if tid.is_empty() {
            tracing::warn!(parser = name, "rejected tenant-scoped hot-swap with empty tenant_id");
            return self.generation();
        }
        self.hot_swap_compiled_parser_inner(
            name,
            CompiledVrlProgram::from_raw_program(program),
            vrl_bytes,
            None,
            ocsf_version,
            match_values,
            promote_fingerprint,
            HotSwapParserMetadata {
                tenant_scope: Some(tid.to_string()),
                ..HotSwapParserMetadata::default()
            },
        )
        .unwrap_or_else(|_| self.generation())
    }

    /// Atomically install or hot-swap a compiled Nano Pipe / Log Source pipeline override scoped
    /// strictly to `tenant_id` (`is_pipeline: true`, `auto_forged: false`).
    ///
    /// May shadow a global built-in parser (e.g. `okta`, `aws_cloudtrail`, `linux_syslog`) or a
    /// tenant forged parser for `tenant_id` ONLY, without mutating global `by_name`/`by_match`
    /// or impacting any other tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn hot_swap_pipeline_parser(
        &self,
        tenant_id: &str,
        name: &str,
        program: Program,
        vrl_bytes: usize,
        vrl_source_bytes: Option<&[u8]>,
        ocsf_version: &str,
        match_values: &[String],
    ) -> Result<u64, String> {
        self.hot_swap_pipeline_compiled_parser(
            tenant_id,
            name,
            CompiledVrlProgram::from_raw_program(program),
            vrl_bytes,
            vrl_source_bytes,
            ocsf_version,
            match_values,
        )
    }

    /// Variant of [`Self::hot_swap_pipeline_parser`] accepting a lowered [`CompiledVrlProgram`]
    /// so tenant-scoped pipelines with `# NAN-2421 residual spill` execute via the native Rust
    /// residual-spill engine.
    #[allow(clippy::too_many_arguments)]
    pub fn hot_swap_pipeline_compiled_parser(
        &self,
        tenant_id: &str,
        name: &str,
        program: CompiledVrlProgram,
        vrl_bytes: usize,
        vrl_source_bytes: Option<&[u8]>,
        ocsf_version: &str,
        match_values: &[String],
    ) -> Result<u64, String> {
        let tid = tenant_id.trim();
        if tid.is_empty() {
            return Err("tenant_id must not be empty for tenant-scoped pipeline hot-swap".to_string());
        }
        let pname = name.trim();
        if pname.is_empty() {
            return Err("pipeline name must not be empty".to_string());
        }
        self.hot_swap_compiled_parser_inner(
            pname,
            program,
            vrl_bytes,
            vrl_source_bytes,
            ocsf_version,
            match_values,
            None,
            HotSwapParserMetadata {
                tenant_scope: Some(tid.to_string()),
                auto_forged: false,
                is_pipeline: true,
                ..HotSwapParserMetadata::default()
            },
        )
    }

    /// Install a fail-closed quarantine stub for a persisted tenant pipeline whose VRL failed to
    /// compile on startup (P2-6 & P1-1): routes matching tenant events directly into redacted
    /// pipeline-failure quarantine without ever executing VRL or falling open to built-in parsers.
    pub fn hot_swap_failed_pipeline_stub(
        &self,
        tenant_id: &str,
        name: &str,
        ocsf_version: &str,
        match_values: &[String],
    ) -> Result<u64, String> {
        let tid = tenant_id.trim();
        if tid.is_empty() {
            return Err("tenant_id must not be empty for failed pipeline stub".to_string());
        }
        let pname = name.trim();
        if pname.is_empty() {
            return Err("pipeline name must not be empty".to_string());
        }
        let noop_program = CompiledVrlProgram::from_raw_program(compile_vrl(". = {}")?);
        self.hot_swap_compiled_parser_impl(
            pname,
            noop_program,
            0,
            None,
            ocsf_version,
            match_values,
            None,
            HotSwapParserMetadata {
                tenant_scope: Some(tid.to_string()),
                auto_forged: false,
                is_pipeline: true,
                ..HotSwapParserMetadata::default()
            },
            true,
        )
    }

    /// Atomically remove a tenant-scoped pipeline override for `(tenant_id, name)` via lock-free
    /// `ArcSwap`, immediately restoring any underlying forged parser or global built-in for that
    /// tenant with zero impact on other tenants.
    ///
    /// Returns `Some(new_generation)` if a pipeline entry was removed, or `None` if absent.
    pub fn remove_pipeline_parser(&self, tenant_id: &str, name: &str) -> Option<u64> {
        let tid = tenant_id.trim().to_ascii_lowercase();
        let name_lc = name.trim().to_ascii_lowercase();
        if tid.is_empty() || name_lc.is_empty() {
            return None;
        }
        let mut removed_gen: Option<u64> = None;
        self.snapshot.rcu(|current| {
            let key = (tid.clone(), name_lc.clone());
            if !current.by_tenant_pipeline_name.contains_key(&key) {
                removed_gen = None;
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            let _ = next.remove_tenant_pipeline(&tid, &name_lc);
            next.generation += 1;
            removed_gen = Some(next.generation);
            Arc::new(next)
        });
        removed_gen
    }

    /// List active tenant-scoped pipeline overrides (optionally filtered to `tenant_filter`),
    /// sorted by `(tenant_scope, name)`.
    pub fn list_pipeline_parsers(&self, tenant_filter: Option<&str>) -> Vec<ParserInfo> {
        let filter = tenant_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let snap = self.snapshot.load();
        let mut out: Vec<ParserInfo> = snap
            .by_tenant_pipeline_name
            .iter()
            .filter(|((tid, _), _)| filter.as_deref().is_none_or(|f| f == tid))
            .map(|(_, p)| p.info.clone())
            .collect();
        out.sort_by(|a, b| a.tenant_scope.cmp(&b.tenant_scope).then_with(|| a.name.cmp(&b.name)));
        out
    }

    /// Count how many active parsers/pipelines in this registry have lowered their `# NAN-2421`
    /// residual-spill block to the native Rust engine (`NAN-6245`).
    pub fn native_residual_spill_parser_count(&self) -> usize {
        let snap = self.snapshot.load();
        snap.by_name
            .values()
            .chain(snap.by_tenant_name.values())
            .chain(snap.by_tenant_pipeline_name.values())
            .filter(|p| p.program.has_native_residual_spill())
            .count()
    }

    #[allow(clippy::too_many_arguments)]
    fn hot_swap_compiled_parser_inner(
        &self,
        name: &str,
        program: CompiledVrlProgram,
        vrl_bytes: usize,
        vrl_source_bytes: Option<&[u8]>,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
        meta: HotSwapParserMetadata,
    ) -> Result<u64, String> {
        self.hot_swap_compiled_parser_impl(
            name,
            program,
            vrl_bytes,
            vrl_source_bytes,
            ocsf_version,
            match_values,
            promote_fingerprint,
            meta,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn hot_swap_compiled_parser_impl(
        &self,
        name: &str,
        program: CompiledVrlProgram,
        vrl_bytes: usize,
        vrl_source_bytes: Option<&[u8]>,
        ocsf_version: &str,
        match_values: &[String],
        promote_fingerprint: Option<&str>,
        meta: HotSwapParserMetadata,
        pipeline_load_failed: bool,
    ) -> Result<u64, String> {
        let parsed_ver = OcsfVersion::parse(ocsf_version);
        let name_owned = name.to_string();
        let name_lc = name.to_ascii_lowercase();
        let ocsf_ver_owned = ocsf_version.to_string();
        let mv_owned = if match_values.is_empty() {
            vec![name.strip_suffix("_ocsf").unwrap_or(name).to_string()]
        } else {
            match_values.to_vec()
        };
        let fp_owned = promote_fingerprint.map(str::to_owned);
        let explicit_tenant_scope = meta
            .tenant_scope
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_ascii_lowercase);
        if meta.is_pipeline && explicit_tenant_scope.is_none() {
            return Err("tenant_scope is required for pipeline overrides".to_string());
        }
        if meta.is_pipeline
            && (is_privileged_internal_source_type(&name_lc)
                || mv_owned
                    .iter()
                    .any(|m| is_privileged_internal_source_type(m)))
        {
            return Err(format!(
                "pipeline override `{name}` cannot claim a privileged internal source type"
            ));
        }
        // P0-4: Every `auto_forged: true` parser (and every tenant-scoped parser) is strictly
        // namespaced under `(tenant_id, parser_name)` in `by_tenant_name`/`by_tenant_match` (or
        // `by_tenant_pipeline_*` for pipelines) and NEVER written to global `by_name`/`by_match`!
        let effective_tenant_scope = if meta.auto_forged && !meta.is_pipeline {
            Some(
                explicit_tenant_scope
                    .clone()
                    .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string()),
            )
        } else {
            explicit_tenant_scope.clone()
        };
        let sha8 = match vrl_source_bytes {
            Some(bytes) => sha256_hex_8(bytes),
            None => {
                let fallback_fp = format!(
                    "{name_lc}:{ocsf_version}:{vrl_bytes}:{:?}:{:?}:{:?}",
                    program.program,
                    program
                        .residual_spill
                        .as_ref()
                        .map(|s| s.transforms_fingerprint()),
                    program.post_program,
                );
                sha256_hex_8(fallback_fp.as_bytes())
            }
        };
        let program_arc = Arc::new(program);
        let warmup_target = meta
            .baseline_warmup_events
            .unwrap_or_else(|| self.baseline_warmup_events());
        let static_baseline_opt = meta.baseline_unmapped_keys.clone();
        let drift_arc = Arc::new(ParserDriftCounters::new_with_budget(
            meta.baseline_unmapped_keys,
            warmup_target,
            false,
            Arc::clone(&self.drift_sample_budget),
        ));

        let mut new_gen = 0u64;
        let mut rejected: Option<String> = None;
        let mut installed_stid = 0u16;
        let mut installed_hints: Vec<String> = Vec::new();
        let mut fp_distinct_parsers = 1usize;
        // Lock-free atomic swap via ArcSwap::rcu — readers never block and zero events drop.
        self.snapshot.rcu(|current| {
            if meta.auto_forged && !meta.is_pipeline {
                let collision = if meta.allow_tenant_builtin_override {
                    current.builtin_collision_for_override(&name_lc, &mv_owned)
                } else {
                    current.builtin_collision(&name_lc, &mv_owned)
                };
                if let Some(collision) = collision {
                    rejected = Some(collision);
                    return Arc::clone(current);
                }
            }
            rejected = None;

            let mut next = (**current).clone();
            next.generation += 1;
            new_gen = next.generation;

            // For tenant pipeline overrides, reuse the shadowed global built-in's pinned
            // `source_type_id` when overriding a built-in (by canonical name OR non-generic alias,
            // preserving RBAC/query continuity even after a pipeline rename).
            let shadowed_global = if meta.is_pipeline {
                let mut candidates: Vec<&str> = Vec::with_capacity(1 + mv_owned.len());
                if !is_generic_source_hint(&name_lc) {
                    candidates.push(name_lc.as_str());
                }
                for mv in &mv_owned {
                    if !is_generic_source_hint(mv) {
                        candidates.push(mv.as_str());
                    }
                }
                candidates.into_iter().find_map(|cand| {
                    next.resolve_global_hint(cand, "")
                        .or_else(|| next.resolve_global_hint(&format!("{cand}_ocsf"), ""))
                        .cloned()
                })
            } else {
                None
            };
            let source_type_id = shadowed_global
                .as_ref()
                .map(|p| p.info.source_type_id)
                .unwrap_or_else(|| next.allocate_pinned_id(&name_lc));

            let existing = if meta.is_pipeline {
                effective_tenant_scope
                    .as_ref()
                    .and_then(|tid| next.by_tenant_pipeline_name.get(&(tid.clone(), name_lc.clone())))
            } else {
                match &effective_tenant_scope {
                    Some(tid) => next.by_tenant_name.get(&(tid.clone(), name_lc.clone())),
                    None => next.by_name.get(&name_lc),
                }
            };
            let inherited_allows_base = existing
                .is_some_and(|p| p.drift.allows_base_event.load(Ordering::Relaxed))
                || next
                    .by_name
                    .get(&name_lc)
                    .is_some_and(|p| p.drift.allows_base_event.load(Ordering::Relaxed));
            if inherited_allows_base {
                drift_arc.allows_base_event.store(true, Ordering::Relaxed);
            }
            let prev_count = existing
                .map(|p| p.parsed_count.load(Ordering::Relaxed))
                .unwrap_or(0);
            let next_revision = existing.map(|p| p.revision).unwrap_or(0).saturating_add(1);
            let category = meta
                .category
                .clone()
                .or_else(|| existing.and_then(|p| p.info.category.clone()))
                .or_else(|| shadowed_global.as_ref().and_then(|p| p.info.category.clone()));
            let vendor = meta
                .vendor
                .clone()
                .or_else(|| existing.and_then(|p| p.info.vendor.clone()))
                .or_else(|| shadowed_global.as_ref().and_then(|p| p.info.vendor.clone()));
            let product = meta
                .product
                .clone()
                .or_else(|| existing.and_then(|p| p.info.product.clone()))
                .or_else(|| shadowed_global.as_ref().and_then(|p| p.info.product.clone()));
            let default_timezone = existing
                .and_then(|p| p.info.default_timezone.clone())
                .or_else(|| {
                    shadowed_global
                        .as_ref()
                        .and_then(|p| p.info.default_timezone.clone())
                });
            let default_tz_offset = default_timezone
                .as_deref()
                .and_then(parse_ingest_timezone);
            let auto_forged = if meta.is_pipeline {
                false
            } else {
                meta.auto_forged || existing.map(|p| p.info.auto_forged).unwrap_or(false)
            };
            let parser_revision = if meta.is_pipeline {
                format!("pipe-v{next_revision}:{sha8}")
            } else {
                format!("v{next_revision}:{sha8}")
            };

            let compiled = Arc::new(CompiledParser {
                info: ParserInfo {
                    name: name_owned.clone(),
                    ocsf_version: ocsf_ver_owned.clone(),
                    match_values: mv_owned.clone(),
                    category,
                    vendor,
                    product,
                    source_type_id,
                    vrl_bytes,
                    auto_forged,
                    is_pipeline: meta.is_pipeline,
                    pipeline_load_failed,
                    tenant_scope: effective_tenant_scope.clone(),
                    default_timezone,
                    parser_revision,
                    ocsf_auto_normalize: meta.ocsf_auto_normalize,
                },
                ocsf_version: parsed_ver,
                default_tz_offset,
                revision: next_revision,
                program: Arc::clone(&program_arc),
                parsed_count: AtomicU64::new(prev_count),
                drift: Arc::clone(&drift_arc),
                static_baseline_unmapped_keys: RwLock::new(static_baseline_opt.clone()),
                drift_budget: Arc::clone(&self.drift_sample_budget),
                per_tenant_drift: RwLock::new(HashMap::new()),
                vrl_guard: VrlTimeGuard::default(),
            });

            let binding = binding_for_parser(&compiled, &name_lc);
            installed_stid = compiled.info.source_type_id;
            installed_hints = eviction_hints_for_parser(&compiled);

            if meta.is_pipeline {
                if let Some(tid) = &effective_tenant_scope {
                    next.insert_tenant_pipeline(tid, compiled);
                }
            } else {
                match &effective_tenant_scope {
                    Some(tid) => {
                        next.disabled_tenant_parsers
                            .remove(&(tid.clone(), name_lc.clone()));
                        next.insert_tenant_parser(tid, compiled);
                    }
                    None => {
                        next.insert_parser(compiled, None);
                    }
                }
            }

            if !meta.is_pipeline {
                match &effective_tenant_scope {
                    Some(tid) => {
                        // Purge any stale fingerprint bindings belonging to an earlier revision
                        // of THIS exact `(tid, name_lc)` while preserving all other feeds/parsers!
                        next.by_tenant_fingerprint.retain(|(t, _), bindings| {
                            if t == tid {
                                bindings.retain(|b| b.parser_name != name_lc);
                            }
                            !bindings.is_empty()
                        });
                    }
                    None => {
                        next.by_fingerprint.retain(|_, bindings| {
                            bindings.retain(|b| b.parser_name != name_lc);
                            !bindings.is_empty()
                        });
                    }
                }
            }

            if let Some(fp) = &fp_owned {
                match &effective_tenant_scope {
                    Some(tid) => {
                        if meta.is_pipeline {
                            next.by_tenant_fingerprint.retain(|(t, _), bindings| {
                                if t == tid {
                                    bindings.retain(|b| b.parser_name != name_lc);
                                }
                                !bindings.is_empty()
                            });
                        }
                        let entry = next
                            .by_tenant_fingerprint
                            .entry((tid.clone(), fp.clone()))
                            .or_default();
                        entry.insert(binding);
                        fp_distinct_parsers = entry
                            .iter()
                            .map(|b| b.parser_name.as_str())
                            .collect::<HashSet<_>>()
                            .len();
                    }
                    None => {
                        if meta.is_pipeline {
                            next.by_fingerprint.retain(|_, bindings| {
                                bindings.retain(|b| b.parser_name != name_lc);
                                !bindings.is_empty()
                            });
                        }
                        let entry = next.by_fingerprint.entry(fp.clone()).or_default();
                        entry.insert(binding);
                        fp_distinct_parsers = entry
                            .iter()
                            .map(|b| b.parser_name.as_str())
                            .collect::<HashSet<_>>()
                            .len();
                    }
                }
            }
            Arc::new(next)
        });

        if let Some(err) = rejected {
            return Err(err);
        }

        if let Some(fp) = promote_fingerprint {
            match effective_tenant_scope.as_deref() {
                Some(tid) => {
                    // P1-10: Evict ONLY quarantine buckets matching this feed's identity
                    // `(source_type_id, hints)`, and NEVER evict hint-free buckets when >= 2
                    // distinct active parsers share `(tid, fp)`!
                    self.quarantine.remove_for_tenant_matching_feed(
                        tid,
                        fp,
                        installed_stid,
                        &installed_hints,
                        fp_distinct_parsers <= 1,
                    );
                }
                None => {
                    if fp_distinct_parsers <= 1 {
                        self.quarantine.remove(fp);
                    }
                }
            }
        }

        if !pipeline_load_failed {
            // NAN-6208 P1-2: Reset stale `unmatched_count` / `drifted_count` in SourceShapeCatalog
            // for every canonical slug and `<slug>_ocsf` variant owned by this newly promoted or
            // replaced parser so Phase 1 rare-shape evolution does not churn hourly on old shapes.
            let mut reset_keys: HashSet<String> = HashSet::new();
            let mut push_variants = |raw: &str| {
                let norm = raw.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return;
                }
                let base = norm.strip_suffix("_ocsf").unwrap_or(&norm);
                if !base.is_empty() {
                    reset_keys.insert(base.to_string());
                    reset_keys.insert(format!("{base}_ocsf"));
                }
                reset_keys.insert(norm);
            };
            push_variants(&name_lc);
            for mv in &mv_owned {
                push_variants(mv);
            }
            for hint in &installed_hints {
                push_variants(hint);
            }
            match effective_tenant_scope.as_deref() {
                Some(tid) => {
                    for key in &reset_keys {
                        self.shape_catalog.reset_unmatched_counts(tid, key);
                    }
                }
                None => {
                    for key in &reset_keys {
                        self.shape_catalog.reset_unmatched_counts_all_tenants(key);
                    }
                }
            }
        }

        Ok(new_gen)
    }

    /// Bind an existing loaded parser name to a structural fingerprint globally so unhinted
    /// payloads with that fingerprint auto-route to `parser_name`.
    pub fn bind_fingerprint(&self, fingerprint: &str, parser_name: &str) -> Result<u64, String> {
        let name_lc = parser_name.to_ascii_lowercase();
        let snap = self.snapshot.load();
        let Some(parser) = snap.by_name.get(&name_lc) else {
            return Err(format!("parser `{parser_name}` is not loaded in registry"));
        };
        let binding = binding_for_parser(parser, &name_lc);
        let mut new_gen = 0u64;
        let mut distinct_parsers = 1usize;
        self.snapshot.rcu(|current| {
            let mut next = (**current).clone();
            next.generation += 1;
            new_gen = next.generation;
            let entry = next
                .by_fingerprint
                .entry(fingerprint.to_string())
                .or_default();
            entry.insert(binding.clone());
            distinct_parsers = entry
                .iter()
                .map(|b| b.parser_name.as_str())
                .collect::<HashSet<_>>()
                .len();
            next
        });
        if distinct_parsers <= 1 {
            self.quarantine.remove(fingerprint);
        }
        Ok(new_gen)
    }

    /// Bind an existing loaded parser name to `(tenant_id, fingerprint)` strictly for `tenant_id`
    /// using the parser's feed identity `(source_type_id, match_values)` (`P1-10`).
    ///
    /// Never overwrites another feed's binding for the same fingerprint and never removes another
    /// feed's unresolved quarantine buckets!
    pub fn bind_fingerprint_for_tenant(
        &self,
        tenant_id: &str,
        fingerprint: &str,
        parser_name: &str,
    ) -> Result<u64, String> {
        let name_lc = parser_name.to_ascii_lowercase();
        let tid_lc = tenant_id.trim().to_ascii_lowercase();
        let snap = self.snapshot.load();
        let Some(parser) = snap
            .by_tenant_name
            .get(&(tid_lc.clone(), name_lc.clone()))
            .or_else(|| snap.by_name.get(&name_lc))
        else {
            return Err(format!("parser `{parser_name}` is not loaded in registry"));
        };
        let binding = binding_for_parser(parser, &name_lc);
        let stid = parser.info.source_type_id;
        let hints = eviction_hints_for_parser(parser);
        let mut new_gen = 0u64;
        let mut distinct_parsers = 1usize;
        self.snapshot.rcu(|current| {
            let mut next = (**current).clone();
            next.generation += 1;
            new_gen = next.generation;
            let entry = next
                .by_tenant_fingerprint
                .entry((tid_lc.clone(), fingerprint.to_string()))
                .or_default();
            entry.insert(binding.clone());
            distinct_parsers = entry
                .iter()
                .map(|b| b.parser_name.as_str())
                .collect::<HashSet<_>>()
                .len();
            next
        });
        self.quarantine.remove_for_tenant_matching_feed(
            tenant_id,
            fingerprint,
            stid,
            &hints,
            distinct_parsers <= 1,
        );
        Ok(new_gen)
    }

    /// Atomically disable or re-enable a tenant-scoped auto-forged parser via lock-free `ArcSwap`
    /// (`< 1 ms`, zero dropped events, never touches global built-in parsers).
    ///
    /// - When `enabled == false`: removes the parser and its tenant fingerprint/alias bindings
    ///   from live routing and stashes them off the hot path.
    /// - When `enabled == true`: restores the stashed parser and its fingerprint/alias bindings
    ///   back into live routing without recompiling VRL.
    pub fn set_auto_parser_enabled(
        &self,
        tenant_id: &str,
        parser_name: &str,
        enabled: bool,
    ) -> Result<u64, String> {
        let tid = {
            let t = tenant_id.trim();
            if t.is_empty() {
                DEFAULT_TENANT_ID.to_string()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let name_lc = parser_name.trim().to_ascii_lowercase();
        if name_lc.is_empty() {
            return Err("parser name cannot be empty".to_string());
        }

        let mut outcome: Result<u64, String> = Err(String::new());
        self.snapshot.rcu(|current| {
            let key = (tid.clone(), name_lc.clone());
            if enabled {
                if current.by_tenant_name.contains_key(&key) {
                    outcome = Ok(current.generation);
                    return Arc::clone(current);
                }
                if !current.disabled_tenant_parsers.contains_key(&key) {
                    outcome = Err(format!(
                        "auto-forged parser `{parser_name}` is not loaded or disabled for tenant `{tid}`"
                    ));
                    return Arc::clone(current);
                }
                let mut next = (**current).clone();
                if let Some(stashed) = next.disabled_tenant_parsers.remove(&key) {
                    next.generation += 1;
                    let new_gen = next.generation;
                    next.insert_tenant_parser(&tid, stashed.parser);
                    for (fp, binding) in stashed.fingerprints {
                        next.by_tenant_fingerprint
                            .entry((tid.clone(), fp))
                            .or_default()
                            .insert(binding);
                    }
                    outcome = Ok(new_gen);
                    return Arc::new(next);
                }
                outcome = Err(format!(
                    "auto-forged parser `{parser_name}` is not disabled for tenant `{tid}`"
                ));
                Arc::clone(current)
            } else {
                if current.disabled_tenant_parsers.contains_key(&key)
                    && !current.by_tenant_name.contains_key(&key)
                {
                    outcome = Ok(current.generation);
                    return Arc::clone(current);
                }
                if !current.by_tenant_name.contains_key(&key) {
                    outcome = Err(format!(
                        "auto-forged parser `{parser_name}` is not active for tenant `{tid}`"
                    ));
                    return Arc::clone(current);
                }
                let mut next = (**current).clone();
                if let Some((parser, fingerprints)) =
                    next.remove_tenant_parser_routing(&tid, &name_lc)
                {
                    next.generation += 1;
                    let new_gen = next.generation;
                    next.disabled_tenant_parsers.insert(
                        key,
                        DisabledTenantParser {
                            parser,
                            fingerprints,
                        },
                    );
                    outcome = Ok(new_gen);
                    return Arc::new(next);
                }
                outcome = Err(format!(
                    "auto-forged parser `{parser_name}` is not active for tenant `{tid}`"
                ));
                Arc::clone(current)
            }
        });
        outcome
    }

    /// Atomically unload/delete a tenant-scoped auto-forged parser (whether currently active or
    /// disabled) from [`ParserRegistry`] via lock-free `ArcSwap` (`< 1 ms`, never touches global
    /// built-in parsers). Returns `Some(new_generation)` if the parser existed and was removed,
    /// or `None` if it was not present in memory.
    pub fn remove_auto_parser(&self, tenant_id: &str, parser_name: &str) -> Option<u64> {
        let tid = {
            let t = tenant_id.trim();
            if t.is_empty() {
                DEFAULT_TENANT_ID.to_string()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let name_lc = parser_name.trim().to_ascii_lowercase();
        if name_lc.is_empty() {
            return None;
        }

        let mut removed_gen: Option<u64> = None;
        self.snapshot.rcu(|current| {
            let key = (tid.clone(), name_lc.clone());
            let in_active = current.by_tenant_name.contains_key(&key);
            let in_disabled = current.disabled_tenant_parsers.contains_key(&key);
            if !in_active && !in_disabled {
                removed_gen = None;
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            let _ = next.remove_tenant_parser_routing(&tid, &name_lc);
            let _ = next.disabled_tenant_parsers.remove(&key);
            next.generation += 1;
            removed_gen = Some(next.generation);
            Arc::new(next)
        });
        removed_gen
    }

    /// Returns `true` if `(tenant_id, parser_name)` is currently stashed in the disabled auto-parser
    /// table for `tenant_id`.
    pub fn is_auto_parser_disabled(&self, tenant_id: &str, parser_name: &str) -> bool {
        let tid = {
            let t = tenant_id.trim();
            if t.is_empty() {
                DEFAULT_TENANT_ID.to_string()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let name_lc = parser_name.trim().to_ascii_lowercase();
        self.snapshot
            .load()
            .disabled_tenant_parsers
            .contains_key(&(tid, name_lc))
    }

    /// Returns `true` if `(tenant_id, parser_name)` is currently loaded and active in the
    /// tenant-scoped auto-forged parser routing table (`by_tenant_name`).
    pub fn has_active_tenant_auto_parser(&self, tenant_id: &str, parser_name: &str) -> bool {
        let tid = {
            let t = tenant_id.trim();
            if t.is_empty() {
                DEFAULT_TENANT_ID.to_string()
            } else {
                t.to_ascii_lowercase()
            }
        };
        let name_lc = parser_name.trim().to_ascii_lowercase();
        if name_lc.is_empty() {
            return false;
        }
        self.snapshot
            .load()
            .by_tenant_name
            .get(&(tid, name_lc))
            .is_some_and(|p| p.info.auto_forged && !p.info.is_pipeline)
    }

    /// Return the set of all `(tenant_id, parser_name_lc)` currently loaded and active in the
    /// tenant-scoped auto-forged parser routing table from a single lock-free `ArcSwap::load()`.
    pub fn active_tenant_auto_parser_keys(&self) -> HashSet<(String, String)> {
        let snap = self.snapshot.load();
        snap.by_tenant_name
            .iter()
            .filter(|(_, p)| p.info.auto_forged && !p.info.is_pipeline)
            .map(|((t, n), _)| (t.clone(), n.clone()))
            .collect()
    }

    /// Parse one raw log payload into a normalized [`OcsfRecord`] with a freshly
    /// minted self-routing RFC 9562 `UUIDv8`.
    ///
    /// Routing order:
    /// 1. **Direct OCSF fast path**: if incoming JSON already carries `class_uid`
    ///    and `metadata.version`, skip VRL completely (`>50k EPS/core`).
    /// 2. **Explicit `source_hint`**: resolves parser by name or `match_values`
    ///    (disambiguating JSON/XML/text variants automatically).
    /// 3. **Auto-fingerprint**: classifies raw payload via [`classify_raw`] or
    ///    promoted fingerprint binding (`< 1 µs`).
    /// 4. **Zero-drop unknown quarantine**: never drops — emits `class_uid = 0`
    ///    `Base Event` preserving `raw_data` + `unmapped` and buffers a sample in
    ///    [`UnknownQuarantine`].
    pub fn parse_raw(
        &self,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> OcsfRecord {
        self.parse_raw_for_tenant(DEFAULT_TENANT_ID, source_hint, raw, ingest_time_ms, shard_id)
    }

    /// Tenant-scoped variant of [`Self::parse_raw`]: scopes any [`UnknownQuarantine`] sample
    /// buffering strictly by `(tenant_id, source_type_id)` and preserves the matched parser's
    /// `source_type_id` on VRL runtime errors (closing RBAC downgrade bypasses).
    pub fn parse_raw_for_tenant(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> OcsfRecord {
        let policy = self.dirty_data_policy();
        let snap = self.snapshot.load();
        match self.parse_raw_for_tenant_inner(
            tenant_id,
            source_hint,
            raw,
            None,
            ingest_time_ms,
            shard_id,
            &policy,
            true,
            &snap,
            None,
            &mut false,
        ) {
            PipelineParseOutcome::Record(rec) => rec,
            PipelineParseOutcome::Dropped => panic!(
                "parse_raw_for_tenant called on a pipeline that intentionally dropped an event; use try_parse_raw_for_tenant_outcome"
            ),
        }
    }

    /// Resolve the deterministic, collision-probed numeric `source_type_id` for `source_type`
    /// against the current registry snapshot without mutating state.
    pub fn source_type_id(&self, source_type: &str) -> u16 {
        let key = source_type.trim().to_ascii_lowercase();
        if key.is_empty() {
            return 0;
        }
        self.snapshot.load().resolve_pinned_id_readonly(&key)
    }

    /// Test-only fallible variant of [`Self::parse_raw`]; production ingest paths MUST use
    /// `*_outcome` so intentional pipeline drops never panic or fabricate rows.
    #[cfg(test)]
    pub fn try_parse_raw(
        &self,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<OcsfRecord, OversizeEventError> {
        self.try_parse_raw_for_tenant(DEFAULT_TENANT_ID, source_hint, raw, ingest_time_ms, shard_id)
    }

    /// Test-only fallible tenant-scoped parser; production ingest paths MUST use `*_outcome`.
    #[cfg(test)]
    pub fn try_parse_raw_for_tenant(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<OcsfRecord, OversizeEventError> {
        self.try_parse_raw_for_tenant_with_envelope_time(
            tenant_id,
            source_hint,
            raw,
            None,
            ingest_time_ms,
            shard_id,
        )
    }

    /// Fallible tenant-scoped parser returning `Ok(None)` when a pipeline `filter` or `sample`
    /// step intentionally drops the event (`. = []` or `. = null`), instead of emitting a row.
    pub fn try_parse_raw_for_tenant_outcome(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        self.try_parse_raw_for_tenant_with_envelope_time_outcome(
            tenant_id,
            source_hint,
            raw,
            None,
            ingest_time_ms,
            shard_id,
        )
    }

    /// Test-only non-outcome envelope-time parser; production ingest paths MUST use
    /// [`Self::try_parse_raw_for_tenant_with_envelope_time_outcome`].
    #[cfg(test)]
    pub fn try_parse_raw_for_tenant_with_envelope_time(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<OcsfRecord, OversizeEventError> {
        match self.try_parse_raw_for_tenant_with_envelope_time_outcome(
            tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
        )? {
            Some(rec) => Ok(rec),
            None => panic!(
                "try_parse_raw_for_tenant_with_envelope_time called on a pipeline that intentionally dropped an event; use *_outcome"
            ),
        }
    }

    /// Outcome-aware variant of [`Self::try_parse_raw_for_tenant_with_envelope_time`]: returns
    /// `Ok(None)` when a pipeline `filter`/`sample` intentionally drops the event.
    pub fn try_parse_raw_for_tenant_with_envelope_time_outcome(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        let policy = self.dirty_data_policy();
        if policy.max_event_bytes > 0 && raw.len() > policy.max_event_bytes {
            self.oversize_rejected_events.fetch_add(1, Ordering::Relaxed);
            return Err(OversizeEventError {
                event_bytes: raw.len(),
                max_event_bytes: policy.max_event_bytes,
            });
        }
        let snap = self.snapshot.load();
        Ok(match self.parse_raw_for_tenant_inner(
            tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
            &policy,
            true,
            &snap,
            None,
            &mut false,
        ) {
            PipelineParseOutcome::Record(rec) => Some(rec),
            PipelineParseOutcome::Dropped => None,
        })
    }

    /// Test-only non-outcome untrusted parser; production ingest paths MUST use
    /// [`Self::try_parse_raw_for_tenant_untrusted_outcome`].
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn try_parse_raw_for_tenant_untrusted(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<OcsfRecord, OversizeEventError> {
        match self.try_parse_raw_for_tenant_untrusted_outcome(
            tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
        )? {
            Some(rec) => Ok(rec),
            None => panic!(
                "try_parse_raw_for_tenant_untrusted called on a pipeline that intentionally dropped an event; use *_outcome"
            ),
        }
    }

    /// Outcome-aware variant of [`Self::try_parse_raw_for_tenant_untrusted`]: returns `Ok(None)`
    /// when a pipeline `filter`/`sample` intentionally drops the event.
    #[allow(clippy::too_many_arguments)]
    pub fn try_parse_raw_for_tenant_untrusted_outcome(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<OcsfRecord>, OversizeEventError> {
        self.try_parse_raw_for_tenant_untrusted_with_origin(
            tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
        )
        .map(|outcome| outcome.map(|(rec, _)| rec))
    }

    /// Like [`Self::try_parse_raw_for_tenant_untrusted_outcome`], and also says whether a tenant
    /// pipeline made the record. The record's source name does not tell: a pipeline may set any
    /// name (f149).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_parse_raw_for_tenant_untrusted_with_origin(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> Result<Option<(OcsfRecord, bool)>, OversizeEventError> {
        let policy = self.dirty_data_policy();
        if policy.max_event_bytes > 0 && raw.len() > policy.max_event_bytes {
            self.oversize_rejected_events.fetch_add(1, Ordering::Relaxed);
            return Err(OversizeEventError {
                event_bytes: raw.len(),
                max_event_bytes: policy.max_event_bytes,
            });
        }
        let snap = self.snapshot.load();
        let mut from_pipeline = false;
        Ok(match self.parse_raw_for_tenant_inner(
            tenant_id,
            source_hint,
            raw,
            envelope_time_ms,
            ingest_time_ms,
            shard_id,
            &policy,
            false,
            &snap,
            None,
            &mut from_pipeline,
        ) {
            PipelineParseOutcome::Record(rec) => Some((rec, from_pipeline)),
            PipelineParseOutcome::Dropped => None,
        })
    }

    /// Create a batch-scoped parser execution context that eliminates per-event global locks,
    /// `ArcSwap` loads, `SourceShapeCatalog` lock/alloc overhead, and per-event drift accounting
    /// locks across an HTTP/WAL ingest batch (`NAN-6235`).
    pub fn start_parse_batch(&self, tenant_id: &str) -> ParseBatchContext<'_> {
        ParseBatchContext {
            registry: self,
            tenant_id: tenant_id.to_string(),
            snap: self.snapshot.load_full(),
            policy: self.dirty_data_policy(),
            state: ParseBatchState {
                tenant_id: tenant_id.to_string(),
                shape_batch: self.shape_catalog.batch(),
                drift_entries: Vec::new(),
                total_events: 0,
                vrl_events: 0,
                direct_ocsf_events: 0,
            },
        }
    }

    /// Apply an active tenant pipeline override (if one matches `rec.source_type`) to an already
    /// decoded [`OcsfRecord`] (e.g. OTLP logs).
    ///
    /// Returns:
    /// - [`PipelineParseOutcome::Dropped`] if the tenant pipeline intentionally dropped the event
    ///   (`. = []` / `. = null`), incrementing `pipeline_dropped_events`.
    /// - [`PipelineParseOutcome::Record`] with either the mutated record, the untouched record
    ///   (when no active tenant pipeline matches), or a fail-closed `UnknownQuarantine` record
    ///   when the pipeline's VRL circuit breaker is open or VRL execution fails (NEVER letting an
    ///   unredacted/unmasked OTLP record bypass a broken pipeline).
    pub fn apply_tenant_pipeline_to_record(
        &self,
        tenant_id: &str,
        mut rec: OcsfRecord,
        shard_id: u16,
    ) -> PipelineParseOutcome {
        let snap = self.snapshot.load();
        if !snap.tenant_has_any_pipeline(tenant_id) {
            return PipelineParseOutcome::Record(rec);
        }
        let Some(compiled) = snap
            .resolve_tenant_pipeline(tenant_id, &rec.source_type, "")
            .or_else(|| {
                rec.source_type
                    .eq_ignore_ascii_case("otlp_logs")
                    .then(|| snap.resolve_tenant_pipeline(tenant_id, "otlp", ""))
                    .flatten()
            })
        else {
            return PipelineParseOutcome::Record(rec);
        };
        if !compiled.info.is_pipeline {
            return PipelineParseOutcome::Record(rec);
        }
        let policy = self.dirty_data_policy();
        let raw_json = serde_json::to_string(&rec.payload).unwrap_or_default();
        let wire_bytes = rec.wire_bytes;
        let fallback_time_ms = rec.event_time_ms;
        let ingest_time_ms = rec.ingest_time_ms;
        let src_slug = rec.source_type.clone();
        let src_stid = rec.source_type_id;

        if compiled.info.pipeline_load_failed {
            self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
            return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                Some(src_slug.as_str()),
                src_stid,
                &compiled.info.name,
                &raw_json,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                "pipeline_load_failed",
                &policy,
            ));
        }

        let slow_threshold = vrl_slow_event_threshold();
        if slow_threshold.is_some() && compiled.vrl_guard.skips(tenant_id, monotonic_ms(), raw_json.len()) {
            self.vrl_breaker_skipped_events.fetch_add(1, Ordering::Relaxed);
            return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                Some(src_slug.as_str()),
                src_stid,
                &compiled.info.name,
                &raw_json,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                "vrl_breaker_open",
                &policy,
            ));
        }

        let Some(seed_obj) = rec.payload.as_object().cloned() else {
            self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
            return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                Some(src_slug.as_str()),
                src_stid,
                &compiled.info.name,
                &raw_json,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                "pipeline_input_not_object",
                &policy,
            ));
        };
        let source_tz = self
            .source_timezone_for_parser(Some(&src_slug), &compiled.info)
            .or(compiled.default_tz_offset);
        let vrl_tz = source_tz.and_then(|t| t.vrl_timezone());
        let vrl_started = std::time::Instant::now();
        let vrl_result = execute_vrl_program_in_tz(
            &compiled.program,
            &raw_json,
            fallback_time_ms,
            vrl_tz.as_ref(),
            Some(&src_slug),
            Some(&seed_obj),
        );
        if let Some(threshold) = slow_threshold {
            let elapsed = vrl_started.elapsed();
            if elapsed >= threshold {
                self.vrl_slow_events.fetch_add(1, Ordering::Relaxed);
                if compiled.vrl_guard.record(tenant_id, elapsed, threshold, monotonic_ms(), raw_json.len()) {
                    self.vrl_breaker_trips.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        parser = %compiled.info.name,
                        tenant_id,
                        elapsed_ms = elapsed.as_millis() as u64,
                        cooldown_secs = VRL_BREAKER_COOLDOWN_MS / 1000,
                        "OTLP pipeline VRL is repeatedly slow; tripping breaker and quarantining events"
                    );
                }
            }
        }
        match vrl_result {
            Ok(payload) if compiled.info.is_pipeline && is_pipeline_drop_output(&payload) => {
                self.pipeline_dropped_events.fetch_add(1, Ordering::Relaxed);
                PipelineParseOutcome::Dropped
            }
            Ok(mut payload) if payload.is_object() => {
                compiled.parsed_count.fetch_add(1, Ordering::Relaxed);
                self.vrl_events.fetch_add(1, Ordering::Relaxed);
                set_metadata_log_source(&mut payload, &src_slug);
                self.enforce_raw_data_truncation(&mut payload, &policy);
                rec.class_uid = extract_class_uid(&payload);
                if rec.class_uid == crate::storage::behavior_ledger::DEVIATION_CLASS_UID {
                    rec.class_uid = 0;
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("class_uid".to_string(), JsonValue::Number(0.into()));
                        if !matches!(obj.get("unmapped"), Some(JsonValue::Object(_))) {
                            obj.insert("unmapped".to_string(), JsonValue::Object(Map::new()));
                        }
                        if let Some(JsonValue::Object(unmapped)) = obj.get_mut("unmapped") {
                            unmapped.insert(
                                "_reserved_class_uid_rejected".to_string(),
                                JsonValue::Number(
                                    crate::storage::behavior_ledger::DEVIATION_CLASS_UID.into(),
                                ),
                            );
                        }
                    }
                }
                Self::relocate_reserved_deviation_key(&mut payload);
                // P2-2: the pipeline may rewrite `.time`. Re-derive `event_time_ms` from it
                // (normalized and skew-guarded like first-pass ingest) so the row is stored,
                // partitioned and id-routed at the time the payload actually carries. An
                // untouched `.time` keeps the first-pass value (no double skew accounting).
                if payload.get("time") != seed_obj.get("time") {
                    let raw_time_ms =
                        extract_and_repair_time_with_offset(&mut payload, fallback_time_ms, source_tz);
                    rec.event_time_ms =
                        self.enforce_clock_skew(&mut payload, raw_time_ms, ingest_time_ms, &policy);
                }
                rec.payload = payload;
                // The pipeline may reclassify or re-time the event: re-mint the UUIDv8 routing
                // bits (and `metadata.uid` if it mirrored the id) so point lookups route correctly.
                rec.remint_id_if_routing_stale();
                PipelineParseOutcome::Record(rec)
            }
            Ok(_) => {
                self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
                PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                    Some(src_slug.as_str()),
                    src_stid,
                    &compiled.info.name,
                    &raw_json,
                    wire_bytes,
                    fallback_time_ms,
                    ingest_time_ms,
                    shard_id,
                    "vrl_non_object_output",
                    &policy,
                ))
            }
            Err(_err) => {
                self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
                PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                    Some(src_slug.as_str()),
                    src_stid,
                    &compiled.info.name,
                    &raw_json,
                    wire_bytes,
                    fallback_time_ms,
                    ingest_time_ms,
                    shard_id,
                    "vrl_runtime_error",
                    &policy,
                ))
            }
        }
    }

    /// Enforce this registry's clock-skew guardrail on an existing [`OcsfRecord`], clamping
    /// `event_time_ms` to `ingest_time_ms`, re-minting its RFC 9562 `UUIDv8`, updating
    /// `payload["time"]` and unified `metadata.uid`, stamping `unmapped._original_time` &
    /// `unmapped._clock_skew = true`, and incrementing `clock_skew_clamped_events`.
    pub fn enforce_record_clock_skew(&self, rec: &mut OcsfRecord, shard_id: u16) -> bool {
        let policy = self.dirty_data_policy();
        let clamped = self.enforce_clock_skew(
            &mut rec.payload,
            rec.event_time_ms,
            rec.ingest_time_ms,
            &policy,
        );
        if clamped != rec.event_time_ms {
            let old_uid = uuid::Uuid::from_bytes(rec.id).to_string();
            rec.event_time_ms = clamped;
            rec.id = mint_uuidv8(clamped, rec.class_uid, shard_id, next_rand62());
            let new_uid = uuid::Uuid::from_bytes(rec.id).to_string();
            if let Some(md) = rec
                .payload
                .as_object_mut()
                .and_then(|o| o.get_mut("metadata"))
                .and_then(JsonValue::as_object_mut)
            {
                if md.get("uid").and_then(JsonValue::as_str) == Some(old_uid.as_str()) {
                    md.insert("uid".to_string(), JsonValue::String(new_uid));
                }
            }
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_raw_for_tenant_inner(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        envelope_time_ms: Option<i64>,
        ingest_time_ms: i64,
        shard_id: u16,
        policy: &DirtyDataPolicy,
        allow_direct_ocsf: bool,
        snap: &RegistrySnapshot,
        mut batch: Option<&mut ParseBatchState<'_>>,
        from_pipeline: &mut bool,
    ) -> PipelineParseOutcome {
        if let Some(b) = batch.as_deref_mut() {
            b.total_events += 1;
        } else {
            self.total_events.fetch_add(1, Ordering::Relaxed);
        }
        let wire_bytes = raw.len();
        let fallback_time_ms = envelope_time_ms.unwrap_or(ingest_time_ms);
        let clean_hint = source_hint.map(str::trim).filter(|h| !h.is_empty());

        // Helper: if `tenant_id` has an active pipeline override matching `clean_hint` OR the
        // direct-OCSF JSON's `metadata.log_source`/`metadata.log_name`, return that pipeline and
        // the parsed OCSF JSON object so direct-OCSF NEVER bypasses an active tenant pipeline!
        let find_direct_ocsf_pipeline = |candidate: &str| -> Option<(&Arc<CompiledParser>, Map<String, JsonValue>)> {
            if !snap.tenant_has_any_pipeline(tenant_id) {
                return None;
            }
            let parsed_obj = serde_json::from_str::<JsonValue>(candidate.trim())
                .ok()
                .and_then(|v| match v {
                    JsonValue::Object(map) => Some(map),
                    _ => None,
                })?;
            if let Some(hint) = clean_hint {
                if let Some(pipe) = snap.resolve_tenant_pipeline(tenant_id, hint, candidate) {
                    return Some((pipe, parsed_obj));
                }
            }
            let md_log_source = parsed_obj
                .get("metadata")
                .and_then(|m| m.get("log_source").or_else(|| m.get("log_name")))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(ls) = md_log_source {
                if let Some(pipe) = snap.resolve_tenant_pipeline(tenant_id, ls, candidate) {
                    return Some((pipe, parsed_obj));
                }
            }
            None
        };

        let mut direct_ocsf_override: Option<(&Arc<CompiledParser>, Map<String, JsonValue>)> = None;

        // 1. Direct OCSF fast path (skip VRL completely for already-OCSF 1.9 / 2.0 events!)
        //    Disabled on untrusted channels (`NAN-4907` / Push P0-5) so callers cannot spoof
        //    arbitrary `class_uid` or `metadata.log_source`, AND skipped whenever the tenant has
        //    an active pipeline override for this source (`redact`/`filter`/`set` MUST run!).
        if allow_direct_ocsf && is_direct_ocsf_json(raw) {
            if let Some(found) = find_direct_ocsf_pipeline(raw) {
                direct_ocsf_override = Some(found);
            } else if let Some(rec) = self.try_direct_ocsf(
                tenant_id,
                source_hint,
                raw,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                policy,
            ) {
                if let Some(b) = batch.as_deref_mut() {
                    b.direct_ocsf_events += 1;
                } else {
                    self.direct_ocsf_events.fetch_add(1, Ordering::Relaxed);
                }
                return PipelineParseOutcome::Record(rec);
            }
        }

        // Unwrap K8s CRI / Docker JSON / Filebeat / Cribl shipper envelopes and single-key
        // `{"message": "..."}` sample JSON wrappers cleanly before fingerprinting & VRL routing.
        let mut fallback_time_ms = fallback_time_ms;
        let effective_raw: Cow<'_, str> = if direct_ocsf_override.is_some() {
            Cow::Borrowed(raw)
        } else {
            match unwrap_transport(raw) {
                Some((inner, wrapper_time_ms)) => {
                    if let (None, Some(ts)) = (envelope_time_ms, wrapper_time_ms) {
                        fallback_time_ms = ts;
                    }
                    Cow::Owned(inner)
                }
                None => Cow::Borrowed(raw),
            }
        };

        // Re-check direct OCSF after unwrapping single-key message wrapper (only when trusted).
        if direct_ocsf_override.is_none()
            && allow_direct_ocsf
            && matches!(effective_raw, Cow::Owned(_))
            && is_direct_ocsf_json(&effective_raw)
        {
            if let Some(found) = find_direct_ocsf_pipeline(&effective_raw) {
                direct_ocsf_override = Some(found);
            } else if let Some(mut rec) = self.try_direct_ocsf(
                tenant_id,
                source_hint,
                &effective_raw,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                policy,
            ) {
                rec.wire_bytes = wire_bytes;
                if let Some(b) = batch.as_deref_mut() {
                    b.direct_ocsf_events += 1;
                } else {
                    self.direct_ocsf_events.fetch_add(1, Ordering::Relaxed);
                }
                return PipelineParseOutcome::Record(rec);
            }
        }

        // 2. Route via direct-OCSF pipeline override, explicit source_hint (tenant-isolated),
        //    or 3. Auto-fingerprint / promoted binding (checking tenant pipelines FIRST!).
        let mut fallback_reason: Option<&'static str> = None;
        let (direct_ocsf_seed, parser): (Option<Map<String, JsonValue>>, Option<&Arc<CompiledParser>>) =
            if let Some((pipe, seed_obj)) = direct_ocsf_override {
                (Some(seed_obj), Some(pipe))
            } else {
                let p = clean_hint
                    .and_then(|hint| snap.resolve_hint_for_tenant(tenant_id, hint, &effective_raw))
                    .or_else(|| {
                        let explicit_hint = clean_hint.filter(|h| !is_generic_source_hint(h));
                        // An inner event may be wrapped again; a borrowed line has no wrapper.
                        let classified = match &effective_raw {
                            Cow::Borrowed(line) => classify_raw_inner(line),
                            Cow::Owned(inner) => classify_raw(inner),
                        };
                        if let Some(cls) = classified {
                            let cls_key = cls.parser_name.to_ascii_lowercase();
                            let st_key = cls.source_type.to_ascii_lowercase();
                            if let Some(p) = snap
                                .resolve_tenant_pipeline(tenant_id, &cls_key, &effective_raw)
                                .or_else(|| {
                                    (st_key != cls_key)
                                        .then(|| {
                                            snap.resolve_tenant_pipeline(
                                                tenant_id,
                                                &st_key,
                                                &effective_raw,
                                            )
                                        })
                                        .flatten()
                                })
                                .or_else(|| {
                                    snap.by_tenant_name
                                        .get(&(tenant_id.to_string(), cls_key.clone()))
                                })
                                .or_else(|| snap.by_name.get(&cls_key))
                            {
                                if explicit_hint.is_some() {
                                    fallback_reason = Some("hint_unresolved_fallback");
                                }
                                return Some(p);
                            }
                        }
                        // Check live-promoted fingerprint bindings (tenant pipelines -> forged -> global).
                        // P1-10: Multiple active parsers may share a structural fingerprint across
                        // distinct feeds (`BTreeSet<FingerprintBinding>`):
                        // - With an explicit non-generic `source_hint`, select ONLY the matching
                        //   feed's parser (never hijacking into another feed!).
                        // - Without an explicit hint (or generic hint), route ONLY when exactly ONE
                        //   active parser is bound; if >= 2 distinct active parsers match, return
                        //   `None` so the genuinely ambiguous event is quarantined deterministically
                        //   (never routed by HashMap iteration order!).
                        if !snap.by_tenant_fingerprint.is_empty() || !snap.by_fingerprint.is_empty() {
                            let fp = match &effective_raw {
                                Cow::Borrowed(line) => structural_fingerprint_inner(line),
                                Cow::Owned(inner) => structural_fingerprint(inner),
                            };
                            let matches_explicit_hint =
                                |binding: &FingerprintBinding, p: &Arc<CompiledParser>| -> (bool, bool) {
                                    let Some(h) = explicit_hint else {
                                        return (true, false);
                                    };
                                    let h_lc = h.to_ascii_lowercase();
                                    let h_base = h_lc.strip_suffix("_ocsf").unwrap_or(&h_lc);
                                    if !binding.normalized_source_hint.is_empty() {
                                        let b_base = binding
                                            .normalized_source_hint
                                            .strip_suffix("_ocsf")
                                            .unwrap_or(&binding.normalized_source_hint);
                                        if binding.normalized_source_hint == h_lc || b_base == h_base {
                                            return (true, false);
                                        }
                                    }
                                    let name_lc = p.info.name.to_ascii_lowercase();
                                    let name_base = name_lc.strip_suffix("_ocsf").unwrap_or(&name_lc);
                                    if name_lc == h_lc || name_base == h_base {
                                        return (true, false);
                                    }
                                    if p.info.match_values.is_empty() {
                                        let generic_fb = binding.normalized_source_hint.is_empty();
                                        return (generic_fb, generic_fb);
                                    }
                                    let mv_match = p.info.match_values.iter().any(|mv| {
                                        let mv_lc = mv.trim().to_ascii_lowercase();
                                        let mv_base = mv_lc.strip_suffix("_ocsf").unwrap_or(&mv_lc);
                                        mv_lc == h_lc || mv_base == h_base
                                    });
                                    (mv_match, false)
                                };

                            let resolve_bindings =
                                |bindings: &BTreeSet<FingerprintBinding>| -> Option<(&Arc<CompiledParser>, bool)> {
                                    let mut matched: Vec<(&str, &Arc<CompiledParser>, bool)> = Vec::new();
                                    for binding in bindings {
                                        let pname = binding.parser_name.as_str();
                                        let cand = snap
                                            .resolve_tenant_pipeline(tenant_id, pname, &effective_raw)
                                            .or_else(|| {
                                                snap.by_tenant_name.get(&(
                                                    tenant_id.trim().to_ascii_lowercase(),
                                                    pname.to_string(),
                                                ))
                                            })
                                            .or_else(|| snap.by_name.get(pname));
                                        if let Some(p) = cand {
                                            let (ok, is_generic_fb) = matches_explicit_hint(binding, p);
                                            if ok && !matched.iter().any(|(n, _, _)| *n == pname) {
                                                matched.push((pname, p, is_generic_fb));
                                            }
                                        }
                                    }
                                    if matched.len() == 1 {
                                        Some((matched[0].1, matched[0].2))
                                    } else {
                                        None
                                    }
                                };

                            if let Some(bindings) = snap
                                .by_tenant_fingerprint
                                .get(&(tenant_id.trim().to_ascii_lowercase(), fp.clone()))
                            {
                                // If tenant has active bindings for this fingerprint, resolve
                                // strictly within the tenant scope (do NOT fall through to global
                                // when tenant bindings are ambiguous or mismatch explicit hint).
                                if let Some((p, is_generic_fb)) = resolve_bindings(bindings) {
                                    if is_generic_fb {
                                        fallback_reason = Some("hint_unresolved_fallback");
                                    }
                                    return Some(p);
                                }
                                return None;
                            }
                            if let Some(bindings) = snap.by_fingerprint.get(&fp) {
                                if let Some((p, is_generic_fb)) = resolve_bindings(bindings) {
                                    if is_generic_fb {
                                        fallback_reason = Some("hint_unresolved_fallback");
                                    }
                                    return Some(p);
                                }
                            }
                        }
                        None
                    });
                (None, p)
            };

        let Some(compiled) = parser else {
            let rec = self.emit_unknown_quarantine(
                tenant_id,
                source_hint,
                0,
                &effective_raw,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                None,
                policy,
            );
            if let Some(b) = batch.as_deref_mut() {
                b.shape_batch.record_event(
                    tenant_id,
                    &rec.source_type,
                    &effective_raw,
                    true,
                    false,
                    ingest_time_ms,
                );
            } else {
                self.shape_catalog.record_event(
                    tenant_id,
                    &rec.source_type,
                    &effective_raw,
                    true,
                    false,
                    ingest_time_ms,
                );
            }
            return PipelineParseOutcome::Record(rec);
        };

        *from_pipeline = compiled.info.is_pipeline;

        // 4. Execute compiled VRL program.
        // P2-6 & P1-1: If a persisted tenant pipeline failed to compile on startup, fail closed
        // directly into redacted pipeline-failure quarantine without running VRL or falling open.
        if compiled.info.pipeline_load_failed {
            self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
            let (canonical, stid) =
                resolve_canonical_source_identity(&snap, compiled, clean_hint, None);
            return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                Some(canonical.as_str()),
                stid,
                &compiled.info.name,
                &effective_raw,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                "pipeline_load_failed",
                policy,
            ));
        }

        // R2 D10: run VRL in the parser's zone so `parse_timestamp` of a zone-less time inside the
        // parser is read in that zone, not UTC.
        // Round 3 #13: the source's configured zone (log_sources.timezone) wins over the parser
        // YAML default.
        let source_tz = self
            .source_timezone_for_parser(clean_hint, &compiled.info)
            .or(compiled.default_tz_offset);
        let vrl_tz = source_tz.and_then(|t| t.vrl_timezone());
        // R2 D7: a parser whose VRL keeps running slow is skipped for a cool-down; its events
        // are kept raw in quarantine (no drift telemetry, so it cannot trigger an auto repair).
        let slow_threshold = vrl_slow_event_threshold();
        let breaker_now_ms = monotonic_ms();
        if slow_threshold.is_some() && compiled.vrl_guard.skips(tenant_id, breaker_now_ms, effective_raw.len()) {
            self.vrl_breaker_skipped_events.fetch_add(1, Ordering::Relaxed);
            let (canonical, stid) =
                resolve_canonical_source_identity(&snap, compiled, clean_hint, None);
            if compiled.info.is_pipeline {
                return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                    Some(canonical.as_str()),
                    stid,
                    &compiled.info.name,
                    &effective_raw,
                    wire_bytes,
                    fallback_time_ms,
                    ingest_time_ms,
                    shard_id,
                    "vrl_breaker_open",
                    policy,
                ));
            }
            let reason = format!(
                "parser {} skipped: its VRL ran slower than the limit on {VRL_BREAKER_SLOW_EVENTS} events in {} s (breaker open)",
                compiled.info.name,
                VRL_BREAKER_WINDOW_MS / 1000
            );
            let record_in_unknown_quarantine =
                !compiled.info.parser_revision.starts_with("builtin:");
            if let Some(b) = batch.as_deref_mut() {
                b.shape_batch.record_event(
                    tenant_id,
                    &canonical,
                    &effective_raw,
                    true,
                    true,
                    ingest_time_ms,
                );
            } else {
                self.shape_catalog.record_event(
                    tenant_id,
                    &canonical,
                    &effective_raw,
                    true,
                    true,
                    ingest_time_ms,
                );
            }
            return PipelineParseOutcome::Record(self.emit_unknown_quarantine_inner(
                tenant_id,
                Some(canonical.as_str()),
                stid,
                &effective_raw,
                wire_bytes,
                fallback_time_ms,
                ingest_time_ms,
                shard_id,
                Some(&reason),
                policy,
                record_in_unknown_quarantine,
            ));
        }
        let vrl_started = std::time::Instant::now();
        let vrl_result = execute_vrl_program_in_tz(
            &compiled.program,
            &effective_raw,
            fallback_time_ms,
            vrl_tz.as_ref(),
            clean_hint,
            direct_ocsf_seed.as_ref(),
        );
        if let Some(threshold) = slow_threshold {
            let elapsed = vrl_started.elapsed();
            if elapsed >= threshold {
                self.vrl_slow_events.fetch_add(1, Ordering::Relaxed);
                if compiled.vrl_guard.record(tenant_id, elapsed, threshold, monotonic_ms(), effective_raw.len()) {
                    self.vrl_breaker_trips.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        parser = %compiled.info.name,
                        tenant_id,
                        elapsed_ms = elapsed.as_millis() as u64,
                        cooldown_secs = VRL_BREAKER_COOLDOWN_MS / 1000,
                        "parser VRL is repeatedly slow; skipping it for the cool-down and keeping its events raw in quarantine"
                    );
                }
            }
        }
        match vrl_result {
            Ok(payload) if compiled.info.is_pipeline && is_pipeline_drop_output(&payload) => {
                // Intentional pipeline `filter` / `sample` discard (`. = []` or `. = null`):
                // ONLY honored for explicit tenant pipelines (`is_pipeline: true`), NEVER for
                // built-in or forged parsers (where `null` / `[]` is a VRL error and quarantined).
                self.pipeline_dropped_events.fetch_add(1, Ordering::Relaxed);
                PipelineParseOutcome::Dropped
            }
            Ok(payload) if !payload.is_object() => {
                self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
                let (err_canonical, err_stid) =
                    resolve_canonical_source_identity(&snap, compiled, clean_hint, None);
                if compiled.info.is_pipeline {
                    return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                        Some(err_canonical.as_str()),
                        err_stid,
                        &compiled.info.name,
                        &effective_raw,
                        wire_bytes,
                        fallback_time_ms,
                        ingest_time_ms,
                        shard_id,
                        "vrl_non_object_output",
                        policy,
                    ));
                }
                if let Some(b) = batch.as_deref_mut() {
                    let _ = b
                        .entry_for(compiled, tenant_id, ingest_time_ms)
                        .record_drift(&effective_raw, 0, None, ingest_time_ms);
                    b.shape_batch.record_event(
                        tenant_id,
                        &err_canonical,
                        &effective_raw,
                        true,
                        true,
                        ingest_time_ms,
                    );
                } else {
                    let _ = compiled.record_drift_for_tenant(
                        tenant_id,
                        &effective_raw,
                        0,
                        None,
                        ingest_time_ms,
                    );
                    self.shape_catalog.record_event(
                        tenant_id,
                        &err_canonical,
                        &effective_raw,
                        true,
                        true,
                        ingest_time_ms,
                    );
                }
                // Built-in parsers already track VRL errors via drift counters (Phase 1); never
                // insert built-in source slugs into UnknownQuarantine where Phase 2 auto-heal
                // would repeatedly attempt colliding rev-1 synthesis (422 builtin_collision).
                let record_in_unknown_quarantine =
                    !compiled.info.parser_revision.starts_with("builtin:");
                PipelineParseOutcome::Record(self.emit_unknown_quarantine_inner(
                    tenant_id,
                    Some(err_canonical.as_str()),
                    err_stid,
                    &effective_raw,
                    wire_bytes,
                    fallback_time_ms,
                    ingest_time_ms,
                    shard_id,
                    Some("parser VRL returned non-object output (null/array/primitive)"),
                    policy,
                    record_in_unknown_quarantine,
                ))
            }
            Ok(mut payload) => {
                if let Some(b) = batch.as_deref_mut() {
                    b.vrl_events += 1;
                    b.entry_for(compiled, tenant_id, ingest_time_ms).parsed_count += 1;
                } else {
                    compiled.parsed_count.fetch_add(1, Ordering::Relaxed);
                    self.vrl_events.fetch_add(1, Ordering::Relaxed);
                }

                if compiled.info.ocsf_auto_normalize {
                    let contract = if compiled.info.ocsf_version.starts_with("1.9") {
                        ocsf_forge::OcsfContract::v1_9_0()
                    } else {
                        ocsf_forge::OcsfContract::v1_10_0()
                    };
                    ocsf_forge::ocsf_normalize::normalize_ocsf_event_in_place_with_hints(
                        &mut payload,
                        contract,
                        ocsf_forge::OcsfNormalizeOptions::all(),
                        ocsf_forge::OcsfNormalizeHints {
                            vendor_name: compiled.info.vendor.as_deref(),
                            product_name: compiled.info.product.as_deref(),
                        },
                    );
                }

                let mut class_uid = extract_class_uid(&payload);
                // Security invariant (B2): external ingest parsers/pipelines MUST NEVER emit
                // internal `DEVIATION_CLASS_UID` (2099) rows or spoof top-level `deviation` objects.
                if class_uid == crate::storage::behavior_ledger::DEVIATION_CLASS_UID {
                    class_uid = 0;
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("class_uid".to_string(), JsonValue::Number(0.into()));
                        if !matches!(obj.get("unmapped"), Some(JsonValue::Object(_))) {
                            obj.insert("unmapped".to_string(), JsonValue::Object(Map::new()));
                        }
                        if let Some(JsonValue::Object(unmapped)) = obj.get_mut("unmapped") {
                            unmapped.insert(
                                "_reserved_class_uid_rejected".to_string(),
                                JsonValue::Number(
                                    crate::storage::behavior_ledger::DEVIATION_CLASS_UID.into(),
                                ),
                            );
                        }
                    }
                }
                Self::relocate_reserved_deviation_key(&mut payload);
                // Never push raw unredacted inputs into drift sample buffers or shape catalog for
                // tenant pipelines (user-authored pipelines are not auto-repaired by Forge and may
                // redact secrets).
                let drift_outcome = if !compiled.info.is_pipeline {
                    if let Some(b) = batch.as_deref_mut() {
                        b.entry_for(compiled, tenant_id, ingest_time_ms).record_drift(
                            &effective_raw,
                            class_uid,
                            Some(&payload),
                            ingest_time_ms,
                        )
                    } else {
                        compiled.record_drift_for_tenant(
                            tenant_id,
                            &effective_raw,
                            class_uid,
                            Some(&payload),
                            ingest_time_ms,
                        )
                    }
                } else {
                    DriftRecordOutcome::default()
                };
                let mut raw_event_time_ms = extract_and_repair_time_with_offset(
                    &mut payload,
                    fallback_time_ms,
                    source_tz,
                );
                let rollover_repaired_ms = repair_rfc3164_year_rollover_with_tz(
                    &effective_raw,
                    raw_event_time_ms,
                    ingest_time_ms,
                    source_tz,
                );
                if rollover_repaired_ms != raw_event_time_ms {
                    raw_event_time_ms = rollover_repaired_ms;
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert(
                            "time".to_string(),
                            JsonValue::Number(raw_event_time_ms.into()),
                        );
                    }
                }
                let event_time_ms =
                    self.enforce_clock_skew(&mut payload, raw_event_time_ms, ingest_time_ms, policy);
                let ocsf_version = extract_ocsf_version(&payload, compiled.ocsf_version);
                // Unify `record.source_type` and `payload["metadata"]["log_source"]` onto a
                // single canonical log source slug (zero `_ocsf` divergence!), while always
                // preserving explicit non-generic caller route keys (including multi-alias
                // built-in hints like `okta_system_log` or `zeek_dns`) and deterministic RBAC IDs.
                let vrl_log_source = payload
                    .get("metadata")
                    .and_then(|m| m.get("log_source"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let (record_source_type, record_source_type_id) = resolve_canonical_source_identity(
                    &snap,
                    compiled,
                    clean_hint,
                    vrl_log_source.as_deref(),
                );
                set_metadata_log_source(&mut payload, &record_source_type);

                if !compiled.info.is_pipeline {
                    // NAN-6433: Include `fallback_reason.is_some()` (e.g.
                    // `hint_unresolved_fallback`) in BOTH `unmatched` and `drifted` so
                    // SourceShapeCatalog captures raw exemplars and reports
                    // `unmatched_shapes_seen >= 1` even when the fallback parser emitted a
                    // non-zero OCSF `class_uid` (so nano/etch Phase 2b/1b forge a dedicated
                    // parser for the explicit `source_type` hint instead of rubber-stamping it
                    // as native OCSF).
                    let is_hint_fallback = fallback_reason.is_some();
                    let unmatched = class_uid == 0
                        || has_truthy_parse_fallback(&payload)
                        || drift_outcome.fallback
                        || is_hint_fallback;
                    let drifted = drift_outcome.fallback
                        || drift_outcome.unmapped_spike
                        || is_hint_fallback;
                    if let Some(b) = batch.as_deref_mut() {
                        b.shape_batch.record_event(
                            tenant_id,
                            &record_source_type,
                            &effective_raw,
                            unmatched,
                            drifted,
                            ingest_time_ms,
                        );
                    } else {
                        self.shape_catalog.record_event(
                            tenant_id,
                            &record_source_type,
                            &effective_raw,
                            unmatched,
                            drifted,
                            ingest_time_ms,
                        );
                    }
                }

                if let Some(reason) = fallback_reason {
                    if let Some(obj) = payload.as_object_mut() {
                        let unmapped = ensure_unmapped_object(obj);
                        unmapped.insert(
                            "nano_parser_fallback_reason".to_string(),
                            JsonValue::String(reason.to_string()),
                        );
                        unmapped.insert(
                            "nano_parser_used".to_string(),
                            JsonValue::String(compiled.info.name.clone()),
                        );
                        let raw_missing_or_empty = match obj.get("raw_data") {
                            Some(JsonValue::String(s)) => s.trim().is_empty(),
                            _ => true,
                        };
                        if raw_missing_or_empty && !compiled.info.is_pipeline {
                            obj.insert(
                                "raw_data".to_string(),
                                JsonValue::String(effective_raw.as_ref().to_owned()),
                            );
                        }
                    }
                }

                let id = mint_uuidv8(event_time_ms, class_uid, shard_id, next_rand62());
                unify_metadata_uid(&mut payload, &id, &effective_raw, direct_ocsf_seed.is_none());
                self.enforce_raw_data_truncation(&mut payload, policy);

                PipelineParseOutcome::Record(OcsfRecord {
                    id,
                    event_time_ms,
                    ingest_time_ms,
                    class_uid,
                    ocsf_version,
                    source_type_id: record_source_type_id,
                    source_type: record_source_type,
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                })
            }
            Err(err) => {
                self.vrl_error_events.fetch_add(1, Ordering::Relaxed);
                let (err_canonical, err_stid) =
                    resolve_canonical_source_identity(&snap, compiled, clean_hint, None);
                // P1-1: For tenant pipelines, NEVER write unredacted raw content, parsed JSON
                // fields, VRL error messages (which may echo event values), or drift/quarantine
                // samples when a pipeline fails (protects opt-in redact/mask pipelines).
                if compiled.info.is_pipeline {
                    return PipelineParseOutcome::Record(self.emit_pipeline_failure_quarantine(
                        Some(err_canonical.as_str()),
                        err_stid,
                        &compiled.info.name,
                        &effective_raw,
                        wire_bytes,
                        fallback_time_ms,
                        ingest_time_ms,
                        shard_id,
                        "vrl_runtime_error",
                        policy,
                    ));
                }
                if let Some(b) = batch.as_deref_mut() {
                    let _ = b
                        .entry_for(compiled, tenant_id, ingest_time_ms)
                        .record_drift(&effective_raw, 0, None, ingest_time_ms);
                    b.shape_batch.record_event(
                        tenant_id,
                        &err_canonical,
                        &effective_raw,
                        true,
                        true,
                        ingest_time_ms,
                    );
                } else {
                    let _ = compiled.record_drift_for_tenant(
                        tenant_id,
                        &effective_raw,
                        0,
                        None,
                        ingest_time_ms,
                    );
                    self.shape_catalog.record_event(
                        tenant_id,
                        &err_canonical,
                        &effective_raw,
                        true,
                        true,
                        ingest_time_ms,
                    );
                }
                // Fail-closed RBAC: preserve the matched parser's (or custom route's) `source_type_id`
                // on VRL error so a restricted source can NEVER downgrade into `source_type_id = 0`!
                // Built-in parsers already record this failure in drift counters; keep their slug
                // out of UnknownQuarantine so Phase 2 auto-heal never loops on 422 builtin_collision.
                let record_in_unknown_quarantine =
                    !compiled.info.parser_revision.starts_with("builtin:");
                PipelineParseOutcome::Record(self.emit_unknown_quarantine_inner(
                    tenant_id,
                    Some(err_canonical.as_str()),
                    err_stid,
                    &effective_raw,
                    wire_bytes,
                    fallback_time_ms,
                    ingest_time_ms,
                    shard_id,
                    Some(&err),
                    policy,
                    record_in_unknown_quarantine,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Security invariant (B2): move any externally supplied top-level `deviation` key
    /// (case-insensitive) under `unmapped` so external ingest paths (direct-OCSF, HTTP/VRL,
    /// HEC, OTLP, WAL) can NEVER forge internal `nano-spool` behavioral deviation payloads.
    fn relocate_reserved_deviation_key(payload: &mut JsonValue) {
        let Some(obj) = payload.as_object_mut() else {
            return;
        };
        let keys: Vec<String> = obj
            .keys()
            .filter(|k| k.eq_ignore_ascii_case("deviation"))
            .cloned()
            .collect();
        if keys.is_empty() {
            return;
        }
        if !matches!(obj.get("unmapped"), Some(JsonValue::Object(_))) {
            obj.insert("unmapped".to_string(), JsonValue::Object(Map::new()));
        }
        for key in keys {
            if let Some(val) = obj.remove(&key) {
                if let Some(JsonValue::Object(unmapped)) = obj.get_mut("unmapped") {
                    unmapped.entry(key).or_insert(val);
                }
            }
        }
    }

    fn try_direct_ocsf(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        raw: &str,
        fallback_time_ms: i64,
        ingest_time_ms: i64,
        shard_id: u16,
        policy: &DirtyDataPolicy,
    ) -> Option<OcsfRecord> {
        let payload: JsonValue = serde_json::from_str(raw.trim()).ok()?;
        let obj = payload.as_object()?;
        let class_uid = obj.get("class_uid")?.as_u64()? as u32;
        if class_uid == crate::storage::behavior_ledger::DEVIATION_CLASS_UID {
            return None;
        }
        let version_str = obj
            .get("metadata")?
            .as_object()?
            .get("version")?
            .as_str()?
            .to_string();

        let ocsf_version = OcsfVersion::parse(&version_str);
        let source_type = source_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                obj.get("metadata")
                    .and_then(|m| m.get("log_source").or_else(|| m.get("log_name")))
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "direct_ocsf".to_string());

        Some(self.build_direct_ocsf_record(
            tenant_id,
            source_type,
            class_uid,
            ocsf_version,
            payload,
            raw,
            fallback_time_ms,
            ingest_time_ms,
            shard_id,
            policy,
        ))
    }

    /// Accept one event from the authenticated direct-OCSF door (`POST /v1/direct-ocsf`). The
    /// caller has already checked that `payload` is an object with a valid `class_uid` and `time`,
    /// and resolved `source_type`. Runs no VRL: tenant pipelines are the caller's decision
    /// ([`Self::apply_tenant_pipeline_to_record`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accept_direct_ocsf(
        &self,
        tenant_id: &str,
        source_type: String,
        class_uid: u32,
        payload: JsonValue,
        raw: &str,
        ingest_time_ms: i64,
        shard_id: u16,
    ) -> OcsfRecord {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        self.direct_ocsf_events.fetch_add(1, Ordering::Relaxed);
        let ocsf_version = extract_ocsf_version(&payload, OcsfVersion::V1_10);
        self.build_direct_ocsf_record(
            tenant_id,
            source_type,
            class_uid,
            ocsf_version,
            payload,
            raw,
            ingest_time_ms,
            ingest_time_ms,
            shard_id,
            &self.dirty_data_policy(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_direct_ocsf_record(
        &self,
        tenant_id: &str,
        source_type: String,
        class_uid: u32,
        ocsf_version: OcsfVersion,
        mut payload: JsonValue,
        raw: &str,
        fallback_time_ms: i64,
        ingest_time_ms: i64,
        shard_id: u16,
        policy: &DirtyDataPolicy,
    ) -> OcsfRecord {
        let class_uid = if class_uid == crate::storage::behavior_ledger::DEVIATION_CLASS_UID {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("class_uid".to_string(), JsonValue::Number(0.into()));
                if !matches!(obj.get("unmapped"), Some(JsonValue::Object(_))) {
                    obj.insert("unmapped".to_string(), JsonValue::Object(Map::new()));
                }
                if let Some(JsonValue::Object(unmapped)) = obj.get_mut("unmapped") {
                    unmapped.insert(
                        "_reserved_class_uid_rejected".to_string(),
                        JsonValue::Number(
                            crate::storage::behavior_ledger::DEVIATION_CLASS_UID.into(),
                        ),
                    );
                }
            }
            0
        } else {
            class_uid
        };
        Self::relocate_reserved_deviation_key(&mut payload);
        let raw_event_time_ms = extract_and_repair_time(&mut payload, fallback_time_ms);
        let event_time_ms =
            self.enforce_clock_skew(&mut payload, raw_event_time_ms, ingest_time_ms, policy);

        // Assign a deterministic, restart-stable numeric source_type_id without locks,
        // probing past any 16-bit hash collision against a different registered parser!
        let snap = self.snapshot.load();
        let matched_parser = snap.resolve_hint_for_tenant(tenant_id, &source_type, raw);
        let source_type_id = matched_parser
            .map(|p| p.info.source_type_id)
            .unwrap_or_else(|| snap.resolve_pinned_id_readonly(&source_type.to_ascii_lowercase()));
        // Keep `source_type` and `metadata.log_source` identical on direct OCSF records too.
        let source_type = if let Some(p) = matched_parser {
            canonical_log_source_slug(
                &p.info.name,
                &p.info.match_values,
                None,
                Some(&source_type),
            )
        } else {
            source_type
        };
        set_metadata_log_source(&mut payload, &source_type);

        let id = mint_uuidv8(event_time_ms, class_uid, shard_id, next_rand62());
        unify_metadata_uid(&mut payload, &id, raw, false);
        self.enforce_raw_data_truncation(&mut payload, policy);

        OcsfRecord {
            id,
            event_time_ms,
            ingest_time_ms,
            class_uid,
            ocsf_version,
            source_type_id,
            source_type,
            payload,
            wire_bytes: raw.len(),
            matched_rule_ids: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_unknown_quarantine(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        source_type_id: u16,
        raw: &str,
        wire_bytes: usize,
        candidate_time_ms: i64,
        ingest_time_ms: i64,
        shard_id: u16,
        vrl_error: Option<&str>,
        policy: &DirtyDataPolicy,
    ) -> OcsfRecord {
        self.emit_unknown_quarantine_inner(
            tenant_id,
            source_hint,
            source_type_id,
            raw,
            wire_bytes,
            candidate_time_ms,
            ingest_time_ms,
            shard_id,
            vrl_error,
            policy,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_unknown_quarantine_inner(
        &self,
        tenant_id: &str,
        source_hint: Option<&str>,
        source_type_id: u16,
        raw: &str,
        wire_bytes: usize,
        candidate_time_ms: i64,
        ingest_time_ms: i64,
        shard_id: u16,
        vrl_error: Option<&str>,
        policy: &DirtyDataPolicy,
        record_in_quarantine: bool,
    ) -> OcsfRecord {
        self.unknown_events.fetch_add(1, Ordering::Relaxed);
        let fp = if record_in_quarantine {
            self.quarantine.record_scoped_with_hint(
                tenant_id,
                source_type_id,
                source_hint,
                raw,
                ingest_time_ms,
            )
        } else {
            structural_fingerprint(raw)
        };

        let mut unmapped = match serde_json::from_str::<JsonValue>(raw.trim()) {
            Ok(JsonValue::Object(map)) => map,
            _ => Map::new(),
        };
        unmapped.insert("_fingerprint".to_string(), JsonValue::String(fp.clone()));
        if let Some(hint) = source_hint.filter(|h| !h.is_empty()) {
            unmapped.insert("_source_hint".to_string(), JsonValue::String(hint.to_string()));
        }
        if let Some(err) = vrl_error {
            unmapped.insert("_vrl_error".to_string(), JsonValue::String(err.to_string()));
        }

        let canonical_unknown_source = source_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("unknown");

        let mut payload = serde_json::json!({
            "class_uid": 0,
            "class_name": "Base Event",
            "category_uid": 0,
            "category_name": "Uncategorized",
            "activity_id": 0,
            "activity_name": "Unknown",
            "type_uid": 0,
            "severity_id": 1,
            "severity": "Informational",
            "status_id": 0,
            "status": "Unknown",
            "time": candidate_time_ms,
            "message": raw,
            "raw_data": raw,
            "unmapped": JsonValue::Object(unmapped),
            "metadata": {
                "version": "1.10.0",
                "uid": "",
                "log_source": canonical_unknown_source,
                "product": {
                    "name": "Unknown",
                    "vendor_name": "Unknown"
                }
            }
        });

        let event_time_ms =
            self.enforce_clock_skew(&mut payload, candidate_time_ms, ingest_time_ms, policy);
        let id = mint_uuidv8(event_time_ms, 0, shard_id, next_rand62());
        let uid_str = uuid::Uuid::from_bytes(id).to_string();
        if let Some(md) = payload
            .as_object_mut()
            .and_then(|o| o.get_mut("metadata"))
            .and_then(JsonValue::as_object_mut)
        {
            md.insert("uid".to_string(), JsonValue::String(uid_str));
        }
        self.enforce_raw_data_truncation(&mut payload, policy);

        OcsfRecord {
            id,
            event_time_ms,
            ingest_time_ms,
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: canonical_unknown_source.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    /// Fail-closed quarantine emitter for tenant pipeline failures (VRL runtime error, open
    /// circuit breaker, non-object output, or corrupt persisted pipeline stub).
    ///
    /// Unlike [`Self::emit_unknown_quarantine`], this NEVER stores raw event bytes, parsed JSON
    /// fields, raw VRL error text (which may echo event values), or memory drift/quarantine
    /// samples — preventing unredacted secrets from leaking into `ocsf_logs` or sample buffers
    /// when a redaction/masking pipeline fails.
    #[allow(clippy::too_many_arguments)]
    fn emit_pipeline_failure_quarantine(
        &self,
        source_hint: Option<&str>,
        source_type_id: u16,
        pipeline_name: &str,
        raw: &str,
        wire_bytes: usize,
        candidate_time_ms: i64,
        ingest_time_ms: i64,
        shard_id: u16,
        error_class: &str,
        policy: &DirtyDataPolicy,
    ) -> OcsfRecord {
        self.unknown_events.fetch_add(1, Ordering::Relaxed);
        let raw_hmac = pipeline_failure_raw_hmac(raw.as_bytes());
        let fp = format!("pipefail:{}", &raw_hmac[..16]);
        let placeholder = format!("[withheld: pipeline {pipeline_name} failed]");

        let canonical_unknown_source = source_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("unknown");

        let mut unmapped = Map::new();
        unmapped.insert("_fingerprint".to_string(), JsonValue::String(fp));
        if let Some(hint) = source_hint.filter(|h| !h.is_empty()) {
            unmapped.insert("_source_hint".to_string(), JsonValue::String(hint.to_string()));
        }
        unmapped.insert(
            "_pipeline".to_string(),
            JsonValue::String(pipeline_name.to_string()),
        );
        unmapped.insert("_raw_hmac".to_string(), JsonValue::String(raw_hmac));
        unmapped.insert(
            "_raw_bytes".to_string(),
            JsonValue::Number((raw.len() as u64).into()),
        );
        unmapped.insert(
            "_vrl_error".to_string(),
            JsonValue::String(error_class.to_string()),
        );

        let mut payload = serde_json::json!({
            "class_uid": 0,
            "class_name": "Base Event",
            "category_uid": 0,
            "category_name": "Uncategorized",
            "activity_id": 0,
            "activity_name": "Unknown",
            "type_uid": 0,
            "severity_id": 1,
            "severity": "Informational",
            "status_id": 0,
            "status": "Unknown",
            "time": candidate_time_ms,
            "message": placeholder,
            "raw_data": placeholder,
            "unmapped": JsonValue::Object(unmapped),
            "metadata": {
                "version": "1.10.0",
                "uid": "",
                "log_source": canonical_unknown_source,
                "product": {
                    "name": "Unknown",
                    "vendor_name": "Unknown"
                }
            }
        });

        let event_time_ms =
            self.enforce_clock_skew(&mut payload, candidate_time_ms, ingest_time_ms, policy);
        let id = mint_uuidv8(event_time_ms, 0, shard_id, next_rand62());
        let uid_str = uuid::Uuid::from_bytes(id).to_string();
        if let Some(md) = payload
            .as_object_mut()
            .and_then(|o| o.get_mut("metadata"))
            .and_then(JsonValue::as_object_mut)
        {
            md.insert("uid".to_string(), JsonValue::String(uid_str));
        }

        OcsfRecord {
            id,
            event_time_ms,
            ingest_time_ms,
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: canonical_unknown_source.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn enforce_clock_skew(
        &self,
        payload: &mut JsonValue,
        event_time_ms: i64,
        ingest_time_ms: i64,
        policy: &DirtyDataPolicy,
    ) -> i64 {
        let max_allowed = ingest_time_ms.saturating_add(policy.max_future_skew_ms.max(0));
        let min_allowed = ingest_time_ms.saturating_sub(policy.max_past_skew_ms.max(0));
        if event_time_ms > max_allowed || event_time_ms < min_allowed {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("time".to_string(), JsonValue::Number(ingest_time_ms.into()));
                let unmapped = ensure_unmapped_object(obj);
                unmapped.insert(
                    "_original_time".to_string(),
                    JsonValue::Number(event_time_ms.into()),
                );
                unmapped.insert("_clock_skew".to_string(), JsonValue::Bool(true));
            }
            self.clock_skew_clamped_events
                .fetch_add(1, Ordering::Relaxed);
            ingest_time_ms
        } else {
            event_time_ms
        }
    }

    fn enforce_raw_data_truncation(&self, payload: &mut JsonValue, policy: &DirtyDataPolicy) {
        let max_bytes = policy.max_raw_data_bytes;
        if max_bytes == 0 {
            return;
        }
        let Some(obj) = payload.as_object_mut() else {
            return;
        };

        let mut raw_orig_bytes: Option<usize> = None;
        let mut msg_orig_bytes: Option<usize> = None;

        if let Some(JsonValue::String(s)) = obj.get_mut("raw_data") {
            if s.len() > max_bytes {
                raw_orig_bytes = Some(s.len());
                let cut = s.floor_char_boundary(max_bytes);
                s.truncate(cut);
                s.shrink_to_fit();
            }
        }
        if let Some(JsonValue::String(s)) = obj.get_mut("message") {
            if s.len() > max_bytes {
                msg_orig_bytes = Some(s.len());
                let cut = s.floor_char_boundary(max_bytes);
                s.truncate(cut);
                s.shrink_to_fit();
            }
        }

        if let Some(orig_len) = raw_orig_bytes.or(msg_orig_bytes) {
            let unmapped = ensure_unmapped_object(obj);
            unmapped.insert("_raw_truncated".to_string(), JsonValue::Bool(true));
            unmapped.insert(
                "_raw_original_bytes".to_string(),
                JsonValue::Number((orig_len as u64).into()),
            );
            self.raw_data_truncated_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Access the thread-safe [`UnknownQuarantine`] sample collector.
    pub fn quarantine(&self) -> &Arc<UnknownQuarantine> {
        &self.quarantine
    }

    /// Current atomic hot-reload generation number.
    pub fn generation(&self) -> u64 {
        self.snapshot.load().generation
    }

    /// Number of currently loaded & compiled VRL parsers (global built-ins + tenant-scoped + pipelines).
    pub fn parser_count(&self) -> usize {
        let snap = self.snapshot.load();
        snap.by_name.len() + snap.by_tenant_name.len() + snap.by_tenant_pipeline_name.len()
    }

    /// List metadata for all loaded parsers sorted by `(name, tenant_scope)`.
    pub fn list_parsers(&self) -> Vec<ParserInfo> {
        let snap = self.snapshot.load();
        let mut out: Vec<ParserInfo> = snap
            .by_name
            .values()
            .chain(snap.by_tenant_name.values())
            .chain(snap.by_tenant_pipeline_name.values())
            .map(|p| p.info.clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.tenant_scope.cmp(&b.tenant_scope)));
        out
    }

    /// Look up one parser's metadata by canonical name or `match_values` alias for `tenant_id`.
    pub fn get_parser_info_for_tenant(
        &self,
        tenant_id: &str,
        name_or_alias: &str,
    ) -> Option<ParserInfo> {
        let snap = self.snapshot.load();
        snap.resolve_hint_for_tenant(tenant_id, name_or_alias, "")
            .map(|p| p.info.clone())
    }

    /// Look up one parser's metadata by canonical name or `match_values` alias.
    pub fn get_parser_info(&self, name_or_alias: &str) -> Option<ParserInfo> {
        let snap = self.snapshot.load();
        snap.resolve_hint(name_or_alias, "").map(|p| p.info.clone())
    }

    /// Look up a parser strictly in global `by_name` / `by_match` (ignoring tenant overrides).
    pub fn get_global_parser_info(&self, name_or_alias: &str) -> Option<ParserInfo> {
        let snap = self.snapshot.load();
        snap.resolve_global_hint(name_or_alias, "")
            .map(|p| p.info.clone())
    }

    /// Look up the deterministic `parser_revision` stamp for a numeric `source_type_id`
    /// (`"builtin:<sha256_8>"` for directory parsers or `"v<rev>:<sha256_8>"` for forged parsers;
    /// `B7`/`D15`).
    pub fn parser_revision_for_source_type_id(&self, id: u16) -> Option<String> {
        if id == 0 {
            return None;
        }
        let snap = self.snapshot.load();
        let name_lc = snap.id_to_name.get(&id)?;
        if let Some(p) = snap.by_name.get(name_lc) {
            return (!p.info.parser_revision.is_empty()).then(|| p.info.parser_revision.clone());
        }
        if let Some(p) = snap
            .by_tenant_name
            .get(&(DEFAULT_TENANT_ID.to_string(), name_lc.clone()))
        {
            return (!p.info.parser_revision.is_empty()).then(|| p.info.parser_revision.clone());
        }
        snap.by_tenant_name
            .iter()
            .find(|((_, pname), _)| pname == name_lc)
            .and_then(|(_, p)| {
                (!p.info.parser_revision.is_empty()).then(|| p.info.parser_revision.clone())
            })
    }

    /// Tenant-aware lookup of the deterministic `parser_revision` stamp for `(tenant_id, id)`:
    /// checks `tenant_id`'s tenant-scoped/forged parser first, then falls back to global built-ins.
    pub fn parser_revision_for_tenant_and_source_type_id(
        &self,
        tenant_id: &str,
        id: u16,
    ) -> Option<String> {
        if id == 0 {
            return None;
        }
        let snap = self.snapshot.load();
        let name_lc = snap.id_to_name.get(&id)?;
        let tid = tenant_id.trim();
        let eff_tid = if tid.is_empty() { DEFAULT_TENANT_ID } else { tid };
        if let Some(p) = snap
            .resolve_tenant_pipeline(eff_tid, name_lc, "")
            .or_else(|| {
                snap.by_tenant_name
                    .get(&(eff_tid.to_string(), name_lc.clone()))
            })
        {
            if !p.info.parser_revision.is_empty() {
                return Some(p.info.parser_revision.clone());
            }
        }
        snap.by_name
            .get(name_lc)
            .filter(|p| !p.info.parser_revision.is_empty())
            .map(|p| p.info.parser_revision.clone())
    }

    /// Collect the per-segment `source_type_id -> parser_revision` map for `records` in O(N) with
    /// one lock-free `ArcSwap::load()` (persisted once in `SegmentFooter`, `0 bytes/row` overhead).
    pub fn parser_revisions_for_records(
        &self,
        tenant_id: &str,
        records: &[OcsfRecord],
    ) -> BTreeMap<u16, String> {
        let snap = self.snapshot.load();
        let tid = tenant_id.trim();
        let eff_tid = if tid.is_empty() { DEFAULT_TENANT_ID } else { tid };
        let mut out = BTreeMap::new();
        for rec in records {
            let stid = rec.source_type_id;
            if stid == 0 || out.contains_key(&stid) {
                continue;
            }
            if let Some(name_lc) = snap.id_to_name.get(&stid) {
                if let Some(p) = snap
                    .resolve_tenant_pipeline(eff_tid, name_lc, "")
                    .or_else(|| {
                        snap.by_tenant_name
                            .get(&(eff_tid.to_string(), name_lc.clone()))
                    })
                    .or_else(|| snap.by_name.get(name_lc))
                {
                    if !p.info.parser_revision.is_empty() {
                        out.insert(stid, p.info.parser_revision.clone());
                    }
                }
            } else if let Some(p) = snap.resolve_hint_for_tenant(eff_tid, &rec.source_type, "") {
                if !p.info.parser_revision.is_empty() {
                    out.insert(stid, p.info.parser_revision.clone());
                }
            }
        }
        out
    }

    /// Return the rolling drift-health snapshot for a single loaded parser scoped to `tenant_id`.
    ///
    /// P0-08: When `name_or_alias` resolves to a shared global built-in (`tenant_scope == None`),
    /// returns ONLY `tenant_id`'s isolated per-tenant drift tracker (or a counters-only global
    /// snapshot if `tenant_id` has not observed events), NEVER another tenant's raw samples.
    pub fn drift_snapshot_for_tenant(
        &self,
        tenant_id: &str,
        name_or_alias: &str,
    ) -> Option<ParserDriftSnapshot> {
        let snap = self.snapshot.load();
        snap.resolve_hint_for_tenant(tenant_id, name_or_alias, "")
            .map(|p| {
                if p.info.tenant_scope.is_some() {
                    p.drift
                        .snapshot(&p.info.name, p.info.tenant_scope.clone(), p.info.auto_forged)
                } else if let Some(td) = p.get_tenant_drift(tenant_id) {
                    td.snapshot(&p.info.name, Some(tenant_id.to_string()), false)
                } else {
                    p.drift
                        .snapshot_counters_only(&p.info.name, None, p.info.auto_forged)
                }
            })
    }

    /// Return the rolling drift-health snapshot for a single loaded parser.
    ///
    /// P0-08: For shared global built-ins, returns ONLY `DEFAULT_TENANT_ID`'s isolated per-tenant
    /// drift tracker (if present) or a counters-only snapshot — NEVER another tenant's samples.
    pub fn drift_snapshot(&self, name_or_alias: &str) -> Option<ParserDriftSnapshot> {
        self.drift_snapshot_at(name_or_alias, chrono::Utc::now().timestamp_millis())
    }

    /// Return the rolling drift-health snapshot evaluated at an explicit wall-clock `now_ms`
    /// (deterministic helper for verifying 1h/24h idle drift decay).
    pub fn drift_snapshot_at(
        &self,
        name_or_alias: &str,
        now_ms: i64,
    ) -> Option<ParserDriftSnapshot> {
        let snap = self.snapshot.load();
        snap.resolve_hint(name_or_alias, "").map(|p| {
            if p.info.tenant_scope.is_some() {
                p.drift.snapshot_at(
                    &p.info.name,
                    p.info.tenant_scope.clone(),
                    p.info.auto_forged,
                    now_ms,
                )
            } else if let Some(td) = p.get_tenant_drift(DEFAULT_TENANT_ID) {
                td.snapshot_at(&p.info.name, Some(DEFAULT_TENANT_ID.to_string()), false, now_ms)
            } else {
                p.drift
                    .snapshot_counters_only_at(&p.info.name, None, p.info.auto_forged, now_ms)
            }
        })
    }

    /// Mark whether a loaded parser intentionally emits OCSF Base Event (`class_uid == 0`)
    /// operational logs so intentional class-0 outputs are not counted as parse fallbacks.
    pub fn set_parser_allows_base_event_for_tenant(
        &self,
        tenant_id: Option<&str>,
        name_or_alias: &str,
        allows: bool,
    ) -> bool {
        let snap = self.snapshot.load();
        let clean_tid = tenant_id.map(str::trim).filter(|s| !s.is_empty());
        let parser = match clean_tid {
            Some(tid) => snap.resolve_hint_for_tenant(tid, name_or_alias, ""),
            None => snap.resolve_hint(name_or_alias, ""),
        };
        let Some(p) = parser else {
            return false;
        };
        if p.info.tenant_scope.is_none() {
            if let Some(tid) = clean_tid {
                if let Some(td) = p.get_or_create_tenant_drift(tid) {
                    td.allows_base_event.store(allows, Ordering::Relaxed);
                }
            } else {
                p.drift.allows_base_event.store(allows, Ordering::Relaxed);
                let map = p
                    .per_tenant_drift
                    .read()
                    .expect("per_tenant_drift lock poisoned");
                for td in map.values() {
                    td.allows_base_event.store(allows, Ordering::Relaxed);
                }
            }
        } else {
            p.drift.allows_base_event.store(allows, Ordering::Relaxed);
        }
        true
    }

    /// Return rolling drift-health snapshots for all parsers that have observed events or are auto-forged.
    ///
    /// P0-08:
    /// - Global built-in parsers (`tenant_scope: None`) emit a strictly **counters-only**
    ///   aggregate snapshot (EMPTY `baseline_unmapped_keys`, EMPTY `novel_unmapped_keys`,
    ///   EMPTY `unmapped_key_spike_samples`, EMPTY `fallback_samples`), skipped when shadowed by
    ///   a `default`-tenant override.
    /// - Per-tenant traffic on shared global built-ins emits strictly tenant-scoped snapshots
    ///   (`tenant_scope: Some(tid)`) carrying ONLY that tenant's counters and samples (skipped
    ///   when shadowed by that tenant's active override in `by_tenant_name`).
    pub fn all_drift_snapshots(&self) -> Vec<ParserDriftSnapshot> {
        self.drift_snapshots_for_tenant(None, usize::MAX)
    }

    /// Return rolling drift-health snapshots filtered by `tenant_filter` BEFORE cloning any sample
    /// buffers, prioritizing drifted parsers and enforcing a strict `max_response_bytes` cap
    /// (`P0-08` + `NEW-P2-03`).
    pub fn drift_snapshots_for_tenant(
        &self,
        tenant_filter: Option<&str>,
        max_response_bytes: usize,
    ) -> Vec<ParserDriftSnapshot> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let snap = self.snapshot.load();
        let mut out: Vec<ParserDriftSnapshot> = Vec::new();

        struct TenantDriftCandidate {
            parser_name: String,
            tenant_scope: Option<String>,
            auto_forged: bool,
            counters: Arc<ParserDriftCounters>,
            max_ratio: f64,
            drifted_events: u64,
            total_events: u64,
        }

        let mut candidates: Vec<TenantDriftCandidate> = Vec::new();
        let mut push_candidate = |parser_name: String,
                                  tenant_scope: Option<String>,
                                  auto_forged: bool,
                                  counters: Arc<ParserDriftCounters>| {
            let (total, _, _, _, f1, s1, _, f24, s24, _, fb_ratio, sp_ratio) =
                counters.window_summary(now_ms);
            candidates.push(TenantDriftCandidate {
                parser_name,
                tenant_scope,
                auto_forged,
                counters,
                max_ratio: fb_ratio.max(sp_ratio),
                drifted_events: f1.saturating_add(s1).max(f24.saturating_add(s24)),
                total_events: total,
            });
        };

        for p in snap.by_name.values() {
            let name_lc = p.info.name.to_ascii_lowercase();
            let shadowed_by_default = snap
                .by_tenant_name
                .contains_key(&(DEFAULT_TENANT_ID.to_string(), name_lc.clone()));
            if !shadowed_by_default
                && (p.info.auto_forged || p.drift.total_events.load(Ordering::Relaxed) > 0)
            {
                // P0-08: Shared global built-ins emit a strict numeric/boolean allowlist ONLY.
                out.push(p.drift.snapshot_counters_only_at(
                    &p.info.name,
                    None,
                    p.info.auto_forged,
                    now_ms,
                ));
            }
            if let Some(target_tid) = tenant_filter {
                // NEW-P2-03: O(1) lookup for the requested tenant ONLY — never iterate or clone
                // other tenants' drift trackers!
                if !snap
                    .by_tenant_name
                    .contains_key(&(target_tid.to_string(), name_lc.clone()))
                {
                    if let Some(td) = p.get_tenant_drift(target_tid) {
                        if td.total_events.load(Ordering::Relaxed) > 0 {
                            push_candidate(
                                p.info.name.clone(),
                                Some(target_tid.to_string()),
                                false,
                                td,
                            );
                        }
                    }
                }
            } else {
                let tenant_entries: Vec<(String, Arc<ParserDriftCounters>)> = p
                    .per_tenant_drift
                    .read()
                    .expect("per_tenant_drift lock poisoned")
                    .iter()
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .collect();
                for (tid, td) in tenant_entries {
                    if td.total_events.load(Ordering::Relaxed) == 0 {
                        continue;
                    }
                    if snap
                        .by_tenant_name
                        .contains_key(&(tid.clone(), name_lc.clone()))
                    {
                        continue;
                    }
                    push_candidate(p.info.name.clone(), Some(tid), false, td);
                }
            }
        }
        for p in snap.by_tenant_name.values() {
            if let Some(target_tid) = tenant_filter {
                if p.info.tenant_scope.as_deref() != Some(target_tid) {
                    continue;
                }
            }
            if p.info.auto_forged || p.drift.total_events.load(Ordering::Relaxed) > 0 {
                push_candidate(
                    p.info.name.clone(),
                    p.info.tenant_scope.clone(),
                    p.info.auto_forged,
                    Arc::clone(&p.drift),
                );
            }
        }

        // NEW-P2-03: Rank highest-drift candidates FIRST before cloning sample buffers so under
        // response-byte saturation, drifted parsers always receive sample budget ahead of quiet
        // parsers, and total cloned bytes never exceed `max_response_bytes`.
        candidates.sort_by(|a, b| {
            b.max_ratio
                .total_cmp(&a.max_ratio)
                .then_with(|| b.drifted_events.cmp(&a.drifted_events))
                .then_with(|| b.total_events.cmp(&a.total_events))
                .then_with(|| a.parser_name.cmp(&b.parser_name))
                .then_with(|| a.tenant_scope.cmp(&b.tenant_scope))
        });

        // NEW-P2-03: Enforce actual serialized JSON byte budget strictly across BOTH global
        // counters-only snapshots and ranked tenant drift candidates; once remaining budget hits
        // zero (or cannot fit an envelope), skip constructing/cloning all remaining candidates!
        let enforce_budget = max_response_bytes < usize::MAX;
        let mut used_serialized_bytes = 2usize; // JSON array `[]`
        if enforce_budget {
            let mut bounded_globals = Vec::with_capacity(out.len());
            for item in out {
                let sep = usize::from(!bounded_globals.is_empty());
                let cost = json_serialized_len(&item).saturating_add(sep);
                if used_serialized_bytes.saturating_add(cost) > max_response_bytes {
                    break;
                }
                used_serialized_bytes = used_serialized_bytes.saturating_add(cost);
                bounded_globals.push(item);
            }
            out = bounded_globals;
        }
        let mut remaining_bytes = max_response_bytes.saturating_sub(used_serialized_bytes);

        for cand in candidates {
            if enforce_budget && remaining_bytes < MIN_SNAPSHOT_JSON_ENVELOPE_BYTES {
                break;
            }
            let sep = usize::from(!out.is_empty());
            let mut cand_budget = remaining_bytes.saturating_sub(sep);
            let Some(snap_item) = cand.counters.snapshot_at_with_byte_budget(
                &cand.parser_name,
                cand.tenant_scope,
                cand.auto_forged,
                now_ms,
                if enforce_budget {
                    Some(&mut cand_budget)
                } else {
                    None
                },
            ) else {
                if enforce_budget && remaining_bytes <= MIN_SNAPSHOT_JSON_ENVELOPE_BYTES {
                    break;
                }
                continue;
            };
            if enforce_budget {
                let actual_cost = json_serialized_len(&snap_item).saturating_add(sep);
                if used_serialized_bytes.saturating_add(actual_cost) > max_response_bytes {
                    break;
                }
                used_serialized_bytes = used_serialized_bytes.saturating_add(actual_cost);
                remaining_bytes = max_response_bytes.saturating_sub(used_serialized_bytes);
            }
            out.push(snap_item);
        }

        out.sort_by(|a, b| {
            a.parser_name
                .cmp(&b.parser_name)
                .then_with(|| a.tenant_scope.cmp(&b.tenant_scope))
        });
        out
    }

    /// Explicitly seed the expected baseline `unmapped` key set for `(tenant_id, name_or_alias)`.
    pub fn set_parser_baseline_unmapped_keys_for_tenant<I>(
        &self,
        tenant_id: &str,
        name_or_alias: &str,
        keys: I,
    ) -> bool
    where
        I: IntoIterator<Item = String>,
    {
        let snap = self.snapshot.load();
        let Some(p) = snap.resolve_hint_for_tenant(tenant_id, name_or_alias, "") else {
            return false;
        };
        let key_set: HashSet<String> = keys.into_iter().collect();
        if p.info.tenant_scope.is_none() {
            if let Some(td) = p.get_or_create_tenant_drift(tenant_id) {
                td.set_baseline(key_set);
            }
        } else {
            p.drift.set_baseline(key_set);
        }
        true
    }

    /// Explicitly seed the expected baseline `unmapped` key set for `name_or_alias` from static
    /// parser metadata.
    pub fn set_parser_baseline_unmapped_keys<I>(&self, name_or_alias: &str, keys: I) -> bool
    where
        I: IntoIterator<Item = String>,
    {
        let snap = self.snapshot.load();
        let Some(p) = snap.resolve_hint(name_or_alias, "") else {
            return false;
        };
        let key_set: HashSet<String> = keys.into_iter().collect();
        *p.static_baseline_unmapped_keys
            .write()
            .expect("static_baseline_unmapped_keys lock poisoned") = Some(key_set.clone());
        p.drift.set_baseline(key_set.clone());
        if p.info.tenant_scope.is_none() {
            let map = p
                .per_tenant_drift
                .read()
                .expect("per_tenant_drift lock poisoned");
            for td in map.values() {
                td.set_baseline(key_set.clone());
            }
        }
        true
    }

    /// Reset rolling drift counters & buffered samples for `(tenant_id, name_or_alias)`.
    pub fn reset_parser_drift_for_tenant(&self, tenant_id: &str, name_or_alias: &str) -> bool {
        let snap = self.snapshot.load();
        let Some(p) = snap.resolve_hint_for_tenant(tenant_id, name_or_alias, "") else {
            return false;
        };
        if p.info.tenant_scope.is_none() {
            if let Some(td) = p.get_tenant_drift(tenant_id) {
                td.reset();
            }
        } else {
            p.drift.reset();
        }
        true
    }

    /// Record historical bulk drift counters at an explicit timestamp `ts_ms` (e.g. for
    /// replaying historical baseline volume or testing sliding-window decay after 100M events).
    pub fn record_historical_drift_volume(
        &self,
        tenant_id: Option<&str>,
        name_or_alias: &str,
        total_events: u64,
        base_event_fallbacks: u64,
        unmapped_key_spike_events: u64,
        ts_ms: i64,
    ) -> bool {
        let snap = self.snapshot.load();
        let clean_tid = tenant_id.map(str::trim).filter(|s| !s.is_empty());
        let parser = match clean_tid {
            Some(tid) => snap.resolve_hint_for_tenant(tid, name_or_alias, ""),
            None => snap.resolve_hint(name_or_alias, ""),
        };
        let Some(p) = parser else {
            return false;
        };
        p.drift.record_historical_bulk(
            total_events,
            base_event_fallbacks,
            unmapped_key_spike_events,
            ts_ms,
        );
        if p.info.tenant_scope.is_none() {
            let target_tid = clean_tid.unwrap_or(DEFAULT_TENANT_ID);
            if let Some(td) = p.get_or_create_tenant_drift(target_tid) {
                td.record_historical_bulk(
                    total_events,
                    base_event_fallbacks,
                    unmapped_key_spike_events,
                    ts_ms,
                );
            }
        }
        true
    }

    /// Reset rolling drift counters & buffered samples for `name_or_alias` (e.g. after v2 promotion).
    pub fn reset_parser_drift(&self, name_or_alias: &str) -> bool {
        let snap = self.snapshot.load();
        let Some(p) = snap.resolve_hint(name_or_alias, "") else {
            return false;
        };
        p.drift.reset();
        if p.info.tenant_scope.is_none() {
            let map = p
                .per_tenant_drift
                .read()
                .expect("per_tenant_drift lock poisoned");
            for td in map.values() {
                td.reset();
            }
        }
        true
    }

    /// List metadata for all auto-forged parsers sorted by `(name, tenant_scope)`.
    pub fn list_auto_forged_parsers(&self) -> Vec<ParserInfo> {
        let snap = self.snapshot.load();
        let mut out: Vec<ParserInfo> = snap
            .by_name
            .values()
            .chain(snap.by_tenant_name.values())
            .filter(|p| p.info.auto_forged)
            .map(|p| p.info.clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.tenant_scope.cmp(&b.tenant_scope)));
        out
    }

    /// Snapshot runtime counters & quarantine summary.
    pub fn stats(&self) -> RegistryStats {
        let snap = self.snapshot.load();
        let mut per_parser_counts = BTreeMap::new();
        for p in snap
            .by_name
            .values()
            .chain(snap.by_tenant_name.values())
            .chain(snap.by_tenant_pipeline_name.values())
        {
            let cnt = p.parsed_count.load(Ordering::Relaxed);
            if cnt > 0 {
                *per_parser_counts.entry(p.info.name.clone()).or_insert(0) += cnt;
            }
        }
        RegistryStats {
            total_events: self.total_events.load(Ordering::Relaxed),
            direct_ocsf_events: self.direct_ocsf_events.load(Ordering::Relaxed),
            vrl_events: self.vrl_events.load(Ordering::Relaxed),
            unknown_events: self.unknown_events.load(Ordering::Relaxed),
            vrl_error_events: self.vrl_error_events.load(Ordering::Relaxed),
            vrl_slow_events: self.vrl_slow_events.load(Ordering::Relaxed),
            vrl_breaker_skipped_events: self.vrl_breaker_skipped_events.load(Ordering::Relaxed),
            vrl_breaker_trips: self.vrl_breaker_trips.load(Ordering::Relaxed),
            pipeline_dropped_events: self.pipeline_dropped_events.load(Ordering::Relaxed),
            parsers_loaded: snap.by_name.len()
                + snap.by_tenant_name.len()
                + snap.by_tenant_pipeline_name.len(),
            per_parser_counts,
            unknown_quarantine_fingerprints: self.quarantine.fingerprint_count(),
            unknown_quarantined_events: self.quarantine.total_quarantined_events(),
            hot_reload_gen: snap.generation,
            clock_skew_clamped_events: self.clock_skew_clamped_events.load(Ordering::Relaxed),
            oversize_rejected_events: self.oversize_rejected_events.load(Ordering::Relaxed),
            raw_data_truncated_events: self.raw_data_truncated_events.load(Ordering::Relaxed),
        }
    }
}

/// Returns `true` when `source_type` names a privileged internal NanoSIEM source type
/// (signals, detection findings, audit, synthetics) that tenant pipelines must NEVER claim.
#[inline]
pub fn is_privileged_internal_source_type(source_type: &str) -> bool {
    let trimmed = source_type.trim();
    let stem = trimmed
        .strip_suffix("_ocsf")
        .or_else(|| trimmed.strip_suffix("_OCSF"))
        .unwrap_or(trimmed);
    stem.eq_ignore_ascii_case("detection_finding")
        || stem.eq_ignore_ascii_case("signals")
        || stem.eq_ignore_ascii_case("findings")
        || stem.eq_ignore_ascii_case("audit")
        || stem.eq_ignore_ascii_case("synthetics")
}

/// Compute a per-process keyed HMAC-SHA256 hex digest of withheld raw event bytes so duplicate
/// pipeline failures remain correlatable on the node while short low-entropy secrets cannot be
/// offline brute-forced back from quarantine records.
fn pipeline_failure_raw_hmac(raw: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        k[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        k
    });
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= KEY[i];
        opad[i] ^= KEY[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(raw);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mac = outer.finalize();
    let mut hex = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Returns `true` when a VRL program intentionally discarded the event via Nano Pipe's
/// `filter` / `sample` discard convention (`. = []` or `. = null`).
#[inline]
/// True for the withheld record [`ParserRegistry`] emits when a tenant pipeline failed (it carries
/// no event content). A vendor Base Event that merely has `unmapped._fingerprint` does not match.
pub(crate) fn is_pipeline_failure_record(rec: &OcsfRecord) -> bool {
    let unmapped_str = |key: &str| {
        rec.payload
            .get("unmapped")
            .and_then(|u| u.get(key))
            .and_then(JsonValue::as_str)
    };
    rec.class_uid == 0
        && unmapped_str("_fingerprint").is_some_and(|fp| fp.starts_with("pipefail:"))
        && unmapped_str("_vrl_error").is_some()
        && unmapped_str("_pipeline").is_some()
}

fn is_pipeline_drop_output(payload: &JsonValue) -> bool {
    payload.is_null() || matches!(payload, JsonValue::Array(arr) if arr.is_empty())
}

/// Convert `serde_json::Value` to `vrl::value::Value` (matching `parse_json!` string-as-bytes semantics).
fn json_value_to_vrl_value(value: &JsonValue) -> VrlValue {
    VrlValue::from(value)
}

/// Compile raw unmodified VRL source against [`ocsf_forge::safe_vrl_functions()`] (blocking
/// `get_env_var`, `http_request`, `dns_lookup`, etc.), running large programs on a 32 MiB scoped
/// thread stack so complex real parsers never overflow default stacks.
pub fn compile_vrl_raw(source: &str) -> Result<Program, String> {
    if source.len() > LARGE_VRL_BYTES {
        std::thread::scope(|scope| {
            let handle = std::thread::Builder::new()
                .name("vrl-compile".to_string())
                .stack_size(COMPILE_STACK_BYTES)
                .spawn_scoped(scope, || compile_vrl_raw_on_current_thread(source))
                .map_err(|e| format!("spawn vrl compile thread failed: {e}"))?;
            handle
                .join()
                .map_err(|_| "vrl compile thread panicked".to_string())?
        })
    } else {
        compile_vrl_raw_on_current_thread(source)
    }
}

fn compile_vrl_raw_on_current_thread(source: &str) -> Result<Program, String> {
    let fns = &*VRL_STDLIB;
    vrl::compiler::compile(source, fns)
        .map(|r| r.program)
        .map_err(|diags| VrlFormatter::new(source, diags).to_string())
}

/// Compile VRL source against [`ocsf_forge::safe_vrl_functions()`].
pub fn compile_vrl(source: &str) -> Result<Program, String> {
    compile_vrl_raw(source)
}

/// Compile VRL source into a [`CompiledVrlProgram`], automatically lowering a verified
/// `# NAN-2421 residual spill` block to the native O(N) Rust executor (`NAN-6245`).
///
/// **Fail-safe:** If lowering is declined (no marker or unrecognized template/construct) OR if the
/// lowered `pre_vrl` / `post_vrl` does not compile cleanly standalone, falls back seamlessly to
/// compiling the original unmodified VRL source (and reports the original source's exact
/// diagnostics if invalid).
pub fn compile_vrl_program(source: &str) -> Result<CompiledVrlProgram, String> {
    if source.len() > LARGE_VRL_BYTES {
        std::thread::scope(|scope| {
            let handle = std::thread::Builder::new()
                .name("vrl-compile".to_string())
                .stack_size(COMPILE_STACK_BYTES)
                .spawn_scoped(scope, || compile_vrl_program_on_current_thread(source))
                .map_err(|e| format!("spawn vrl compile thread failed: {e}"))?;
            handle
                .join()
                .map_err(|_| "vrl compile thread panicked".to_string())?
        })
    } else {
        compile_vrl_program_on_current_thread(source)
    }
}

fn compile_vrl_program_on_current_thread(source: &str) -> Result<CompiledVrlProgram, String> {
    if let Some(lowered) = crate::ingest::residual_spill::lower_residual_spill(source) {
        // Fail-safe: when trailing `extension_vrl` (`post_vrl`) is present, verify the full
        // combined VRL compiles cleanly FIRST so splitting across the native spill boundary
        // can never mask cross-boundary VRL type/fallibility errors (e.g. E105 infallible
        // `!`/`??` or type mismatches against `.class_uid`). Stock parsers have `post_vrl = None`
        // and incur zero extra compilation.
        let validated_raw = match lowered.post_vrl.as_deref() {
            None => None,
            Some(_) => Some(compile_vrl_raw_on_current_thread(source)?),
        };
        if let Ok(pre_prog) = compile_vrl_raw_on_current_thread(&lowered.pre_vrl) {
            let post_prog = match lowered.post_vrl.as_deref() {
                None => Some(None),
                Some(post_src) => compile_vrl_raw_on_current_thread(post_src).ok().map(Some),
            };
            if let Some(post_program) = post_prog {
                return Ok(CompiledVrlProgram {
                    program: pre_prog,
                    residual_spill: Some(lowered.spill),
                    post_program,
                });
            }
        }
        if let Some(raw_prog) = validated_raw {
            return Ok(CompiledVrlProgram::from_raw_program(raw_prog));
        }
    }
    compile_vrl_raw_on_current_thread(source).map(CompiledVrlProgram::from_raw_program)
}

/// Turn a `compile_vrl_safe`-verified program into the one live ingest runs, with native
/// `# NAN-2421` residual spill lowering when applicable. Parsers without `# NAN-2421 residual
/// spill.` (e.g. Etch-forged parsers) are not compiled again, except a submitted program, which
/// only a worker process has compiled so far (NAN-6314). Fails if that one takes too much memory.
pub(crate) fn compile_vrl_program_with_safe_fallback(
    source: &str,
    verified: ocsf_forge::verifier::CompiledVrl,
) -> Result<CompiledVrlProgram, String> {
    let compile = |part: &str| ocsf_forge::verifier::compile_vrl_safe(part)?.into_program();
    if let Some(lowered) = crate::ingest::residual_spill::lower_residual_spill(source) {
        if let Ok(program) = compile(&lowered.pre_vrl) {
            if let Ok(post_program) = lowered.post_vrl.as_deref().map(compile).transpose() {
                return Ok(CompiledVrlProgram {
                    program,
                    residual_spill: Some(lowered.spill),
                    post_program,
                });
            }
        }
    }
    verified.into_program().map(CompiledVrlProgram::from_raw_program)
}

fn utc_timezone() -> &'static TimeZone {
    static TZ: std::sync::OnceLock<TimeZone> = std::sync::OnceLock::new();
    TZ.get_or_init(|| TimeZone::parse("UTC").expect("UTC timezone"))
}

/// Execute a [`CompiledVrlProgram`] (including native Rust `# NAN-2421` residual spill when
/// lowered) against a single raw sample in UTC timezone, matching live ingest output byte-for-byte.
pub fn execute_vrl_program_on_sample(
    compiled: &CompiledVrlProgram,
    raw: &str,
) -> Result<JsonValue, String> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    execute_vrl_program_in_tz(compiled, raw, now_ms, None, None, None)
}

fn execute_vrl_program_in_tz(
    compiled: &CompiledVrlProgram,
    raw: &str,
    ingest_time_ms: i64,
    vrl_tz: Option<&TimeZone>,
    source_type_hint: Option<&str>,
    direct_ocsf_seed: Option<&Map<String, JsonValue>>,
) -> Result<JsonValue, String> {
    let mut map = BTreeMap::new();
    let mut injected_raw_message = false;
    let mut injected_ts: Option<chrono::DateTime<chrono::Utc>> = None;
    if let Some(seed_obj) = direct_ocsf_seed {
        for (k, v) in seed_obj {
            map.insert(KeyString::from(k.as_str()), json_value_to_vrl_value(v));
        }
        if !map.contains_key("message") {
            map.insert(
                KeyString::from("message"),
                VrlValue::Bytes(raw.as_bytes().to_vec().into()),
            );
            injected_raw_message = true;
        }
        if !map.contains_key("timestamp") {
            if let Some(ts) = chrono::DateTime::from_timestamp_millis(ingest_time_ms) {
                injected_ts = Some(ts);
                map.insert(KeyString::from("timestamp"), VrlValue::Timestamp(ts));
            }
        }
    } else {
        map.insert(
            KeyString::from("message"),
            VrlValue::Bytes(raw.as_bytes().to_vec().into()),
        );
        if let Some(ts) = chrono::DateTime::from_timestamp_millis(ingest_time_ms) {
            map.insert(KeyString::from("timestamp"), VrlValue::Timestamp(ts));
        }
    }
    // FP-10: expose caller `source_type` hint to VRL parsers (e.g. `zeek/parser.yaml` routing
    // `zeek_dns` -> `class_uid = 4003` when `_path` / `qtype_name` are absent).
    let injected_hint = source_type_hint
        .map(str::trim)
        .filter(|s| !s.is_empty() && !map.contains_key("source_type"));
    if let Some(hint) = injected_hint {
        map.insert(
            KeyString::from("source_type"),
            VrlValue::Bytes(hint.as_bytes().to_vec().into()),
        );
    }

    let mut target = TargetValue {
        value: VrlValue::Object(map),
        metadata: VrlValue::Object(BTreeMap::new()),
        secrets: Secrets::default(),
    };
    let tz = vrl_tz.unwrap_or_else(|| utc_timezone());

    let resolved = TL_VRL_RUNTIME.with(|rt| {
        let mut runtime = rt.borrow_mut();
        runtime.clear();
        runtime.resolve(&mut target, &compiled.program, tz)
    });

    if let Err(e) = resolved {
        return Err(e.to_string());
    }

    if let Some(spill) = &compiled.residual_spill {
        let applied = spill.apply(&mut target)?;
        if applied {
            if let Some(post) = &compiled.post_program {
                let post_resolved = TL_VRL_RUNTIME.with(|rt| {
                    let mut runtime = rt.borrow_mut();
                    runtime.clear();
                    runtime.resolve(&mut target, post, tz)
                });
                if let Err(e) = post_resolved {
                    return Err(e.to_string());
                }
            }
        }
    }

    // Strip injected `timestamp` helper BEFORE JSON conversion using exact instant
    // equality (avoiding `Z` vs `+00:00` RFC3339 string-format drift, P2-7).
    if let (Some(ts), VrlValue::Object(ref mut vrl_obj)) = (injected_ts, &mut target.value) {
        if matches!(vrl_obj.get("timestamp"), Some(VrlValue::Timestamp(out_ts)) if *out_ts == ts) {
            vrl_obj.remove("timestamp");
        }
    }
    let mut out = vrl_into_json(target.value);
    // Strip injected input helpers if a parser/pipeline mutated `.` in place instead of
    // replacing `.` with a fresh OCSF object (Opus low nit: avoid reserved key leak).
    if let Some(obj) = out.as_object_mut() {
        if let Some(hint) = injected_hint {
            if obj.get("source_type").and_then(|v| v.as_str()) == Some(hint) {
                obj.remove("source_type");
            }
        }
        if injected_raw_message && obj.get("message").and_then(|v| v.as_str()) == Some(raw) {
            obj.remove("message");
        }
        if let Some(ts) = injected_ts {
            if obj
                .get("timestamp")
                .and_then(|v| v.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|parsed| parsed.with_timezone(&chrono::Utc) == ts)
            {
                obj.remove("timestamp");
            }
        }
    }
    Ok(out)
}

/// Parse a fixed timezone offset (`"+02:00"`, `"-05:00"`, `"+0530"`, `"-08"`, `"UTC"`, `"Z"`)
/// or common IANA / regional timezone name (`"America/New_York"`, `"EST"`, `"EDT"`,
/// `"America/Chicago"`, `"America/Denver"`, `"America/Los_Angeles"`, `"Europe/London"`,
/// `"Europe/Berlin"`, `"Asia/Tokyo"`, etc.) into a [`chrono::FixedOffset`] (D10).
///
/// Returns `None` for empty or unrecognized specifications so callers can safely fall back to UTC.
/// Ingest time zone for zone-less timestamps (R2 D10): a fixed offset (numeric spec or a zone
/// abbreviation such as `EST`), or a named IANA zone whose offset follows daylight saving time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IngestTimeZone {
    Fixed(chrono::FixedOffset),
    Named(chrono_tz::Tz),
}

impl From<chrono::FixedOffset> for IngestTimeZone {
    fn from(o: chrono::FixedOffset) -> Self {
        Self::Fixed(o)
    }
}

impl IngestTimeZone {
    /// UTC.
    pub fn utc() -> Self {
        Self::Fixed(chrono::FixedOffset::east_opt(0).expect("UTC"))
    }

    /// Epoch ms of local wall-clock time `ndt` in this zone. For a named zone, an ambiguous time
    /// (DST fall-back) takes the earlier instant and a skipped time (DST spring-forward) is read
    /// on the offset in effect before the gap (so it moves forward by the gap length). The same
    /// rule applies to `parse_timestamp` inside parsers (`ocsf_forge::vrl_tz`).
    pub fn local_to_utc_ms(&self, ndt: &chrono::NaiveDateTime) -> Option<i64> {
        use chrono::TimeZone as _;
        match self {
            Self::Fixed(o) => o.from_local_datetime(ndt).single().map(|d| d.timestamp_millis()),
            Self::Named(tz) => {
                ocsf_forge::vrl_tz::resolve_local_in_zone(tz, ndt).map(|d| d.timestamp_millis())
            }
        }
    }

    /// A spec [`parse_ingest_timezone`] reads back to this zone (`Europe/Paris`, `+05:30`).
    pub fn spec(&self) -> String {
        match self {
            Self::Named(tz) => tz.name().to_string(),
            Self::Fixed(o) => {
                let secs = o.local_minus_utc();
                let sign = if secs < 0 { '-' } else { '+' };
                let a = secs.unsigned_abs();
                format!("{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60)
            }
        }
    }

    /// Local calendar year at epoch ms `ms` in this zone.
    pub fn local_year_at(&self, ms: i64) -> Option<i32> {
        use chrono::{Datelike, TimeZone as _, Utc};
        let utc = Utc.timestamp_millis_opt(ms).single()?;
        Some(match self {
            Self::Fixed(o) => utc.with_timezone(o).year(),
            Self::Named(tz) => utc.with_timezone(tz).year(),
        })
    }

    /// The VRL runtime zone, so `parse_timestamp` inside a parser also reads zone-less input in
    /// this zone. Fixed offsets map to `Etc/GMT` names when whole hours, or permanent non-DST IANA
    /// zones for common half/quarter-hour offsets (`+05:30`, `+05:45`, `+06:30`, `+04:30`, `+09:30`,
    /// `+08:45`, `+03:30`, `-09:30`); unsupported sub-hour offsets fall back to UTC.
    pub fn vrl_timezone(&self) -> Option<TimeZone> {
        match self {
            Self::Named(tz) => Some(TimeZone::Named(*tz)),
            Self::Fixed(o) => {
                let secs = o.local_minus_utc();
                if secs == 0 {
                    return Some(TimeZone::Named(chrono_tz::Tz::UTC));
                }
                if secs % 3600 != 0 {
                    let tz = match secs {
                        12_600 => chrono_tz::Asia::Tehran,       // +03:30 (fixed since 2022)
                        16_200 => chrono_tz::Asia::Kabul,        // +04:30
                        19_800 => chrono_tz::Asia::Kolkata,      // +05:30 (IST)
                        20_700 => chrono_tz::Asia::Kathmandu,    // +05:45 (NPT)
                        23_400 => chrono_tz::Asia::Yangon,       // +06:30 (MMT)
                        31_500 => chrono_tz::Australia::Eucla,   // +08:45
                        34_200 => chrono_tz::Australia::Darwin,  // +09:30 (ACST, no DST)
                        -34_200 => chrono_tz::Pacific::Marquesas, // -09:30
                        _ => return None,
                    };
                    return Some(TimeZone::Named(tz));
                }
                // POSIX Etc/GMT names have the inverted sign: UTC+9 is Etc/GMT-9.
                let name = format!("Etc/GMT{:+}", -(secs / 3600));
                name.parse::<chrono_tz::Tz>().ok().map(TimeZone::Named)
            }
        }
    }
}

/// Parse a zone spec into an [`IngestTimeZone`]: numeric offsets and abbreviations as fixed
/// offsets, any IANA zone name (case-insensitive) as a named, DST-aware zone (R2 D10).
///
/// Round 3 a6-6: a slash-less name that is itself a tz database zone (`CET`, `EET`, `WET`, `MET`,
/// `EST5EDT`, `PST8PDT`, ...) is that DST-aware zone, not a fixed winter offset. Abbreviations
/// that are not tz database names (`CEST`, `PDT`, `BST`, `IST`, `AEST`, ...) stay fixed offsets:
/// they name one side of the change. tz database names that never change (`EST`, `MST`, `HST`,
/// `UTC`) give the same offset either way.
pub fn parse_ingest_timezone(spec: &str) -> Option<IngestTimeZone> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.as_bytes()[0];
    if first != b'+' && first != b'-' {
        if let Some(tz) = tz_by_name_insensitive(trimmed) {
            return Some(IngestTimeZone::Named(tz));
        }
    }
    if let Some(o) = parse_fixed_offset_or_tz(trimmed) {
        return Some(IngestTimeZone::Fixed(o));
    }
    tz_by_name_insensitive(trimmed).map(IngestTimeZone::Named)
}

fn tz_by_name_insensitive(name: &str) -> Option<chrono_tz::Tz> {
    if let Ok(tz) = name.parse::<chrono_tz::Tz>() {
        return Some(tz);
    }
    chrono_tz::TZ_VARIANTS
        .iter()
        .copied()
        .find(|tz| tz.name().eq_ignore_ascii_case(name))
}

pub fn parse_fixed_offset_or_tz(spec: &str) -> Option<chrono::FixedOffset> {
    use chrono::FixedOffset;
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Numeric offsets: `+HH:MM`, `-HH:MM`, `+HHMM`, `-HHMM`, `+HH`, `-HH`
    let first = trimmed.as_bytes()[0];
    if first == b'+' || first == b'-' {
        let sign = if first == b'+' { 1 } else { -1 };
        let rest = &trimmed[1..];
        let (hh_str, mm_str) = if let Some((h, m)) = rest.split_once(':') {
            (h, m)
        } else if rest.len() == 4 && rest.is_ascii() {
            (&rest[..2], &rest[2..])
        } else if rest.len() == 2 && rest.is_ascii() {
            (rest, "00")
        } else {
            return None;
        };
        if hh_str.len() != 2
            || mm_str.len() != 2
            || !hh_str.bytes().all(|b| b.is_ascii_digit())
            || !mm_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let hours: i32 = hh_str.parse().ok()?;
        let mins: i32 = mm_str.parse().ok()?;
        if hours > 23 || mins > 59 {
            return None;
        }
        let total_secs = hours * 3600 + mins * 60;
        return if sign >= 0 {
            FixedOffset::east_opt(total_secs)
        } else {
            FixedOffset::west_opt(total_secs)
        };
    }

    // 2. Canonical UTC / common IANA & US/regional abbreviations (case-insensitive)
    let normalized = trimmed.to_ascii_lowercase();
    let offset_secs: i32 = match normalized.as_str() {
        "utc" | "z" | "gmt" | "etc/utc" | "etc/gmt" | "europe/london" | "wet" => 0,
        "america/new_york" | "us/eastern" | "est" | "cdt" => -5 * 3600,
        "edt" => -4 * 3600,
        "america/chicago" | "us/central" | "cst" | "mdt" => -6 * 3600,
        "america/denver" | "us/mountain" | "america/phoenix" | "mst" | "pdt" => -7 * 3600,
        "america/los_angeles" | "us/pacific" | "pst" | "akdt" => -8 * 3600,
        "america/anchorage" | "akst" => -9 * 3600,
        "pacific/honolulu" | "hst" => -10 * 3600,
        "europe/berlin" | "europe/paris" | "europe/amsterdam" | "cet" | "bst" | "west" => {
            1 * 3600
        }
        "europe/helsinki" | "eet" | "cest" => 2 * 3600,
        "eest" | "europe/moscow" | "msk" => 3 * 3600,
        "asia/dubai" | "gst" => 4 * 3600,
        "asia/kolkata" | "asia/calcutta" | "ist" => 5 * 3600 + 30 * 60,
        "asia/singapore" | "asia/shanghai" | "asia/hong_kong" | "sgt" | "hkt" => 8 * 3600,
        "asia/tokyo" | "jst" | "asia/seoul" | "kst" => 9 * 3600,
        "australia/sydney" | "aest" => 10 * 3600,
        "aedt" => 11 * 3600,
        "pacific/auckland" | "nzst" => 12 * 3600,
        "nzdt" => 13 * 3600,
        _ => return None,
    };
    FixedOffset::east_opt(offset_secs)
}

/// Parse a yearless RFC3164 timestamp (`"%b %e %H:%M:%S"` / `"%b %d %H:%M:%S"`) strictly in UTC
/// with Dec 31 <-> Jan 1 year-rollover anchoring relative to `reference_ms`.
pub fn parse_rfc3164_utc_ms(ts_str: &str, reference_ms: i64) -> Option<i64> {
    parse_rfc3164_with_offset_ms(
        ts_str,
        reference_ms,
        chrono::FixedOffset::east_opt(0).expect("UTC offset"),
    )
}

/// Parse a yearless RFC3164 timestamp (`"%b %e %H:%M:%S"` / `"%b %d %H:%M:%S"`) in `offset`
/// with Dec 31 <-> Jan 1 year-rollover anchoring relative to `reference_ms` (D10).
pub fn parse_rfc3164_with_offset_ms(
    ts_str: &str,
    reference_ms: i64,
    offset: chrono::FixedOffset,
) -> Option<i64> {
    parse_rfc3164_with_tz_ms(ts_str, reference_ms, IngestTimeZone::Fixed(offset))
}

/// Zone-aware [`parse_rfc3164_with_offset_ms`]: named zones follow daylight saving time (R2 D10).
pub fn parse_rfc3164_with_tz_ms(
    ts_str: &str,
    reference_ms: i64,
    tz: IngestTimeZone,
) -> Option<i64> {
    use chrono::NaiveDateTime;
    let ref_year = tz.local_year_at(reference_ms)?;
    let trimmed = ts_str.trim();

    let parse_with_year = |year: i32| -> Option<i64> {
        let full = format!("{year} {trimmed}");
        let ndt = NaiveDateTime::parse_from_str(&full, "%Y %b %e %H:%M:%S")
            .or_else(|_| NaiveDateTime::parse_from_str(&full, "%Y %b %d %H:%M:%S"))
            .ok()?;
        tz.local_to_utc_ms(&ndt)
    };

    // Try current year first; if Feb 29 fails on a non-leap year, try previous year.
    let candidate = match parse_with_year(ref_year) {
        Some(ms) => ms,
        None => return parse_with_year(ref_year - 1),
    };

    const ONE_DAY_MS: i64 = 86_400_000;
    // Carbon-06 P1-6: only roll back 1 year when candidate is >30d ahead of reference_ms (Dec 31
    // arriving on Jan 1 is ~+364d ahead); +2d future clock skew stays in `ref_year` so
    // `enforce_clock_skew` catches it cleanly instead of warping it 1 year into the past!
    const ROLLOVER_FUTURE_MS: i64 = 30 * ONE_DAY_MS;
    const ROLLOVER_PAST_MS: i64 = 360 * ONE_DAY_MS;
    if candidate > reference_ms.saturating_add(ROLLOVER_FUTURE_MS) {
        // Dec 31 log arriving on Jan 1 -> roll back 1 year so logs never jump +1 year!
        parse_with_year(ref_year - 1).or(Some(candidate))
    } else if candidate < reference_ms.saturating_sub(ROLLOVER_PAST_MS) {
        // Jan 1 log arriving on Dec 31 -> roll forward 1 year.
        parse_with_year(ref_year + 1).or(Some(candidate))
    } else {
        Some(candidate)
    }
}

/// Extract a leading yearless RFC3164 syslog timestamp (`<PRI>MMM DD HH:MM:SS` or `MMM DD HH:MM:SS`)
/// and repair UTC year-rollover relative to `ingest_time_ms` so VRL parsers calling
/// `parse_timestamp(ts, "%b %d %H:%M:%S")` never jump +1 year across Dec 31 -> Jan 1.
pub fn repair_rfc3164_year_rollover(raw: &str, event_time_ms: i64, ingest_time_ms: i64) -> i64 {
    repair_rfc3164_year_rollover_with_offset(raw, event_time_ms, ingest_time_ms, None)
}

/// Timezone-aware variant of [`repair_rfc3164_year_rollover`] applying `default_offset` (or UTC
/// when `None`) to yearless RFC3164 timestamps (D10).
pub fn repair_rfc3164_year_rollover_with_offset(
    raw: &str,
    event_time_ms: i64,
    ingest_time_ms: i64,
    default_offset: Option<chrono::FixedOffset>,
) -> i64 {
    repair_rfc3164_year_rollover_with_tz(
        raw,
        event_time_ms,
        ingest_time_ms,
        default_offset.map(IngestTimeZone::Fixed),
    )
}

/// Zone-aware [`repair_rfc3164_year_rollover_with_offset`] (R2 D10).
pub fn repair_rfc3164_year_rollover_with_tz(
    raw: &str,
    event_time_ms: i64,
    ingest_time_ms: i64,
    default_tz: Option<IngestTimeZone>,
) -> i64 {
    let trimmed = raw.trim_start();
    let after_pri = if let Some(rest) = trimmed.strip_prefix('<') {
        let Some(close) = rest.find('>') else {
            return event_time_ms;
        };
        if !(1..=3).contains(&close) || !rest[..close].bytes().all(|b| b.is_ascii_digit()) {
            return event_time_ms;
        }
        rest[close + 1..].trim_start()
    } else {
        trimmed
    };

    // Fast prefix check for RFC3164 month abbreviation (excludes RFC5424 `1 YYYY-...` & JSON).
    // Carbon-06 P0-1: inspect raw bytes (`get(..4)`) instead of `&after_pri[..3]` so multibyte
    // UTF-8 inputs (e.g. `{"é":"hello world"}`) never panic on a non-char-boundary slice.
    if after_pri.len() < 15 {
        return event_time_ms;
    }
    let Some(head) = after_pri.as_bytes().get(..4) else {
        return event_time_ms;
    };
    if !matches!(
        &head[..3],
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
    ) || !head[3].is_ascii_whitespace()
    {
        return event_time_ms;
    }

    // Grab the 3 RFC3164 timestamp tokens: `MMM`, `DD`, `HH:MM:SS`.
    let mut toks = after_pri.split_whitespace();
    let (Some(m), Some(d), Some(hms)) = (toks.next(), toks.next(), toks.next()) else {
        return event_time_ms;
    };
    if hms.len() != 8 || hms.as_bytes()[2] != b':' || hms.as_bytes()[5] != b':' {
        return event_time_ms;
    }
    let ts_str = format!("{m} {d} {hms}");
    let tz = default_tz.unwrap_or_else(IngestTimeZone::utc);
    parse_rfc3164_with_tz_ms(&ts_str, ingest_time_ms, tz).unwrap_or(event_time_ms)
}

/// [`vrl_value_to_json`] for a value that is no longer needed: keys and strings are moved.
fn vrl_into_json(value: VrlValue) -> JsonValue {
    match value {
        VrlValue::Bytes(b) => {
            // Takes over the buffer when nothing else shares it, and copies otherwise.
            let mut text = String::from_utf8(Vec::from(b))
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            // A short field cut out of a long message must not keep the message's buffer,
            // while avoiding unconditional jemalloc reallocs on non-exact-capacity strings.
            if text.capacity() > text.len().saturating_mul(2).saturating_add(64) {
                text.shrink_to_fit();
            }
            JsonValue::String(text)
        }
        VrlValue::Array(items) => JsonValue::Array(items.into_iter().map(vrl_into_json).collect()),
        VrlValue::Object(obj) => {
            let mut map = Map::with_capacity(obj.len());
            for (k, v) in obj {
                map.insert(k.into(), vrl_into_json(v));
            }
            JsonValue::Object(map)
        }
        scalar => vrl_value_to_json(&scalar),
    }
}

/// Convert `vrl::value::Value` (including VRL 0.38's `Value::String`) to `serde_json::Value`.
pub fn vrl_value_to_json(value: &VrlValue) -> JsonValue {
    match value {
        VrlValue::Null => JsonValue::Null,
        VrlValue::Boolean(b) => JsonValue::Bool(*b),
        VrlValue::Integer(i) => JsonValue::Number((*i).into()),
        VrlValue::Float(f) => serde_json::Number::from_f64(f.into_inner())
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        VrlValue::Bytes(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
        VrlValue::String(s) => JsonValue::String(s.to_string()),
        VrlValue::Regex(r) => JsonValue::String(r.to_string()),
        VrlValue::Timestamp(ts) => JsonValue::String(ts.to_rfc3339()),
        VrlValue::Array(arr) => JsonValue::Array(arr.iter().map(vrl_value_to_json).collect()),
        VrlValue::Object(obj) => {
            let mut map = Map::with_capacity(obj.len());
            for (k, v) in obj {
                map.insert(k.to_string(), vrl_value_to_json(v));
            }
            JsonValue::Object(map)
        }
    }
}

#[inline]
fn extract_class_uid(payload: &JsonValue) -> u32 {
    payload
        .get("class_uid")
        .and_then(|v| v.as_u64().or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok())))
        .unwrap_or(0) as u32
}

/// Ensure `obj["unmapped"]` exists as a JSON object and return a mutable reference to it.
fn ensure_unmapped_object(obj: &mut Map<String, JsonValue>) -> &mut Map<String, JsonValue> {
    let needs_obj = !matches!(obj.get("unmapped"), Some(JsonValue::Object(_)));
    if needs_obj {
        let prev = obj.remove("unmapped");
        let mut map = Map::new();
        if let Some(v) = prev {
            if !v.is_null() {
                map.insert("_raw_unmapped".to_string(), v);
            }
        }
        obj.insert("unmapped".to_string(), JsonValue::Object(map));
    }
    obj.get_mut("unmapped")
        .and_then(JsonValue::as_object_mut)
        .expect("unmapped object ensured")
}

/// Parse an RFC3339/offset timestamp string (honoring its explicit offset) or a naive timestamp
/// string interpreted in `default_offset` (defaulting to UTC when `None`) into Unix epoch ms (D10).
pub fn parse_timestamp_str_with_default_offset(
    s: &str,
    default_offset: Option<chrono::FixedOffset>,
) -> Option<i64> {
    parse_timestamp_str_with_default_tz(s, default_offset.map(IngestTimeZone::Fixed))
}

/// Zone-aware [`parse_timestamp_str_with_default_offset`] (R2 D10).
pub fn parse_timestamp_str_with_default_tz(
    s: &str,
    default_tz: Option<IngestTimeZone>,
) -> Option<i64> {
    use chrono::{DateTime, NaiveDateTime};
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 1. Explicit offset / RFC3339 ALWAYS wins over `default_offset`.
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y-%m-%d %H:%M:%S%#z",
        "%Y/%m/%d %H:%M:%S%.f%#z",
        "%Y/%m/%d %H:%M:%S%#z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.timestamp_millis());
        }
    }
    // 2. Naive timestamp (no explicit offset) -> interpret in `default_offset` (default UTC).
    let tz = default_tz.unwrap_or_else(IngestTimeZone::utc);
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            if let Some(ms) = tz.local_to_utc_ms(&ndt) {
                return Some(ms);
            }
        }
    }
    None
}

/// Extract `time` from an OCSF JSON object; scale Unix seconds to ms if needed,
/// and repair missing / `0` timestamps to `fallback_time_ms` (updating `payload["time"]`).
/// Non-zero out-of-range timestamps (e.g. ancient 1970 or future 2099) are preserved verbatim so
/// the downstream clock-skew guardrail can record `_original_time`, clamp to `ingest_time_ms`,
/// stamp `_clock_skew = true`, and increment telemetry.
fn extract_and_repair_time(payload: &mut JsonValue, fallback_time_ms: i64) -> i64 {
    extract_and_repair_time_with_offset(payload, fallback_time_ms, None)
}

fn extract_and_repair_time_with_offset(
    payload: &mut JsonValue,
    fallback_time_ms: i64,
    default_offset: Option<IngestTimeZone>,
) -> i64 {
    // Epoch-magnitude heuristic windows covering 1990-01-01 .. 2100-01-01:
    //   seconds:      10^9   -> * 1_000
    //   milliseconds: 10^12  -> as-is
    //   microseconds: 10^15  -> / 1_000
    //   nanoseconds:  10^18  -> / 1_000_000
    // Values outside these windows (e.g. 1970 or 2099 clock-skew traps) pass through untouched for
    // `enforce_clock_skew`.
    const MIN_VALID_SECS: i64 = 631_152_000;
    const MAX_VALID_SECS: i64 = 4_102_444_800;
    const MIN_VALID_US: i64 = MIN_VALID_SECS * 1_000_000;
    const MAX_VALID_US: i64 = MAX_VALID_SECS * 1_000_000;
    const MIN_VALID_NS: i64 = MIN_VALID_SECS * 1_000_000_000;
    const MAX_VALID_NS: i64 = MAX_VALID_SECS * 1_000_000_000;

    // A string or fractional `time` is always rewritten as integer epoch ms.
    let had_non_integer_time = payload
        .get("time")
        .is_some_and(|t| t.is_string() || t.is_f64());
    let raw_t = payload.get("time").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| {
                v.as_f64().filter(|f| f.is_finite()).map(|f| {
                    if (MIN_VALID_SECS as f64..=MAX_VALID_SECS as f64).contains(&f) {
                        // Scale before rounding so fractional seconds keep their milliseconds.
                        (f * 1_000.0).round() as i64
                    } else if (MIN_VALID_US as f64..=MAX_VALID_US as f64).contains(&f) {
                        (f / 1_000.0).round() as i64
                    } else if (MIN_VALID_NS as f64..=MAX_VALID_NS as f64).contains(&f) {
                        (f / 1_000_000.0).round() as i64
                    } else {
                        f as i64
                    }
                })
            })
            .or_else(|| {
                v.as_str()
                    .and_then(|s| parse_timestamp_str_with_default_tz(s, default_offset))
            })
    });

    let repaired = match raw_t {
        None | Some(0) => fallback_time_ms,
        Some(t) if (MIN_VALID_SECS..=MAX_VALID_SECS).contains(&t) => t.saturating_mul(1_000),
        Some(t) if (MIN_VALID_US..=MAX_VALID_US).contains(&t) => t / 1_000,
        Some(t) if (MIN_VALID_NS..=MAX_VALID_NS).contains(&t) => t / 1_000_000,
        Some(t) => t,
    };

    if had_non_integer_time || raw_t != Some(repaired) {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("time".to_string(), JsonValue::Number(repaired.into()));
        }
    }
    repaired
}

fn extract_ocsf_version(payload: &JsonValue, fallback: OcsfVersion) -> OcsfVersion {
    payload
        .get("metadata")
        .and_then(|m| m.get("version"))
        .and_then(JsonValue::as_str)
        .map(OcsfVersion::parse)
        .unwrap_or(fallback)
}

fn is_generic_source_hint(hint: &str) -> bool {
    matches!(
        hint.trim().to_ascii_lowercase().as_str(),
        "" | "unknown"
            | "default"
            | "json"
            | "_json"
            | "raw"
            | "text"
            | "generic"
            | "syslog"
            | "hec"
            | "http"
            | "otlp"
            | "vector"
            | "auto"
            | "unassigned"
    )
}

/// Compute the lowercase 8-hex-char prefix of the SHA-256 digest of `bytes`.
#[inline]
fn sha256_hex_8(bytes: &[u8]) -> String {
    let digest = crate::storage::sha256(bytes);
    crate::storage::hex_encode(&digest[..4])
}

/// Deterministic `parser_revision` stamp for a built-in directory parser (`builtin:<sha256_8>`).
#[inline]
fn format_builtin_parser_revision(vrl_bytes: &[u8]) -> String {
    format!("builtin:{}", sha256_hex_8(vrl_bytes))
}

/// Strip a trailing ASCII `_ocsf` suffix (case-insensitively) when the stem is non-empty.
#[inline]
fn strip_ocsf_suffix_ci(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() > 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b"_ocsf") {
        // Safe UTF-8 boundary because ASCII `_ocsf` is 5 single-byte characters.
        Some(&trimmed[..trimmed.len() - 5])
    } else {
        None
    }
}

#[inline]
fn is_generic_vrl_log_source(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "" | "unknown" | "raw")
}

/// Compute the single canonical log source slug stamped into BOTH `OcsfRecord.source_type`
/// and `payload["metadata"]["log_source"]` so a single log source never carries two conflicting
/// identifiers (e.g. `windows_sysmon_ocsf` vs `windows_sysmon`).
///
/// Precedence:
/// 1. If `explicit_hint` is a non-generic custom hint (preserving custom collector/HEC slugs
///    like `testgcp`), keep it — stripping trailing `_ocsf` ONLY if it matches `parser_name`
///    and `match_values` contains the stripped slug.
/// 2. Otherwise prefer non-empty VRL `metadata.log_source` (when not generic `"unknown"`/`"raw"`,
///    and normalizing away a trailing `_ocsf` if it literally echoed `parser_name`).
/// 3. Else prefer the first non-empty `match_values` entry (stripping `_ocsf` if it equals
///    `parser_name`).
/// 4. Else `parser_name.strip_suffix("_ocsf").unwrap_or(parser_name)`.
pub fn canonical_log_source_slug(
    parser_name: &str,
    match_values: &[String],
    vrl_log_source: Option<&str>,
    explicit_hint: Option<&str>,
) -> String {
    let parser_trimmed = parser_name.trim();

    // 1. Non-generic custom explicit hint (preserving custom route keys & multi-alias
    //    match_values like `okta_system_log` / `zeek_dns`, while normalizing legacy
    //    `*_ocsf` parser names like `windows_sysmon_ocsf` -> `windows_sysmon`).
    if let Some(hint) = explicit_hint.map(str::trim).filter(|h| !h.is_empty()) {
        if !is_generic_source_hint(hint) {
            if hint.eq_ignore_ascii_case(parser_trimmed) {
                if let Some(stripped) = strip_ocsf_suffix_ci(hint) {
                    if let Some(matched) = match_values
                        .iter()
                        .map(|m| m.trim())
                        .find(|m| m.eq_ignore_ascii_case(stripped))
                    {
                        return matched.to_string();
                    }
                    return stripped.to_string();
                }
            }
            return hint.to_string();
        }
    }

    // 2. Non-empty, non-generic VRL `metadata.log_source`.
    if let Some(vrl_src) = vrl_log_source
        .map(str::trim)
        .filter(|s| !is_generic_vrl_log_source(s))
    {
        if vrl_src.eq_ignore_ascii_case(parser_trimmed) {
            if let Some(stripped) = strip_ocsf_suffix_ci(vrl_src) {
                if let Some(matched) = match_values
                    .iter()
                    .map(|m| m.trim())
                    .find(|m| m.eq_ignore_ascii_case(stripped))
                {
                    return matched.to_string();
                }
                return stripped.to_string();
            }
        }
        return vrl_src.to_string();
    }

    // 3. First non-empty `match_values` entry.
    if let Some(first_mv) = match_values
        .iter()
        .map(|m| m.trim())
        .find(|m| !m.is_empty())
    {
        if first_mv.eq_ignore_ascii_case(parser_trimmed) {
            if let Some(stripped) = strip_ocsf_suffix_ci(first_mv) {
                return stripped.to_string();
            }
        }
        return first_mv.to_string();
    }

    // 4. Fallback: parser_name stripped of trailing `_ocsf`.
    strip_ocsf_suffix_ci(parser_trimmed)
        .unwrap_or(parser_trimmed)
        .to_string()
}

/// Resolve `(canonical_source_type, source_type_id)` for a record handled by `compiled`.
///
/// Preserves explicit non-generic caller route keys (e.g. `"sysmon"`, `"okta_system_log"`,
/// `"zeek_dns"`) so connect-status, Search (`metadata.log_source`), and source-scoped RBAC
/// never lose events behind a built-in parser's primary slug, while still normalizing
/// literal legacy `*_ocsf` parser names (e.g. `"windows_sysmon_ocsf"` -> `"windows_sysmon"`).
fn resolve_canonical_source_identity(
    snap: &RegistrySnapshot,
    compiled: &CompiledParser,
    clean_hint: Option<&str>,
    vrl_log_source: Option<&str>,
) -> (String, u16) {
    let explicit_hint = clean_hint.filter(|h| !is_generic_source_hint(h));
    let canonical_slug = canonical_log_source_slug(
        &compiled.info.name,
        &compiled.info.match_values,
        vrl_log_source,
        explicit_hint,
    );
    let source_type_id = match explicit_hint {
        Some(_) if !canonical_slug.eq_ignore_ascii_case(compiled.info.primary_source_type()) => {
            snap.resolve_pinned_id_readonly(&canonical_slug.to_ascii_lowercase())
        }
        _ => compiled.info.source_type_id,
    };
    (canonical_slug, source_type_id)
}

fn set_metadata_log_source(payload: &mut JsonValue, log_source: &str) {
    if let Some(obj) = payload.as_object_mut() {
        if !matches!(obj.get("metadata"), Some(JsonValue::Object(_))) {
            obj.insert("metadata".to_string(), JsonValue::Object(Map::new()));
        }
        if let Some(md) = obj.get_mut("metadata").and_then(JsonValue::as_object_mut) {
            md.insert(
                "log_source".to_string(),
                JsonValue::String(log_source.to_string()),
            );
        }
    }
}

/// Unify `payload["metadata"]["uid"]` with the canonical hyphenated RFC 9562 `UUIDv8`
/// string whenever:
/// 1. `metadata.uid` is missing, `null`, or empty (`""`),
/// 2. `replace_synthetic_v4` is true and VRL minted a synthetic random `uuid_v4()`
///    not present in `raw` (checked case-insensitively in BOTH hyphenated 36-char and
///    compact 32-hex forms!), OR
/// 3. `replace_synthetic_v4` is true and `metadata.uid` merely duplicates a deterministic
///    `metadata.original_event_uid` (e.g. `windows_sysmon` / `windows_event`), leaving
///    `metadata.original_event_uid` 100% untouched for replay deduplication.
///
/// Never overwrites or removes deterministic `original_event_uid` replay keys or
/// authentic vendor UUIDs originating in `raw`.
fn unify_metadata_uid(
    payload: &mut JsonValue,
    id: &[u8; 16],
    raw: &str,
    replace_synthetic_v4: bool,
) {
    let Some(md) = payload
        .as_object_mut()
        .and_then(|obj| obj.get_mut("metadata"))
        .and_then(JsonValue::as_object_mut)
    else {
        return;
    };

    let orig_uid_matches = match (md.get("uid"), md.get("original_event_uid")) {
        (Some(JsonValue::String(u)), Some(JsonValue::String(o))) => !u.is_empty() && u == o,
        _ => false,
    };

    let is_synthetic_v4 = match md.get("uid") {
        Some(JsonValue::String(s)) if replace_synthetic_v4 && is_uuid_v4_str(s) => {
            !uuid_appears_in_raw(raw, s)
        }
        _ => false,
    };

    let should_replace = match md.get("uid") {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::String(s)) if s.is_empty() => true,
        // Never overwrite an authentic vendor UUID that came from `raw`, even if a parser
        // also mirrored it into `original_event_uid`.
        Some(JsonValue::String(s)) if replace_synthetic_v4 && is_uuid_v4_str(s) => is_synthetic_v4,
        _ => is_synthetic_v4 || (replace_synthetic_v4 && orig_uid_matches),
    };

    if should_replace {
        let uuidv8_str = uuid::Uuid::from_bytes(*id).to_string();
        // Only strip `original_event_uid` if it literally held the exact same synthetic
        // VRL-minted `uuid_v4()` (NOT present in `raw`). Deterministic composite replay
        // keys (`windows_sysmon|host|...`) are NEVER removed or overwritten.
        if is_synthetic_v4 && orig_uid_matches {
            md.remove("original_event_uid");
        }
        md.insert("uid".to_string(), JsonValue::String(uuidv8_str));
    }
}

/// Fast allocation-free check for canonical 36-char hyphenated RFC 4122 UUIDv4 strings.
#[inline]
fn is_uuid_v4_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    if b[8] != b'-'
        || b[13] != b'-'
        || b[14] != b'4'
        || b[18] != b'-'
        || !matches!(b[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
        || b[23] != b'-'
    {
        return false;
    }
    b.iter()
        .enumerate()
        .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

/// Case-insensitive check for whether a 36-char hyphenated UUID appears in `raw` in EITHER
/// standard hyphenated (`xxxxxxxx-xxxx-...`) OR compact 32-hex (`xxxxxxxxxxxxxxxx...`) form.
/// Zero heap allocations.
fn uuid_appears_in_raw(raw: &str, uuid_36: &str) -> bool {
    let hay = raw.as_bytes();
    if hay.len() < 32 || uuid_36.len() != 36 {
        return false;
    }
    let mut hyphen_lc = [0u8; 36];
    let mut compact_lc = [0u8; 32];
    let mut ci = 0usize;
    for (i, &b) in uuid_36.as_bytes().iter().enumerate() {
        let lc = b.to_ascii_lowercase();
        hyphen_lc[i] = lc;
        if b != b'-' {
            compact_lc[ci] = lc;
            ci += 1;
        }
    }
    let first = compact_lc[0];
    let mut i = 0usize;
    while i + 32 <= hay.len() {
        if hay[i].to_ascii_lowercase() == first {
            if i + 36 <= hay.len() && eq_ignore_ascii_case_bytes(&hay[i..i + 36], &hyphen_lc) {
                return true;
            }
            if eq_ignore_ascii_case_bytes(&hay[i..i + 32], &compact_lc) {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline]
fn eq_ignore_ascii_case_bytes(hay: &[u8], needle_lc: &[u8]) -> bool {
    hay.len() == needle_lc.len()
        && hay
            .iter()
            .zip(needle_lc.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
}

/// Deterministic, restart-stable numeric `source_type_id` pinned to a canonical parser/source
/// name (`1..=65534`; `0` reserved exclusively for unattributed unknown events).
#[inline]
pub fn deterministic_source_type_id(source_type: &str) -> u16 {
    let lc = source_type.trim().to_ascii_lowercase();
    if lc.is_empty() || lc == "unknown" {
        return 0;
    }
    let h = xxh3_64(lc.as_bytes());
    1 + ((h as u16) % 65534)
}

#[cfg(test)]
mod tests {
    use super::*;


    /// NAN-6178: moving VRL output gives exactly what copying it did, and a short field cut out of
    /// a long message does not keep the message's buffer alive.
    #[test]
    fn vrl_into_json_equals_the_copying_conversion_and_wastes_no_buffer() {
        let message = axum::body::Bytes::from("x".repeat(100_000) + "tail");
        let field = message.slice(100_000..);
        drop(message);
        let object = |entries: Vec<(&str, VrlValue)>| {
            VrlValue::Object(entries.into_iter().map(|(k, v)| (KeyString::from(k), v)).collect())
        };
        let value = object(vec![
            ("field", VrlValue::Bytes(field)),
            ("invalid", VrlValue::Bytes(axum::body::Bytes::from_static(b"a\xffb"))),
            ("unicode", VrlValue::from("h\u{e9}llo \u{1f600}")),
            ("empty", VrlValue::from("")),
            ("int", VrlValue::Integer(i64::MIN)),
            ("float", VrlValue::from_f64_or_zero(1.5)),
            ("null", VrlValue::Null),
            ("bool", VrlValue::Boolean(true)),
            ("time", VrlValue::Timestamp(chrono::DateTime::from_timestamp_millis(1_766_570_400_123).unwrap())),
            ("list", VrlValue::Array(vec![VrlValue::Integer(1), object(vec![("k", VrlValue::from("v"))])])),
            ("object", object(vec![])),
        ]);
        let copied = vrl_value_to_json(&value);
        let moved = vrl_into_json(value);
        assert_eq!(moved, copied);
        let JsonValue::String(field) = &moved["field"] else { panic!("not a string") };
        assert_eq!((field.as_str(), field.capacity()), ("tail", 4));
    }

    /// NAN-6178: the per-thread copies of the drift windows add up to what one copy records, also
    /// for late and out-of-order events.
    #[test]
    fn striped_drift_windows_equal_a_single_copy() {
        let striped = StripedDriftWindows::default();
        let mut single = SlidingDriftWindows::default();
        let t0 = 1_766_570_400_000i64;
        let event = |i: i64| {
            let ts = t0 + (i * 7_919) % (30 * BUCKET_1H_MS) - (i % 5) * BUCKET_1M_MS;
            (ts, 1, (i % 7 == 0) as u64, (i % 11 == 0) as u64)
        };
        // Threads take turns, so both see the same order.
        for i in 0..400 {
            let (ts, n, fallbacks, spikes) = event(i * 31);
            single.record(ts, n, fallbacks, spikes);
            std::thread::scope(|s| {
                s.spawn(|| striped.record(ts, n, fallbacks, spikes));
            });
        }
        let merged = striped.merged();
        assert!(single.totals_24h(t0).0 > 0);
        for now in [t0, t0 + 10 * BUCKET_1H_MS, t0 + 29 * BUCKET_1H_MS, t0 + 90 * BUCKET_1H_MS] {
            assert_eq!(merged.totals_1h(now), single.totals_1h(now));
            assert_eq!(merged.totals_24h(now), single.totals_24h(now));
        }
        striped.reset();
        assert_eq!(striped.merged().totals_24h(t0), (0, 0, 0));
    }

    /// R2 D7 (Wave 6C): the per-parser slow-VRL breaker opens after
    /// VRL_BREAKER_SLOW_EVENTS slow runs in one window, stays open for the cool-down, and fast
    /// runs never count.
    #[test]
    fn d7_vrl_time_guard_opens_after_repeated_slow_runs_and_cools_down() {
        let g = VrlTimeGuard::default();
        let thr = std::time::Duration::from_millis(250);
        let t0 = 1_800_000_000_000i64;
        for i in 0..1000 {
            assert!(!g.record("a", std::time::Duration::from_millis(5), thr, t0 + i, 1_000));
        }
        assert!(!g.skips("a", t0, 1_000));
        let mut opened_at = None;
        for i in 0..VRL_BREAKER_SLOW_EVENTS as i64 {
            if g.record("a", std::time::Duration::from_millis(400), thr, t0 + i, 1_000) {
                opened_at = Some(i);
            }
        }
        assert_eq!(opened_at, Some(VRL_BREAKER_SLOW_EVENTS as i64 - 1));
        assert!(g.skips("a", t0 + 100, 1_000));
        assert!(!g.skips("a", t0 + 100 + VRL_BREAKER_COOLDOWN_MS, 1_000));
        // Slow runs spread over more than a window never open it.
        let g2 = VrlTimeGuard::default();
        for k in 0..(VRL_BREAKER_SLOW_EVENTS as i64 * 3) {
            assert!(!g2.record("a", std::time::Duration::from_millis(400), thr, t0 + k * (VRL_BREAKER_WINDOW_MS / 4), 1_000));
        }
    }

    /// f298: one sender's huge slow events must not stop the shared parser for normal events.
    #[test]
    fn f298_breaker_opened_by_huge_events_still_parses_normal_ones() {
        let slow = std::time::Duration::from_millis(400);
        let thr = std::time::Duration::from_millis(250);
        let t0 = 1_000i64;
        let g = VrlTimeGuard::default();
        for i in 0..VRL_BREAKER_SLOW_EVENTS as i64 {
            // One normal event that was slow only because the host was busy.
            g.record("a", slow, thr, t0 + i, if i == 3 { 900 } else { 800_000 });
        }
        assert!(g.skips("a", t0 + 100, 800_000));
        assert!(g.skips("a", t0 + 100, 400_000), "splitting the events does not evade the breaker");
        assert!(!g.skips("a", t0 + 100, 1_000));
        assert!(!g.skips("a", t0 + 100 + VRL_BREAKER_COOLDOWN_MS, 800_000));

        // The parser turns out to be slow on small events too: they are skipped as well.
        for i in 0..VRL_BREAKER_SLOW_EVENTS as i64 {
            g.record("a", slow, thr, t0 + 200 + i, 1_000);
        }
        assert!(g.skips("a", t0 + 300, 1_000));
        // And a huge event cannot raise the limit again.
        for i in 0..VRL_BREAKER_SLOW_EVENTS as i64 {
            g.record("a", slow, thr, t0 + 400 + i, 800_000);
        }
        assert!(g.skips("a", t0 + 500, 1_000));
    }

    /// f298: slow events of one tenant used to stop a shared parser for every tenant.
    #[test]
    fn f298_breaker_stops_only_the_tenant_that_sent_slow_events_and_loses_nothing() {
        let vrl = r#". = {"class_uid": 3002, "time": 1780000000000, "metadata": {"version": "1.10.0", "log_source": "shared"}}"#;
        let reg = ParserRegistry::new();
        reg.try_hot_swap_compiled_parser_with_metadata(
            "shared_ocsf",
            compile_vrl(vrl).expect("compile"),
            vrl.len(),
            "1.10.0",
            &["shared".to_string()],
            None,
            HotSwapParserMetadata::default(),
        )
        .expect("install shared parser");
        let raw = r#"{"user":"alice","ip":"203.0.113.9"}"#;
        let parse = |tenant: &str| {
            reg.try_parse_raw_for_tenant_untrusted(tenant, Some("shared"), raw, None, 1_780_000_000_000, 0)
                .expect("the event is kept")
        };
        let parsed = parse("noisy");
        assert_ne!(parsed.class_uid, 0);
        let snap = reg.snapshot.load();
        let parser = snap.resolve_hint_for_tenant("noisy", "shared", raw).expect("shared parser");
        let ms = std::time::Duration::from_millis;
        for _ in 0..VRL_BREAKER_SLOW_EVENTS {
            parser.vrl_guard.record("noisy", ms(400), ms(250), monotonic_ms(), raw.len());
        }
        assert_eq!(parse("quiet").class_uid, parsed.class_uid);
        let kept = parse("noisy");
        assert_eq!(kept.class_uid, 0, "the noisy tenant's breaker is open");
        assert_eq!(kept.source_type, parsed.source_type);
        assert!(kept.payload.to_string().contains("203.0.113.9"), "the raw event is kept: {}", kept.payload);
    }

    /// f298: a reset between the byte and the event counter let one event set a tiny limit.
    #[test]
    fn f298_concurrent_slow_events_never_lower_the_size_limit() {
        let g = VrlTimeGuard::default();
        let ms = std::time::Duration::from_millis;
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..20_000 {
                        g.record("a", ms(400), ms(250), 1_000, 4_000);
                    }
                });
            }
        });
        assert!(g.skips("a", 1_001, 1_000));
        assert!(!g.skips("a", 1_001, 999), "the limit is a quarter of the only size sent");
    }

    /// While one tenant's breaker is open, the other tenants' events only read the table.
    #[test]
    fn f298_events_do_not_wait_for_each_other_while_a_breaker_is_open() {
        let g = Arc::new(VrlTimeGuard::default());
        let ms = std::time::Duration::from_millis;
        for _ in 0..VRL_BREAKER_SLOW_EVENTS {
            g.record("slow", ms(400), ms(250), 1_000, 4_000);
        }
        let reader = g.tenants.read().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let g2 = g.clone();
        std::thread::spawn(move || tx.send((g2.skips("ok", 1_001, 4_000), g2.skips("slow", 1_001, 4_000))));
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok((false, true)));
        drop(reader);
    }

    #[test]
    fn f298_breaker_tenants_are_bounded_and_open_ones_stay() {
        let g = VrlTimeGuard::default();
        let ms = std::time::Duration::from_millis;
        for _ in 0..VRL_BREAKER_SLOW_EVENTS {
            g.record("open", ms(400), ms(250), 1_000, 4_000);
        }
        for i in 0..3 * MAX_VRL_BREAKER_TENANTS {
            g.record(&format!("t{i}"), ms(400), ms(250), 1_001, 4_000);
        }
        assert_eq!(g.tenants.read().unwrap().len(), MAX_VRL_BREAKER_TENANTS);
        assert!(g.skips("open", 1_002, 4_000));
    }

    #[test]
    fn test_resolve_boot_compile_workers_default_override_clamping_and_small_counts() {
        // Default cap is 4 on a 16-CPU host with many parsers.
        assert_eq!(resolve_boot_compile_workers(None, 16, 64), DEFAULT_MAX_BOOT_COMPILE_WORKERS);
        assert_eq!(resolve_boot_compile_workers(None, 16, 64), 4);

        // Blank / whitespace / invalid env values fall back cleanly to default cap of 4.
        assert_eq!(resolve_boot_compile_workers(Some(""), 16, 64), 4);
        assert_eq!(resolve_boot_compile_workers(Some("   "), 16, 64), 4);
        assert_eq!(resolve_boot_compile_workers(Some("invalid"), 16, 64), 4);
        assert_eq!(resolve_boot_compile_workers(Some("-2"), 16, 64), 4);

        // Valid env override honored up to available CPUs and max clamp of 16.
        assert_eq!(resolve_boot_compile_workers(Some("8"), 16, 64), 8);
        assert_eq!(resolve_boot_compile_workers(Some(" 12 "), 16, 64), 12);
        assert_eq!(resolve_boot_compile_workers(Some("1"), 16, 64), 1);

        // Clamping: 0 clamps up to 1; values > 16 clamp down to 16.
        assert_eq!(resolve_boot_compile_workers(Some("0"), 16, 64), 1);
        assert_eq!(resolve_boot_compile_workers(Some("32"), 32, 64), 16);
        assert_eq!(resolve_boot_compile_workers(Some("999"), 64, 128), 16);

        // Never exceeds available_cpus or total_parsers, and never drops below 1.
        assert_eq!(resolve_boot_compile_workers(Some("8"), 2, 64), 2);
        assert_eq!(resolve_boot_compile_workers(None, 2, 64), 2);
        assert_eq!(resolve_boot_compile_workers(None, 16, 2), 2);
        assert_eq!(resolve_boot_compile_workers(Some("8"), 16, 3), 3);
        assert_eq!(resolve_boot_compile_workers(None, 0, 0), 1);
        assert_eq!(resolve_boot_compile_workers(Some("8"), 16, 0), 1);
    }

    #[test]
    fn d10_parse_fixed_offset_or_tz_and_naive_timestamp_normalization() {
        assert_eq!(parse_fixed_offset_or_tz("UTC").unwrap().local_minus_utc(), 0);
        assert_eq!(parse_fixed_offset_or_tz("Z").unwrap().local_minus_utc(), 0);
        assert_eq!(
            parse_fixed_offset_or_tz("+02:00").unwrap().local_minus_utc(),
            2 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("-05:00").unwrap().local_minus_utc(),
            -5 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("America/New_York")
                .unwrap()
                .local_minus_utc(),
            -5 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("EDT").unwrap().local_minus_utc(),
            -4 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("America/Chicago")
                .unwrap()
                .local_minus_utc(),
            -6 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("America/Denver")
                .unwrap()
                .local_minus_utc(),
            -7 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("America/Los_Angeles")
                .unwrap()
                .local_minus_utc(),
            -8 * 3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("Europe/London")
                .unwrap()
                .local_minus_utc(),
            0
        );
        assert_eq!(
            parse_fixed_offset_or_tz("Europe/Berlin")
                .unwrap()
                .local_minus_utc(),
            3600
        );
        assert_eq!(
            parse_fixed_offset_or_tz("Asia/Tokyo")
                .unwrap()
                .local_minus_utc(),
            9 * 3600
        );
        assert!(parse_fixed_offset_or_tz("Not/A_Zone").is_none());
        assert!(parse_fixed_offset_or_tz("+25:00").is_none());

        // Parser YAML with `default_timezone: "Asia/Tokyo"` loaded via `load_from_dir` normalizes
        // naive timestamps to UTC while preserving explicit offsets unchanged.
        let tmp = tempfile::tempdir().unwrap();
        let pdir = tmp.path().join("tz_naive_src");
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::write(
            pdir.join("parser.yaml"),
            r#"
name: tz_naive_src
ocsf_version: "1.10.0"
default_timezone: "Asia/Tokyo"
match_values:
  - tz_naive_src
parser_vrl: |
  parsed = parse_json!(.message)
  .class_uid = 6002
  .category_uid = 6
  .activity_id = 99
  .type_uid = 600299
  .time = parsed.ts
  .message = parsed.msg
"#,
        )
        .unwrap();
        let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 1);
        let info = reg.get_parser_info("tz_naive_src").unwrap();
        assert_eq!(info.default_timezone.as_deref(), Some("Asia/Tokyo"));

        let ingest_ms = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .timestamp_millis();

        // 2026-06-15 19:00:00 in Asia/Tokyo (+09:00) == 2026-06-15T10:00:00Z!
        let rec_naive = reg.parse_raw(
            Some("tz_naive_src"),
            r#"{"ts":"2026-06-15 19:00:00","msg":"local"}"#,
            ingest_ms,
            0,
        );
        let expected_utc_ms = chrono::DateTime::parse_from_rfc3339("2026-06-15T10:00:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(rec_naive.event_time_ms, expected_utc_ms);

        // Explicit offset `-05:00` is NOT overridden by parser default_timezone (`+09:00`)!
        let rec_explicit = reg.parse_raw(
            Some("tz_naive_src"),
            r#"{"ts":"2026-06-15T05:00:00-05:00","msg":"explicit"}"#,
            ingest_ms,
            0,
        );
        assert_eq!(rec_explicit.event_time_ms, expected_utc_ms);
    }

    #[test]
    fn canonical_log_source_slug_prevents_ocsf_suffix_divergence_and_preserves_custom_hints() {
        let mv = vec!["windows_sysmon".to_string()];

        // 1. Standard built-in parser with VRL metadata.log_source
        assert_eq!(
            canonical_log_source_slug("windows_sysmon_ocsf", &mv, Some("windows_sysmon"), None),
            "windows_sysmon"
        );
        // 2. Explicit hint equals legacy `*_ocsf` parser name & match_values has stripped slug
        assert_eq!(
            canonical_log_source_slug(
                "windows_sysmon_ocsf",
                &mv,
                Some("windows_sysmon"),
                Some("windows_sysmon_ocsf"),
            ),
            "windows_sysmon"
        );
        // 3. Custom non-generic hint (`e81101b1d5`) preserved verbatim even if ending in `_ocsf`
        //    when it does NOT match parser_name
        assert_eq!(
            canonical_log_source_slug("gcp_audit_ocsf", &["gcp_audit".into()], Some("gcp_audit"), Some("testgcp")),
            "testgcp"
        );
        assert_eq!(
            canonical_log_source_slug("gcp_audit_ocsf", &["gcp_audit".into()], Some("gcp_audit"), Some("custom_ocsf")),
            "custom_ocsf"
        );
        // 4. Generic VRL log_source ("unknown"/"raw") falls back to match_values[0]
        assert_eq!(
            canonical_log_source_slug("apache_ocsf", &["apache_access".into()], Some("unknown"), None),
            "apache_access"
        );
        assert_eq!(
            canonical_log_source_slug("apache_ocsf", &["apache_access".into()], Some("raw"), Some("json")),
            "apache_access"
        );
        // 5. Empty match_values falls back to parser_name stripped of `_ocsf`
        assert_eq!(
            canonical_log_source_slug("acme_fw_ocsf", &[], None, None),
            "acme_fw"
        );
        // 6. VRL echoing parser_name ending in `_ocsf` is normalized to stripped canonical slug
        assert_eq!(
            canonical_log_source_slug("acme_fw_ocsf", &["acme_fw".into()], Some("acme_fw_ocsf"), None),
            "acme_fw"
        );
    }

    #[test]
    fn parsed_records_unify_source_type_with_metadata_log_source_and_stamp_parser_revision() {
        let tmp = tempfile::tempdir().unwrap();
        let pdir = tmp.path().join("windows_sysmon");
        std::fs::create_dir_all(&pdir).unwrap();
        let builtin_vrl = r#"
parsed = parse_json!(.message)
. = {
    "class_uid": 1007,
    "category_uid": 1,
    "activity_id": 1,
    "type_uid": 100701,
    "time": 1787083500000,
    "message": parsed.msg,
    "metadata": {
        "version": "1.10.0",
        "log_source": "windows_sysmon"
    }
}
"#;
        std::fs::write(
            pdir.join("parser.yaml"),
            format!(
                "name: windows_sysmon_ocsf\nocsf_version: \"1.10.0\"\nmatch_values:\n  - windows_sysmon\nparser_vrl: |\n{}\n",
                builtin_vrl
                    .lines()
                    .map(|l| format!("  {l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        )
        .unwrap();

        let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 1);

        // Built-in parser still routable by legacy `windows_sysmon_ocsf` AND canonical `windows_sysmon`
        let info = reg.get_parser_info("windows_sysmon_ocsf").unwrap();
        assert_eq!(info.primary_source_type(), "windows_sysmon");
        assert!(
            info.parser_revision.starts_with("builtin:"),
            "expected builtin:<sha8>, got {}",
            info.parser_revision
        );
        assert_eq!(info.parser_revision.len(), "builtin:".len() + 8);
        assert_eq!(
            reg.parser_revision_for_source_type_id(info.source_type_id),
            Some(info.parser_revision.clone())
        );

        let ingest_ms = 1_787_083_500_000i64;
        for hint in [Some("windows_sysmon"), Some("windows_sysmon_ocsf")] {
            let rec = reg.parse_raw(hint, r#"{"msg":"proc_start"}"#, ingest_ms, 0);
            assert_eq!(rec.class_uid, 1007);
            assert_eq!(rec.source_type, "windows_sysmon");
            assert_eq!(
                rec.payload["metadata"]["log_source"].as_str(),
                Some("windows_sysmon")
            );
            assert_eq!(rec.source_type_id, info.source_type_id);

            let rev_map = reg.parser_revisions_for_records("default", std::slice::from_ref(&rec));
            assert_eq!(rev_map.get(&rec.source_type_id), Some(&info.parser_revision));
        }

        // Hot-swapping a forged parser bumps deterministic `v1:<sha8>` -> `v2:<sha8>`
        let v1_vrl = r#"
p = parse_json!(.message)
. = {
    "class_uid": 4002,
    "category_uid": 4,
    "activity_id": 1,
    "type_uid": 400201,
    "time": 1787083500000,
    "message": p.url,
    "metadata": { "version": "1.10.0" }
}
"#;
        reg.hot_swap_parser_with_options(
            "acme_edge_ocsf",
            v1_vrl,
            "1.10.0",
            &["acme_edge".to_string()],
            None,
        )
        .unwrap();
        let forged_v1 = reg.get_parser_info("acme_edge_ocsf").unwrap();
        assert!(forged_v1.parser_revision.starts_with("v1:"));
        assert_eq!(forged_v1.parser_revision.len(), "v1:".len() + 8);

        let rec_forged = reg.parse_raw(Some("acme_edge_ocsf"), r#"{"url":"/health"}"#, ingest_ms, 0);
        assert_eq!(rec_forged.source_type, "acme_edge");
        assert_eq!(
            rec_forged.payload["metadata"]["log_source"].as_str(),
            Some("acme_edge")
        );
        assert_eq!(rec_forged.source_type_id, forged_v1.source_type_id);

        let v2_vrl = v1_vrl.replace("400201", "400202");
        reg.hot_swap_parser("acme_edge_ocsf", &v2_vrl, "1.10.0")
            .unwrap();
        let forged_v2 = reg.get_parser_info("acme_edge_ocsf").unwrap();
        assert!(forged_v2.parser_revision.starts_with("v2:"));
        assert_ne!(forged_v1.parser_revision, forged_v2.parser_revision);
    }

    #[test]
    fn fp10_vrl_target_receives_source_type_hint_for_zeek_dns_routing() {
        let dir = tempfile::tempdir().unwrap();
        let zeek_dir = dir.path().join("zeek");
        std::fs::create_dir_all(&zeek_dir).unwrap();
        std::fs::write(
            zeek_dir.join("parser.yaml"),
            r#"
name: zeek_ocsf
version: "1.0.0"
ocsf_version: "1.10.0"
match_values: ["zeek", "zeek_dns", "zeek_conn"]
parser_vrl: |
  ev = parse_json!(.message)
  log_type = downcase(to_string(ev._path) ?? "")
  if log_type == "" {
    st_hint = downcase(to_string(.source_type) ?? "")
    if starts_with(st_hint, "zeek_") {
      log_type = slice!(st_hint, 5)
    }
  }
  cls = if log_type == "dns" { 4003 } else { 0 }
  . = {
    "class_uid": cls,
    "category_uid": 4,
    "activity_id": 1,
    "type_uid": cls * 100 + 1,
    "time": 1787083500000,
    "metadata": { "version": "1.10.0", "log_source": "zeek" }
  }
"#,
        )
        .unwrap();

        let (reg, _) = ParserRegistry::load_from_dir(dir.path()).unwrap();
        // Raw JSON deliberately omits `_path` and `qtype_name`/`rcode_name` so routing depends
        // strictly on `.source_type` injected from the ingest hint (`FP-10`).
        let rec = reg.parse_raw(
            Some("zeek_dns"),
            r#"{"ts":1787083500.0,"query":"example.com"}"#,
            1_787_083_500_000,
            1,
        );
        assert_eq!(
            rec.class_uid, 4003,
            "zeek_dns hint must be injected into VRL `.source_type` and route to DNS Activity 4003"
        );
    }

    /// P2-2: a tenant pipeline that rewrites `.time` must move `event_time_ms` with it (normalized
    /// to epoch ms) and re-mint the self-routing UUIDv8 + mirrored `metadata.uid`; a pipeline that
    /// leaves `.time` alone keeps the first-pass time and id.
    #[test]
    fn p2_2_tenant_pipeline_time_rewrite_resyncs_event_time_and_remints_id() {
        let t0 = 1_700_000_000_000i64;
        let run = |vrl: &str| -> OcsfRecord {
            let reg = ParserRegistry::new();
            let prog = compile_vrl(vrl).expect("compile pipeline");
            reg.hot_swap_pipeline_parser("tenant-t", "acme", prog, vrl.len(), None, "1.10.0", &["acme".to_string()])
                .expect("install pipeline");
            let id = mint_uuidv8(t0, 1007, 0, 42);
            let uid = uuid::Uuid::from_bytes(id).to_string();
            let rec = OcsfRecord {
                id,
                event_time_ms: t0,
                ingest_time_ms: t0 + 1_000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 7,
                source_type: "acme".to_string(),
                payload: serde_json::json!({ "class_uid": 1007, "time": t0, "metadata": { "uid": uid } }),
                wire_bytes: 64,
                matched_rule_ids: Vec::new(),
            };
            match reg.apply_tenant_pipeline_to_record("tenant-t", rec, 0) {
                PipelineParseOutcome::Record(r) => r,
                PipelineParseOutcome::Dropped => panic!("pipeline must not drop"),
            }
        };
        let routed_time = |r: &OcsfRecord| crate::types::decode_uuidv8(&r.id).unwrap().event_time_ms;
        let uid_of = |r: &OcsfRecord| uuid::Uuid::from_bytes(r.id).to_string();

        // Pipeline re-times the event one hour earlier (epoch seconds, normalized to ms).
        let earlier = t0 - 3_600_000;
        let out = run(&format!(".time = {}", earlier / 1_000));
        assert_eq!(out.event_time_ms, earlier, "event_time_ms must follow the rewritten .time");
        assert_eq!(out.payload["time"], serde_json::json!(earlier), ".time normalized to epoch ms");
        assert_eq!(routed_time(&out), earlier, "UUIDv8 routing time must be re-minted");
        assert_eq!(out.payload["metadata"]["uid"], serde_json::json!(uid_of(&out)));

        // A rewrite far past the future-skew window is clamped like first-pass ingest.
        let out = run(&format!(".time = {}", t0 + 10 * 24 * 3_600_000));
        assert_eq!(out.event_time_ms, t0 + 1_000, "future skew clamps to ingest time");
        assert_eq!(routed_time(&out), t0 + 1_000);
        assert_eq!(out.payload["unmapped"]["_clock_skew"], serde_json::json!(true));

        // `.time` untouched: first-pass time and id are kept.
        let out = run(".tagged = true");
        assert_eq!(out.event_time_ms, t0);
        assert_eq!(out.id, mint_uuidv8(t0, 1007, 0, 42));
    }

    #[test]
    fn ws2_intentional_base_event_zero_does_not_trigger_fallback_drift_but_unparsed_does() {
        let now_ms = 1_780_000_000_000i64;
        let counters = ParserDriftCounters::new_with_base_event(None, 5, true);

        // Intentional Base Event 0 operational log (`metadata.event_code == "application_log"`)
        // must NOT increment `base_event_fallbacks` or contaminate `fallback_samples`.
        let app_log = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "message": "worker heartbeat healthy",
            "metadata": { "event_code": "application_log" }
        });
        for i in 0..20 {
            counters.record_outcome(&format!("ok line {i}"), 0, Some(&app_log), now_ms + i * 1000);
        }
        let snap_clean = counters.snapshot_at("nano_platform_api", None, false, now_ms + 25_000);
        assert_eq!(snap_clean.total_events, 20);
        assert_eq!(snap_clean.base_event_fallbacks, 0);
        assert_eq!(snap_clean.window_1h_fallbacks, 0);
        assert!(snap_clean.fallback_samples.is_empty());

        // Real parse fallback (`metadata.event_code == "unparsed"` or `payload.is_none()`)
        // MUST increment `base_event_fallbacks` and populate `fallback_samples` separately.
        let unparsed = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "message": "broken line",
            "metadata": { "event_code": "unparsed" }
        });
        for i in 0..6 {
            counters.record_outcome(&format!("bad raw {i}"), 0, Some(&unparsed), now_ms + 30_000 + i * 1000);
        }
        counters.record_outcome("vrl_error_raw", 0, None, now_ms + 40_000);

        let snap_drifted = counters.snapshot_at("nano_platform_api", None, false, now_ms + 45_000);
        assert_eq!(snap_drifted.base_event_fallbacks, 7);
        assert_eq!(snap_drifted.window_1h_fallbacks, 7);
        assert_eq!(snap_drifted.fallback_samples.len(), 7);
        assert!(
            snap_drifted.fallback_samples.iter().any(|s| s == "vrl_error_raw"),
            "fallback samples must retain parse failure samples separately"
        );
    }

    #[test]
    fn ws2_sliding_drift_windows_decay_cleanly_when_idle_past_24h() {
        let t0 = 1_780_000_000_000i64;
        let counters = ParserDriftCounters::new(None, 5);
        let unparsed = serde_json::json!({
            "class_uid": 0,
            "metadata": { "event_code": "unparsed" },
            "message": "bad"
        });
        for i in 0..10 {
            counters.record_outcome(&format!("bad-{i}"), 0, Some(&unparsed), t0 + i * 1000);
        }

        // Right after observing: 1h and 24h windows both see 10 fallbacks (ratio 1.0).
        let snap_now = counters.snapshot_at("acme_ocsf", Some("default".to_string()), true, t0 + 15_000);
        assert_eq!(snap_now.window_1h_events, 10);
        assert_eq!(snap_now.window_1h_fallbacks, 10);
        assert!((snap_now.fallback_ratio - 1.0).abs() < 1e-6);

        // 2 hours later (idle): 1h window decayed to 0, 24h still has 10.
        let snap_2h = counters.snapshot_at("acme_ocsf", Some("default".to_string()), true, t0 + 2 * 3_600_000);
        assert_eq!(snap_2h.window_1h_events, 0);
        assert_eq!(snap_2h.window_24h_events, 10);
        assert!((snap_2h.fallback_ratio - 1.0).abs() < 1e-6);

        // 25 hours later (idle): BOTH 1h and 24h windows decay to 0 and ratios decay to 0.0.
        let snap_25h = counters.snapshot_at("acme_ocsf", Some("default".to_string()), true, t0 + 25 * 3_600_000);
        assert_eq!(snap_25h.window_1h_events, 0);
        assert_eq!(snap_25h.window_24h_events, 0);
        assert_eq!(snap_25h.fallback_ratio, 0.0);
        assert_eq!(snap_25h.unmapped_spike_ratio, 0.0);
        assert!(snap_25h.last_observed_ms.is_some());
    }

    #[test]
    fn ws2_all_drift_snapshots_drops_shadowed_global_builtin_when_default_override_exists() {
        let dir = tempfile::tempdir().unwrap();
        let builtin_dir = dir.path().join("nano-platform-api");
        std::fs::create_dir_all(&builtin_dir).unwrap();
        std::fs::write(
            builtin_dir.join("parser.yaml"),
            r#"name: nano-platform-api_ocsf
ocsf_version: "1.10.0"
match_values: ["nano-platform-api"]
allow_base_event: true
parser_vrl: |
  . = { "class_uid": 0, "time": 1780000000000, "message": string!(.message), "metadata": { "event_code": "application_log" } }
"#,
        )
        .unwrap();

        let (reg, _report) = ParserRegistry::load_from_dir(dir.path()).unwrap();
        let now_ms = chrono::Utc::now().timestamp_millis();
        // Exercise the global built-in first so its drift counters have total_events > 0.
        let _ = reg.parse_raw_for_tenant(
            DEFAULT_TENANT_ID,
            Some("nano-platform-api"),
            "before override",
            now_ms,
            1,
        );
        let override_prog = compile_vrl(
            r#". = { "class_uid": 4002, "time": 1780000000000, "message": string!(.message) }"#,
        )
        .unwrap();
        let _gen = reg.hot_swap_compiled_parser_with_metadata(
            "nano-platform-api_ocsf",
            override_prog,
            80,
            "1.10.0",
            &["nano-platform-api".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: Some(DEFAULT_TENANT_ID.to_string()),
                allow_tenant_builtin_override: true,
                ..HotSwapParserMetadata::default()
            },
        );
        // Exercise the tenant override so it also has total_events > 0.
        let _ = reg.parse_raw_for_tenant(
            DEFAULT_TENANT_ID,
            Some("nano-platform-api"),
            "after override",
            now_ms + 1_000,
            2,
        );

        let snaps = reg.all_drift_snapshots();
        let matching: Vec<_> = snaps
            .iter()
            .filter(|s| s.parser_name.eq_ignore_ascii_case("nano-platform-api_ocsf"))
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "shadowed global built-in must not emit alongside default-tenant override: {matching:?}"
        );
        assert_eq!(matching[0].tenant_scope.as_deref(), Some(DEFAULT_TENANT_ID));
    }

    #[test]
    fn astra_p1_10_promoting_feed_a_does_not_hijack_feed_b_with_same_fingerprint() {
        let reg = ParserRegistry::new();
        let line_a = r#"{"ts":"2026-12-01T00:00:00Z","msg":"alpha","lvl":"info"}"#;
        let line_b = r#"{"ts":"2026-12-01T00:00:01Z","msg":"beta","lvl":"warn"}"#;
        let fp = crate::ingest::fingerprint::structural_fingerprint(line_a);
        assert_eq!(fp, crate::ingest::fingerprint::structural_fingerprint(line_b));

        // Quarantine both feeds first.
        let _ = reg.parse_raw_for_tenant("tenant-x", Some("feed_a"), line_a, 1_780_000_000_000, 1);
        let _ = reg.parse_raw_for_tenant("tenant-x", Some("feed_b"), line_b, 1_780_000_000_001, 2);
        assert_eq!(reg.quarantine().list_entries_for_tenant(Some("tenant-x"), 10).len(), 2);

        // Hot-swap a parser specifically for `feed_a` bound to `fp`.
        let prog = compile_vrl(
            r#". = { "class_uid": 4001, "time": 1780000000000, "message": string!(.message) }"#,
        )
        .unwrap();
        let _ = reg.hot_swap_compiled_parser_with_metadata(
            "feed_a_ocsf",
            prog,
            80,
            "1.10.0",
            &["feed_a".to_string()],
            Some(&fp),
            HotSwapParserMetadata {
                tenant_scope: Some("tenant-x".to_string()),
                auto_forged: true,
                ..HotSwapParserMetadata::default()
            },
        );

        // `feed_a` events route to `feed_a_ocsf` (class 4001).
        let rec_a = reg.parse_raw_for_tenant("tenant-x", Some("feed_a"), line_a, 1_780_000_000_002, 3);
        assert_eq!(rec_a.class_uid, 4001);

        // `feed_b` events with identical JSON keyset MUST NOT be hijacked by `feed_a_ocsf`!
        let rec_b = reg.parse_raw_for_tenant("tenant-x", Some("feed_b"), line_b, 1_780_000_000_003, 4);
        assert_eq!(
            rec_b.class_uid, 0,
            "distinct explicit source_hint `feed_b` must stay quarantined instead of hijacked into `feed_a_ocsf`"
        );
        let q_entries = reg.quarantine().list_entries_for_tenant(Some("tenant-x"), 10);
        assert_eq!(q_entries.len(), 1);
        assert_eq!(q_entries[0].source_hint.as_deref(), Some("feed_b"));
        assert_eq!(q_entries[0].event_count, 2);
    }

    #[test]
    fn astra_r2_p0_08_global_builtin_never_learns_tenant_keys_and_emits_numeric_only_snapshot() {
        let reg = ParserRegistry::new();
        // Register a shared global built-in parser (`tenant_scope: None`) with NO static baseline
        // so it would previously learn Tenant A's unmapped payload keys into global `baseline_unmapped_keys`!
        let prog = compile_vrl(
            r#"
            p = parse_json(string!(.message)) ?? {}
            if exists(p.force_fallback) {
                . = { "class_uid": 0, "time": 1780000000000, "message": string!(.message) }
            } else {
                . = {
                    "class_uid": 4001,
                    "time": 1780000000000,
                    "message": string!(.message),
                    "unmapped": p
                }
            }
            "#,
        )
        .unwrap();
        let _ = reg.hot_swap_compiled_parser_with_metadata(
            "global_shared_test_ocsf",
            prog,
            256,
            "1.10.0",
            &["global_shared_test".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                baseline_unmapped_keys: None,
                baseline_warmup_events: Some(2),
                ..HotSwapParserMetadata::default()
            },
        );

        // Tenant A sends warmup + novel + fallback events containing Tenant A secret payload keys.
        for i in 0..4u16 {
            let line = format!(
                r#"{{"tenant_a_secret_key":"val{i}","tenant_a_novel_k{i}":"secret_payload_a"}}"#
            );
            let _ = reg.parse_raw_for_tenant(
                "tenant-a",
                Some("global_shared_test"),
                &line,
                1_780_000_000_000 + i as i64,
                i + 1,
            );
        }
        let _ = reg.parse_raw_for_tenant(
            "tenant-a",
            Some("global_shared_test"),
            r#"{"force_fallback":true,"tenant_a_pii":"alice@tenant-a.example"}"#,
            1_780_000_000_100,
            10,
        );

        // Tenant B sends its own events on the SAME shared global built-in.
        for i in 0..3u16 {
            let line = format!(r#"{{"tenant_b_only_key":"val{i}"}}"#);
            let _ = reg.parse_raw_for_tenant(
                "tenant-b",
                Some("global_shared_test"),
                &line,
                1_780_000_000_200 + i as i64,
                20 + i,
            );
        }

        // 1. Shared global built-in snapshot (`tenant_scope == None`) MUST emit numeric counters ONLY:
        //    ZERO `baseline_unmapped_keys`, `novel_unmapped_keys`, `unmapped_key_spike_samples`,
        //    and `fallback_samples`!
        let all_snaps = reg.all_drift_snapshots();
        let global_snap = all_snaps
            .iter()
            .find(|s| s.parser_name == "global_shared_test_ocsf" && s.tenant_scope.is_none())
            .expect("global built-in snapshot present");
        assert!(global_snap.total_events >= 8);
        assert!(
            global_snap.baseline_unmapped_keys.is_empty(),
            "P0-08: global built-in must NEVER learn or export tenant payload keys in baseline_unmapped_keys: {:?}",
            global_snap.baseline_unmapped_keys
        );
        assert!(
            global_snap.novel_unmapped_keys.is_empty(),
            "P0-08: global built-in must export empty novel_unmapped_keys: {:?}",
            global_snap.novel_unmapped_keys
        );
        assert!(
            global_snap.unmapped_key_spike_samples.is_empty(),
            "P0-08: global built-in must export empty unmapped_key_spike_samples"
        );
        assert!(
            global_snap.fallback_samples.is_empty(),
            "P0-08: global built-in must export empty fallback_samples"
        );

        // 2. Tenant B's per-tenant tracker MUST NEVER inherit Tenant A's learned keys or samples!
        let snap_b = all_snaps
            .iter()
            .find(|s| {
                s.parser_name == "global_shared_test_ocsf"
                    && s.tenant_scope.as_deref() == Some("tenant-b")
            })
            .expect("tenant-b per-tenant drift snapshot present");
        assert!(
            !snap_b
                .baseline_unmapped_keys
                .iter()
                .any(|k| k.contains("tenant_a")),
            "P0-08: tenant-b baseline must never inherit tenant-a keys: {:?}",
            snap_b.baseline_unmapped_keys
        );
        assert!(
            !snap_b
                .novel_unmapped_keys
                .iter()
                .any(|k| k.contains("tenant_a")),
            "P0-08: tenant-b novel keys must never contain tenant-a keys: {:?}",
            snap_b.novel_unmapped_keys
        );
        assert!(
            snap_b.fallback_samples.is_empty() && snap_b.unmapped_key_spike_samples.is_empty()
                || !snap_b
                    .fallback_samples
                    .iter()
                    .chain(snap_b.unmapped_key_spike_samples.iter())
                    .any(|s| s.contains("tenant-a") || s.contains("tenant_a")),
            "P0-08: tenant-b samples must never leak tenant-a data"
        );
    }

    #[test]
    fn astra_r2_p0_09_gdpr_scrub_evicts_resident_drift_rings_via_quarantine_hook() {
        let reg = ParserRegistry::new();
        let prog = compile_vrl(
            r#"
            p = parse_json(string!(.message)) ?? {}
            if exists(p.fb) {
                . = { "class_uid": 0, "time": 1780000000000, "message": string!(.message) }
            } else {
                . = {
                    "class_uid": 4001,
                    "time": 1780000000000,
                    "message": string!(.message),
                    "unmapped": p
                }
            }
            "#,
        )
        .unwrap();
        let _ = reg.hot_swap_compiled_parser_with_metadata(
            "gdpr_ring_ocsf",
            prog,
            256,
            "1.10.0",
            &["gdpr_ring".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                baseline_unmapped_keys: Some(HashSet::from(["base_key".to_string()])),
                ..HotSwapParserMetadata::default()
            },
        );

        let subject = "GDPR_SUBJ_99112";
        // Seed both `unmapped_samples` + `novel_unmapped_keys` AND `fallback_samples` for tenant-a & tenant-b.
        let _ = reg.parse_raw_for_tenant(
            "tenant-a",
            Some("gdpr_ring"),
            &format!(r#"{{"novel_{subject}":"val","user":"{subject}@acme.example"}}"#),
            1_780_000_000_000,
            1,
        );
        let _ = reg.parse_raw_for_tenant(
            "tenant-a",
            Some("gdpr_ring"),
            &format!(r#"{{"fb":true,"user":"{subject}@acme.example"}}"#),
            1_780_000_000_001,
            2,
        );
        let _ = reg.parse_raw_for_tenant(
            "tenant-b",
            Some("gdpr_ring"),
            &format!(r#"{{"fb":true,"user":"{subject}@other.example"}}"#),
            1_780_000_000_002,
            3,
        );

        // Calling `quarantine().scrub_samples(...)` (the exact hook used by BOTH HTTP GDPR erase
        // AND `control_plane_sync.rs`!) must automatically scrub resident drift rings for tenant-a!
        let scrubbed = reg.quarantine().scrub_samples(&|tid, s| {
            if tid != "tenant-a" {
                return false;
            }
            if s.contains(subject) {
                *s = s.replace(subject, "REDACTED_GDPR");
                true
            } else {
                false
            }
        });
        assert!(scrubbed >= 3, "expected unmapped sample, novel key, and fallback sample scrubbed; got {scrubbed}");

        let snap_a = reg
            .drift_snapshot_for_tenant("tenant-a", "gdpr_ring_ocsf")
            .expect("tenant-a drift snapshot");
        for item in snap_a
            .unmapped_key_spike_samples
            .iter()
            .chain(snap_a.fallback_samples.iter())
            .chain(snap_a.novel_unmapped_keys.iter())
        {
            assert!(
                !item.contains(subject),
                "P0-09: resident drift ring retained GDPR subject `{subject}`: {item}"
            );
        }

        // Tenant B's resident drift ring must be untouched when erasing only tenant-a.
        let snap_b = reg
            .drift_snapshot_for_tenant("tenant-b", "gdpr_ring_ocsf")
            .expect("tenant-b drift snapshot");
        assert!(
            snap_b.fallback_samples.iter().any(|s| s.contains(subject)),
            "tenant-b drift ring must not be modified when erasing tenant-a"
        );
    }

    #[test]
    fn astra_r2_p1_10_multi_feed_same_shape_isolates_quarantine_routes_hinted_and_quarantines_ambiguous() {
        let line_a = r#"{"ts":"2026-12-01T00:00:00Z","msg":"alpha","lvl":"info"}"#;
        let line_b = r#"{"ts":"2026-12-01T00:00:01Z","msg":"beta","lvl":"warn"}"#;
        let line_unhinted = r#"{"ts":"2026-12-01T00:00:02Z","msg":"gamma","lvl":"err"}"#;
        let fp = crate::ingest::fingerprint::structural_fingerprint(line_a);
        assert_eq!(fp, crate::ingest::fingerprint::structural_fingerprint(line_b));

        // Test BOTH registration orders (A -> B on Replica 1, B -> A on Replica 2) to prove
        // zero HashMap-iteration or apply-order non-determinism!
        for reverse_order in [false, true] {
            let reg = ParserRegistry::new();
            // Quarantine feed_a, feed_b, and an unhinted sample sharing `fp`.
            let _ = reg.parse_raw_for_tenant("tenant-m", Some("feed_a"), line_a, 1_780_000_000_000, 1);
            let _ = reg.parse_raw_for_tenant("tenant-m", Some("feed_b"), line_b, 1_780_000_000_001, 2);
            let _ = reg.parse_raw_for_tenant("tenant-m", None, line_unhinted, 1_780_000_000_002, 3);
            assert_eq!(reg.quarantine().list_entries_for_tenant(Some("tenant-m"), 10).len(), 3);

            let prog_a = compile_vrl(
                r#". = { "class_uid": 4001, "time": 1780000000000, "message": string!(.message) }"#,
            )
            .unwrap();
            let prog_b = compile_vrl(
                r#". = { "class_uid": 3002, "time": 1780000000000, "message": string!(.message) }"#,
            )
            .unwrap();

            let register_a = || {
                let _ = reg.hot_swap_compiled_parser_with_metadata(
                    "feed_a_ocsf",
                    prog_a.clone(),
                    80,
                    "1.10.0",
                    &["feed_a".to_string()],
                    Some(&fp),
                    HotSwapParserMetadata {
                        tenant_scope: Some("tenant-m".to_string()),
                        auto_forged: true,
                        ..HotSwapParserMetadata::default()
                    },
                );
            };
            let register_b = || {
                let _ = reg.hot_swap_compiled_parser_with_metadata(
                    "feed_b_ocsf",
                    prog_b.clone(),
                    80,
                    "1.10.0",
                    &["feed_b".to_string()],
                    Some(&fp),
                    HotSwapParserMetadata {
                        tenant_scope: Some("tenant-m".to_string()),
                        auto_forged: true,
                        ..HotSwapParserMetadata::default()
                    },
                );
            };

            if reverse_order {
                register_b();
                // Feed A's quarantine entry MUST survive Feed B's registration!
                assert!(
                    reg.quarantine()
                        .list_entries_for_tenant(Some("tenant-m"), 10)
                        .iter()
                        .any(|e| e.source_hint.as_deref() == Some("feed_a")),
                    "promoting feed_b must never delete feed_a's quarantine entry"
                );
                register_a();
            } else {
                register_a();
                // Feed B's quarantine entry MUST survive Feed A's registration!
                assert!(
                    reg.quarantine()
                        .list_entries_for_tenant(Some("tenant-m"), 10)
                        .iter()
                        .any(|e| e.source_hint.as_deref() == Some("feed_b")),
                    "promoting feed_a must never delete feed_b's quarantine entry"
                );
                register_b();
            }

            // Hinted feed_a -> 4001; hinted feed_b -> 3002 on BOTH replicas!
            let rec_a = reg.parse_raw_for_tenant("tenant-m", Some("feed_a"), line_a, 1_780_000_000_010, 10);
            let rec_b = reg.parse_raw_for_tenant("tenant-m", Some("feed_b"), line_b, 1_780_000_000_011, 11);
            assert_eq!(rec_a.class_uid, 4001, "reverse_order={reverse_order}");
            assert_eq!(rec_b.class_uid, 3002, "reverse_order={reverse_order}");

            // Hint-free event matching TWO active parsers for the same fingerprint MUST be
            // deterministically quarantined (`class_uid == 0`) instead of picking a random parser!
            let rec_ambig =
                reg.parse_raw_for_tenant("tenant-m", None, line_unhinted, 1_780_000_000_012, 12);
            assert_eq!(
                rec_ambig.class_uid, 0,
                "P1-10: ambiguous hint-free event matching 2 active parsers must quarantine deterministically (reverse_order={reverse_order})"
            );

            // Disabling feed_a leaves feed_b intact AND unhinted now resolves unambiguously to feed_b!
            assert!(reg.set_auto_parser_enabled("tenant-m", "feed_a_ocsf", false).is_ok());
            let rec_b2 = reg.parse_raw_for_tenant("tenant-m", Some("feed_b"), line_b, 1_780_000_000_013, 13);
            assert_eq!(rec_b2.class_uid, 3002);
        }
    }

    #[test]
    fn astra_r2_new_p2_03_global_drift_sample_byte_cap_evicts_oldest_and_snapshots_filter_and_cap_without_duplicating() {
        let reg = ParserRegistry::new();
        reg.set_drift_max_sample_bytes(2048);
        assert_eq!(reg.drift_max_sample_bytes(), 2048);

        let prog = compile_vrl(
            r#"
            p = parse_json(string!(.message)) ?? {}
            if exists(p.fb) {
                . = { "class_uid": 0, "time": 1780000000000, "message": string!(.message) }
            } else {
                . = {
                    "class_uid": 4001,
                    "time": 1780000000000,
                    "message": string!(.message),
                    "unmapped": p
                }
            }
            "#,
        )
        .unwrap();
        let _ = reg.hot_swap_compiled_parser_with_metadata(
            "budget_test_ocsf",
            prog,
            256,
            "1.10.0",
            &["budget_test".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                baseline_unmapped_keys: Some(HashSet::from(["base".to_string()])),
                ..HotSwapParserMetadata::default()
            },
        );

        let pad = "x".repeat(400);
        // Push > 20 KiB of fallback + unmapped drift samples across 6 tenants.
        for t_idx in 0..6u16 {
            let tenant = format!("tenant-{t_idx}");
            for i in 0..4u16 {
                let fb_line = format!(r#"{{"fb":true,"t":{t_idx},"i":{i},"pad":"{pad}"}}"#);
                let _ = reg.parse_raw_for_tenant(
                    &tenant,
                    Some("budget_test"),
                    &fb_line,
                    1_780_000_000_000 + (t_idx * 10 + i) as i64,
                    t_idx * 100 + i + 1,
                );
                let unm_line = format!(r#"{{"novel_{t_idx}_{i}":"v","pad":"{pad}"}}"#);
                let _ = reg.parse_raw_for_tenant(
                    &tenant,
                    Some("budget_test"),
                    &unm_line,
                    1_780_000_000_000 + (t_idx * 10 + i) as i64,
                    t_idx * 100 + 50 + i + 1,
                );
            }
            assert!(
                reg.drift_retained_sample_bytes() <= 2048,
                "NEW-P2-03: retained bytes {} exceeded 2048 cap after tenant {tenant}",
                reg.drift_retained_sample_bytes()
            );
        }

        // 1. Pre-filtered `drift_snapshots_for_tenant` returns ONLY the requested tenant (plus
        //    shared global numeric-only snapshot), never unrelated tenants!
        let snaps_t5 = reg.drift_snapshots_for_tenant(Some("tenant-5"), 1024 * 1024);
        assert!(
            snaps_t5
                .iter()
                .all(|s| s.tenant_scope.is_none() || s.tenant_scope.as_deref() == Some("tenant-5")),
            "filtered snapshots leaked other tenants: {:?}",
            snaps_t5.iter().map(|s| &s.tenant_scope).collect::<Vec<_>>()
        );
        let t5_snap = snaps_t5
            .iter()
            .find(|s| s.tenant_scope.as_deref() == Some("tenant-5"))
            .expect("tenant-5 snapshot present");
        // 2. Fallback samples must NOT be duplicated into `unmapped_key_spike_samples`!
        assert!(
            !t5_snap
                .unmapped_key_spike_samples
                .iter()
                .any(|s| s.contains(r#""fb":true"#)),
            "NEW-P2-03: fallback samples must not be duplicated into unmapped_key_spike_samples"
        );

        // 3. Response byte cap is honored cleanly when callers pass a tight limit.
        let capped = reg.drift_snapshots_for_tenant(None, 512);
        let approx_bytes: usize = capped
            .iter()
            .map(|s| {
                s.unmapped_key_spike_samples.iter().map(String::len).sum::<usize>()
                    + s.fallback_samples.iter().map(String::len).sum::<usize>()
            })
            .sum();
        assert!(
            approx_bytes <= 512,
            "response sample bytes {approx_bytes} exceeded 512 byte cap"
        );
    }

    #[test]
    fn astra_r3_new_p2_03_drift_snapshot_bounds_key_lengths_and_actual_serialized_bytes() {
        let reg = ParserRegistry::new();
        let vrl = r#"
. = parse_json!(.message)
.class_uid = 4001
.category_uid = 4
.activity_id = 1
.type_uid = 400101
.unmapped = .
"#;
        let prog = compile_vrl(vrl).expect("compile");
        reg.try_hot_swap_compiled_parser_with_metadata(
            "keycap_test_ocsf",
            prog,
            vrl.len(),
            "1.10.0",
            &["keycap_test".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                category: Some("network".into()),
                vendor: None,
                product: None,
                auto_forged: false,
                is_pipeline: false,
                baseline_unmapped_keys: Some(HashSet::from(["base_ok".to_string()])),
                baseline_warmup_events: Some(1),
                allow_tenant_builtin_override: false,
                ocsf_auto_normalize: false,
            },
        )
        .expect("register");

        let huge_key = format!("k_{}", "z".repeat(2048));
        for t in 0..20 {
            let tid = format!("tenant-cap-{t}");
            let raw = format!(r#"{{"{huge_key}":"v","extra_{t}":"val"}}"#);
            let _ = reg.parse_raw_for_tenant(&tid, Some("keycap_test"), &raw, 1_780_000_000_000 + t as i64, t + 1);
        }

        // 1. Stored/exported novel keys MUST be truncated to <= MAX_TRACKED_KEY_LEN (128 bytes).
        let all = reg.drift_snapshots_for_tenant(None, 256 * 1024);
        let t0 = all
            .iter()
            .find(|s| s.tenant_scope.as_deref() == Some("tenant-cap-0"))
            .expect("tenant-cap-0 snapshot");
        assert!(!t0.novel_unmapped_keys.is_empty());
        assert!(
            t0.novel_unmapped_keys.iter().all(|k| k.len() <= MAX_TRACKED_KEY_LEN),
            "NEW-P2-03: novel keys must be capped to {MAX_TRACKED_KEY_LEN} bytes"
        );

        // 2. Actual serialized JSON bytes MUST strictly honor `max_response_bytes` across 20 tenants!
        let budget = 2048usize;
        let capped = reg.drift_snapshots_for_tenant(None, budget);
        let serialized_len = serde_json::to_vec(&capped).unwrap().len();
        assert!(
            serialized_len <= budget,
            "NEW-P2-03: actual serialized snapshot JSON ({serialized_len} bytes) exceeded budget ({budget} bytes)"
        );
        assert!(
            capped.len() < all.len(),
            "capped snapshot list must stop constructing candidates once byte budget is exhausted"
        );

        // 3. Zero budget returns empty immediately without panicking.
        assert!(reg.drift_snapshots_for_tenant(None, 0).is_empty());
    }

    #[test]
    fn ocsf_auto_normalize_minimal_vrl_end_to_end() {
        let reg = ParserRegistry::new();
        let vrl = r#"
. = parse_json!(.message)
.class_uid = 3002
.activity_id = 1
.status = if .result == "ok" { "Success" } else { "Failure" }
.disposition = "allow"
.user.name = del(.username)
.service.name = "acme-vpn"
.src_endpoint.ip = del(.client_ip)
.src_endpoint.port = del(.client_port)
.time = del(.ts)
"#;
        let prog = compile_vrl(vrl).expect("compile minimal VRL");
        reg.try_hot_swap_compiled_parser_with_metadata(
            "acme_vpn_minimal_ocsf",
            prog,
            vrl.len(),
            "1.10.0",
            &["acme_vpn_minimal".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: Some("default".to_string()),
                category: Some("iam".to_string()),
                vendor: Some("Acme".to_string()),
                product: Some("VPN".to_string()),
                auto_forged: true,
                ocsf_auto_normalize: true,
                ..HotSwapParserMetadata::default()
            },
        )
        .expect("register minimal parser");

        let raw = r#"{"ts":"2026-12-18T15:00:00Z","username":"jdoe","client_ip":"10.1.2.3","client_port":"51422","result":"ok","tenant_tag":"prod-us"}"#;
        let rec = reg.parse_raw_for_tenant(
            "default",
            Some("acme_vpn_minimal"),
            raw,
            1_797_606_005_000,
            1,
        );

        assert_eq!(rec.class_uid, 3002);
        assert_eq!(rec.event_time_ms, 1_797_606_000_000);
        assert_eq!(rec.payload["category_uid"], 3);
        assert_eq!(rec.payload["class_name"], "Authentication");
        assert_eq!(rec.payload["activity_name"], "Logon");
        assert_eq!(rec.payload["type_uid"], 300201);
        assert_eq!(rec.payload["status_id"], 1);
        assert_eq!(rec.payload["disposition_id"], 1);
        assert_eq!(rec.payload["src_endpoint"]["port"], 51422);
        assert_eq!(rec.payload["metadata"]["product"]["vendor_name"], "Acme");
        assert_eq!(rec.payload["metadata"]["product"]["name"], "VPN");
        assert!(rec.payload["metadata"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "security_control"));
        assert_eq!(rec.payload["unmapped"]["tenant_tag"], "prod-us");
        assert_eq!(rec.payload["unmapped"]["result"], "ok");
        assert!(rec.payload.get("tenant_tag").is_none());
    }

    #[test]
    fn explicit_route_keys_and_aliases_are_preserved_and_log_blaster_shims_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let sysmon_dir = tmp.path().join("windows_sysmon");
        let apache_dir = tmp.path().join("apache");
        let okta_dir = tmp.path().join("okta");
        std::fs::create_dir_all(&sysmon_dir).unwrap();
        std::fs::create_dir_all(&apache_dir).unwrap();
        std::fs::create_dir_all(&okta_dir).unwrap();

        std::fs::write(
            sysmon_dir.join("parser.yaml"),
            r#"
name: windows_sysmon_ocsf
ocsf_version: "1.10.0"
match_values:
  - windows_sysmon
parser_vrl: |
  p = parse_json!(.message)
  . = {
    "class_uid": 1007,
    "category_uid": 1,
    "activity_id": 1,
    "type_uid": 100701,
    "time": 1797900000000,
    "message": to_string(p.event_id) ?? "sysmon",
    "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" }
  }
"#,
        )
        .unwrap();

        std::fs::write(
            apache_dir.join("parser.yaml"),
            r#"
name: apache_ocsf
ocsf_version: "1.10.0"
match_values:
  - apache_access
parser_vrl: |
  . = {
    "class_uid": 4002,
    "category_uid": 4,
    "activity_id": 1,
    "type_uid": 400201,
    "time": 1797900000000,
    "metadata": { "version": "1.10.0", "log_source": "apache_access" }
  }
"#,
        )
        .unwrap();

        std::fs::write(
            okta_dir.join("parser.yaml"),
            r#"
name: okta_ocsf
ocsf_version: "1.10.0"
match_values:
  - okta
  - okta_system_log
parser_vrl: |
  p = parse_json!(.message)
  . = {
    "class_uid": 3002,
    "category_uid": 3,
    "activity_id": 1,
    "type_uid": 300201,
    "time": 1797900000000,
    "message": to_string(p.eventType) ?? "okta",
    "metadata": { "version": "1.10.0", "log_source": "okta" }
  }
"#,
        )
        .unwrap();

        let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 3);
        let now_ms = 1_797_900_000_000i64;

        // 1. Removed log-blaster shims MUST NOT bind by alias on non-matching payloads.
        for removed in ["sysmon", "apache_http_server", "apache_combined"] {
            assert!(
                reg.get_parser_info(removed).is_none(),
                "log-blaster shim `{removed}` must not be registered in parser registry"
            );
            let rec = reg.parse_raw(Some(removed), r#"{"message":"hello from curl"}"#, now_ms, 0);
            assert_eq!(
                rec.class_uid, 0,
                "unrecognized payload with hint `{removed}` must quarantine (class 0), not hijack built-in parser"
            );
            assert_eq!(rec.source_type, removed);
            assert_eq!(rec.payload["metadata"]["log_source"].as_str(), Some(removed));
        }

        // 2. Real Sysmon JSON sent under custom route key `sysmon` auto-fingerprints to
        //    `windows_sysmon_ocsf` while preserving `source_type = "sysmon"` & `metadata.log_source = "sysmon"`.
        let sysmon_json = r#"{"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","event_id":1,"event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","ProcessGuid":"{1234}"}}"#;
        let rec_sysmon = reg.parse_raw(Some("sysmon"), sysmon_json, now_ms, 0);
        assert_eq!(rec_sysmon.class_uid, 1007);
        assert_eq!(rec_sysmon.source_type, "sysmon");
        assert_eq!(rec_sysmon.payload["metadata"]["log_source"].as_str(), Some("sysmon"));

        // 3. Multi-alias built-in parser (`okta_ocsf` with `match_values: [okta, okta_system_log]`)
        //    MUST preserve caller's bound `okta_system_log` route key instead of clobbering it to `okta`.
        let rec_okta_alias = reg.parse_raw(
            Some("okta_system_log"),
            r#"{"eventType":"user.session.start"}"#,
            now_ms,
            0,
        );
        assert_eq!(rec_okta_alias.class_uid, 3002);
        assert_eq!(rec_okta_alias.source_type, "okta_system_log");
        assert_eq!(
            rec_okta_alias.payload["metadata"]["log_source"].as_str(),
            Some("okta_system_log")
        );
        let okta_info = reg.get_parser_info("okta_ocsf").unwrap();
        let rev_map = reg.parser_revisions_for_records("default", std::slice::from_ref(&rec_okta_alias));
        assert_eq!(
            rev_map.get(&rec_okta_alias.source_type_id),
            Some(&okta_info.parser_revision),
            "alias-routed record must still stamp parser_revision in SegmentFooter"
        );

        // 4. Legacy `*_ocsf` parser name hint STILL normalizes to canonical primary slug + pinned ID.
        let rec_okta_legacy = reg.parse_raw(
            Some("okta_ocsf"),
            r#"{"eventType":"user.session.start"}"#,
            now_ms,
            0,
        );
        assert_eq!(rec_okta_legacy.source_type, "okta");
        assert_eq!(rec_okta_legacy.payload["metadata"]["log_source"].as_str(), Some("okta"));
        assert_eq!(rec_okta_legacy.source_type_id, okta_info.source_type_id);
    }

    #[test]
    fn parser_fallthrough_records_provenance_and_preserves_raw_data_without_touching_happy_path() {
        let tmp = tempfile::tempdir().unwrap();
        let sysmon_dir = tmp.path().join("windows_sysmon");
        let syslog_dir = tmp.path().join("syslog");
        std::fs::create_dir_all(&sysmon_dir).unwrap();
        std::fs::create_dir_all(&syslog_dir).unwrap();

        // Fallback parser #1: preserves an existing `unmapped` field and returns empty `raw_data: ""`.
        std::fs::write(
            sysmon_dir.join("parser.yaml"),
            r#"
name: windows_sysmon_ocsf
ocsf_version: "1.10.0"
match_values:
  - windows_sysmon
parser_vrl: |
  p = parse_json!(.message)
  . = {
    "class_uid": 1007,
    "category_uid": 1,
    "activity_id": 1,
    "type_uid": 100701,
    "time": 1797900000000,
    "raw_data": "",
    "unmapped": { "existing_key": "keep_me" },
    "message": to_string(p.event_id) ?? "sysmon",
    "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" }
  }
"#,
        )
        .unwrap();

        // Fallback parser #2: omits both `unmapped` and `raw_data` completely.
        std::fs::write(
            syslog_dir.join("parser.yaml"),
            r#"
name: syslog_ocsf
ocsf_version: "1.10.0"
match_values:
  - syslog
parser_vrl: |
  . = {
    "class_uid": 6003,
    "category_uid": 6,
    "activity_id": 1,
    "type_uid": 600301,
    "time": 1797900000000,
    "message": to_string(.message) ?? "",
    "metadata": { "version": "1.10.0", "log_source": "syslog" }
  }
"#,
        )
        .unwrap();

        let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 2);
        let now_ms = 1_797_900_000_000i64;

        let sysmon_raw = r#"{"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","event_id":1,"event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","ProcessGuid":"{1234}"}}"#;

        // 1. Explicit non-generic hint misses `resolve_hint_for_tenant`, falls back to `classify_raw`:
        //    - records `unmapped.nano_parser_fallback_reason` and `unmapped.nano_parser_used`
        //    - preserves existing `unmapped.existing_key`
        //    - backfills empty `raw_data` with `effective_raw`
        let rec_fb_existing = reg.parse_raw(Some("custom_edr_feed"), sysmon_raw, now_ms, 0);
        assert_eq!(rec_fb_existing.class_uid, 1007);
        assert_eq!(rec_fb_existing.source_type, "custom_edr_feed");
        assert_eq!(
            rec_fb_existing.payload["unmapped"]["nano_parser_fallback_reason"].as_str(),
            Some("hint_unresolved_fallback")
        );
        assert_eq!(
            rec_fb_existing.payload["unmapped"]["nano_parser_used"].as_str(),
            Some("windows_sysmon_ocsf")
        );
        assert_eq!(
            rec_fb_existing.payload["unmapped"]["existing_key"].as_str(),
            Some("keep_me"),
            "existing unmapped fields must not be clobbered on fallback"
        );
        assert_eq!(
            rec_fb_existing.payload["raw_data"].as_str(),
            Some(sysmon_raw),
            "empty raw_data must be populated with effective_raw on fallback"
        );

        // 2. Explicit non-generic hint falling back to a parser that omits BOTH `unmapped` and `raw_data`:
        let syslog_raw = "<134>Dec 22 10:15:00 fw-01 custom-edge: allow src=10.0.0.1 dst=10.0.0.2";
        let rec_fb_absent = reg.parse_raw(Some("custom_edge_fw"), syslog_raw, now_ms, 0);
        assert_eq!(rec_fb_absent.class_uid, 6003);
        assert_eq!(rec_fb_absent.source_type, "custom_edge_fw");
        assert_eq!(
            rec_fb_absent.payload["unmapped"]["nano_parser_fallback_reason"].as_str(),
            Some("hint_unresolved_fallback")
        );
        assert_eq!(
            rec_fb_absent.payload["unmapped"]["nano_parser_used"].as_str(),
            Some("syslog_ocsf")
        );
        assert_eq!(
            rec_fb_absent.payload["raw_data"].as_str(),
            Some(syslog_raw),
            "missing raw_data must be populated with effective_raw on fallback"
        );

        // 3. Normal happy path (hint resolves directly) MUST NOT add fallback fields or alter `raw_data`.
        let rec_happy = reg.parse_raw(Some("windows_sysmon"), sysmon_raw, now_ms, 0);
        assert_eq!(rec_happy.class_uid, 1007);
        assert_eq!(rec_happy.source_type, "windows_sysmon");
        assert!(
            rec_happy.payload["unmapped"]
                .get("nano_parser_fallback_reason")
                .is_none(),
            "hint-matched event must NOT stamp nano_parser_fallback_reason"
        );
        assert!(
            rec_happy.payload["unmapped"]
                .get("nano_parser_used")
                .is_none(),
            "hint-matched event must NOT stamp nano_parser_used"
        );
        assert_eq!(
            rec_happy.payload["unmapped"]["existing_key"].as_str(),
            Some("keep_me")
        );
        assert_eq!(
            rec_happy.payload["raw_data"].as_str(),
            Some(""),
            "happy path must not modify parser-emitted raw_data"
        );

        // 4. Generic hint (`None` or `"generic"`) auto-classifying via `classify_raw` is NOT a
        //    hint-unresolved fallback and MUST NOT stamp fallback provenance fields.
        let rec_generic = reg.parse_raw(Some("generic"), syslog_raw, now_ms, 0);
        assert_eq!(rec_generic.class_uid, 6003);
        assert!(
            rec_generic
                .payload
                .get("unmapped")
                .and_then(|u| u.get("nano_parser_fallback_reason"))
                .is_none(),
            "generic hint auto-classification must NOT stamp nano_parser_fallback_reason"
        );
    }

    #[test]
    fn nan_6205_is_base_event_parse_fallback_marker_parity() {
        let now_ms = 1_766_758_000_000_i64;

        // 1. Router fallback with real `_hoisted_time_ms` AND `unmapped.parse_fallback = true`
        //    MUST count as fallback even when `allows_base_event == true`!
        let fallback_bool = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "message": "unmatched event",
            "unmapped": { "parse_fallback": true, "logName": "projects/p/logs/novel" }
        });
        assert!(is_base_event_parse_fallback(0, Some(&fallback_bool), true));

        // 2. String reason marker (`"unmatched_branch"`) also counts as fallback.
        let fallback_str = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "unmapped": { "parse_fallback": "unmatched_branch" }
        });
        assert!(is_base_event_parse_fallback(0, Some(&fallback_str), true));

        // 3. Flattened top-level `"unmapped.parse_fallback"` key also counts as fallback.
        let fallback_flat = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "unmapped.parse_fallback": true
        });
        assert!(is_base_event_parse_fallback(0, Some(&fallback_flat), true));

        // 4. Intentional Base Event (`allows_base_event = true`, `class_uid = 0`, `time > 0`, NO `parse_fallback`)
        //    MUST return false!
        let intentional_base = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "message": "healthy app log",
            "unmapped": { "service": "web" }
        });
        assert!(!is_base_event_parse_fallback(
            0,
            Some(&intentional_base),
            true
        ));

        // 5. Explicit falsy markers (`false`, `"false"`, `"null"`, `"0"`, `0`, `""`, `null`) do NOT force fallback,
        //    while numeric `1` DOES count as truthy (matching ClickHouse SQL & Vector health VRL).
        for falsy in [
            serde_json::json!(false),
            serde_json::json!("false"),
            serde_json::json!("FALSE"),
            serde_json::json!("null"),
            serde_json::json!("NULL"),
            serde_json::json!("0"),
            serde_json::json!(0),
            serde_json::json!(""),
            serde_json::Value::Null,
        ] {
            let ev = serde_json::json!({
                "class_uid": 0,
                "time": now_ms,
                "unmapped": { "parse_fallback": falsy }
            });
            assert!(
                !is_base_event_parse_fallback(0, Some(&ev), true),
                "falsy marker {ev} must not force fallback"
            );
        }
        let fallback_num_one = serde_json::json!({
            "class_uid": 0,
            "time": now_ms,
            "unmapped": { "parse_fallback": 1 }
        });
        assert!(is_base_event_parse_fallback(
            0,
            Some(&fallback_num_one),
            true
        ));

        // 6. Explicit `unmapped.parse_fallback = true` ALWAYS wins even when `class_uid != 0`!
        let non_base_fallback = serde_json::json!({
            "class_uid": 4001,
            "time": now_ms,
            "unmapped": { "parse_fallback": true }
        });
        assert!(is_base_event_parse_fallback(
            4001,
            Some(&non_base_fallback),
            false
        ));
        assert!(is_base_event_parse_fallback(
            4001,
            Some(&non_base_fallback),
            true
        ));

        // 7. Healthy non-base event without `parse_fallback` returns false.
        let healthy_net = serde_json::json!({
            "class_uid": 4001,
            "time": now_ms,
            "src_endpoint": { "ip": "198.51.100.1" }
        });
        assert!(!is_base_event_parse_fallback(4001, Some(&healthy_net), false));
    }

    #[test]
    fn nan_6207_registry_populates_shape_catalog_and_scrubs_on_gdpr() {
        use crate::ingest::SampleMode;
        let reg = ParserRegistry::new();
        let now_ms = 1_766_758_000_000_i64;

        // Hot-swap a parser that maps `AllowedAction` -> class_uid 4001 and falls back on everything else.
        let vrl = r#"
            parsed = parse_json!(.message)
            if parsed.action == "allow" {
                .class_uid = 4001
                .activity_id = 1
                .time = 1766758000000
                .message = string!(parsed.msg)
            } else {
                .class_uid = 0
                .activity_id = 99
                .time = 1766758000000
                .unmapped.parse_fallback = true
            }
        "#;
        reg.hot_swap_parser_with_options(
            "demo_fw_ocsf",
            vrl,
            "1.10.0",
            &["demo_fw".to_string()],
            None,
        )
        .expect("hot_swap_parser_with_options");

        // 1. Healthy parsed event for tenant-a
        let healthy = r#"{"action":"allow","msg":"ok","email":"alice.gdpr@example.test"}"#;
        let rec_ok = reg.parse_raw_for_tenant("tenant-a", Some("demo_fw"), healthy, now_ms, 0);
        assert_eq!(rec_ok.class_uid, 4001);

        // 2. Unmatched/fallback event for tenant-a
        let fallback = r#"{"action":"mystery","msg":"novel","email":"alice.gdpr@example.test"}"#;
        let rec_fb = reg.parse_raw_for_tenant("tenant-a", Some("demo_fw"), fallback, now_ms + 1, 0);
        assert_eq!(rec_fb.class_uid, 0);

        // 3. Unmatched quarantined event (no parser) for tenant-a
        let unparsed = r#"{"eventType":"BrandNewVendor","user":"alice.gdpr@example.test"}"#;
        let _ = reg.parse_raw_for_tenant("tenant-a", Some("brand_new_src"), unparsed, now_ms + 2, 0);

        // 4. Separate tenant-b event with identical PII
        let _ = reg.parse_raw_for_tenant("tenant-b", Some("demo_fw"), healthy, now_ms + 3, 0);

        let all_a = reg
            .shape_catalog()
            .sample_stratified("tenant-a", "demo_fw", SampleMode::All, 10);
        assert_eq!(all_a.total_shapes_seen, 2);
        assert_eq!(all_a.unmatched_shapes_seen, 1);

        let unmatched_a = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "demo_fw",
            SampleMode::Unmatched,
            10,
        );
        assert_eq!(unmatched_a.samples.len(), 1);
        assert!(unmatched_a.samples[0].contains("mystery"));

        let new_src_a = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "brand_new_src",
            SampleMode::Unmatched,
            10,
        );
        assert_eq!(new_src_a.samples.len(), 1);
        assert!(new_src_a.samples[0].contains("BrandNewVendor"));

        // Verify GDPR scrub through `quarantine().scrub_samples(...)` (used by HTTP + control_plane_sync)
        // automatically invokes the wired extra scrub hook on `shape_catalog` for tenant-a only!
        let _ = reg.quarantine().scrub_samples(&|tenant: &str, sample: &mut String| {
            if tenant == "tenant-a" && sample.contains("alice.gdpr@example.test") {
                *sample = sample.replace("alice.gdpr@example.test", "[REDACTED]");
                true
            } else {
                false
            }
        });

        let a_after = reg
            .shape_catalog()
            .sample_stratified("tenant-a", "demo_fw", SampleMode::All, 10);
        assert!(
            a_after.samples.is_empty(),
            "GDPR scrub must purge matching exemplars from tenant-a shape_catalog: {:?}",
            a_after.samples
        );
        let new_after = reg
            .shape_catalog()
            .sample_stratified("tenant-a", "brand_new_src", SampleMode::All, 10);
        assert!(new_after.samples.is_empty());

        // Tenant-b remains untouched!
        let b_after = reg
            .shape_catalog()
            .sample_stratified("tenant-b", "demo_fw", SampleMode::All, 10);
        assert_eq!(b_after.samples.len(), 1);
        assert!(b_after.samples[0].contains("alice.gdpr@example.test"));
        assert_eq!(
            reg.shape_catalog().global_bytes(),
            b_after.samples[0].len()
        );
    }

    #[test]
    fn nan_6208_hot_swap_resets_shape_catalog_unmatched_counts_for_slug_and_ocsf_variants() {
        use crate::ingest::SampleMode;
        let reg = ParserRegistry::new();
        reg.shape_catalog().record_event(
            "tenant-a",
            "acme_audit",
            r#"{"kind":"rare_v1","user":"alice"}"#,
            true,
            false,
            1_000,
        );
        reg.shape_catalog().record_event(
            "tenant-a",
            "acme_audit_ocsf",
            r#"{"kind":"rare_v2","user":"bob"}"#,
            true,
            true,
            1_000,
        );
        reg.shape_catalog().record_event(
            "tenant-b",
            "acme_audit",
            r#"{"kind":"other_tenant","user":"carol"}"#,
            true,
            false,
            1_000,
        );

        assert_eq!(
            reg.shape_catalog()
                .sample_stratified("tenant-a", "acme_audit", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            1
        );
        assert_eq!(
            reg.shape_catalog()
                .sample_stratified("tenant-a", "acme_audit_ocsf", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            1
        );

        let vrl = r#". = { "class_uid": 6003, "time": 1700000000000 }"#;
        reg.hot_swap_parser_for_tenant(
            "tenant-a",
            "acme_audit_ocsf",
            vrl,
            "1.10.0",
            &["acme_audit".to_string()],
            None,
        )
        .expect("tenant hot_swap_parser_for_tenant");

        assert_eq!(
            reg.shape_catalog()
                .sample_stratified("tenant-a", "acme_audit", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            0,
            "promoting acme_audit_ocsf must reset unmatched_shapes_seen for base slug acme_audit"
        );
        assert_eq!(
            reg.shape_catalog()
                .sample_stratified("tenant-a", "acme_audit_ocsf", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            0,
            "promoting acme_audit_ocsf must reset unmatched_shapes_seen for acme_audit_ocsf"
        );
        // Tenant B remains strictly isolated and untouched!
        assert_eq!(
            reg.shape_catalog()
                .sample_stratified("tenant-b", "acme_audit", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            1
        );
    }

    #[test]
    fn nan_6235_parse_batch_context_matches_single_event_drift_and_vrl_into_json_shrink_guard() {
        let reg = ParserRegistry::new();
        let vrl = r#"
            parsed, err = parse_json(string!(.message))
            if err != null {
                . = { "class_uid": 0, "time": 1700000000000, "unmapped": { "parse_fallback": true } }
            } else {
                p = object!(parsed)
                u = { "base_k": "ok" }
                if exists(p.extra) { u.novel_k = string!(p.extra) }
                . = { "class_uid": 6003, "time": 1700000000000, "unmapped": u }
            }
        "#;
        let meta = HotSwapParserMetadata {
            baseline_unmapped_keys: Some(HashSet::from(["base_k".to_string()])),
            ..Default::default()
        };
        let program = compile_vrl(vrl).expect("compile vrl");
        reg.hot_swap_compiled_parser_with_metadata(
            "batch_drift_test",
            program,
            vrl.len(),
            "1.10.0",
            &["batch_drift_test".to_string()],
            None,
            meta,
        );

        let ts = 1_750_000_000_000i64;
        {
            let mut batch = reg.start_parse_batch("tenant-alpha");
            for i in 0..20 {
                let raw = format!(r#"{{"seq":{i}}}"#);
                let rec = batch
                    .try_parse_raw_untrusted_outcome(Some("batch_drift_test"), &raw, None, ts, 0)
                    .unwrap()
                    .unwrap();
                assert_eq!(rec.class_uid, 6003);
            }
            for i in 0..3 {
                let raw = format!(r#"{{"seq":{i},"extra":"spike_{i}"}}"#);
                let _ = batch
                    .try_parse_raw_untrusted_outcome(Some("batch_drift_test"), &raw, None, ts, 0)
                    .unwrap()
                    .unwrap();
            }
            let _ = batch
                .try_parse_raw_untrusted_outcome(Some("batch_drift_test"), "not-json", None, ts, 0)
                .unwrap()
                .unwrap();
            batch.flush();
        }

        let stats = reg.stats();
        assert_eq!(stats.total_events, 24);
        assert_eq!(stats.vrl_events, 24);
        assert_eq!(stats.per_parser_counts.get("batch_drift_test"), Some(&24));

        let tenant_snap = reg
            .drift_snapshot_for_tenant("tenant-alpha", "batch_drift_test")
            .expect("tenant drift snapshot");
        assert_eq!(tenant_snap.total_events, 24);
        assert_eq!(tenant_snap.base_event_fallbacks, 1);
        assert_eq!(tenant_snap.unmapped_key_spike_events, 3);
        assert!(tenant_snap.novel_unmapped_keys.contains(&"novel_k".to_string()));
        assert_eq!(tenant_snap.unmapped_key_spike_samples.len(), 3);
        assert_eq!(tenant_snap.fallback_samples.len(), 1);

        // P0-08: global snapshot keeps exact aggregate counts with ZERO tenant strings.
        let global_snap = reg
            .drift_snapshot("batch_drift_test")
            .expect("global drift snapshot");
        assert_eq!(global_snap.total_events, 24);
        assert_eq!(global_snap.base_event_fallbacks, 1);
        assert_eq!(global_snap.unmapped_key_spike_events, 3);
        assert!(global_snap.novel_unmapped_keys.is_empty());
        assert!(global_snap.unmapped_key_spike_samples.is_empty());
        assert!(global_snap.fallback_samples.is_empty());

        // Verify `vrl_into_json` still shrinks genuinely oversized slice slack while preserving
        // normal non-exact-capacity strings without panic or truncation.
        let mut big = Vec::with_capacity(4096);
        big.extend_from_slice(b"short");
        let small_json = vrl_into_json(VrlValue::Bytes(big.into()));
        let JsonValue::String(s) = small_json else {
            panic!("expected string");
        };
        assert_eq!(s, "short");
        assert!(s.capacity() < 512, "huge slack should still shrink, cap={}", s.capacity());
    }

    #[test]
    fn nan_6433_hint_unresolved_fallback_records_unmatched_and_drifted_in_shape_catalog() {
        use crate::ingest::SampleMode;

        let tmp = tempfile::tempdir().unwrap();
        let sysmon_dir = tmp.path().join("windows_sysmon");
        let syslog_dir = tmp.path().join("syslog");
        std::fs::create_dir_all(&sysmon_dir).unwrap();
        std::fs::create_dir_all(&syslog_dir).unwrap();

        std::fs::write(
            sysmon_dir.join("parser.yaml"),
            r#"
name: windows_sysmon_ocsf
ocsf_version: "1.10.0"
match_values:
  - windows_sysmon
parser_vrl: |
  p = parse_json!(.message)
  . = {
    "class_uid": 1007,
    "category_uid": 1,
    "activity_id": 1,
    "type_uid": 100701,
    "time": 1797900000000,
    "message": to_string(p.event_id) ?? "sysmon",
    "metadata": { "version": "1.10.0", "log_source": "windows_sysmon" }
  }
"#,
        )
        .unwrap();

        std::fs::write(
            syslog_dir.join("parser.yaml"),
            r#"
name: syslog_ocsf
ocsf_version: "1.10.0"
match_values:
  - syslog
parser_vrl: |
  . = {
    "class_uid": 6003,
    "category_uid": 6,
    "activity_id": 1,
    "type_uid": 600301,
    "time": 1797900000000,
    "message": to_string(.message) ?? "",
    "metadata": { "version": "1.10.0", "log_source": "syslog" }
  }
"#,
        )
        .unwrap();

        let (reg, rep) = ParserRegistry::load_from_dir(tmp.path()).unwrap();
        assert_eq!(rep.compiled_ok, 2);
        let now_ms = 1_797_900_000_000i64;

        let sysmon_raw = r#"{"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","event_id":1,"event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","ProcessGuid":"{1234}"}}"#;
        let syslog_raw = "<134>Dec 22 10:15:00 pve-01 pvedaemon[1234]: <root@pam> successful auth for user 'root@pam'";

        // 1. Single-event path: unresolved explicit hint falls back to `windows_sysmon_ocsf` and
        //    emits NON-ZERO `class_uid = 1007`. SourceShapeCatalog MUST still record the shape as
        //    BOTH `unmatched` and `drifted` under the caller's explicit `custom_edr_feed` slug.
        let rec_fb = reg.parse_raw_for_tenant("tenant-a", Some("custom_edr_feed"), sysmon_raw, now_ms, 0);
        assert_eq!(rec_fb.class_uid, 1007);
        assert_eq!(rec_fb.source_type, "custom_edr_feed");
        assert_eq!(
            rec_fb.payload["unmapped"]["nano_parser_fallback_reason"].as_str(),
            Some("hint_unresolved_fallback")
        );

        let all_fb = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "custom_edr_feed",
            SampleMode::All,
            10,
        );
        assert_eq!(all_fb.total_shapes_seen, 1);
        assert_eq!(
            all_fb.unmatched_shapes_seen, 1,
            "hint_unresolved_fallback must mark shape unmatched even with non-zero class_uid"
        );
        assert_eq!(all_fb.shapes.len(), 1);
        assert_eq!(all_fb.shapes[0].unmatched_count, 1);
        assert_eq!(all_fb.shapes[0].drifted_count, 1);
        assert_eq!(all_fb.samples, vec![sysmon_raw.to_string()]);

        let unmatched_fb = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "custom_edr_feed",
            SampleMode::Unmatched,
            10,
        );
        assert_eq!(unmatched_fb.unmatched_shapes_seen, 1);
        assert_eq!(unmatched_fb.samples, vec![sysmon_raw.to_string()]);

        let drifted_fb = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "custom_edr_feed",
            SampleMode::Drifted,
            10,
        );
        assert_eq!(drifted_fb.shapes.len(), 1);
        assert_eq!(drifted_fb.shapes[0].drifted_count, 1);
        assert_eq!(drifted_fb.samples, vec![sysmon_raw.to_string()]);

        // Tenant isolation: another tenant sees 0 unmatched shapes for `custom_edr_feed`.
        let other_tenant = reg.shape_catalog().sample_stratified(
            "tenant-b",
            "custom_edr_feed",
            SampleMode::All,
            10,
        );
        assert_eq!(other_tenant.total_shapes_seen, 0);
        assert_eq!(other_tenant.unmatched_shapes_seen, 0);

        // 2. Batch path (`ParseBatchContext`): unresolved explicit hint `proxmox_journald` falls
        //    back to `syslog_ocsf` (non-zero `class_uid = 6003`) and MUST likewise record
        //    `unmatched_count >= 1` and `drifted_count >= 1` in `shape_catalog`.
        {
            let mut batch = reg.start_parse_batch("tenant-a");
            let rec_batch = batch
                .try_parse_raw_untrusted_outcome(
                    Some("proxmox_journald"),
                    syslog_raw,
                    None,
                    now_ms,
                    0,
                )
                .unwrap()
                .unwrap();
            assert_eq!(rec_batch.class_uid, 6003);
            assert_eq!(rec_batch.source_type, "proxmox_journald");
            assert_eq!(
                rec_batch.payload["unmapped"]["nano_parser_fallback_reason"].as_str(),
                Some("hint_unresolved_fallback")
            );
            batch.flush();
        }
        let batch_unmatched = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "proxmox_journald",
            SampleMode::Unmatched,
            10,
        );
        assert_eq!(batch_unmatched.total_shapes_seen, 1);
        assert_eq!(batch_unmatched.unmatched_shapes_seen, 1);
        assert_eq!(batch_unmatched.shapes[0].unmatched_count, 1);
        assert_eq!(batch_unmatched.shapes[0].drifted_count, 1);
        assert_eq!(batch_unmatched.samples, vec![syslog_raw.to_string()]);

        // 3. Happy path (direct hint match) and generic hint auto-classification MUST NOT be
        //    marked unmatched or drifted when emitting non-zero `class_uid`.
        let rec_happy = reg.parse_raw_for_tenant("tenant-a", Some("windows_sysmon"), sysmon_raw, now_ms, 0);
        assert_eq!(rec_happy.class_uid, 1007);
        let happy_cat = reg.shape_catalog().sample_stratified(
            "tenant-a",
            "windows_sysmon",
            SampleMode::All,
            10,
        );
        assert_eq!(happy_cat.total_shapes_seen, 1);
        assert_eq!(happy_cat.unmatched_shapes_seen, 0);
        assert_eq!(happy_cat.shapes[0].unmatched_count, 0);
        assert_eq!(happy_cat.shapes[0].drifted_count, 0);

        let rec_generic = reg.parse_raw_for_tenant("tenant-a", Some("generic"), syslog_raw, now_ms, 0);
        assert_eq!(rec_generic.class_uid, 6003);
        let generic_cat = reg.shape_catalog().sample_stratified(
            "tenant-a",
            &rec_generic.source_type,
            SampleMode::All,
            10,
        );
        assert_eq!(generic_cat.total_shapes_seen, 1);
        assert_eq!(generic_cat.unmatched_shapes_seen, 0);
        assert_eq!(generic_cat.shapes[0].unmatched_count, 0);
        assert_eq!(generic_cat.shapes[0].drifted_count, 0);
    }
}
