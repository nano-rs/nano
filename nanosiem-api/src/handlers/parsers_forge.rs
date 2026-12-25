// SPDX-License-Identifier: AGPL-3.0-or-later

//! Autonomous OCSF 1.10.0 Parser Forge API handlers (`NAN-6021` / `NAN-6098`).
//!
//! Exposes authenticated, RBAC-protected endpoints under `/api/parsers/forge/*`:
//! - `POST   /api/parsers/forge/profile`          (`parsers:view`)
//! - `POST   /api/parsers/forge/synth`            (`parsers:create`, plus `parsers:edit` when `promote: true`)
//! - `POST   /api/parsers/forge/validate`         (`parsers:view`)
//! - `POST   /api/parsers/forge/promote`          (`parsers:edit` — direct 5-Gate promotion without LLM)
//! - `POST   /api/parsers/forge/repair`           (`parsers:edit`)
//! - `GET    /api/parsers/forge/status`           (`parsers:view` — multi-node merged drift/quarantine + PG registry)
//! - `GET    /api/parsers/forge/{name}/revisions` (`parsers:view` — immutable PG revision history)
//! - `POST   /api/parsers/forge/{name}/rollback`  (`parsers:edit` — PG-persisted rollback + ingest fan-out)
//! - `PATCH  /api/parsers/forge/{name}/status`    (`parsers:edit` — active/disabled toggle in PG + ingest notify)
//! - `DELETE /api/parsers/forge/{name}`           (`parsers:edit` — archives deletion marker, removes active row, notifies ingest)
//!
//! Postgres-first durability (`NAN-6098`):
//! - Every live promotion, drift repair promotion, rollback, status toggle, and deletion commits
//!   to PostgreSQL (`forged_parsers` + immutable `forged_parser_revisions`) inside a transaction
//!   BEFORE fanning out syncs to all configured ingest nodes, returning structured per-node
//!   `synced_nodes` / `failed_nodes` and always emitting an audit log entry.

use async_trait::async_trait;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use nano_spool::ingest::forge_control::FORGE_REVISION_HEADER;
use nano_spool::ingest::DriftPolicy;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::{permissions, ScopeSet};
use nanosiem_core::log_sources::{
    LogSource, LogSourceRepositoryError, LogSourceService, LogSourceServiceError,
};
use ocsf_forge::backend::{AutoBackend, DeterministicBackend, SynthesisBackend};
use ocsf_forge::cegis::{parse_parser_yaml, ForgeConfig, ForgeEngine};
use ocsf_forge::contract::OcsfContract;
use ocsf_forge::ir::{ActivityRule, BranchSpec, FramingSpec, OcsfParserIr, RouterSpec};
use ocsf_forge::profiler::profile_samples;
use ocsf_forge::types::FeedProfile;
use ocsf_forge::verifier::{
    clamp_min_entity_coverage, compile_vrl_safe, execute_vrl_on_sample,
    DEFAULT_MIN_ENTITY_COVERAGE,
};
use ocsf_forge::vrl_compiler::{
    compile_ir_to_vrl_with_contract, compile_ir_to_vrl_with_metrics,
    recommended_embedded_golden_cap,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::backparse_jobs::{
    dedupe_source_types, run_fast_recent_backparse, BackparseJobRegistry, BackparseSummary,
    DEFAULT_FAST_BACKPARSE_MAX_ROWS, DEFAULT_FAST_BACKPARSE_WINDOW_MINS,
};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

const MAX_FORGE_SAMPLES: usize = 500;
const MAX_FORGE_SAMPLE_BYTES: usize = 64 * 1024;
const MAX_FORGE_TOTAL_BYTES: usize = 1024 * 1024;
const MAX_PARSER_YAML_BYTES: usize = 512 * 1024;
const MAX_MERGED_DRIFT_SAMPLES: usize = 50;
const MAX_MERGED_QUARANTINE_SAMPLES: usize = 20;
pub(crate) const PROXY_FAST_TIMEOUT_SECS: u64 = 20;
// Multi-branch IR promotion executes full 5-Gate + golden verification + hot-swap on ingest;
// allow 90s so large multi-branch parsers never time out at the 20s control-plane fast timeout
// (unreachable nodes still fail fast on TCP connect refusal).
const PROXY_PROMOTE_TIMEOUT_SECS: u64 = 90;
// Carbon-19 P1-3: match `FORGE_SYNTH_TIMEOUT_SECS` (180s) + 5s transport headroom so
// proxied multi-round synth/repair never times out prematurely at 120s.
const PROXY_SYNTH_TIMEOUT_SECS: u64 = 185;
/// Maximum concurrent in-process Parser Forge LLM syntheses / drift repairs (B11).
const MAX_CONCURRENT_FORGE_SYNTHS: usize = 4;
/// Maximum time (milliseconds) a caller waits for a concurrency slot before returning HTTP 429 (B11).
const FORGE_SYNTH_QUEUE_WAIT_MS: u64 = 5_000;
/// Overall wall-clock timeout (seconds) for an in-process Parser Forge synthesis/repair run (B11).
const FORGE_SYNTH_TIMEOUT_SECS: u64 = 180;

fn forge_synth_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_FORGE_SYNTHS))
}

async fn acquire_forge_synth_permit_with_wait(
    sem: &tokio::sync::Semaphore,
    wait: Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    tokio::time::timeout(wait, sem.acquire())
        .await
        .map_err(|_| {
            ApiError::TooManyRequests(format!(
                "too many concurrent parser forge syntheses in progress (max {MAX_CONCURRENT_FORGE_SYNTHS}); retry shortly"
            ))
        })?
        .map_err(|_| {
            ApiError::ServiceUnavailable("parser forge concurrency limiter closed".to_string())
        })
}

/// Environment variable holding the shared secret required by `nanostore` `/internal/*` endpoints.
pub const INTERNAL_CONTROL_TOKEN_ENV: &str = "NANO_INTERNAL_CONTROL_TOKEN";
/// HTTP header carrying [`INTERNAL_CONTROL_TOKEN_ENV`] on outbound internal control-plane requests.
pub const INTERNAL_CONTROL_TOKEN_HEADER: &str = "X-Nano-Internal-Token";
/// Default local ingest origin when `NANO_OCSF_DATA_DIR` is enabled without explicit ingest URLs.
pub const DEFAULT_NANO_OCSF_INGEST_BASE_URL: &str = "http://127.0.0.1:18080";

/// Audit action emitted on every external LLM Parser Forge synthesis/repair invocation (even when `promote: false`).
pub const PARSER_FORGE_SYNTHESIZED: &str = "parser_forge_synthesized";
/// Audit action emitted when Parser Forge promotes a newly synthesized or edited parser live.
pub const PARSER_FORGE_PROMOTED: &str = "parser_forge_promoted";
/// Audit action emitted when Parser Forge promotes a drift-repaired v2 parser live.
pub const PARSER_FORGE_REPAIRED: &str = "parser_forge_repaired";
/// Audit action emitted when Parser Forge rolls a parser back to a prior revision.
pub const PARSER_FORGE_ROLLED_BACK: &str = "parser_forge_rolled_back";
/// Audit action emitted when Parser Forge toggles a parser's active/disabled status.
pub const PARSER_FORGE_STATUS_UPDATED: &str = "parser_forge_status_updated";
/// Audit action emitted when Parser Forge deletes an active parser (archiving a final marker).
pub const PARSER_FORGE_DELETED: &str = "parser_forge_deleted";
/// Audit action emitted when dynamic Forge Profiles are synced or hot-reloaded (`NAN-6107`).
pub const PARSER_FORGE_PROFILES_SYNCED: &str = "parser_forge_profiles_synced";

const MAX_REMOTE_PROFILES_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const ENV_FORGE_PROFILES_URL: &str = "NANO_FORGE_PROFILES_URL";

// =============================================================================
// Request / Response Types
// =============================================================================

/// Request body for `POST /api/parsers/forge/compile-ir`.
///
/// Deterministically compiles an analyst-edited declarative `OcsfParserIr` (JSON or human-friendly
/// Easy Mode `recipe_yaml`) into `parser_vrl` + `parser.yaml`, runs 5-Gate verification, and
/// returns side-by-side normalized OCSF sample previews.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeCompileIrRequest {
    /// Declarative `OcsfParserIr` JSON payload (used when `recipe_yaml` is omitted).
    #[serde(default)]
    pub ir: Option<Value>,
    /// Concise Easy Mode Recipe YAML (takes precedence over `ir` when non-empty).
    #[serde(default)]
    pub recipe_yaml: Option<String>,
    /// Raw sample log lines to preview and verify against (1..=500; falls back to IR goldens).
    #[serde(default)]
    pub samples: Vec<String>,
    /// Enable automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) during verification, preview, and in the emitted `parser.yaml`.
    #[serde(default = "default_compile_ir_auto_normalize")]
    pub ocsf_auto_normalize: bool,
    /// Optional Gate-5 entity coverage floor (clamped to `[0.55, 1.0]`, default `0.55`).
    #[serde(default)]
    pub min_entity_coverage: Option<f64>,
}

fn default_compile_ir_auto_normalize() -> bool {
    true
}

/// Query parameters for `GET /api/parsers/forge/schema`.
#[derive(Debug, Clone, Default, Deserialize, utoipa::IntoParams)]
pub struct ParsersForgeSchemaQuery {
    /// When set, return bindable OCSF leaf field paths and valid activities for this `class_uid`.
    #[serde(default)]
    pub class_uid: Option<u32>,
}

/// Request body for `POST /api/parsers/forge/profile`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeProfileRequest {
    /// Raw log sample lines to profile (1..=500).
    pub samples: Vec<String>,
}

fn default_backparse_recent() -> bool {
    true
}

/// Request body for `POST /api/parsers/forge/synth`.
///
/// Tenant scope is derived strictly server-side from `AuthContext` (never client-supplied).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeSynthRequest {
    /// Raw log sample lines to synthesize from (1..=500).
    pub samples: Vec<String>,
    /// Optional vendor/source hint (e.g. `conduit_proxy`, `acme_fw`).
    #[serde(default)]
    pub source_hint: Option<String>,
    /// Optional structural fingerprint to promote on live ingest.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// When `true`, persist + `< 1 ms` `ArcSwap` hot-swap live on every configured ingest node
    /// (requires `parsers:edit`; refused if any of the 5 Gates fail).
    #[serde(default)]
    pub promote: bool,
    /// Optional synthesis provider override (`offline` | `auto` | `melod` | `ollama` | `openai` | `anthropic` | `gemini`).
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional CEGIS repair-round limit (1..=8).
    #[serde(default)]
    pub max_rounds: Option<usize>,
    /// Optional target Log Source ID (`lsrc_...` TypeID or UUID) to auto-activate upon promotion.
    #[serde(default)]
    pub log_source_id: Option<String>,
    /// When `true` (default), immediately back-parse the last 20 minutes of unparsed (`class_uid = 0`)
    /// events for this source after live promotion succeeds.
    #[serde(default = "default_backparse_recent")]
    pub backparse_recent: bool,
    /// When `true`, also enqueue a slow-lane background job to back-parse all older historical
    /// unparsed (`class_uid = 0`) segments for this source.
    #[serde(default)]
    pub backparse_all_historical: bool,
}

/// Request body for `POST /api/parsers/forge/validate`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeValidateRequest {
    /// Full `parser.yaml` document to verify through all 5 Gates + golden assertions.
    pub parser_yaml: String,
    /// Optional holdout samples (defaults to embedded golden `samples:` in `parser_yaml`).
    #[serde(default)]
    pub samples: Vec<String>,
    /// Optional Gate-5 entity coverage floor (clamped to `[0.55, 1.0]`, default `0.55`).
    #[serde(default)]
    pub min_entity_coverage: Option<f64>,
    /// Privileged opt-in allowing hand-written raw VRL without declarative `ir:` (honored ONLY
    /// for unrestricted platform-global admins; still strictly sandboxed by `compile_vrl_safe`).
    #[serde(default)]
    pub allow_raw_vrl: bool,
}

/// Request body for `POST /api/parsers/forge/promote`.
///
/// Directly validates (full 5-Gate + embedded `ir:` + goldens), persists to Postgres, and fans
/// out a pre-synthesized or operator-edited `parser.yaml` without invoking an LLM.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgePromoteRequest {
    /// Validated or operator-edited `parser.yaml` document.
    #[serde(alias = "parser_yaml")]
    pub yaml: String,
    /// Optional vendor/source hint.
    #[serde(default)]
    pub source_hint: Option<String>,
    /// Optional structural fingerprint to bind on live ingest.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Optional audit/revision change reason (defaults to `"direct promote"`).
    #[serde(default)]
    pub change_reason: Option<String>,
    /// Optional holdout samples (defaults to embedded golden `samples:` in `yaml`).
    #[serde(default)]
    pub samples: Vec<String>,
    /// Optional Gate-5 entity coverage floor (clamped to `[0.55, 1.0]`, default `0.55`).
    #[serde(default)]
    pub min_entity_coverage: Option<f64>,
    /// Optional target Log Source ID (`lsrc_...` TypeID or UUID) to auto-activate upon promotion.
    #[serde(default)]
    pub log_source_id: Option<String>,
    /// Privileged opt-in allowing hand-written raw VRL without declarative `ir:` (honored ONLY
    /// for unrestricted platform-global admins; still strictly sandboxed by `compile_vrl_safe`).
    #[serde(default)]
    pub allow_raw_vrl: bool,
    /// When `true` (default), immediately back-parse the last 20 minutes of unparsed (`class_uid = 0`)
    /// events for this source after live promotion succeeds.
    #[serde(default = "default_backparse_recent")]
    pub backparse_recent: bool,
    /// When `true`, also enqueue a slow-lane background job to back-parse all older historical
    /// unparsed (`class_uid = 0`) segments for this source.
    #[serde(default)]
    pub backparse_all_historical: bool,
}

/// Request body for `POST /api/parsers/forge/repair`.
///
/// Tenant scope is derived strictly server-side from `AuthContext` (never client-supplied).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeRepairRequest {
    /// Existing `parser.yaml` carrying historical golden `samples:` (optional when `parser_name` is
    /// resolved from Postgres or on the live ingest server).
    #[serde(default)]
    pub existing_yaml: Option<String>,
    /// Auto-forged parser name tracked in Postgres or on the live ingest server.
    #[serde(default)]
    pub parser_name: Option<String>,
    /// Newly drifted raw log samples (optional on live ingest when buffered drift samples exist
    /// across any configured ingest node).
    #[serde(default)]
    pub drifted_samples: Vec<String>,
    /// Optional structural fingerprint to bind alongside historical fingerprints.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// When `true`, hot-swap + persist v2 IF AND ONLY IF golden regression + 5-Gate pass.
    #[serde(default)]
    pub promote: bool,
    /// Optional synthesis provider override.
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional CEGIS repair-round limit (1..=8).
    #[serde(default)]
    pub max_rounds: Option<usize>,
    /// Explicit global built-in parser override flag (`NEW-P0-1`).
    ///
    /// ALWAYS forced `false` for tenant-scoped, source-restricted, or non-admin
    /// callers. Honored as `true` ONLY for explicit unrestricted platform-global
    /// administrators so tenant callers can never overwrite global built-in parsers.
    #[serde(default)]
    pub allow_global_builtin_override: bool,
}

/// Request body for `POST /api/parsers/forge/{name}/rollback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeRollbackRequest {
    /// Target historical revision to restore. Defaults to `current_revision - 1` when omitted.
    #[serde(default)]
    pub revision: Option<i32>,
    /// Optional change reason override (defaults to `"rollback to v{revision}"`).
    #[serde(default)]
    pub change_reason: Option<String>,
}

/// Request body for `PATCH /api/parsers/forge/{name}/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeStatusUpdateRequest {
    /// Target status: `"active"` or `"disabled"`.
    pub status: String,
}

/// Request body for `POST /api/parsers/forge/profiles/sync` (`NAN-6107`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeProfilesSyncRequest {
    /// Optional remote URL: GitHub repository (`https://github.com/<owner>/<repo>`) or JSON/YAML
    /// bundle endpoint (`https://app.nano.rs/...`). When omitted and `NANO_FORGE_PROFILES_URL`
    /// is unset, performs an air-gap-safe hot-reload of local drop-in and cached profiles.
    #[serde(default)]
    pub url: Option<String>,
    /// Optional Git branch or ref for GitHub repository sync (defaults to `"main"`).
    #[serde(default)]
    pub branch: Option<String>,
    /// Optional subdirectory inside a GitHub repository (defaults to `"profiles"`).
    #[serde(default)]
    pub path: Option<String>,
    /// When `true`, skip remote network fetch and hot-reload only local + cached profiles.
    #[serde(default)]
    pub local_only: Option<bool>,
}

/// Structured per-node sync failure reported during multi-node ingest fan-out.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct NodeSyncFailure {
    /// Ingest node base URL that failed to apply the update.
    pub node: String,
    /// Upstream HTTP status code when the node responded with a non-2xx status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Human-readable error detail for operator remediation/reconciliation.
    pub error: String,
}

/// Summary of a Postgres-persisted forged parser returned by `GET /api/parsers/forge/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PersistedForgedParserSummary {
    pub name: String,
    pub parser_name: String,
    pub tenant_id: String,
    pub current_revision: i32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Single immutable revision record returned by `GET /api/parsers/forge/{name}/revisions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgedParserRevisionItem {
    pub revision: i32,
    pub change_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub yaml_body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samples_count: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_json: Option<Value>,
    /// Persisted privileged raw-VRL authorization snapshot (not exposed in public OpenAPI schema;
    /// honored on rollback/hydration only when persisted as `true`).
    #[serde(skip)]
    pub allow_raw_vrl: bool,
}

/// Response body for `GET /api/parsers/forge/{name}/revisions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgedParserRevisionsResponse {
    pub parser_name: String,
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub revisions: Vec<ForgedParserRevisionItem>,
}

/// Generic JSON envelope schema used in OpenAPI documentation for rich `ocsf-forge` payloads.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ParsersForgeJsonResponse {
    #[serde(flatten)]
    pub payload: Value,
}

// =============================================================================
// Postgres Durable Forged Parser Registry Store (NAN-6098)
// =============================================================================

/// Maximum number of structural fingerprints persisted per forged parser revision (`P1-09`).
pub const MAX_PERSISTED_PARSER_FINGERPRINTS: usize = 64;

/// Canonicalize a forged parser name identically to `nano/spool`'s ingest registry
/// (`sanitized_parser_name`: e.g., `acme.vpn_ocsf` -> `acme_vpn_ocsf`) so API, Postgres,
/// and ingest HPA replicas always compare one canonical key (`P1-09`).
pub(crate) fn canonical_forged_parser_name(raw: &str) -> Option<String> {
    nano_spool::ingest::forge_bridge::sanitized_parser_name(raw)
}

/// Merge, deduplicate, and bound structural fingerprints from prior revisions, explicit inputs,
/// raw samples, and embedded YAML golden samples (`P1-09`).
pub(crate) fn collect_bounded_fingerprints(
    existing: &[String],
    extra: &[String],
    primary: Option<&str>,
    samples: &[String],
    parser_yaml: Option<&str>,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for fp in existing
        .iter()
        .chain(extra.iter())
        .map(String::as_str)
        .chain(primary)
    {
        let t = fp.trim();
        if !t.is_empty() {
            set.insert(t.to_string());
        }
    }
    for s in samples {
        let t = s.trim();
        if !t.is_empty() {
            set.insert(nano_spool::ingest::structural_fingerprint(t));
        }
    }
    if let Some(yaml) = parser_yaml {
        if let Ok(parsed) = parse_parser_yaml(yaml) {
            for g in &parsed.golden_samples {
                let t = g.raw.trim();
                if !t.is_empty() {
                    set.insert(nano_spool::ingest::structural_fingerprint(t));
                }
            }
        }
    }
    set.into_iter()
        .take(MAX_PERSISTED_PARSER_FINGERPRINTS)
        .collect()
}

/// Expected pre-lock row state for automatic/background upserts (`P1-08`) and GDPR-safe
/// rollbacks (`P0-09`), checked atomically under the database advisory lock so an in-flight
/// auto-heal can NEVER undo an operator disable or overwrite a newer revision, and a paused
/// rollback can NEVER re-promote pre-GDPR-scrub historical YAML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExpectedForgeRowState {
    /// Insert-only: row MUST NOT exist when the DB lock is acquired.
    MustNotExist,
    /// Update-only: row MUST still exist with matching revision, status, and YAML SHA-256.
    MustMatch {
        expected_revision: i32,
        expected_status: String,
        expected_yaml_sha256: String,
    },
    /// P0-09: Rollback guard — under the canonical `(tenant_id, canonical_name)` advisory lock,
    /// verify BOTH the current `forged_parsers` row state AND the live `forged_parser_revisions`
    /// source row's YAML SHA-256 before promoting the rolled-back revision.
    RollbackFromRevision {
        source_revision: i32,
        expected_source_yaml_sha256: String,
        expected_current: Option<(i32, String, String)>,
    },
}

pub(crate) fn check_expected_forge_row_state(
    expected: &ExpectedForgeRowState,
    existing: Option<&ForgedParserRecord>,
    parser_name: &str,
) -> Result<(), ApiError> {
    match (expected, existing) {
        (ExpectedForgeRowState::MustNotExist, None) => Ok(()),
        (ExpectedForgeRowState::MustNotExist, Some(cur)) => Err(ApiError::Conflict(format!(
            "stale auto-heal aborted for `{parser_name}`: parser was created concurrently (rev {}, status `{}`)",
            cur.current_revision, cur.status
        ))),
        (ExpectedForgeRowState::MustMatch { .. }, None) => Err(ApiError::Conflict(format!(
            "stale auto-heal aborted for `{parser_name}`: parser was deleted concurrently"
        ))),
        (
            ExpectedForgeRowState::MustMatch {
                expected_revision,
                expected_status,
                expected_yaml_sha256,
            },
            Some(cur),
        ) => {
            let cur_sha = sha256_bytes_to_hex(&yaml_content_sha256(&cur.yaml_body));
            if cur.current_revision != *expected_revision
                || !cur.status.eq_ignore_ascii_case(expected_status)
                || cur_sha != *expected_yaml_sha256
            {
                return Err(ApiError::Conflict(format!(
                    "stale auto-heal aborted for `{parser_name}`: expected rev {expected_revision} status `{expected_status}`, found rev {} status `{}`",
                    cur.current_revision, cur.status
                )));
            }
            Ok(())
        }
        (
            ExpectedForgeRowState::RollbackFromRevision {
                expected_current: None,
                ..
            },
            None,
        ) => Ok(()),
        (
            ExpectedForgeRowState::RollbackFromRevision {
                expected_current: None,
                ..
            },
            Some(cur),
        ) => Err(ApiError::Conflict(format!(
            "stale rollback aborted for `{parser_name}`: parser was created concurrently (rev {}, status `{}`)",
            cur.current_revision, cur.status
        ))),
        (
            ExpectedForgeRowState::RollbackFromRevision {
                expected_current: Some(_),
                ..
            },
            None,
        ) => Err(ApiError::Conflict(format!(
            "stale rollback aborted for `{parser_name}`: parser was deleted concurrently"
        ))),
        (
            ExpectedForgeRowState::RollbackFromRevision {
                expected_current: Some((expected_revision, expected_status, expected_yaml_sha256)),
                ..
            },
            Some(cur),
        ) => {
            let cur_sha = sha256_bytes_to_hex(&yaml_content_sha256(&cur.yaml_body));
            if cur.current_revision != *expected_revision
                || !cur.status.eq_ignore_ascii_case(expected_status)
                || cur_sha != *expected_yaml_sha256
            {
                return Err(ApiError::Conflict(format!(
                    "stale rollback aborted for `{parser_name}`: current state changed concurrently (expected rev {expected_revision} status `{expected_status}`, found rev {} status `{}`)",
                    cur.current_revision, cur.status
                )));
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ForgedParserRecord {
    pub tenant_id: String,
    pub name: String,
    pub current_revision: i32,
    pub status: String,
    pub yaml_body: String,
    pub ir_json: Option<Value>,
    pub fingerprint: Option<String>,
    /// Bounded multi-shape structural fingerprint set bound to this revision (`P1-09`).
    pub fingerprints: Vec<String>,
    pub source_hint: Option<String>,
    pub log_source_id: Option<Uuid>,
    /// True when this row is an authorized tenant-scoped repair override of a global built-in
    /// parser; reconciliation & compensation pass `is_repair = true` so restarted ingest nodes
    /// accept it instead of rejecting with HTTP 422 `builtin_collision`.
    pub is_builtin_override: bool,
    /// True ONLY when this revision was promoted by an unrestricted platform-global admin with
    /// explicit `allow_raw_vrl = true` (hand-written VRL without declarative `ir:`). Persisted
    /// in PostgreSQL (`forged_parsers.allow_raw_vrl`, migration 438) so reconciliation and cold
    /// HPA hydration honor raw VRL solely for authorized rows.
    pub allow_raw_vrl: bool,
    pub updated_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub(crate) struct DeletedForgedParserRecord {
    pub tenant_id: String,
    pub name: String,
    pub previous_revision: i32,
    pub archived_revision: i32,
}

#[derive(Debug, Clone)]
pub(crate) struct UpsertForgedParserInput<'a> {
    pub tenant_id: &'a str,
    pub name: &'a str,
    pub yaml_body: &'a str,
    pub ir_json: Option<&'a Value>,
    pub fingerprint: Option<&'a str>,
    pub fingerprints: &'a [String],
    pub source_hint: Option<&'a str>,
    pub log_source_id: Option<Uuid>,
    pub is_builtin_override: bool,
    pub allow_raw_vrl: bool,
    pub samples_count: Option<i32>,
    pub verification_json: Option<&'a Value>,
    pub change_reason: &'a str,
    pub actor: Option<&'a str>,
    /// Optional atomic pre-lock CAS guard for background auto-heal (`P1-08`).
    pub expected_state: Option<ExpectedForgeRowState>,
}

#[async_trait]
pub(crate) trait ForgeRegistryStore: Send + Sync {
    async fn upsert_parser_revision(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError>;

    /// Persist a new revision whose `fingerprints` set EXACTLY replaces prior bindings rather than
    /// unioning with the current head revision (used by rollback so rolling back v2 -> v1 restores
    /// v1's exact historical fingerprint set without retaining v2's added shapes, `P1-09`).
    async fn upsert_parser_revision_exact_fingerprints(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError> {
        self.upsert_parser_revision(input).await
    }

    async fn list_parsers(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistedForgedParserSummary>, ApiError>;

    async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError>;

    async fn get_parser(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<Option<ForgedParserRecord>, ApiError>;

    async fn list_revisions(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Result<Vec<ForgedParserRevisionItem>, ApiError>;

    async fn get_revision(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: i32,
    ) -> Result<Option<ForgedParserRevisionItem>, ApiError>;

    async fn set_status(
        &self,
        tenant_id: &str,
        name: &str,
        status: &str,
        actor: Option<&str>,
    ) -> Result<Option<ForgedParserRecord>, ApiError>;

    async fn delete_parser(
        &self,
        tenant_id: &str,
        name: &str,
        actor: Option<&str>,
        reason: &str,
    ) -> Result<Option<DeletedForgedParserRecord>, ApiError>;

    /// Compensate an uncommitted PG-first promotion/rollback revision when ingest fan-out fails:
    /// ONLY when the live row under the canonical lock STILL matches
    /// `(current_revision == aborted_revision AND status == 'active' AND yaml_body == expected_aborted_yaml)`,
    /// restores `prior` (or deletes the newly inserted row if `prior` is `None`) and removes
    /// `aborted_revision` from `forged_parser_revisions`. If an operator disabled or a GDPR scrub
    /// modified the row before compensation ran, aborts cleanly without touching history (`P1-08`).
    async fn revert_uncommitted_promotion(
        &self,
        tenant_id: &str,
        name: &str,
        aborted_revision: i32,
        expected_aborted_yaml: Option<&str>,
        prior: Option<&ForgedParserRecord>,
    ) -> Result<(), ApiError>;

    /// Link an already-persisted `forged_parsers` row to its canonical `log_sources.id`
    /// once activation/resolution has confirmed the target `log_sources` row exists (NAN-6107 / B9).
    async fn link_log_source_id(
        &self,
        _tenant_id: &str,
        _name: &str,
        _log_source_id: Uuid,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}

pub(crate) struct PgForgeRegistryStore<'a> {
    pool: &'a PgPool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForgedPgSchemaTier {
    /// Migration 438+ (`canonical_name`, `fingerprints`, `allow_raw_vrl`).
    V438,
    /// Migration 426..437 (`canonical_name`, `fingerprints`, without `allow_raw_vrl`).
    V426,
    /// Pre-426 legacy schema.
    Legacy,
}

impl<'a> PgForgeRegistryStore<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }
}

fn is_pg_undefined_column(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("42703")
}

fn decode_fingerprints_col(row: &sqlx::postgres::PgRow, primary: Option<&str>) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(fp) = primary.map(str::trim).filter(|s| !s.is_empty()) {
        set.insert(fp.to_string());
    }
    if let Ok(val) = row.try_get::<Value, _>("fingerprints") {
        if let Some(arr) = val.as_array() {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    set.insert(s.to_string());
                }
            }
        }
    }
    set.into_iter()
        .take(MAX_PERSISTED_PARSER_FINGERPRINTS)
        .collect()
}

fn map_forged_parser_row(row: &sqlx::postgres::PgRow) -> Result<ForgedParserRecord, ApiError> {
    let map_err = |e: sqlx::Error| ApiError::DatabaseError(format!("decode forged_parsers row: {e}"));
    let fingerprint: Option<String> = row.try_get("fingerprint").map_err(map_err)?;
    let fingerprints = decode_fingerprints_col(row, fingerprint.as_deref());
    Ok(ForgedParserRecord {
        tenant_id: row.try_get("tenant_id").map_err(map_err)?,
        name: row.try_get("name").map_err(map_err)?,
        current_revision: row.try_get("current_revision").map_err(map_err)?,
        status: row.try_get("status").map_err(map_err)?,
        yaml_body: row.try_get("yaml_body").map_err(map_err)?,
        ir_json: row.try_get("ir_json").map_err(map_err)?,
        fingerprint,
        fingerprints,
        source_hint: row.try_get("source_hint").map_err(map_err)?,
        log_source_id: row.try_get("log_source_id").map_err(map_err)?,
        is_builtin_override: row
            .try_get::<bool, _>("is_builtin_override")
            .unwrap_or(false),
        allow_raw_vrl: row.try_get::<bool, _>("allow_raw_vrl").unwrap_or(false),
        updated_by: row.try_get("updated_by").map_err(map_err)?,
        created_at: row.try_get("created_at").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

/// Acquire the shared canonical per-`(tenant_id, canonical_name)` PostgreSQL transaction advisory
/// lock used by EVERY `forged_parsers` mutator (`upsert_parser_revision`, `set_status`,
/// `delete_parser`, `revert_uncommitted_promotion`, `link_log_source_id`, and
/// `scrub_forged_parser_artifacts_for_gdpr`) so dotted/canonical aliases, operator disables,
/// auto-heal repairs, and GDPR scrubs serialize strictly without lost updates (`P1-08`, `NEW-P1-02`).
async fn acquire_pg_forged_parser_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    parser_name: &str,
) -> Result<String, ApiError> {
    let canonical = canonical_forged_parser_name(parser_name)
        .unwrap_or_else(|| parser_name.trim().to_ascii_lowercase());
    let tenant_lc = tenant_id.trim().to_ascii_lowercase();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
        .bind(&tenant_lc)
        .bind(&canonical)
        .execute(&mut **tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("lock forged parser key: {e}")))?;
    Ok(canonical)
}

fn scrub_json_strings_value(
    val: &mut Value,
    scrub: &(dyn Fn(&mut String) -> bool + Send + Sync),
) -> bool {
    let mut changed = false;
    match val {
        Value::String(s) => {
            if scrub(s) {
                changed = true;
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if scrub_json_strings_value(item, scrub) {
                    changed = true;
                }
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                if scrub_json_strings_value(v, scrub) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

fn sanitize_verification_json_opt(val: Option<&Value>) -> Option<Value> {
    val.map(ocsf_forge::types::sanitize_verification_json_for_persistence)
}

/// P0-09 Part A + NEW-P1-02: GDPR scrub helper for PostgreSQL `forged_parsers` AND all historical
/// rows in `forged_parser_revisions` for `tenant_id`.
///
/// - Acquires the shared canonical per-`(tenant_id, canonical_name)` PostgreSQL advisory lock
///   AND `FOR UPDATE` row lock before scrubbing.
/// - Conditions `forged_parsers` UPDATE on `(current_revision, yaml_body)` and retries on conflict
///   so a concurrent promotion of revision B can NEVER be silently rolled back to sanitized revision A!
/// - Scrubs `yaml_body`, `ir_json`, AND `verification_json` (dropping `parsed_samples` /
///   `sample_outputs` / `raw_samples` / `counterexample_diff` and redacting remaining strings)
///   across BOTH active/disabled `forged_parsers` AND ALL `forged_parser_revisions` (including
///   archived revisions of deleted parsers!).
pub async fn scrub_forged_parser_artifacts_for_gdpr(
    pool: &PgPool,
    tenant_id: &str,
    scrub: &(dyn Fn(&mut String) -> bool + Send + Sync),
) -> Result<usize, ApiError> {
    let mut scrubbed = 0usize;
    let mut active_changed = false;

    let scrub_ir_value = |ir_opt: &mut Option<Value>| -> bool {
        let Some(ir_val) = ir_opt.as_mut() else {
            return false;
        };
        let mut changed = false;
        if let Some(arr) = ir_val
            .get_mut("golden_samples")
            .and_then(Value::as_array_mut)
        {
            for item in arr.iter_mut() {
                if let Some(orig) = item
                    .get("raw")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    let mut clean = ocsf_forge::vrl_compiler::sanitize_golden_sample_raw(&orig);
                    let mut c = clean != orig;
                    if scrub(&mut clean) {
                        c = true;
                    }
                    if c {
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert("raw".to_string(), Value::String(clean));
                            changed = true;
                        }
                    }
                }
            }
        }
        if scrub_json_strings_value(ir_val, scrub) {
            changed = true;
        }
        changed
    };

    let scrub_verif_value = |verif_opt: &mut Option<Value>| -> bool {
        let Some(verif_val) = verif_opt.as_mut() else {
            return false;
        };
        ocsf_forge::types::scrub_verification_json_value(verif_val, &|s| scrub(s))
    };

    let scrub_yaml = |yaml_body: &str| -> (String, bool) {
        let (mut clean_yaml, mut yaml_changed) =
            ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(yaml_body, Some(&|s| scrub(s)))
                .unwrap_or_else(|_| {
                    let mut fallback = yaml_body.to_string();
                    let c = scrub(&mut fallback);
                    (fallback, c)
                });
        if scrub(&mut clean_yaml) {
            yaml_changed = true;
        }
        (clean_yaml, yaml_changed)
    };

    let scrub_opt_str = |opt: &mut Option<String>| -> bool {
        let Some(val) = opt.as_mut() else {
            return false;
        };
        scrub(val)
    };

    let scrub_fp_array = |fps_opt: &mut Option<Value>| -> bool {
        let Some(val) = fps_opt.as_mut() else {
            return false;
        };
        scrub_json_strings_value(val, scrub)
    };

    // Discover all parser names in `forged_parsers` and `forged_parser_revisions` for `tenant_id`.
    let active_names: Vec<String> = match sqlx::query_scalar(
        "SELECT name FROM forged_parsers WHERE lower(tenant_id) = lower($1) ORDER BY name ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => Vec::new(),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "scan forged_parsers names for GDPR scrub: {e}"
            )));
        }
    };
    let rev_only_names: Vec<String> = match sqlx::query_scalar(
        "SELECT DISTINCT parser_name FROM forged_parser_revisions WHERE lower(tenant_id) = lower($1) ORDER BY parser_name ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => Vec::new(),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "scan forged_parser_revisions names for GDPR scrub: {e}"
            )));
        }
    };

    let mut all_names: BTreeSet<String> = active_names.into_iter().collect();
    all_names.extend(rev_only_names);

    // Process each parser under the canonical `(tenant_id, canonical_name)` advisory lock +
    // `FOR UPDATE` + CAS retry loop so active promotions and GDPR scrubs never overwrite each other.
    for name in all_names {
        const MAX_SCRUB_RETRIES: usize = 5;
        let mut completed = false;
        for _attempt in 0..MAX_SCRUB_RETRIES {
            let mut tx = pool
                .begin()
                .await
                .map_err(|e| ApiError::DatabaseError(format!("begin GDPR parser scrub tx: {e}")))?;
            let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, &name).await?;

            // 1. Lock and scrub active/disabled row in `forged_parsers` if present
            // (including legacy `fingerprint` / `fingerprints` previews, `P0-09`).
            let active_row_ext = sqlx::query(
                "SELECT current_revision, yaml_body, ir_json, fingerprint, fingerprints \
                 FROM forged_parsers \
                 WHERE lower(tenant_id) = lower($1) AND name = $2 \
                 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(&name)
            .fetch_optional(&mut *tx)
            .await;

            let (active_row, active_has_fps_col) = match active_row_ext {
                Ok(r) => (r, true),
                Err(err) if is_pg_undefined_column(&err) => {
                    tx.rollback().await.ok();
                    tx = pool.begin().await.map_err(|e| {
                        ApiError::DatabaseError(format!("begin legacy GDPR active scrub tx: {e}"))
                    })?;
                    let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, &name).await?;
                    let r = sqlx::query(
                        "SELECT current_revision, yaml_body, ir_json, fingerprint \
                         FROM forged_parsers \
                         WHERE lower(tenant_id) = lower($1) AND name = $2 \
                         FOR UPDATE",
                    )
                    .bind(tenant_id)
                    .bind(&name)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| {
                        ApiError::DatabaseError(format!(
                            "lock forged_parsers row (legacy) for GDPR scrub: {e}"
                        ))
                    })?;
                    (r, false)
                }
                Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => {
                    (None, false)
                }
                Err(e) => {
                    tx.rollback().await.ok();
                    return Err(ApiError::DatabaseError(format!(
                        "lock forged_parsers row for GDPR scrub: {e}"
                    )));
                }
            };

            let mut conflict_retry = false;
            let mut local_scrubbed = 0usize;
            let mut local_active_changed = false;

            if let Some(row) = active_row {
                let current_rev: i32 = row.try_get("current_revision").unwrap_or_default();
                let yaml_body: String = row.try_get("yaml_body").unwrap_or_default();
                let mut ir_json: Option<Value> = row.try_get("ir_json").ok().flatten();
                let mut fingerprint: Option<String> = row.try_get("fingerprint").ok().flatten();
                let mut fingerprints: Option<Value> = if active_has_fps_col {
                    row.try_get("fingerprints").ok().flatten()
                } else {
                    None
                };
                let (clean_yaml, yaml_changed) = scrub_yaml(&yaml_body);
                let ir_changed = scrub_ir_value(&mut ir_json);
                let fp_changed = scrub_opt_str(&mut fingerprint);
                let fps_changed = active_has_fps_col && scrub_fp_array(&mut fingerprints);
                if yaml_changed || ir_changed || fp_changed || fps_changed {
                    let res = if active_has_fps_col {
                        sqlx::query(
                            "UPDATE forged_parsers \
                             SET yaml_body = $3, ir_json = $4, fingerprint = $5, fingerprints = COALESCE($6, fingerprints), updated_at = NOW() \
                             WHERE lower(tenant_id) = lower($1) \
                               AND name = $2 \
                               AND current_revision = $7 \
                               AND yaml_body = $8",
                        )
                        .bind(tenant_id)
                        .bind(&name)
                        .bind(&clean_yaml)
                        .bind(ir_json.as_ref())
                        .bind(fingerprint.as_deref())
                        .bind(fingerprints.as_ref())
                        .bind(current_rev)
                        .bind(&yaml_body)
                        .execute(&mut *tx)
                        .await
                    } else {
                        sqlx::query(
                            "UPDATE forged_parsers \
                             SET yaml_body = $3, ir_json = $4, fingerprint = $5, updated_at = NOW() \
                             WHERE lower(tenant_id) = lower($1) \
                               AND name = $2 \
                               AND current_revision = $6 \
                               AND yaml_body = $7",
                        )
                        .bind(tenant_id)
                        .bind(&name)
                        .bind(&clean_yaml)
                        .bind(ir_json.as_ref())
                        .bind(fingerprint.as_deref())
                        .bind(current_rev)
                        .bind(&yaml_body)
                        .execute(&mut *tx)
                        .await
                    }
                    .map_err(|e| {
                        ApiError::DatabaseError(format!("update forged_parsers GDPR scrub: {e}"))
                    })?;
                    if res.rows_affected() == 0 {
                        conflict_retry = true;
                    } else {
                        local_scrubbed += 1;
                        local_active_changed = true;
                    }
                }
            }

            if conflict_retry {
                tx.rollback().await.ok();
                continue;
            }

            // 2. Lock and scrub ALL historical rows in `forged_parser_revisions` for this parser
            // (including `verification_json` and legacy `fingerprints`, `P0-09`).
            let rev_rows_with_verif = sqlx::query(
                "SELECT id, yaml_body, ir_json, verification_json, fingerprints \
                 FROM forged_parser_revisions \
                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
                 FOR UPDATE",
            )
            .bind(tenant_id)
            .bind(&name)
            .fetch_all(&mut *tx)
            .await;

            let (rev_rows, has_verif_col, has_rev_fps_col) = match rev_rows_with_verif {
                Ok(r) => (r, true, true),
                Err(err) if is_pg_undefined_column(&err) => {
                    tx.rollback().await.ok();
                    tx = pool.begin().await.map_err(|e| {
                        ApiError::DatabaseError(format!("begin legacy GDPR scrub tx: {e}"))
                    })?;
                    let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, &name).await?;
                    // Re-apply active scrub if needed (safe/idempotent on retry).
                    if let Ok(Some(row)) = sqlx::query(
                        "SELECT current_revision, yaml_body, ir_json, fingerprint \
                         FROM forged_parsers WHERE lower(tenant_id) = lower($1) AND name = $2 FOR UPDATE",
                    )
                    .bind(tenant_id)
                    .bind(&name)
                    .fetch_optional(&mut *tx)
                    .await
                    {
                        let current_rev: i32 = row.try_get("current_revision").unwrap_or_default();
                        let yaml_body: String = row.try_get("yaml_body").unwrap_or_default();
                        let mut ir_json: Option<Value> = row.try_get("ir_json").ok().flatten();
                        let mut fingerprint: Option<String> = row.try_get("fingerprint").ok().flatten();
                        let (clean_yaml, yaml_changed) = scrub_yaml(&yaml_body);
                        let ir_changed = scrub_ir_value(&mut ir_json);
                        let fp_changed = scrub_opt_str(&mut fingerprint);
                        if yaml_changed || ir_changed || fp_changed {
                            let res = sqlx::query(
                                "UPDATE forged_parsers \
                                 SET yaml_body = $3, ir_json = $4, fingerprint = $5, updated_at = NOW() \
                                 WHERE lower(tenant_id) = lower($1) AND name = $2 AND current_revision = $6 AND yaml_body = $7",
                            )
                            .bind(tenant_id)
                            .bind(&name)
                            .bind(&clean_yaml)
                            .bind(ir_json.as_ref())
                            .bind(fingerprint.as_deref())
                            .bind(current_rev)
                            .bind(&yaml_body)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| {
                                ApiError::DatabaseError(format!(
                                    "update forged_parsers GDPR scrub (legacy): {e}"
                                ))
                            })?;
                            if res.rows_affected() == 0 {
                                tx.rollback().await.ok();
                                continue;
                            }
                            local_scrubbed += 1;
                            local_active_changed = true;
                        }
                    }
                    let mid_rows = sqlx::query(
                        "SELECT id, yaml_body, ir_json, verification_json \
                         FROM forged_parser_revisions \
                         WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
                         FOR UPDATE",
                    )
                    .bind(tenant_id)
                    .bind(&name)
                    .fetch_all(&mut *tx)
                    .await;
                    match mid_rows {
                        Ok(r) => (r, true, false),
                        Err(e2) if is_pg_undefined_column(&e2) => {
                            tx.rollback().await.ok();
                            tx = pool.begin().await.map_err(|e| {
                                ApiError::DatabaseError(format!(
                                    "begin legacy-v1 GDPR scrub tx: {e}"
                                ))
                            })?;
                            let _ =
                                acquire_pg_forged_parser_lock(&mut tx, tenant_id, &name).await?;
                            let legacy_rows = sqlx::query(
                                "SELECT id, yaml_body, ir_json \
                                 FROM forged_parser_revisions \
                                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
                                 FOR UPDATE",
                            )
                            .bind(tenant_id)
                            .bind(&name)
                            .fetch_all(&mut *tx)
                            .await
                            .map_err(|e| {
                                ApiError::DatabaseError(format!(
                                    "scan forged_parser_revisions (legacy) for GDPR scrub: {e}"
                                ))
                            })?;
                            (legacy_rows, false, false)
                        }
                        Err(e2) => {
                            tx.rollback().await.ok();
                            return Err(ApiError::DatabaseError(format!(
                                "scan forged_parser_revisions (mid-legacy) for GDPR scrub: {e2}"
                            )));
                        }
                    }
                }
                Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42P01") => {
                    (Vec::new(), false, false)
                }
                Err(e) => {
                    tx.rollback().await.ok();
                    return Err(ApiError::DatabaseError(format!(
                        "scan forged_parser_revisions for GDPR scrub: {e}"
                    )));
                }
            };

            for row in rev_rows {
                let id: i64 = row.try_get("id").unwrap_or_default();
                let yaml_body: String = row.try_get("yaml_body").unwrap_or_default();
                let mut ir_json: Option<Value> = row.try_get("ir_json").ok().flatten();
                let mut verification_json: Option<Value> = if has_verif_col {
                    row.try_get("verification_json").ok().flatten()
                } else {
                    None
                };
                let mut rev_fps: Option<Value> = if has_rev_fps_col {
                    row.try_get("fingerprints").ok().flatten()
                } else {
                    None
                };
                let (clean_yaml, yaml_changed) = scrub_yaml(&yaml_body);
                let ir_changed = scrub_ir_value(&mut ir_json);
                let verif_changed = has_verif_col && scrub_verif_value(&mut verification_json);
                let rev_fps_changed = has_rev_fps_col && scrub_fp_array(&mut rev_fps);
                if yaml_changed || ir_changed || verif_changed || rev_fps_changed {
                    if has_verif_col && has_rev_fps_col {
                        sqlx::query(
                            "UPDATE forged_parser_revisions \
                             SET yaml_body = $2, ir_json = $3, verification_json = $4, fingerprints = COALESCE($5, fingerprints) \
                             WHERE id = $1",
                        )
                        .bind(id)
                        .bind(&clean_yaml)
                        .bind(ir_json.as_ref())
                        .bind(verification_json.as_ref())
                        .bind(rev_fps.as_ref())
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!(
                                "update forged_parser_revisions GDPR scrub: {e}"
                            ))
                        })?;
                    } else if has_verif_col {
                        sqlx::query(
                            "UPDATE forged_parser_revisions \
                             SET yaml_body = $2, ir_json = $3, verification_json = $4 \
                             WHERE id = $1",
                        )
                        .bind(id)
                        .bind(&clean_yaml)
                        .bind(ir_json.as_ref())
                        .bind(verification_json.as_ref())
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!(
                                "update forged_parser_revisions GDPR scrub: {e}"
                            ))
                        })?;
                    } else {
                        sqlx::query(
                            "UPDATE forged_parser_revisions \
                             SET yaml_body = $2, ir_json = $3 \
                             WHERE id = $1",
                        )
                        .bind(id)
                        .bind(&clean_yaml)
                        .bind(ir_json.as_ref())
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!(
                                "update forged_parser_revisions GDPR scrub (legacy): {e}"
                            ))
                        })?;
                    }
                    local_scrubbed += 1;
                }
            }

            tx.commit().await.map_err(|e| {
                ApiError::DatabaseError(format!("commit GDPR parser scrub tx: {e}"))
            })?;
            scrubbed += local_scrubbed;
            active_changed |= local_active_changed;
            completed = true;
            break;
        }
        if !completed {
            return Err(ApiError::Conflict(format!(
                "forged parser `{name}` changed concurrently during GDPR scrub; retry required"
            )));
        }
    }

    if active_changed {
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_FORGED_PARSERS,
        )
        .await;
    }

    Ok(scrubbed)
}

impl<'a> PgForgeRegistryStore<'a> {
    /// Resolve any preexisting rows in `forged_parsers` for `tenant_id` whose canonical name
    /// matches `canonical_name`. Returns:
    /// - `Ok(None)` if no row exists,
    /// - `Ok(Some(existing_db_name))` if exactly ONE row exists (exact or unambiguous legacy dotted alias),
    /// - `Err(Conflict)` if >= 2 conflicting rows exist for the same canonical key (`P1-09`).
    async fn resolve_unique_canonical_name_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant_id: &str,
        canonical_name: &str,
        requested_name: &str,
    ) -> Result<Option<String>, ApiError> {
        let existing_names: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM forged_parsers WHERE lower(tenant_id) = lower($1) ORDER BY name ASC",
        )
        .bind(tenant_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("check forged parser aliases: {e}")))?;
        let matches: Vec<String> = existing_names
            .into_iter()
            .filter(|n| {
                n == requested_name
                    || canonical_forged_parser_name(n).as_deref() == Some(canonical_name)
            })
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches.into_iter().next().unwrap())),
            _ => Err(ApiError::Conflict(format!(
                "ambiguous parser name `{requested_name}` matches multiple existing canonical aliases ({}) for `{canonical_name}`",
                matches.join(", ")
            ))),
        }
    }

    async fn upsert_parser_revision_inner(
        &self,
        input: UpsertForgedParserInput<'_>,
        replace_fingerprints: bool,
    ) -> Result<ForgedParserRecord, ApiError> {
        let canonical_name = canonical_forged_parser_name(input.name)
            .unwrap_or_else(|| input.name.to_ascii_lowercase());
        // P0-09: ALWAYS strip raw event previews from verification_json before persisting to PG!
        let clean_verification_json = sanitize_verification_json_opt(input.verification_json);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("begin forged parser tx: {e}")))?;

        // Lock on `(tenant_id, canonical_name)` so dotted aliases, disables, GDPR scrubs, and
        // repairs serialize cleanly across all API pods (`P1-08`, `P1-09`, `NEW-P1-02`).
        let _ = acquire_pg_forged_parser_lock(&mut tx, input.tenant_id, &canonical_name).await?;

        let existing_db_name = match Self::resolve_unique_canonical_name_tx(
            &mut tx,
            input.tenant_id,
            &canonical_name,
            input.name,
        )
        .await
        {
            Ok(opt) => opt,
            Err(err) => {
                tx.rollback().await.ok();
                return Err(err);
            }
        };

        // Read & row-lock (`FOR UPDATE`) the current row inside the advisory lock (`P1-08`).
        let lookup_name = existing_db_name.as_deref().unwrap_or(input.name);
        let existing_row_res = sqlx::query(
            "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                    fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                    allow_raw_vrl, updated_by, created_at, updated_at \
             FROM forged_parsers \
             WHERE lower(tenant_id) = lower($1) AND name = $2 \
             FOR UPDATE",
        )
        .bind(input.tenant_id)
        .bind(lookup_name)
        .fetch_optional(&mut *tx)
        .await;
        let (existing_rec, schema_tier) = match existing_row_res {
            Ok(opt) => (
                opt.as_ref().map(map_forged_parser_row).transpose()?,
                ForgedPgSchemaTier::V438,
            ),
            Err(err) if is_pg_undefined_column(&err) => {
                // Transaction aborted on undefined column; start a clean V426/Legacy tx.
                tx.rollback().await.ok();
                tx = self
                    .pool
                    .begin()
                    .await
                    .map_err(|e| ApiError::DatabaseError(format!("begin v426 forged parser tx: {e}")))?;
                let _ =
                    acquire_pg_forged_parser_lock(&mut tx, input.tenant_id, &canonical_name).await?;
                let v426_res = sqlx::query(
                    "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                            fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                            updated_by, created_at, updated_at \
                     FROM forged_parsers \
                     WHERE lower(tenant_id) = lower($1) AND name = $2 \
                     FOR UPDATE",
                )
                .bind(input.tenant_id)
                .bind(lookup_name)
                .fetch_optional(&mut *tx)
                .await;
                match v426_res {
                    Ok(opt) => (
                        opt.as_ref().map(map_forged_parser_row).transpose()?,
                        ForgedPgSchemaTier::V426,
                    ),
                    Err(err_v426) if is_pg_undefined_column(&err_v426) => {
                        tx.rollback().await.ok();
                        tx = self.pool.begin().await.map_err(|e| {
                            ApiError::DatabaseError(format!("begin legacy forged parser tx: {e}"))
                        })?;
                        let _ = acquire_pg_forged_parser_lock(
                            &mut tx,
                            input.tenant_id,
                            &canonical_name,
                        )
                        .await?;
                        let opt = sqlx::query(
                            "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                                    fingerprint, source_hint, log_source_id, is_builtin_override, \
                                    updated_by, created_at, updated_at \
                             FROM forged_parsers \
                             WHERE lower(tenant_id) = lower($1) AND name = $2 \
                             FOR UPDATE",
                        )
                        .bind(input.tenant_id)
                        .bind(lookup_name)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!("query legacy forged parser row: {e}"))
                        })?;
                        (
                            opt.as_ref().map(map_forged_parser_row).transpose()?,
                            ForgedPgSchemaTier::Legacy,
                        )
                    }
                    Err(err_v426) => {
                        return Err(ApiError::DatabaseError(format!(
                            "query v426 forged parser row: {err_v426}"
                        )));
                    }
                }
            }
            Err(err) => {
                return Err(ApiError::DatabaseError(format!(
                    "query current forged parser row: {err}"
                )));
            }
        };

        // P1-08 / P0-09: Atomically verify expected revision/status/hash (and live rollback source
        // revision YAML hash when rolling back) under the DB advisory lock BEFORE upsert or notify!
        if let Some(ref expected) = input.expected_state {
            if let Err(conflict) =
                check_expected_forge_row_state(expected, existing_rec.as_ref(), input.name)
            {
                tx.rollback().await.ok();
                return Err(conflict);
            }
            if let ExpectedForgeRowState::RollbackFromRevision {
                source_revision,
                expected_source_yaml_sha256,
                ..
            } = expected
            {
                // Lock & verify BOTH live historical YAML AND persisted fingerprints under the
                // canonical advisory lock so a paused rollback can NEVER re-promote pre-GDPR-scrub
                // YAML OR scrubbed historical fingerprint bindings (`P0-09`).
                async fn load_locked_rev(
                    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
                    t_id: &str,
                    p_name: &str,
                    rev: i32,
                ) -> Result<Option<(String, Vec<String>)>, ApiError> {
                    sqlx::query("SAVEPOINT sp_rb_rev_fps")
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!("savepoint rollback rev check: {e}"))
                        })?;
                    let res = sqlx::query(
                        "SELECT yaml_body, fingerprints FROM forged_parser_revisions \
                         WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3 \
                         FOR UPDATE",
                    )
                    .bind(t_id)
                    .bind(p_name)
                    .bind(rev)
                    .fetch_optional(&mut **tx)
                    .await;
                    match res {
                        Ok(Some(row)) => {
                            let _ = sqlx::query("RELEASE SAVEPOINT sp_rb_rev_fps")
                                .execute(&mut **tx)
                                .await;
                            let yaml: String = row.try_get("yaml_body").unwrap_or_default();
                            let fps_val: Option<Value> = row.try_get("fingerprints").ok();
                            let fps: Vec<String> = fps_val
                                .and_then(|v| v.as_array().cloned())
                                .unwrap_or_default()
                                .into_iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect();
                            Ok(Some((yaml, fps)))
                        }
                        Ok(None) => {
                            let _ = sqlx::query("RELEASE SAVEPOINT sp_rb_rev_fps")
                                .execute(&mut **tx)
                                .await;
                            Ok(None)
                        }
                        Err(err) if is_pg_undefined_column(&err) => {
                            let _ = sqlx::query("ROLLBACK TO SAVEPOINT sp_rb_rev_fps")
                                .execute(&mut **tx)
                                .await;
                            let _ = sqlx::query("RELEASE SAVEPOINT sp_rb_rev_fps")
                                .execute(&mut **tx)
                                .await;
                            let yaml: Option<String> = sqlx::query_scalar(
                                "SELECT yaml_body FROM forged_parser_revisions \
                                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3 \
                                 FOR UPDATE",
                            )
                            .bind(t_id)
                            .bind(p_name)
                            .bind(rev)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(|e| {
                                ApiError::DatabaseError(format!("lock rollback source revision: {e}"))
                            })?;
                            Ok(yaml.map(|y| (y, Vec::new())))
                        }
                        Err(e) => Err(ApiError::DatabaseError(format!(
                            "lock rollback source revision: {e}"
                        ))),
                    }
                }
                let mut rev_data = load_locked_rev(
                    &mut tx,
                    input.tenant_id,
                    lookup_name,
                    *source_revision,
                )
                .await?;
                if rev_data.is_none() {
                    // Check canonical aliases in `forged_parser_revisions` when rolling back a
                    // deleted or legacy-named parser.
                    let rev_names: Vec<String> = sqlx::query_scalar(
                        "SELECT DISTINCT parser_name FROM forged_parser_revisions \
                         WHERE lower(tenant_id) = lower($1) AND revision = $2 \
                         ORDER BY parser_name ASC",
                    )
                    .bind(input.tenant_id)
                    .bind(*source_revision)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| {
                        ApiError::DatabaseError(format!("lookup rollback source alias: {e}"))
                    })?;
                    if let Some(alias_name) = rev_names.into_iter().find(|n| {
                        n == input.name
                            || canonical_forged_parser_name(n).as_deref()
                                == Some(canonical_name.as_str())
                    }) {
                        rev_data = load_locked_rev(
                            &mut tx,
                            input.tenant_id,
                            &alias_name,
                            *source_revision,
                        )
                        .await?;
                    }
                }
                let Some((live_source_yaml, live_source_fps)) = rev_data else {
                    tx.rollback().await.ok();
                    return Err(ApiError::NotFound(format!(
                        "rollback source revision v{source_revision} for `{}` no longer exists",
                        input.name
                    )));
                };
                let live_source_sha =
                    sha256_bytes_to_hex(&yaml_content_sha256(&live_source_yaml));
                if live_source_sha != *expected_source_yaml_sha256 {
                    tx.rollback().await.ok();
                    return Err(ApiError::Conflict(format!(
                        "rollback source revision v{source_revision} for `{}` changed concurrently (e.g. GDPR scrub); retry rollback",
                        input.name
                    )));
                }
                let mut expected_live_fps = collect_bounded_fingerprints(
                    &live_source_fps,
                    &[],
                    None,
                    &[],
                    Some(&live_source_yaml),
                );
                if expected_live_fps.is_empty() {
                    if let Some(fp) = existing_rec
                        .as_ref()
                        .and_then(|c| c.fingerprint.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        expected_live_fps.push(fp.to_string());
                    }
                }
                if input.fingerprints != expected_live_fps.as_slice() {
                    tx.rollback().await.ok();
                    return Err(ApiError::Conflict(format!(
                        "rollback source revision v{source_revision} fingerprints for `{}` changed concurrently (e.g. GDPR scrub); retry rollback",
                        input.name
                    )));
                }
            }
        }

        // P1-09: If an unambiguous legacy dotted row (e.g. `acme.vpn_ocsf`) is being replaced by
        // its canonical spelling (`acme_vpn_ocsf`), migrate its revision history & row name cleanly
        // in place inside this locked transaction without creating conflicting duplicate rows!
        let target_name = if existing_rec
            .as_ref()
            .is_some_and(|r| r.name != input.name && input.name == canonical_name)
        {
            let legacy_name = existing_rec.as_ref().unwrap().name.clone();
            sqlx::query(
                "UPDATE forged_parser_revisions \
                 SET parser_name = $3 \
                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2",
            )
            .bind(input.tenant_id)
            .bind(&legacy_name)
            .bind(&canonical_name)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                ApiError::DatabaseError(format!("migrate legacy forged_parser_revisions name: {e}"))
            })?;
            canonical_name.as_str()
        } else {
            existing_rec
                .as_ref()
                .map(|r| r.name.as_str())
                .unwrap_or(input.name)
        };

        let existing_current = existing_rec.as_ref().map(|r| r.current_revision);
        let max_hist: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) FROM forged_parser_revisions \
             WHERE lower(tenant_id) = lower($1) AND parser_name = $2",
        )
        .bind(input.tenant_id)
        .bind(target_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("query max forged parser rev: {e}")))?;

        let next_revision = existing_current.unwrap_or(0).max(max_hist).saturating_add(1);
        let merged_fps = if replace_fingerprints {
            collect_bounded_fingerprints(
                &[],
                input.fingerprints,
                input.fingerprint,
                &[],
                Some(input.yaml_body),
            )
        } else {
            collect_bounded_fingerprints(
                existing_rec
                    .as_ref()
                    .map_or(&[], |r| r.fingerprints.as_slice()),
                input.fingerprints,
                input
                    .fingerprint
                    .or_else(|| existing_rec.as_ref().and_then(|r| r.fingerprint.as_deref())),
                &[],
                Some(input.yaml_body),
            )
        };
        let primary_fp = if replace_fingerprints {
            merged_fps
                .first()
                .cloned()
                .or_else(|| input.fingerprint.map(str::to_owned))
        } else {
            input
                .fingerprint
                .map(str::to_owned)
                .or_else(|| merged_fps.first().cloned())
        };
        let merged_fps_json = Value::Array(merged_fps.iter().cloned().map(Value::String).collect());

        // P1-08: Perform conditional UPDATE when modifying an existing row (`WHERE current_revision = $prev
        // AND status = $prev_status`) and `ON CONFLICT DO NOTHING` when `MustNotExist`, so an
        // operator disable or concurrent modification can NEVER be silently overwritten!
        let row = if let Some(ref prev) = existing_rec {
            let r_opt = match schema_tier {
                ForgedPgSchemaTier::V438 => sqlx::query(
                    "UPDATE forged_parsers SET \
                         name = $3, \
                         canonical_name = $4, \
                         current_revision = $5, \
                         status = 'active', \
                         yaml_body = $6, \
                         ir_json = $7, \
                         fingerprint = CASE WHEN $16 THEN $8 ELSE COALESCE($8, forged_parsers.fingerprint) END, \
                         fingerprints = $9, \
                         source_hint = COALESCE($10, forged_parsers.source_hint), \
                         log_source_id = COALESCE($11, forged_parsers.log_source_id), \
                         is_builtin_override = forged_parsers.is_builtin_override OR $12, \
                         allow_raw_vrl = $13, \
                         updated_by = $14, \
                         updated_at = NOW() \
                     WHERE lower(tenant_id) = lower($1) \
                       AND name = $2 \
                       AND current_revision = $15 \
                       AND status = $17 \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                               allow_raw_vrl, updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(&prev.name)
                .bind(target_name)
                .bind(&canonical_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(&merged_fps_json)
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.allow_raw_vrl)
                .bind(input.actor)
                .bind(prev.current_revision)
                .bind(replace_fingerprints)
                .bind(&prev.status)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("update forged_parsers: {e}")))?,
                ForgedPgSchemaTier::V426 => sqlx::query(
                    "UPDATE forged_parsers SET \
                         name = $3, \
                         canonical_name = $4, \
                         current_revision = $5, \
                         status = 'active', \
                         yaml_body = $6, \
                         ir_json = $7, \
                         fingerprint = CASE WHEN $15 THEN $8 ELSE COALESCE($8, forged_parsers.fingerprint) END, \
                         fingerprints = $9, \
                         source_hint = COALESCE($10, forged_parsers.source_hint), \
                         log_source_id = COALESCE($11, forged_parsers.log_source_id), \
                         is_builtin_override = forged_parsers.is_builtin_override OR $12, \
                         updated_by = $13, \
                         updated_at = NOW() \
                     WHERE lower(tenant_id) = lower($1) \
                       AND name = $2 \
                       AND current_revision = $14 \
                       AND status = $16 \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                               updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(&prev.name)
                .bind(target_name)
                .bind(&canonical_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(&merged_fps_json)
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.actor)
                .bind(prev.current_revision)
                .bind(replace_fingerprints)
                .bind(&prev.status)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("update forged_parsers (v426): {e}")))?,
                ForgedPgSchemaTier::Legacy => sqlx::query(
                    "UPDATE forged_parsers SET \
                         name = $3, \
                         current_revision = $4, \
                         status = 'active', \
                         yaml_body = $5, \
                         ir_json = $6, \
                         fingerprint = CASE WHEN $13 THEN $7 ELSE COALESCE($7, forged_parsers.fingerprint) END, \
                         source_hint = COALESCE($8, forged_parsers.source_hint), \
                         log_source_id = COALESCE($9, forged_parsers.log_source_id), \
                         is_builtin_override = forged_parsers.is_builtin_override OR $10, \
                         updated_by = $11, \
                         updated_at = NOW() \
                     WHERE lower(tenant_id) = lower($1) \
                       AND name = $2 \
                       AND current_revision = $12 \
                       AND status = $14 \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, source_hint, log_source_id, is_builtin_override, \
                               updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(&prev.name)
                .bind(target_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.actor)
                .bind(prev.current_revision)
                .bind(replace_fingerprints)
                .bind(&prev.status)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("update forged_parsers (legacy): {e}")))?,
            };
            let Some(r) = r_opt else {
                tx.rollback().await.ok();
                return Err(ApiError::Conflict(format!(
                    "forged parser `{target_name}` changed concurrently (expected revision v{} status `{}`); aborting stale write",
                    prev.current_revision, prev.status
                )));
            };
            r
        } else {
            let r_opt = match schema_tier {
                ForgedPgSchemaTier::V438 => sqlx::query(
                    "INSERT INTO forged_parsers ( \
                         tenant_id, name, canonical_name, current_revision, status, yaml_body, ir_json, \
                         fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                         allow_raw_vrl, updated_by, created_at, updated_at \
                     ) \
                     VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW(), NOW()) \
                     ON CONFLICT (tenant_id, name) DO NOTHING \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                               allow_raw_vrl, updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(&canonical_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(&merged_fps_json)
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.allow_raw_vrl)
                .bind(input.actor)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("insert forged_parsers: {e}")))?,
                ForgedPgSchemaTier::V426 => sqlx::query(
                    "INSERT INTO forged_parsers ( \
                         tenant_id, name, canonical_name, current_revision, status, yaml_body, ir_json, \
                         fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                         updated_by, created_at, updated_at \
                     ) \
                     VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8, $9, $10, $11, $12, NOW(), NOW()) \
                     ON CONFLICT (tenant_id, name) DO NOTHING \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                               updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(&canonical_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(&merged_fps_json)
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.actor)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("insert forged_parsers (v426): {e}")))?,
                ForgedPgSchemaTier::Legacy => sqlx::query(
                    "INSERT INTO forged_parsers ( \
                         tenant_id, name, current_revision, status, yaml_body, ir_json, \
                         fingerprint, source_hint, log_source_id, is_builtin_override, updated_by, created_at, updated_at \
                     ) \
                     VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10, NOW(), NOW()) \
                     ON CONFLICT (tenant_id, name) DO NOTHING \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, source_hint, log_source_id, is_builtin_override, updated_by, created_at, updated_at",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(primary_fp.as_deref())
                .bind(input.source_hint)
                .bind(input.log_source_id)
                .bind(input.is_builtin_override)
                .bind(input.actor)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("insert forged_parsers (legacy): {e}")))?,
            };
            let Some(r) = r_opt else {
                tx.rollback().await.ok();
                return Err(ApiError::Conflict(format!(
                    "forged parser `{target_name}` was created concurrently; aborting conflicting insert"
                )));
            };
            r
        };

        match schema_tier {
            ForgedPgSchemaTier::V438 => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, fingerprints, \
                         allow_raw_vrl, samples_count, verification_json, change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(&merged_fps_json)
                .bind(input.allow_raw_vrl)
                .bind(input.samples_count)
                .bind(clean_verification_json.as_ref())
                .bind(input.change_reason)
                .bind(input.actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("insert forged_parser_revisions: {e}")))?;
            }
            ForgedPgSchemaTier::V426 => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, fingerprints, \
                         samples_count, verification_json, change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(&merged_fps_json)
                .bind(input.samples_count)
                .bind(clean_verification_json.as_ref())
                .bind(input.change_reason)
                .bind(input.actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("insert forged_parser_revisions (v426): {e}"))
                })?;
            }
            ForgedPgSchemaTier::Legacy => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, \
                         samples_count, verification_json, change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())",
                )
                .bind(input.tenant_id)
                .bind(target_name)
                .bind(next_revision)
                .bind(input.yaml_body)
                .bind(input.ir_json)
                .bind(input.samples_count)
                .bind(clean_verification_json.as_ref())
                .bind(input.change_reason)
                .bind(input.actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("insert forged_parser_revisions (legacy): {e}"))
                })?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("commit forged parser tx: {e}")))?;
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            self.pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_FORGED_PARSERS,
        )
        .await;
        map_forged_parser_row(&row)
    }
}

#[async_trait]
impl ForgeRegistryStore for PgForgeRegistryStore<'_> {
    async fn upsert_parser_revision(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError> {
        self.upsert_parser_revision_inner(input, false).await
    }

    async fn upsert_parser_revision_exact_fingerprints(
        &self,
        input: UpsertForgedParserInput<'_>,
    ) -> Result<ForgedParserRecord, ApiError> {
        self.upsert_parser_revision_inner(input, true).await
    }

    async fn list_parsers(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
        let rows = sqlx::query(
            "SELECT tenant_id, name, current_revision, status, fingerprint, source_hint, \
                    log_source_id, updated_by, created_at, updated_at \
             FROM forged_parsers \
             WHERE lower(tenant_id) = lower($1) \
             ORDER BY updated_at DESC, name ASC",
        )
        .bind(tenant_id)
        .fetch_all(self.pool)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("list forged_parsers: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let map_err = |e: sqlx::Error| {
                ApiError::DatabaseError(format!("decode forged_parsers summary: {e}"))
            };
            let name: String = row.try_get("name").map_err(map_err)?;
            let log_source_uuid: Option<Uuid> = row.try_get("log_source_id").map_err(map_err)?;
            out.push(PersistedForgedParserSummary {
                parser_name: name.clone(),
                name,
                tenant_id: row.try_get("tenant_id").map_err(map_err)?,
                current_revision: row.try_get("current_revision").map_err(map_err)?,
                status: row.try_get("status").map_err(map_err)?,
                fingerprint: row.try_get("fingerprint").map_err(map_err)?,
                source_hint: row.try_get("source_hint").map_err(map_err)?,
                log_source_id: log_source_uuid.map(|id| {
                    nanosiem_core::typeid::encode(nanosiem_core::typeid::log_source::PREFIX, &id)
                }),
                updated_by: row.try_get("updated_by").map_err(map_err)?,
                created_at: row.try_get("created_at").map_err(map_err)?,
                updated_at: row.try_get("updated_at").map_err(map_err)?,
            });
        }
        Ok(out)
    }

    async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
        let rows = match sqlx::query(
            "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                    fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                    allow_raw_vrl, updated_by, created_at, updated_at \
             FROM forged_parsers \
             ORDER BY tenant_id ASC, name ASC",
        )
        .fetch_all(self.pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_pg_undefined_column(&err) => match sqlx::query(
                "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                        fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                        updated_by, created_at, updated_at \
                 FROM forged_parsers \
                 ORDER BY tenant_id ASC, name ASC",
            )
            .fetch_all(self.pool)
            .await
            {
                Ok(r) => r,
                Err(err2) if is_pg_undefined_column(&err2) => sqlx::query(
                    "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                            fingerprint, source_hint, log_source_id, is_builtin_override, \
                            updated_by, created_at, updated_at \
                     FROM forged_parsers \
                     ORDER BY tenant_id ASC, name ASC",
                )
                .fetch_all(self.pool)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("list all forged_parsers: {e}")))?,
                Err(e) => {
                    return Err(ApiError::DatabaseError(format!(
                        "list all forged_parsers: {e}"
                    )));
                }
            },
            Err(e) => {
                return Err(ApiError::DatabaseError(format!(
                    "list all forged_parsers: {e}"
                )));
            }
        };

        rows.iter().map(map_forged_parser_row).collect()
    }

    async fn get_parser(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<Option<ForgedParserRecord>, ApiError> {
        let canonical = canonical_forged_parser_name(name);
        let row = match sqlx::query(
            "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                    fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                    allow_raw_vrl, updated_by, created_at, updated_at \
             FROM forged_parsers \
             WHERE lower(tenant_id) = lower($1) AND (name = $2 OR ($3::TEXT IS NOT NULL AND canonical_name = $3)) \
             ORDER BY (name = $2) DESC, current_revision DESC \
             LIMIT 1",
        )
        .bind(tenant_id)
        .bind(name)
        .bind(canonical.as_deref())
        .fetch_optional(self.pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_pg_undefined_column(&err) => match sqlx::query(
                "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                        fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                        updated_by, created_at, updated_at \
                 FROM forged_parsers \
                 WHERE lower(tenant_id) = lower($1) AND (name = $2 OR ($3::TEXT IS NOT NULL AND canonical_name = $3)) \
                 ORDER BY (name = $2) DESC, current_revision DESC \
                 LIMIT 1",
            )
            .bind(tenant_id)
            .bind(name)
            .bind(canonical.as_deref())
            .fetch_optional(self.pool)
            .await
            {
                Ok(r) => r,
                Err(err2) if is_pg_undefined_column(&err2) => sqlx::query(
                    "SELECT tenant_id, name, current_revision, status, yaml_body, ir_json, \
                            fingerprint, source_hint, log_source_id, is_builtin_override, \
                            updated_by, created_at, updated_at \
                     FROM forged_parsers \
                     WHERE lower(tenant_id) = lower($1) AND name = $2",
                )
                .bind(tenant_id)
                .bind(name)
                .fetch_optional(self.pool)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("get forged_parsers row: {e}")))?,
                Err(e) => {
                    return Err(ApiError::DatabaseError(format!(
                        "get forged_parsers row: {e}"
                    )));
                }
            },
            Err(e) => {
                return Err(ApiError::DatabaseError(format!(
                    "get forged_parsers row: {e}"
                )));
            }
        };

        row.as_ref().map(map_forged_parser_row).transpose()
    }

    async fn list_revisions(
        &self,
        tenant_id: &str,
        parser_name: &str,
    ) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
        let resolved_name = self
            .get_parser(tenant_id, parser_name)
            .await?
            .map(|r| r.name)
            .unwrap_or_else(|| parser_name.to_string());
        let rows = match sqlx::query(
            "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                    fingerprints, allow_raw_vrl, samples_count, verification_json \
             FROM forged_parser_revisions \
             WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
             ORDER BY revision DESC",
        )
        .bind(tenant_id)
        .bind(&resolved_name)
        .fetch_all(self.pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_pg_undefined_column(&err) => match sqlx::query(
                "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                        fingerprints, samples_count, verification_json \
                 FROM forged_parser_revisions \
                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
                 ORDER BY revision DESC",
            )
            .bind(tenant_id)
            .bind(&resolved_name)
            .fetch_all(self.pool)
            .await
            {
                Ok(r) => r,
                Err(err2) if is_pg_undefined_column(&err2) => sqlx::query(
                    "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                            samples_count, verification_json \
                     FROM forged_parser_revisions \
                     WHERE lower(tenant_id) = lower($1) AND parser_name = $2 \
                     ORDER BY revision DESC",
                )
                .bind(tenant_id)
                .bind(&resolved_name)
                .fetch_all(self.pool)
                .await
                .map_err(|e| ApiError::DatabaseError(format!("list forged_parser_revisions: {e}")))?,
                Err(e) => {
                    return Err(ApiError::DatabaseError(format!(
                        "list forged_parser_revisions: {e}"
                    )));
                }
            },
            Err(e) => {
                return Err(ApiError::DatabaseError(format!(
                    "list forged_parser_revisions: {e}"
                )));
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let map_err = |e: sqlx::Error| {
                ApiError::DatabaseError(format!("decode forged_parser_revisions row: {e}"))
            };
            let fingerprints = decode_fingerprints_col(&row, None);
            out.push(ForgedParserRevisionItem {
                revision: row.try_get("revision").map_err(map_err)?,
                change_reason: row.try_get("change_reason").map_err(map_err)?,
                created_by: row.try_get("created_by").map_err(map_err)?,
                created_at: row.try_get("created_at").map_err(map_err)?,
                yaml_body: row.try_get("yaml_body").map_err(map_err)?,
                ir_json: row.try_get("ir_json").map_err(map_err)?,
                fingerprints,
                samples_count: row.try_get("samples_count").map_err(map_err)?,
                verification_json: row.try_get("verification_json").map_err(map_err)?,
                allow_raw_vrl: row.try_get::<bool, _>("allow_raw_vrl").unwrap_or(false),
            });
        }
        Ok(out)
    }

    async fn get_revision(
        &self,
        tenant_id: &str,
        parser_name: &str,
        revision: i32,
    ) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
        let resolved_name = self
            .get_parser(tenant_id, parser_name)
            .await?
            .map(|r| r.name)
            .unwrap_or_else(|| parser_name.to_string());
        let row = match sqlx::query(
            "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                    fingerprints, allow_raw_vrl, samples_count, verification_json \
             FROM forged_parser_revisions \
             WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3",
        )
        .bind(tenant_id)
        .bind(&resolved_name)
        .bind(revision)
        .fetch_optional(self.pool)
        .await
        {
            Ok(r) => r,
            Err(err) if is_pg_undefined_column(&err) => match sqlx::query(
                "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                        fingerprints, samples_count, verification_json \
                 FROM forged_parser_revisions \
                 WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3",
            )
            .bind(tenant_id)
            .bind(&resolved_name)
            .bind(revision)
            .fetch_optional(self.pool)
            .await
            {
                Ok(r) => r,
                Err(err2) if is_pg_undefined_column(&err2) => sqlx::query(
                    "SELECT revision, change_reason, created_by, created_at, yaml_body, ir_json, \
                            samples_count, verification_json \
                     FROM forged_parser_revisions \
                     WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3",
                )
                .bind(tenant_id)
                .bind(&resolved_name)
                .bind(revision)
                .fetch_optional(self.pool)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("get forged_parser_revisions row: {e}"))
                })?,
                Err(e) => {
                    return Err(ApiError::DatabaseError(format!(
                        "get forged_parser_revisions row: {e}"
                    )));
                }
            },
            Err(e) => {
                return Err(ApiError::DatabaseError(format!(
                    "get forged_parser_revisions row: {e}"
                )));
            }
        };

        match row {
            Some(row) => {
                let map_err = |e: sqlx::Error| {
                    ApiError::DatabaseError(format!("decode forged_parser_revisions row: {e}"))
                };
                let fingerprints = decode_fingerprints_col(&row, None);
                Ok(Some(ForgedParserRevisionItem {
                    revision: row.try_get("revision").map_err(map_err)?,
                    change_reason: row.try_get("change_reason").map_err(map_err)?,
                    created_by: row.try_get("created_by").map_err(map_err)?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    yaml_body: row.try_get("yaml_body").map_err(map_err)?,
                    ir_json: row.try_get("ir_json").map_err(map_err)?,
                    fingerprints,
                    samples_count: row.try_get("samples_count").map_err(map_err)?,
                    verification_json: row.try_get("verification_json").map_err(map_err)?,
                    allow_raw_vrl: row.try_get::<bool, _>("allow_raw_vrl").unwrap_or(false),
                }))
            }
            None => Ok(None),
        }
    }

    async fn set_status(
        &self,
        tenant_id: &str,
        name: &str,
        status: &str,
        actor: Option<&str>,
    ) -> Result<Option<ForgedParserRecord>, ApiError> {
        // P1-08: Acquire the EXACT SAME canonical `(tenant_id, canonical_name)` advisory lock and
        // row lock (`FOR UPDATE`) as `upsert_parser_revision` so operator disable can NEVER race
        // with or be overwritten by an in-flight auto-heal upsert across API pods!
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("begin forged parser status tx: {e}")))?;
        let canonical = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
        let target_name = match Self::resolve_unique_canonical_name_tx(
            &mut tx,
            tenant_id,
            &canonical,
            name,
        )
        .await
        {
            Ok(Some(existing_name)) => existing_name,
            Ok(None) => {
                tx.rollback().await.ok();
                return Ok(None);
            }
            Err(err) => {
                tx.rollback().await.ok();
                return Err(err);
            }
        };

        let row = match sqlx::query(
            "UPDATE forged_parsers \
             SET status = $3, updated_by = $4, updated_at = NOW() \
             WHERE lower(tenant_id) = lower($1) AND name = $2 \
             RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                       fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                       allow_raw_vrl, updated_by, created_at, updated_at",
        )
        .bind(tenant_id)
        .bind(&target_name)
        .bind(status)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(r) => r,
            Err(err) if is_pg_undefined_column(&err) => {
                tx.rollback().await.ok();
                tx = self.pool.begin().await.map_err(|e| {
                    ApiError::DatabaseError(format!("begin v426 forged parser status tx: {e}"))
                })?;
                let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                match sqlx::query(
                    "UPDATE forged_parsers \
                     SET status = $3, updated_by = $4, updated_at = NOW() \
                     WHERE lower(tenant_id) = lower($1) AND name = $2 \
                     RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                               fingerprint, fingerprints, source_hint, log_source_id, is_builtin_override, \
                               updated_by, created_at, updated_at",
                )
                .bind(tenant_id)
                .bind(&target_name)
                .bind(status)
                .bind(actor)
                .fetch_optional(&mut *tx)
                .await
                {
                    Ok(r) => r,
                    Err(err2) if is_pg_undefined_column(&err2) => {
                        tx.rollback().await.ok();
                        tx = self.pool.begin().await.map_err(|e| {
                            ApiError::DatabaseError(format!(
                                "begin legacy forged parser status tx: {e}"
                            ))
                        })?;
                        let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                        sqlx::query(
                            "UPDATE forged_parsers \
                             SET status = $3, updated_by = $4, updated_at = NOW() \
                             WHERE lower(tenant_id) = lower($1) AND name = $2 \
                             RETURNING tenant_id, name, current_revision, status, yaml_body, ir_json, \
                                       fingerprint, source_hint, log_source_id, is_builtin_override, \
                                       updated_by, created_at, updated_at",
                        )
                        .bind(tenant_id)
                        .bind(&target_name)
                        .bind(status)
                        .bind(actor)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!("update forged_parsers status: {e}"))
                        })?
                    }
                    Err(e) => {
                        tx.rollback().await.ok();
                        return Err(ApiError::DatabaseError(format!(
                            "update forged_parsers status: {e}"
                        )));
                    }
                }
            }
            Err(e) => {
                tx.rollback().await.ok();
                return Err(ApiError::DatabaseError(format!(
                    "update forged_parsers status: {e}"
                )));
            }
        };

        tx.commit()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("commit forged parser status tx: {e}")))?;

        if row.is_some() {
            nanosiem_core::nanostore_control_plane::notify_control_plane(
                self.pool,
                nanosiem_core::nanostore_control_plane::DOMAIN_FORGED_PARSERS,
            )
            .await;
        }
        row.as_ref().map(map_forged_parser_row).transpose()
    }

    async fn delete_parser(
        &self,
        tenant_id: &str,
        name: &str,
        actor: Option<&str>,
        reason: &str,
    ) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("begin forged parser delete tx: {e}")))?;

        let canonical = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
        let target_name = match Self::resolve_unique_canonical_name_tx(
            &mut tx,
            tenant_id,
            &canonical,
            name,
        )
        .await
        {
            Ok(Some(existing_name)) => existing_name,
            Ok(None) => {
                tx.rollback().await.ok();
                return Ok(None);
            }
            Err(err) => {
                tx.rollback().await.ok();
                return Err(err);
            }
        };

        let existing_res = sqlx::query(
            "SELECT current_revision, yaml_body, ir_json, fingerprint, fingerprints, allow_raw_vrl \
             FROM forged_parsers \
             WHERE lower(tenant_id) = lower($1) AND name = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(&target_name)
        .fetch_optional(&mut *tx)
        .await;
        let (existing, schema_tier) = match existing_res {
            Ok(opt) => (opt, ForgedPgSchemaTier::V438),
            Err(err) if is_pg_undefined_column(&err) => {
                tx.rollback().await.ok();
                tx = self.pool.begin().await.map_err(|e| {
                    ApiError::DatabaseError(format!("begin v426 forged parser delete tx: {e}"))
                })?;
                let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                match sqlx::query(
                    "SELECT current_revision, yaml_body, ir_json, fingerprint, fingerprints \
                     FROM forged_parsers \
                     WHERE lower(tenant_id) = lower($1) AND name = $2 \
                     FOR UPDATE",
                )
                .bind(tenant_id)
                .bind(&target_name)
                .fetch_optional(&mut *tx)
                .await
                {
                    Ok(opt) => (opt, ForgedPgSchemaTier::V426),
                    Err(err2) if is_pg_undefined_column(&err2) => {
                        tx.rollback().await.ok();
                        tx = self.pool.begin().await.map_err(|e| {
                            ApiError::DatabaseError(format!(
                                "begin legacy forged parser delete tx: {e}"
                            ))
                        })?;
                        let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                        let opt = sqlx::query(
                            "SELECT current_revision, yaml_body, ir_json, fingerprint \
                             FROM forged_parsers \
                             WHERE lower(tenant_id) = lower($1) AND name = $2 \
                             FOR UPDATE",
                        )
                        .bind(tenant_id)
                        .bind(&target_name)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| {
                            ApiError::DatabaseError(format!("query forged parser for delete: {e}"))
                        })?;
                        (opt, ForgedPgSchemaTier::Legacy)
                    }
                    Err(e) => {
                        tx.rollback().await.ok();
                        return Err(ApiError::DatabaseError(format!(
                            "query forged parser for delete: {e}"
                        )));
                    }
                }
            }
            Err(e) => {
                tx.rollback().await.ok();
                return Err(ApiError::DatabaseError(format!(
                    "query forged parser for delete: {e}"
                )));
            }
        };

        let Some(existing) = existing else {
            tx.rollback().await.ok();
            return Ok(None);
        };

        let map_err = |e: sqlx::Error| ApiError::DatabaseError(format!("decode delete row: {e}"));
        let previous_revision: i32 = existing.try_get("current_revision").map_err(map_err)?;
        let yaml_body: String = existing.try_get("yaml_body").map_err(map_err)?;
        let ir_json: Option<Value> = existing.try_get("ir_json").map_err(map_err)?;
        let primary_fp: Option<String> = existing.try_get("fingerprint").ok().flatten();
        let archived_allow_raw_vrl: bool = existing.try_get("allow_raw_vrl").unwrap_or(false);
        let archived_fps = decode_fingerprints_col(&existing, primary_fp.as_deref());
        let archived_fps_json =
            Value::Array(archived_fps.into_iter().map(Value::String).collect());

        let max_hist: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(revision), 0) FROM forged_parser_revisions \
             WHERE lower(tenant_id) = lower($1) AND parser_name = $2",
        )
        .bind(tenant_id)
        .bind(&target_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("query max revision before delete: {e}")))?;

        let archived_revision = previous_revision.max(max_hist).saturating_add(1);
        let archive_reason = format!("{reason} (archived from v{previous_revision})");

        match schema_tier {
            ForgedPgSchemaTier::V438 => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, fingerprints, \
                         allow_raw_vrl, change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())",
                )
                .bind(tenant_id)
                .bind(&target_name)
                .bind(archived_revision)
                .bind(&yaml_body)
                .bind(ir_json.as_ref())
                .bind(&archived_fps_json)
                .bind(archived_allow_raw_vrl)
                .bind(&archive_reason)
                .bind(actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("insert deletion archive revision: {e}"))
                })?;
            }
            ForgedPgSchemaTier::V426 => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, fingerprints, \
                         change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())",
                )
                .bind(tenant_id)
                .bind(&target_name)
                .bind(archived_revision)
                .bind(&yaml_body)
                .bind(ir_json.as_ref())
                .bind(&archived_fps_json)
                .bind(&archive_reason)
                .bind(actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("insert deletion archive revision: {e}"))
                })?;
            }
            ForgedPgSchemaTier::Legacy => {
                sqlx::query(
                    "INSERT INTO forged_parser_revisions ( \
                         tenant_id, parser_name, revision, yaml_body, ir_json, \
                         change_reason, created_by, created_at \
                     ) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())",
                )
                .bind(tenant_id)
                .bind(&target_name)
                .bind(archived_revision)
                .bind(&yaml_body)
                .bind(ir_json.as_ref())
                .bind(&archive_reason)
                .bind(actor)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    ApiError::DatabaseError(format!("insert deletion archive revision: {e}"))
                })?;
            }
        }

        sqlx::query("DELETE FROM forged_parsers WHERE lower(tenant_id) = lower($1) AND name = $2")
            .bind(tenant_id)
            .bind(&target_name)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError(format!("delete active forged_parsers row: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("commit forged parser delete tx: {e}")))?;

        nanosiem_core::nanostore_control_plane::notify_control_plane(
            self.pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_FORGED_PARSERS,
        )
        .await;

        Ok(Some(DeletedForgedParserRecord {
            tenant_id: tenant_id.to_string(),
            name: target_name,
            previous_revision,
            archived_revision,
        }))
    }

    async fn revert_uncommitted_promotion(
        &self,
        tenant_id: &str,
        name: &str,
        aborted_revision: i32,
        expected_aborted_yaml: Option<&str>,
        prior: Option<&ForgedParserRecord>,
    ) -> Result<(), ApiError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("begin forged parser revert tx: {e}")))?;

        let canonical = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
        let target_name = match Self::resolve_unique_canonical_name_tx(
            &mut tx,
            tenant_id,
            &canonical,
            name,
        )
        .await
        {
            Ok(Some(existing_name)) => existing_name,
            Ok(None) => {
                // Parser was already deleted concurrently; abort compensation without altering history.
                tx.rollback().await.ok();
                return Ok(());
            }
            Err(err) => {
                tx.rollback().await.ok();
                return Err(err);
            }
        };

        // P1-08: Lock and verify `(current_revision, status = 'active', yaml_body)` BEFORE
        // deleting revision history or restoring `prior`! If an operator disabled the parser,
        // a GDPR scrub rewrote its YAML, or another revision superseded it, abort cleanly!
        let live_row = sqlx::query(
            "SELECT current_revision, status, yaml_body \
             FROM forged_parsers \
             WHERE lower(tenant_id) = lower($1) AND name = $2 \
             FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(&target_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("lock forged parser row for revert: {e}")))?;

        let Some(live_row) = live_row else {
            tx.rollback().await.ok();
            return Ok(());
        };
        let live_rev: i32 = live_row.try_get("current_revision").unwrap_or_default();
        let live_status: String = live_row.try_get("status").unwrap_or_default();
        let live_yaml: String = live_row.try_get("yaml_body").unwrap_or_default();
        if live_rev != aborted_revision
            || !live_status.eq_ignore_ascii_case("active")
            || expected_aborted_yaml.is_some_and(|exp| live_yaml != exp)
        {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %target_name,
                aborted_revision,
                live_rev,
                live_status = %live_status,
                yaml_changed = expected_aborted_yaml.is_some_and(|exp| live_yaml != exp),
                "aborting fan-out failure compensation because parser row was concurrently disabled, scrubbed, or superseded (P1-08)"
            );
            tx.rollback().await.ok();
            return Ok(());
        }

        let mutated_rows: u64 = if let Some(prev) = prior {
            let prev_fps_json = Value::Array(
                prev.fingerprints
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            );
            let upd = sqlx::query(
                "UPDATE forged_parsers SET \
                     current_revision = $3, \
                     status = $4, \
                     yaml_body = $5, \
                     ir_json = $6, \
                     fingerprint = $7, \
                     fingerprints = $8, \
                     source_hint = $9, \
                     log_source_id = $10, \
                     is_builtin_override = $11, \
                     allow_raw_vrl = $12, \
                     updated_by = $13, \
                     updated_at = $14 \
                 WHERE lower(tenant_id) = lower($1) \
                   AND name = $2 \
                   AND current_revision = $15 \
                   AND status = 'active' \
                   AND ($16::text IS NULL OR yaml_body = $16)",
            )
            .bind(tenant_id)
            .bind(&target_name)
            .bind(prev.current_revision)
            .bind(&prev.status)
            .bind(&prev.yaml_body)
            .bind(prev.ir_json.as_ref())
            .bind(prev.fingerprint.as_deref())
            .bind(&prev_fps_json)
            .bind(prev.source_hint.as_deref())
            .bind(prev.log_source_id)
            .bind(prev.is_builtin_override)
            .bind(prev.allow_raw_vrl)
            .bind(prev.updated_by.as_deref())
            .bind(prev.updated_at)
            .bind(aborted_revision)
            .bind(expected_aborted_yaml)
            .execute(&mut *tx)
            .await;
            match upd {
                Ok(done) => done.rows_affected(),
                Err(err) if is_pg_undefined_column(&err) => {
                    tx.rollback().await.ok();
                    tx = self.pool.begin().await.map_err(|e| {
                        ApiError::DatabaseError(format!("begin v426 revert tx: {e}"))
                    })?;
                    let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                    let upd_v426 = sqlx::query(
                        "UPDATE forged_parsers SET \
                             current_revision = $3, \
                             status = $4, \
                             yaml_body = $5, \
                             ir_json = $6, \
                             fingerprint = $7, \
                             fingerprints = $8, \
                             source_hint = $9, \
                             log_source_id = $10, \
                             is_builtin_override = $11, \
                             updated_by = $12, \
                             updated_at = $13 \
                         WHERE lower(tenant_id) = lower($1) \
                           AND name = $2 \
                           AND current_revision = $14 \
                           AND status = 'active' \
                           AND ($15::text IS NULL OR yaml_body = $15)",
                    )
                    .bind(tenant_id)
                    .bind(&target_name)
                    .bind(prev.current_revision)
                    .bind(&prev.status)
                    .bind(&prev.yaml_body)
                    .bind(prev.ir_json.as_ref())
                    .bind(prev.fingerprint.as_deref())
                    .bind(&prev_fps_json)
                    .bind(prev.source_hint.as_deref())
                    .bind(prev.log_source_id)
                    .bind(prev.is_builtin_override)
                    .bind(prev.updated_by.as_deref())
                    .bind(prev.updated_at)
                    .bind(aborted_revision)
                    .bind(expected_aborted_yaml)
                    .execute(&mut *tx)
                    .await;
                    match upd_v426 {
                        Ok(done) => done.rows_affected(),
                        Err(err2) if is_pg_undefined_column(&err2) => {
                            tx.rollback().await.ok();
                            tx = self.pool.begin().await.map_err(|e| {
                                ApiError::DatabaseError(format!("begin legacy revert tx: {e}"))
                            })?;
                            let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
                            sqlx::query(
                                "UPDATE forged_parsers SET \
                                     current_revision = $3, \
                                     status = $4, \
                                     yaml_body = $5, \
                                     ir_json = $6, \
                                     fingerprint = $7, \
                                     source_hint = $8, \
                                     log_source_id = $9, \
                                     is_builtin_override = $10, \
                                     updated_by = $11, \
                                     updated_at = $12 \
                                 WHERE lower(tenant_id) = lower($1) \
                                   AND name = $2 \
                                   AND current_revision = $13 \
                                   AND status = 'active' \
                                   AND ($14::text IS NULL OR yaml_body = $14)",
                            )
                            .bind(tenant_id)
                            .bind(&target_name)
                            .bind(prev.current_revision)
                            .bind(&prev.status)
                            .bind(&prev.yaml_body)
                            .bind(prev.ir_json.as_ref())
                            .bind(prev.fingerprint.as_deref())
                            .bind(prev.source_hint.as_deref())
                            .bind(prev.log_source_id)
                            .bind(prev.is_builtin_override)
                            .bind(prev.updated_by.as_deref())
                            .bind(prev.updated_at)
                            .bind(aborted_revision)
                            .bind(expected_aborted_yaml)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| {
                                ApiError::DatabaseError(format!(
                                    "restore prior forged parser row (legacy): {e}"
                                ))
                            })?
                            .rows_affected()
                        }
                        Err(err2) => {
                            return Err(ApiError::DatabaseError(format!(
                                "restore prior forged parser row (v426): {err2}"
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Err(ApiError::DatabaseError(format!(
                        "restore prior forged parser row: {err}"
                    )));
                }
            }
        } else {
            sqlx::query(
                "DELETE FROM forged_parsers \
                 WHERE lower(tenant_id) = lower($1) \
                   AND name = $2 \
                   AND current_revision = $3 \
                   AND status = 'active' \
                   AND ($4::text IS NULL OR yaml_body = $4)",
            )
            .bind(tenant_id)
            .bind(&target_name)
            .bind(aborted_revision)
            .bind(expected_aborted_yaml)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::DatabaseError(format!("delete aborted forged parser row: {e}")))?
            .rows_affected()
        };

        if mutated_rows == 0 {
            tx.rollback().await.ok();
            return Ok(());
        }

        // Delete the aborted revision history row ONLY after the conditional main-table revert succeeded.
        sqlx::query(
            "DELETE FROM forged_parser_revisions \
             WHERE lower(tenant_id) = lower($1) AND parser_name = $2 AND revision = $3",
        )
        .bind(tenant_id)
        .bind(&target_name)
        .bind(aborted_revision)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("delete aborted revision: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("commit forged parser revert tx: {e}")))?;
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            &self.pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_FORGED_PARSERS,
        )
        .await;
        Ok(())
    }

    async fn link_log_source_id(
        &self,
        tenant_id: &str,
        name: &str,
        log_source_id: Uuid,
    ) -> Result<(), ApiError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("begin link_log_source_id tx: {e}")))?;
        let _ = acquire_pg_forged_parser_lock(&mut tx, tenant_id, name).await?;
        sqlx::query(
            "UPDATE forged_parsers \
             SET log_source_id = $3, updated_at = NOW() \
             WHERE lower(tenant_id) = lower($1) AND name = $2",
        )
        .bind(tenant_id)
        .bind(name)
        .bind(log_source_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| ApiError::DatabaseError(format!("link forged_parsers.log_source_id: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| ApiError::DatabaseError(format!("commit link_log_source_id tx: {e}")))?;
        Ok(())
    }
}

// =============================================================================
// Tenant Derivation, Internal Control Auth, Multi-VM URL Resolution & Proxy
// =============================================================================

/// Validate a tenant scope identifier (`P0-08`).
///
/// Delegates to [`nanosiem_core::auth::scope::is_valid_tenant_id`] (`[A-Za-z0-9._-]`,
/// 1..=64 bytes, rejecting `.`, `..`, colons, whitespace, and path separators) so every
/// surface enforces the exact same fail-closed grammar.
pub(crate) fn is_valid_tenant_scope(t: &str) -> bool {
    nanosiem_core::auth::scope::is_valid_tenant_id(t)
}

/// Fail-closed tenant derivation from server-verified [`AuthContext`] (`P0-4`, `P0-08`).
///
/// Delegates to [`nanosiem_core::auth::explicit_tenant_from_roles`]:
/// - Fails closed with `403 Forbidden` if any `tenant:*` role claim is malformed, unparseable,
///   or conflicts with another `tenant:*` role claim — NEVER silently falling back to the
///   deployment tenant!
/// - Falls back to `resolve_deployment_tenant_id()` ONLY when the caller carries zero
///   `tenant:*` role claims.
pub(crate) fn try_derive_tenant_id(auth: &AuthContext) -> Result<String, ApiError> {
    match nanosiem_core::auth::explicit_tenant_from_roles(&auth.claims.roles) {
        Some(t) if t == nanosiem_core::auth::INVALID_TENANT_SENTINEL => Err(ApiError::Forbidden(
            "invalid or conflicting tenant scope claim in authentication token".to_string(),
        )),
        Some(t) => Ok(t),
        None => Ok(resolve_deployment_tenant_id()),
    }
}

/// Derive the authoritative tenant identifier strictly from server-verified [`AuthContext`]
/// (or deployment `NANO_TENANT_ID`), NEVER from untrusted client request payloads (`P0-4`, `P0-08`).
///
/// Fails closed to [`nanosiem_core::auth::INVALID_TENANT_SENTINEL`] on malformed or conflicting
/// `tenant:*` claims — NEVER falls back to the deployment tenant. Handlers that return `ApiError`
/// SHOULD still prefer [`try_derive_tenant_id`] to reject with `403 Forbidden` immediately.
pub(crate) fn derive_tenant_id(auth: &AuthContext) -> String {
    nanosiem_core::auth::explicit_tenant_from_roles(&auth.claims.roles)
        .unwrap_or_else(resolve_deployment_tenant_id)
}

/// Returns `true` when the caller carries any `tenant:*` role claim.
pub(crate) fn caller_has_tenant_scope(auth: &AuthContext) -> bool {
    auth.claims
        .roles
        .iter()
        .any(|r| r.trim().to_ascii_lowercase().starts_with("tenant:"))
}

/// Core platform-admin privilege set held by every unrestricted `"admin"`-preset API key
/// (`NAN-5900` snapshots all catalogue permissions onto an API key whose `roles` carry
/// `["api_key"]` without `"admin"` or wildcard `"*"`). Requiring every one of these permissions
/// alongside unrestricted source scopes and no `tenant:*` / agent-lane restriction keeps scoped,
/// read-only, analyst, and parser-editor-only API keys strictly fail-closed.
const ADMIN_API_KEY_REQUIRED_PERMISSIONS: &[&str] = &[
    permissions::PARSERS_EDIT,
    permissions::SOURCE_SCOPES_VIEW_ALL,
    permissions::SETTINGS_SYSTEM,
    permissions::USERS_EDIT,
    permissions::ROLES_EDIT,
    permissions::APIKEYS_CREATE,
    permissions::APIKEYS_EDIT,
    permissions::AUDIT_VIEW,
];

/// Returns `true` ONLY for an explicit unrestricted platform-global administrator:
/// - No `tenant:*` role claim
/// - Not an agent-lane / agent credential
/// - Unrestricted `denied_sources` and `effective_viewer_scope()`
/// - Explicit platform admin role (`admin` / `super_admin`), wildcard `*` permission, OR an
///   unrestricted API key carrying the full platform-admin privilege set (`ADMIN_API_KEY_REQUIRED_PERMISSIONS`)
/// - Holds both `parsers:edit` and `source_scopes:view_all` (or wildcard `*`)
pub(crate) fn is_unrestricted_platform_global_admin(auth: &AuthContext) -> bool {
    if caller_has_tenant_scope(auth) {
        return false;
    }
    if auth.is_agent_credential() {
        return false;
    }
    if auth.denied_sources.is_restricted() || auth.effective_viewer_scope().is_restricted() {
        return false;
    }
    let has_admin_role = auth.claims.roles.iter().any(|r| {
        let lc = r.trim().to_ascii_lowercase();
        lc == "admin" || lc == "super_admin"
    });
    let has_wildcard = auth.claims.permissions.iter().any(|p| p.trim() == "*");
    let has_admin_api_key_privileges = auth.is_api_key
        && ADMIN_API_KEY_REQUIRED_PERMISSIONS
            .iter()
            .all(|perm| auth.has_permission(perm));
    if !has_admin_role && !has_wildcard && !has_admin_api_key_privileges {
        return false;
    }
    auth.has_permission(permissions::PARSERS_EDIT)
        && (has_wildcard || auth.has_permission(permissions::SOURCE_SCOPES_VIEW_ALL))
}

/// Compute the authoritative `allow_global_builtin_override` boolean (`NEW-P0-1`).
///
/// Never allows tenant-scoped `parsers:edit` callers (or restricted / non-admin callers)
/// to trigger a global built-in override even if the client body sets `true`.
pub(crate) fn effective_allow_global_builtin_override(auth: &AuthContext, requested: bool) -> bool {
    requested && is_unrestricted_platform_global_admin(auth)
}

pub(crate) fn sanitize_safe_path_segment(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn read_bounded_parser_yaml(path: &std::path::Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PARSER_YAML_BYTES as u64 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub(crate) fn resolve_auto_parsers_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(raw) = std::env::var("NANO_AUTO_PARSERS_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            dirs.push(std::path::PathBuf::from(trimmed));
        }
    }
    if let Ok(data_dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            dirs.push(std::path::PathBuf::from(trimmed).join("auto_parsers"));
        }
    }
    dirs
}

pub(crate) fn resolve_builtin_parsers_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(raw) = std::env::var("NANO_PARSERS_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            dirs.push(std::path::PathBuf::from(trimmed));
        }
    }
    dirs.push(std::path::PathBuf::from("/etc/nanosiem/parsers"));
    dirs.push(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("deploy")
            .join("parsers-ocsf"),
    );
    dirs
}

/// Resolve an existing `parser.yaml` from tenant `auto_parsers` or built-in parsers dirs
/// when `POST /api/parsers/forge/repair` receives `existing_yaml: None` (`P1-3` residual),
/// ensuring repair synthesis still runs through `state.melod` (`MelodForgeBackend`).
pub(crate) fn resolve_existing_parser_yaml_in_dirs(
    parser_name: &str,
    tenant_id: &str,
    auto_parsers_dirs: &[std::path::PathBuf],
    builtin_parsers_dirs: &[std::path::PathBuf],
) -> Option<String> {
    const MAX_BUILTIN_DIR_SCAN: usize = 512;

    let safe_name = sanitize_safe_path_segment(parser_name)?;
    let safe_tenant = sanitize_safe_path_segment(tenant_id)?;

    // 1. Check caller's tenant-scoped auto_parsers directory first (never another tenant's!).
    for auto_dir in auto_parsers_dirs {
        let tenant_candidate = auto_dir.join(&safe_tenant).join(&safe_name).join("parser.yaml");
        if let Some(yaml) = read_bounded_parser_yaml(&tenant_candidate) {
            return Some(yaml);
        }
        if safe_tenant == "default" {
            let legacy_candidate = auto_dir.join(&safe_name).join("parser.yaml");
            if let Some(yaml) = read_bounded_parser_yaml(&legacy_candidate) {
                return Some(yaml);
            }
        }
    }

    // 2. Check built-in parsers directories (`NANO_PARSERS_DIR`, `/etc/nanosiem/parsers`, etc.).
    let stripped = safe_name.strip_suffix("_ocsf").unwrap_or(&safe_name);
    let target_lc = parser_name.trim().to_ascii_lowercase();
    for builtin_dir in builtin_parsers_dirs {
        if !builtin_dir.is_dir() {
            continue;
        }
        let direct = builtin_dir.join(&safe_name).join("parser.yaml");
        if let Some(yaml) = read_bounded_parser_yaml(&direct) {
            return Some(yaml);
        }
        if stripped != safe_name {
            let alt = builtin_dir.join(stripped).join("parser.yaml");
            if let Some(yaml) = read_bounded_parser_yaml(&alt) {
                return Some(yaml);
            }
        }
        if let Ok(entries) = std::fs::read_dir(builtin_dir) {
            for entry in entries.flatten().take(MAX_BUILTIN_DIR_SCAN) {
                let candidate = entry.path().join("parser.yaml");
                if let Some(yaml) = read_bounded_parser_yaml(&candidate) {
                    if let Ok(parsed) = parse_parser_yaml(&yaml) {
                        if parsed.name.eq_ignore_ascii_case(&target_lc)
                            || parsed
                                .source_type
                                .as_deref()
                                .is_some_and(|st| st.eq_ignore_ascii_case(&target_lc))
                        {
                            return Some(yaml);
                        }
                    }
                }
            }
        }
    }

    None
}

/// Resolve the deployment's canonical tenant identifier (`NANO_ENCLAVE_ID` ->
/// `NANO_TENANT_ID` -> `"default"`), aligned with `nano-spool` ingest and
/// `nanosiem_core::search::external_executor::DEFAULT_TENANT_ENV_KEYS`.
pub(crate) fn resolve_deployment_tenant_id() -> String {
    resolve_deployment_tenant_id_from_lookup(|key| std::env::var(key).ok())
}

pub(crate) fn resolve_deployment_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    for key in ["NANO_ENCLAVE_ID", "NANO_TENANT_ID"] {
        if let Some(val) = lookup(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_ascii_lowercase();
            }
        }
    }
    "default".to_string()
}

/// Round 3 #6: a reqwest builder for calls to nanostore nodes, carrying the internal CA and the
/// mTLS client identity from `NANO_INTERNAL_TLS_CA_FILE` / `NANO_INTERNAL_TLS_CLIENT_CERT_FILE`
/// / `NANO_INTERNAL_TLS_CLIENT_KEY_FILE`. A bad file is logged and the builder falls back to
/// the default trust store, so the call fails at the TLS handshake rather than skipping TLS.
pub(crate) fn nanostore_client_builder() -> reqwest::ClientBuilder {
    // Wave 6B: one implementation, shared with nanosiem-core's nanostore callers.
    nanosiem_core::internal_tls_client::nanostore_client_builder()
}

/// Resolve `NANO_INTERNAL_CONTROL_TOKEN` for authenticating outbound `/internal/*` calls.
pub fn resolve_internal_control_token() -> Option<String> {
    std::env::var(INTERNAL_CONTROL_TOKEN_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Normalize an ingest URL (such as `http://127.0.0.1:18080/ingest` or `http://127.0.0.1:18080/`)
/// into a clean base origin for `/internal/parsers/forge/*` calls.
pub fn normalize_forge_ingest_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let base = trimmed
        .strip_suffix("/ingest")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

/// Parse a comma-separated list of ingest URLs into normalized, deduplicated base origins.
pub fn parse_forge_ingest_base_urls(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in raw.split(',') {
        if let Some(norm) = normalize_forge_ingest_base_url(entry) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

/// Resolve all configured `nano-ocsf` ingest base origins (`P1-1` Multi-VM fan-out).
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_URLS` (comma-separated list of ingest endpoints)
/// 2. `NANO_OCSF_INGEST_URL` (single or comma-separated ingest endpoint)
/// 3. `NANO_SPOOL_INGEST_URL` (single or comma-separated `nano-spool` ingest endpoint)
/// 4. `NANO_OCSF_URL` (legacy single-node `nano-ocsf` endpoint)
/// 5. `http://127.0.0.1:18080` when `NANO_OCSF_DATA_DIR` is configured
/// 6. Empty `Vec` (stateless in-process mode)
pub fn resolve_forge_ingest_base_urls() -> Vec<String> {
    resolve_forge_ingest_base_urls_from_lookup(|k| std::env::var(k).ok())
}

fn resolve_forge_ingest_base_urls_from_lookup<F>(lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    for key in [
        "NANO_OCSF_INGEST_URLS",
        "NANO_OCSF_INGEST_URL",
        "NANO_SPOOL_INGEST_URL",
        "NANO_OCSF_URL",
    ] {
        if let Some(raw) = lookup(key) {
            let parsed = parse_forge_ingest_base_urls(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    if lookup("NANO_OCSF_DATA_DIR")
        .is_some_and(|d| !d.trim().is_empty())
    {
        return vec![DEFAULT_NANO_OCSF_INGEST_BASE_URL.to_string()];
    }
    Vec::new()
}

/// Resolve the primary live `nano-ocsf` ingest base URL when configured.
pub fn resolve_forge_ingest_base_url() -> Option<String> {
    resolve_forge_ingest_base_urls().into_iter().next()
}

/// Dynamically resolve live `nano-ocsf` ingest base origins from PostgreSQL
/// `nanostore_ingest_nodes` (covering all HPA-scaled replicas), falling back cleanly to
/// [`resolve_forge_ingest_base_urls`] for Single-VM / Compose / N-1 upgrades.
pub async fn resolve_forge_ingest_base_urls_dynamic(pool: &PgPool) -> Vec<String> {
    let fallback = resolve_forge_ingest_base_urls();
    nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls_with_fallback(
        pool, &fallback,
    )
    .await
}

async fn proxy_post_to_ingest(
    base_url: &str,
    subpath: &str,
    body: &Value,
    tenant_id: Option<&str>,
    internal_token: Option<&str>,
    timeout_secs: u64,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let url = format!(
        "{}/internal/parsers/forge/{}",
        base_url.trim_end_matches('/'),
        subpath
    );
    let client = nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ApiError::InternalError(format!("failed to build forge proxy client: {e}")))?;

    let mut req = client.post(&url).json(body);
    if let Some(tid) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Tenant-Id", tid);
    }
    if let Some(tok) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }

    let resp = req.send().await.map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "nano-ocsf ingest forge endpoint unreachable ({url}): {e}"
        ))
    })?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap_or_default();
    let payload: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "error": text, "upstream_status": status.as_u16() }));
    Ok((status, Json(payload)))
}

pub(crate) async fn proxy_get_to_ingest(
    base_url: &str,
    subpath: &str,
    tenant_id: Option<&str>,
    internal_token: Option<&str>,
    timeout_secs: u64,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let url = format!(
        "{}/internal/parsers/forge/{}",
        base_url.trim_end_matches('/'),
        subpath
    );
    let client = nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ApiError::InternalError(format!("failed to build forge proxy client: {e}")))?;

    let mut req = client.get(&url);
    if let Some(tid) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Tenant-Id", tid);
    }
    if let Some(tok) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }

    let resp = req.send().await.map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "nano-ocsf ingest forge endpoint unreachable ({url}): {e}"
        ))
    })?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap_or_default();
    let payload: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "error": text, "upstream_status": status.as_u16() }));
    Ok((status, Json(payload)))
}

async fn proxy_patch_to_ingest(
    base_url: &str,
    subpath: &str,
    body: &Value,
    tenant_id: Option<&str>,
    internal_token: Option<&str>,
    timeout_secs: u64,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let url = format!(
        "{}/internal/parsers/forge/{}",
        base_url.trim_end_matches('/'),
        subpath
    );
    let client = nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ApiError::InternalError(format!("failed to build forge proxy client: {e}")))?;

    let mut req = client.patch(&url).json(body);
    if let Some(tid) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Tenant-Id", tid);
    }
    if let Some(tok) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }

    let resp = req.send().await.map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "nano-ocsf ingest forge endpoint unreachable ({url}): {e}"
        ))
    })?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap_or_default();
    let payload: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "error": text, "upstream_status": status.as_u16() }));
    Ok((status, Json(payload)))
}

async fn proxy_delete_to_ingest(
    base_url: &str,
    subpath: &str,
    tenant_id: Option<&str>,
    internal_token: Option<&str>,
    timeout_secs: u64,
    revision: Option<i32>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let url = format!(
        "{}/internal/parsers/forge/{}",
        base_url.trim_end_matches('/'),
        subpath
    );
    let client = nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ApiError::InternalError(format!("failed to build forge proxy client: {e}")))?;

    let mut req = client.delete(&url);
    if let Some(tid) = tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("X-Tenant-Id", tid);
    }
    if let Some(r) = revision.filter(|r| *r >= 0) {
        req = req.header(FORGE_REVISION_HEADER, r.to_string());
    }
    if let Some(tok) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }

    let resp = req.send().await.map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "nano-ocsf ingest forge endpoint unreachable ({url}): {e}"
        ))
    })?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap_or_default();
    let payload: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "error": text, "upstream_status": status.as_u16() }));
    Ok((status, Json(payload)))
}

/// Returns `true` when a forge synth/repair response payload indicates an external LLM backend
/// was invoked (rather than the `$0` deterministic offline synthesizer), requiring an audit trail
/// entry even when `promote: false` (B8).
pub(crate) fn payload_used_external_llm(payload: &Value) -> bool {
    if payload.get("via_melod").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if payload
        .get("active_provider")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    payload
        .get("backend_used")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|b| {
            let bl = b.to_ascii_lowercase();
            !matches!(
                bl.as_str(),
                "deterministic" | "deterministic-offline" | "deterministic_offline" | "offline" | "direct_promote"
            )
        })
}

/// Build an [`AuditEvent`] recording a live Parser Forge synthesis, promotion, repair, rollback, status change,
/// or deletion (`P2-1` / `NAN-6098`).
pub(crate) fn build_forge_audit_event(
    auth: &AuthContext,
    client: &ClientContext,
    action: &str,
    payload: &Value,
) -> AuditEvent {
    let parser_name = payload
        .get("parser_name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let details = json!({
        "tenant_id": payload.get("tenant_id").and_then(Value::as_str),
        "source_type": payload.get("source_type").and_then(Value::as_str),
        "backend_used": payload.get("backend_used").and_then(Value::as_str),
        "via_melod": payload.get("via_melod").and_then(Value::as_bool).unwrap_or(false),
        "active_provider": payload.get("active_provider").and_then(Value::as_str),
        "active_model": payload.get("active_model").and_then(Value::as_str),
        "generation": payload.get("generation").and_then(Value::as_u64),
        "revision": payload.get("revision").and_then(Value::as_i64),
        "rolled_back_to_revision": payload.get("rolled_back_to_revision").and_then(Value::as_i64),
        "archived_revision": payload.get("archived_revision").and_then(Value::as_i64),
        "status": payload.get("status").and_then(Value::as_str),
        "change_reason": payload.get("change_reason").and_then(Value::as_str),
        "persisted": payload.get("persisted").and_then(Value::as_bool),
        "sync_complete": payload.get("sync_complete").and_then(Value::as_bool),
        "synced_nodes": payload.get("synced_nodes").cloned().unwrap_or_else(|| json!([])),
        "failed_nodes": payload.get("failed_nodes").cloned().unwrap_or_else(|| json!([])),
        "promoted_nodes": payload.get("promoted_nodes").and_then(Value::as_u64).unwrap_or(1),
        "fanout_nodes": payload.get("fanout_nodes").and_then(Value::as_u64).unwrap_or(1),
        "log_source_activated": payload.get("log_source_activated").and_then(Value::as_bool),
        "log_source_id": payload.get("log_source_id").and_then(Value::as_str),
    });
    AuditEvent::builder(AuditSource::ParserRepo, action)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("parser", None, parser_name)
        .client_context(client)
        .details(details)
        .build()
}

// =============================================================================
// Handlers (all mounted behind `auth_middleware` + explicit RBAC checks)
// =============================================================================

/// Compile an Easy Mode declarative IR (JSON or Recipe YAML) to VRL + `parser.yaml`, run
/// 5-Gate verification, and return live normalized OCSF sample previews.
#[utoipa::path(
    post,
    path = "/api/parsers/forge/compile-ir",
    tag = "parsers_forge",
    request_body = ParsersForgeCompileIrRequest,
    responses(
        (status = 200, description = "IR compiled to VRL/parser.yaml with 5-Gate verification and normalized previews", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid IR, recipe YAML, or sample bounds"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_compile_ir(
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ParsersForgeCompileIrRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_compile_ir_inner(&auth, req).await
}

/// Inspect the embedded OCSF 1.10.0 class catalog (or bindable leaf paths for one `class_uid`)
/// to drive Easy Mode parser dropdowns and field autocomplete.
#[utoipa::path(
    get,
    path = "/api/parsers/forge/schema",
    tag = "parsers_forge",
    params(ParsersForgeSchemaQuery),
    responses(
        (status = 200, description = "OCSF class catalog or bindable field list for the requested class_uid", body = ParsersForgeJsonResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
        (status = 404, description = "Unknown OCSF class_uid"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_schema(
    Extension(auth): Extension<AuthContext>,
    axum::extract::Query(query): axum::extract::Query<ParsersForgeSchemaQuery>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_VIEW)?;
    let contract = OcsfContract::global();

    if let Some(uid) = query.class_uid {
        let Some((class_name, category_uid, category_name)) = contract.class_metadata(uid) else {
            return Err(ApiError::NotFound(format!("unknown OCSF class_uid {uid}")));
        };
        let activities: Vec<Value> = contract
            .valid_activity_ids(uid)
            .into_iter()
            .map(|id| {
                json!({
                    "id": id,
                    "name": contract.activity_enum_name(uid, id).unwrap_or_else(|| "Other".to_string()),
                })
            })
            .collect();
        let required_attributes = contract.required_class_attributes(uid);
        let leaves = contract.enumerate_bindable_leaf_paths_cached(uid, 4);
        let fields: Vec<Value> = leaves
            .iter()
            .map(|leaf| {
                json!({
                    "path": leaf.path,
                    "type_name": leaf.type_name,
                    "requirement": leaf.requirement,
                    "is_array": leaf.info.is_array,
                    "profiles": leaf.profiles,
                    "sibling": leaf.sibling,
                    "enum_values": leaf.enum_values,
                })
            })
            .collect();
        return Ok((
            StatusCode::OK,
            Json(json!({
                "ocsf_version": contract.version(),
                "class_uid": uid,
                "class_name": class_name,
                "category_uid": category_uid,
                "category_name": category_name,
                "activities": activities,
                "required_attributes": required_attributes,
                "fields": fields,
            })),
        ));
    }

    let classes: Vec<Value> = contract
        .class_uids()
        .into_iter()
        .filter_map(|uid| {
            let (class_name, category_uid, category_name) = contract.class_metadata(uid)?;
            let activities: Vec<Value> = contract
                .valid_activity_ids(uid)
                .into_iter()
                .map(|id| {
                    json!({
                        "id": id,
                        "name": contract.activity_enum_name(uid, id).unwrap_or_else(|| "Other".to_string()),
                    })
                })
                .collect();
            Some(json!({
                "class_uid": uid,
                "class_name": class_name,
                "category_uid": category_uid,
                "category_name": category_name,
                "activities": activities,
            }))
        })
        .collect();

    Ok((
        StatusCode::OK,
        Json(json!({
            "ocsf_version": contract.version(),
            "classes": classes,
            "envelopes": [
                "none",
                "syslog_prefix",
                "splunk_hec",
                "single_message_json",
                "aws_event_bridge",
                "azure_event_hub"
            ],
            "formats": [
                "json",
                "key_value",
                "cef",
                "leef",
                "syslog",
                "apache_combined",
                "apache_common",
                "nginx_combined",
                "xml",
                "csv",
                "json_or_kv",
                "section_kv",
                "unstructured_text"
            ],
            "transforms": [
                "path",
                "lowercase",
                "uppercase",
                "to_int",
                "to_float",
                "to_bool",
                "to_string",
                "ip_guard",
                "hostname_guard",
                "parse_timestamp",
                "basename",
                "split_host_port_host",
                "split_host_port_port",
                "wrap_array",
                "constant"
            ],
        })),
    ))
}

pub(crate) async fn forge_compile_ir_inner(
    auth: &AuthContext,
    req: ParsersForgeCompileIrRequest,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    if let Some(ref yaml) = req.recipe_yaml {
        if yaml.len() > MAX_PARSER_YAML_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "recipe_yaml exceeds maximum allowed size of {MAX_PARSER_YAML_BYTES} bytes"
            )));
        }
    }
    if let Some(ref ir_val) = req.ir {
        let ir_bytes = serde_json::to_vec(ir_val)
            .map(|v| v.len())
            .unwrap_or(MAX_PARSER_YAML_BYTES + 1);
        if ir_bytes > MAX_PARSER_YAML_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "ir payload exceeds maximum allowed size of {MAX_PARSER_YAML_BYTES} bytes"
            )));
        }
    }
    if req.samples.len() > MAX_FORGE_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many samples ({}); maximum allowed is {MAX_FORGE_SAMPLES}",
            req.samples.len()
        )));
    }
    let mut total_sample_bytes = 0usize;
    for s in &req.samples {
        let len = s.trim().len();
        if len > MAX_FORGE_SAMPLE_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "single sample exceeds maximum allowed size of {MAX_FORGE_SAMPLE_BYTES} bytes"
            )));
        }
        total_sample_bytes = total_sample_bytes.saturating_add(len);
        if total_sample_bytes > MAX_FORGE_TOTAL_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "total sample payload exceeds maximum allowed size of {MAX_FORGE_TOTAL_BYTES} bytes"
            )));
        }
    }
    let min_cov = validate_and_clamp_min_entity_coverage(req.min_entity_coverage)?;

    let response = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let contract = OcsfContract::global();
        let mut ir: OcsfParserIr = if let Some(recipe) = req
            .recipe_yaml
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ocsf_forge::recipe_yaml::recipe_yaml_to_ir(recipe, contract)
                .map_err(|e| ApiError::BadRequest(format!("invalid recipe_yaml: {e}")))?
        } else if let Some(ir_val) = req.ir {
            serde_json::from_value(ir_val)
                .map_err(|e| ApiError::BadRequest(format!("invalid IR JSON: {e}")))?
        } else {
            return Err(ApiError::BadRequest(
                "provide either `ir` or non-empty `recipe_yaml`".to_string(),
            ));
        };

        ir.normalize_weak_model_transforms();
        // Refresh canonical class/category/activity names from the embedded contract so callers
        // only need to edit `class_uid` / `activity_id` in Easy Mode.
        for branch in &mut ir.router.branches {
            if let Some((cn, cat_uid, cat_name)) = contract.class_metadata(branch.class_uid) {
                branch.class_name = cn;
                branch.category_uid = cat_uid;
                branch.category_name = cat_name;
            }
            if let ActivityRule::Constant {
                activity_id,
                ref mut activity_name,
            } = branch.activity
            {
                if let Some(cap) = contract.activity_enum_name(branch.class_uid, activity_id) {
                    *activity_name = cap;
                }
            }
        }

        if ir.router.branches.len() > 64 {
            return Err(ApiError::BadRequest(format!(
                "IR exceeds maximum allowed branch count (64, got {})",
                ir.router.branches.len()
            )));
        }
        let total_bindings: usize = ir.router.branches.iter().map(|b| b.bindings.len()).sum();
        if total_bindings > 1024 {
            return Err(ApiError::BadRequest(format!(
                "IR exceeds maximum allowed total field bindings (1024, got {total_bindings})"
            )));
        }

        if let Err(static_errs) = ir.validate_static() {
            return Err(ApiError::BadRequest(format!(
                "IR failed static validation: {}",
                static_errs.join("; ")
            )));
        }

        let compiled_metrics = compile_ir_to_vrl_with_metrics(&ir, contract)
            .map_err(|e| ApiError::BadRequest(format!("IR failed VRL compilation: {e}")))?;
        let parser_vrl = compiled_metrics.vrl;
        let vrl_bytes = compiled_metrics.vrl_bytes;
        let vrl_byte_limit = compiled_metrics.vrl_byte_limit;
        let framing_vrl_bytes = compiled_metrics.framing_vrl_bytes;
        let branch_vrl_bytes = compiled_metrics.branch_vrl_bytes;

        let sample_lines: Vec<String> = if !req.samples.is_empty() {
            req.samples
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        } else {
            ir.golden_samples
                .iter()
                .map(|g| g.raw.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };

        if vrl_bytes > vrl_byte_limit {
            return Err(ApiError::BadRequestWithDetails {
                code: "vrl_size_limit_exceeded",
                message: format!(
                    "compiled VRL failed safety check: VRL source exceeds maximum allowed size ({vrl_bytes} > {vrl_byte_limit} bytes)"
                ),
                details: json!({
                    "vrl_bytes": vrl_bytes,
                    "vrl_byte_limit": vrl_byte_limit,
                    "framing_vrl_bytes": framing_vrl_bytes,
                    "branch_vrl_bytes": branch_vrl_bytes,
                }),
            });
        }

        let compiled = compile_vrl_safe(&parser_vrl)
            .map_err(|e| ApiError::BadRequest(format!("compiled VRL failed safety check: {e}")))?;

        let hints = ocsf_forge::OcsfNormalizeHints {
            vendor_name: (!ir.vendor_name.trim().is_empty()).then_some(ir.vendor_name.as_str()),
            product_name: (!ir.product_name.trim().is_empty()).then_some(ir.product_name.as_str()),
        };

        // Build up to 5 live Raw -> Normalized OCSF previews and seed golden_samples if empty so
        // the emitted parser.yaml can be directly promoted with zero extra edits.
        let mut previews: Vec<Value> = Vec::new();
        let mut auto_goldens: Vec<ocsf_forge::ir::GoldenSample> = Vec::new();
        for raw in sample_lines.iter().take(5) {
            match execute_vrl_on_sample(&compiled.program, raw) {
                Ok(mut out) => {
                    let norm_report = if req.ocsf_auto_normalize {
                        ocsf_forge::ocsf_normalize::normalize_ocsf_event_with_hints(
                            &mut out,
                            contract,
                            ocsf_forge::OcsfNormalizeOptions::all(),
                            hints,
                        )
                    } else {
                        ocsf_forge::OcsfNormalizeReport::default()
                    };
                    if ir.golden_samples.is_empty() {
                        if let Some(uid) = out
                            .get("class_uid")
                            .and_then(Value::as_u64)
                            .and_then(|u| u32::try_from(u).ok())
                        {
                            let aid = out
                                .get("activity_id")
                                .and_then(Value::as_u64)
                                .and_then(|u| u32::try_from(u).ok());
                            auto_goldens.push(ocsf_forge::ir::GoldenSample {
                                raw: raw.clone(),
                                expect_class_uid: uid,
                                expect_activity_id: aid,
                            });
                        }
                    }
                    previews.push(json!({
                        "raw": raw,
                        "ocsf": out,
                        "normalization": norm_report,
                        "error": Value::Null,
                    }));
                }
                Err(err) => {
                    previews.push(json!({
                        "raw": raw,
                        "ocsf": Value::Null,
                        "normalization": Value::Null,
                        "error": err,
                    }));
                }
            }
        }
        if ir.golden_samples.is_empty() && !auto_goldens.is_empty() {
            ir.golden_samples = auto_goldens;
        }

        let verification = if !sample_lines.is_empty() {
            let profile = profile_samples(&sample_lines);
            Some(ocsf_forge::verifier::verify_parser_with_contract_and_auto_normalize(
                &profile,
                &ir,
                &parser_vrl,
                &sample_lines,
                min_cov,
                contract,
                req.ocsf_auto_normalize,
            ))
        } else {
            None
        };

        let parser_yaml = ocsf_forge::vrl_compiler::render_parser_yaml_with_auto_normalize(
            &ir,
            &parser_vrl,
            req.ocsf_auto_normalize,
        )
        .map_err(|e| ApiError::InternalError(format!("render parser.yaml failed: {e}")))?;

        let recipe_yaml = ocsf_forge::recipe_yaml::ir_to_recipe_yaml(&ir)
            .map_err(|e| ApiError::InternalError(format!("render recipe_yaml failed: {e}")))?;

        Ok(json!({
            "ir": ir,
            "recipe_yaml": recipe_yaml,
            "parser_vrl": parser_vrl,
            "parser_yaml": parser_yaml,
            "ocsf_auto_normalize": req.ocsf_auto_normalize,
            "ocsf_version": contract.version(),
            "vrl_bytes": vrl_bytes,
            "vrl_byte_limit": vrl_byte_limit,
            "framing_vrl_bytes": framing_vrl_bytes,
            "branch_vrl_bytes": branch_vrl_bytes,
            "verification": verification,
            "previews": previews,
        }))
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("compile-ir worker failed: {e}")))??;

    Ok((StatusCode::OK, Json(response)))
}

/// Profile raw log samples via Stage-1 `ocsf-forge` deterministic profiler.
#[utoipa::path(
    post,
    path = "/api/parsers/forge/profile",
    tag = "parsers_forge",
    request_body = ParsersForgeProfileRequest,
    responses(
        (status = 200, description = "Feed profile computed successfully", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid or empty sample payload"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_profile(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ParsersForgeProfileRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    forge_profile_inner(&auth, req, &base_urls, token.as_deref()).await
}

/// Synthesize and 5-Gate verify an OCSF 1.10.0 VRL parser, optionally promoting it live.
#[utoipa::path(
    post,
    path = "/api/parsers/forge/synth",
    tag = "parsers_forge",
    request_body = ParsersForgeSynthRequest,
    responses(
        (status = 200, description = "Parser synthesized (and persisted to PG + fanned out if promote=true and 5-Gate passed)", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid synthesis request"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:create (or parsers:edit for promote=true)"),
        (status = 422, description = "Promotion refused — 5-Gate verification failed"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_synth(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<ParsersForgeSynthRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Enforce RBAC before resolving meloD DB/credential state.
    ensure_permission(&auth, permissions::PARSERS_CREATE)?;
    if req.promote {
        ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    }
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let selection = resolve_forge_selection(&state).await;
    let store = PgForgeRegistryStore::new(&state.pool);
    let log_source_store = ServiceLogSourceStore::new_with_pool(&state.log_source_service, &state.pool);
    let (status, Json(payload)) = forge_synth_inner_with_stores_and_backparse(
        &auth,
        req,
        &base_urls,
        Some(selection),
        token.as_deref(),
        Some(&store),
        Some(&log_source_store),
        Some(&state.backparse_jobs),
    )
    .await?;
    if payload_used_external_llm(&payload) {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_SYNTHESIZED,
            &payload,
        ));
    }
    if status == StatusCode::OK
        && (payload.get("promoted").and_then(Value::as_bool) == Some(true)
            || payload.get("persisted").and_then(Value::as_bool) == Some(true))
    {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_PROMOTED,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

/// Directly validate (5-Gate + embedded IR + goldens), persist to Postgres, and promote a
/// pre-validated or operator-edited `parser.yaml` without invoking an LLM (`NAN-6098`).
#[utoipa::path(
    post,
    path = "/api/parsers/forge/promote",
    tag = "parsers_forge",
    request_body = ParsersForgePromoteRequest,
    responses(
        (status = 200, description = "Parser validated, persisted to Postgres, and synced to ingest nodes", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid parser.yaml or missing samples"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission"),
        (status = 422, description = "Promotion refused — 5-Gate or golden verification failed"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_promote(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<ParsersForgePromoteRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    // Shield the in-flight DB persist + fleet fan-out + audit emit from HTTP client/proxy
    // disconnect cancellation: dropping the outer request future detaches the JoinHandle so an
    // already-validated promotion completes atomically instead of aborting mid-flight (#3a).
    let task = tokio::spawn(async move {
        let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
        let token = resolve_internal_control_token();
        let store = PgForgeRegistryStore::new(&state.pool);
        let log_source_store =
            ServiceLogSourceStore::new_with_pool(&state.log_source_service, &state.pool);
        let res = forge_promote_inner_with_stores_and_backparse(
            &auth,
            req,
            &base_urls,
            token.as_deref(),
            Some(&store),
            Some(&log_source_store),
            Some(&state.backparse_jobs),
        )
        .await?;
        let (status, Json(ref payload)) = res;
        if status == StatusCode::OK
            && (payload.get("promoted").and_then(Value::as_bool) == Some(true)
                || payload.get("persisted").and_then(Value::as_bool) == Some(true))
        {
            state.emit_audit(build_forge_audit_event(
                &auth,
                &client,
                PARSER_FORGE_PROMOTED,
                payload,
            ));
        }
        Ok(res)
    });
    task.await
        .map_err(|e| ApiError::InternalError(format!("forge promote task failed: {e}")))?
}

/// Validate a `parser.yaml` through all 5 `ocsf-forge` verification gates and embedded goldens.
#[utoipa::path(
    post,
    path = "/api/parsers/forge/validate",
    tag = "parsers_forge",
    request_body = ParsersForgeValidateRequest,
    responses(
        (status = 200, description = "Validation report generated", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid parser.yaml or missing samples"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_validate(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ParsersForgeValidateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    forge_validate_inner(&auth, req, &base_urls, token.as_deref()).await
}

/// Run golden-sample regression-gated schema-drift repair on an existing parser.
#[utoipa::path(
    post,
    path = "/api/parsers/forge/repair",
    tag = "parsers_forge",
    request_body = ParsersForgeRepairRequest,
    responses(
        (status = 200, description = "Drift repair completed (v2 persisted to PG and fanned out if promote=true and regression gate passed)", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid drift repair request"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission"),
        (status = 422, description = "Promotion blocked by golden regression or 5-Gate check (v1 kept live)"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_repair(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<ParsersForgeRepairRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let selection = resolve_forge_selection(&state).await;
    let store = PgForgeRegistryStore::new(&state.pool);
    let auto_dirs = resolve_auto_parsers_dirs();
    let builtin_dirs = resolve_builtin_parsers_dirs();
    let (status, Json(payload)) = forge_repair_inner_with_store(
        &auth,
        req,
        &base_urls,
        Some(selection),
        token.as_deref(),
        &auto_dirs,
        &builtin_dirs,
        Some(&store),
    )
    .await?;
    if payload_used_external_llm(&payload) {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_SYNTHESIZED,
            &payload,
        ));
    }
    if status == StatusCode::OK
        && (payload.get("promoted_v2").and_then(Value::as_bool) == Some(true)
            || payload.get("persisted").and_then(Value::as_bool) == Some(true))
    {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_REPAIRED,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

/// Retrieve active `ocsf-forge` backend, multi-node merged drift/quarantine telemetry, and
/// Postgres-persisted parser registry status.
#[utoipa::path(
    get,
    path = "/api/parsers/forge/status",
    tag = "parsers_forge",
    responses(
        (status = 200, description = "Forge engine status, multi-node drift/quarantine telemetry, and PG parser summary", body = ParsersForgeJsonResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
        (status = 503, description = "Upstream nano-ocsf ingest server unreachable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_VIEW)?;
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let selection = resolve_forge_selection(&state).await;
    let store = PgForgeRegistryStore::new(&state.pool);
    let (status, Json(mut payload)) = forge_status_inner_with_store(
        &auth,
        &base_urls,
        Some(selection),
        token.as_deref(),
        Some(&store),
    )
    .await?;
    if let Some(obj) = payload.as_object_mut() {
        let auto_heal = crate::handlers::settings::etch_auto_heal::load_etch_auto_heal_state(
            &state.pool,
        )
        .await
        .unwrap_or_default()
        .into_response_with_env(
            crate::handlers::settings::etch_auto_heal::env_auto_heal_override(),
            chrono::Utc::now().date_naive(),
        );
        if let Ok(val) = serde_json::to_value(auto_heal) {
            obj.insert("auto_heal".to_string(), val);
        }
    }
    Ok((status, Json(payload)))
}

/// List immutable revisions for a tenant-scoped forged parser (`NAN-6098`).
#[utoipa::path(
    get,
    path = "/api/parsers/forge/{name}/revisions",
    tag = "parsers_forge",
    params(
        ("name" = String, Path, description = "Forged parser name")
    ),
    responses(
        (status = 200, description = "Immutable parser revisions scoped to caller tenant", body = ForgedParserRevisionsResponse),
        (status = 400, description = "Invalid parser name"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission or denied source scope"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_list_revisions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<ForgedParserRevisionsResponse>), ApiError> {
    let store = PgForgeRegistryStore::new(&state.pool);
    forge_list_revisions_inner(&auth, &name, &store).await
}

/// Roll back a forged parser to a target historical revision (or `current_revision - 1`),
/// persisting a new immutable revision in Postgres before fanning out to all ingest nodes (`NAN-6098`).
#[utoipa::path(
    post,
    path = "/api/parsers/forge/{name}/rollback",
    tag = "parsers_forge",
    params(
        ("name" = String, Path, description = "Forged parser name")
    ),
    request_body = ParsersForgeRollbackRequest,
    responses(
        (status = 200, description = "Parser rolled back, persisted as new revision, and synced to ingest nodes", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid parser name or no prior revision available"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission or denied source scope"),
        (status = 404, description = "Parser or target revision not found in caller tenant"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_rollback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
    body: Option<Json<ParsersForgeRollbackRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let store = PgForgeRegistryStore::new(&state.pool);
    let (status, Json(payload)) =
        forge_rollback_inner(&auth, &name, req, &base_urls, token.as_deref(), &store).await?;
    if status == StatusCode::OK {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_ROLLED_BACK,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

/// Enable or disable a forged parser in Postgres and notify all configured ingest nodes (`NAN-6098`).
#[utoipa::path(
    patch,
    path = "/api/parsers/forge/{name}/status",
    tag = "parsers_forge",
    params(
        ("name" = String, Path, description = "Forged parser name")
    ),
    request_body = ParsersForgeStatusUpdateRequest,
    responses(
        (status = 200, description = "Parser status updated in Postgres and ingest nodes notified", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid parser name or status (must be active or disabled)"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission or denied source scope"),
        (status = 404, description = "Parser not found in caller tenant"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_update_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
    Json(req): Json<ParsersForgeStatusUpdateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let store = PgForgeRegistryStore::new(&state.pool);
    let (status, Json(payload)) =
        forge_update_status_inner(&auth, &name, req, &base_urls, token.as_deref(), &store).await?;
    if status == StatusCode::OK {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_STATUS_UPDATED,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

/// Archive a final deletion marker in `forged_parser_revisions`, remove the active parser from
/// `forged_parsers`, and notify all configured ingest nodes (`NAN-6098`).
///
/// RBAC: gated on `parsers:edit` (the highest parser mutation permission defined in `nanosiem-core`).
#[utoipa::path(
    delete,
    path = "/api/parsers/forge/{name}",
    tag = "parsers_forge",
    params(
        ("name" = String, Path, description = "Forged parser name")
    ),
    responses(
        (status = 200, description = "Deletion archived, active parser removed from Postgres, and ingest nodes notified", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid parser name"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission or denied source scope"),
        (status = 404, description = "Parser not found in caller tenant"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_delete(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let store = PgForgeRegistryStore::new(&state.pool);
    let (status, Json(payload)) =
        forge_delete_inner(&auth, &name, &base_urls, token.as_deref(), &store).await?;
    if status == StatusCode::OK {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_DELETED,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

/// List currently active dynamic Forge Profiles (built-in, remote-synced, and local drop-ins) (`NAN-6107`).
#[utoipa::path(
    get,
    path = "/api/parsers/forge/profiles",
    tag = "parsers_forge",
    responses(
        (status = 200, description = "Active dynamic Forge Profiles registry snapshot", body = ParsersForgeJsonResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:view permission"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_list_profiles(
    Extension(auth): Extension<AuthContext>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_list_profiles_inner(&auth)
}

/// Refuse remote Forge profile sync when the deployment is air-gapped,
/// while still permitting `local_only: true` drop-in reloads.
fn enforce_forge_profiles_sync_air_gap(
    air_gapped: bool,
    req: &ParsersForgeProfilesSyncRequest,
) -> Result<(), ApiError> {
    if req.local_only == Some(true) {
        return Ok(());
    }
    crate::handlers::system::git_egress_allowed(air_gapped)
}

/// Hot-reload dynamic Forge Profiles from a remote GitHub repository (`nano-rs/forge-profiles`),
/// an `app.nano.rs` JSON/YAML bundle URL, or the local drop-in directory without restarting (`NAN-6107`).
#[utoipa::path(
    post,
    path = "/api/parsers/forge/profiles/sync",
    tag = "parsers_forge",
    request_body = ParsersForgeProfilesSyncRequest,
    responses(
        (status = 200, description = "Dynamic Forge Profiles synced, validated, persisted, and hot-reloaded across ingest nodes", body = ParsersForgeJsonResponse),
        (status = 400, description = "Invalid URL, SSRF-blocked target, or invalid profile specification"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing parsers:edit permission"),
        (status = 409, description = "Unavailable in air-gapped mode unless local_only is true"),
        (status = 503, description = "Upstream profile source fetch failed"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn forge_sync_profiles(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    body: Option<Json<ParsersForgeProfilesSyncRequest>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    enforce_forge_profiles_sync_air_gap(state.config.airgap, &req)?;
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let (status, Json(payload)) =
        forge_sync_profiles_inner_with_pool(&auth, req, &base_urls, token.as_deref(), Some(&state.pool)).await?;
    if status == StatusCode::OK {
        state.emit_audit(build_forge_audit_event(
            &auth,
            &client,
            PARSER_FORGE_PROFILES_SYNCED,
            &payload,
        ));
    }
    Ok((status, Json(payload)))
}

// =============================================================================
// meloD Backend Resolution (model-agnostic, zero hardcoded model IDs)
// =============================================================================

/// Resolved `ocsf-forge` synthesis backend and active provider/model metadata.
/// Supports both enterprise meloD/pivt resolution and open-core offline fallback.
pub(crate) struct ForgeBackendSelection {
    pub backend: Arc<dyn SynthesisBackend>,
    pub via_melod: bool,
    pub active_provider: Option<String>,
    pub active_model: Option<String>,
    pub fallback_provider: Option<String>,
    pub fallback_model: Option<String>,
}

impl ForgeBackendSelection {
    pub(crate) fn offline() -> Self {
        Self {
            backend: Arc::new(DeterministicBackend),
            via_melod: false,
            active_provider: None,
            active_model: None,
            fallback_provider: None,
            fallback_model: None,
        }
    }

    pub(crate) fn from_env_or_offline() -> Self {
        let auto = AutoBackend::from_env();
        Self {
            backend: auto.into_arc(),
            via_melod: false,
            active_provider: None,
            active_model: None,
            fallback_provider: None,
            fallback_model: None,
        }
    }
}

#[cfg(feature = "enterprise")]
impl From<nanosiem_enterprise::melod::ResolvedMelodForge> for ForgeBackendSelection {
    fn from(resolved: nanosiem_enterprise::melod::ResolvedMelodForge) -> Self {
        Self {
            backend: resolved.backend,
            via_melod: resolved.status.via_melod,
            active_provider: resolved.status.active_provider,
            active_model: resolved.status.active_model,
            fallback_provider: resolved.status.fallback_provider,
            fallback_model: resolved.status.fallback_model,
        }
    }
}

pub(crate) async fn resolve_forge_selection(state: &AppState) -> ForgeBackendSelection {
    #[cfg(feature = "enterprise")]
    {
        // Carbon-18 P1-5: only invoke licensed meloD AI providers when enterprise licensed
        // features are currently available; fall back to offline deterministic synthesis when locked.
        if crate::license_admission::licensed_features_available(
            &*state.license_status.read().await,
            chrono::Utc::now(),
        ) {
            let resolved: ForgeBackendSelection = state.resolve_melod_forge_backend().await.into();
            if resolved.via_melod {
                return resolved;
            }
        }
        // No meloD AI provider configured (or license locked) -> cleanly fall back to ocsf-forge's
        // environment or deterministic offline backend.
        ForgeBackendSelection::from_env_or_offline()
    }
    #[cfg(not(feature = "enterprise"))]
    {
        let _ = state;
        ForgeBackendSelection::from_env_or_offline()
    }
}

fn select_in_process_backend(
    provider: Option<&str>,
    melod_selection: Option<ForgeBackendSelection>,
) -> Result<ForgeBackendSelection, ApiError> {
    match provider.map(str::trim).filter(|s| !s.is_empty()) {
        // B8: Callers may ONLY downgrade to local `$0` offline/deterministic synthesis; external
        // LLM providers MUST come exclusively from server/meloD admin configuration.
        Some(p) if matches!(p.to_ascii_lowercase().as_str(), "offline" | "deterministic" | "none") => {
            Ok(ForgeBackendSelection::offline())
        }
        Some(p) if matches!(p.to_ascii_lowercase().as_str(), "melod" | "pivt") => {
            if let Some(sel) = melod_selection.filter(|s| s.via_melod) {
                Ok(sel)
            } else {
                // No meloD AI provider configured: fall back cleanly to offline deterministic backend.
                Ok(ForgeBackendSelection::offline())
            }
        }
        None => {
            if let Some(sel) = melod_selection.filter(|s| s.via_melod) {
                return Ok(sel);
            }
            Ok(ForgeBackendSelection::from_env_or_offline())
        }
        Some(p) if p.eq_ignore_ascii_case("auto") => {
            if let Some(sel) = melod_selection.filter(|s| s.via_melod) {
                return Ok(sel);
            }
            Ok(ForgeBackendSelection::from_env_or_offline())
        }
        Some(p) => Err(ApiError::BadRequest(format!(
            "caller-supplied external LLM provider override `{p}` is disabled; external LLM providers must come exclusively from server/meloD admin configuration (allowed caller overrides: offline, deterministic, auto, melod)"
        ))),
    }
}

// =============================================================================
// Core Execution Logic (explicit `ingest_base_url` for clean unit & proxy testing)
// =============================================================================

fn sanitize_samples(raw: Vec<String>) -> Result<Vec<String>, ApiError> {
    if raw.len() > MAX_FORGE_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many samples ({}); maximum allowed is {MAX_FORGE_SAMPLES}",
            raw.len()
        )));
    }
    let mut clean = Vec::with_capacity(raw.len());
    let mut total_bytes: usize = 0;
    for s in raw {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_FORGE_SAMPLE_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "single sample exceeds maximum allowed size of {MAX_FORGE_SAMPLE_BYTES} bytes"
            )));
        }
        total_bytes = total_bytes.saturating_add(trimmed.len());
        if total_bytes > MAX_FORGE_TOTAL_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "total sample payload exceeds maximum allowed size of {MAX_FORGE_TOTAL_BYTES} bytes"
            )));
        }
        clean.push(trimmed.to_string());
    }
    if clean.is_empty() {
        return Err(ApiError::BadRequest(
            "samples must contain at least one non-empty log line".to_string(),
        ));
    }
    Ok(clean)
}

fn build_in_process_engine(
    provider: Option<&str>,
    max_rounds: Option<usize>,
    melod_selection: Option<ForgeBackendSelection>,
) -> Result<(ForgeEngine, ForgeBackendSelection), ApiError> {
    let selection = select_in_process_backend(provider, melod_selection)?;
    let mut cfg = ForgeConfig::default();
    if let Some(r) = max_rounds {
        cfg.max_rounds = r.clamp(1, 8);
    }
    let engine = ForgeEngine::with_backend(cfg, Arc::clone(&selection.backend));
    Ok((engine, selection))
}

struct FanoutPromoteOutcome {
    promoted_nodes: usize,
    fanout_nodes: usize,
    synced_nodes: Vec<String>,
    failed_nodes: Vec<NodeSyncFailure>,
    /// Nodes that refused the push with 409 because they already hold a newer revision or a
    /// newer delete tombstone (FABLE wave 1). Neither synced to this revision nor failed.
    superseded_nodes: Vec<SupersededNode>,
    /// Synced nodes that confirmed `installed_disabled: true` for an `install_disabled` push
    /// (FABLE wave 3). A synced node missing here is an older release that ignored the field and
    /// installed the parser active.
    disabled_nodes: Vec<String>,
    generation: Option<u64>,
    hotswap_us: u64,
    persisted_path: Option<String>,
    parser_name: Option<String>,
    source_type: Option<String>,
    fingerprint: Option<String>,
}

/// A node that refused a stale revisioned write (HTTP 409 `stale_revision`).
#[derive(Debug, Clone)]
struct SupersededNode {
    node: String,
    active_revision: Option<i32>,
    tombstone_revision: Option<i32>,
}

/// Postgres revision carried by a promote fan-out (FABLE wave 1). Ingest refuses a promote
/// lower than the revision it holds, unless `replaces` names that revision (compare-and-set,
/// used to compensate an aborted promotion). `None` sends a legacy, unguarded promote.
#[derive(Debug, Clone, Copy, Default)]
struct FanoutRevision {
    revision: Option<i32>,
    replaces: Option<i32>,
    /// FABLE wave 3: send `lift_tombstone: true`, letting this compare-and-set reinstall a
    /// parser the node holds a delete tombstone for. Only the reconciler's ghost heal sets it.
    lift_tombstone: bool,
    /// FABLE wave 3: send `install_disabled: true`, so a node installs the parser and disables it
    /// under its own key lock before answering (for a disabled Postgres row). Older nodes ignore
    /// it; see [`FanoutPromoteOutcome::disabled_nodes`].
    install_disabled: bool,
    /// P1-09: send `replace_fingerprints: true`, telling warm ingest replicas to treat this push's
    /// fingerprints (+ embedded goldens) as authoritative instead of unioning stale fingerprints
    /// from a superseded revision (used by rollback, reconciliation, and CAS compensation).
    replace_fingerprints: bool,
    /// Privileged raw-VRL opt-in forwarded strictly for promotions authorized by an unrestricted
    /// platform-global admin or rows persisted in Postgres with `allow_raw_vrl = true`.
    allow_raw_vrl: bool,
}

impl FanoutRevision {
    const NONE: Self = Self {
        revision: None,
        replaces: None,
        lift_tombstone: false,
        install_disabled: false,
        replace_fingerprints: false,
        allow_raw_vrl: false,
    };

    fn at(revision: i32) -> Self {
        Self { revision: Some(revision), ..Self::NONE }
    }

    fn of(rec: Option<&ForgedParserRecord>) -> Self {
        rec.map_or(Self::NONE, |r| {
            Self::at(r.current_revision).with_allow_raw_vrl(r.allow_raw_vrl)
        })
    }

    fn cas(revision: i32, replaces: Option<i32>) -> Self {
        Self { revision: Some(revision), replaces, ..Self::NONE }
    }

    /// A compare-and-set that may also lift an older delete tombstone. Use only after checking
    /// Postgres never committed the revision being replaced (the reconciler's ghost heal).
    fn lifting_tombstone(self) -> Self {
        Self { lift_tombstone: true, ..self }
    }

    /// Install the parser disabled (a disabled Postgres row).
    fn installing_disabled(self) -> Self {
        Self { install_disabled: true, ..self }
    }

    /// Replace warm fingerprint bindings authoritatively instead of unioning prior bindings (`P1-09`).
    fn replacing_fingerprints(self) -> Self {
        Self { replace_fingerprints: true, ..self }
    }

    /// Honor raw VRL without declarative `ir:` on ingest for explicitly authorized rows.
    fn with_allow_raw_vrl(self, allow: bool) -> Self {
        Self { allow_raw_vrl: allow, ..self }
    }
}

/// Parse a 409 `stale_revision` body from ingest.
fn superseded_from_body(node: &str, body: &Value) -> Option<SupersededNode> {
    if body.get("stale_revision").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let rev = |k: &str| {
        body.get(k)
            .and_then(Value::as_u64)
            .and_then(|v| i32::try_from(v).ok())
    };
    Some(SupersededNode {
        node: node.to_string(),
        active_revision: rev("active_revision"),
        tombstone_revision: rev("tombstone_revision"),
    })
}

enum FanoutPromoteResult {
    Promoted(FanoutPromoteOutcome),
    Rejected422 {
        body: Value,
        synced_nodes: Vec<String>,
        failed_nodes: Vec<NodeSyncFailure>,
    },
}

/// Validate and clamp caller-supplied `min_entity_coverage` strictly into
/// `[DEFAULT_MIN_ENTITY_COVERAGE, 1.0]` (rejecting `NaN`, negative, or `< 0.55` overrides).
fn validate_and_clamp_min_entity_coverage(requested: Option<f64>) -> Result<f64, ApiError> {
    match requested {
        None => Ok(DEFAULT_MIN_ENTITY_COVERAGE),
        Some(v) => {
            if !v.is_finite() || v < DEFAULT_MIN_ENTITY_COVERAGE || v > 1.0 {
                return Err(ApiError::BadRequest(format!(
                    "min_entity_coverage must be finite and within [{DEFAULT_MIN_ENTITY_COVERAGE}, 1.0] (got {v})"
                )));
            }
            Ok(clamp_min_entity_coverage(v))
        }
    }
}

/// Collect all ingest nodes that may have applied an aborted promote and must receive
/// best-effort CAS compensation: every node in `synced_nodes` PLUS any node in `failed_nodes`
/// whose HTTP call failed without a response status (`status.is_none()`, e.g., timeout or dropped
/// connection where `nano-spool` may have already committed `.forge_control.json`).
fn nodes_to_compensate(synced_nodes: &[String], failed_nodes: &[NodeSyncFailure]) -> Vec<String> {
    let mut out = Vec::with_capacity(synced_nodes.len() + failed_nodes.len());
    let mut seen = BTreeSet::new();
    for node in synced_nodes {
        if seen.insert(node.clone()) {
            out.push(node.clone());
        }
    }
    for failed in failed_nodes {
        if failed.status.is_none() && seen.insert(failed.node.clone()) {
            out.push(failed.node.clone());
        }
    }
    out
}

fn superseded_nodes_json(nodes: &[SupersededNode]) -> Vec<Value> {
    nodes
        .iter()
        .map(|s| {
            json!({
                "node": s.node,
                "active_revision": s.active_revision,
                "tombstone_revision": s.tombstone_revision,
            })
        })
        .collect()
}

/// Best-effort compensating rollback across ingest nodes that accepted (or timed out uncertainly
/// during) a promotion when a peer node rejected or failed fan-out (prevents split-brain live
/// nodes after PG revert).
///
/// `aborted_revision` is the Postgres revision that was pushed and is being withdrawn. The
/// prior revision goes back as a compare-and-set against it, so a node that has since
/// received a newer revision from another API replica refuses the compensation (409).
///
/// FABLE wave 3 ordering rule: every caller compensates the synced nodes BEFORE
/// [`compensate_pg_after_fanout_failure`] reverts Postgres.
async fn compensate_synced_nodes_after_fanout_failure(
    synced_nodes: &[String],
    parser_name: &str,
    tenant_id: &str,
    allow_global_builtin_override: bool,
    prior: Option<&ForgedParserRecord>,
    internal_token: Option<&str>,
    aborted_revision: Option<i32>,
) {
    if synced_nodes.is_empty() {
        return;
    }
    if let Some(prev) = prior {
        match fanout_promote_parser_yaml_with_fingerprints(
            synced_nodes,
            &prev.yaml_body,
            tenant_id,
            prev.fingerprint.as_deref(),
            &prev.fingerprints,
            prev.source_hint.as_deref(),
            &[],
            allow_global_builtin_override,
            prev.is_builtin_override,
            internal_token,
            true,
            FanoutRevision::cas(prev.current_revision, aborted_revision)
                .replacing_fingerprints()
                .with_allow_raw_vrl(prev.allow_raw_vrl),
        )
        .await
        {
            Ok(FanoutPromoteResult::Promoted(outcome)) if outcome.failed_nodes.is_empty() => {}
            Ok(FanoutPromoteResult::Promoted(outcome)) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = ?aborted_revision,
                    prior_revision = prev.current_revision,
                    failed_nodes = ?outcome.failed_nodes,
                    "best-effort CAS compensation failed on one or more ingest nodes"
                );
            }
            Ok(FanoutPromoteResult::Rejected422 {
                body,
                failed_nodes,
                ..
            }) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = ?aborted_revision,
                    prior_revision = prev.current_revision,
                    failed_nodes = ?failed_nodes,
                    rejection = %summarize_reconcile_rejection(&body),
                    "best-effort CAS compensation rejected with 422 by ingest node"
                );
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = ?aborted_revision,
                    prior_revision = prev.current_revision,
                    error = %err,
                    "best-effort CAS compensation request failed"
                );
            }
        }
    } else {
        let (_synced, failed) = fanout_delete_to_ingest(
            synced_nodes,
            parser_name,
            tenant_id,
            internal_token,
            aborted_revision,
        )
        .await;
        let real_failures: Vec<&NodeSyncFailure> = failed
            .iter()
            .filter(|f| !matches!(f.status, Some(404) | Some(409)))
            .collect();
        if !real_failures.is_empty() {
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %parser_name,
                aborted_revision = ?aborted_revision,
                failed_nodes = ?real_failures,
                "best-effort delete compensation failed on one or more ingest nodes"
            );
        }
    }
}

/// Compensate Postgres after a PG-first promotion/rollback revision fails ingest fan-out. Call it
/// only AFTER [`compensate_synced_nodes_after_fanout_failure`] (FABLE wave 3 ordering rule).
/// Reverts the uncommitted revision ONLY if `(current_revision, status = 'active', yaml_body)`
/// still match under the canonical lock (`P1-08`); if revert fails due to a DB error, disables
/// the parser row so it is never left active.
async fn compensate_pg_after_fanout_failure(
    store: &dyn ForgeRegistryStore,
    tenant_id: &str,
    parser_name: &str,
    aborted_revision: i32,
    expected_aborted_yaml: &str,
    prior: Option<&ForgedParserRecord>,
    actor: Option<&str>,
) {
    if let Err(revert_err) = store
        .revert_uncommitted_promotion(
            tenant_id,
            parser_name,
            aborted_revision,
            Some(expected_aborted_yaml),
            prior,
        )
        .await
    {
        tracing::error!(
            tenant_id = %tenant_id,
            parser_name = %parser_name,
            aborted_revision,
            error = %revert_err,
            "failed to revert uncommitted PG parser revision after ingest fan-out failure; marking disabled"
        );
        let _ = store
            .set_status(tenant_id, parser_name, "disabled", actor)
            .await;
    }
}

/// P1-08 pre-flight guard: before pushing compensating prior revision `A` to synced ingest nodes,
/// verify that Postgres still holds our uncommitted `aborted_revision` as `active` with unchanged
/// `yaml_body`. If another operator/job concurrently disabled, GDPR-scrubbed, or superseded the
/// parser, skip BOTH node compensation and PG revert so disabled/scrubbed state is never clobbered!
async fn compensate_fanout_failure_guarded(
    store: Option<&dyn ForgeRegistryStore>,
    synced_nodes: &[String],
    parser_name: &str,
    tenant_id: &str,
    allow_global_builtin_override: bool,
    prior: Option<&ForgedParserRecord>,
    internal_token: Option<&str>,
    persisted_rec: Option<&ForgedParserRecord>,
    actor: Option<&str>,
) {
    if let (Some(s), Some(rec)) = (store, persisted_rec) {
        match s.get_parser(tenant_id, parser_name).await {
            Ok(Some(live))
                if live.current_revision == rec.current_revision
                    && live.status.eq_ignore_ascii_case("active")
                    && live.yaml_body == rec.yaml_body => {}
            Ok(live_opt) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = rec.current_revision,
                    live_revision = ?live_opt.as_ref().map(|r| r.current_revision),
                    live_status = ?live_opt.as_ref().map(|r| r.status.as_str()),
                    "skipping fan-out failure compensation (nodes + PG) because parser row was concurrently disabled, scrubbed, or superseded (P1-08)"
                );
                return;
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = rec.current_revision,
                    error = %err,
                    "PG state check failed before fan-out compensation; proceeding with CAS-fenced node + PG compensation"
                );
            }
        }
    }
    compensate_synced_nodes_after_fanout_failure(
        synced_nodes,
        parser_name,
        tenant_id,
        allow_global_builtin_override,
        prior,
        internal_token,
        persisted_rec.map(|r| r.current_revision),
    )
    .await;
    if let (Some(s), Some(rec)) = (store, persisted_rec) {
        compensate_pg_after_fanout_failure(
            s,
            tenant_id,
            parser_name,
            rec.current_revision,
            &rec.yaml_body,
            prior,
            actor,
        )
        .await;
    }
}

fn extract_ir_json_from_yaml(parser_yaml: &str) -> Option<Value> {
    parse_parser_yaml(parser_yaml)
        .ok()
        .and_then(|p| p.ir)
        .and_then(|ir| serde_json::to_value(ir).ok())
}

/// Extract the VRL transformation block from a `parser.yaml` document so the UI
/// can hand off any deterministic/AI draft directly into `VrlEditor` and
/// PostgreSQL `log_sources.parser_vrl` stores executable VRL.
pub(crate) fn extract_vrl_code_from_yaml(parser_yaml: &str) -> Option<String> {
    if let Ok(parsed) = parse_parser_yaml(parser_yaml) {
        if !parsed.parser_vrl.trim().is_empty() {
            return Some(parsed.parser_vrl);
        }
    }
    let doc: serde_yaml::Value = serde_yaml::from_str(parser_yaml).ok()?;
    let map = doc.as_mapping()?;
    for key in ["parser_vrl", "vrl"] {
        if let Some(code) = map
            .get(serde_yaml::Value::String(key.to_string()))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return Some(code.to_string());
        }
    }
    map.get(serde_yaml::Value::String("transform".to_string()))
        .and_then(|v| v.as_mapping())
        .and_then(|m| {
            m.get(serde_yaml::Value::String("vrl".to_string()))
                .or_else(|| m.get(serde_yaml::Value::String("source".to_string())))
        })
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
}

// =============================================================================
// Forge Promote -> LogSource Auto-Activation (Zero Vector, Fail-Open)
// =============================================================================

/// Decode a caller-supplied `log_source_id` (`lsrc_...` TypeID or standard UUID).
/// Rejects wrong TypeID prefixes (e.g. `alert_...`) so cross-entity IDs cannot collide.
pub(crate) fn decode_log_source_id(raw: &str) -> Result<Uuid, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("log_source_id must not be empty".to_string());
    }
    nanosiem_core::typeid::decode(nanosiem_core::typeid::log_source::PREFIX, trimmed)
        .map_err(|e| e.to_string())
}

/// Explicitly pinned deployment tenant (`NANO_ENCLAVE_ID` -> `NANO_TENANT_ID`), or `None` when unset.
fn resolve_explicit_deployment_tenant_id() -> Option<String> {
    for key in ["NANO_ENCLAVE_ID", "NANO_TENANT_ID"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Store abstraction for PostgreSQL `log_sources` lookup and zero-Vector activation.
#[async_trait]
pub(crate) trait ForgeLogSourceStore: Send + Sync {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<LogSource>, String>;
    async fn list_all(&self) -> Result<Vec<LogSource>, String>;
    async fn activate_forged(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
    ) -> Result<LogSource, String>;
    async fn activate_forged_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        _created_by: Option<Uuid>,
    ) -> Result<LogSource, String> {
        self.activate_forged(id, parser_vrl).await
    }
}

pub(crate) struct ServiceLogSourceStore<'a> {
    service: &'a LogSourceService,
    pool: Option<&'a PgPool>,
}

impl<'a> ServiceLogSourceStore<'a> {
    #[allow(dead_code)]
    pub(crate) fn new(service: &'a LogSourceService) -> Self {
        Self {
            service,
            pool: None,
        }
    }

    pub(crate) fn new_with_pool(service: &'a LogSourceService, pool: &'a PgPool) -> Self {
        Self {
            service,
            pool: Some(pool),
        }
    }
}

#[async_trait]
impl ForgeLogSourceStore for ServiceLogSourceStore<'_> {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<LogSource>, String> {
        match self.service.get(id).await {
            Ok(ls) => Ok(Some(ls)),
            Err(LogSourceServiceError::RepositoryError(LogSourceRepositoryError::NotFound(_))) => {
                Ok(None)
            }
            Err(err) => Err(err.to_string()),
        }
    }

    async fn list_all(&self) -> Result<Vec<LogSource>, String> {
        self.service.list(None).await.map_err(|e| e.to_string())
    }

    async fn activate_forged(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
    ) -> Result<LogSource, String> {
        self.service
            .activate_forged(id, parser_vrl)
            .await
            .map_err(|e| e.to_string())
    }

    async fn activate_forged_with_actor(
        &self,
        id: Uuid,
        parser_vrl: Option<&str>,
        created_by: Option<Uuid>,
    ) -> Result<LogSource, String> {
        let activated = self.activate_forged(id, parser_vrl).await?;
        if let (Some(pool), Some(actor_id)) = (self.pool, created_by) {
            if let Err(err) = sqlx::query(
                "UPDATE log_source_versions \
                 SET created_by = $2 \
                 WHERE log_source_id = $1 \
                   AND is_active = true \
                   AND created_by IS NULL \
                   AND change_reason = $3",
            )
            .bind(activated.id)
            .bind(actor_id)
            .bind(FORGED_LOG_SOURCE_VERSION_CHANGE_REASON)
            .execute(pool)
            .await
            {
                tracing::warn!(
                    log_source_id = %activated.id,
                    actor = %actor_id,
                    error = %err,
                    "failed to stamp created_by on forged log_source_versions row (non-fatal)"
                );
            }
        }
        Ok(activated)
    }
}

/// Matches `nanosiem_core::log_sources::repository::status::FORGED_VERSION_CHANGE_REASON`.
const FORGED_LOG_SOURCE_VERSION_CHANGE_REASON: &str = "forged via ocsf-forge";

/// Normalize a promoted source slug by stripping any trailing `_ocsf` suffix (case-insensitive)
/// when the stem is non-empty so Forge never creates a 2-name mismatch (`foo_ocsf` vs `foo`).
pub(crate) fn canonical_forge_source_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() > 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b"_ocsf") {
        trimmed[..trimmed.len() - 5].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Align the promoted parser's canonical `source_type` with the target PostgreSQL `LogSource`'s
/// `match_values` (or non-generic `source_type`) so Forge promotion never produces a 2-name mismatch.
pub(crate) fn align_canonical_source_type_with_log_source(
    target: &LogSource,
    promoted_source_type: &str,
) -> String {
    let promoted_slug = canonical_forge_source_slug(promoted_source_type);
    if let Some(match_values) = target.match_values.as_deref() {
        let clean: Vec<&str> = match_values
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect();
        if let Some(exact) = clean.iter().find(|mv| {
            canonical_forge_source_slug(mv).eq_ignore_ascii_case(&promoted_slug)
        }) {
            return canonical_forge_source_slug(exact);
        }
        if let Some(first) = clean.first() {
            let aligned = canonical_forge_source_slug(first);
            if !aligned.eq_ignore_ascii_case(&promoted_slug) {
                tracing::warn!(
                    log_source_id = %target.id,
                    promoted_source_type = %promoted_source_type,
                    aligned_source_type = %aligned,
                    "normalizing forged parser source_type to match target log_sources.match_values[0]"
                );
            }
            return aligned;
        }
    }

    let ls_type = canonical_forge_source_slug(&target.source_type);
    let is_generic_transport = matches!(
        ls_type.to_ascii_lowercase().as_str(),
        "" | "routed" | "splunk_hec" | "hec" | "http" | "syslog" | "vector" | "unknown" | "raw" | "json" | "default"
    );
    if !is_generic_transport {
        return ls_type;
    }

    promoted_slug
}

/// Outcome of attempting to auto-activate a matching PostgreSQL `log_sources` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LogSourceActivationOutcome {
    pub activated: bool,
    pub log_source_id: Option<String>,
    pub log_source_uuid: Option<Uuid>,
    pub canonical_source_type: Option<String>,
}

/// Verify that a resolved `LogSource` is permitted under the caller's [`ScopeSet`].
pub(crate) fn log_source_allowed_for_scope(source: &LogSource, scope: &ScopeSet) -> bool {
    if !scope.is_restricted() {
        return true;
    }
    let denied_names: BTreeSet<String> = scope
        .deny_set()
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let denied_bases: BTreeSet<&str> = denied_names
        .iter()
        .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
        .collect();
    let is_denied = |raw: &str| -> bool {
        let lc = raw.trim().to_ascii_lowercase();
        if lc.is_empty() {
            return false;
        }
        let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
        denied_names.contains(&lc) || denied_bases.contains(base)
    };

    let route_key = nanosiem_core::log_sources::connect::source_route_key(source);
    if is_denied(&route_key)
        || is_denied(&source.source_type)
        || is_denied(&source.name)
        || is_denied(&nanosiem_core::vector_naming::safe_name(&source.name))
    {
        return false;
    }
    if let Some(ref vals) = source.match_values {
        if vals.iter().any(|v| is_denied(v)) {
            return false;
        }
    }
    true
}

/// Deterministically resolve a non-enrichment `LogSource` by `promoted_source_type`
/// or `source_hint` when no explicit `log_source_id` was supplied.
///
/// Precedence across all candidates (preferring `lifecycle_status == "draft"`):
/// 1. Exact route key / `match_values` match (how Quick Connect / AddFeed store slugs)
/// 2. Exact `source_type` match (only when unambiguous — never guesses across multiple generic rows)
/// 3. Exact `name` match
pub(crate) fn resolve_log_source_for_forge<'a>(
    sources: &'a [LogSource],
    promoted_source_type: &str,
    source_hint: Option<&str>,
) -> Option<&'a LogSource> {
    let mut candidates: Vec<String> = Vec::new();
    let mut push_candidate = |raw: &str| {
        let trimmed = raw.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && !candidates.iter().any(|c| c == &trimmed) {
            candidates.push(trimmed);
        }
    };
    push_candidate(promoted_source_type);
    if let Some(hint) = source_hint {
        push_candidate(hint);
    }
    if let Some(stripped) = promoted_source_type.trim().strip_suffix("_ocsf") {
        push_candidate(stripped);
    }
    if candidates.is_empty() {
        return None;
    }

    let log_sources: Vec<&LogSource> = sources
        .iter()
        .filter(|s| s.kind != "enrichment")
        .collect();

    let pick_unique = |matches: Vec<&'a LogSource>| -> Option<&'a LogSource> {
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    };

    // B9: Strictly restrict implicit auto-binding (when `log_source_id` is omitted) to
    // `lifecycle_status == "draft"` rows so promoting a parser can NEVER hijack an
    // already-active or intentionally disabled non-draft log source by name/type match!
    let pool: Vec<&LogSource> = log_sources
        .iter()
        .copied()
        .filter(|ls| ls.lifecycle_status == "draft")
        .collect();

    // Tier 1: match_values / source_route_key match (Quick Connect / AddFeed route key).
    for key in &candidates {
        let matches: Vec<&LogSource> = pool
            .iter()
            .copied()
            .filter(|ls| {
                ls.match_values
                    .as_deref()
                    .is_some_and(|vals| vals.iter().any(|v| v.trim().eq_ignore_ascii_case(key)))
                    || nanosiem_core::log_sources::connect::source_route_key(ls)
                        .eq_ignore_ascii_case(key)
            })
            .collect();
        if let Some(found) = pick_unique(matches) {
            return Some(found);
        }
    }

    // Tier 2: exact source_type match (only when unambiguous so generic transports like
    // `routed` or `splunk_hec` with multiple unrelated feeds are never mis-activated).
    for key in &candidates {
        let matches: Vec<&LogSource> = pool
            .iter()
            .copied()
            .filter(|ls| ls.source_type.trim().eq_ignore_ascii_case(key))
            .collect();
        if let Some(found) = pick_unique(matches) {
            return Some(found);
        }
    }

    // Tier 3: exact name match.
    for key in &candidates {
        let matches: Vec<&LogSource> = pool
            .iter()
            .copied()
            .filter(|ls| ls.name.trim().eq_ignore_ascii_case(key))
            .collect();
        if let Some(found) = pick_unique(matches) {
            return Some(found);
        }
    }

    None
}

/// Fail-open auto-activation of the matching PostgreSQL `log_sources` row after
/// an `ocsf-forge` promotion succeeds live on `nanostore`.
///
/// NEVER fails an already-promoted parser hot-swap: logs a warning and returns
/// `LogSourceActivationOutcome { activated: false, log_source_id: None }` on
/// RBAC/scope/tenant mismatch, invalid/missing ID, or database error.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_activate_log_source_after_promote(
    auth: &AuthContext,
    explicit_log_source_id: Option<&str>,
    promoted_source_type: &str,
    source_hint: Option<&str>,
    parser_code: Option<&str>,
    explicit_deployment_tenant: Option<&str>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
) -> LogSourceActivationOutcome {
    let Some(store) = log_source_store else {
        return LogSourceActivationOutcome::default();
    };

    if ensure_permission(auth, permissions::LOG_SOURCES_EDIT).is_err()
        && ensure_permission(auth, permissions::PARSERS_EDIT).is_err()
    {
        tracing::warn!(
            user_id = %auth.user_id(),
            "skipping log source auto-activation after forge promote: caller lacks log_sources:edit and parsers:edit"
        );
        return LogSourceActivationOutcome::default();
    }

    if let Some(deploy_tenant) = explicit_deployment_tenant
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let Ok(caller_tenant) = try_derive_tenant_id(auth) else {
            tracing::warn!(
                user_id = %auth.user_id(),
                deployment_tenant = %deploy_tenant,
                "skipping log source auto-activation after forge promote: invalid caller tenant scope"
            );
            return LogSourceActivationOutcome::default();
        };
        if caller_tenant != deploy_tenant {
            tracing::warn!(
                caller_tenant = %caller_tenant,
                deployment_tenant = %deploy_tenant,
                "skipping log source auto-activation after forge promote: caller tenant does not match deployment log_sources store"
            );
            return LogSourceActivationOutcome::default();
        }
    }

    let explicit_id_trimmed = explicit_log_source_id
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let target: LogSource = if let Some(raw_id) = explicit_id_trimmed {
        let uuid = match decode_log_source_id(raw_id) {
            Ok(id) => id,
            Err(err) => {
                tracing::warn!(
                    log_source_id = %raw_id,
                    error = %err,
                    "skipping log source auto-activation after forge promote: invalid log_source_id"
                );
                return LogSourceActivationOutcome::default();
            }
        };
        match store.find_by_id(uuid).await {
            Ok(Some(ls)) => ls,
            Ok(None) => {
                tracing::warn!(
                    log_source_id = %raw_id,
                    "skipping log source auto-activation after forge promote: target log_sources row not found"
                );
                return LogSourceActivationOutcome::default();
            }
            Err(err) => {
                tracing::warn!(
                    log_source_id = %raw_id,
                    error = %err,
                    "skipping log source auto-activation after forge promote: failed to load target log_sources row"
                );
                return LogSourceActivationOutcome::default();
            }
        }
    } else {
        let sources = match store.list_all().await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    source_type = %promoted_source_type,
                    source_hint = ?source_hint,
                    error = %err,
                    "skipping log source auto-activation after forge promote: failed to list log_sources"
                );
                return LogSourceActivationOutcome::default();
            }
        };
        match resolve_log_source_for_forge(&sources, promoted_source_type, source_hint) {
            Some(ls) => ls.clone(),
            None => {
                tracing::warn!(
                    source_type = %promoted_source_type,
                    source_hint = ?source_hint,
                    "no unambiguous PostgreSQL log_sources row matched promoted forged parser; skipping auto-activation"
                );
                return LogSourceActivationOutcome::default();
            }
        }
    };

    if target.kind == "enrichment" {
        tracing::warn!(
            log_source_id = %target.id,
            log_source_name = %target.name,
            "skipping log source auto-activation after forge promote: enrichment sources are not log parsers"
        );
        return LogSourceActivationOutcome::default();
    }

    // B9: Protect already-active and intentionally disabled log sources from being hijacked
    // or silently re-enabled by `activate_forged`.
    if target.lifecycle_status != "draft" {
        tracing::warn!(
            log_source_id = %target.id,
            log_source_name = %target.name,
            lifecycle_status = %target.lifecycle_status,
            enabled = target.enabled,
            "skipping log source auto-activation after forge promote: target log source is not in draft lifecycle_status"
        );
        return LogSourceActivationOutcome::default();
    }

    let scope = auth.effective_viewer_scope();
    if !log_source_allowed_for_scope(&target, &scope) {
        tracing::warn!(
            log_source_id = %target.id,
            log_source_name = %target.name,
            "skipping log source auto-activation after forge promote: target log source is outside caller scope"
        );
        return LogSourceActivationOutcome::default();
    }

    let canonical_source_type =
        align_canonical_source_type_with_log_source(&target, promoted_source_type);
    let created_by = (!auth.user_id().is_nil()).then(|| auth.user_id());

    match store
        .activate_forged_with_actor(target.id, parser_code, created_by)
        .await
    {
        Ok(activated) => {
            let encoded = nanosiem_core::typeid::encode(
                nanosiem_core::typeid::log_source::PREFIX,
                &activated.id,
            );
            tracing::info!(
                log_source_id = %encoded,
                log_source_name = %activated.name,
                source_type = %canonical_source_type,
                "auto-activated PostgreSQL log_sources row + log_source_versions entry after ocsf-forge promotion"
            );
            LogSourceActivationOutcome {
                activated: true,
                log_source_id: Some(encoded),
                log_source_uuid: Some(activated.id),
                canonical_source_type: Some(canonical_source_type),
            }
        }
        Err(err) => {
            tracing::warn!(
                log_source_id = %target.id,
                log_source_name = %target.name,
                error = %err,
                "ocsf-forge parser promoted live, but PostgreSQL log_sources auto-activation failed (fail-open)"
            );
            LogSourceActivationOutcome::default()
        }
    }
}

pub(crate) fn ensure_parser_name_in_scope(parser_name: &str, scope: &ScopeSet) -> Result<(), ApiError> {
    if !scope.is_restricted() {
        return Ok(());
    }
    let denied_names: BTreeSet<String> = scope
        .deny_set()
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let denied_bases: BTreeSet<&str> = denied_names
        .iter()
        .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
        .collect();
    let probe = json!({ "parser_name": parser_name });
    if !forge_source_allowed_for_scope(&probe, scope, &denied_names, &denied_bases) {
        return Err(ApiError::Forbidden(format!(
            "caller scope does not allow access to parser `{parser_name}`"
        )));
    }
    Ok(())
}

/// Push a 5-Gate-verified `parser_yaml` to `POST /internal/parsers/forge/promote` across EVERY
/// ingest node in `ingest_base_urls` with `X-Nano-Internal-Token` and server-derived `tenant_id`.
///
/// When `allow_partial_failure` is `true` (Postgres persistence is enabled so callers will
/// persist the authoritative revision unless ingest rejects with 422), unreachable or failing
/// ingest nodes are captured in `failed_nodes` instead of aborting the response with 503,
/// allowing callers to observe per-node sync status and pods to reconcile from PG.
#[allow(clippy::too_many_arguments)]
async fn fanout_promote_parser_yaml(
    ingest_base_urls: &[String],
    parser_yaml: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    source_hint: Option<&str>,
    samples: &[String],
    allow_global_builtin_override: bool,
    is_repair: bool,
    internal_token: Option<&str>,
    allow_partial_failure: bool,
    control: FanoutRevision,
) -> Result<FanoutPromoteResult, ApiError> {
    fanout_promote_parser_yaml_with_fingerprints(
        ingest_base_urls,
        parser_yaml,
        tenant_id,
        fingerprint,
        &[],
        source_hint,
        samples,
        allow_global_builtin_override,
        is_repair,
        internal_token,
        allow_partial_failure,
        control,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fanout_promote_parser_yaml_with_fingerprints(
    ingest_base_urls: &[String],
    parser_yaml: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    extra_fingerprints: &[String],
    source_hint: Option<&str>,
    samples: &[String],
    allow_global_builtin_override: bool,
    is_repair: bool,
    internal_token: Option<&str>,
    allow_partial_failure: bool,
    control: FanoutRevision,
) -> Result<FanoutPromoteResult, ApiError> {
    if ingest_base_urls.is_empty() {
        return Ok(FanoutPromoteResult::Promoted(FanoutPromoteOutcome {
            promoted_nodes: 0,
            fanout_nodes: 0,
            synced_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            superseded_nodes: Vec::new(),
            disabled_nodes: Vec::new(),
            generation: None,
            hotswap_us: 0,
            persisted_path: None,
            parser_name: None,
            source_type: None,
            fingerprint: fingerprint.map(str::to_owned),
        }));
    }

    let body_tenant = if allow_global_builtin_override {
        Value::Null
    } else {
        json!(tenant_id)
    };
    let header_tenant: Option<String> = if allow_global_builtin_override {
        None
    } else {
        Some(tenant_id.to_string())
    };
    let mut promote_body = json!({
        "parser_yaml": parser_yaml,
        "tenant_id": body_tenant,
        "fingerprint": fingerprint,
        "source_hint": source_hint,
        "allow_global_builtin_override": allow_global_builtin_override,
        "is_repair": is_repair,
    });
    if !extra_fingerprints.is_empty() {
        if let Some(obj) = promote_body.as_object_mut() {
            obj.insert("fingerprints".to_string(), json!(extra_fingerprints));
        }
    }
    if !samples.is_empty() {
        if let Some(obj) = promote_body.as_object_mut() {
            obj.insert("samples".to_string(), json!(samples));
        }
    }
    if control.allow_raw_vrl {
        if let Some(obj) = promote_body.as_object_mut() {
            obj.insert("allow_raw_vrl".to_string(), json!(true));
        }
    }
    // A platform-global built-in swap is keyed outside the tenant on ingest; it stays a
    // legacy (unguarded) write rather than mixing a tenant's revision into the global key.
    if !allow_global_builtin_override {
        if let Some(obj) = promote_body.as_object_mut() {
            if let Some(r) = control.revision.filter(|r| *r >= 0) {
                obj.insert("revision".to_string(), json!(r));
            }
            if let Some(r) = control.replaces.filter(|r| *r >= 0) {
                obj.insert("replaces_revision".to_string(), json!(r));
                if control.lift_tombstone {
                    obj.insert("lift_tombstone".to_string(), json!(true));
                }
            }
            if control.install_disabled {
                obj.insert("install_disabled".to_string(), json!(true));
            }
            if control.replace_fingerprints {
                obj.insert("replace_fingerprints".to_string(), json!(true));
            }
        }
    }

    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let promote_body = promote_body.clone();
        let header_tenant = header_tenant.clone();
        let internal_token = internal_token.map(str::to_owned);
        async move {
            let res = proxy_post_to_ingest(
                &base,
                "promote",
                &promote_body,
                header_tenant.as_deref(),
                internal_token.as_deref(),
                PROXY_PROMOTE_TIMEOUT_SECS,
            )
            .await;

            // B7: NEVER fall back to `/internal/parsers/forge/synth` or `/repair` on 404, which
            // would synthesize divergent parsers per node; surface a clean node-incompatible error!
            match res {
                Ok((StatusCode::NOT_FOUND, _)) => (
                    base.clone(),
                    Ok((
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "error": format!("ingest node {base} is incompatible: returned 404 for /internal/parsers/forge/promote (upgrade ingest node; per-node re-synthesis fallback is disabled)")
                        })),
                    )),
                ),
                other => (base, other),
            }
        }
    });

    let results = futures::future::join_all(futs).await;
    let fanout_nodes = results.len();
    let mut synced_nodes: Vec<String> = Vec::new();
    let mut failed_nodes: Vec<NodeSyncFailure> = Vec::new();
    let mut superseded_nodes: Vec<SupersededNode> = Vec::new();
    let mut disabled_nodes: Vec<String> = Vec::new();
    let mut rejected_422_body: Option<Value> = None;
    let mut max_generation: Option<u64> = None;
    let mut max_hotswap_us = 0u64;
    let mut persisted_path: Option<String> = None;
    let mut parser_name: Option<String> = None;
    let mut source_type: Option<String> = None;
    let mut returned_fp: Option<String> = None;

    for (base, res) in results {
        match res {
            Ok((StatusCode::OK, Json(body))) => {
                let ok_flag = body
                    .get("promoted")
                    .and_then(Value::as_bool)
                    .or_else(|| body.get("promoted_v2").and_then(Value::as_bool))
                    .unwrap_or(true);
                if !ok_flag {
                    let msg = body
                        .get("rejection_reason")
                        .or_else(|| body.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("ingest node rejected promotion")
                        .to_string();
                    failed_nodes.push(NodeSyncFailure {
                        node: base,
                        status: Some(422),
                        error: msg,
                    });
                    if rejected_422_body.is_none() {
                        rejected_422_body = Some(body);
                    }
                    continue;
                }
                if body.get("installed_disabled").and_then(Value::as_bool) == Some(true) {
                    disabled_nodes.push(base.clone());
                }
                synced_nodes.push(base);
                if let Some(gen) = body.get("generation").and_then(Value::as_u64) {
                    max_generation = Some(max_generation.map_or(gen, |g| g.max(gen)));
                }
                if let Some(us) = body.get("hotswap_us").and_then(Value::as_u64) {
                    max_hotswap_us = max_hotswap_us.max(us);
                }
                if persisted_path.is_none() {
                    persisted_path = body
                        .get("persisted_path")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if parser_name.is_none() {
                    parser_name = body
                        .get("parser_name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if source_type.is_none() {
                    source_type = body
                        .get("source_type")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if returned_fp.is_none() {
                    returned_fp = body
                        .get("fingerprint")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }
            Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body))) => {
                let msg = body
                    .get("rejection_reason")
                    .or_else(|| body.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("ingest node rejected promotion (422)")
                    .to_string();
                failed_nodes.push(NodeSyncFailure {
                    node: base,
                    status: Some(422),
                    error: msg,
                });
                if rejected_422_body.is_none() {
                    rejected_422_body = Some(body);
                }
            }
            Ok((StatusCode::CONFLICT, Json(body)))
                if superseded_from_body(&base, &body).is_some() =>
            {
                // FABLE wave 1: the node already holds a newer revision (or a newer delete) from
                // another API replica. Nothing to install and nothing to compensate there.
                if let Some(s) = superseded_from_body(&base, &body) {
                    tracing::info!(
                        node = %s.node,
                        pushed_revision = ?control.revision,
                        active_revision = ?s.active_revision,
                        tombstone_revision = ?s.tombstone_revision,
                        "ingest node already holds a newer forged-parser state; push superseded"
                    );
                    superseded_nodes.push(s);
                }
            }
            Ok((status, Json(body))) => {
                let msg = body
                    .get("error")
                    .or_else(|| body.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("promotion failed")
                    .to_string();
                failed_nodes.push(NodeSyncFailure {
                    node: base,
                    status: Some(status.as_u16()),
                    error: msg,
                });
            }
            Err(err) => {
                failed_nodes.push(NodeSyncFailure {
                    node: base,
                    status: None,
                    error: err.to_string(),
                });
            }
        }
    }

    if let Some(body) = rejected_422_body {
        return Ok(FanoutPromoteResult::Rejected422 {
            body,
            synced_nodes,
            failed_nodes,
        });
    }

    let promoted_nodes = synced_nodes.len();
    if !failed_nodes.is_empty() && !allow_partial_failure {
        let summary: Vec<String> = failed_nodes
            .iter()
            .map(|f| match f.status {
                Some(code) => format!("{}: HTTP {code} ({})", f.node, f.error),
                None => format!("{}: {}", f.node, f.error),
            })
            .collect();
        return Err(ApiError::ServiceUnavailable(format!(
            "parser forge promote fan-out failed ({promoted_nodes}/{fanout_nodes} ingest nodes promoted): {}",
            summary.join("; ")
        )));
    }

    Ok(FanoutPromoteResult::Promoted(FanoutPromoteOutcome {
        promoted_nodes,
        fanout_nodes,
        synced_nodes,
        failed_nodes,
        superseded_nodes,
        disabled_nodes,
        generation: max_generation,
        hotswap_us: max_hotswap_us,
        persisted_path,
        parser_name,
        source_type,
        fingerprint: returned_fp,
    }))
}

/// HTTP status for a compensated fan-out failure across ingest nodes.
/// Maps unanimous upstream `429 Too Many Requests` (ingest promote concurrency busy) to `429`
/// instead of `502 Bad Gateway` so transient backpressure is reported honestly and does not
/// page on-call / Sentry as an upstream `5xx` outage.
fn fanout_failure_status(failed_nodes: &[NodeSyncFailure]) -> StatusCode {
    if !failed_nodes.is_empty() && failed_nodes.iter().all(|f| f.status == Some(429)) {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// Result of an enable/disable fan-out.
#[derive(Debug, Default)]
struct StatusFanoutOutcome {
    synced: Vec<String>,
    failed: Vec<NodeSyncFailure>,
    /// Nodes that refused the toggle with 409 because they hold a newer revision or a newer
    /// delete tombstone than the row being pushed (FABLE wave 2). Neither synced nor failed.
    superseded: Vec<SupersededNode>,
}

/// `revision` (FABLE wave 2) is the Postgres revision of the row whose status is pushed. Ingest
/// refuses (409) an enable/disable older than the revision it holds or its delete tombstone,
/// and the promote fallback (re-enable on a node that lacks the parser) carries it too, so a
/// stale re-enable cannot bring a deleted parser back. `None` sends a legacy, unguarded toggle.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn fanout_status_update_to_ingest(
    ingest_base_urls: &[String],
    parser_name: &str,
    status: &str,
    yaml_body: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    source_hint: Option<&str>,
    internal_token: Option<&str>,
    revision: Option<i32>,
) -> StatusFanoutOutcome {
    fanout_status_update_to_ingest_with_override(
        ingest_base_urls,
        parser_name,
        status,
        yaml_body,
        tenant_id,
        fingerprint,
        &[],
        source_hint,
        false,
        false,
        internal_token,
        revision,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fanout_status_update_to_ingest_with_override(
    ingest_base_urls: &[String],
    parser_name: &str,
    status: &str,
    yaml_body: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    fingerprints: &[String],
    source_hint: Option<&str>,
    is_builtin_override: bool,
    allow_raw_vrl: bool,
    internal_token: Option<&str>,
    revision: Option<i32>,
) -> StatusFanoutOutcome {
    if ingest_base_urls.is_empty() {
        return StatusFanoutOutcome::default();
    }
    let subpath = format!("{parser_name}/status");
    let mut patch_body = json!({
        "tenant_id": tenant_id,
        "status": status,
        "disabled": status == "disabled",
    });
    let mut promote_fallback_body = json!({
        "parser_yaml": yaml_body,
        "tenant_id": tenant_id,
        "fingerprint": fingerprint,
        "fingerprints": fingerprints,
        "source_hint": source_hint,
        "allow_global_builtin_override": false,
        "is_repair": is_builtin_override,
    });
    if allow_raw_vrl {
        promote_fallback_body["allow_raw_vrl"] = json!(true);
    }
    if let Some(r) = revision.filter(|r| *r >= 0) {
        patch_body["revision"] = json!(r);
        promote_fallback_body["revision"] = json!(r);
    }

    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let subpath = subpath.clone();
        let patch_body = patch_body.clone();
        let promote_fallback_body = promote_fallback_body.clone();
        let tenant_id = tenant_id.to_string();
        let status = status.to_string();
        let internal_token = internal_token.map(str::to_owned);
        async move {
            let res = proxy_patch_to_ingest(
                &base,
                &subpath,
                &patch_body,
                Some(&tenant_id),
                internal_token.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await;

            // Rolling compatibility: when re-enabling on an ingest node without PATCH /status,
            // fall back cleanly to POST /promote only when YAML is available.
            if status == "active"
                && !yaml_body.trim().is_empty()
                && matches!(res, Ok((StatusCode::NOT_FOUND, _)))
            {
                let fb = proxy_post_to_ingest(
                    &base,
                    "promote",
                    &promote_fallback_body,
                    Some(&tenant_id),
                    internal_token.as_deref(),
                    PROXY_FAST_TIMEOUT_SECS,
                )
                .await;
                return (base, fb);
            }
            (base, res)
        }
    });

    let results = futures::future::join_all(futs).await;
    let mut out = StatusFanoutOutcome::default();
    for (base, res) in results {
        match res {
            Ok((st, _)) if st.is_success() => out.synced.push(base),
            Ok((StatusCode::CONFLICT, Json(body)))
                if superseded_from_body(&base, &body).is_some() =>
            {
                if let Some(s) = superseded_from_body(&base, &body) {
                    tracing::info!(
                        node = %s.node,
                        pushed_revision = ?revision,
                        active_revision = ?s.active_revision,
                        tombstone_revision = ?s.tombstone_revision,
                        status,
                        "ingest node already holds a newer forged-parser state; status push superseded"
                    );
                    out.superseded.push(s);
                }
            }
            Ok((st, Json(body))) => {
                let msg = body
                    .get("error")
                    .or_else(|| body.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("status sync failed")
                    .to_string();
                out.failed.push(NodeSyncFailure {
                    node: base,
                    status: Some(st.as_u16()),
                    error: msg,
                });
            }
            Err(err) => out.failed.push(NodeSyncFailure {
                node: base,
                status: None,
                error: err.to_string(),
            }),
        }
    }
    out
}

/// `revision` (FABLE wave 1) is the Postgres revision of the delete: ingest keeps it as a
/// tombstone so a stale push of an older revision cannot reinstall the parser, and refuses
/// (409) a delete older than the revision it holds. `None` sends a legacy delete.
async fn fanout_delete_to_ingest(
    ingest_base_urls: &[String],
    parser_name: &str,
    tenant_id: &str,
    internal_token: Option<&str>,
    revision: Option<i32>,
) -> (Vec<String>, Vec<NodeSyncFailure>) {
    if ingest_base_urls.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let parser_name = parser_name.to_string();
        let tenant_id = tenant_id.to_string();
        let internal_token = internal_token.map(str::to_owned);
        async move {
            let res = proxy_delete_to_ingest(
                &base,
                &parser_name,
                Some(&tenant_id),
                internal_token.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
                revision,
            )
            .await;
            (base, res)
        }
    });

    let results = futures::future::join_all(futs).await;
    let mut synced = Vec::new();
    let mut failed = Vec::new();
    for (base, res) in results {
        match res {
            Ok((st, _)) if st.is_success() => synced.push(base),
            Ok((st, Json(body))) => {
                let msg = body
                    .get("error")
                    .or_else(|| body.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("delete sync failed")
                    .to_string();
                failed.push(NodeSyncFailure {
                    node: base,
                    status: Some(st.as_u16()),
                    error: msg,
                });
            }
            Err(err) => failed.push(NodeSyncFailure {
                node: base,
                status: None,
                error: err.to_string(),
            }),
        }
    }
    (synced, failed)
}

pub(crate) async fn forge_profile_inner(
    auth: &AuthContext,
    req: ParsersForgeProfileRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    let samples = sanitize_samples(req.samples)?;

    if let Some(base) = ingest_base_urls.first() {
        let body = json!({ "samples": samples });
        return proxy_post_to_ingest(
            base,
            "profile",
            &body,
            None,
            internal_token,
            PROXY_FAST_TIMEOUT_SECS,
        )
        .await;
    }

    let ocsf_version = OcsfContract::global().version().to_string();
    let profile = tokio::task::spawn_blocking(move || profile_samples(&samples))
        .await
        .map_err(|e| ApiError::InternalError(format!("forge profile worker failed: {e}")))?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "ocsf_version": ocsf_version,
            "profile": profile,
        })),
    ))
}

pub(crate) async fn forge_synth_inner(
    auth: &AuthContext,
    req: ParsersForgeSynthRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_synth_inner_with_stores(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        None,
        None,
    )
    .await
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn forge_synth_inner_with_store(
    auth: &AuthContext,
    req: ParsersForgeSynthRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_synth_inner_with_stores(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        store,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_post_promote_backparse(
    synced_nodes: &[String],
    internal_token: Option<&str>,
    tenant_id: &str,
    source_hint: Option<&str>,
    promoted_source_type: &str,
    activation_log_source_id: Option<&str>,
    req_log_source_id: Option<&str>,
    backparse_recent: bool,
    backparse_all_historical: bool,
    backparse_jobs: Option<&Arc<BackparseJobRegistry>>,
) -> BackparseSummary {
    let mut candidate_source_types: Vec<String> = Vec::new();
    if let Some(hint) = source_hint {
        candidate_source_types.push(hint.to_string());
    }
    candidate_source_types.push(promoted_source_type.to_string());
    let deduped_source_types = dedupe_source_types(&candidate_source_types);
    let primary_source_type = deduped_source_types
        .first()
        .cloned()
        .unwrap_or_else(|| promoted_source_type.to_string());

    let mut summary = if backparse_recent {
        run_fast_recent_backparse(
            synced_nodes,
            internal_token,
            tenant_id,
            &deduped_source_types,
            DEFAULT_FAST_BACKPARSE_WINDOW_MINS,
            DEFAULT_FAST_BACKPARSE_MAX_ROWS,
        )
        .await
    } else {
        BackparseSummary {
            attempted: false,
            window_mins: DEFAULT_FAST_BACKPARSE_WINDOW_MINS,
            ..Default::default()
        }
    };

    if backparse_all_historical {
        if let Some(registry) = backparse_jobs {
            let normalized_req_ls_id = req_log_source_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|raw| {
                    decode_log_source_id(raw)
                        .map(|uuid| {
                            nanosiem_core::typeid::encode(
                                nanosiem_core::typeid::log_source::PREFIX,
                                &uuid,
                            )
                        })
                        .unwrap_or_else(|_| raw.to_string())
                });
            let job_log_source_id = activation_log_source_id
                .map(str::to_owned)
                .or(normalized_req_ls_id)
                .unwrap_or_else(|| primary_source_type.clone());
            let job_snap = registry.start_slow_job(
                tenant_id.to_string(),
                job_log_source_id,
                primary_source_type,
                synced_nodes.to_vec(),
                internal_token.map(str::to_owned),
            );
            summary.slow_job = Some(job_snap);
        }
    }

    summary
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_synth_inner_with_stores(
    auth: &AuthContext,
    req: ParsersForgeSynthRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_synth_inner_with_stores_and_backparse(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        store,
        log_source_store,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_synth_inner_with_stores_and_backparse(
    auth: &AuthContext,
    req: ParsersForgeSynthRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
    backparse_jobs: Option<&Arc<BackparseJobRegistry>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_synth_inner_with_stores_and_backparse_guarded(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        store,
        log_source_store,
        backparse_jobs,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_synth_inner_with_stores_and_backparse_guarded(
    auth: &AuthContext,
    req: ParsersForgeSynthRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
    backparse_jobs: Option<&Arc<BackparseJobRegistry>>,
    expected_state: Option<ExpectedForgeRowState>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_CREATE)?;
    if req.promote {
        ensure_permission(auth, permissions::PARSERS_EDIT)?;
    }
    let samples = sanitize_samples(req.samples)?;
    let tenant_id = try_derive_tenant_id(auth)?;

    if req.promote && ingest_base_urls.is_empty() && store.is_none() {
        return Err(ApiError::BadRequest(
            "live promotion (`promote: true`) requires NANO_OCSF_INGEST_URLS or NANO_OCSF_INGEST_URL targeting a running nano-ocsf ingest server"
                .to_string(),
        ));
    }

    let fingerprint = req
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| nano_spool::ingest::structural_fingerprint(&samples[0]));

    // P1-3 / B11: ALWAYS synthesize in-process via meloD AI Gateway (with SSRF safety + PG credentials)
    // bounded by a concurrency Semaphore (`MAX_CONCURRENT_FORGE_SYNTHS`) and wall-clock timeout
    // (`FORGE_SYNTH_TIMEOUT_SECS`) so slow LLM runs cannot starve API worker tasks.
    let (engine, active_sel) =
        build_in_process_engine(req.provider.as_deref(), req.max_rounds, melod_selection)?;
    let _synth_permit = acquire_forge_synth_permit_with_wait(
        forge_synth_semaphore(),
        Duration::from_millis(FORGE_SYNTH_QUEUE_WAIT_MS),
    )
    .await?;
    // Offload CPU-heavy synchronous profiling/IR-lowering/VRL-compile/5-Gate verification onto
    // the blocking pool so offline synthesis cannot starve Tokio async worker threads.
    let rt_handle = tokio::runtime::Handle::current();
    let samples_for_synth = samples.clone();
    let source_hint_for_synth = req.source_hint.clone();
    let artifact = tokio::task::spawn_blocking(move || {
        rt_handle.block_on(tokio::time::timeout(
            Duration::from_secs(FORGE_SYNTH_TIMEOUT_SECS),
            engine.forge(&samples_for_synth, source_hint_for_synth.as_deref()),
        ))
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("ocsf-forge synth worker failed: {e}")))?
    .map_err(|_| {
        ApiError::Timeout(format!(
            "ocsf-forge synthesis timed out after {FORGE_SYNTH_TIMEOUT_SECS}s"
        ))
    })?
    .map_err(|e| ApiError::InternalError(format!("ocsf-forge synthesis failed: {e}")))?;
    drop(_synth_permit);

    let vrl_code: Option<String> = if !artifact.parser_vrl.trim().is_empty() {
        Some(artifact.parser_vrl.clone())
    } else {
        extract_vrl_code_from_yaml(&artifact.parser_yaml)
    };

    if !req.promote {
        let rejection_reason = if !artifact.verification.passed {
            Some("5-Gate verification did not pass (stateless synth, not promoted)".to_string())
        } else {
            None
        };
        return Ok((
            StatusCode::OK,
            Json(json!({
                "promoted": false,
                "persisted": false,
                "parser_name": artifact.parser_name,
                "source_type": artifact.source_type,
                "ocsf_version": artifact.ocsf_version,
                "tenant_id": tenant_id,
                "fingerprint": fingerprint,
                "backend_used": artifact.backend_used,
                "via_melod": active_sel.via_melod,
                "active_provider": active_sel.active_provider,
                "active_model": active_sel.active_model,
                "rounds_used": artifact.rounds_used,
                "hotswap_us": 0,
                "rejection_reason": rejection_reason,
                "diagnostics": artifact.verification.errors,
                "verification": artifact.verification,
                "ir": artifact.ir,
                "recipe_yaml": ocsf_forge::recipe_yaml::ir_to_recipe_yaml(&artifact.ir).ok(),
                "parser_vrl": artifact.parser_vrl,
                "vrl_code": vrl_code,
                "parser_yaml": artifact.parser_yaml,
                "log_source_activated": false,
                "log_source_id": Value::Null,
            })),
        ));
    }

    if !artifact.verification.passed {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "promoted": false,
                "persisted": false,
                "parser_name": artifact.parser_name,
                "source_type": artifact.source_type,
                "ocsf_version": artifact.ocsf_version,
                "tenant_id": tenant_id,
                "fingerprint": fingerprint,
                "backend_used": artifact.backend_used,
                "via_melod": active_sel.via_melod,
                "active_provider": active_sel.active_provider,
                "active_model": active_sel.active_model,
                "rounds_used": artifact.rounds_used,
                "hotswap_us": 0,
                "rejection_reason": "Promotion refused: 5-Gate verification failed",
                "diagnostics": artifact.verification.errors,
                "verification": artifact.verification,
                "ir": artifact.ir,
                "recipe_yaml": ocsf_forge::recipe_yaml::ir_to_recipe_yaml(&artifact.ir).ok(),
                "parser_vrl": artifact.parser_vrl,
                "vrl_code": vrl_code,
                "parser_yaml": artifact.parser_yaml,
                "log_source_activated": false,
                "log_source_id": Value::Null,
            })),
        ));
    }

    let canonical_name = canonical_forged_parser_name(&artifact.parser_name)
        .unwrap_or_else(|| artifact.parser_name.clone());
    ensure_parser_name_in_scope(&canonical_name, &auth.effective_viewer_scope())?;

    // B4 (migration 406 PG-first invariant) & B7 (zero 404 re-synthesis fallback):
    // Persist the candidate revision in Postgres BEFORE fanning out to ingest nodes, and on
    // ANY ingest rejection (422) or node sync failure, revert Postgres + compensate synced nodes
    // so live ingest nodes never diverge invisibly from Postgres!
    let actor = auth.user_id().to_string();
    let ir_json = extract_ir_json_from_yaml(&artifact.parser_yaml);
    let samples_count = i32::try_from(samples.len()).ok();
    // P0-09: Strip raw event previews from verification_json before persisting to PG.
    let verification_json =
        serde_json::to_value(artifact.verification.sanitized_for_persistence()).ok();
    // R2 bug 1: hold the parser key across read-prior -> write -> fan-out -> compensate.
    let _forge_key_guard = lock_forge_key(&tenant_id, &canonical_name).await;
    let prior_rec = if let Some(s) = store {
        s.get_parser(&tenant_id, &canonical_name).await?
    } else {
        None
    };
    if let Some(ref expected) = expected_state {
        check_expected_forge_row_state(expected, prior_rec.as_ref(), &canonical_name)?;
    }
    let all_fps = collect_bounded_fingerprints(
        prior_rec.as_ref().map_or(&[], |r| r.fingerprints.as_slice()),
        &[],
        Some(&fingerprint),
        &samples,
        Some(&artifact.parser_yaml),
    );
    // P1-01: Execute exact typed empty-registry cold promotion check before PG persistence.
    run_cold_ingest_precheck(
        &artifact.parser_yaml,
        &tenant_id,
        Some(&fingerprint),
        &all_fps,
        req.source_hint.as_deref(),
        false,
        false,
    )
    .await?;
    let persisted_rec = if let Some(s) = store {
        Some(
            s.upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: &tenant_id,
                name: &canonical_name,
                yaml_body: &artifact.parser_yaml,
                ir_json: ir_json.as_ref(),
                fingerprint: Some(&fingerprint),
                fingerprints: &all_fps,
                source_hint: req.source_hint.as_deref(),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count,
                verification_json: verification_json.as_ref(),
                change_reason: "forged via synth",
                actor: Some(&actor),
                expected_state: expected_state.clone(),
            })
            .await?,
        )
    } else {
        None
    };

    match fanout_promote_parser_yaml_with_fingerprints(
        ingest_base_urls,
        &artifact.parser_yaml,
        &tenant_id,
        Some(&fingerprint),
        &all_fps,
        req.source_hint.as_deref(),
        &samples,
        false,
        false,
        internal_token,
        true,
        FanoutRevision::of(persisted_rec.as_ref()),
    )
    .await?
    {
        FanoutPromoteResult::Rejected422 {
            mut body,
            synced_nodes,
            failed_nodes,
        } => {
            let comp_nodes = nodes_to_compensate(&synced_nodes, &failed_nodes);
            compensate_fanout_failure_guarded(
                store,
                &comp_nodes,
                &artifact.parser_name,
                &tenant_id,
                false,
                prior_rec.as_ref(),
                internal_token,
                persisted_rec.as_ref(),
                Some(&actor),
            )
            .await;
            if let Some(obj) = body.as_object_mut() {
                obj.insert("promoted".to_string(), json!(false));
                obj.insert("persisted".to_string(), json!(false));
                obj.insert("sync_complete".to_string(), json!(false));
                obj.insert("synced_nodes".to_string(), json!(synced_nodes));
                obj.insert("failed_nodes".to_string(), json!(failed_nodes));
                obj.insert("via_melod".to_string(), json!(active_sel.via_melod));
                obj.insert(
                    "active_provider".to_string(),
                    json!(active_sel.active_provider),
                );
                obj.insert("active_model".to_string(), json!(active_sel.active_model));
                obj.entry("vrl_code".to_string())
                    .or_insert_with(|| json!(vrl_code));
                obj.insert("log_source_activated".to_string(), json!(false));
                obj.insert("log_source_id".to_string(), Value::Null);
            }
            Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body)))
        }
        FanoutPromoteResult::Promoted(outcome) if !outcome.failed_nodes.is_empty() => {
            let comp_nodes = nodes_to_compensate(&outcome.synced_nodes, &outcome.failed_nodes);
            compensate_fanout_failure_guarded(
                store,
                &comp_nodes,
                &artifact.parser_name,
                &tenant_id,
                false,
                prior_rec.as_ref(),
                internal_token,
                persisted_rec.as_ref(),
                Some(&actor),
            )
            .await;
            let failure_status = fanout_failure_status(&outcome.failed_nodes);
            if outcome.synced_nodes.is_empty() && failure_status != StatusCode::TOO_MANY_REQUESTS {
                let details = outcome
                    .failed_nodes
                    .iter()
                    .map(|f| format!("{}: {}", f.node, f.error))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(ApiError::ServiceUnavailable(format!(
                    "all {} ingest node(s) failed promote fan-out (Postgres revision reverted): {details}",
                    outcome.fanout_nodes,
                )));
            }
            Ok((
                failure_status,
                Json(json!({
                    "promoted": false,
                    "persisted": false,
                    "compensated": true,
                    "parser_name": artifact.parser_name,
                    "source_type": artifact.source_type,
                    "ocsf_version": artifact.ocsf_version,
                    "tenant_id": tenant_id,
                    "fingerprint": fingerprint,
                    "backend_used": artifact.backend_used,
                    "via_melod": active_sel.via_melod,
                    "active_provider": active_sel.active_provider,
                    "active_model": active_sel.active_model,
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": 0,
                    "sync_complete": false,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                    "error": "ingest fan-out failed on one or more nodes; Postgres revision reverted and synced nodes compensated",
                    "log_source_activated": false,
                    "log_source_id": Value::Null,
                })),
            ))
        }
        FanoutPromoteResult::Promoted(outcome) => {
            let superseded_json = superseded_nodes_json(&outcome.superseded_nodes);
            let has_superseded = !superseded_json.is_empty();
            let sync_complete = outcome.failed_nodes.is_empty() && !has_superseded;
            let resp_status = if has_superseded {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            let promoted_flag = !has_superseded || outcome.promoted_nodes > 0;
            let revision = persisted_rec.as_ref().map(|r| r.current_revision);
            let raw_promoted_source_type = outcome.source_type.unwrap_or(artifact.source_type);
            let effective_parser_name = outcome.parser_name.unwrap_or(artifact.parser_name);
            let code_to_store = vrl_code.as_deref().unwrap_or(&artifact.parser_yaml);
            let explicit_deploy_tenant = resolve_explicit_deployment_tenant_id();
            let activation = try_activate_log_source_after_promote(
                auth,
                req.log_source_id.as_deref(),
                &raw_promoted_source_type,
                req.source_hint.as_deref(),
                Some(code_to_store),
                explicit_deploy_tenant.as_deref(),
                log_source_store,
            )
            .await;
            if let (Some(s), Some(ls_uuid)) = (store, activation.log_source_uuid) {
                let link_name = persisted_rec
                    .as_ref()
                    .map(|r| r.name.as_str())
                    .unwrap_or(&effective_parser_name);
                if let Err(err) = s.link_log_source_id(&tenant_id, link_name, ls_uuid).await {
                    tracing::warn!(
                        parser_name = %link_name,
                        log_source_id = %ls_uuid,
                        error = %err,
                        "failed to link forged_parsers.log_source_id after synth promote (non-fatal)"
                    );
                }
            }
            let promoted_source_type = activation
                .canonical_source_type
                .clone()
                .unwrap_or_else(|| canonical_forge_source_slug(&raw_promoted_source_type));
            // The parser is live and in Postgres; the back-parse does not need the key.
            drop(_forge_key_guard);
            let backparse_summary = run_post_promote_backparse(
                &outcome.synced_nodes,
                internal_token,
                &tenant_id,
                req.source_hint.as_deref(),
                &promoted_source_type,
                activation.log_source_id.as_deref(),
                req.log_source_id.as_deref(),
                req.backparse_recent,
                req.backparse_all_historical,
                backparse_jobs,
            )
            .await;
            Ok((
                resp_status,
                Json(json!({
                    "promoted": promoted_flag,
                    "persisted": persisted_rec.is_some(),
                    "revision": revision,
                    "status": "active",
                    "change_reason": "forged via synth",
                    "parser_name": effective_parser_name,
                    "source_type": promoted_source_type,
                    "ocsf_version": artifact.ocsf_version,
                    "tenant_id": tenant_id,
                    "fingerprint": outcome.fingerprint.unwrap_or(fingerprint),
                    "backend_used": artifact.backend_used,
                    "via_melod": active_sel.via_melod,
                    "active_provider": active_sel.active_provider,
                    "active_model": active_sel.active_model,
                    "rounds_used": artifact.rounds_used,
                    "generation": outcome.generation.unwrap_or(1),
                    "hotswap_us": outcome.hotswap_us,
                    "persisted_path": outcome.persisted_path,
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": outcome.promoted_nodes,
                    "sync_complete": sync_complete,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                    "superseded_nodes": superseded_json,
                    "rejection_reason": Value::Null,
                    "diagnostics": artifact.verification.errors,
                    "verification": artifact.verification,
                    "ir": artifact.ir,
                    "recipe_yaml": ocsf_forge::recipe_yaml::ir_to_recipe_yaml(&artifact.ir).ok(),
                    "parser_vrl": artifact.parser_vrl,
                    "vrl_code": vrl_code,
                    "parser_yaml": artifact.parser_yaml,
                    "log_source_activated": activation.activated,
                    "log_source_id": activation.log_source_id,
                    "backparse": backparse_summary,
                })),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) async fn forge_promote_inner_with_store(
    auth: &AuthContext,
    req: ParsersForgePromoteRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_promote_inner_with_stores(
        auth,
        req,
        ingest_base_urls,
        internal_token,
        store,
        None,
    )
    .await
}

pub(crate) async fn forge_promote_inner_with_stores(
    auth: &AuthContext,
    req: ParsersForgePromoteRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_promote_inner_with_stores_and_backparse(
        auth,
        req,
        ingest_base_urls,
        internal_token,
        store,
        log_source_store,
        None,
    )
    .await
}

/// Optional CAS and repair-semantics guardrails for internal callers of
/// [`forge_promote_inner_with_stores_and_backparse_guarded`] (e.g., two-tier
/// `nano/etch` auto-heal promotion and proposal approval).
#[derive(Debug, Clone, Default)]
pub(crate) struct ForgePromoteGuardOptions {
    /// Expected row state verified atomically under the DB advisory lock (`P1-08`).
    pub expected_state: Option<ExpectedForgeRowState>,
    /// Marks this promotion as a tenant-scoped override of a global built-in parser.
    pub is_builtin_override: bool,
    /// Marks ingest fan-out as a drift-repair hot-swap (`is_repair: true`).
    pub is_repair: bool,
    /// Additional structural fingerprints to merge alongside prior + sample + golden fingerprints.
    pub extra_fingerprints: Vec<String>,
    /// Optional explicit canonical parser registry key (e.g., when a repaired built-in's
    /// tracked name differs from its YAML `name:`).
    pub parser_name_override: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_promote_inner_with_stores_and_backparse(
    auth: &AuthContext,
    req: ParsersForgePromoteRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
    backparse_jobs: Option<&Arc<BackparseJobRegistry>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_promote_inner_with_stores_and_backparse_guarded(
        auth,
        req,
        ingest_base_urls,
        internal_token,
        store,
        log_source_store,
        backparse_jobs,
        ForgePromoteGuardOptions::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_promote_inner_with_stores_and_backparse_guarded(
    auth: &AuthContext,
    req: ParsersForgePromoteRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
    log_source_store: Option<&dyn ForgeLogSourceStore>,
    backparse_jobs: Option<&Arc<BackparseJobRegistry>>,
    guard: ForgePromoteGuardOptions,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;
    if req.yaml.trim().is_empty() {
        return Err(ApiError::BadRequest("yaml must not be empty".to_string()));
    }
    if req.yaml.len() > MAX_PARSER_YAML_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "yaml exceeds maximum allowed size of {MAX_PARSER_YAML_BYTES} bytes"
        )));
    }
    if req.samples.len() > MAX_FORGE_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many samples ({}); maximum allowed is {MAX_FORGE_SAMPLES}",
            req.samples.len()
        )));
    }
    let mut total_sample_bytes = 0usize;
    for s in &req.samples {
        let len = s.trim().len();
        if len > MAX_FORGE_SAMPLE_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "single sample exceeds maximum allowed size of {MAX_FORGE_SAMPLE_BYTES} bytes"
            )));
        }
        total_sample_bytes = total_sample_bytes.saturating_add(len);
        if total_sample_bytes > MAX_FORGE_TOTAL_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "total sample payload exceeds maximum allowed size of {MAX_FORGE_TOTAL_BYTES} bytes"
            )));
        }
    }

    if ingest_base_urls.is_empty() && store.is_none() {
        return Err(ApiError::BadRequest(
            "direct promotion requires Postgres persistence or NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL"
                .to_string(),
        ));
    }

    // Run full 5-Gate + embedded IR recompilation + golden validation in-process (NEVER invokes any LLM).
    let yaml_for_val = req.yaml.clone();
    let samples_for_val = req.samples.clone();
    let min_cov = validate_and_clamp_min_entity_coverage(req.min_entity_coverage)?;
    let allow_raw_vrl = req.allow_raw_vrl && is_unrestricted_platform_global_admin(auth);
    let details = tokio::task::spawn_blocking(move || {
        validate_parser_yaml_detailed_with_options(
            &yaml_for_val,
            &samples_for_val,
            Some(min_cov),
            allow_raw_vrl,
        )
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("forge promote validation worker failed: {e}")))??;

    let vrl_code: Option<String> = if !details.parser_vrl.trim().is_empty() {
        Some(details.parser_vrl.clone())
    } else {
        extract_vrl_code_from_yaml(&req.yaml)
    };

    let candidate_raw_name = guard
        .parser_name_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&details.parser_name);
    let raw_safe_name = sanitize_safe_path_segment(candidate_raw_name).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "invalid parser name `{}` in parser.yaml",
            candidate_raw_name
        ))
    })?;
    // P1-09: Canonicalize parser key identically to ingest (`acme.vpn_ocsf` -> `acme_vpn_ocsf`)
    // so PG persistence, reconciliation, and fresh HPA pod hydration always agree on one key.
    let safe_name = canonical_forged_parser_name(&raw_safe_name).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "invalid canonical parser name `{}` in parser.yaml",
            candidate_raw_name
        ))
    })?;
    ensure_parser_name_in_scope(&safe_name, &auth.effective_viewer_scope())?;

    let tenant_id = try_derive_tenant_id(auth)?;
    let fingerprint = req
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            details
                .first_sample
                .as_deref()
                .map(nano_spool::ingest::structural_fingerprint)
        });
    let change_reason = req
        .change_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("direct promote")
        .to_string();

    if !details.passed {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "promoted": false,
                "persisted": false,
                "parser_name": safe_name,
                "source_type": details.source_type,
                "ocsf_version": details.ocsf_version,
                "tenant_id": tenant_id,
                "fingerprint": fingerprint,
                "hotswap_us": 0,
                "rejection_reason": "Promotion refused: 5-Gate or golden verification failed",
                "golden_total": details.golden_total,
                "golden_passed": details.golden_passed,
                "golden_failures": details.golden_failures,
                "diagnostics": details.verification.errors,
                "verification": details.verification,
                "parser_vrl": details.parser_vrl,
                "vrl_code": vrl_code,
                "parser_yaml": req.yaml,
                "log_source_activated": false,
                "log_source_id": Value::Null,
            })),
        ));
    }

    // P1-01 + P0-09 Part A: Ensure the persisted YAML ALWAYS carries bounded, deterministically
    // sanitized embedded golden samples (derived from `req.samples` when missing, and sanitized
    // when already embedded; stratified round-robin across IR branches up to max(12, branches.min(64)))
    // AND passes the EXACT cold replay validation path (`&[]` external samples) BEFORE saving to
    // Postgres or fanning out to ingest nodes!
    let embed_cap = recommended_embedded_golden_cap(details.ir_branch_count);
    let yaml_to_embed = req.yaml.clone();
    let ext_samples_for_embed = req.samples.clone();
    let persisted_yaml = tokio::task::spawn_blocking(move || {
        ocsf_forge::vrl_compiler::embed_sanitized_golden_samples_in_yaml(
            &yaml_to_embed,
            &ext_samples_for_embed,
            embed_cap,
        )
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("forge golden embed worker failed: {e}")))?
    .map_err(|e| {
        ApiError::BadRequest(format!(
            "Promotion refused: unable to embed verified sanitized golden samples for cold replay: {e}"
        ))
    })?;

    // Deduplicate identical cold-replay verification (#3a): when `req.samples` was empty AND
    // embedding left `req.yaml` byte-identical, pass 1 ALREADY executed the exact `&[]` cold-replay
    // 5-Gate + IR-equivalence + golden verification on the identical artifact — reuse it safely
    // without weakening any gate! Otherwise run full cold replay on the newly embedded YAML.
    let cold_details = if persisted_yaml == req.yaml && req.samples.is_empty() {
        details.clone()
    } else {
        let cold_yaml_for_val = persisted_yaml.clone();
        tokio::task::spawn_blocking(move || {
            validate_parser_yaml_detailed_with_options(
                &cold_yaml_for_val,
                &[],
                Some(min_cov),
                allow_raw_vrl,
            )
        })
        .await
        .map_err(|e| {
            ApiError::InternalError(format!("forge cold-replay validation worker failed: {e}"))
        })??
    };

    if !cold_details.passed {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "promoted": false,
                "persisted": false,
                "parser_name": safe_name,
                "source_type": cold_details.source_type,
                "ocsf_version": cold_details.ocsf_version,
                "tenant_id": tenant_id,
                "fingerprint": fingerprint,
                "hotswap_us": 0,
                "rejection_reason": "Promotion refused: persisted parser.yaml failed self-contained cold replay with sanitized embedded goldens",
                "golden_total": cold_details.golden_total,
                "golden_passed": cold_details.golden_passed,
                "golden_failures": cold_details.golden_failures,
                "diagnostics": cold_details.verification.errors,
                "verification": cold_details.verification,
                "parser_vrl": cold_details.parser_vrl,
                "vrl_code": vrl_code,
                "parser_yaml": persisted_yaml,
                "log_source_activated": false,
                "log_source_id": Value::Null,
            })),
        ));
    }

    // B4 (migration 406 PG-first invariant): persist the revision in Postgres BEFORE fanning out
    // to ingest nodes; on ANY 422 rejection or node sync failure, revert Postgres + compensate any
    // synced nodes and return an error (never leaving split-brain live nodes invisible to Postgres).
    let actor = auth.user_id().to_string();
    let samples_count = i32::try_from(cold_details.golden_total.max(req.samples.len())).ok();
    // P0-09: Strip raw event previews from verification_json before persisting to PG.
    let verification_json =
        serde_json::to_value(cold_details.verification.sanitized_for_persistence()).ok();
    // R2 bug 1: hold the parser key across read-prior -> write -> fan-out -> compensate.
    let _forge_key_guard = lock_forge_key(&tenant_id, &safe_name).await;
    let prior_rec = if let Some(s) = store {
        s.get_parser(&tenant_id, &safe_name).await?
    } else {
        None
    };
    // P1-08: Abort stale promotion BEFORE upsert or fleet fan-out if an operator
    // disabled the parser or saved a newer revision while repair/gating was in flight.
    if let Some(ref expected) = guard.expected_state {
        check_expected_forge_row_state(expected, prior_rec.as_ref(), &safe_name)?;
    }
    let is_builtin_override =
        prior_rec.as_ref().is_some_and(|r| r.is_builtin_override) || guard.is_builtin_override;
    let all_fps = collect_bounded_fingerprints(
        prior_rec.as_ref().map_or(&[], |r| r.fingerprints.as_slice()),
        &guard.extra_fingerprints,
        fingerprint.as_deref(),
        &req.samples,
        Some(&persisted_yaml),
    );
    // P1-01: Execute the exact typed empty-registry cold promotion check before persisting to PG
    // (rejects scalar `match_values`, schema mismatches, and non-replayable artifacts).
    run_cold_ingest_precheck(
        &persisted_yaml,
        &tenant_id,
        fingerprint.as_deref(),
        &all_fps,
        req.source_hint.as_deref(),
        is_builtin_override,
        allow_raw_vrl,
    )
    .await?;
    let persisted_rec = if let Some(s) = store {
        Some(
            s.upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: &tenant_id,
                name: &safe_name,
                yaml_body: &persisted_yaml,
                ir_json: cold_details.ir_json.as_ref(),
                fingerprint: fingerprint.as_deref(),
                fingerprints: &all_fps,
                source_hint: req.source_hint.as_deref(),
                log_source_id: prior_rec.as_ref().and_then(|r| r.log_source_id),
                is_builtin_override,
                allow_raw_vrl,
                samples_count,
                verification_json: verification_json.as_ref(),
                change_reason: &change_reason,
                actor: Some(&actor),
                expected_state: guard.expected_state.clone(),
            })
            .await?,
        )
    } else {
        None
    };

    match fanout_promote_parser_yaml_with_fingerprints(
        ingest_base_urls,
        &persisted_yaml,
        &tenant_id,
        fingerprint.as_deref(),
        &all_fps,
        req.source_hint.as_deref(),
        &[],
        false,
        guard.is_repair || persisted_rec.as_ref().is_some_and(|r| r.is_builtin_override),
        internal_token,
        true,
        FanoutRevision::of(persisted_rec.as_ref()).with_allow_raw_vrl(allow_raw_vrl),
    )
    .await?
    {
        FanoutPromoteResult::Rejected422 {
            mut body,
            synced_nodes,
            failed_nodes,
        } => {
            let comp_nodes = nodes_to_compensate(&synced_nodes, &failed_nodes);
            compensate_fanout_failure_guarded(
                store,
                &comp_nodes,
                &safe_name,
                &tenant_id,
                false,
                prior_rec.as_ref(),
                internal_token,
                persisted_rec.as_ref(),
                Some(&actor),
            )
            .await;
            if let Some(obj) = body.as_object_mut() {
                obj.insert("promoted".to_string(), json!(false));
                obj.insert("persisted".to_string(), json!(false));
                obj.insert("sync_complete".to_string(), json!(false));
                obj.insert("synced_nodes".to_string(), json!(synced_nodes));
                obj.insert("failed_nodes".to_string(), json!(failed_nodes));
                obj.entry("vrl_code".to_string())
                    .or_insert_with(|| json!(vrl_code));
                obj.insert("log_source_activated".to_string(), json!(false));
                obj.insert("log_source_id".to_string(), Value::Null);
            }
            Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body)))
        }
        FanoutPromoteResult::Promoted(outcome) if !outcome.failed_nodes.is_empty() => {
            let comp_nodes = nodes_to_compensate(&outcome.synced_nodes, &outcome.failed_nodes);
            compensate_fanout_failure_guarded(
                store,
                &comp_nodes,
                &safe_name,
                &tenant_id,
                false,
                prior_rec.as_ref(),
                internal_token,
                persisted_rec.as_ref(),
                Some(&actor),
            )
            .await;
            Ok((
                fanout_failure_status(&outcome.failed_nodes),
                Json(json!({
                    "promoted": false,
                    "persisted": false,
                    "compensated": true,
                    "parser_name": safe_name,
                    "source_type": details.source_type,
                    "ocsf_version": details.ocsf_version,
                    "tenant_id": tenant_id,
                    "fingerprint": fingerprint,
                    "backend_used": "direct_promote",
                    "via_melod": false,
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": 0,
                    "sync_complete": false,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                    "error": "ingest fan-out failed on one or more nodes; Postgres revision reverted and synced nodes compensated",
                    "log_source_activated": false,
                    "log_source_id": Value::Null,
                })),
            ))
        }
        FanoutPromoteResult::Promoted(outcome) => {
            let superseded_json = superseded_nodes_json(&outcome.superseded_nodes);
            let has_superseded = !superseded_json.is_empty();
            let sync_complete = outcome.failed_nodes.is_empty() && !has_superseded;
            let resp_status = if has_superseded {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            let promoted_flag = !has_superseded || outcome.promoted_nodes > 0;
            let revision = persisted_rec.as_ref().map(|r| r.current_revision);
            let raw_promoted_source_type = outcome.source_type.unwrap_or(details.source_type);
            let effective_parser_name = outcome.parser_name.unwrap_or(safe_name);
            let code_to_store = vrl_code.as_deref().unwrap_or(&req.yaml);
            let explicit_deploy_tenant = resolve_explicit_deployment_tenant_id();
            let activation = try_activate_log_source_after_promote(
                auth,
                req.log_source_id.as_deref(),
                &raw_promoted_source_type,
                req.source_hint.as_deref(),
                Some(code_to_store),
                explicit_deploy_tenant.as_deref(),
                log_source_store,
            )
            .await;
            if let (Some(s), Some(ls_uuid)) = (store, activation.log_source_uuid) {
                let link_name = persisted_rec
                    .as_ref()
                    .map(|r| r.name.as_str())
                    .unwrap_or(&effective_parser_name);
                if let Err(err) = s.link_log_source_id(&tenant_id, link_name, ls_uuid).await {
                    tracing::warn!(
                        parser_name = %link_name,
                        log_source_id = %ls_uuid,
                        error = %err,
                        "failed to link forged_parsers.log_source_id after direct promote (non-fatal)"
                    );
                }
            }
            let promoted_source_type = activation
                .canonical_source_type
                .clone()
                .unwrap_or_else(|| canonical_forge_source_slug(&raw_promoted_source_type));
            // The parser is live and in Postgres; the back-parse does not need the key.
            drop(_forge_key_guard);
            let backparse_summary = run_post_promote_backparse(
                &outcome.synced_nodes,
                internal_token,
                &tenant_id,
                req.source_hint.as_deref(),
                &promoted_source_type,
                activation.log_source_id.as_deref(),
                req.log_source_id.as_deref(),
                req.backparse_recent,
                req.backparse_all_historical,
                backparse_jobs,
            )
            .await;
            Ok((
                resp_status,
                Json(json!({
                    "promoted": promoted_flag,
                    "persisted": persisted_rec.is_some(),
                    "revision": revision,
                    "status": "active",
                    "change_reason": change_reason,
                    "parser_name": effective_parser_name,
                    "source_type": promoted_source_type,
                    "ocsf_version": details.ocsf_version,
                    "tenant_id": tenant_id,
                    "fingerprint": outcome.fingerprint.or(fingerprint),
                    "backend_used": "direct_promote",
                    "via_melod": false,
                    "generation": outcome.generation.unwrap_or(1),
                    "hotswap_us": outcome.hotswap_us,
                    "persisted_path": outcome.persisted_path,
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": outcome.promoted_nodes,
                    "sync_complete": sync_complete,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                    "superseded_nodes": superseded_json,
                    "rejection_reason": Value::Null,
                    "golden_total": details.golden_total,
                    "golden_passed": details.golden_passed,
                    "golden_failures": details.golden_failures,
                    "diagnostics": details.verification.errors,
                    "verification": details.verification,
                    "parser_vrl": details.parser_vrl,
                    "vrl_code": vrl_code,
                    "parser_yaml": req.yaml,
                    "log_source_activated": activation.activated,
                    "log_source_id": activation.log_source_id,
                    "backparse": backparse_summary,
                })),
            ))
        }
    }
}

pub(crate) async fn forge_list_revisions_inner(
    auth: &AuthContext,
    name: &str,
    store: &dyn ForgeRegistryStore,
) -> Result<(StatusCode, Json<ForgedParserRevisionsResponse>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    let safe_name = sanitize_safe_path_segment(name)
        .ok_or_else(|| ApiError::BadRequest(format!("invalid parser name `{name}`")))?;
    ensure_parser_name_in_scope(&safe_name, &auth.effective_viewer_scope())?;
    let tenant_id = try_derive_tenant_id(auth)?;

    let current = store.get_parser(&tenant_id, &safe_name).await?;
    let revisions = store.list_revisions(&tenant_id, &safe_name).await?;

    Ok((
        StatusCode::OK,
        Json(ForgedParserRevisionsResponse {
            parser_name: safe_name,
            tenant_id,
            current_revision: current.as_ref().map(|c| c.current_revision),
            status: current.map(|c| c.status),
            revisions,
        }),
    ))
}

pub(crate) async fn forge_rollback_inner(
    auth: &AuthContext,
    name: &str,
    req: ParsersForgeRollbackRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: &dyn ForgeRegistryStore,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;
    let safe_name = sanitize_safe_path_segment(name)
        .ok_or_else(|| ApiError::BadRequest(format!("invalid parser name `{name}`")))?;
    ensure_parser_name_in_scope(&safe_name, &auth.effective_viewer_scope())?;
    let tenant_id = try_derive_tenant_id(auth)?;

    // R2 bug 1: hold the parser key across read-current -> write -> fan-out -> compensate.
    let _forge_key_guard = lock_forge_key(&tenant_id, &safe_name).await;
    let current = store.get_parser(&tenant_id, &safe_name).await?;
    let target_revision = match req.revision {
        Some(rev) if rev >= 1 => rev,
        Some(rev) => {
            return Err(ApiError::BadRequest(format!(
                "invalid rollback revision `{rev}`; revision must be >= 1"
            )));
        }
        None => {
            let Some(ref cur) = current else {
                return Err(ApiError::NotFound(format!(
                    "forged parser `{safe_name}` not found in tenant `{tenant_id}`"
                )));
            };
            if cur.current_revision <= 1 {
                return Err(ApiError::BadRequest(format!(
                    "parser `{safe_name}` is at v{}; no previous revision exists to roll back to",
                    cur.current_revision
                )));
            }
            cur.current_revision - 1
        }
    };

    let Some(target) = store
        .get_revision(&tenant_id, &safe_name, target_revision)
        .await?
    else {
        return Err(ApiError::NotFound(format!(
            "revision v{target_revision} not found for parser `{safe_name}` in tenant `{tenant_id}`"
        )));
    };

    // P1-01: Sanity-check that the archived YAML passes strict typed schema parsing AND has no
    // empty/whitespace-only golden sample inputs before rolling back.
    let (parsed_target, _) =
        nano_spool::ingest::forge_bridge::validate_cold_parser_yaml_schema(&target.yaml_body)
            .map_err(|e| {
                ApiError::BadRequest(format!("stored revision v{target_revision} YAML is invalid: {e}"))
            })?;
    if parsed_target
        .golden_samples
        .iter()
        .any(|g| g.raw.trim().is_empty())
    {
        return Err(ApiError::BadRequest(format!(
            "stored revision v{target_revision} YAML contains empty or whitespace-only golden sample `raw` field"
        )));
    }

    let change_reason = req
        .change_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("rollback to v{target_revision}"));
    let actor = auth.user_id().to_string();
    let source_hint = current.as_ref().and_then(|c| c.source_hint.as_deref());

    let is_builtin_override = current.as_ref().is_some_and(|c| c.is_builtin_override);
    // P1-09: Replay the exact historical revision's fingerprint snapshot (persisted on
    // `forged_parser_revisions.fingerprints` + embedded goldens in `target.yaml_body`) instead
    // of combining head's `current.fingerprints` with historical YAML!
    let mut rollback_fps = collect_bounded_fingerprints(
        &target.fingerprints,
        &[],
        None,
        &[],
        Some(&target.yaml_body),
    );
    if rollback_fps.is_empty() {
        // Legacy pre-426 revision with neither `fingerprints` snapshot nor embedded goldens:
        // preserve the parser's singular primary fingerprint if present.
        if let Some(fp) = current
            .as_ref()
            .and_then(|c| c.fingerprint.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rollback_fps.push(fp.to_string());
        }
    }
    let rollback_primary_fp = rollback_fps.first().cloned();
    let clean_target_verif = sanitize_verification_json_opt(target.verification_json.as_ref());
    // P0-09: Guard the rollback upsert under the canonical DB advisory lock against BOTH current
    // row drift AND concurrent GDPR scrubbing of the historical source revision `target_revision`!
    let expected_source_yaml_sha256 =
        sha256_bytes_to_hex(&yaml_content_sha256(&target.yaml_body));
    let expected_current = current.as_ref().map(|c| {
        (
            c.current_revision,
            c.status.clone(),
            sha256_bytes_to_hex(&yaml_content_sha256(&c.yaml_body)),
        )
    });
    let rollback_allow_raw_vrl =
        target.allow_raw_vrl && is_unrestricted_platform_global_admin(auth);
    let new_rec = store
        .upsert_parser_revision_exact_fingerprints(UpsertForgedParserInput {
            tenant_id: &tenant_id,
            name: &safe_name,
            yaml_body: &target.yaml_body,
            ir_json: target.ir_json.as_ref(),
            fingerprint: rollback_primary_fp.as_deref(),
            fingerprints: &rollback_fps,
            source_hint,
            log_source_id: current.as_ref().and_then(|c| c.log_source_id),
            is_builtin_override,
            allow_raw_vrl: rollback_allow_raw_vrl,
            samples_count: target.samples_count,
            verification_json: clean_target_verif.as_ref(),
            change_reason: &change_reason,
            actor: Some(&actor),
            expected_state: Some(ExpectedForgeRowState::RollbackFromRevision {
                source_revision: target_revision,
                expected_source_yaml_sha256,
                expected_current,
            }),
        })
        .await?;

    match fanout_promote_parser_yaml_with_fingerprints(
        ingest_base_urls,
        &new_rec.yaml_body,
        &tenant_id,
        new_rec.fingerprint.as_deref(),
        &new_rec.fingerprints,
        new_rec.source_hint.as_deref(),
        &[],
        false,
        new_rec.is_builtin_override,
        internal_token,
        true,
        FanoutRevision::at(new_rec.current_revision)
            .replacing_fingerprints()
            .with_allow_raw_vrl(new_rec.allow_raw_vrl),
    )
    .await?
    {
        FanoutPromoteResult::Rejected422 {
            body,
            synced_nodes,
            failed_nodes,
        } => {
            // B4 honest rollback: NEVER return 200 OK with rolled_back=true when ingest rejects
            // the rollback with 422! Restore previous PG revision & compensate synced nodes.
            let comp_nodes = nodes_to_compensate(&synced_nodes, &failed_nodes);
            compensate_fanout_failure_guarded(
                Some(store),
                &comp_nodes,
                &safe_name,
                &tenant_id,
                false,
                current.as_ref(),
                internal_token,
                Some(&new_rec),
                Some(&actor),
            )
            .await;
            let err = body
                .get("rejection_reason")
                .or_else(|| body.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("ingest rejected rollback YAML")
                .to_string();
            Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "rolled_back": false,
                    "persisted": false,
                    "compensated": true,
                    "parser_name": safe_name,
                    "tenant_id": tenant_id,
                    "rolled_back_to_revision": target_revision,
                    "revision": current.as_ref().map(|c| c.current_revision),
                    "status": current.as_ref().map(|c| c.status.as_str()).unwrap_or("active"),
                    "change_reason": change_reason,
                    "rejection_reason": err,
                    "fanout_nodes": ingest_base_urls.len(),
                    "promoted_nodes": 0,
                    "sync_complete": false,
                    "synced_nodes": synced_nodes,
                    "failed_nodes": failed_nodes,
                })),
            ))
        }
        FanoutPromoteResult::Promoted(outcome) if !outcome.failed_nodes.is_empty() => {
            let comp_nodes = nodes_to_compensate(&outcome.synced_nodes, &outcome.failed_nodes);
            compensate_fanout_failure_guarded(
                Some(store),
                &comp_nodes,
                &safe_name,
                &tenant_id,
                false,
                current.as_ref(),
                internal_token,
                Some(&new_rec),
                Some(&actor),
            )
            .await;
            Ok((
                fanout_failure_status(&outcome.failed_nodes),
                Json(json!({
                    "rolled_back": false,
                    "persisted": false,
                    "compensated": true,
                    "parser_name": safe_name,
                    "tenant_id": tenant_id,
                    "rolled_back_to_revision": target_revision,
                    "revision": current.as_ref().map(|c| c.current_revision),
                    "status": current.as_ref().map(|c| c.status.as_str()).unwrap_or("active"),
                    "change_reason": change_reason,
                    "error": "rollback fan-out failed on one or more ingest nodes; previous Postgres revision restored",
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": 0,
                    "sync_complete": false,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                })),
            ))
        }
        FanoutPromoteResult::Promoted(outcome) => {
            let superseded_json = superseded_nodes_json(&outcome.superseded_nodes);
            let has_superseded = !superseded_json.is_empty();
            let sync_complete = outcome.failed_nodes.is_empty() && !has_superseded;
            let resp_status = if has_superseded {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            let rolled_back_flag = !has_superseded || outcome.promoted_nodes > 0;
            Ok((
                resp_status,
                Json(json!({
                    "rolled_back": rolled_back_flag,
                    "persisted": true,
                    "parser_name": safe_name,
                    "tenant_id": tenant_id,
                    "rolled_back_to_revision": target_revision,
                    "revision": new_rec.current_revision,
                    "status": new_rec.status,
                    "change_reason": change_reason,
                    "generation": outcome.generation,
                    "hotswap_us": outcome.hotswap_us,
                    "fanout_nodes": outcome.fanout_nodes,
                    "promoted_nodes": outcome.promoted_nodes,
                    "sync_complete": sync_complete,
                    "synced_nodes": outcome.synced_nodes,
                    "failed_nodes": outcome.failed_nodes,
                    "superseded_nodes": superseded_json,
                    "parser_yaml": new_rec.yaml_body,
                })),
            ))
        }
    }
}

/// Check whether `(tenant_id, parser_name)` currently exists on at least one live ingest
/// node (e.g. promoted directly by `ForgeDaemon` before being persisted to PG `forged_parsers`).
async fn parser_exists_on_live_ingest(
    ingest_base_urls: &[String],
    tenant_id: &str,
    parser_name: &str,
    internal_token: Option<&str>,
) -> bool {
    if ingest_base_urls.is_empty() {
        return false;
    }
    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let tid = tenant_id.to_string();
        let tok = internal_token.map(str::to_owned);
        async move {
            proxy_get_to_ingest(
                &base,
                "status",
                Some(&tid),
                tok.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await
        }
    });
    let responses = futures::future::join_all(futs).await;
    let target_lc = parser_name.trim().to_ascii_lowercase();

    for res in responses {
        let Ok((StatusCode::OK, Json(payload))) = res else {
            continue;
        };
        let Some(arr) = payload.get("auto_forged_parsers").and_then(Value::as_array) else {
            continue;
        };
        for entry in arr {
            let Some(name) = entry.get("parser_name").and_then(Value::as_str) else {
                continue;
            };
            if !name.eq_ignore_ascii_case(&target_lc) {
                continue;
            }
            let entry_tenant = entry_tenant_id(entry).unwrap_or("default");
            if entry_tenant == tenant_id {
                return true;
            }
        }
    }
    false
}

/// Summary of one PostgreSQL `forged_parsers` -> ingest nodes reconciliation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ForgeReconcileReport {
    pub total_parsers: usize,
    pub active_parsers: usize,
    pub disabled_parsers: usize,
    /// Per-node reconciliation pushes skipped because `GET /internal/parsers/forge/status`
    /// already reported the exact `(revision, yaml_sha256, active/disabled)` state live on that node.
    pub unchanged_operations: usize,
    pub synced_operations: usize,
    pub failed_operations: usize,
    /// Parsers skipped because an interactive promote / repair / rollback / status change /
    /// delete held their key lock (R2 bug 1). That operation fans out itself.
    pub skipped_in_flight: usize,
    /// Per-node reconciliation pushes skipped because that `(node, tenant, parser, revision, yaml)`
    /// already received a deterministic `422 Unprocessable Entity` from the ingest node within
    /// the backoff TTL (prevents stale/incompatible parsers from saturating ingest promote permits).
    pub skipped_rejected_422: usize,
    /// Parsers whose Postgres row changed while this pass was fanning it out (a writer on
    /// another API replica), so the pass pushed the newer state again.
    pub healed: usize,
    /// Orphan disk-only parsers found live on `nano-spool` without any Postgres `forged_parsers`
    /// row that were unloaded via `DELETE` so PG and ingest stay converged with zero diff.
    pub pruned_orphans: usize,
}

/// TTL for suppressing repeated reconciliation pushes of a `(node, tenant, parser, revision, yaml)`
/// that deterministically failed ingest validation (`422`). A parser edit/new revision or changed
/// YAML immediately bypasses suppression; TTL ensures upgraded ingest nodes still re-verify later.
const RECONCILE_422_BACKOFF_TTL: Duration = Duration::from_secs(6 * 3600);
const RECONCILE_422_CACHE_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug)]
struct Reconcile422Entry {
    revision: i32,
    yaml_sha256: [u8; 32],
    rejected_at: std::time::Instant,
}

fn reconcile_422_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<(String, String, String), Reconcile422Entry>>
{
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(String, String, String), Reconcile422Entry>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn reconcile_422_key(node: &str, tenant_id: &str, parser_name: &str) -> (String, String, String) {
    (
        node.trim().trim_end_matches('/').to_string(),
        normalize_forge_status_tenant(tenant_id),
        parser_name.trim().to_ascii_lowercase(),
    )
}

fn yaml_content_sha256(yaml_body: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(yaml_body.as_bytes());
    hasher.finalize().into()
}

fn sha256_bytes_to_hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone)]
struct LiveNodeForgeControlRow {
    active_revision: Option<u64>,
    tombstone_revision: Option<u64>,
    yaml_sha256: Option<String>,
    disabled: Option<bool>,
    loaded_in_registry: Option<bool>,
}

#[derive(Debug, Clone)]
struct LiveNodeAutoForgedRow {
    parser_name: String,
    source_type: String,
    fingerprints: Vec<String>,
    disabled: bool,
    loaded_in_registry: Option<bool>,
}

#[derive(Debug, Clone)]
struct LiveNodeForgeStatus {
    control: std::collections::HashMap<(String, String), LiveNodeForgeControlRow>,
    tracked: std::collections::HashMap<(String, String), LiveNodeAutoForgedRow>,
}

fn normalize_forge_node_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

fn normalize_forge_status_tenant(tenant_id: &str) -> String {
    let tenant = tenant_id.trim();
    if tenant.is_empty() {
        "default".to_string()
    } else {
        tenant.to_ascii_lowercase()
    }
}

/// Normalize `(tenant_id, parser_name)` using the exact same parser-name sanitizer as
/// `nano-spool` (`forge_bridge::sanitized_parser_name`) so dotted, leading-underscore, or
/// long parser names always match ingest's ledger and tracked keys.
fn normalize_forge_status_key(tenant_id: &str, parser_name: &str) -> (String, String) {
    let name = nano_spool::ingest::forge_bridge::sanitized_parser_name(parser_name)
        .unwrap_or_else(|| parser_name.trim().to_ascii_lowercase());
    (normalize_forge_status_tenant(tenant_id), name)
}

/// Resolve the canonical ingest `(tenant_id, parser_name)` key for a Postgres `ForgedParserRecord`,
/// preferring the sanitized `name` from `rec.yaml_body` when parseable (matching
/// `handle_forge_promote`'s `sanitized_parser_name_from_yaml`) and falling back to sanitized `rec.name`.
fn record_forge_status_key(rec: &ForgedParserRecord) -> Option<(String, String)> {
    let canonical =
        nano_spool::ingest::forge_bridge::sanitized_parser_name_from_yaml(&rec.yaml_body)
            .or_else(|| nano_spool::ingest::forge_bridge::sanitized_parser_name(&rec.name))?;
    Some((normalize_forge_status_tenant(&rec.tenant_id), canonical))
}

/// Query `GET /internal/parsers/forge/status` once per unique ingest node in parallel so
/// [`reconcile_forged_parsers_to_ingest`] can diff against live node state and skip unchanged
/// parsers. Older nodes that omit `forge_control`, or unreachable nodes, are omitted from the
/// returned map so the caller gracefully falls back to pushing.
async fn fanout_fetch_forge_node_status(
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> std::collections::HashMap<String, LiveNodeForgeStatus> {
    let mut seen = BTreeSet::new();
    let mut unique_nodes = Vec::new();
    for raw in ingest_base_urls {
        let norm = normalize_forge_node_url(raw);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            unique_nodes.push(norm);
        }
    }
    if unique_nodes.is_empty() {
        return std::collections::HashMap::new();
    }

    let futs = unique_nodes.into_iter().map(|node| {
        let tok = internal_token.map(str::to_owned);
        async move {
            let res = proxy_get_to_ingest(
                &node,
                "status",
                None,
                tok.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await;
            let Ok((StatusCode::OK, Json(payload))) = res else {
                return (node, None);
            };
            let Some(ctrl_arr) = payload.get("forge_control").and_then(Value::as_array) else {
                return (node, None);
            };
            let mut control = std::collections::HashMap::with_capacity(ctrl_arr.len());
            for row in ctrl_arr {
                let Some(parser_name) = row.get("parser_name").and_then(Value::as_str) else {
                    continue;
                };
                let tenant_id = row
                    .get("tenant_id")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                let key = normalize_forge_status_key(tenant_id, parser_name);
                control.insert(
                    key,
                    LiveNodeForgeControlRow {
                        active_revision: row.get("active_revision").and_then(Value::as_u64),
                        tombstone_revision: row.get("tombstone_revision").and_then(Value::as_u64),
                        yaml_sha256: row
                            .get("yaml_sha256")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        disabled: row.get("disabled").and_then(Value::as_bool),
                        loaded_in_registry: row.get("loaded_in_registry").and_then(Value::as_bool),
                    },
                );
            }
            let mut tracked = std::collections::HashMap::new();
            if let Some(arr) = payload.get("auto_forged_parsers").and_then(Value::as_array) {
                for row in arr {
                    let Some(parser_name) = row.get("parser_name").and_then(Value::as_str) else {
                        continue;
                    };
                    let tenant_id = row
                        .get("tenant_id")
                        .and_then(Value::as_str)
                        .unwrap_or("default");
                    let source_type = row
                        .get("source_type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let fingerprints = row
                        .get("fingerprints")
                        .and_then(Value::as_array)
                        .map(|fps| {
                            fps.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let disabled = row.get("disabled").and_then(Value::as_bool).unwrap_or(false);
                    let loaded_in_registry = row.get("loaded_in_registry").and_then(Value::as_bool);
                    let key = normalize_forge_status_key(tenant_id, parser_name);
                    tracked.insert(
                        key,
                        LiveNodeAutoForgedRow {
                            parser_name: parser_name.to_string(),
                            source_type,
                            fingerprints,
                            disabled,
                            loaded_in_registry,
                        },
                    );
                }
            }
            (node, Some(LiveNodeForgeStatus { control, tracked }))
        }
    });

    let mut out = std::collections::HashMap::new();
    for (node, status) in futures::future::join_all(futs).await {
        if let Some(st) = status {
            out.insert(node, st);
        }
    }
    out
}

fn disabled_key_is_converged(
    status: &LiveNodeForgeStatus,
    key: &(String, String),
    expected_rev: u64,
) -> bool {
    let ctrl = status.control.get(key);
    let tracked_entry = status.tracked.get(key);

    // Never skip when the node holds an active revision or delete tombstone ahead of Postgres:
    // we must send PATCH /status so the node returns 409 and ghost heal replaces it.
    if let Some(c) = ctrl {
        if c.active_revision.is_some_and(|a| a > expected_rev)
            || c.tombstone_revision.is_some_and(|t| t > expected_rev)
        {
            return false;
        }
    }

    let ctrl_loaded = ctrl.and_then(|c| c.loaded_in_registry);
    if tracked_entry.is_none() {
        return match ctrl {
            None => true,
            Some(_) => ctrl_loaded == Some(false),
        };
    }

    // `PATCH /status` toggles disabled state without mutating `active_revision` or `yaml_sha256`,
    // so any tracked parser already confirmed disabled and unloaded from `ParserRegistry`
    // (and not ahead of `expected_rev`) is converged. Re-enabling later still verifies exact
    // `active_revision` + `yaml_sha256`.
    let loaded = ctrl_loaded.or_else(|| tracked_entry.and_then(|t| t.loaded_in_registry));
    let disabled = ctrl
        .and_then(|c| c.disabled)
        .or_else(|| tracked_entry.map(|t| t.disabled));
    loaded == Some(false) && disabled == Some(true)
}

/// Detect from live `GET /internal/parsers/forge/status` when an ingest node already holds an
/// active revision or delete tombstone strictly ahead of Postgres' `rec.current_revision`.
/// Routing these nodes straight to [`heal_nodes_ahead_of_postgres`] avoids a guaranteed HTTP 409
/// naive push and `WARN refused stale forged-parser promote` log spam on every reconcile pass.
fn live_node_ahead_of_forged_parser(
    node_status: Option<&LiveNodeForgeStatus>,
    rec: &ForgedParserRecord,
    url: &str,
) -> Option<SupersededNode> {
    let status = node_status?;
    let expected_rev = u64::try_from(rec.current_revision).ok()?;
    let key = record_forge_status_key(rec)?;
    let ctrl = status.control.get(&key)?;
    let ahead = ctrl.active_revision.is_some_and(|a| a > expected_rev)
        || ctrl.tombstone_revision.is_some_and(|t| t > expected_rev);
    if !ahead {
        return None;
    }
    Some(SupersededNode {
        node: url.to_string(),
        active_revision: ctrl.active_revision.and_then(|v| i32::try_from(v).ok()),
        tombstone_revision: ctrl.tombstone_revision.and_then(|v| i32::try_from(v).ok()),
    })
}

fn node_already_matches_forged_parser(
    node_status: Option<&LiveNodeForgeStatus>,
    rec: &ForgedParserRecord,
    expected_yaml_sha256: &str,
    expect_disabled: bool,
) -> bool {
    let Some(status) = node_status else {
        return false;
    };
    let Ok(expected_rev) = u64::try_from(rec.current_revision) else {
        return false;
    };
    let Some(key) = record_forge_status_key(rec) else {
        return false;
    };
    if expect_disabled {
        if !disabled_key_is_converged(status, &key, expected_rev) {
            return false;
        }
        // If `rec.name` sanitizes to a different key than the YAML name, require that key to be
        // converged as well so we never fail open on an active parser under either spelling.
        if let Some(rec_sanitized) =
            nano_spool::ingest::forge_bridge::sanitized_parser_name(&rec.name)
        {
            let rec_key = (key.0.clone(), rec_sanitized);
            if rec_key != key && !disabled_key_is_converged(status, &rec_key, expected_rev) {
                return false;
            }
        }
        return true;
    }

    let Some(ctrl) = status.control.get(&key) else {
        return false;
    };
    if ctrl.active_revision != Some(expected_rev)
        || ctrl.tombstone_revision.is_some_and(|t| t > expected_rev)
        || ctrl.yaml_sha256.as_deref() != Some(expected_yaml_sha256)
        || ctrl.disabled != Some(false)
        || ctrl.loaded_in_registry != Some(true)
    {
        return false;
    }
    if let Some(hint) = rec
        .source_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !status
            .tracked
            .get(&key)
            .is_some_and(|t| t.source_type == hint)
        {
            return false;
        }
    }
    for fp in rec
        .fingerprints
        .iter()
        .map(String::as_str)
        .chain(rec.fingerprint.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !status
            .tracked
            .get(&key)
            .is_some_and(|t| t.fingerprints.iter().any(|f| f == fp))
        {
            return false;
        }
    }
    true
}

fn reconcile_422_is_suppressed(
    node: &str,
    tenant_id: &str,
    parser_name: &str,
    revision: i32,
    yaml_sha256: &[u8; 32],
) -> bool {
    let key = reconcile_422_key(node, tenant_id, parser_name);
    let mut map = reconcile_422_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(entry) = map.get(&key) else {
        return false;
    };
    if entry.rejected_at.elapsed() >= RECONCILE_422_BACKOFF_TTL {
        map.remove(&key);
        return false;
    }
    entry.revision == revision && &entry.yaml_sha256 == yaml_sha256
}

fn reconcile_422_record(
    node: &str,
    tenant_id: &str,
    parser_name: &str,
    revision: i32,
    yaml_sha256: [u8; 32],
) {
    let key = reconcile_422_key(node, tenant_id, parser_name);
    let mut map = reconcile_422_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= RECONCILE_422_CACHE_MAX_ENTRIES && !map.contains_key(&key) {
        map.retain(|_, v| v.rejected_at.elapsed() < RECONCILE_422_BACKOFF_TTL);
        if map.len() >= RECONCILE_422_CACHE_MAX_ENTRIES {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.rejected_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    map.insert(
        key,
        Reconcile422Entry {
            revision,
            yaml_sha256,
            rejected_at: std::time::Instant::now(),
        },
    );
}

fn reconcile_422_clear(node: &str, tenant_id: &str, parser_name: &str) {
    let key = reconcile_422_key(node, tenant_id, parser_name);
    let mut map = reconcile_422_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.remove(&key);
}

/// Per-(tenant, parser) async locks shared by every forged-parser mutation in this process
/// (R2 bug 1). An interactive promote / repair / rollback / status change / delete holds its
/// key for the whole span "read prior row -> write Postgres -> fan out -> compensate", and the
/// background reconciler only fans a key out while it holds the same lock. Without it the
/// reconciler could read a revision an interactive repair had just written, push it to ingest
/// at the same time (the 1-permit promote cap then refused the repair: 503 + revert), and land
/// a "ghost" parser after the revert or a delete.
///
/// The lock is in-process only. Across API replicas the reconciler (leader-only) re-reads the
/// row under the lock right before fan-out and again afterwards, and pushes the newer state if
/// another replica changed it in between (see [`reconcile_forged_parsers_to_ingest`]).
fn forge_key_locks(
) -> &'static std::sync::Mutex<std::collections::HashMap<(String, String), std::sync::Weak<tokio::sync::Mutex<()>>>>
{
    static LOCKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(String, String), std::sync::Weak<tokio::sync::Mutex<()>>>>,
    > = std::sync::OnceLock::new();
    LOCKS.get_or_init(Default::default)
}

/// The shared lock for one forged parser. Names compare case-insensitively on ingest, so the
/// key is lowercased (two spellings of one name then serialize too, which is harmless).
fn forge_key_lock(tenant_id: &str, parser_name: &str) -> Arc<tokio::sync::Mutex<()>> {
    let key = (
        normalize_forge_status_tenant(tenant_id),
        parser_name.trim().to_ascii_lowercase(),
    );
    let mut map = forge_key_locks().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = map.get(&key).and_then(std::sync::Weak::upgrade) {
        return existing;
    }
    // Drop entries nobody holds any more so the map stays bounded by live keys.
    if map.len() >= 256 {
        map.retain(|_, w| w.strong_count() > 0);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key, Arc::downgrade(&lock));
    lock
}

/// Wait for and hold the forged-parser key lock (interactive mutations).
async fn lock_forge_key(tenant_id: &str, parser_name: &str) -> tokio::sync::OwnedMutexGuard<()> {
    forge_key_lock(tenant_id, parser_name).lock_owned().await
}

/// The row fields whose change means a pushed state is stale.
fn forge_row_version(rec: &ForgedParserRecord) -> (i32, String) {
    (rec.current_revision, rec.status.trim().to_ascii_lowercase())
}

/// Parse `NANO_FORGE_DAEMON_AUTO_PROMOTE` (matching `nano_spool::ingest::forge_bridge` semantics).
fn forge_daemon_auto_promote_from_lookup<F>(lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    lookup("NANO_FORGE_DAEMON_AUTO_PROMOTE")
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn forge_daemon_auto_promote_enabled() -> bool {
    forge_daemon_auto_promote_from_lookup(|k| std::env::var(k).ok())
}

/// Returns `true` when an ingest-only `auto_forged_parsers` entry absent from Postgres should
/// be preserved instead of pruned because `NANO_FORGE_DAEMON_AUTO_PROMOTE=true` is enabled and
/// the parser has no API control-plane ledger entry (`active_revision` / `tombstone_revision`),
/// meaning it was promoted directly by the ingest forge daemon rather than left orphaned after
/// an API promotion/delete or Postgres restore (Fable rc17 P2).
fn should_preserve_daemon_auto_promoted_parser(
    daemon_auto_promote: bool,
    ctrl: Option<&LiveNodeForgeControlRow>,
) -> bool {
    if !daemon_auto_promote {
        return false;
    }
    match ctrl {
        None => true,
        Some(c) => c.active_revision.is_none() && c.tombstone_revision.is_none(),
    }
}

/// Push all PostgreSQL-persisted `forged_parsers` (`active` -> `/internal/parsers/forge/promote`,
/// `disabled` -> `/internal/parsers/forge/{name}/status`) across every configured ingest node,
/// eliminating ephemeral pod parser loss after restarts or autoscaling.
pub(crate) async fn reconcile_forged_parsers_to_ingest(
    store: &dyn ForgeRegistryStore,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<ForgeReconcileReport, ApiError> {
    reconcile_forged_parsers_to_ingest_with_options(
        store,
        ingest_base_urls,
        internal_token,
        forge_daemon_auto_promote_enabled(),
    )
    .await
}

async fn reconcile_forged_parsers_to_ingest_with_options(
    store: &dyn ForgeRegistryStore,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    preserve_daemon_auto_promoted: bool,
) -> Result<ForgeReconcileReport, ApiError> {
    if ingest_base_urls.is_empty() {
        return Ok(ForgeReconcileReport::default());
    }
    let parsers = store.list_all_parsers().await?;
    let mut report = ForgeReconcileReport {
        total_parsers: parsers.len(),
        ..Default::default()
    };

    // Always query live ingest status even when Postgres has 0 rows so orphan disk-only parsers
    // surviving on `nano-spool` volumes are detected and pruned cleanly.
    let live_status_by_node =
        fanout_fetch_forge_node_status(ingest_base_urls, internal_token).await;

    let mut pg_keys: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::with_capacity(parsers.len() * 2);
    for p in &parsers {
        pg_keys.insert(normalize_forge_status_key(&p.tenant_id, &p.name));
        if let Some(rk) = record_forge_status_key(p) {
            pg_keys.insert(rk);
        }
    }

    for listed in parsers {
        // R2 bug 1: never fan out a key an interactive mutation is working on. It fans out
        // itself, and the row we listed may be a revision it is about to revert or delete.
        let lock = forge_key_lock(&listed.tenant_id, &listed.name);
        let Ok(_key_guard) = lock.try_lock_owned() else {
            report.skipped_in_flight += 1;
            tracing::debug!(
                tenant_id = %listed.tenant_id,
                parser_name = %listed.name,
                "Skipping forged parser reconciliation: an interactive change holds this parser"
            );
            continue;
        };
        // Re-read under the lock: the listing may be seconds old by now.
        let rec = match store.get_parser(&listed.tenant_id, &listed.name).await {
            Ok(Some(rec)) => rec,
            Ok(None) => continue, // deleted since the listing; the delete fanned out itself
            Err(err) => {
                report.failed_operations += ingest_base_urls.len();
                tracing::warn!(
                    tenant_id = %listed.tenant_id,
                    parser_name = %listed.name,
                    error = %err,
                    "Forged parser reconciliation could not re-read Postgres; skipping this parser"
                );
                continue;
            }
        };
        let pushed = forge_row_version(&rec);
        let superseded = reconcile_one_forged_parser(
            &rec,
            ingest_base_urls,
            internal_token,
            Some(&live_status_by_node),
            &mut report,
        )
        .await;

        // Another API replica (outside this process lock) may have changed the row while we
        // were fanning out. If so, our push may have landed after theirs: push the current
        // state once more so ingest ends on what Postgres holds. Bounded to one extra pass.
        match store.get_parser(&rec.tenant_id, &rec.name).await {
            Ok(Some(now)) if forge_row_version(&now) == pushed => {
                if !superseded.is_empty() {
                    heal_nodes_ahead_of_postgres(store, &now, &superseded, internal_token, &mut report)
                        .await;
                }
            }
            Ok(Some(now)) => {
                report.healed += 1;
                tracing::warn!(
                    tenant_id = %now.tenant_id,
                    parser_name = %now.name,
                    pushed_revision = pushed.0,
                    current_revision = now.current_revision,
                    "Forged parser changed in Postgres during reconciliation fan-out; re-pushing the current state"
                );
                reconcile_one_forged_parser(&now, ingest_base_urls, internal_token, None, &mut report)
                    .await;
            }
            Ok(None) => {
                report.healed += 1;
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    "Forged parser was deleted in Postgres during reconciliation fan-out; unloading it again"
                );
                let (synced, failed) =
                    fanout_delete_to_ingest(ingest_base_urls, &rec.name, &rec.tenant_id, internal_token, Some(rec.current_revision))
                        .await;
                report.synced_operations += synced.len();
                // 404: already gone. 409: the node holds a NEWER revision (the parser was
                // re-created after this delete), which is the state to keep.
                let real_failures = failed
                    .iter()
                    .filter(|f| !matches!(f.status, Some(404) | Some(409)))
                    .count();
                report.synced_operations += failed.len().saturating_sub(real_failures);
                report.failed_operations += real_failures;
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    error = %err,
                    "Forged parser reconciliation could not re-check Postgres after fan-out"
                );
            }
        }
    }

    // Prune orphan disk-only parsers tracked on ingest nodes that have NO corresponding Postgres
    // `forged_parsers` row (e.g. surviving NVMe auto_parsers after PG restore/reset or dropped
    // delete fan-out). Double-check `store.get_parser` under `forge_key_lock` so we never race an
    // in-flight create/promote.
    let mut node_url_by_norm: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(ingest_base_urls.len());
    for raw_url in ingest_base_urls {
        let norm = normalize_forge_node_url(raw_url);
        node_url_by_norm.entry(norm).or_insert_with(|| raw_url.clone());
    }
    for (norm_node, live) in &live_status_by_node {
        let node_url = node_url_by_norm
            .get(norm_node)
            .map(String::as_str)
            .unwrap_or(norm_node.as_str());
        for (key, tracked_row) in &live.tracked {
            if pg_keys.contains(key) {
                continue;
            }
            let (tenant_id, parser_key) = key;
            let lock = forge_key_lock(tenant_id, parser_key);
            let Ok(_key_guard) = lock.try_lock_owned() else {
                report.skipped_in_flight += 1;
                continue;
            };
            // Double-check Postgres under the key lock before unloading.
            let pg_exists = match store.get_parser(tenant_id, &tracked_row.parser_name).await {
                Ok(Some(_)) => true,
                Ok(None) if tracked_row.parser_name != *parser_key => {
                    match store.get_parser(tenant_id, parser_key).await {
                        Ok(Some(_)) => true,
                        Ok(None) => false,
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                parser_name = %tracked_row.parser_name,
                                node = %node_url,
                                error = %err,
                                "Skipping orphan parser prune: could not verify Postgres row"
                            );
                            continue;
                        }
                    }
                }
                Ok(None) => false,
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        parser_name = %tracked_row.parser_name,
                        node = %node_url,
                        error = %err,
                        "Skipping orphan parser prune: could not verify Postgres row"
                    );
                    continue;
                }
            };
            if pg_exists {
                continue;
            }
            if should_preserve_daemon_auto_promoted_parser(
                preserve_daemon_auto_promoted,
                live.control.get(key),
            ) {
                tracing::info!(
                    tenant_id = %tenant_id,
                    parser_name = %tracked_row.parser_name,
                    node = %node_url,
                    "Preserving daemon auto-promoted disk-only parser because NANO_FORGE_DAEMON_AUTO_PROMOTE=true and no API control-plane ledger entry exists"
                );
                continue;
            }
            let active_rev = live
                .control
                .get(key)
                .and_then(|c| c.active_revision)
                .unwrap_or(1)
                .max(1);
            let delete_rev = i32::try_from(active_rev).ok().or(Some(1));
            tracing::warn!(
                tenant_id = %tenant_id,
                parser_name = %tracked_row.parser_name,
                node = %node_url,
                node_active_revision = active_rev,
                "Pruning orphan disk-only forged parser present on ingest node but absent from Postgres"
            );
            let (synced, failed) = fanout_delete_to_ingest(
                &[node_url.to_string()],
                &tracked_row.parser_name,
                tenant_id,
                internal_token,
                delete_rev,
            )
            .await;
            if !synced.is_empty() {
                report.pruned_orphans += 1;
                report.synced_operations += synced.len();
                reconcile_422_clear(node_url, tenant_id, &tracked_row.parser_name);
            } else {
                let real_failures = failed
                    .iter()
                    .filter(|f| !matches!(f.status, Some(404) | Some(409)))
                    .count();
                if real_failures == 0 {
                    report.pruned_orphans += 1;
                    report.synced_operations += failed.len();
                } else {
                    report.failed_operations += real_failures;
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        parser_name = %tracked_row.parser_name,
                        node = %node_url,
                        failed = ?failed,
                        "Failed pruning orphan forged parser from ingest node"
                    );
                }
            }
        }
    }

    Ok(report)
}

/// FABLE wave 1: some nodes refused the reconcile push because they hold a revision (or a
/// delete tombstone) NEWER than Postgres, and Postgres did not change during the pass. That
/// newer state is a ghost: a promotion whose Postgres revision was reverted after it reached
/// the node (its compensation never got there), or a Postgres restored from backup. It is
/// safe to replace only if Postgres never committed that revision, so check the history,
/// then push the Postgres row as a compare-and-set against exactly the ghost revision. If
/// another replica commits a real revision in between, the CAS no longer matches (or the
/// next pass pushes the real revision, which is higher), so this never lowers a real one
/// for longer than one reconcile interval.
async fn heal_nodes_ahead_of_postgres(
    store: &dyn ForgeRegistryStore,
    rec: &ForgedParserRecord,
    superseded: &[SupersededNode],
    internal_token: Option<&str>,
    report: &mut ForgeReconcileReport,
) {
    let status = rec.status.trim().to_ascii_lowercase();
    if status != "active" && status != "disabled" {
        return;
    }
    let yaml_sha = yaml_content_sha256(&rec.yaml_body);
    let mut bumped_rec: Option<ForgedParserRecord> = None;

    for s in superseded {
        // The newest state the node holds above Postgres; a CAS naming it lifts both an
        // active revision and an older tombstone.
        let Some(blocking) = [s.active_revision, s.tombstone_revision]
            .into_iter()
            .flatten()
            .filter(|v| *v > rec.current_revision)
            .max()
        else {
            continue;
        };
        match store.get_revision(&rec.tenant_id, &rec.name, blocking).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                // Re-read current Postgres row once to distinguish a concurrent commit by another
                // API replica from a corrupted/rolled-back history where `current_revision` lags
                // behind an already-committed revision in `forged_parser_revisions`.
                match store.get_parser(&rec.tenant_id, &rec.name).await {
                    Ok(Some(latest)) if latest.current_revision >= blocking => {
                        tracing::info!(
                            tenant_id = %rec.tenant_id,
                            parser_name = %rec.name,
                            node = %s.node,
                            node_revision = blocking,
                            postgres_revision = latest.current_revision,
                            "Postgres advanced concurrently to cover node revision; reconciling latest row"
                        );
                        reconcile_one_forged_parser(
                            &latest,
                            std::slice::from_ref(&s.node),
                            internal_token,
                            None,
                            report,
                        )
                        .await;
                        report.healed += 1;
                        continue;
                    }
                    Ok(None) => {
                        // Deleted concurrently in Postgres.
                        continue;
                    }
                    Ok(Some(latest)) => {
                        // Corrupted/rolled-back history: `forged_parser_revisions` has `blocking`
                        // while `forged_parsers.current_revision` is still lower. Bump Postgres
                        // monotonically above `max(pg_rev, max_hist_rev, blocking)` with the
                        // authoritative PG YAML so Postgres and every ingest node converge with
                        // zero diff instead of looping on 409 forever.
                        let converged = match bumped_rec.clone() {
                            Some(already) => already,
                            None => {
                                tracing::error!(
                                    tenant_id = %latest.tenant_id,
                                    parser_name = %latest.name,
                                    node = %s.node,
                                    node_revision = blocking,
                                    postgres_revision = latest.current_revision,
                                    "forged_parsers.current_revision lags behind committed forged_parser_revisions; bumping monotonically with authoritative Postgres YAML to converge"
                                );
                                match store
                                    .upsert_parser_revision(UpsertForgedParserInput {
                                        tenant_id: &latest.tenant_id,
                                        name: &latest.name,
                                        yaml_body: &latest.yaml_body,
                                        ir_json: latest.ir_json.as_ref(),
                                        fingerprint: latest.fingerprint.as_deref(),
                                        fingerprints: &latest.fingerprints,
                                        source_hint: latest.source_hint.as_deref(),
                                        log_source_id: latest.log_source_id,
                                        is_builtin_override: latest.is_builtin_override,
                                        allow_raw_vrl: latest.allow_raw_vrl,
                                        samples_count: None,
                                        verification_json: None,
                                        change_reason: "reconcile revision convergence",
                                        actor: Some("system:reconcile"),
                                        expected_state: None,
                                    })
                                    .await
                                {
                                    Ok(mut next_row) => {
                                        if latest.status.eq_ignore_ascii_case("disabled") {
                                            match store
                                                .set_status(
                                                    &next_row.tenant_id,
                                                    &next_row.name,
                                                    "disabled",
                                                    Some("system:reconcile"),
                                                )
                                                .await
                                            {
                                                Ok(Some(dis_row)) => {
                                                    next_row = dis_row;
                                                }
                                                Ok(None) => {
                                                    // Deleted concurrently while re-applying disabled status.
                                                    continue;
                                                }
                                                Err(err) => {
                                                    // Never push a disabled row as active if re-disabling failed.
                                                    report.failed_operations += 1;
                                                    tracing::error!(
                                                        tenant_id = %next_row.tenant_id,
                                                        parser_name = %next_row.name,
                                                        node = %s.node,
                                                        error = %err,
                                                        "failed restoring disabled status after monotonic revision convergence bump; skipping push"
                                                    );
                                                    continue;
                                                }
                                            }
                                        }
                                        bumped_rec = Some(next_row.clone());
                                        next_row
                                    }
                                    Err(err) => {
                                        report.failed_operations += 1;
                                        tracing::warn!(
                                            tenant_id = %latest.tenant_id,
                                            parser_name = %latest.name,
                                            node = %s.node,
                                            error = %err,
                                            "failed monotonic revision convergence bump in Postgres"
                                        );
                                        continue;
                                    }
                                }
                            }
                        };
                        let failed_before = report.failed_operations;
                        reconcile_one_forged_parser(
                            &converged,
                            std::slice::from_ref(&s.node),
                            internal_token,
                            None,
                            report,
                        )
                        .await;
                        if report.failed_operations == failed_before {
                            report.healed += 1;
                        }
                        continue;
                    }
                    Err(err) => {
                        report.failed_operations += 1;
                        tracing::warn!(
                            tenant_id = %rec.tenant_id,
                            parser_name = %rec.name,
                            node = %s.node,
                            error = %err,
                            "could not re-read Postgres row during history-ahead check"
                        );
                        continue;
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "could not read forged parser history; skipping ghost heal");
                continue;
            }
        }
        if reconcile_422_is_suppressed(
            &s.node,
            &rec.tenant_id,
            &rec.name,
            rec.current_revision,
            &yaml_sha,
        ) {
            report.skipped_rejected_422 += 1;
            tracing::debug!(
                tenant_id = %rec.tenant_id,
                parser_name = %rec.name,
                node = %s.node,
                revision = rec.current_revision,
                "Skipping ghost-heal CAS promote: revision already rejected (422) on this ingest node"
            );
            continue;
        }
        tracing::warn!(
            tenant_id = %rec.tenant_id,
            parser_name = %rec.name,
            node = %s.node,
            ghost_revision = blocking,
            postgres_revision = rec.current_revision,
            "ingest node holds a forged-parser revision Postgres never committed; replacing it"
        );
        let mut control = FanoutRevision::cas(rec.current_revision, Some(blocking))
            .lifting_tombstone()
            .with_allow_raw_vrl(rec.allow_raw_vrl);
        if status == "disabled" {
            control = control.installing_disabled();
        }
        match fanout_promote_parser_yaml_with_fingerprints(
            std::slice::from_ref(&s.node),
            &rec.yaml_body,
            &rec.tenant_id,
            rec.fingerprint.as_deref(),
            &rec.fingerprints,
            rec.source_hint.as_deref(),
            &[],
            false,
            rec.is_builtin_override,
            internal_token,
            true,
            control,
        )
        .await
        {
            Ok(FanoutPromoteResult::Promoted(o)) if !o.synced_nodes.is_empty() => {
                reconcile_422_clear(&s.node, &rec.tenant_id, &rec.name);
                // FABLE wave 2/3: a disabled row's ghost is replaced with the Postgres content in
                // the disabled state. An upgraded node does that itself (`install_disabled`); an
                // older node installed it active, so disable it at the Postgres revision, retrying
                // once. If that still fails the node is reported failed (never healed) and the
                // next pass disables it, since the node now holds the Postgres revision.
                if status == "disabled"
                    && !o.disabled_nodes.contains(&s.node)
                    && !disable_after_ghost_heal(rec, &s.node, internal_token).await
                {
                    report.failed_operations += 1;
                    continue;
                }
                report.healed += 1;
            }
            Ok(FanoutPromoteResult::Rejected422 {
                body,
                failed_nodes,
                ..
            }) => {
                reconcile_422_record(
                    &s.node,
                    &rec.tenant_id,
                    &rec.name,
                    rec.current_revision,
                    yaml_sha,
                );
                report.failed_operations += failed_nodes.len().max(1);
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    node = %s.node,
                    ghost_revision = blocking,
                    postgres_revision = rec.current_revision,
                    rejection = %summarize_reconcile_rejection(&body),
                    "Ghost-heal CAS promote rejected by ingest node (422); suppressing repeat pushes for this revision"
                );
            }
            Ok(FanoutPromoteResult::Promoted(o)) => {
                report.failed_operations += o.failed_nodes.len().max(1);
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    node = %s.node,
                    ghost_revision = blocking,
                    postgres_revision = rec.current_revision,
                    failed_nodes = ?o.failed_nodes,
                    superseded_nodes = ?o.superseded_nodes,
                    "Ghost-heal CAS promote did not sync ingest node"
                );
            }
            Err(err) => {
                report.failed_operations += 1;
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    node = %s.node,
                    ghost_revision = blocking,
                    postgres_revision = rec.current_revision,
                    error = %err,
                    "Ghost-heal CAS promote failed"
                );
            }
        }
    }
}

/// Retry delay between the two follow-up disable attempts of a ghost heal.
const GHOST_HEAL_DISABLE_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Disable a parser a ghost heal just installed active on an older ingest node. Two attempts;
/// `false` (logged) means the node still runs a parser whose Postgres row is disabled.
async fn disable_after_ghost_heal(
    rec: &ForgedParserRecord,
    node: &str,
    internal_token: Option<&str>,
) -> bool {
    let mut last = StatusFanoutOutcome::default();
    for attempt in 1..=2u32 {
        last = fanout_status_update_to_ingest_with_override(
            &[node.to_string()],
            &rec.name,
            "disabled",
            &rec.yaml_body,
            &rec.tenant_id,
            rec.fingerprint.as_deref(),
            &rec.fingerprints,
            rec.source_hint.as_deref(),
            rec.is_builtin_override,
            rec.allow_raw_vrl,
            internal_token,
            Some(rec.current_revision),
        )
        .await;
        if !last.synced.is_empty() {
            return true;
        }
        // A 409 means a newer state reached the node; retrying the same revision cannot apply.
        if !last.superseded.is_empty() {
            break;
        }
        if attempt == 1 {
            tokio::time::sleep(GHOST_HEAL_DISABLE_RETRY_DELAY).await;
        }
    }
    tracing::error!(
        tenant_id = %rec.tenant_id,
        parser_name = %rec.name,
        node = %node,
        postgres_revision = rec.current_revision,
        failed = ?last.failed,
        superseded = last.superseded.len(),
        "ghost heal installed a disabled forged parser on an ingest node that ignored install_disabled, and the follow-up disable failed; the node is unsynced until the next reconcile pass disables it"
    );
    false
}

/// Compact, safe summary of a 422 rejection body from ingest.
/// Never logs `parser_yaml`, `parser_vrl`, or `verification.parsed_samples`
/// (which can be >100 KiB and contain raw sample log payloads).
fn summarize_reconcile_rejection(body: &serde_json::Value) -> String {
    fn trunc(s: &str, max_chars: usize) -> String {
        let mut out: String = s.chars().take(max_chars).collect();
        if s.chars().count() > max_chars {
            out.push('…');
        }
        out
    }

    let reason = body
        .get("rejection_reason")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("error").and_then(|v| v.as_str()))
        .or_else(|| body.get("message").and_then(|v| v.as_str()))
        .map(|s| trunc(s, 256));

    let diags: Vec<String> = body
        .get("diagnostics")
        .or_else(|| body.get("verification").and_then(|v| v.get("errors")))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .take(3)
                .filter_map(|d| {
                    let code = d.get("code").and_then(|v| v.as_str()).unwrap_or("ERR");
                    let path = d.get("attribute_path").and_then(|v| v.as_str()).unwrap_or("");
                    let msg = d.get("message").and_then(|v| v.as_str()).unwrap_or("");
                    if msg.is_empty() && path.is_empty() {
                        None
                    } else if path.is_empty() {
                        Some(format!("[{code}] {}", trunc(msg, 160)))
                    } else {
                        Some(format!("[{code} {path}] {}", trunc(msg, 160)))
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    match (reason, diags.is_empty()) {
        (Some(r), true) => r,
        (Some(r), false) => format!("{r} | {}", diags.join("; ")),
        (None, false) => diags.join("; "),
        (None, true) => "rejected (422)".to_string(),
    }
}

/// Push one Postgres row to every ingest node (`active` -> promote, `disabled` -> status),
/// skipping nodes whose live `GET /internal/parsers/forge/status` already matches.
/// Returns the nodes that refused the push as stale (they hold a newer state).
async fn reconcile_one_forged_parser(
    rec: &ForgedParserRecord,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    live_status_by_node: Option<&std::collections::HashMap<String, LiveNodeForgeStatus>>,
    report: &mut ForgeReconcileReport,
) -> Vec<SupersededNode> {
    let mut superseded = Vec::new();
    match rec.status.trim().to_ascii_lowercase().as_str() {
        "active" => {
            report.active_parsers += 1;
            let yaml_sha = yaml_content_sha256(&rec.yaml_body);
            let yaml_sha_hex = sha256_bytes_to_hex(&yaml_sha);
            let mut nodes_needing_push = Vec::with_capacity(ingest_base_urls.len());
            for url in ingest_base_urls {
                let norm = normalize_forge_node_url(url);
                let live = live_status_by_node.and_then(|m| m.get(&norm));
                if node_already_matches_forged_parser(live, rec, &yaml_sha_hex, false) {
                    reconcile_422_clear(url, &rec.tenant_id, &rec.name);
                    report.unchanged_operations += 1;
                } else if let Some(ahead) = live_node_ahead_of_forged_parser(live, rec, url) {
                    // Skip the guaranteed-409 naive `FanoutRevision::at(rec.current_revision)` push
                    // and hand this node straight to `heal_nodes_ahead_of_postgres` (after the
                    // caller's `forge_row_version` re-check guards against concurrent API writes).
                    superseded.push(ahead);
                } else {
                    nodes_needing_push.push(url.clone());
                }
            }
            if nodes_needing_push.is_empty() {
                return superseded;
            }
            let eligible_urls: Vec<String> = nodes_needing_push
                .iter()
                .filter(|url| {
                    !reconcile_422_is_suppressed(
                        url,
                        &rec.tenant_id,
                        &rec.name,
                        rec.current_revision,
                        &yaml_sha,
                    )
                })
                .cloned()
                .collect();
            let skipped = nodes_needing_push.len().saturating_sub(eligible_urls.len());
            if skipped > 0 {
                report.skipped_rejected_422 += skipped;
            }
            if eligible_urls.is_empty() {
                tracing::debug!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    revision = rec.current_revision,
                    skipped_nodes = skipped,
                    "Skipping forged parser reconciliation: revision already rejected (422) on all remaining ingest nodes"
                );
                return superseded;
            }
            match fanout_promote_parser_yaml_with_fingerprints(
                &eligible_urls,
                &rec.yaml_body,
                &rec.tenant_id,
                rec.fingerprint.as_deref(),
                &rec.fingerprints,
                rec.source_hint.as_deref(),
                &[],
                false,
                rec.is_builtin_override,
                internal_token,
                true,
                FanoutRevision::at(rec.current_revision)
                    .replacing_fingerprints()
                    .with_allow_raw_vrl(rec.allow_raw_vrl),
            )
            .await
            {
                Ok(FanoutPromoteResult::Promoted(outcome)) => {
                    for node in &outcome.synced_nodes {
                        reconcile_422_clear(node, &rec.tenant_id, &rec.name);
                    }
                    report.synced_operations += outcome.synced_nodes.len();
                    report.failed_operations += outcome.failed_nodes.len();
                    superseded.extend(outcome.superseded_nodes);
                }
                Ok(FanoutPromoteResult::Rejected422 {
                    body,
                    synced_nodes,
                    failed_nodes,
                }) => {
                    for node in &synced_nodes {
                        reconcile_422_clear(node, &rec.tenant_id, &rec.name);
                    }
                    for failed in &failed_nodes {
                        if failed.status == Some(422) {
                            reconcile_422_record(
                                &failed.node,
                                &rec.tenant_id,
                                &rec.name,
                                rec.current_revision,
                                yaml_sha,
                            );
                        }
                    }
                    report.synced_operations += synced_nodes.len();
                    report.failed_operations += failed_nodes.len().max(1);
                    tracing::warn!(
                        tenant_id = %rec.tenant_id,
                        parser_name = %rec.name,
                        revision = rec.current_revision,
                        rejection = %summarize_reconcile_rejection(&body),
                        "Forged parser reconciliation rejected by ingest node (422); suppressing repeat pushes for this revision"
                    );
                }
                Err(err) => {
                    report.failed_operations += eligible_urls.len();
                    tracing::warn!(
                        tenant_id = %rec.tenant_id,
                        parser_name = %rec.name,
                        error = %err,
                        "Forged parser active reconciliation failed"
                    );
                }
            }
        }
        "disabled" => {
            report.disabled_parsers += 1;
            let yaml_sha = yaml_content_sha256(&rec.yaml_body);
            let yaml_sha_hex = sha256_bytes_to_hex(&yaml_sha);
            let mut nodes_needing_patch = Vec::with_capacity(ingest_base_urls.len());
            for url in ingest_base_urls {
                let norm = normalize_forge_node_url(url);
                let live = live_status_by_node.and_then(|m| m.get(&norm));
                if node_already_matches_forged_parser(live, rec, &yaml_sha_hex, true) {
                    report.unchanged_operations += 1;
                } else if let Some(ahead) = live_node_ahead_of_forged_parser(live, rec, url) {
                    superseded.push(ahead);
                } else {
                    nodes_needing_patch.push(url.clone());
                }
            }
            if nodes_needing_patch.is_empty() {
                return superseded;
            }
            let StatusFanoutOutcome { synced, failed, superseded: stale } =
                fanout_status_update_to_ingest_with_override(
                    &nodes_needing_patch,
                    &rec.name,
                    "disabled",
                    &rec.yaml_body,
                    &rec.tenant_id,
                    rec.fingerprint.as_deref(),
                    &rec.fingerprints,
                    rec.source_hint.as_deref(),
                    rec.is_builtin_override,
                    rec.allow_raw_vrl,
                    internal_token,
                    Some(rec.current_revision),
                )
                .await;
            superseded.extend(stale);
            report.synced_operations += synced.len();
            // A fresh ephemeral pod that never loaded a disabled parser returns 404
            // on `PATCH /{name}/status`; that parser is already inactive there.
            let real_failures = failed.iter().filter(|f| f.status != Some(404)).count();
            report.synced_operations += failed.len().saturating_sub(real_failures);
            report.failed_operations += real_failures;
            if real_failures > 0 {
                tracing::warn!(
                    tenant_id = %rec.tenant_id,
                    parser_name = %rec.name,
                    failed = ?failed,
                    "Forged parser disabled reconciliation encountered non-404 node failures"
                );
            }
        }
        other => {
            tracing::debug!(
                tenant_id = %rec.tenant_id,
                parser_name = %rec.name,
                status = other,
                "Skipping unknown forged_parsers status during reconciliation"
            );
        }
    }
    superseded
}

/// Convenience entrypoint reconciling PostgreSQL `forged_parsers` against all
/// `resolve_forge_ingest_base_urls()` using `resolve_internal_control_token()`.
pub(crate) async fn reconcile_pg_forged_parsers_to_ingest(
    pool: &PgPool,
) -> Result<ForgeReconcileReport, ApiError> {
    let ingest_base_urls = resolve_forge_ingest_base_urls_dynamic(pool).await;
    if ingest_base_urls.is_empty() {
        return Ok(ForgeReconcileReport::default());
    }
    let token = resolve_internal_control_token();
    let store = PgForgeRegistryStore::new(pool);
    reconcile_forged_parsers_to_ingest(&store, &ingest_base_urls, token.as_deref()).await
}

pub(crate) async fn forge_update_status_inner(
    auth: &AuthContext,
    name: &str,
    req: ParsersForgeStatusUpdateRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: &dyn ForgeRegistryStore,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;
    let safe_name = sanitize_safe_path_segment(name)
        .ok_or_else(|| ApiError::BadRequest(format!("invalid parser name `{name}`")))?;
    ensure_parser_name_in_scope(&safe_name, &auth.effective_viewer_scope())?;

    let normalized_status = match req.status.trim().to_ascii_lowercase().as_str() {
        "active" => "active",
        "disabled" => "disabled",
        other => {
            return Err(ApiError::BadRequest(format!(
                "invalid status `{other}`; expected `active` or `disabled`"
            )));
        }
    };

    let tenant_id = try_derive_tenant_id(auth)?;
    let actor = auth.user_id().to_string();
    // R2 bug 1: hold the parser key across the Postgres write and the fan-out.
    let _forge_key_guard = lock_forge_key(&tenant_id, &safe_name).await;
    let updated = store
        .set_status(&tenant_id, &safe_name, normalized_status, Some(&actor))
        .await?;

    let (
        persisted,
        status_str,
        yaml_body,
        fingerprint,
        fingerprints,
        source_hint,
        is_builtin_override,
        allow_raw_vrl,
        current_revision,
    ) = if let Some(rec) = updated {
        (
            true,
            rec.status,
            rec.yaml_body,
            rec.fingerprint,
            rec.fingerprints,
            rec.source_hint,
            rec.is_builtin_override,
            rec.allow_raw_vrl,
            Some(rec.current_revision),
        )
    } else if parser_exists_on_live_ingest(
        ingest_base_urls,
        &tenant_id,
        &safe_name,
        internal_token,
    )
    .await
    {
        // Parser was auto-promoted on live ingest (e.g. by `ForgeDaemon`) before being
        // mirrored in PG `forged_parsers`: fan out status toggle cleanly across ingest nodes.
        (
            false,
            normalized_status.to_string(),
            String::new(),
            None,
            Vec::new(),
            None,
            false,
            false,
            None,
        )
    } else {
        return Err(ApiError::NotFound(format!(
            "forged parser `{safe_name}` not found in tenant `{tenant_id}`"
        )));
    };

    let StatusFanoutOutcome {
        synced: synced_nodes,
        failed: failed_nodes,
        superseded,
    } = fanout_status_update_to_ingest_with_override(
        ingest_base_urls,
        &safe_name,
        &status_str,
        &yaml_body,
        &tenant_id,
        fingerprint.as_deref(),
        &fingerprints,
        source_hint.as_deref(),
        is_builtin_override,
        allow_raw_vrl,
        internal_token,
        current_revision,
    )
    .await;
    // Nodes that hold a newer state than this toggle (another replica promoted or deleted
    // the parser meanwhile) keep it; surface non-convergence honestly to the caller.
    let superseded_nodes = superseded_nodes_json(&superseded);
    let has_superseded = !superseded_nodes.is_empty();
    let sync_complete = failed_nodes.is_empty() && !has_superseded;
    let resp_status = if has_superseded {
        StatusCode::CONFLICT
    } else {
        StatusCode::OK
    };
    Ok((
        resp_status,
        Json(json!({
            "persisted": persisted,
            "parser_name": safe_name,
            "tenant_id": tenant_id,
            "status": status_str,
            "current_revision": current_revision,
            "revision": current_revision,
            "fanout_nodes": ingest_base_urls.len(),
            "promoted_nodes": synced_nodes.len(),
            "sync_complete": sync_complete,
            "synced_nodes": synced_nodes,
            "failed_nodes": failed_nodes,
            "superseded_nodes": superseded_nodes,
        })),
    ))
}

pub(crate) async fn forge_delete_inner(
    auth: &AuthContext,
    name: &str,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    store: &dyn ForgeRegistryStore,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;
    let safe_name = sanitize_safe_path_segment(name)
        .ok_or_else(|| ApiError::BadRequest(format!("invalid parser name `{name}`")))?;
    ensure_parser_name_in_scope(&safe_name, &auth.effective_viewer_scope())?;

    let tenant_id = try_derive_tenant_id(auth)?;
    let actor = auth.user_id().to_string();
    // R2 bug 1: hold the parser key across the Postgres delete and the fan-out, so a
    // reconcile pass cannot push the parser back after the unload.
    let _forge_key_guard = lock_forge_key(&tenant_id, &safe_name).await;
    let deleted = store
        .delete_parser(&tenant_id, &safe_name, Some(&actor), "deleted")
        .await?;

    let (persisted, parser_name, resp_tenant_id, previous_revision, archived_revision) =
        if let Some(rec) = deleted {
            (
                true,
                rec.name,
                rec.tenant_id,
                Some(rec.previous_revision),
                Some(rec.archived_revision),
            )
        } else if parser_exists_on_live_ingest(
            ingest_base_urls,
            &tenant_id,
            &safe_name,
            internal_token,
        )
        .await
        {
            // Parser exists on live ingest (`ForgeDaemon`-promoted) without a PG row yet:
            // fan out DELETE cleanly to unload it from live ingest nodes.
            (false, safe_name.clone(), tenant_id.clone(), None, None)
        } else {
            return Err(ApiError::NotFound(format!(
                "forged parser `{safe_name}` not found in tenant `{tenant_id}`"
            )));
        };

    let (synced_nodes, failed_nodes) =
        fanout_delete_to_ingest(ingest_base_urls, &safe_name, &tenant_id, internal_token, archived_revision).await;

    let sync_complete = failed_nodes.is_empty();
    Ok((
        StatusCode::OK,
        Json(json!({
            "deleted": true,
            "persisted": persisted,
            "parser_name": parser_name,
            "tenant_id": resp_tenant_id,
            "previous_revision": previous_revision,
            "archived_revision": archived_revision,
            "fanout_nodes": ingest_base_urls.len(),
            "promoted_nodes": synced_nodes.len(),
            "sync_complete": sync_complete,
            "synced_nodes": synced_nodes,
            "failed_nodes": failed_nodes,
        })),
    ))
}

pub(crate) async fn forge_validate_inner(
    auth: &AuthContext,
    req: ParsersForgeValidateRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    if req.parser_yaml.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "parser_yaml must not be empty".to_string(),
        ));
    }
    if req.parser_yaml.len() > MAX_PARSER_YAML_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "parser_yaml exceeds maximum allowed size of {MAX_PARSER_YAML_BYTES} bytes"
        )));
    }
    if req.samples.len() > MAX_FORGE_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many samples ({}); maximum allowed is {MAX_FORGE_SAMPLES}",
            req.samples.len()
        )));
    }
    let mut total_sample_bytes = 0usize;
    for s in &req.samples {
        let len = s.trim().len();
        if len > MAX_FORGE_SAMPLE_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "single sample exceeds maximum allowed size of {MAX_FORGE_SAMPLE_BYTES} bytes"
            )));
        }
        total_sample_bytes = total_sample_bytes.saturating_add(len);
        if total_sample_bytes > MAX_FORGE_TOTAL_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "total sample payload exceeds maximum allowed size of {MAX_FORGE_TOTAL_BYTES} bytes"
            )));
        }
    }

    let min_cov = validate_and_clamp_min_entity_coverage(req.min_entity_coverage)?;
    let allow_raw_vrl = req.allow_raw_vrl && is_unrestricted_platform_global_admin(auth);

    if let Some(base) = ingest_base_urls.first() {
        if !allow_raw_vrl {
            let body = json!({
                "parser_yaml": req.parser_yaml,
                "samples": req.samples,
                "min_entity_coverage": min_cov,
            });
            return proxy_post_to_ingest(
                base,
                "validate",
                &body,
                None,
                internal_token,
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await;
        }
    }

    let report = tokio::task::spawn_blocking(move || {
        validate_parser_yaml_in_process_with_options(
            &req.parser_yaml,
            &req.samples,
            Some(min_cov),
            allow_raw_vrl,
        )
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("forge validate worker failed: {e}")))??;

    Ok((StatusCode::OK, Json(report)))
}

/// Query `GET /internal/parsers/forge/status` across ALL configured ingest nodes in parallel
/// and collect unique buffered `unmapped_key_spike_samples` for `parser_name` (scoped to
/// `tenant_id` or global built-ins), eliminating multi-node blindness when drifted traffic
/// landed on Node 1..N rather than only Node 0 (`NAN-6098`).
async fn collect_drifted_samples_from_all_nodes(
    ingest_base_urls: &[String],
    tenant_id: &str,
    parser_name: &str,
    internal_token: Option<&str>,
) -> Vec<String> {
    if ingest_base_urls.is_empty() {
        return Vec::new();
    }
    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let tid = tenant_id.to_string();
        let tok = internal_token.map(str::to_owned);
        async move {
            proxy_get_to_ingest(
                &base,
                "status",
                Some(&tid),
                tok.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await
        }
    });
    let responses = futures::future::join_all(futs).await;

    let mut seen = BTreeSet::new();
    let mut collected = Vec::new();
    let target_lc = parser_name.trim().to_ascii_lowercase();

    for res in responses {
        let Ok((StatusCode::OK, Json(payload))) = res else {
            continue;
        };
        let Some(arr) = payload.get("drift_telemetry").and_then(Value::as_array) else {
            continue;
        };
        for entry in arr {
            let Some(name) = entry.get("parser_name").and_then(Value::as_str) else {
                continue;
            };
            if !name.eq_ignore_ascii_case(&target_lc) {
                continue;
            }
            // Match caller's tenant OR unscoped/default global built-in parsers.
            let entry_tenant = entry_tenant_id(entry);
            let tenant_ok = match entry_tenant {
                Some(t) => t == tenant_id,
                None => true,
            };
            if !tenant_ok {
                continue;
            }
            for field in ["unmapped_key_spike_samples", "fallback_samples"] {
                if let Some(samples) = entry.get(field).and_then(Value::as_array) {
                    for sample in samples.iter().filter_map(Value::as_str) {
                        let trimmed = sample.trim();
                        if !trimmed.is_empty()
                            && trimmed.len() <= MAX_FORGE_SAMPLE_BYTES
                            && seen.insert(trimmed.to_string())
                        {
                            collected.push(trimmed.to_string());
                            if collected.len() >= MAX_FORGE_SAMPLES {
                                return collected;
                            }
                        }
                    }
                }
            }
        }
    }
    collected
}

pub(crate) async fn forge_repair_inner(
    auth: &AuthContext,
    req: ParsersForgeRepairRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let auto_dirs = resolve_auto_parsers_dirs();
    let builtin_dirs = resolve_builtin_parsers_dirs();
    forge_repair_inner_with_store(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        &auto_dirs,
        &builtin_dirs,
        None,
    )
    .await
}

pub(crate) async fn forge_repair_inner_with_dirs(
    auth: &AuthContext,
    req: ParsersForgeRepairRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    auto_parsers_dirs: &[std::path::PathBuf],
    builtin_parsers_dirs: &[std::path::PathBuf],
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_repair_inner_with_store(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        auto_parsers_dirs,
        builtin_parsers_dirs,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_repair_inner_with_store(
    auth: &AuthContext,
    req: ParsersForgeRepairRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    auto_parsers_dirs: &[std::path::PathBuf],
    builtin_parsers_dirs: &[std::path::PathBuf],
    store: Option<&dyn ForgeRegistryStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_repair_inner_with_store_guarded(
        auth,
        req,
        ingest_base_urls,
        melod_selection,
        internal_token,
        auto_parsers_dirs,
        builtin_parsers_dirs,
        store,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forge_repair_inner_with_store_guarded(
    auth: &AuthContext,
    req: ParsersForgeRepairRequest,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    auto_parsers_dirs: &[std::path::PathBuf],
    builtin_parsers_dirs: &[std::path::PathBuf],
    store: Option<&dyn ForgeRegistryStore>,
    expected_state: Option<ExpectedForgeRowState>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;
    if req.drifted_samples.len() > MAX_FORGE_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many drifted_samples ({}); maximum allowed is {MAX_FORGE_SAMPLES}",
            req.drifted_samples.len()
        )));
    }
    if let Some(ref yaml) = req.existing_yaml {
        if yaml.len() > MAX_PARSER_YAML_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "existing_yaml exceeds maximum allowed size of {MAX_PARSER_YAML_BYTES} bytes"
            )));
        }
    }

    let tenant_id = try_derive_tenant_id(auth)?;
    if let Some(pname) = req
        .parser_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ensure_parser_name_in_scope(pname, &auth.effective_viewer_scope())?;
    }
    // NEW-P0-1: Tenant-scoped, restricted, or non-admin callers can NEVER override global
    // built-in parsers even if `allow_global_builtin_override: true` was passed in the request.
    let allow_global_override =
        effective_allow_global_builtin_override(auth, req.allow_global_builtin_override);
    let body_tenant = if allow_global_override {
        Value::Null
    } else {
        json!(tenant_id)
    };
    let proxy_tenant: Option<&str> = if allow_global_override {
        None
    } else {
        Some(tenant_id.as_str())
    };

    if req.promote && ingest_base_urls.is_empty() && store.is_none() {
        return Err(ApiError::BadRequest(
            "live drift repair promotion (`promote: true`) requires NANO_OCSF_INGEST_URLS or NANO_OCSF_INGEST_URL targeting a running nano-ocsf ingest server"
                .to_string(),
        ));
    }

    let explicit_existing_yaml = req
        .existing_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // NAN-6098: Check Postgres durable registry FIRST when `existing_yaml` is omitted, then
    // fall back to local tenant `auto_parsers` / built-in dirs.
    let pg_existing_yaml = if explicit_existing_yaml.is_none() {
        if let (Some(s), Some(pname)) = (
            store,
            req.parser_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            if let Some(safe) = sanitize_safe_path_segment(pname) {
                s.get_parser(&tenant_id, &safe)
                    .await?
                    .map(|rec| rec.yaml_body)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let resolved_existing_yaml = explicit_existing_yaml.or(pg_existing_yaml).or_else(|| {
        req.parser_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| {
                resolve_existing_parser_yaml_in_dirs(
                    name,
                    &tenant_id,
                    auto_parsers_dirs,
                    builtin_parsers_dirs,
                )
            })
    });

    // NAN-6098: When caller omits `drifted_samples`, collect buffered drift samples across ALL
    // configured ingest nodes (not just `.first()`!) so drift on Node 1..N is never missed!
    let mut effective_drifted_samples = req.drifted_samples;
    if !effective_drifted_samples.iter().any(|s| !s.trim().is_empty()) {
        if let Some(pname) = req
            .parser_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !ingest_base_urls.is_empty() {
                effective_drifted_samples = collect_drifted_samples_from_all_nodes(
                    ingest_base_urls,
                    &tenant_id,
                    pname,
                    internal_token,
                )
                .await;
            }
        }
    }
    let has_drifted_samples = effective_drifted_samples
        .iter()
        .any(|s| !s.trim().is_empty());

    // When `existing_yaml` (supplied, PG-persisted, or disk-resolved) and `drifted_samples` are
    // present, ALWAYS run repair in-process (including via `MelodForgeBackend`), fan out verified
    // v2 YAML to every ingest node via `/internal/parsers/forge/promote`, and persist to PG once accepted.
    if let Some(existing_yaml) = resolved_existing_yaml {
        if has_drifted_samples {
            let drifted = sanitize_samples(effective_drifted_samples)?;
            let (engine, active_sel) =
                build_in_process_engine(req.provider.as_deref(), req.max_rounds, melod_selection)?;
            let _repair_permit = acquire_forge_synth_permit_with_wait(
                forge_synth_semaphore(),
                Duration::from_millis(FORGE_SYNTH_QUEUE_WAIT_MS),
            )
            .await?;
            // Offload CPU-heavy synchronous profiling/IR-lowering/VRL-compile/5-Gate verification
            // onto the blocking pool so drift repair cannot starve Tokio async worker threads.
            let rt_handle = tokio::runtime::Handle::current();
            let existing_yaml_for_repair = existing_yaml.clone();
            let drifted_for_repair = drifted.clone();
            let repair = tokio::task::spawn_blocking(move || {
                rt_handle.block_on(tokio::time::timeout(
                    Duration::from_secs(FORGE_SYNTH_TIMEOUT_SECS),
                    engine.repair_on_drift(&existing_yaml_for_repair, &drifted_for_repair),
                ))
            })
            .await
            .map_err(|e| ApiError::InternalError(format!("ocsf-forge drift repair worker failed: {e}")))?
            .map_err(|_| {
                ApiError::Timeout(format!(
                    "ocsf-forge drift repair timed out after {FORGE_SYNTH_TIMEOUT_SECS}s"
                ))
            })?
            .map_err(|e| ApiError::BadRequest(format!("ocsf-forge drift repair failed: {e}")))?;
            drop(_repair_permit);

            let gate_ok = repair.promotion_allowed && repair.artifact.verification.passed;
            let parser_name = req
                .parser_name
                .clone()
                .unwrap_or_else(|| repair.artifact.parser_name.clone());
            let fingerprint = req
                .fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| nano_spool::ingest::structural_fingerprint(&drifted[0]));

            if !req.promote {
                return Ok((
                    StatusCode::OK,
                    Json(json!({
                        "parser_name": parser_name,
                        "source_type": repair.artifact.source_type,
                        "tenant_id": tenant_id,
                        "fingerprint": fingerprint,
                        "allow_global_builtin_override": allow_global_override,
                        "drift_detected": true,
                        "repair_attempted": true,
                        "promotion_allowed": gate_ok,
                        "promoted_v2": false,
                        "persisted": false,
                        "v1_kept_live": true,
                        "hotswap_us": 0,
                        "golden_total": repair.golden_total,
                        "golden_passed": repair.golden_passed,
                        "regression_errors": repair.regression_errors,
                        "backend_used": repair.artifact.backend_used,
                        "via_melod": active_sel.via_melod,
                        "active_provider": active_sel.active_provider,
                        "active_model": active_sel.active_model,
                        "verification": repair.artifact.verification,
                        "repaired_yaml": repair.artifact.parser_yaml,
                    })),
                ));
            }

            if !gate_ok {
                return Ok((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "parser_name": parser_name,
                        "source_type": repair.artifact.source_type,
                        "tenant_id": tenant_id,
                        "allow_global_builtin_override": allow_global_override,
                        "drift_detected": true,
                        "repair_attempted": true,
                        "promotion_allowed": false,
                        "promoted_v2": false,
                        "persisted": false,
                        "v1_kept_live": true,
                        "hotswap_us": 0,
                        "golden_total": repair.golden_total,
                        "golden_passed": repair.golden_passed,
                        "regression_errors": repair.regression_errors,
                        "backend_used": repair.artifact.backend_used,
                        "via_melod": active_sel.via_melod,
                        "active_provider": active_sel.active_provider,
                        "active_model": active_sel.active_model,
                        "verification": repair.artifact.verification,
                        "repaired_yaml": repair.artifact.parser_yaml,
                    })),
                ));
            }

            let canonical_parser_name = canonical_forged_parser_name(&parser_name)
                .unwrap_or_else(|| parser_name.clone());
            ensure_parser_name_in_scope(&canonical_parser_name, &auth.effective_viewer_scope())?;

            // B4 (PG-first invariant) & B7 (no 404 re-synthesis fallback): persist v2 in Postgres
            // BEFORE fanning out; revert PG and compensate any synced nodes if ANY node rejects
            // (422) or fails fan-out so v1 stays consistent across both PG and ingest!
            let actor = auth.user_id().to_string();
            let ir_json = extract_ir_json_from_yaml(&repair.artifact.parser_yaml);
            let samples_count = i32::try_from(drifted.len()).ok();
            // P0-09: Strip raw event previews from verification_json before persisting to PG.
            let verification_json =
                serde_json::to_value(repair.artifact.verification.sanitized_for_persistence()).ok();
            // R2 bug 1: hold the parser key across read-prior -> write -> fan-out -> compensate.
            let _forge_key_guard = lock_forge_key(&tenant_id, &canonical_parser_name).await;
            let prior_rec = if let Some(s) = store {
                s.get_parser(&tenant_id, &canonical_parser_name).await?
            } else {
                None
            };
            // P1-08: Abort stale auto-heal BEFORE upsert or fleet notification if an operator
            // disabled the parser or saved a newer revision while repair was in flight!
            if let Some(ref expected) = expected_state {
                check_expected_forge_row_state(
                    expected,
                    prior_rec.as_ref(),
                    &canonical_parser_name,
                )?;
            }
            let is_builtin_override = prior_rec.as_ref().is_some_and(|r| r.is_builtin_override)
                || (!allow_global_override
                    && (resolve_existing_parser_yaml_in_dirs(
                        &canonical_parser_name,
                        &tenant_id,
                        &[],
                        builtin_parsers_dirs,
                    )
                    .is_some()
                        || prior_rec.is_none()));
            // P1-09 Failure B: Merge prior bound fingerprints + drifted samples' fingerprints +
            // embedded golden fingerprints so fresh HPA pods recover ALL v1 + v2 shapes!
            let all_fps = collect_bounded_fingerprints(
                prior_rec.as_ref().map_or(&[], |r| r.fingerprints.as_slice()),
                &[],
                Some(&fingerprint),
                &drifted,
                Some(&repair.artifact.parser_yaml),
            );
            // P1-01: Execute exact typed empty-registry cold promotion check before PG persistence.
            run_cold_ingest_precheck(
                &repair.artifact.parser_yaml,
                &tenant_id,
                Some(&fingerprint),
                &all_fps,
                Some(&canonical_parser_name),
                is_builtin_override,
                false,
            )
            .await?;
            let persisted_rec = if let Some(s) = store {
                Some(
                    s.upsert_parser_revision(UpsertForgedParserInput {
                        tenant_id: &tenant_id,
                        name: &canonical_parser_name,
                        yaml_body: &repair.artifact.parser_yaml,
                        ir_json: ir_json.as_ref(),
                        fingerprint: Some(&fingerprint),
                        fingerprints: &all_fps,
                        source_hint: Some(&canonical_parser_name),
                        log_source_id: prior_rec.as_ref().and_then(|r| r.log_source_id),
                        samples_count,
                        verification_json: verification_json.as_ref(),
                        change_reason: "drift repair",
                        actor: Some(&actor),
                        is_builtin_override,
                        allow_raw_vrl: false,
                        expected_state: expected_state.clone(),
                    })
                    .await?,
                )
            } else {
                None
            };

            return match fanout_promote_parser_yaml_with_fingerprints(
                ingest_base_urls,
                &repair.artifact.parser_yaml,
                &tenant_id,
                Some(&fingerprint),
                &all_fps,
                Some(&canonical_parser_name),
                &drifted,
                allow_global_override,
                true,
                internal_token,
                true,
                FanoutRevision::of(persisted_rec.as_ref()),
            )
            .await?
            {
                FanoutPromoteResult::Rejected422 {
                    mut body,
                    synced_nodes,
                    failed_nodes,
                } => {
                    let to_compensate = nodes_to_compensate(&synced_nodes, &failed_nodes);
                    compensate_fanout_failure_guarded(
                        store,
                        &to_compensate,
                        &parser_name,
                        &tenant_id,
                        allow_global_override,
                        prior_rec.as_ref(),
                        internal_token,
                        persisted_rec.as_ref(),
                        Some(&actor),
                    )
                    .await;
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("promoted_v2".to_string(), json!(false));
                        obj.insert("persisted".to_string(), json!(false));
                        obj.insert("v1_kept_live".to_string(), json!(true));
                        obj.insert("sync_complete".to_string(), json!(false));
                        obj.insert("synced_nodes".to_string(), json!(synced_nodes));
                        obj.insert("failed_nodes".to_string(), json!(failed_nodes));
                        obj.insert("via_melod".to_string(), json!(active_sel.via_melod));
                        obj.insert(
                            "allow_global_builtin_override".to_string(),
                            json!(allow_global_override),
                        );
                    }
                    Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body)))
                }
                FanoutPromoteResult::Promoted(outcome) if !outcome.failed_nodes.is_empty() => {
                    let to_compensate =
                        nodes_to_compensate(&outcome.synced_nodes, &outcome.failed_nodes);
                    compensate_fanout_failure_guarded(
                        store,
                        &to_compensate,
                        &parser_name,
                        &tenant_id,
                        allow_global_override,
                        prior_rec.as_ref(),
                        internal_token,
                        persisted_rec.as_ref(),
                        Some(&actor),
                    )
                    .await;
                    let failure_status = fanout_failure_status(&outcome.failed_nodes);
                    if outcome.synced_nodes.is_empty()
                        && failure_status != StatusCode::TOO_MANY_REQUESTS
                    {
                        let details = outcome
                            .failed_nodes
                            .iter()
                            .map(|f| format!("{}: {}", f.node, f.error))
                            .collect::<Vec<_>>()
                            .join("; ");
                        return Err(ApiError::ServiceUnavailable(format!(
                            "all {} ingest node(s) failed drift-repair fan-out (Postgres revision reverted): {details}",
                            outcome.fanout_nodes,
                        )));
                    }
                    Ok((
                        failure_status,
                        Json(json!({
                            "parser_name": parser_name,
                            "source_type": repair.artifact.source_type,
                            "tenant_id": tenant_id,
                            "allow_global_builtin_override": allow_global_override,
                            "drift_detected": true,
                            "repair_attempted": true,
                            "promotion_allowed": true,
                            "promoted_v2": false,
                            "persisted": false,
                            "compensated": true,
                            "v1_kept_live": true,
                            "fanout_nodes": outcome.fanout_nodes,
                            "promoted_nodes": 0,
                            "sync_complete": false,
                            "synced_nodes": outcome.synced_nodes,
                            "failed_nodes": outcome.failed_nodes,
                            "error": "drift repair fan-out failed on one or more ingest nodes; Postgres revision reverted and synced nodes compensated",
                        })),
                    ))
                }
                FanoutPromoteResult::Promoted(outcome) => {
                    let has_superseded = !outcome.superseded_nodes.is_empty();
                    let sync_complete = outcome.failed_nodes.is_empty() && !has_superseded;
                    let revision = persisted_rec.as_ref().map(|r| r.current_revision);
                    let status_code = if has_superseded {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::OK
                    };
                    let mut body = json!({
                        "parser_name": outcome.parser_name.unwrap_or(parser_name),
                        "source_type": outcome.source_type.unwrap_or(repair.artifact.source_type),
                        "tenant_id": tenant_id,
                        "allow_global_builtin_override": allow_global_override,
                        "drift_detected": true,
                        "repair_attempted": true,
                        "promotion_allowed": true,
                        "promoted_v2": !has_superseded || outcome.promoted_nodes > 0,
                        "persisted": persisted_rec.is_some(),
                        "revision": revision,
                        "status": "active",
                        "change_reason": "drift repair",
                        "v1_kept_live": has_superseded && outcome.promoted_nodes == 0,
                        "generation": outcome.generation.unwrap_or(1),
                        "hotswap_us": outcome.hotswap_us,
                        "persisted_path": outcome.persisted_path,
                        "fanout_nodes": outcome.fanout_nodes,
                        "promoted_nodes": outcome.promoted_nodes,
                        "sync_complete": sync_complete,
                        "synced_nodes": outcome.synced_nodes,
                        "failed_nodes": outcome.failed_nodes,
                        "superseded_nodes": superseded_nodes_json(&outcome.superseded_nodes),
                        "golden_total": repair.golden_total,
                        "golden_passed": repair.golden_passed,
                        "regression_errors": repair.regression_errors,
                        "backend_used": repair.artifact.backend_used,
                        "via_melod": active_sel.via_melod,
                        "active_provider": active_sel.active_provider,
                        "active_model": active_sel.active_model,
                        "verification": repair.artifact.verification,
                        "repaired_yaml": repair.artifact.parser_yaml,
                    });
                    if has_superseded {
                        if let Some(obj) = body.as_object_mut() {
                            obj.insert(
                                "error".to_string(),
                                json!("one or more ingest nodes hold a newer revision than Postgres; convergence pending reconcile"),
                            );
                        }
                    }
                    Ok((status_code, Json(body)))
                }
            };
        }
    }

    // Live tracked parser lookup (no locally/PG resolvable `existing_yaml`).
    let Some(primary_base) = ingest_base_urls.first() else {
        return Err(ApiError::BadRequest(
            "existing_yaml and drifted_samples are required when NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL is not configured".to_string(),
        ));
    };

    let clean_drifted = if has_drifted_samples {
        sanitize_samples(effective_drifted_samples)?
    } else {
        Vec::new()
    };
    // Wave 6C (R2 B4): with Postgres available the proxied repair is Postgres-first, like the
    // in-process path: the primary node repairs WITHOUT promoting, the revision is persisted,
    // and only then is the YAML fanned out to every node (each re-verifies). Without Postgres
    // the node promotes itself as before (there is nothing to persist first).
    let pg_first = req.promote && store.is_some();
    let body = json!({
        "existing_yaml": req.existing_yaml,
        "parser_name": req.parser_name,
        "drifted_samples": clean_drifted,
        "tenant_id": body_tenant,
        "allow_global_builtin_override": allow_global_override,
        "fingerprint": req.fingerprint,
        "promote": req.promote && !pg_first,
        "provider": req.provider,
        "max_rounds": req.max_rounds,
    });
    let (status, Json(mut payload)) = proxy_post_to_ingest(
        primary_base,
        "repair",
        &body,
        proxy_tenant,
        internal_token,
        PROXY_SYNTH_TIMEOUT_SECS,
    )
    .await?;

    if pg_first {
        if let Some(s) = store {
            return promote_proxied_repair_pg_first(
                s,
                auth,
                &tenant_id,
                allow_global_override,
                req.parser_name.as_deref(),
                req.fingerprint.as_deref(),
                &clean_drifted,
                ingest_base_urls,
                internal_token,
                status,
                payload,
                expected_state.clone(),
            )
            .await;
        }
    }

    // Persist promoted v2 to Postgres (when available) & fan out to peer Multi-VM ingest nodes.
    if req.promote
        && status == StatusCode::OK
        && payload.get("promoted_v2").and_then(Value::as_bool) == Some(true)
    {
        if let Some(obj) = payload.as_object_mut() {
            obj.entry("tenant_id".to_string())
                .or_insert_with(|| json!(tenant_id));
            obj.entry("allow_global_builtin_override".to_string())
                .or_insert_with(|| json!(allow_global_override));
        }
        let repaired_yaml = payload
            .get("repaired_yaml")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let pname = payload
            .get("parser_name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or(req.parser_name.clone());

        let persisted_rec = if let (Some(s), Some(yaml), Some(name)) =
            (store, repaired_yaml.as_deref(), pname.as_deref())
        {
            let actor = auth.user_id().to_string();
            let ir_json = extract_ir_json_from_yaml(yaml);
            let samples_count = i32::try_from(clean_drifted.len()).ok();
            let verification_json = sanitize_verification_json_opt(payload.get("verification"));
            let all_fps = collect_bounded_fingerprints(
                &[],
                &[],
                req.fingerprint.as_deref(),
                &clean_drifted,
                Some(yaml),
            );
            Some(
                s.upsert_parser_revision(UpsertForgedParserInput {
                    tenant_id: &tenant_id,
                    name,
                    yaml_body: yaml,
                    ir_json: ir_json.as_ref(),
                    fingerprint: req.fingerprint.as_deref(),
                    fingerprints: &all_fps,
                    source_hint: Some(name),
                    log_source_id: None,
                    samples_count,
                    verification_json: verification_json.as_ref(),
                    change_reason: "drift repair",
                    actor: Some(&actor),
                    is_builtin_override: !allow_global_override,
                    allow_raw_vrl: false,
                    expected_state: expected_state.clone(),
                })
                .await?,
            )
        } else {
            None
        };

        let mut synced_nodes = vec![primary_base.clone()];
        let mut failed_nodes: Vec<NodeSyncFailure> = Vec::new();
        if ingest_base_urls.len() > 1 {
            if let Some(ref repaired_yaml) = repaired_yaml {
                match fanout_promote_parser_yaml(
                    &ingest_base_urls[1..],
                    repaired_yaml,
                    &tenant_id,
                    req.fingerprint.as_deref(),
                    pname.as_deref(),
                    &clean_drifted,
                    allow_global_override,
                    true,
                    internal_token,
                    persisted_rec.is_some(),
                    FanoutRevision::of(persisted_rec.as_ref()),
                )
                .await?
                {
                    FanoutPromoteResult::Promoted(peer_out) => {
                        synced_nodes.extend(peer_out.synced_nodes);
                        failed_nodes.extend(peer_out.failed_nodes);
                    }
                    FanoutPromoteResult::Rejected422 {
                        synced_nodes: peer_synced,
                        failed_nodes: peer_failed,
                        ..
                    } => {
                        synced_nodes.extend(peer_synced);
                        failed_nodes.extend(peer_failed);
                    }
                }
            }
        }
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("persisted".to_string(), json!(persisted_rec.is_some()));
            if let Some(rec) = persisted_rec {
                obj.insert("revision".to_string(), json!(rec.current_revision));
                obj.insert("status".to_string(), json!(rec.status));
            }
            obj.insert("fanout_nodes".to_string(), json!(ingest_base_urls.len()));
            obj.insert("promoted_nodes".to_string(), json!(synced_nodes.len()));
            obj.insert("sync_complete".to_string(), json!(failed_nodes.is_empty()));
            obj.insert("synced_nodes".to_string(), json!(synced_nodes));
            obj.insert("failed_nodes".to_string(), json!(failed_nodes));
        }
    }

    Ok((status, Json(payload)))
}

/// Wave 6C (R2 B4): Postgres-first promotion of a repair the primary node computed without
/// promoting. Persist the revision, fan the YAML out to every node, and on a rejection or a
/// failed node revert Postgres and roll synced nodes back to the prior Postgres revision. With
/// no prior revision in Postgres the synced nodes cannot be rolled back from here (the v1 YAML
/// lives only on the nodes); they are listed in `nodes_left_on_v2` and `compensated` is false.
#[allow(clippy::too_many_arguments)]
async fn promote_proxied_repair_pg_first(
    store: &dyn ForgeRegistryStore,
    auth: &AuthContext,
    tenant_id: &str,
    allow_global_override: bool,
    req_parser_name: Option<&str>,
    fingerprint: Option<&str>,
    samples: &[String],
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    status: StatusCode,
    mut payload: Value,
    expected_state: Option<ExpectedForgeRowState>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let set = |payload: &mut Value, k: &str, v: Value| {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(k.to_string(), v);
        }
    };
    let repaired_yaml = payload.get("repaired_yaml").and_then(Value::as_str).map(str::to_owned);
    let allowed = payload.get("promotion_allowed").and_then(Value::as_bool) == Some(true);
    let parser_name = payload
        .get("parser_name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| req_parser_name.map(str::to_owned));
    set(&mut payload, "tenant_id", json!(tenant_id));
    set(&mut payload, "allow_global_builtin_override", json!(allow_global_override));
    let (Some(raw_yaml), Some(raw_parser_name), true, true) =
        (repaired_yaml, parser_name, allowed, status == StatusCode::OK)
    else {
        // Nothing to promote (gates refused, repair failed, or no YAML): nothing persisted.
        set(&mut payload, "promoted_v2", json!(false));
        set(&mut payload, "persisted", json!(false));
        let code = if status == StatusCode::OK { StatusCode::UNPROCESSABLE_ENTITY } else { status };
        return Ok((code, Json(payload)));
    };
    let parser_name = canonical_forged_parser_name(&raw_parser_name)
        .unwrap_or_else(|| raw_parser_name.trim().to_ascii_lowercase());
    let yaml = ocsf_forge::vrl_compiler::sanitize_parser_yaml_goldens(&raw_yaml, None)
        .map(|(sanitized, _)| sanitized)
        .unwrap_or(raw_yaml);
    ensure_parser_name_in_scope(&parser_name, &auth.effective_viewer_scope())?;

    let actor = auth.user_id().to_string();
    // R2 bug 1: hold the parser key across read-prior -> write -> fan-out -> compensate.
    let _forge_key_guard = lock_forge_key(tenant_id, &parser_name).await;
    let prior_rec = store.get_parser(tenant_id, &parser_name).await?;
    if let Some(exp) = expected_state.as_ref() {
        check_expected_forge_row_state(exp, prior_rec.as_ref(), &parser_name)?;
    }
    let is_builtin_override = prior_rec.as_ref().is_some_and(|r| r.is_builtin_override)
        || (!allow_global_override
            && (prior_rec.is_none()
                || payload
                    .get("is_builtin_override")
                    .and_then(Value::as_bool)
                    == Some(true)));
    let ir_json = extract_ir_json_from_yaml(&yaml);
    let samples_count = i32::try_from(samples.len()).ok();
    let verification_json = sanitize_verification_json_opt(payload.get("verification"));
    let all_fps = collect_bounded_fingerprints(
        prior_rec.as_ref().map_or(&[], |r| r.fingerprints.as_slice()),
        &[],
        fingerprint,
        samples,
        Some(&yaml),
    );
    // P1-01: Validate strict typed cold schema before persisting proxied repair.
    nano_spool::ingest::forge_bridge::validate_cold_parser_yaml_schema(&yaml).map_err(|e| {
        ApiError::BadRequest(format!(
            "Promotion refused: repaired parser.yaml failed typed cold schema validation: {e}"
        ))
    })?;
    let rec = store
        .upsert_parser_revision(UpsertForgedParserInput {
            tenant_id,
            name: &parser_name,
            yaml_body: &yaml,
            ir_json: ir_json.as_ref(),
            fingerprint,
            fingerprints: &all_fps,
            source_hint: Some(&parser_name),
            log_source_id: prior_rec.as_ref().and_then(|r| r.log_source_id),
            samples_count,
            verification_json: verification_json.as_ref(),
            change_reason: "drift repair",
            actor: Some(&actor),
            is_builtin_override,
            allow_raw_vrl: false,
            expected_state,
        })
        .await?;

    let fanout = fanout_promote_parser_yaml_with_fingerprints(
        ingest_base_urls,
        &yaml,
        tenant_id,
        fingerprint,
        &all_fps,
        Some(&parser_name),
        samples,
        allow_global_override,
        true,
        internal_token,
        true,
        FanoutRevision::at(rec.current_revision),
    )
    .await;
    let (synced, failed, rejected_body, outcome) = match fanout {
        Ok(FanoutPromoteResult::Promoted(o))
            if o.failed_nodes.is_empty() && o.superseded_nodes.is_empty() =>
        {
            (o.synced_nodes.clone(), Vec::new(), None, Some(o))
        }
        Ok(FanoutPromoteResult::Promoted(o)) if o.failed_nodes.is_empty() => {
            set(&mut payload, "promoted_v2", json!(o.promoted_nodes > 0));
            set(&mut payload, "persisted", json!(true));
            set(&mut payload, "revision", json!(rec.current_revision));
            set(&mut payload, "status", json!(rec.status));
            set(&mut payload, "v1_kept_live", json!(o.promoted_nodes == 0));
            set(&mut payload, "generation", json!(o.generation.unwrap_or(1)));
            set(&mut payload, "hotswap_us", json!(o.hotswap_us));
            set(&mut payload, "fanout_nodes", json!(o.fanout_nodes));
            set(&mut payload, "promoted_nodes", json!(o.promoted_nodes));
            set(&mut payload, "sync_complete", json!(false));
            set(&mut payload, "synced_nodes", json!(o.synced_nodes));
            set(&mut payload, "failed_nodes", json!(Vec::<NodeSyncFailure>::new()));
            set(
                &mut payload,
                "superseded_nodes",
                Value::Array(superseded_nodes_json(&o.superseded_nodes)),
            );
            set(
                &mut payload,
                "error",
                json!("one or more ingest nodes hold a newer revision than Postgres; convergence pending reconcile"),
            );
            return Ok((StatusCode::CONFLICT, Json(payload)));
        }
        Ok(FanoutPromoteResult::Promoted(o)) => (o.synced_nodes, o.failed_nodes, None, None),
        Ok(FanoutPromoteResult::Rejected422 { body, synced_nodes, failed_nodes }) => {
            (synced_nodes, failed_nodes, Some(body), None)
        }
        Err(err) => {
            compensate_pg_after_fanout_failure(store, tenant_id, &parser_name, rec.current_revision, &rec.yaml_body, prior_rec.as_ref(), Some(&actor)).await;
            return Err(err);
        }
    };

    if let Some(o) = outcome {
        set(&mut payload, "promoted_v2", json!(true));
        set(&mut payload, "persisted", json!(true));
        set(&mut payload, "revision", json!(rec.current_revision));
        set(&mut payload, "status", json!(rec.status));
        set(&mut payload, "v1_kept_live", json!(false));
        set(&mut payload, "generation", json!(o.generation.unwrap_or(1)));
        set(&mut payload, "hotswap_us", json!(o.hotswap_us));
        set(&mut payload, "fanout_nodes", json!(o.fanout_nodes));
        set(&mut payload, "promoted_nodes", json!(o.promoted_nodes));
        set(&mut payload, "sync_complete", json!(true));
        set(&mut payload, "synced_nodes", json!(o.synced_nodes));
        set(&mut payload, "failed_nodes", json!(Vec::<NodeSyncFailure>::new()));
        return Ok((StatusCode::OK, Json(payload)));
    }

    // A node refused or failed: the synced nodes (plus any uncertain-timeout nodes whose
    // commit outcome is unknown) go back to v1 when we can, then Postgres does.
    // FABLE wave 3: nodes first, while Postgres still holds the aborted revision, so a delete
    // racing in from another API replica archives ABOVE it and its tombstone outranks this
    // compensation (see [`compensate_synced_nodes_after_fanout_failure`]).
    let to_compensate = nodes_to_compensate(&synced, &failed);
    let (compensated, left_on_v2) = if to_compensate.is_empty() {
        (true, Vec::new())
    } else if let Some(prev) = prior_rec.as_ref() {
        match fanout_promote_parser_yaml(
            &to_compensate,
            &prev.yaml_body,
            tenant_id,
            prev.fingerprint.as_deref(),
            prev.source_hint.as_deref(),
            &[],
            allow_global_override,
            prev.is_builtin_override,
            internal_token,
            true,
            FanoutRevision::cas(prev.current_revision, Some(rec.current_revision))
                .with_allow_raw_vrl(prev.allow_raw_vrl),
        )
        .await
        {
            Ok(FanoutPromoteResult::Promoted(o)) if o.failed_nodes.is_empty() => (true, Vec::new()),
            Ok(FanoutPromoteResult::Promoted(o)) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = rec.current_revision,
                    prior_revision = prev.current_revision,
                    failed_nodes = ?o.failed_nodes,
                    "CAS compensation failed on one or more nodes after proxied repair failure"
                );
                (false, o.failed_nodes.into_iter().map(|f| f.node).collect())
            }
            Ok(FanoutPromoteResult::Rejected422 { failed_nodes, .. }) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = rec.current_revision,
                    prior_revision = prev.current_revision,
                    failed_nodes = ?failed_nodes,
                    "CAS compensation rejected with 422 after proxied repair failure"
                );
                (false, failed_nodes.into_iter().map(|f| f.node).collect())
            }
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    parser_name = %parser_name,
                    aborted_revision = rec.current_revision,
                    prior_revision = prev.current_revision,
                    error = %err,
                    "CAS compensation errored after proxied repair failure"
                );
                (false, to_compensate.clone())
            }
        }
    } else {
        (false, to_compensate)
    };
    compensate_pg_after_fanout_failure(store, tenant_id, &parser_name, rec.current_revision, &rec.yaml_body, prior_rec.as_ref(), Some(&actor)).await;
    if !compensated {
        tracing::error!(
            tenant_id = %tenant_id,
            parser_name = %parser_name,
            nodes = ?left_on_v2,
            "drift repair fan-out failed and these nodes could not be rolled back to v1; Postgres was reverted, so the 300 s reconcile or a manual rollback must restore them"
        );
    }
    let mut body = rejected_body.unwrap_or_else(|| payload.clone());
    set(&mut body, "promoted_v2", json!(false));
    set(&mut body, "persisted", json!(false));
    set(&mut body, "compensated", json!(compensated));
    set(&mut body, "nodes_left_on_v2", json!(left_on_v2));
    set(&mut body, "v1_kept_live", json!(compensated));
    set(&mut body, "sync_complete", json!(false));
    set(&mut body, "synced_nodes", json!(synced));
    set(&mut body, "failed_nodes", json!(failed));
    set(&mut body, "tenant_id", json!(tenant_id));
    set(&mut body, "allow_global_builtin_override", json!(allow_global_override));
    let code = if body.get("error").is_some() && failed.iter().all(|f| f.status == Some(422)) {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        fanout_failure_status(&failed)
    };
    if body.get("error").is_none() {
        set(&mut body, "error", json!("drift repair fan-out failed on one or more ingest nodes; Postgres revision reverted"));
    }
    Ok((code, Json(body)))
}

fn entry_tenant_id(entry: &Value) -> Option<&str> {
    entry
        .get("tenant_id")
        .or_else(|| entry.get("tenant_scope"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn forge_entry_matches_tenant(entry: &Value, caller_tenant: &str) -> bool {
    match entry_tenant_id(entry) {
        Some(t) => t == caller_tenant,
        None => caller_tenant == "default",
    }
}

fn forge_source_allowed_for_scope(
    entry: &Value,
    scope: &ScopeSet,
    denied_names: &BTreeSet<String>,
    denied_bases: &BTreeSet<&str>,
) -> bool {
    let candidate = entry
        .get("source_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            entry
                .get("source_hint")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            entry
                .get("parser_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            entry
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let Some(raw) = candidate else {
        return !scope.is_restricted();
    };
    let lc = raw.to_ascii_lowercase();
    let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
    if denied_names.contains(&lc) || denied_bases.contains(base) {
        return false;
    }
    if scope.is_restricted() && (lc == "unknown" || lc.starts_with("source_type_")) {
        return false;
    }
    true
}

/// P0-08: Strict allowlist of numeric/boolean/metadata fields permitted on shared global built-in
/// drift entries (`tenant_scope == None` / absent `tenant_id`). Any tenant-derived string arrays
/// (`baseline_unmapped_keys`, `novel_unmapped_keys`, `unmapped_key_spike_samples`, `fallback_samples`)
/// are ALWAYS forced empty and any non-allowlisted fields are dropped so neither legacy N-1 ingest
/// pods nor authorized default-tenant callers can ever receive another tenant's payload keys or lines.
const GLOBAL_DRIFT_ALLOWED_FIELDS: &[&str] = &[
    "parser_name",
    "tenant_scope",
    "tenant_id",
    "auto_forged",
    "total_events",
    "base_event_fallbacks",
    "unmapped_key_spike_events",
    "fallback_ratio",
    "unmapped_spike_ratio",
    "drift_ratio",
    "is_drifted",
    "baseline_initialized",
    "last_observed_ms",
    "last_seen_ms",
    "window_1h_events",
    "window_1h_fallbacks",
    "window_1h_spikes",
    "window_24h_events",
    "window_24h_fallbacks",
    "window_24h_spikes",
    "warmup_target",
    "warmup_events_seen",
];

fn scrub_global_drift_entry(entry: &mut Value) {
    if entry_tenant_id(entry).is_none() {
        if let Some(obj) = entry.as_object_mut() {
            obj.retain(|k, _| GLOBAL_DRIFT_ALLOWED_FIELDS.contains(&k.as_str()));
            obj.insert("baseline_unmapped_keys".to_string(), json!([]));
            obj.insert("novel_unmapped_keys".to_string(), json!([]));
            obj.insert("unmapped_key_spike_samples".to_string(), json!([]));
            obj.insert("fallback_samples".to_string(), json!([]));
        }
    }
}

/// Filter `auto_forged_parsers`, `drift_telemetry`, `quarantined_entries`, and `persisted_parsers`
/// strictly by caller `tenant_id` and [`ScopeSet`] (`P2-2` / `NAN-6098`) so restricted callers
/// never observe cross-tenant or denied-source parser records or raw sample lines.
pub(crate) fn filter_forge_status_for_caller(
    payload: &mut Value,
    caller_tenant: &str,
    scope: &ScopeSet,
) {
    let denied_names: BTreeSet<String> = scope
        .deny_set()
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let denied_bases: BTreeSet<&str> = denied_names
        .iter()
        .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
        .collect();

    if let Some(obj) = payload.as_object_mut() {
        for field in [
            "auto_forged_parsers",
            "drift_telemetry",
            "quarantined_entries",
            "persisted_parsers",
        ] {
            if let Some(arr) = obj.get_mut(field).and_then(Value::as_array_mut) {
                arr.retain(|entry| {
                    forge_entry_matches_tenant(entry, caller_tenant)
                        && forge_source_allowed_for_scope(entry, scope, &denied_names, &denied_bases)
                });
                if field == "drift_telemetry" {
                    for entry in arr.iter_mut() {
                        scrub_global_drift_entry(entry);
                    }
                }
            }
        }
    }
}

fn sum_u64_field(acc: &mut serde_json::Map<String, Value>, inc: &serde_json::Map<String, Value>, field: &str) {
    let a = acc.get(field).and_then(Value::as_u64).unwrap_or(0);
    let b = inc.get(field).and_then(Value::as_u64).unwrap_or(0);
    if acc.contains_key(field) || inc.contains_key(field) {
        acc.insert(field.to_string(), json!(a.saturating_add(b)));
    }
}

fn max_u64_field(acc: &mut serde_json::Map<String, Value>, inc: &serde_json::Map<String, Value>, field: &str) {
    let a = acc.get(field).and_then(Value::as_u64);
    let b = inc.get(field).and_then(Value::as_u64);
    match (a, b) {
        (Some(x), Some(y)) => {
            acc.insert(field.to_string(), json!(x.max(y)));
        }
        (None, Some(y)) => {
            acc.insert(field.to_string(), json!(y));
        }
        _ => {}
    }
}

fn min_nonzero_u64_field(
    acc: &mut serde_json::Map<String, Value>,
    inc: &serde_json::Map<String, Value>,
    field: &str,
) {
    let a = acc.get(field).and_then(Value::as_u64).filter(|&v| v > 0);
    let b = inc.get(field).and_then(Value::as_u64).filter(|&v| v > 0);
    match (a, b) {
        (Some(x), Some(y)) => {
            acc.insert(field.to_string(), json!(x.min(y)));
        }
        (None, Some(y)) => {
            acc.insert(field.to_string(), json!(y));
        }
        _ => {}
    }
}

fn max_f64_field(acc: &mut serde_json::Map<String, Value>, inc: &serde_json::Map<String, Value>, field: &str) {
    let a = acc
        .get(field)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let b = inc
        .get(field)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    match (a, b) {
        (Some(x), Some(y)) => {
            acc.insert(field.to_string(), json!(x.max(y)));
        }
        (None, Some(y)) => {
            acc.insert(field.to_string(), json!(y));
        }
        _ => {}
    }
}

fn union_sorted_string_array(
    acc: &mut serde_json::Map<String, Value>,
    inc: &serde_json::Map<String, Value>,
    field: &str,
) {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for src in [acc.get(field), inc.get(field)] {
        if let Some(arr) = src.and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if !item.is_empty() {
                    set.insert(item.to_string());
                }
            }
        }
    }
    if acc.contains_key(field) || inc.contains_key(field) {
        acc.insert(field.to_string(), json!(set.into_iter().collect::<Vec<_>>()));
    }
}

fn union_bounded_unique_strings(
    acc: &mut serde_json::Map<String, Value>,
    inc: &serde_json::Map<String, Value>,
    field: &str,
    cap: usize,
) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for src in [acc.get(field), inc.get(field)] {
        if let Some(arr) = src.and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if !item.is_empty() && seen.insert(item.to_string()) {
                    out.push(item.to_string());
                    if out.len() >= cap {
                        break;
                    }
                }
            }
        }
        if out.len() >= cap {
            break;
        }
    }
    if acc.contains_key(field) || inc.contains_key(field) {
        acc.insert(field.to_string(), json!(out));
    }
}

fn merge_auto_forged_parser_values(acc: &mut Value, inc: &Value) {
    let (Some(a), Some(b)) = (acc.as_object_mut(), inc.as_object()) else {
        return;
    };
    let a_rev = a.get("revision").and_then(Value::as_u64).unwrap_or(0);
    let b_rev = b.get("revision").and_then(Value::as_u64).unwrap_or(0);
    let a_ts = a.get("updated_at_ms").and_then(Value::as_u64).unwrap_or(0);
    let b_ts = b.get("updated_at_ms").and_then(Value::as_u64).unwrap_or(0);

    let mut fps: BTreeSet<String> = BTreeSet::new();
    for src in [a.get("fingerprints"), b.get("fingerprints")] {
        if let Some(arr) = src.and_then(Value::as_array) {
            for s in arr.iter().filter_map(Value::as_str) {
                if !s.is_empty() {
                    fps.insert(s.to_string());
                }
            }
        }
    }

    if b_rev > a_rev || (b_rev == a_rev && b_ts > a_ts) {
        *a = b.clone();
    }
    a.insert(
        "fingerprints".to_string(),
        json!(fps.into_iter().collect::<Vec<_>>()),
    );
}

/// Merge two per-node `drift_telemetry` snapshots for the same `(tenant, parser_name)`:
/// sums event counts, unions novel/baseline keys & unique samples, and takes max drift ratios
/// and `last_seen_ms` so drift on any single replica is never diluted away.
fn merge_drift_snapshot_values(acc: &mut Value, inc: &Value) {
    let (Some(a), Some(b)) = (acc.as_object_mut(), inc.as_object()) else {
        return;
    };
    for field in [
        "total_events",
        "base_event_fallbacks",
        "unmapped_key_spike_events",
        "window_1h_events",
        "window_1h_fallbacks",
        "window_1h_spikes",
        "window_24h_events",
        "window_24h_fallbacks",
        "window_24h_spikes",
        "warmup_events_seen",
    ] {
        sum_u64_field(a, b, field);
    }
    max_u64_field(a, b, "warmup_target");
    max_u64_field(a, b, "last_seen_ms");
    max_f64_field(a, b, "fallback_ratio");
    max_f64_field(a, b, "unmapped_spike_ratio");
    max_f64_field(a, b, "drift_ratio");

    for flag in ["auto_forged", "baseline_initialized"] {
        let av = a.get(flag).and_then(Value::as_bool).unwrap_or(false);
        let bv = b.get(flag).and_then(Value::as_bool).unwrap_or(false);
        a.insert(flag.to_string(), json!(av || bv));
    }
    if a.contains_key("is_drifted") || b.contains_key("is_drifted") {
        let av = a.get("is_drifted").and_then(Value::as_bool).unwrap_or(false);
        let bv = b.get("is_drifted").and_then(Value::as_bool).unwrap_or(false);
        a.insert("is_drifted".to_string(), json!(av || bv));
    }

    // P0-08: Never merge payload-derived string arrays into shared global built-in entries.
    let is_global = a
        .get("tenant_id")
        .or_else(|| a.get("tenant_scope"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none();
    if is_global {
        a.insert("baseline_unmapped_keys".to_string(), json!([]));
        a.insert("novel_unmapped_keys".to_string(), json!([]));
        a.insert("unmapped_key_spike_samples".to_string(), json!([]));
        a.insert("fallback_samples".to_string(), json!([]));
    } else {
        union_sorted_string_array(a, b, "novel_unmapped_keys");
        union_sorted_string_array(a, b, "baseline_unmapped_keys");
        union_bounded_unique_strings(a, b, "unmapped_key_spike_samples", MAX_MERGED_DRIFT_SAMPLES);
        union_bounded_unique_strings(a, b, "fallback_samples", MAX_MERGED_DRIFT_SAMPLES);
    }
}

/// Annotate a merged `drift_telemetry` snapshot with `drift_ratio` and `DriftPolicy`-aware
/// `is_drifted` so UI badges never trigger falsely on a single stray novel key.
fn finalize_drift_snapshot(entry: &mut Value, policy: &DriftPolicy) {
    let Some(obj) = entry.as_object_mut() else {
        return;
    };
    let fallback_ratio = obj
        .get("fallback_ratio")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let unmapped_spike_ratio = obj
        .get("unmapped_spike_ratio")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let existing_drift_ratio = obj
        .get("drift_ratio")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let drift_ratio = fallback_ratio
        .max(unmapped_spike_ratio)
        .max(existing_drift_ratio);
    obj.insert("drift_ratio".to_string(), json!(drift_ratio));

    let win_1h = obj.get("window_1h_events").and_then(Value::as_u64).unwrap_or(0);
    let win_24h = obj
        .get("window_24h_events")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_events = obj.get("total_events").and_then(Value::as_u64).unwrap_or(0);
    let active_events = if win_1h >= policy.min_events {
        win_1h
    } else if win_24h > 0 {
        win_24h
    } else {
        total_events
    };
    let novel_count = obj
        .get("novel_unmapped_keys")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let policy_drifted = active_events >= policy.min_events
        && (fallback_ratio > policy.max_fallback_ratio
            || (unmapped_spike_ratio > policy.max_unmapped_spike_ratio
                && novel_count >= policy.min_novel_unmapped_keys));
    let existing_flag = obj.get("is_drifted").and_then(Value::as_bool);
    obj.insert(
        "is_drifted".to_string(),
        json!(existing_flag.unwrap_or(false) || policy_drifted),
    );
}

/// Merge two per-node `quarantined_entries` records for the same `(tenant_id, fingerprint)`:
/// sums `event_count`/`sample_count`, combines unique `sample_lines`, mins `first_seen_ms`,
/// and maxes `last_seen_ms`.
fn merge_quarantined_entry_values(acc: &mut Value, inc: &Value) {
    let (Some(a), Some(b)) = (acc.as_object_mut(), inc.as_object()) else {
        return;
    };
    let a_cnt = a
        .get("event_count")
        .or_else(|| a.get("sample_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let b_cnt = b
        .get("event_count")
        .or_else(|| b.get("sample_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    a.insert("event_count".to_string(), json!(a_cnt.saturating_add(b_cnt)));
    if a.contains_key("sample_count") || b.contains_key("sample_count") {
        a.insert(
            "sample_count".to_string(),
            json!(a_cnt.saturating_add(b_cnt)),
        );
    }

    union_bounded_unique_strings(a, b, "sample_lines", MAX_MERGED_QUARANTINE_SAMPLES);
    min_nonzero_u64_field(a, b, "first_seen_ms");
    max_u64_field(a, b, "last_seen_ms");

    let has_hint = a
        .get("source_hint")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !has_hint {
        if let Some(hint) = b
            .get("source_hint")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            a.insert("source_hint".to_string(), json!(hint));
        }
    }
}

pub(crate) async fn forge_status_inner(
    auth: &AuthContext,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_status_inner_with_store(auth, ingest_base_urls, melod_selection, internal_token, None)
        .await
}

pub(crate) async fn forge_status_inner_with_store(
    auth: &AuthContext,
    ingest_base_urls: &[String],
    melod_selection: Option<ForgeBackendSelection>,
    internal_token: Option<&str>,
    store: Option<&dyn ForgeRegistryStore>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    let selection = melod_selection.unwrap_or_else(ForgeBackendSelection::from_env_or_offline);
    let caller_tenant = try_derive_tenant_id(auth)?;
    let scope = auth.effective_viewer_scope();

    let (persisted_parsers, pg_registry_error): (Vec<PersistedForgedParserSummary>, Option<String>) =
        if let Some(s) = store {
            match s.list_parsers(&caller_tenant).await {
                Ok(list) => (list, None),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to load persisted forged_parsers from Postgres during forge status");
                    (Vec::new(), Some(err.to_string()))
                }
            }
        } else {
            (Vec::new(), None)
        };

    let persisted_by_name: BTreeMap<String, &PersistedForgedParserSummary> = persisted_parsers
        .iter()
        .map(|p| {
            (
                canonical_forged_parser_name(&p.name)
                    .unwrap_or_else(|| p.name.trim().to_ascii_lowercase()),
                p,
            )
        })
        .collect();

    if !ingest_base_urls.is_empty() {
        let futs = ingest_base_urls.iter().map(|base| {
            let base = base.clone();
            let tid = caller_tenant.clone();
            let tok = internal_token.map(str::to_owned);
            async move {
                (
                    base.clone(),
                    proxy_get_to_ingest(
                        &base,
                        "status",
                        Some(&tid),
                        tok.as_deref(),
                        PROXY_FAST_TIMEOUT_SECS,
                    )
                    .await,
                )
            }
        });
        let responses = futures::future::join_all(futs).await;

        let mut merged_payload: Option<Value> = None;
        let mut first_non_ok: Option<(StatusCode, Json<Value>)> = None;
        let mut last_err: Option<ApiError> = None;
        let mut parsers_by_key: BTreeMap<(String, String), Value> = BTreeMap::new();
        let mut drift_by_key: BTreeMap<(Option<String>, String), Value> = BTreeMap::new();
        let mut quarantine_by_key: BTreeMap<(String, u16, String, String), Value> = BTreeMap::new();
        let mut saw_quarantined_entries = false;
        let mut total_quarantined_events = 0u64;
        let mut total_quarantined_fps = 0u64;
        let mut max_registry_gen = 0u64;
        let mut max_parsers_loaded = 0u64;
        let mut resolved_policy: Option<DriftPolicy> = None;
        let mut healthy_nodes = 0usize;

        for (_base, res) in responses {
            match res {
                Ok((StatusCode::OK, Json(payload))) => {
                    healthy_nodes += 1;
                    if resolved_policy.is_none() {
                        if let Some(pol_val) = payload.get("drift_policy") {
                            if let Ok(pol) = serde_json::from_value::<DriftPolicy>(pol_val.clone())
                            {
                                resolved_policy = Some(pol);
                            }
                        }
                    }
                    if let Some(g) = payload.get("registry_generation").and_then(Value::as_u64) {
                        max_registry_gen = max_registry_gen.max(g);
                    }
                    if let Some(p) = payload.get("total_parsers_loaded").and_then(Value::as_u64) {
                        max_parsers_loaded = max_parsers_loaded.max(p);
                    }
                    total_quarantined_events = total_quarantined_events.saturating_add(
                        payload
                            .get("quarantined_events")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    );
                    total_quarantined_fps = total_quarantined_fps.saturating_add(
                        payload
                            .get("quarantined_fingerprints")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    );

                    if let Some(arr) = payload.get("auto_forged_parsers").and_then(Value::as_array)
                    {
                        for item in arr {
                            let key = (
                                entry_tenant_id(item).unwrap_or("default").to_string(),
                                item.get("parser_name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                            );
                            parsers_by_key
                                .entry(key)
                                .and_modify(|existing| merge_auto_forged_parser_values(existing, item))
                                .or_insert_with(|| item.clone());
                        }
                    }
                    if let Some(arr) = payload.get("drift_telemetry").and_then(Value::as_array) {
                        for item in arr {
                            let mut clean_item = item.clone();
                            scrub_global_drift_entry(&mut clean_item);
                            let key = (
                                entry_tenant_id(&clean_item).map(str::to_owned),
                                clean_item
                                    .get("parser_name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                            );
                            drift_by_key
                                .entry(key)
                                .and_modify(|existing| {
                                    merge_drift_snapshot_values(existing, &clean_item);
                                    scrub_global_drift_entry(existing);
                                })
                                .or_insert(clean_item);
                        }
                    }
                    if let Some(arr) = payload.get("quarantined_entries").and_then(Value::as_array)
                    {
                        saw_quarantined_entries = true;
                        for item in arr {
                            let tid = entry_tenant_id(item).unwrap_or("default").to_string();
                            let fp = item
                                .get("fingerprint")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if fp.is_empty() {
                                continue;
                            }
                            let source_type_id = item
                                .get("source_type_id")
                                .and_then(Value::as_u64)
                                .and_then(|v| u16::try_from(v).ok())
                                .unwrap_or(0);
                            let norm_hint = nano_spool::ingest::fingerprint::normalize_quarantine_source_hint(
                                item.get("source_hint").and_then(Value::as_str),
                            )
                            .unwrap_or_default();
                            let mut normalized = item.clone();
                            if let Some(obj) = normalized.as_object_mut() {
                                obj.insert("tenant_id".to_string(), json!(tid));
                            }
                            quarantine_by_key
                                .entry((tid, source_type_id, norm_hint, fp))
                                .and_modify(|existing| {
                                    merge_quarantined_entry_values(existing, &normalized)
                                })
                                .or_insert(normalized);
                        }
                    }
                    if merged_payload.is_none() {
                        merged_payload = Some(payload);
                    }
                }
                Ok((status, Json(payload))) => {
                    // Carbon-11 P1-8: do NOT abort cluster status merge on a single node's non-200
                    // response; remember the first non-OK fallback only if zero healthy nodes answer.
                    if first_non_ok.is_none() {
                        first_non_ok = Some((status, Json(payload)));
                    }
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        let Some(mut payload) = merged_payload else {
            if let Some(non_ok) = first_non_ok {
                return Ok(non_ok);
            }
            return Err(last_err.unwrap_or_else(|| {
                ApiError::ServiceUnavailable(
                    "all nano-ocsf ingest forge status endpoints unreachable".to_string(),
                )
            }));
        };

        let policy = resolved_policy.unwrap_or_default();

        // Annotate auto_forged_parsers with Postgres status/revision when present.
        let mut merged_parsers: Vec<Value> = parsers_by_key.into_values().collect();
        for item in &mut merged_parsers {
            if let Some(obj) = item.as_object_mut() {
                if let Some(pname) = obj.get("parser_name").and_then(Value::as_str) {
                    let cname = canonical_forged_parser_name(pname)
                        .unwrap_or_else(|| pname.trim().to_ascii_lowercase());
                    if let Some(pg) = persisted_by_name.get(&cname) {
                        obj.insert("status".to_string(), json!(pg.status));
                        obj.insert("revision".to_string(), json!(pg.current_revision));
                    }
                }
            }
        }

        let mut merged_drift: Vec<Value> = drift_by_key.into_values().collect();
        for snap in &mut merged_drift {
            finalize_drift_snapshot(snap, &policy);
        }

        let merged_quarantine: Vec<Value> = quarantine_by_key.into_values().collect();

        let fp_reg = ocsf_forge::profiles::global_profile_registry();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("registry_generation".to_string(), json!(max_registry_gen));
            obj.insert("total_parsers_loaded".to_string(), json!(max_parsers_loaded));
            obj.insert("forge_profiles_loaded".to_string(), json!(fp_reg.total()));
            obj.insert(
                "forge_profiles_revision".to_string(),
                json!(fp_reg.revision()),
            );
            obj.insert("auto_forged_parsers".to_string(), Value::Array(merged_parsers));
            obj.insert("drift_telemetry".to_string(), Value::Array(merged_drift));
            obj.insert("quarantined_entries".to_string(), Value::Array(merged_quarantine));
            obj.insert("persisted_parsers".to_string(), json!(persisted_parsers));
            obj.insert("drift_policy".to_string(), json!(policy));
            if let Some(ref pg_err) = pg_registry_error {
                obj.insert("pg_registry_error".to_string(), json!(pg_err));
            }
            obj.insert(
                "ingest_nodes_configured".to_string(),
                json!(ingest_base_urls.len()),
            );
            obj.insert("ingest_nodes_healthy".to_string(), json!(healthy_nodes));
            obj.insert("via_melod".to_string(), json!(selection.via_melod));
            obj.insert(
                "active_provider".to_string(),
                json!(selection.active_provider),
            );
            obj.insert("active_model".to_string(), json!(selection.active_model));
            if let Some(ref fb_prov) = selection.fallback_provider {
                obj.insert("fallback_provider".to_string(), json!(fb_prov));
            }
            if let Some(ref fb_model) = selection.fallback_model {
                obj.insert("fallback_model".to_string(), json!(fb_model));
            }
            if selection.via_melod {
                if let Some(ingest_backend) = obj.get("active_backend").cloned() {
                    obj.insert("ingest_backend".to_string(), ingest_backend);
                }
                obj.insert(
                    "active_backend".to_string(),
                    json!(selection.backend.name()),
                );
            }
        }

        filter_forge_status_for_caller(&mut payload, &caller_tenant, &scope);

        // Recompute tenant-scoped quarantine counters from filtered merged entries when exposed.
        if let Some(obj) = payload.as_object_mut() {
            if saw_quarantined_entries {
                let (fp_count, ev_sum) = obj
                    .get("quarantined_entries")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        let sum: u64 = arr
                            .iter()
                            .map(|e| {
                                e.get("event_count")
                                    .or_else(|| e.get("sample_count"))
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0)
                            })
                            .sum();
                        (arr.len() as u64, sum)
                    })
                    .unwrap_or((0, 0));
                obj.insert("quarantined_fingerprints".to_string(), json!(fp_count));
                obj.insert("quarantined_events".to_string(), json!(ev_sum));
            } else {
                obj.insert(
                    "quarantined_fingerprints".to_string(),
                    json!(total_quarantined_fps),
                );
                obj.insert(
                    "quarantined_events".to_string(),
                    json!(total_quarantined_events),
                );
            }
        }

        return Ok((StatusCode::OK, Json(payload)));
    }

    let contract = OcsfContract::global();
    let policy = DriftPolicy::default();
    let fp_reg = ocsf_forge::profiles::global_profile_registry();
    let mut payload = json!({
        "mode": "in_process",
        "active_backend": selection.backend.name(),
        "via_melod": selection.via_melod,
        "active_provider": selection.active_provider,
        "active_model": selection.active_model,
        "ocsf_version": contract.version(),
        "ingest_proxy_url": Value::Null,
        "ingest_nodes_configured": 0,
        "ingest_nodes_healthy": 0,
        "registry_generation": 0,
        "total_parsers_loaded": 0,
        "forge_profiles_loaded": fp_reg.total(),
        "forge_profiles_revision": fp_reg.revision(),
        "quarantined_fingerprints": 0,
        "quarantined_events": 0,
        "quarantined_entries": [],
        "persisted_parsers": persisted_parsers,
        "drift_policy": policy,
        "auto_forged_parsers": [],
        "drift_telemetry": [],
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(ref pg_err) = pg_registry_error {
            obj.insert("pg_registry_error".to_string(), json!(pg_err));
        }
        if let Some(ref fb_prov) = selection.fallback_provider {
            obj.insert("fallback_provider".to_string(), json!(fb_prov));
        }
        if let Some(ref fb_model) = selection.fallback_model {
            obj.insert("fallback_model".to_string(), json!(fb_model));
        }
    }
    filter_forge_status_for_caller(&mut payload, &caller_tenant, &scope);
    Ok((StatusCode::OK, Json(payload)))
}

#[derive(Clone)]
struct ValidatedParserDetails {
    parser_name: String,
    source_type: String,
    ocsf_version: String,
    parser_vrl: String,
    ir_json: Option<Value>,
    ir_branch_count: usize,
    embedded_golden_cap: usize,
    advisory_warnings: Vec<String>,
    first_sample: Option<String>,
    passed: bool,
    golden_total: usize,
    golden_passed: usize,
    golden_failures: Vec<String>,
    verification: ocsf_forge::types::VerificationReport,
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

/// P1-01: Execute the exact typed empty-registry cold-hydration load path before saving or
/// activating any forged parser revision in PostgreSQL. Rejects scalar `match_values`, malformed
/// `ParserYaml` fields, missing embedded goldens, VRL 0.38 compile failures, or 5-Gate failures
/// cleanly at the API boundary so an invalid revision can NEVER be persisted and wedge `/readyz`
/// on fresh HPA replicas.
async fn run_cold_ingest_precheck(
    parser_yaml: &str,
    tenant_id: &str,
    fingerprint: Option<&str>,
    fingerprints: &[String],
    source_hint: Option<&str>,
    is_builtin_override: bool,
    allow_raw_vrl: bool,
) -> Result<(), ApiError> {
    let yaml_owned = parser_yaml.to_string();
    let tid_owned = tenant_id.to_string();
    let fp_owned = fingerprint.map(str::to_owned);
    let fps_owned = fingerprints.to_vec();
    let hint_owned = source_hint.map(str::to_owned);
    let res = tokio::task::spawn_blocking(move || {
        nano_spool::ingest::forge_bridge::dry_run_cold_promote_yaml_with_options(
            &yaml_owned,
            &tid_owned,
            fp_owned.as_deref(),
            &fps_owned,
            hint_owned.as_deref(),
            is_builtin_override,
            allow_raw_vrl,
        )
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("cold ingest precheck worker failed: {e}")))?
    .map_err(|e| {
        ApiError::BadRequest(format!(
            "Promotion refused: parser.yaml failed typed cold ingest schema validation: {e}"
        ))
    })?;
    if !res.promoted {
        let reason = res
            .rejection_reason
            .unwrap_or_else(|| "5-Gate cold replay verification failed".to_string());
        return Err(ApiError::BadRequest(format!(
            "Promotion refused: parser.yaml failed empty-registry cold replay: {reason}"
        )));
    }
    Ok(())
}

fn validate_parser_yaml_detailed_with_options(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
    allow_raw_vrl: bool,
) -> Result<ValidatedParserDetails, ApiError> {
    let contract = OcsfContract::global();
    // P1-01: Enforce exact typed `ParserYaml` + `parse_parser_yaml` schema validation identically
    // to cold ingest (`nano-spool/src/ingest/registry.rs:144-172`) so scalar `match_values` or
    // wrong-typed metadata fields are ALWAYS rejected with 400 BadRequest before persistence!
    let (parsed, _typed_meta) =
        nano_spool::ingest::forge_bridge::validate_cold_parser_yaml_schema(parser_yaml)
            .map_err(|e| ApiError::BadRequest(format!("invalid parser.yaml: {e}")))?;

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
        return Err(ApiError::BadRequest(
            "no samples provided and parser.yaml contains no embedded golden samples".to_string(),
        ));
    }

    let profile = profile_samples(&sample_lines);
    let ir_json = parsed
        .ir
        .as_ref()
        .and_then(|ir| serde_json::to_value(ir).ok());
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
    // hand-written raw VRL without `ir:` unless privileged `allow_raw_vrl` was granted.
    if let Some(ref ir) = parsed.ir {
        if let Err(static_errs) = ir.validate_static() {
            report.gate1_compile_ok = false;
            report.passed = false;
            report.errors.push(ocsf_forge::types::Diagnostic {
                gate: "gate1_compile".to_string(),
                code: "IR_STATIC_INVALID".to_string(),
                attribute_path: "$ir".to_string(),
                message: format!(
                    "Embedded declarative IR failed static validation: {}",
                    static_errs.join("; ")
                ),
                suggestion: Some(
                    "Fix invalid IR regexes, target paths, or non-scalar constants.".to_string(),
                ),
            });
        } else {
            match compile_ir_to_vrl_with_contract(ir, contract) {
                Ok(expected_vrl) => {
                    if normalize_vrl_for_compare(&expected_vrl)
                        != normalize_vrl_for_compare(&parsed.parser_vrl)
                    {
                        report.gate1_compile_ok = false;
                        report.passed = false;
                        report.errors.push(ocsf_forge::types::Diagnostic {
                            gate: "gate1_compile".to_string(),
                            code: "IR_VRL_MISMATCH".to_string(),
                            attribute_path: "$vrl".to_string(),
                            message: "parser_vrl does not match deterministically compiled declarative IR".to_string(),
                            suggestion: Some(
                                "Recompile parser_vrl directly from `ir:` via ocsf-forge; manual edits diverging from `ir:` are rejected.".to_string(),
                            ),
                        });
                    }
                }
                Err(err) => {
                    report.gate1_compile_ok = false;
                    report.passed = false;
                    report.errors.push(ocsf_forge::types::Diagnostic {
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
        report.errors.push(ocsf_forge::types::Diagnostic {
            gate: "gate1_compile".to_string(),
            code: "RAW_VRL_REQUIRES_IR".to_string(),
            attribute_path: "$ir".to_string(),
            message: "parser.yaml omits declarative `ir:`; raw hand-written VRL requires an explicit privileged allow_raw_vrl override".to_string(),
            suggestion: Some(
                "Include the declarative `ir:` specification compiled by ocsf-forge.".to_string(),
            ),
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
                        &compiled.program,
                        &g.raw,
                        contract,
                        parsed.ocsf_auto_normalize,
                        golden_hints,
                    ) {
                        Ok(out) => {
                            let actual = out.get("class_uid").and_then(Value::as_u64);
                            let validation = contract.validate_event(&out);
                            let class_ok = actual == Some(u64::from(g.expect_class_uid));
                            let contract_ok = validation.valid && validation.errors.is_empty();
                            if class_ok && contract_ok {
                                golden_passed += 1;
                            } else {
                                if !class_ok {
                                    golden_failures.push(format!(
                                        "golden[{idx}] expected class_uid={}, got {:?}",
                                        g.expect_class_uid, actual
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
    let embedded_golden_cap = recommended_embedded_golden_cap(ir_branch_count);
    let input_golden_count = parsed.golden_samples.len().max(sample_lines.len());
    let mut advisory_warnings = Vec::new();
    if input_golden_count > embedded_golden_cap {
        let msg = format!(
            "input supplies {input_golden_count} golden/sample events, exceeding the embedded cold-replay cap of {embedded_golden_cap}; promotion retains up to {embedded_golden_cap} samples stratified round-robin across exercised IR branches"
        );
        report.warnings.push(ocsf_forge::types::Diagnostic {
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

    let source_type = parsed
        .source_type
        .unwrap_or_else(|| parsed.name.trim_end_matches("_ocsf").to_string());
    let all_ok = report.passed && golden_failures.is_empty();
    Ok(ValidatedParserDetails {
        parser_name: parsed.name,
        source_type,
        ocsf_version: contract.version().to_string(),
        parser_vrl: parsed.parser_vrl,
        ir_json,
        ir_branch_count,
        embedded_golden_cap,
        advisory_warnings,
        first_sample: sample_lines.into_iter().next(),
        passed: all_ok,
        golden_total: parsed.golden_samples.len(),
        golden_passed,
        golden_failures,
        verification: report,
    })
}

#[cfg(test)]
fn validate_parser_yaml_in_process(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
) -> Result<Value, ApiError> {
    validate_parser_yaml_in_process_with_options(
        parser_yaml,
        external_samples,
        min_entity_coverage,
        false,
    )
}

fn validate_parser_yaml_in_process_with_options(
    parser_yaml: &str,
    external_samples: &[String],
    min_entity_coverage: Option<f64>,
    allow_raw_vrl: bool,
) -> Result<Value, ApiError> {
    let details = validate_parser_yaml_detailed_with_options(
        parser_yaml,
        external_samples,
        min_entity_coverage,
        allow_raw_vrl,
    )?;
    let mut out = json!({
        "parser_name": details.parser_name,
        "ocsf_version": details.ocsf_version,
        "passed": details.passed,
        "golden_total": details.golden_total,
        "golden_passed": details.golden_passed,
        "golden_failures": details.golden_failures,
        "embedded_golden_cap": details.embedded_golden_cap,
        "verification": details.verification,
    });
    if !details.advisory_warnings.is_empty() {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("warnings".to_string(), json!(details.advisory_warnings));
        }
    }
    Ok(out)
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

// =============================================================================
// Hot-Reloadable Dynamic Forge Profiles (`NAN-6107`)
// =============================================================================

fn resolve_forge_profiles_dir() -> std::path::PathBuf {
    if let Ok(raw) = std::env::var(ocsf_forge::profiles::ENV_FORGE_PROFILES_DIR) {
        let t = raw.trim();
        if !t.is_empty() {
            return std::path::PathBuf::from(t);
        }
    }
    if let Ok(raw) = std::env::var("NANO_OCSF_DATA_DIR") {
        let t = raw.trim();
        if !t.is_empty() {
            return std::path::PathBuf::from(t).join("forge-profiles");
        }
    }
    std::path::PathBuf::from("/tmp/nano-ocsf-forge-profiles")
}

fn resolve_configured_forge_profiles_url() -> Option<String> {
    std::env::var(ENV_FORGE_PROFILES_URL)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_default_forge_profiles_url() -> String {
    resolve_configured_forge_profiles_url()
        .unwrap_or_else(|| ocsf_forge::profiles::DEFAULT_FORGE_PROFILES_URL.to_string())
}

pub(crate) fn forge_list_profiles_inner(
    auth: &AuthContext,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_VIEW)?;
    let snap = ocsf_forge::profiles::global_profile_registry().snapshot();
    let profiles_dir = resolve_forge_profiles_dir();
    Ok((
        StatusCode::OK,
        Json(json!({
            "revision": snap.revision,
            "loaded_at_ms": snap.loaded_at_ms,
            "total": snap.total,
            "source_url": snap.source_url,
            "default_sync_url": resolve_default_forge_profiles_url(),
            "profiles_dir": profiles_dir.display().to_string(),
            "profiles": snap.profiles,
        })),
    ))
}

fn is_safe_git_segment(s: &str, allow_slash: bool) -> bool {
    if s.is_empty() || s.len() > 128 || s.starts_with('-') || s.contains("..") {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'-')
            || (allow_slash && b == b'/')
    })
}

async fn read_bounded_utf8(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, ApiError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("failed reading remote profile body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::BadRequest(format!(
                "remote forge-profiles payload exceeds maximum size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|e| ApiError::BadRequest(format!("remote forge-profiles body is not valid UTF-8: {e}")))
}

async fn fetch_url_ssrf_pinned(url: &str, max_bytes: usize) -> Result<String, ApiError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err(ApiError::BadRequest(
            "remote forge-profiles URL must use https://".to_string(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "invalid characters in remote forge-profiles URL".to_string(),
        ));
    }

    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(PROXY_FAST_TIMEOUT_SECS))
        .user_agent("nanosiem-ocsf-forge/1.0");
    let (client, pinned_url) = nanosiem_core::inputlookup::SsrfValidator::default_secure()
        .build_pinned_client(
            trimmed,
            builder,
            nanosiem_core::inputlookup::ProxyPolicy::Direct,
        )
        .await
        .map_err(|e| {
            ApiError::BadRequest(format!("forge-profiles URL blocked by SSRF policy: {e}"))
        })?;

    let resp = client
        .get(pinned_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json, application/json, text/plain, */*")
        .send()
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("failed fetching forge-profiles URL: {e}")))?;

    if !resp.status().is_success() {
        return Err(ApiError::ServiceUnavailable(format!(
            "remote forge-profiles endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    read_bounded_utf8(resp, max_bytes).await
}

fn parse_github_repo_coords(url: &str) -> Option<(String, String)> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("github.com") {
        return None;
    }
    let segs: Vec<&str> = parsed.path_segments()?.filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    let owner = segs[0];
    let repo = segs[1].trim_end_matches(".git");
    if !is_safe_git_segment(owner, false) || !is_safe_git_segment(repo, false) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// Validate a `download_url` returned by the GitHub Contents API before fetching it so a
/// compromised or MITM'd listing cannot redirect the API server to an arbitrary third-party host.
fn validate_github_download_url(dl_url: &str) -> Result<(), ApiError> {
    let parsed = reqwest::Url::parse(dl_url.trim()).map_err(|e| {
        ApiError::BadRequest(format!("invalid GitHub download_url `{dl_url}`: {e}"))
    })?;
    if parsed.scheme() != "https" {
        return Err(ApiError::BadRequest(format!(
            "GitHub download_url must use https:// (got `{}`)",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::BadRequest(
            "GitHub download_url must not contain userinfo credentials".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default();
    if host != "raw.githubusercontent.com" && host != "github.com" {
        return Err(ApiError::BadRequest(format!(
            "GitHub download_url host `{host}` is not allowed (expected raw.githubusercontent.com or github.com)"
        )));
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err(ApiError::BadRequest(format!(
                "GitHub download_url must use default HTTPS port 443 (got {port})"
            )));
        }
    }
    Ok(())
}

async fn fetch_remote_forge_profiles(
    url: &str,
    branch: Option<&str>,
    path: Option<&str>,
) -> Result<Vec<ocsf_forge::profiles::ForgeProfileSpec>, ApiError> {
    let mut specs = Vec::new();
    if let Some((owner, repo)) = parse_github_repo_coords(url) {
        let br = branch.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("main");
        if !is_safe_git_segment(br, true) {
            return Err(ApiError::BadRequest(format!("invalid git branch `{br}`")));
        }
        let subpath = path
            .map(|s| s.trim().trim_matches('/'))
            .unwrap_or("profiles");
        if !subpath.is_empty() && !is_safe_git_segment(subpath, true) {
            return Err(ApiError::BadRequest(format!(
                "invalid repository path `{subpath}`"
            )));
        }
        let api_url = if subpath.is_empty() {
            format!("https://api.github.com/repos/{owner}/{repo}/contents?ref={br}")
        } else {
            format!("https://api.github.com/repos/{owner}/{repo}/contents/{subpath}?ref={br}")
        };
        let listing_raw = fetch_url_ssrf_pinned(&api_url, MAX_REMOTE_PROFILES_BUNDLE_BYTES).await?;
        let entries: Vec<Value> = serde_json::from_str(&listing_raw).map_err(|e| {
            ApiError::ServiceUnavailable(format!("unexpected GitHub contents response: {e}"))
        })?;
        for entry in entries
            .into_iter()
            .filter(|e| e.get("type").and_then(Value::as_str) == Some("file"))
            .take(ocsf_forge::profiles::MAX_PROFILES_TOTAL)
        {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !(name.ends_with(".yaml") || name.ends_with(".yml") || name.ends_with(".json")) {
                continue;
            }
            let Some(dl_url) = entry.get("download_url").and_then(Value::as_str) else {
                continue;
            };
            validate_github_download_url(dl_url)?;
            let raw = fetch_url_ssrf_pinned(dl_url, ocsf_forge::profiles::MAX_PROFILE_BYTES).await?;
            let parsed = ocsf_forge::profiles::parse_profiles_bundle_or_single(&raw)
                .map_err(|e| ApiError::BadRequest(format!("invalid remote profile `{name}`: {e}")))?;
            specs.extend(parsed);
        }
    } else {
        let raw = fetch_url_ssrf_pinned(url, MAX_REMOTE_PROFILES_BUNDLE_BYTES).await?;
        specs = ocsf_forge::profiles::parse_profiles_bundle_or_single(&raw)
            .map_err(|e| ApiError::BadRequest(format!("invalid remote forge-profiles bundle: {e}")))?;
    }

    if specs.len() > ocsf_forge::profiles::MAX_PROFILES_TOTAL {
        return Err(ApiError::BadRequest(format!(
            "remote bundle defines too many profiles ({} > {})",
            specs.len(),
            ocsf_forge::profiles::MAX_PROFILES_TOTAL
        )));
    }
    for spec in &specs {
        ocsf_forge::profiles::compile_profile(
            spec.clone(),
            ocsf_forge::profiles::ForgeProfileSource::RemoteSync,
        )
        .map_err(|e| ApiError::BadRequest(format!("profile validation failed: {e}")))?;
    }
    Ok(specs)
}

pub(crate) async fn forge_sync_profiles_inner(
    auth: &AuthContext,
    req: ParsersForgeProfilesSyncRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_sync_profiles_inner_with_pool(auth, req, ingest_base_urls, internal_token, None).await
}

pub(crate) async fn forge_sync_profiles_inner_with_pool(
    auth: &AuthContext,
    req: ParsersForgeProfilesSyncRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    pg_pool: Option<&PgPool>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_sync_profiles_inner_with_dir_and_pool(
        auth,
        req,
        ingest_base_urls,
        internal_token,
        &resolve_forge_profiles_dir(),
        pg_pool,
    )
    .await
}

pub(crate) async fn forge_sync_profiles_inner_with_dir(
    auth: &AuthContext,
    req: ParsersForgeProfilesSyncRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    profiles_dir: &std::path::Path,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    forge_sync_profiles_inner_with_dir_and_pool(
        auth,
        req,
        ingest_base_urls,
        internal_token,
        profiles_dir,
        None,
    )
    .await
}

async fn forge_sync_profiles_inner_with_dir_and_pool(
    auth: &AuthContext,
    req: ParsersForgeProfilesSyncRequest,
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    profiles_dir: &std::path::Path,
    pg_pool: Option<&PgPool>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_permission(auth, permissions::PARSERS_EDIT)?;

    let requested_url = req
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let configured_url = resolve_configured_forge_profiles_url();
    if req.local_only != Some(true) {
        if let Some(ref custom_url) = requested_url {
            if configured_url.as_deref() != Some(custom_url.as_str()) {
                ensure_permission(auth, permissions::SETTINGS_SYSTEM)?;
            }
        }
    }
    let effective_url = if req.local_only == Some(true) {
        None
    } else {
        requested_url.or(configured_url)
    };

    let (mode, remote_specs, persisted_bundle) = if let Some(ref url) = effective_url {
        let fetched =
            fetch_remote_forge_profiles(url, req.branch.as_deref(), req.path.as_deref()).await?;
        let rev = format!("sync-{}", Utc::now().timestamp_millis());
        let saved = ocsf_forge::profiles::persist_remote_profiles_atomic(
            profiles_dir,
            &fetched,
            &rev,
        )
        .map_err(|e| ApiError::InternalError(format!("failed to persist synced forge profiles: {e}")))?;
        ("remote_sync", fetched, Some(saved.display().to_string()))
    } else {
        ("local_reload", Vec::new(), None)
    };

    let snap = ocsf_forge::profiles::reload_global_profiles(
        Some(profiles_dir),
        remote_specs.clone(),
        effective_url.clone(),
    )
    .map_err(|e| ApiError::BadRequest(format!("failed to reload forge profiles: {e}")))?;

    // Publish forge profiles snapshot into PostgreSQL `nanostore_control_state` so HPA-autoscaled
    // ingest pods hydrate identical remote profiles before `/readyz` returns 200 OK.
    if let Some(pool) = pg_pool {
        let cp_payload = json!({
            "source_url": effective_url,
            "remote_profiles": &remote_specs,
        });
        if let Err(err) = nanosiem_core::nanostore_control_plane::publish_control_state(
            pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_FORGE_PROFILES,
            &cp_payload,
        )
        .await
        {
            tracing::warn!(
                error = %err,
                "Failed publishing forge_profiles to nanostore_control_state"
            );
        }
    }

    // Fan out hot-reload to all configured live ingest nodes (including validated remote specs so
    // distributed ingest pods without shared volumes persist & reload identically).
    let reload_body = json!({
        "profiles_dir": profiles_dir.display().to_string(),
        "source_url": effective_url,
        "remote_profiles": remote_specs,
    });
    let futs = ingest_base_urls.iter().map(|base| {
        let base = base.clone();
        let body = reload_body.clone();
        let tok = internal_token.map(str::to_owned);
        async move {
            let res = proxy_post_to_ingest(
                &base,
                "profiles/reload",
                &body,
                None,
                tok.as_deref(),
                PROXY_FAST_TIMEOUT_SECS,
            )
            .await;
            (base, res)
        }
    });
    let results = futures::future::join_all(futs).await;
    let mut synced_nodes = Vec::new();
    let mut failed_nodes = Vec::new();
    for (base, res) in results {
        match res {
            Ok((st, _)) if st.is_success() => synced_nodes.push(base),
            Ok((st, Json(body))) => {
                let msg = body
                    .get("error")
                    .or_else(|| body.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("profiles reload failed")
                    .to_string();
                failed_nodes.push(NodeSyncFailure {
                    node: base,
                    status: Some(st.as_u16()),
                    error: msg,
                });
            }
            Err(err) => failed_nodes.push(NodeSyncFailure {
                node: base,
                status: None,
                error: err.to_string(),
            }),
        }
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "synced": true,
            "mode": mode,
            "revision": snap.revision,
            "loaded_at_ms": snap.loaded_at_ms,
            "total": snap.total,
            "source_url": snap.source_url,
            "default_sync_url": resolve_default_forge_profiles_url(),
            "profiles_dir": profiles_dir.display().to_string(),
            "persisted_bundle": persisted_bundle,
            "synced_nodes": synced_nodes,
            "failed_nodes": failed_nodes,
            "sync_complete": failed_nodes.is_empty(),
            "profiles": snap.profiles,
        })),
    ))
}

/// OpenAPI sub-document for the Parser Forge control-plane endpoints.
#[derive(OpenApi)]
#[openapi(
    paths(
        forge_profile,
        forge_compile_ir,
        forge_schema,
        forge_synth,
        forge_validate,
        forge_promote,
        forge_repair,
        forge_status,
        forge_list_profiles,
        forge_sync_profiles,
        forge_list_revisions,
        forge_rollback,
        forge_update_status,
        forge_delete
    ),
    components(schemas(
        ParsersForgeCompileIrRequest,
        ParsersForgeProfileRequest,
        ParsersForgeSynthRequest,
        ParsersForgeValidateRequest,
        ParsersForgePromoteRequest,
        ParsersForgeRepairRequest,
        ParsersForgeRollbackRequest,
        ParsersForgeStatusUpdateRequest,
        ParsersForgeProfilesSyncRequest,
        NodeSyncFailure,
        PersistedForgedParserSummary,
        ForgedParserRevisionItem,
        ForgedParserRevisionsResponse,
        ParsersForgeJsonResponse
    ))
)]
pub struct ParsersForgeApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::TokenClaims;
    use std::sync::Arc;
    use uuid::Uuid;

    fn auth_with_perms(perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: Some(Uuid::now_v7()),
            iss: "nanosiem".to_string(),
            aud: "nanosiem".to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["analyst".to_string()],
            permissions: perms.iter().map(|s| (*s).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn http_proxy_samples() -> Vec<String> {
        vec![
            r#"{"timestamp":"2026-11-20T12:00:01Z","client_ip":"10.20.1.5","method":"GET","host":"api.example.com","path":"/v1/users","full_url":"https://api.example.com/v1/users","status_code":200,"user_agent":"curl/8.5.0","bytes_out":512}"#.to_string(),
            r#"{"timestamp":"2026-11-20T12:00:02Z","client_ip":"10.20.1.9","method":"POST","host":"auth.example.com","path":"/v1/login","full_url":"https://auth.example.com/v1/login","status_code":403,"user_agent":"python-requests/2.31","bytes_out":128}"#.to_string(),
            r#"{"timestamp":"2026-11-20T12:00:03Z","client_ip":"10.20.1.12","method":"DELETE","host":"files.example.com","path":"/v1/doc/9","full_url":"https://files.example.com/v1/doc/9","status_code":204,"user_agent":"Mozilla/5.0","bytes_out":64}"#.to_string(),
        ]
    }

    #[test]
    fn normalizes_nano_ocsf_ingest_urls() {
        assert_eq!(
            normalize_forge_ingest_base_url("http://127.0.0.1:18080/ingest"),
            Some("http://127.0.0.1:18080".to_string())
        );
        assert_eq!(
            normalize_forge_ingest_base_url("http://127.0.0.1:18080/ingest/"),
            Some("http://127.0.0.1:18080".to_string())
        );
        assert_eq!(
            normalize_forge_ingest_base_url("https://ingest.internal:8443/"),
            Some("https://ingest.internal:8443".to_string())
        );
        assert_eq!(normalize_forge_ingest_base_url(""), None);
        assert_eq!(normalize_forge_ingest_base_url("ftp://127.0.0.1:8080"), None);
    }

    #[test]
    fn resolve_forge_ingest_base_urls_honors_spool_and_ocsf_url_fallbacks() {
        assert_eq!(
            resolve_forge_ingest_base_urls_from_lookup(|k| match k {
                "NANO_SPOOL_INGEST_URL" => Some("http://127.0.0.1:18081/ingest".to_string()),
                "NANO_OCSF_DATA_DIR" => Some("/data".to_string()),
                _ => None,
            }),
            vec!["http://127.0.0.1:18081".to_string()]
        );
        assert_eq!(
            resolve_forge_ingest_base_urls_from_lookup(|k| match k {
                "NANO_OCSF_URL" => Some("http://127.0.0.1:18082".to_string()),
                "NANO_OCSF_DATA_DIR" => Some("/data".to_string()),
                _ => None,
            }),
            vec!["http://127.0.0.1:18082".to_string()]
        );
        assert_eq!(
            resolve_forge_ingest_base_urls_from_lookup(|k| match k {
                "NANO_OCSF_INGEST_URL" => Some("http://127.0.0.1:19000".to_string()),
                "NANO_SPOOL_INGEST_URL" => Some("http://127.0.0.1:18081".to_string()),
                _ => None,
            }),
            vec!["http://127.0.0.1:19000".to_string()]
        );
    }

    #[tokio::test]
    async fn rbac_enforced_on_every_forge_endpoint() {
        let no_perms = auth_with_perms(&[]);
        let viewer = auth_with_perms(&[permissions::PARSERS_VIEW]);
        let creator_only = auth_with_perms(&[permissions::PARSERS_CREATE]);

        // Unprivileged caller gets 403 Forbidden on ALL 5 endpoints.
        assert!(matches!(
            forge_status_inner(&no_perms, &[], None, None).await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_profile_inner(
                &no_perms,
                ParsersForgeProfileRequest {
                    samples: http_proxy_samples(),
                },
                &[],
                None,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_validate_inner(
                &no_perms,
                ParsersForgeValidateRequest {
                    parser_yaml: "name: x\nparser_vrl: '. = {}'".to_string(),
                    samples: http_proxy_samples(),
                    min_entity_coverage: None,
                    allow_raw_vrl: false,
                },
                &[],
                None,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_synth_inner(
                &viewer,
                ParsersForgeSynthRequest {
                    samples: http_proxy_samples(),
                    source_hint: None,
                    fingerprint: None,
                    promote: false,
                    provider: Some("offline".to_string()),
                    max_rounds: None,
                    log_source_id: None,
                    backparse_recent: true,
                    backparse_all_historical: false,
                },
                &[],
                None,
                None,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        // `promote: true` additionally requires `parsers:edit` beyond `parsers:create`.
        assert!(matches!(
            forge_synth_inner(
                &creator_only,
                ParsersForgeSynthRequest {
                    samples: http_proxy_samples(),
                    source_hint: None,
                    fingerprint: None,
                    promote: true,
                    provider: Some("offline".to_string()),
                    max_rounds: None,
                    log_source_id: None,
                    backparse_recent: true,
                    backparse_all_historical: false,
                },
                &[],
                None,
                None,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_repair_inner(
                &creator_only,
                ParsersForgeRepairRequest {
                    existing_yaml: Some("name: x\nparser_vrl: '. = {}'".to_string()),
                    parser_name: None,
                    drifted_samples: http_proxy_samples(),
                    fingerprint: None,
                    promote: false,
                    provider: Some("offline".to_string()),
                    max_rounds: None,
                    allow_global_builtin_override: false,
                },
                &[],
                None,
                None,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn stateless_in_process_profile_synth_validate_repair_status_work_without_clickhouse() {
        let admin = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);

        // 1. Status (in-process, offline fallback when no meloD provider configured)
        let (st, Json(status_body)) =
            forge_status_inner(&admin, &[], Some(ForgeBackendSelection::offline()), None)
                .await
                .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(status_body["mode"], "in_process");
        assert_eq!(status_body["ocsf_version"], "1.10.0");
        assert_eq!(status_body["via_melod"], false);
        assert_eq!(status_body["active_provider"], Value::Null);
        assert_eq!(status_body["active_model"], Value::Null);
        assert_eq!(status_body["active_backend"], "deterministic-offline");

        // 2. Profile (in-process)
        let (st, Json(prof_body)) = forge_profile_inner(
            &admin,
            ParsersForgeProfileRequest {
                samples: http_proxy_samples(),
            },
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(prof_body["ocsf_version"], "1.10.0");
        assert_eq!(prof_body["profile"]["total_samples"], 3);

        // 3. Synth (stateless offline, promote=false)
        let (st, Json(synth_body)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("edge_http_gw".to_string()),
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(synth_body["promoted"], false);
        assert_eq!(synth_body["verification"]["passed"], true);
        assert_eq!(synth_body["ocsf_version"], "1.10.0");
        assert_eq!(synth_body["via_melod"], false);
        let yaml = synth_body["parser_yaml"].as_str().unwrap().to_string();
        assert!(yaml.contains("parser_vrl"));

        // 4. Validate the synthesized YAML
        let (st, Json(val_body)) = forge_validate_inner(
            &admin,
            ParsersForgeValidateRequest {
                parser_yaml: yaml.clone(),
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                allow_raw_vrl: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(val_body["passed"], true);

        // 5. Stateless promote=true cleanly returns 400 BadRequest (never pretends to hot-swap).
        assert!(matches!(
            forge_synth_inner(
                &admin,
                ParsersForgeSynthRequest {
                    samples: http_proxy_samples(),
                    source_hint: Some("edge_http_gw".to_string()),
                    fingerprint: None,
                    promote: true,
                    provider: Some("offline".to_string()),
                    max_rounds: None,
                    log_source_id: None,
                    backparse_recent: true,
                    backparse_all_historical: false,
                },
                &[],
                None,
                None,
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));

        // 6. Stateless repair (promote=false) against drifted HTTP sample
        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:05:00Z","client_ip":"10.20.2.88","method":"POST","host":"upload.example.com","path":"/v2/blob","full_url":"https://upload.example.com/v2/blob","status_code":201,"user_agent":"EdgeClient/2.0","bytes_out":4096,"tls_version":"TLSv1.3","edge_pop":"iad-01"}"#.to_string(),
        ];
        let (st, Json(rep_body)) = forge_repair_inner(
            &admin,
            ParsersForgeRepairRequest {
                existing_yaml: Some(yaml),
                parser_name: Some("edge_http_gw_ocsf".to_string()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep_body["promotion_allowed"], true);
        assert_eq!(rep_body["promoted_v2"], false);
        assert_eq!(rep_body["v1_kept_live"], true);
    }

    #[tokio::test]
    async fn proxies_live_to_nano_ocsf_ingest_and_hotswaps_end_to_end() {
        use nano_spool::ingest::{
            serve_with_config, ForgeAutoSynthesizer, IngestServerConfig, ParserRegistry,
        };

        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = tmp.path().join("auto_parsers");
        let reg = Arc::new(ParserRegistry::new());
        let test_internal_tok = "test-forge-internal-token";
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(auto_dir.clone()),
            forge: Some(Arc::new(ForgeAutoSynthesizer::offline())),
            internal_control_token: Some(test_internal_tok.to_string()),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            cfg,
        )
        .await
        .expect("bind live ingest server");
        let base_urls = vec![handle.base_url()];

        let mut admin = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);
        admin.claims.roles.push("tenant:tenant-live".to_string());

        // 1. Proxy profile
        let (st, Json(prof)) = forge_profile_inner(
            &admin,
            ParsersForgeProfileRequest {
                samples: http_proxy_samples(),
            },
            &base_urls,
            Some(test_internal_tok),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(prof["ocsf_version"], "1.10.0");

        // 2. Synth with promote=true derives tenant strictly from AuthContext and promotes live!
        let (st, Json(synth)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("acme_edge_proxy".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &base_urls,
            None,
            Some(test_internal_tok),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(synth["promoted"], true);
        assert_eq!(synth["tenant_id"], "tenant-live");
        assert!(synth["generation"].as_u64().unwrap() >= 1);
        let parser_name = synth["parser_name"].as_str().unwrap().to_string();
        assert!(auto_dir
            .join("tenant-live")
            .join(&parser_name)
            .join("parser.yaml")
            .is_file());

        // Subsequent unhinted event for `tenant-live` parses directly to canonical OCSF 4002!
        let rec = reg.parse_raw_for_tenant(
            "tenant-live",
            None,
            &http_proxy_samples()[0],
            1_787_083_500_000,
            0,
        );
        assert_eq!(rec.class_uid, 4002);

        // 3. Status reflects the newly promoted auto-forged parser for `tenant-live`!
        let (st, Json(status)) = forge_status_inner(
            &admin,
            &base_urls,
            Some(ForgeBackendSelection::offline()),
            Some(test_internal_tok),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(status["active_backend"], "deterministic-offline");
        assert_eq!(status["via_melod"], false);
        assert_eq!(status["active_provider"], Value::Null);
        assert_eq!(status["active_model"], Value::Null);
        let forged = status["auto_forged_parsers"].as_array().unwrap();
        assert_eq!(forged.len(), 1);
        assert_eq!(forged[0]["parser_name"], parser_name);

        // 4. Proxy validate
        let (st, Json(val)) = forge_validate_inner(
            &admin,
            ParsersForgeValidateRequest {
                parser_yaml: synth["parser_yaml"].as_str().unwrap().to_string(),
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                allow_raw_vrl: false,
            },
            &base_urls,
            Some(test_internal_tok),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(val["passed"], true);

        // 5. Proxy repair with promote=true -> promotes v2 cleanly!
        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:08:00Z","client_ip":"10.20.9.5","method":"GET","host":"cdn.example.com","path":"/assets/app.js","full_url":"https://cdn.example.com/assets/app.js","status_code":200,"user_agent":"Edge/130","bytes_out":8192,"cache_status":"HIT"}"#.to_string(),
        ];
        let (st, Json(rep)) = forge_repair_inner(
            &admin,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some(parser_name.clone()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &base_urls,
            None,
            Some(test_internal_tok),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep["promoted_v2"], true);
        assert_eq!(rep["promotion_allowed"], true);
        assert_eq!(rep["v1_kept_live"], false);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn melod_selection_wires_status_synth_repair_and_escalating_fallback() {
        use async_trait::async_trait;
        use ocsf_forge::backend::{EscalatingBackend, SynthesisRequest};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct NamedDelegateBackend {
            label: &'static str,
            fail_always: bool,
            calls: AtomicUsize,
        }

        #[async_trait]
        impl SynthesisBackend for NamedDelegateBackend {
            fn name(&self) -> &str {
                self.label
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> anyhow::Result<OcsfParserIr> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_always {
                    anyhow::bail!("simulated primary synthesis failure");
                }
                DeterministicBackend.synthesize(req).await
            }
        }

        let admin = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);

        // 1. Status exposes via_melod, active_provider, active_model, and optional fallback metadata.
        let primary = Arc::new(NamedDelegateBackend {
            label: "melod:self-hosted/test-primary",
            fail_always: false,
            calls: AtomicUsize::new(0),
        });
        let fallback = Arc::new(NamedDelegateBackend {
            label: "melod:openai/test-fallback",
            fail_always: false,
            calls: AtomicUsize::new(0),
        });
        let escalating = Arc::new(EscalatingBackend::new(
            primary.clone(),
            Some(fallback.clone()),
        ));

        let make_selection = |backend: Arc<dyn SynthesisBackend>| ForgeBackendSelection {
            backend,
            via_melod: true,
            active_provider: Some("self-hosted".to_string()),
            active_model: Some("self-hosted/test-primary".to_string()),
            fallback_provider: Some("openai".to_string()),
            fallback_model: Some("openai/test-fallback".to_string()),
        };

        let (st, Json(status_body)) = forge_status_inner(
            &admin,
            &[],
            Some(make_selection(Arc::clone(&escalating) as Arc<dyn SynthesisBackend>)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(status_body["via_melod"], true);
        assert_eq!(status_body["active_provider"], "self-hosted");
        assert_eq!(status_body["active_model"], "self-hosted/test-primary");
        assert_eq!(status_body["fallback_provider"], "openai");
        assert_eq!(status_body["fallback_model"], "openai/test-fallback");
        assert_eq!(status_body["ocsf_version"], "1.10.0");

        // 2. Synth routes through meloD primary and skips fallback when primary passes 5-Gate.
        let (st, Json(synth_body)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("melod_http".to_string()),
                fingerprint: None,
                promote: false,
                provider: None,
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            Some(make_selection(Arc::clone(&escalating) as Arc<dyn SynthesisBackend>)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(synth_body["via_melod"], true);
        assert_eq!(synth_body["active_provider"], "self-hosted");
        assert_eq!(synth_body["active_model"], "self-hosted/test-primary");
        assert_eq!(synth_body["backend_used"], "melod:self-hosted/test-primary");
        assert_eq!(synth_body["verification"]["passed"], true);
        assert_eq!(primary.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);

        // 3. When primary fails, EscalatingBackend automatically escalates to fallback on repair!
        let failing_primary = Arc::new(NamedDelegateBackend {
            label: "melod:self-hosted/test-primary",
            fail_always: true,
            calls: AtomicUsize::new(0),
        });
        let rescue_fallback = Arc::new(NamedDelegateBackend {
            label: "melod:openai/test-fallback",
            fail_always: false,
            calls: AtomicUsize::new(0),
        });
        let esc_fail = Arc::new(EscalatingBackend::new(
            failing_primary.clone(),
            Some(rescue_fallback.clone()),
        ));

        let yaml = synth_body["parser_yaml"].as_str().unwrap().to_string();
        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:05:00Z","client_ip":"10.20.2.88","method":"POST","host":"upload.example.com","path":"/v2/blob","full_url":"https://upload.example.com/v2/blob","status_code":201,"user_agent":"EdgeClient/2.0","bytes_out":4096,"edge_pop":"iad-01"}"#.to_string(),
        ];
        let (st, Json(rep_body)) = forge_repair_inner(
            &admin,
            ParsersForgeRepairRequest {
                existing_yaml: Some(yaml),
                parser_name: Some("melod_http_ocsf".to_string()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: false,
                provider: None,
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &[],
            Some(make_selection(esc_fail)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep_body["via_melod"], true);
        assert_eq!(rep_body["promotion_allowed"], true);
        assert_eq!(
            rep_body["backend_used"],
            "melod:self-hosted/test-primary->melod:openai/test-fallback"
        );
        assert!(failing_primary.calls.load(Ordering::SeqCst) >= 1);
        assert_eq!(rescue_fallback.calls.load(Ordering::SeqCst), 1);

        // 4. Explicit provider="melod" when no meloD provider is configured cleanly falls back to offline!
        let (st, Json(fb_body)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("offline_fb".to_string()),
                fingerprint: None,
                promote: false,
                provider: Some("melod".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            Some(ForgeBackendSelection::offline()),
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fb_body["via_melod"], false);
        assert_eq!(fb_body["backend_used"], "deterministic-offline");
        assert_eq!(fb_body["verification"]["passed"], true);
    }

    #[test]
    fn multi_vm_url_parsing_and_sample_caps_and_tenant_derivation() {
        let urls = parse_forge_ingest_base_urls(
            " http://ingest-1:18080/ingest, https://ingest-2:18080/ , http://ingest-1:18080 , ftp://bad ",
        );
        assert_eq!(
            urls,
            vec![
                "http://ingest-1:18080".to_string(),
                "https://ingest-2:18080".to_string()
            ]
        );

        let mut auth = auth_with_perms(&[permissions::PARSERS_CREATE]);
        assert_eq!(derive_tenant_id(&auth), "default");
        auth.claims.roles.push("tenant:acme-corp".to_string());
        assert_eq!(derive_tenant_id(&auth), "acme-corp");

        // Spoofed `tenant_id` in JSON body is completely ignored (dropped from request structs).
        let raw_synth: ParsersForgeSynthRequest = serde_json::from_value(json!({
            "samples": ["{\"a\":1}"],
            "tenant_id": "victim-tenant",
            "promote": false
        }))
        .expect("deserialize without tenant_id");
        assert_eq!(raw_synth.samples.len(), 1);

        // Sample byte caps block oversized single samples and oversized totals.
        assert!(matches!(
            sanitize_samples(vec!["x".repeat(MAX_FORGE_SAMPLE_BYTES + 1)]),
            Err(ApiError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            sanitize_samples(vec!["x".repeat(60_000); 20]),
            Err(ApiError::PayloadTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn melod_promote_fans_out_to_all_multivm_ingest_nodes_with_internal_token_and_audit() {
        use axum::http::HeaderMap;
        use axum::routing::post;
        use axum::Router;
        use std::sync::Mutex;

        type ReceivedPromote = Arc<Mutex<Vec<(Option<String>, Option<String>, Value)>>>;

        async fn spawn_mock_promote_node(
            expected_token: &'static str,
        ) -> (String, ReceivedPromote, tokio::task::JoinHandle<()>) {
            let received: ReceivedPromote = Arc::new(Mutex::new(Vec::new()));
            let rec_clone = Arc::clone(&received);
            let app = Router::new().route(
                "/internal/parsers/forge/promote",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let rec = Arc::clone(&rec_clone);
                    async move {
                        let tok = headers
                            .get(INTERNAL_CONTROL_TOKEN_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let tid = headers
                            .get("X-Tenant-Id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if tok.as_deref() != Some(expected_token) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "error": "missing or invalid internal token" })),
                            );
                        }
                        rec.lock().unwrap().push((tok, tid, body.clone()));
                        (
                            StatusCode::OK,
                            Json(json!({
                                "promoted": true,
                                "generation": 7,
                                "hotswap_us": 420,
                                "persisted_path": "/data/auto_parsers/tenant-alpha/melod_gw_ocsf/parser.yaml",
                                "parser_name": "melod_gw_ocsf",
                                "source_type": "melod_gw",
                                "fingerprint": body["fingerprint"],
                            })),
                        )
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), received, handle)
        }

        let (url1, rec1, h1) = spawn_mock_promote_node("sec-ctrl-tok").await;
        let (url2, rec2, h2) = spawn_mock_promote_node("sec-ctrl-tok").await;
        let urls = vec![url1, url2];

        let mut admin = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);
        admin.claims.roles.push("tenant:tenant-alpha".to_string());

        let melod_sel = || ForgeBackendSelection {
            backend: Arc::new(DeterministicBackend),
            via_melod: true,
            active_provider: Some("anthropic".to_string()),
            active_model: Some("anthropic/test-model".to_string()),
            fallback_provider: None,
            fallback_model: None,
        };

        // 1. Synth with promote=true runs meloD in-process and fans out verified YAML to BOTH nodes.
        let (st, Json(synth)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("melod_gw".to_string()),
                fingerprint: None,
                promote: true,
                provider: None,
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &urls,
            Some(melod_sel()),
            Some("sec-ctrl-tok"),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(synth["promoted"], true);
        assert_eq!(synth["via_melod"], true);
        assert_eq!(synth["tenant_id"], "tenant-alpha");
        assert_eq!(synth["fanout_nodes"], 2);
        assert_eq!(synth["promoted_nodes"], 2);
        assert_eq!(rec1.lock().unwrap().len(), 1);
        assert_eq!(rec2.lock().unwrap().len(), 1);
        assert_eq!(rec1.lock().unwrap()[0].1.as_deref(), Some("tenant-alpha"));
        assert_eq!(rec2.lock().unwrap()[0].2["tenant_id"], "tenant-alpha");

        // Audit event carries ParserRepo source, actor, parser_name, and fanout metadata.
        let client = ClientContext {
            ip_address: Some("198.51.100.10".to_string()),
            user_agent: Some("test-suite".to_string()),
            origin: None,
        };
        let audit_ev = build_forge_audit_event(&admin, &client, PARSER_FORGE_PROMOTED, &synth);
        assert_eq!(audit_ev.source, AuditSource::ParserRepo);
        assert_eq!(audit_ev.action, PARSER_FORGE_PROMOTED);
        assert_eq!(audit_ev.resource_name.as_deref(), Some("melod_gw_ocsf"));
        let details = audit_ev.details.as_ref().expect("audit details present");
        assert_eq!(details["tenant_id"], "tenant-alpha");
        assert_eq!(details["via_melod"], true);
        assert_eq!(details["promoted_nodes"], 2);

        // 2. Repair with promote=true also runs meloD in-process and fans out to BOTH nodes!
        let existing_yaml = synth["parser_yaml"].as_str().unwrap().to_string();
        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:08:00Z","client_ip":"10.20.9.5","method":"GET","host":"cdn.example.com","path":"/assets/app.js","full_url":"https://cdn.example.com/assets/app.js","status_code":200,"user_agent":"Edge/130","bytes_out":8192,"cache_status":"HIT"}"#.to_string(),
        ];
        let (st, Json(rep)) = forge_repair_inner(
            &admin,
            ParsersForgeRepairRequest {
                existing_yaml: Some(existing_yaml),
                parser_name: Some("melod_gw_ocsf".to_string()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: true,
                provider: None,
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &urls,
            Some(melod_sel()),
            Some("sec-ctrl-tok"),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep["promoted_v2"], true);
        assert_eq!(rep["via_melod"], true);
        assert_eq!(rep["fanout_nodes"], 2);
        assert_eq!(rep["promoted_nodes"], 2);
        assert_eq!(rec1.lock().unwrap().len(), 2);
        assert_eq!(rec2.lock().unwrap().len(), 2);

        // 3. Wrong internal token fails closed (503 detailing upstream 401).
        assert!(matches!(
            forge_synth_inner(
                &admin,
                ParsersForgeSynthRequest {
                    samples: http_proxy_samples(),
                    source_hint: Some("melod_gw".to_string()),
                    fingerprint: None,
                    promote: true,
                    provider: None,
                    max_rounds: Some(2),
                    log_source_id: None,
                    backparse_recent: true,
                    backparse_all_historical: false,
                },
                &urls,
                Some(melod_sel()),
                Some("wrong-token"),
            )
            .await,
            Err(ApiError::ServiceUnavailable(_))
        ));

        h1.abort();
        h2.abort();
    }

    #[test]
    fn forge_status_filters_auto_forged_parsers_and_drift_telemetry_by_tenant_and_scope() {
        let mut payload = json!({
            "auto_forged_parsers": [
                { "parser_name": "acme_fw_ocsf", "source_type": "acme_fw", "tenant_id": "tenant-a" },
                { "parser_name": "hr_payroll_ocsf", "source_type": "hr_payroll", "tenant_id": "tenant-a" },
                { "parser_name": "audit_ocsf", "source_type": "audit", "tenant_id": "tenant-a" },
                { "parser_name": "other_fw_ocsf", "source_type": "other_fw", "tenant_id": "tenant-b" }
            ],
            "drift_telemetry": [
                {
                    "parser_name": "acme_fw_ocsf",
                    "source_type": "acme_fw",
                    "tenant_id": "tenant-a",
                    "unmapped_key_spike_samples": ["public sample"]
                },
                {
                    "parser_name": "hr_payroll_ocsf",
                    "source_type": "hr_payroll",
                    "tenant_id": "tenant-a",
                    "unmapped_key_spike_samples": ["SECRET PAYROLL SAMPLE"]
                },
                {
                    "parser_name": "other_fw_ocsf",
                    "source_type": "other_fw",
                    "tenant_id": "tenant-b",
                    "unmapped_key_spike_samples": ["FOREIGN TENANT SAMPLE"]
                }
            ]
        });

        // Caller in tenant-a with hr_payroll denied (and no audit:view -> audit also denied).
        let mut auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
        auth.claims.roles.push("tenant:tenant-a".to_string());
        auth.denied_sources =
            ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let scope = auth.effective_viewer_scope();
        let tenant = derive_tenant_id(&auth);

        filter_forge_status_for_caller(&mut payload, &tenant, &scope);

        let parsers = payload["auto_forged_parsers"].as_array().unwrap();
        assert_eq!(parsers.len(), 1);
        assert_eq!(parsers[0]["parser_name"], "acme_fw_ocsf");

        let drift = payload["drift_telemetry"].as_array().unwrap();
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0]["parser_name"], "acme_fw_ocsf");
    }

    #[tokio::test]
    async fn tenant_repair_with_existing_yaml_none_routes_via_melod_and_blocks_global_override() {
        use async_trait::async_trait;
        use axum::http::HeaderMap;
        use axum::routing::post;
        use axum::Router;
        use ocsf_forge::backend::SynthesisRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct CountingMelodBackend {
            calls: AtomicUsize,
        }

        #[async_trait]
        impl SynthesisBackend for CountingMelodBackend {
            fn name(&self) -> &str {
                "melod:test-provider/test-model"
            }

            async fn synthesize(&self, req: &SynthesisRequest<'_>) -> anyhow::Result<OcsfParserIr> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                DeterministicBackend.synthesize(req).await
            }
        }

        // 1. Generate a valid baseline built-in parser.yaml and place it in a temp built-in dir.
        let tmp = tempfile::tempdir().unwrap();
        let builtin_dir = tmp.path().join("builtin_parsers");
        let parser_dir = builtin_dir.join("acme_builtin_http_ocsf");
        std::fs::create_dir_all(&parser_dir).unwrap();

        let seed_auth = auth_with_perms(&[permissions::PARSERS_CREATE]);
        let (_, Json(seed_synth)) = forge_synth_inner(
            &seed_auth,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("acme_builtin_http".to_string()),
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        let builtin_yaml = seed_synth["parser_yaml"].as_str().unwrap().to_string();
        std::fs::write(parser_dir.join("parser.yaml"), &builtin_yaml).unwrap();

        // 2. Stand up mock Multi-VM ingest nodes capturing BOTH `/promote` and `/repair` calls.
        type Captured = Arc<Mutex<Vec<(String, Option<String>, Value)>>>;
        async fn spawn_capture_node() -> (String, Captured, tokio::task::JoinHandle<()>) {
            let captured: Captured = Arc::new(Mutex::new(Vec::new()));
            let cap_promote = Arc::clone(&captured);
            let cap_repair = Arc::clone(&captured);
            let app = Router::new()
                .route(
                    "/internal/parsers/forge/promote",
                    post(move |headers: HeaderMap, Json(body): Json<Value>| {
                        let cap = Arc::clone(&cap_promote);
                        async move {
                            let tid = headers
                                .get("X-Tenant-Id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            cap.lock().unwrap().push(("promote".to_string(), tid, body.clone()));
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "promoted": true,
                                    "generation": 11,
                                    "hotswap_us": 250,
                                    "persisted_path": "/data/auto_parsers/tenant-a/acme_builtin_http_ocsf/parser.yaml",
                                    "parser_name": "acme_builtin_http_ocsf",
                                    "source_type": "acme_builtin_http",
                                    "fingerprint": body["fingerprint"],
                                })),
                            )
                        }
                    }),
                )
                .route(
                    "/internal/parsers/forge/repair",
                    post(move |headers: HeaderMap, Json(body): Json<Value>| {
                        let cap = Arc::clone(&cap_repair);
                        async move {
                            let tid = headers
                                .get("X-Tenant-Id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            cap.lock().unwrap().push(("repair".to_string(), tid, body.clone()));
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "promoted_v2": true,
                                    "parser_name": body["parser_name"],
                                    "allow_global_builtin_override": body["allow_global_builtin_override"],
                                })),
                            )
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), captured, handle)
        }

        let (url1, cap1, h1) = spawn_capture_node().await;
        let (url2, cap2, h2) = spawn_capture_node().await;
        let urls = vec![url1.clone(), url2.clone()];

        // 3. Adversarial tenant-scoped `parsers:edit` caller passes `existing_yaml: None` AND
        //    attempts `allow_global_builtin_override: true` against a built-in parser!
        let mut tenant_attacker = auth_with_perms(&[permissions::PARSERS_EDIT]);
        tenant_attacker.claims.roles.push("tenant:tenant-a".to_string());

        let counting_backend = Arc::new(CountingMelodBackend {
            calls: AtomicUsize::new(0),
        });
        let melod_sel = ForgeBackendSelection {
            backend: Arc::clone(&counting_backend) as Arc<dyn SynthesisBackend>,
            via_melod: true,
            active_provider: Some("test-provider".to_string()),
            active_model: Some("test-provider/test-model".to_string()),
            fallback_provider: None,
            fallback_model: None,
        };

        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:08:00Z","client_ip":"10.20.9.5","method":"GET","host":"cdn.example.com","path":"/assets/app.js","full_url":"https://cdn.example.com/assets/app.js","status_code":200,"user_agent":"Edge/130","bytes_out":8192,"cache_status":"HIT"}"#.to_string(),
        ];

        let (st, Json(resp)) = forge_repair_inner_with_dirs(
            &tenant_attacker,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some("acme_builtin_http_ocsf".to_string()),
                drifted_samples: drifted.clone(),
                fingerprint: None,
                promote: true,
                provider: None,
                max_rounds: Some(2),
                allow_global_builtin_override: true,
            },
            &urls,
            Some(melod_sel),
            Some("ctrl-tok"),
            &[],
            std::slice::from_ref(&builtin_dir),
        )
        .await
        .unwrap();

        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp["via_melod"], true, "existing_yaml: None must still route through meloD");
        assert_eq!(resp["promoted_v2"], true);
        assert_eq!(resp["tenant_id"], "tenant-a");
        assert_eq!(resp["allow_global_builtin_override"], false);
        assert!(
            counting_backend.calls.load(Ordering::SeqCst) >= 1,
            "MelodForgeBackend must have executed in-process synthesis (P1-3 bypass closed)"
        );

        // Both ingest nodes MUST receive `/promote` (NOT `/repair`) with tenant scope + override=false!
        for cap in [&cap1, &cap2] {
            let calls = cap.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, "promote");
            assert_eq!(calls[0].1.as_deref(), Some("tenant-a"));
            assert_eq!(calls[0].2["tenant_id"], "tenant-a");
            assert_eq!(calls[0].2["allow_global_builtin_override"], false);
        }

        // 4. Proxy fallback (unknown parser not on local disk): tenant caller STILL gets
        //    `allow_global_builtin_override: false` while an explicit unrestricted platform-global
        //    admin gets `allow_global_builtin_override: true` + global `tenant_id: null`.
        cap1.lock().unwrap().clear();
        let (st_t, _) = forge_repair_inner_with_dirs(
            &tenant_attacker,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some("remote_only_builtin_ocsf".to_string()),
                drifted_samples: drifted.clone(),
                fingerprint: None,
                promote: true,
                provider: None,
                max_rounds: Some(2),
                allow_global_builtin_override: true,
            },
            std::slice::from_ref(&url1),
            None,
            Some("ctrl-tok"),
            &[],
            &[],
        )
        .await
        .unwrap();
        assert_eq!(st_t, StatusCode::OK);
        {
            let calls = cap1.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, "repair");
            assert_eq!(calls[0].1.as_deref(), Some("tenant-a"));
            assert_eq!(calls[0].2["tenant_id"], "tenant-a");
            assert_eq!(calls[0].2["allow_global_builtin_override"], false);
        }

        // Unrestricted platform-global admin explicitly requesting global override -> allowed!
        cap1.lock().unwrap().clear();
        let mut global_admin = auth_with_perms(&[
            permissions::PARSERS_EDIT,
            permissions::SOURCE_SCOPES_VIEW_ALL,
            permissions::AUDIT_VIEW,
            permissions::DETECTIONS_VIEW,
        ]);
        global_admin.claims.roles = vec!["admin".to_string()];

        let (st_g, _) = forge_repair_inner_with_dirs(
            &global_admin,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some("remote_only_builtin_ocsf".to_string()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: true,
                provider: None,
                max_rounds: Some(2),
                allow_global_builtin_override: true,
            },
            std::slice::from_ref(&url1),
            None,
            Some("ctrl-tok"),
            &[],
            &[],
        )
        .await
        .unwrap();
        assert_eq!(st_g, StatusCode::OK);
        {
            let calls = cap1.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, "repair");
            assert_eq!(calls[0].1, None);
            assert_eq!(calls[0].2["tenant_id"], Value::Null);
            assert_eq!(calls[0].2["allow_global_builtin_override"], true);
        }

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn nan_6089_validate_in_process_enforces_sem006_from_embedded_ir() {
        use ocsf_forge::ir::{FieldBinding, TransformOp};

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("acme_api_gate3"))
            .await
            .expect("offline forge must synthesize valid HTTP parser");
        assert!(artifact.verification.passed);

        // Baseline valid parser.yaml with embedded IR passes validate_parser_yaml_in_process.
        let valid_out =
            validate_parser_yaml_in_process(&artifact.parser_yaml, &samples, None).unwrap();
        assert_eq!(valid_out["passed"], true);

        // Inject a dead SEM006 binding into embedded `ir:` while leaving VRL unchanged so
        // `device.hostname` is 100% null despite `user_agent` being populated in 100% of samples.
        let parsed = parse_parser_yaml(&artifact.parser_yaml).unwrap();
        let mut dead_ir = parsed.ir.expect("forged YAML must include embedded IR");
        dead_ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "device.hostname".to_string(),
            transform: TransformOp::Path {
                segments: vec!["user_agent".to_string()],
            },
            omit_if_empty: true,
        });
        let dead_yaml =
            ocsf_forge::vrl_compiler::render_parser_yaml(&dead_ir, &artifact.parser_vrl).unwrap();

        let dead_out = validate_parser_yaml_in_process(&dead_yaml, &samples, None).unwrap();
        assert_eq!(
            dead_out["passed"], false,
            "validate_parser_yaml_in_process MUST reject embedded IR with dead SEM006 binding: {dead_out}"
        );
        assert_eq!(dead_out["verification"]["gate4_linter_ok"], false);
        let errs = dead_out["verification"]["errors"].as_array().unwrap();
        assert!(
            errs.iter()
                .any(|e| e["code"] == "SEM006_SILENT_NULL" && e["attribute_path"] == "device.hostname"),
            "expected SEM006_SILENT_NULL on device.hostname, got: {errs:?}"
        );
    }

    // =========================================================================
    // NAN-6098 Workstream B Tests: PG-backed registry, immutable revisions,
    // rollback, disable/enable, delete, direct promote, and multi-node status/repair
    // =========================================================================

    #[derive(Default)]
    struct InMemoryForgeRegistryStore {
        parsers: tokio::sync::Mutex<BTreeMap<(String, String), ForgedParserRecord>>,
        revisions: tokio::sync::Mutex<BTreeMap<(String, String), Vec<ForgedParserRevisionItem>>>,
    }

    impl InMemoryForgeRegistryStore {
        async fn upsert_inner(
            &self,
            input: UpsertForgedParserInput<'_>,
            replace_fingerprints: bool,
        ) -> Result<ForgedParserRecord, ApiError> {
            let canonical_name = canonical_forged_parser_name(input.name)
                .unwrap_or_else(|| input.name.trim().to_ascii_lowercase());
            let mut parsers = self.parsers.lock().await;
            let mut revisions = self.revisions.lock().await;

            // P1-09: check for existing exact or canonical match, rejecting ambiguous legacy aliases.
            let matching_keys: Vec<(String, String)> = parsers
                .keys()
                .filter(|(t, n)| {
                    t == input.tenant_id
                        && canonical_forged_parser_name(n)
                            .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                            == canonical_name
                })
                .cloned()
                .collect();
            if matching_keys.len() > 1 {
                return Err(ApiError::Conflict(format!(
                    "ambiguous canonical parser alias '{}' for tenant '{}'",
                    canonical_name, input.tenant_id
                )));
            }
            let existing_key = matching_keys.into_iter().next();
            let existing = existing_key.as_ref().and_then(|k| parsers.get(k).cloned());
            if let Some(exp) = input.expected_state.as_ref() {
                check_expected_forge_row_state(exp, existing.as_ref(), &canonical_name)?;
                if let ExpectedForgeRowState::RollbackFromRevision {
                    source_revision,
                    expected_source_yaml_sha256,
                    ..
                } = exp
                {
                    let live_rev = revisions
                        .get(&(input.tenant_id.to_string(), input.name.to_string()))
                        .or_else(|| {
                            revisions
                                .iter()
                                .find(|((t, n), _)| {
                                    t == input.tenant_id
                                        && canonical_forged_parser_name(n)
                                            .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                                            == canonical_name
                                })
                                .map(|(_, v)| v)
                        })
                        .and_then(|list| list.iter().find(|r| r.revision == *source_revision));
                    let Some(live_rev) = live_rev else {
                        return Err(ApiError::NotFound(format!(
                            "rollback source revision v{source_revision} for `{canonical_name}` no longer exists"
                        )));
                    };
                    let live_sha =
                        sha256_bytes_to_hex(&yaml_content_sha256(&live_rev.yaml_body));
                    if live_sha != *expected_source_yaml_sha256 {
                        return Err(ApiError::Conflict(format!(
                            "rollback source revision v{source_revision} for `{canonical_name}` changed concurrently (e.g. GDPR scrub); retry rollback"
                        )));
                    }
                }
            }

            // P1-09: Migrate unambiguous legacy dotted alias in place when updated with canonical spelling.
            let target_key = if let Some(ref old_k) = existing_key {
                if old_k.1 != input.name && input.name == canonical_name {
                    let new_k = (input.tenant_id.to_string(), canonical_name.clone());
                    parsers.remove(old_k);
                    if let Some(old_revs) = revisions.remove(old_k) {
                        revisions.entry(new_k.clone()).or_default().extend(old_revs);
                    }
                    new_k
                } else {
                    old_k.clone()
                }
            } else {
                (input.tenant_id.to_string(), canonical_name.clone())
            };

            let rev_list = revisions.entry(target_key.clone()).or_default();
            let max_hist = rev_list.iter().map(|r| r.revision).max().unwrap_or(0);
            let max_cur = existing.as_ref().map_or(0, |e| e.current_revision);
            let next_rev = max_cur.max(max_hist) + 1;
            let now = Utc::now();

            let merged_fps = if replace_fingerprints {
                collect_bounded_fingerprints(
                    &[],
                    input.fingerprints,
                    input.fingerprint,
                    &[],
                    Some(input.yaml_body),
                )
            } else {
                collect_bounded_fingerprints(
                    existing.as_ref().map_or(&[], |e| e.fingerprints.as_slice()),
                    input.fingerprints,
                    input.fingerprint,
                    &[],
                    Some(input.yaml_body),
                )
            };
            let primary_fp = if replace_fingerprints {
                merged_fps
                    .first()
                    .cloned()
                    .or_else(|| input.fingerprint.map(str::to_owned))
            } else {
                input
                    .fingerprint
                    .map(str::to_owned)
                    .or_else(|| existing.as_ref().and_then(|e| e.fingerprint.clone()))
                    .or_else(|| merged_fps.first().cloned())
            };
            let clean_verif = sanitize_verification_json_opt(input.verification_json);

            let rec = ForgedParserRecord {
                tenant_id: input.tenant_id.to_string(),
                name: target_key.1.clone(),
                current_revision: next_rev,
                status: "active".to_string(),
                yaml_body: input.yaml_body.to_string(),
                ir_json: input.ir_json.cloned(),
                fingerprint: primary_fp,
                fingerprints: merged_fps.clone(),
                source_hint: input
                    .source_hint
                    .map(str::to_owned)
                    .or_else(|| existing.as_ref().and_then(|e| e.source_hint.clone())),
                log_source_id: input
                    .log_source_id
                    .or_else(|| existing.as_ref().and_then(|e| e.log_source_id)),
                updated_by: input.actor.map(str::to_owned),
                created_at: existing.as_ref().map_or(now, |e| e.created_at),
                updated_at: now,
                is_builtin_override: input.is_builtin_override
                    || existing.as_ref().is_some_and(|e| e.is_builtin_override),
                allow_raw_vrl: input.allow_raw_vrl,
            };
            parsers.insert(target_key, rec.clone());
            rev_list.push(ForgedParserRevisionItem {
                revision: next_rev,
                change_reason: input.change_reason.to_string(),
                created_by: input.actor.map(str::to_owned),
                created_at: now,
                yaml_body: input.yaml_body.to_string(),
                ir_json: input.ir_json.cloned(),
                fingerprints: merged_fps,
                samples_count: input.samples_count,
                verification_json: clean_verif,
                allow_raw_vrl: input.allow_raw_vrl,
            });
            Ok(rec)
        }
    }

    #[async_trait]
    impl ForgeRegistryStore for InMemoryForgeRegistryStore {
        async fn upsert_parser_revision(
            &self,
            input: UpsertForgedParserInput<'_>,
        ) -> Result<ForgedParserRecord, ApiError> {
            self.upsert_inner(input, false).await
        }

        async fn upsert_parser_revision_exact_fingerprints(
            &self,
            input: UpsertForgedParserInput<'_>,
        ) -> Result<ForgedParserRecord, ApiError> {
            self.upsert_inner(input, true).await
        }

        async fn list_parsers(
            &self,
            tenant_id: &str,
        ) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
            let parsers = self.parsers.lock().await;
            let mut out: Vec<PersistedForgedParserSummary> = parsers
                .values()
                .filter(|r| r.tenant_id == tenant_id)
                .map(|r| PersistedForgedParserSummary {
                    name: r.name.clone(),
                    parser_name: r.name.clone(),
                    tenant_id: r.tenant_id.clone(),
                    current_revision: r.current_revision,
                    status: r.status.clone(),
                    fingerprint: r.fingerprint.clone(),
                    source_hint: r.source_hint.clone(),
                    log_source_id: r.log_source_id.map(|id| {
                        nanosiem_core::typeid::encode(
                            nanosiem_core::typeid::log_source::PREFIX,
                            &id,
                        )
                    }),
                    updated_by: r.updated_by.clone(),
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                })
                .collect();
            out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(a.name.cmp(&b.name)));
            Ok(out)
        }

        async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
            let parsers = self.parsers.lock().await;
            let mut out: Vec<ForgedParserRecord> = parsers.values().cloned().collect();
            out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id).then(a.name.cmp(&b.name)));
            Ok(out)
        }

        async fn get_parser(
            &self,
            tenant_id: &str,
            name: &str,
        ) -> Result<Option<ForgedParserRecord>, ApiError> {
            let parsers = self.parsers.lock().await;
            if let Some(exact) = parsers.get(&(tenant_id.to_string(), name.to_string())) {
                return Ok(Some(exact.clone()));
            }
            let canonical = canonical_forged_parser_name(name)
                .unwrap_or_else(|| name.trim().to_ascii_lowercase());
            let mut matches: Vec<&ForgedParserRecord> = parsers
                .values()
                .filter(|r| {
                    r.tenant_id == tenant_id
                        && canonical_forged_parser_name(&r.name)
                            .unwrap_or_else(|| r.name.trim().to_ascii_lowercase())
                            == canonical
                })
                .collect();
            if matches.len() > 1 {
                return Err(ApiError::Conflict(format!(
                    "ambiguous canonical parser alias '{}' for tenant '{}'",
                    canonical, tenant_id
                )));
            }
            Ok(matches.pop().cloned())
        }

        async fn list_revisions(
            &self,
            tenant_id: &str,
            parser_name: &str,
        ) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
            let revisions = self.revisions.lock().await;
            let canonical = canonical_forged_parser_name(parser_name)
                .unwrap_or_else(|| parser_name.trim().to_ascii_lowercase());
            let mut out = revisions
                .get(&(tenant_id.to_string(), parser_name.to_string()))
                .or_else(|| {
                    revisions
                        .iter()
                        .find(|((t, n), _)| {
                            t == tenant_id
                                && canonical_forged_parser_name(n)
                                    .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                                    == canonical
                        })
                        .map(|(_, v)| v)
                })
                .cloned()
                .unwrap_or_default();
            out.sort_by(|a, b| b.revision.cmp(&a.revision));
            Ok(out)
        }

        async fn get_revision(
            &self,
            tenant_id: &str,
            parser_name: &str,
            revision: i32,
        ) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
            let revisions = self.revisions.lock().await;
            let canonical = canonical_forged_parser_name(parser_name)
                .unwrap_or_else(|| parser_name.trim().to_ascii_lowercase());
            Ok(revisions
                .get(&(tenant_id.to_string(), parser_name.to_string()))
                .or_else(|| {
                    revisions
                        .iter()
                        .find(|((t, n), _)| {
                            t == tenant_id
                                && canonical_forged_parser_name(n)
                                    .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                                    == canonical
                        })
                        .map(|(_, v)| v)
                })
                .and_then(|list| list.iter().find(|r| r.revision == revision).cloned()))
        }

        async fn set_status(
            &self,
            tenant_id: &str,
            name: &str,
            status: &str,
            actor: Option<&str>,
        ) -> Result<Option<ForgedParserRecord>, ApiError> {
            let mut parsers = self.parsers.lock().await;
            let canonical = canonical_forged_parser_name(name)
                .unwrap_or_else(|| name.trim().to_ascii_lowercase());
            let key = if parsers.contains_key(&(tenant_id.to_string(), name.to_string())) {
                (tenant_id.to_string(), name.to_string())
            } else if let Some(k) = parsers
                .keys()
                .find(|(t, n)| {
                    t == tenant_id
                        && canonical_forged_parser_name(n)
                            .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                            == canonical
                })
                .cloned()
            {
                k
            } else {
                return Ok(None);
            };
            let Some(rec) = parsers.get_mut(&key) else {
                return Ok(None);
            };
            rec.status = status.to_string();
            rec.updated_by = actor.map(str::to_owned);
            rec.updated_at = Utc::now();
            Ok(Some(rec.clone()))
        }

        async fn delete_parser(
            &self,
            tenant_id: &str,
            name: &str,
            actor: Option<&str>,
            reason: &str,
        ) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
            let mut parsers = self.parsers.lock().await;
            let mut revisions = self.revisions.lock().await;
            let canonical = canonical_forged_parser_name(name)
                .unwrap_or_else(|| name.trim().to_ascii_lowercase());
            let key = if parsers.contains_key(&(tenant_id.to_string(), name.to_string())) {
                (tenant_id.to_string(), name.to_string())
            } else if let Some(k) = parsers
                .keys()
                .find(|(t, n)| {
                    t == tenant_id
                        && canonical_forged_parser_name(n)
                            .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                            == canonical
                })
                .cloned()
            {
                k
            } else {
                return Ok(None);
            };
            let Some(existing) = parsers.remove(&key) else {
                return Ok(None);
            };
            let deleted_name = key.1.clone();
            let rev_list = revisions.entry(key).or_default();
            let max_hist = rev_list.iter().map(|r| r.revision).max().unwrap_or(0);
            let archived_rev = existing.current_revision.max(max_hist) + 1;
            rev_list.push(ForgedParserRevisionItem {
                revision: archived_rev,
                change_reason: format!("{reason} (archived from v{})", existing.current_revision),
                created_by: actor.map(str::to_owned),
                created_at: Utc::now(),
                yaml_body: existing.yaml_body,
                ir_json: existing.ir_json,
                fingerprints: existing.fingerprints,
                samples_count: None,
                verification_json: None,
                allow_raw_vrl: existing.allow_raw_vrl,
            });
            Ok(Some(DeletedForgedParserRecord {
                tenant_id: tenant_id.to_string(),
                name: deleted_name,
                previous_revision: existing.current_revision,
                archived_revision: archived_rev,
            }))
        }

        async fn revert_uncommitted_promotion(
            &self,
            tenant_id: &str,
            name: &str,
            aborted_revision: i32,
            expected_aborted_yaml: Option<&str>,
            prior: Option<&ForgedParserRecord>,
        ) -> Result<(), ApiError> {
            let canonical = canonical_forged_parser_name(name)
                .unwrap_or_else(|| name.trim().to_ascii_lowercase());
            let mut parsers = self.parsers.lock().await;
            let mut revisions = self.revisions.lock().await;
            let key = if parsers.contains_key(&(tenant_id.to_string(), name.to_string()))
                || revisions.contains_key(&(tenant_id.to_string(), name.to_string()))
            {
                (tenant_id.to_string(), name.to_string())
            } else {
                parsers
                    .keys()
                    .chain(revisions.keys())
                    .find(|(t, n)| {
                        t == tenant_id
                            && canonical_forged_parser_name(n)
                                .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                                == canonical
                    })
                    .cloned()
                    .unwrap_or_else(|| (tenant_id.to_string(), canonical))
            };
            // P1-08: Verify `(current_revision == aborted_revision && status == 'active' &&
            // yaml_body == expected_aborted_yaml)` BEFORE touching revision history or `parsers`!
            let Some(cur) = parsers.get(&key) else {
                return Ok(());
            };
            if cur.current_revision != aborted_revision
                || !cur.status.eq_ignore_ascii_case("active")
                || expected_aborted_yaml.is_some_and(|exp| cur.yaml_body != exp)
            {
                return Ok(());
            }
            if let Some(rev_list) = revisions.get_mut(&key) {
                rev_list.retain(|r| r.revision != aborted_revision);
            }
            if let Some(prev) = prior {
                parsers.insert(key, prev.clone());
            } else {
                parsers.remove(&key);
            }
            Ok(())
        }

        async fn link_log_source_id(
            &self,
            tenant_id: &str,
            name: &str,
            log_source_id: Uuid,
        ) -> Result<(), ApiError> {
            let canonical = canonical_forged_parser_name(name)
                .unwrap_or_else(|| name.trim().to_ascii_lowercase());
            let mut parsers = self.parsers.lock().await;
            let key = if parsers.contains_key(&(tenant_id.to_string(), name.to_string())) {
                Some((tenant_id.to_string(), name.to_string()))
            } else {
                parsers
                    .keys()
                    .find(|(t, n)| {
                        t == tenant_id
                            && canonical_forged_parser_name(n)
                                .unwrap_or_else(|| n.trim().to_ascii_lowercase())
                                == canonical
                    })
                    .cloned()
            };
            if let Some(k) = key {
                if let Some(rec) = parsers.get_mut(&k) {
                    rec.log_source_id = Some(log_source_id);
                    rec.updated_at = Utc::now();
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn nan_6098_multi_node_status_merges_drift_and_quarantine_with_tenant_isolation() {
        use axum::routing::get;
        use axum::Router;

        async fn spawn_status_node(payload: Value) -> (String, tokio::task::JoinHandle<()>) {
            let app = Router::new().route(
                "/internal/parsers/forge/status",
                get(move || {
                    let body = payload.clone();
                    async move { (StatusCode::OK, Json(body)) }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (format!("http://{addr}"), handle)
        }

        let node1_payload = json!({
            "active_backend": "deterministic-offline",
            "ocsf_version": "1.10.0",
            "registry_generation": 3,
            "total_parsers_loaded": 42,
            "quarantined_fingerprints": 2,
            "quarantined_events": 110,
            "quarantined_entries": [
                {
                    "fingerprint": "fp:shared",
                    "tenant_id": "tenant-a",
                    "event_count": 30,
                    "first_seen_ms": 1_700_000_000_000u64,
                    "last_seen_ms": 1_700_000_050_000u64,
                    "source_hint": "acme_fw",
                    "sample_lines": ["{\"k\":\"sample-1\"}", "{\"k\":\"shared-sample\"}"]
                },
                {
                    "fingerprint": "fp:foreign",
                    "tenant_id": "tenant-b",
                    "event_count": 80,
                    "sample_lines": ["{\"secret\":\"tenant-b-only\"}"]
                }
            ],
            "auto_forged_parsers": [
                {
                    "parser_name": "acme_http_ocsf",
                    "source_type": "acme_http",
                    "tenant_id": "tenant-a",
                    "revision": 1,
                    "fingerprints": ["fp:http:1"],
                    "backend_used": "offline",
                    "updated_at_ms": 1_700_000_010_000u64,
                    "yaml_bytes": 1000,
                    "ocsf_version": "1.10.0"
                }
            ],
            "drift_telemetry": [
                {
                    "parser_name": "acme_http_ocsf",
                    "tenant_scope": "tenant-a",
                    "auto_forged": true,
                    "total_events": 100,
                    "base_event_fallbacks": 2,
                    "unmapped_key_spike_events": 5,
                    "fallback_ratio": 0.02,
                    "unmapped_spike_ratio": 0.05,
                    "last_seen_ms": 1_700_000_010_000u64,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": ["base_k1"],
                    "novel_unmapped_keys": ["novel_a"],
                    "unmapped_key_spike_samples": ["{\"novel_a\":1}"]
                },
                {
                    "parser_name": "quiet_single_key_ocsf",
                    "tenant_scope": "tenant-a",
                    "auto_forged": true,
                    "total_events": 100,
                    "base_event_fallbacks": 0,
                    "unmapped_key_spike_events": 1,
                    "fallback_ratio": 0.0,
                    "unmapped_spike_ratio": 0.01,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": [],
                    "novel_unmapped_keys": ["one_stray_key"],
                    "unmapped_key_spike_samples": ["{\"one_stray_key\":1}"]
                },
                {
                    "parser_name": "foreign_parser_ocsf",
                    "tenant_scope": "tenant-b",
                    "auto_forged": true,
                    "total_events": 500,
                    "base_event_fallbacks": 250,
                    "unmapped_key_spike_events": 250,
                    "fallback_ratio": 0.5,
                    "unmapped_spike_ratio": 0.5,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": [],
                    "novel_unmapped_keys": ["secret_key"],
                    "unmapped_key_spike_samples": ["{\"secret_key\":1}"]
                }
            ]
        });

        let node2_payload = json!({
            "active_backend": "deterministic-offline",
            "ocsf_version": "1.10.0",
            "registry_generation": 5,
            "total_parsers_loaded": 43,
            "quarantined_fingerprints": 2,
            "quarantined_events": 65,
            "quarantined_entries": [
                {
                    "fingerprint": "fp:shared",
                    "tenant_id": "tenant-a",
                    "source_hint": "acme_fw",
                    "event_count": 45,
                    "first_seen_ms": 1_699_999_000_000u64,
                    "last_seen_ms": 1_700_000_099_000u64,
                    "sample_lines": ["{\"k\":\"shared-sample\"}", "{\"k\":\"sample-2\"}"]
                },
                {
                    "fingerprint": "fp:node2-only",
                    "tenant_id": "tenant-a",
                    "event_count": 20,
                    "source_hint": "node2_vpn",
                    "sample_lines": ["{\"vpn\":true}"]
                }
            ],
            "auto_forged_parsers": [
                {
                    "parser_name": "acme_http_ocsf",
                    "source_type": "acme_http",
                    "tenant_id": "tenant-a",
                    "revision": 2,
                    "fingerprints": ["fp:http:2"],
                    "backend_used": "offline",
                    "updated_at_ms": 1_700_000_050_000u64,
                    "yaml_bytes": 1100,
                    "ocsf_version": "1.10.0"
                }
            ],
            "drift_telemetry": [
                {
                    "parser_name": "acme_http_ocsf",
                    "tenant_scope": "tenant-a",
                    "auto_forged": true,
                    "total_events": 200,
                    "base_event_fallbacks": 40,
                    "unmapped_key_spike_events": 70,
                    "fallback_ratio": 0.20,
                    "unmapped_spike_ratio": 0.35,
                    "last_seen_ms": 1_700_000_099_000u64,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": ["base_k2"],
                    "novel_unmapped_keys": ["novel_b"],
                    "unmapped_key_spike_samples": ["{\"novel_b\":2}"]
                }
            ]
        });

        let (u1, h1) = spawn_status_node(node1_payload).await;
        let (u2, h2) = spawn_status_node(node2_payload).await;

        let store = InMemoryForgeRegistryStore::default();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-a",
                name: "acme_http_ocsf",
                yaml_body: "name: acme_http_ocsf\nparser_vrl: '. = {}'",
                ir_json: None,
                fingerprint: Some("fp:http:1"),
                source_hint: Some("acme_http"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("user-a"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-a",
                name: "disabled_vpn_ocsf",
                yaml_body: "name: disabled_vpn_ocsf\nparser_vrl: '. = {}'",
                ir_json: None,
                fingerprint: None,
                source_hint: Some("vpn"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("user-a"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        store
            .set_status("tenant-a", "disabled_vpn_ocsf", "disabled", Some("user-a"))
            .await
            .unwrap();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-b",
                name: "foreign_pg_ocsf",
                yaml_body: "name: foreign_pg_ocsf\nparser_vrl: '. = {}'",
                ir_json: None,
                fingerprint: None,
                source_hint: None,
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("user-b"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();

        let mut auth_a = auth_with_perms(&[permissions::PARSERS_VIEW]);
        auth_a.claims.roles.push("tenant:tenant-a".to_string());

        let (st, Json(body)) = forge_status_inner_with_store(
            &auth_a,
            &[u1, u2],
            Some(ForgeBackendSelection::offline()),
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["ingest_nodes_configured"], 2);
        assert_eq!(body["ingest_nodes_healthy"], 2);
        assert_eq!(body["registry_generation"], 5);
        assert_eq!(body["total_parsers_loaded"], 43);

        // Quarantined entries merged by (tenant_id, fingerprint) and strictly tenant-a only!
        assert_eq!(body["quarantined_fingerprints"], 2);
        assert_eq!(body["quarantined_events"], 95); // 30+45 + 20; tenant-b's 80 excluded!
        let q = body["quarantined_entries"].as_array().unwrap();
        assert_eq!(q.len(), 2);
        let shared = q.iter().find(|e| e["fingerprint"] == "fp:shared").unwrap();
        assert_eq!(shared["event_count"], 75);
        assert_eq!(shared["first_seen_ms"], 1_699_999_000_000u64);
        assert_eq!(shared["last_seen_ms"], 1_700_000_099_000u64);
        assert_eq!(shared["sample_lines"].as_array().unwrap().len(), 3);
        assert!(q.iter().all(|e| e["tenant_id"] == "tenant-a"));

        // Drift telemetry merged across both nodes, tenant-b filtered out, DriftPolicy applied!
        let drift = body["drift_telemetry"].as_array().unwrap();
        assert_eq!(drift.len(), 2);
        let acme = drift.iter().find(|d| d["parser_name"] == "acme_http_ocsf").unwrap();
        assert_eq!(acme["total_events"], 300);
        assert_eq!(acme["base_event_fallbacks"], 42);
        assert_eq!(acme["unmapped_key_spike_events"], 75);
        assert_eq!(acme["fallback_ratio"], 0.20);
        assert_eq!(acme["unmapped_spike_ratio"], 0.35);
        assert_eq!(acme["drift_ratio"], 0.35);
        assert_eq!(acme["last_seen_ms"], 1_700_000_099_000u64);
        assert_eq!(acme["is_drifted"], true);
        let novel: Vec<&str> = acme["novel_unmapped_keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(novel, vec!["novel_a", "novel_b"]);
        assert_eq!(acme["unmapped_key_spike_samples"].as_array().unwrap().len(), 2);

        // Single stray novel key with 1% spike ratio MUST NOT flag is_drifted!
        let quiet = drift
            .iter()
            .find(|d| d["parser_name"] == "quiet_single_key_ocsf")
            .unwrap();
        assert_eq!(quiet["is_drifted"], false);

        // Persisted PG parsers returned for tenant-a only (showing both active & disabled).
        let persisted = body["persisted_parsers"].as_array().unwrap();
        assert_eq!(persisted.len(), 2);
        assert!(persisted.iter().all(|p| p["tenant_id"] == "tenant-a"));
        assert!(persisted
            .iter()
            .any(|p| p["name"] == "disabled_vpn_ocsf" && p["status"] == "disabled"));

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn nan_6098_multi_node_repair_collects_samples_from_node2_when_node1_has_none() {
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::Mutex;

        // First synthesize a valid v1 parser YAML and persist it into the store.
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&http_proxy_samples(), Some("edge_multinode"))
            .await
            .unwrap();
        assert!(artifact.verification.passed);
        let parser_name = artifact.parser_name.clone();

        let store = InMemoryForgeRegistryStore::default();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-m",
                name: &parser_name,
                yaml_body: &artifact.parser_yaml,
                ir_json: extract_ir_json_from_yaml(&artifact.parser_yaml).as_ref(),
                fingerprint: Some("fp:v1"),
                source_hint: Some("edge_multinode"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();

        let drifted_sample_node2 = r#"{"timestamp":"2026-11-20T12:09:00Z","client_ip":"10.20.9.9","method":"GET","host":"edge2.example.com","path":"/v2/ping","full_url":"https://edge2.example.com/v2/ping","status_code":200,"user_agent":"Edge/2","bytes_out":256,"edge_pop":"lhr-01"}"#;

        let promoted_node1 = Arc::new(Mutex::new(0usize));
        let promoted_node2 = Arc::new(Mutex::new(0usize));

        // Node 1 has ZERO buffered drift samples, accepts /promote.
        let p1_clone = Arc::clone(&promoted_node1);
        let pname1 = parser_name.clone();
        let app1 = Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move || {
                    let pname = pname1.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "drift_telemetry": [{
                                    "parser_name": pname,
                                    "tenant_scope": "tenant-m",
                                    "unmapped_key_spike_samples": []
                                }]
                            })),
                        )
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move |Json(body): Json<Value>| {
                    let c = Arc::clone(&p1_clone);
                    async move {
                        *c.lock().unwrap() += 1;
                        (
                            StatusCode::OK,
                            Json(json!({
                                "promoted": true,
                                "generation": 8,
                                "hotswap_us": 200,
                                "parser_name": body["source_hint"],
                            })),
                        )
                    }
                }),
            );
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u1 = format!("http://{}", l1.local_addr().unwrap());
        let h1 = tokio::spawn(async move {
            let _ = axum::serve(l1, app1).await;
        });

        // Node 2 HAS the buffered drifted sample AND accepts /promote.
        let p2_clone = Arc::clone(&promoted_node2);
        let pname2 = parser_name.clone();
        let app2 = Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move || {
                    let pname = pname2.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "drift_telemetry": [{
                                    "parser_name": pname,
                                    "tenant_scope": "tenant-m",
                                    "unmapped_key_spike_samples": [drifted_sample_node2]
                                }]
                            })),
                        )
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move |Json(body): Json<Value>| {
                    let c = Arc::clone(&p2_clone);
                    async move {
                        *c.lock().unwrap() += 1;
                        (
                            StatusCode::OK,
                            Json(json!({
                                "promoted": true,
                                "generation": 9,
                                "hotswap_us": 210,
                                "parser_name": body["source_hint"],
                            })),
                        )
                    }
                }),
            );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u2 = format!("http://{}", l2.local_addr().unwrap());
        let h2 = tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });

        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push("tenant:tenant-m".to_string());

        // Caller omits BOTH `existing_yaml` (resolved from PG!) AND `drifted_samples` (collected from Node 2!).
        let (st, Json(rep)) = forge_repair_inner_with_store(
            &editor,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some(parser_name.clone()),
                drifted_samples: vec![],
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &[u1.clone(), u2.clone()],
            None,
            None,
            &[],
            &[],
            Some(&store),
        )
        .await
        .unwrap();

        assert_eq!(st, StatusCode::OK);
        assert_eq!(rep["promoted_v2"], true);
        assert_eq!(rep["persisted"], true);
        assert_eq!(rep["revision"], 2);
        assert_eq!(rep["sync_complete"], true);
        assert_eq!(rep["synced_nodes"].as_array().unwrap().len(), 2);
        assert_eq!(rep["failed_nodes"].as_array().unwrap().len(), 0);
        assert_eq!(*promoted_node1.lock().unwrap(), 1);
        assert_eq!(*promoted_node2.lock().unwrap(), 1);

        let revs = store.list_revisions("tenant-m", &parser_name).await.unwrap();
        assert_eq!(revs.len(), 2);
        assert_eq!(revs[0].revision, 2);
        assert_eq!(revs[0].change_reason, "drift repair");

        h1.abort();
        h2.abort();
    }

    /// Wave 6C (R2 B4): the proxied repair (parser only known to the nodes) is Postgres-first.
    /// The primary repairs without promoting, the revision is in Postgres before any node is
    /// promoted, and a failed node reverts Postgres; with no prior revision the synced node cannot
    /// be rolled back from here and the response says so (`compensated: false`).
    #[tokio::test]
    async fn w6c_b4_proxied_repair_is_postgres_first_and_reports_compensation_honestly() {
        use axum::routing::post;
        use axum::Router;
        use std::sync::Mutex;
        let parser_name = "w6c_b4_live_only".to_string();
        let run = |node2_ok: bool| {
            let parser_name = parser_name.clone();
            async move {
                let store = Arc::new(InMemoryForgeRegistryStore::default());
                let repair_promote_flag = Arc::new(Mutex::new(None::<Value>));
                let pg_rows_at_promote = Arc::new(Mutex::new(Vec::<usize>::new()));
                let promotes = Arc::new(Mutex::new(Vec::<String>::new()));

                #[allow(clippy::too_many_arguments)]
                async fn spawn_node(
                    name: &'static str,
                    ok: bool,
                    primary: bool,
                    store: Arc<InMemoryForgeRegistryStore>,
                    flag: Arc<Mutex<Option<Value>>>,
                    seen: Arc<Mutex<Vec<usize>>>,
                    promotes: Arc<Mutex<Vec<String>>>,
                    parser_name: String,
                ) -> (String, tokio::task::JoinHandle<()>) {
                    let pname = parser_name.clone();
                    let mut app = Router::new().route(
                        "/internal/parsers/forge/promote",
                        post(move |Json(body): Json<Value>| {
                            let store = Arc::clone(&store);
                            let seen = Arc::clone(&seen);
                            let promotes = Arc::clone(&promotes);
                            let pname = pname.clone();
                            async move {
                                let n = store.list_revisions("tenant-m", &pname).await.map(|r| r.len()).unwrap_or(0);
                                seen.lock().unwrap().push(n);
                                promotes.lock().unwrap().push(name.to_string());
                                if ok {
                                    (StatusCode::OK, Json(json!({ "promoted": true, "generation": 3, "hotswap_us": 10, "parser_name": body["source_hint"] })))
                                } else {
                                    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "node down" })))
                                }
                            }
                        }),
                    );
                    if primary {
                        let pname = parser_name.clone();
                        app = app.route(
                            "/internal/parsers/forge/repair",
                            post(move |Json(body): Json<Value>| {
                                let flag = Arc::clone(&flag);
                                let pname = pname.clone();
                                async move {
                                    *flag.lock().unwrap() = Some(body["promote"].clone());
                                    (StatusCode::OK, Json(json!({
                                        "parser_name": pname,
                                        "drift_detected": true,
                                        "repair_attempted": true,
                                        "promotion_allowed": true,
                                        "promoted_v2": false,
                                        "v1_kept_live": true,
                                        "repaired_yaml": "name: w6c_b4_live_only\nparser_vrl: '.x = 1'\n",
                                        "golden_total": 2,
                                        "golden_passed": 2,
                                    })))
                                }
                            }),
                        );
                    }
                    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let u = format!("http://{}", l.local_addr().unwrap());
                    let h = tokio::spawn(async move {
                        let _ = axum::serve(l, app).await;
                    });
                    (u, h)
                }
                let (u1, h1) = spawn_node("node1", true, true, Arc::clone(&store), Arc::clone(&repair_promote_flag), Arc::clone(&pg_rows_at_promote), Arc::clone(&promotes), parser_name.clone()).await;
                let (u2, h2) = spawn_node("node2", node2_ok, false, Arc::clone(&store), Arc::clone(&repair_promote_flag), Arc::clone(&pg_rows_at_promote), Arc::clone(&promotes), parser_name.clone()).await;
                let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
                editor.claims.roles.push("tenant:tenant-m".to_string());
                let (st, Json(rep)) = forge_repair_inner_with_store(
                    &editor,
                    ParsersForgeRepairRequest {
                        existing_yaml: None,
                        parser_name: Some(parser_name.clone()),
                        drifted_samples: vec![r#"{"msg":"drifted"}"#.to_string()],
                        fingerprint: None,
                        promote: true,
                        provider: Some("offline".to_string()),
                        max_rounds: Some(1),
                        allow_global_builtin_override: false,
                    },
                    &[u1, u2],
                    None,
                    None,
                    &[],
                    &[],
                    Some(store.as_ref()),
                )
                .await
                .unwrap();
                let revs = store.list_revisions("tenant-m", &parser_name).await.unwrap_or_default().len();
                let parser_row = store.get_parser("tenant-m", &parser_name).await.unwrap();
                h1.abort();
                h2.abort();
                let flag = repair_promote_flag.lock().unwrap().clone();
                let seen = pg_rows_at_promote.lock().unwrap().clone();
                let promotes = promotes.lock().unwrap().clone();
                (st, rep, revs, parser_row.map(|r| r.status), flag, seen, promotes)
            }
        };

        // All nodes accept.
        let (st, rep, revs, _row, flag, seen, promotes) = run(true).await;
        assert_eq!(flag, Some(json!(false)), "the primary repairs without promoting");
        assert_eq!(st, StatusCode::OK, "{rep}");
        assert_eq!(rep["promoted_v2"], true);
        assert_eq!(rep["persisted"], true);
        assert_eq!(rep["sync_complete"], true);
        assert_eq!(revs, 1);
        assert_eq!(promotes.len(), 2, "every node, primary included, is promoted by the fan-out");
        assert!(seen.iter().all(|n| *n == 1), "Postgres held the revision before each node promote: {seen:?}");

        // Node 2 fails: Postgres reverted; node 1 cannot be rolled back (no prior revision).
        let (st, rep, _revs, row, _flag, seen, _promotes) = run(false).await;
        assert_eq!(st, StatusCode::BAD_GATEWAY, "{rep}");
        assert_eq!(rep["promoted_v2"], false);
        assert_eq!(rep["persisted"], false);
        assert_eq!(rep["compensated"], false);
        assert_eq!(rep["sync_complete"], false);
        assert_eq!(rep["nodes_left_on_v2"].as_array().unwrap().len(), 1);
        assert!(seen.iter().all(|n| *n == 1), "{seen:?}");
        assert!(
            row.is_none() || row.as_deref() == Some("disabled"),
            "the Postgres revision is reverted (or the row disabled): {row:?}"
        );
    }

    #[tokio::test]
    async fn nan_6098_direct_promote_enforces_gate3_without_llm_and_handles_partial_fanout() {
        use axum::routing::post;
        use axum::Router;
        use ocsf_forge::ir::{FieldBinding, TransformOp};

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("direct_prom"))
            .await
            .expect("offline forge must produce valid HTTP parser");
        assert!(artifact.verification.passed);

        // Build a parser YAML whose embedded `ir:` triggers Gate 3/4 SEM006_SILENT_NULL.
        let parsed = parse_parser_yaml(&artifact.parser_yaml).unwrap();
        let mut dead_ir = parsed.ir.expect("embedded IR present");
        dead_ir.router.branches[0].bindings.push(FieldBinding {
            target_path: "device.hostname".to_string(),
            transform: TransformOp::Path {
                segments: vec!["user_agent".to_string()],
            },
            omit_if_empty: true,
        });
        let bad_yaml =
            ocsf_forge::vrl_compiler::render_parser_yaml(&dead_ir, &artifact.parser_vrl).unwrap();

        let store = InMemoryForgeRegistryStore::default();
        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push("tenant:tenant-p".to_string());

        // 1. Direct promote with bad embedded IR MUST reject 422 and persist NOTHING.
        let (st_bad, Json(bad_body)) = forge_promote_inner_with_store(
            &editor,
            ParsersForgePromoteRequest {
                yaml: bad_yaml,
                source_hint: Some("direct_prom".to_string()),
                fingerprint: Some("fp:direct:1".to_string()),
                change_reason: Some("edited bad binding".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st_bad, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(bad_body["promoted"], false);
        assert_eq!(bad_body["persisted"], false);
        assert_eq!(bad_body["verification"]["gate4_linter_ok"], false);
        assert!(store.list_parsers("tenant-p").await.unwrap().is_empty());

        // 2. B4 Atomic PG-first promote against 1 healthy node + 1 failing (503) node:
        //    persists to PG FIRST, detects fan-out failure on node 2, reverts PG revision &
        //    compensates node 1, and returns 502 with promoted=false, persisted=false!
        let ok_deletes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ok_deletes_cl = Arc::clone(&ok_deletes);
        let ok_app = Router::new()
            .route(
                "/internal/parsers/forge/promote",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "promoted": true,
                            "generation": 4,
                            "hotswap_us": 180,
                            "parser_name": "direct_prom_ocsf",
                            "source_type": "direct_prom"
                        })),
                    )
                }),
            )
            .route(
                "/internal/parsers/forge/{name}",
                axum::routing::delete(move || {
                    let c = Arc::clone(&ok_deletes_cl);
                    async move {
                        c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "deleted": true })))
                    }
                }),
            );
        let l_ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_ok = format!("http://{}", l_ok.local_addr().unwrap());
        let h_ok = tokio::spawn(async move {
            let _ = axum::serve(l_ok, ok_app).await;
        });

        let fail_app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "node restarting" })),
                )
            }),
        );
        let l_fail = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_fail = format!("http://{}", l_fail.local_addr().unwrap());
        let h_fail = tokio::spawn(async move {
            let _ = axum::serve(l_fail, fail_app).await;
        });

        let (st_partial, Json(partial_body)) = forge_promote_inner_with_store(
            &editor,
            ParsersForgePromoteRequest {
                yaml: artifact.parser_yaml.clone(),
                source_hint: Some("direct_prom".to_string()),
                fingerprint: Some("fp:direct:1".to_string()),
                change_reason: Some("manual operator edit".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[u_ok.clone(), u_fail.clone()],
            None,
            Some(&store),
        )
        .await
        .unwrap();

        assert_eq!(st_partial, StatusCode::BAD_GATEWAY);
        assert_eq!(partial_body["promoted"], false);
        assert_eq!(partial_body["persisted"], false);
        assert_eq!(partial_body["compensated"], true);
        assert_eq!(partial_body["sync_complete"], false);
        assert_eq!(partial_body["synced_nodes"], json!([u_ok]));
        let failed = partial_body["failed_nodes"].as_array().unwrap();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0]["node"], u_fail);
        assert_eq!(failed[0]["status"], 503);
        // PG was reverted cleanly and synced node 1 received compensating DELETE!
        assert!(
            store.get_parser("tenant-p", &artifact.parser_name).await.unwrap().is_none(),
            "failed partial fan-out must revert uncommitted PG row"
        );
        assert_eq!(
            ok_deletes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "synced node 1 must receive compensating rollback delete"
        );

        // 3. Direct promote against healthy node succeeds with 200 OK and persists v1 with IR JSON.
        let (st_ok, Json(ok_body)) = forge_promote_inner_with_store(
            &editor,
            ParsersForgePromoteRequest {
                yaml: artifact.parser_yaml.clone(),
                source_hint: Some("direct_prom".to_string()),
                fingerprint: Some("fp:direct:1".to_string()),
                change_reason: Some("manual operator edit".to_string()),
                samples,
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&u_ok),
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(ok_body["promoted"], true);
        assert_eq!(ok_body["persisted"], true);
        assert_eq!(ok_body["revision"], 1);
        assert_eq!(ok_body["backend_used"], "direct_promote");
        assert_eq!(ok_body["via_melod"], false);
        assert_eq!(ok_body["sync_complete"], true);
        assert_eq!(ok_body["synced_nodes"], json!([u_ok]));
        let stored = store
            .get_parser("tenant-p", &artifact.parser_name)
            .await
            .unwrap()
            .expect("persisted in PG store");
        assert_eq!(stored.current_revision, 1);
        assert!(stored.ir_json.is_some());

        h_ok.abort();
        h_fail.abort();
    }

    #[tokio::test]
    async fn ingest_422_rejection_does_not_persist_orphaned_row_to_postgres() {
        use axum::routing::post;
        use axum::Router;

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("collision_test"))
            .await
            .expect("offline forge must produce valid HTTP parser");
        assert!(artifact.verification.passed);

        let reject_app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "promoted": false,
                        "rejection_reason": "source_type `syslog` collides with built-in parser `syslog_ocsf`"
                    })),
                )
            }),
        );
        let l_rej = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_rej = format!("http://{}", l_rej.local_addr().unwrap());
        let h_rej = tokio::spawn(async move {
            let _ = axum::serve(l_rej, reject_app).await;
        });

        let store = InMemoryForgeRegistryStore::default();
        let ls_store = InMemoryLogSourceStore::default();
        let draft_ls = draft_log_source_fixture(
            "Collision Test Source",
            "splunk_hec",
            Some(vec!["collision_test"]),
        );
        let draft_id = draft_ls.id;
        let draft_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_id,
        );
        ls_store.insert(draft_ls);

        let mut editor = auth_with_perms(&[
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
            permissions::LOG_SOURCES_EDIT,
        ]);
        editor.claims.roles.push("tenant:tenant-422".to_string());

        // 1. Direct promote rejected 422 by ingest MUST leave Postgres empty & draft untouched.
        let (st_prom, Json(prom_body)) = forge_promote_inner_with_stores(
            &editor,
            ParsersForgePromoteRequest {
                yaml: artifact.parser_yaml.clone(),
                source_hint: Some("collision_test".to_string()),
                fingerprint: Some("fp:422:1".to_string()),
                change_reason: Some("direct promote rejected by ingest".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: Some(draft_typeid.clone()),
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&u_rej),
            None,
            Some(&store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_prom, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(prom_body["promoted"], false);
        assert_eq!(prom_body["persisted"], false);
        assert_eq!(prom_body["log_source_activated"], false);
        assert_eq!(prom_body["log_source_id"], Value::Null);
        assert!(
            store.list_parsers("tenant-422").await.unwrap().is_empty(),
            "422 ingest rejection on /promote must NOT persist an orphaned row in Postgres"
        );
        assert_eq!(ls_store.get_row(draft_id).unwrap().lifecycle_status, "draft");

        // 2. Synth with promote=true rejected 422 by ingest MUST also leave Postgres empty.
        let (st_synth, Json(synth_body)) = forge_synth_inner_with_stores(
            &editor,
            ParsersForgeSynthRequest {
                samples: samples.clone(),
                source_hint: Some("collision_test".to_string()),
                fingerprint: Some("fp:422:2".to_string()),
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: Some(draft_typeid),
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&u_rej),
            None,
            None,
            Some(&store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_synth, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(synth_body["promoted"], false);
        assert_eq!(synth_body["persisted"], false);
        assert_eq!(synth_body["log_source_activated"], false);
        assert_eq!(synth_body["log_source_id"], Value::Null);
        assert!(
            store.list_parsers("tenant-422").await.unwrap().is_empty(),
            "422 ingest rejection on /synth promote=true must NOT persist an orphaned row in Postgres"
        );
        assert_eq!(ls_store.get_row(draft_id).unwrap().lifecycle_status, "draft");

        // 3. PG-only mode (empty ingest_base_urls) still persists cleanly.
        let (st_pg, Json(pg_body)) = forge_promote_inner_with_store(
            &editor,
            ParsersForgePromoteRequest {
                yaml: artifact.parser_yaml.clone(),
                source_hint: Some("collision_test".to_string()),
                fingerprint: Some("fp:422:pg".to_string()),
                change_reason: Some("pg-only persist".to_string()),
                samples,
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &[],
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st_pg, StatusCode::OK);
        assert_eq!(pg_body["promoted"], true);
        assert_eq!(pg_body["persisted"], true);
        assert_eq!(pg_body["revision"], 1);
        assert_eq!(store.list_parsers("tenant-422").await.unwrap().len(), 1);

        // 4. Drift repair rejected 422 by ingest keeps v1 intact in Postgres (no phantom v2).
        let drifted = vec![
            r#"{"timestamp":"2026-11-20T12:09:00Z","client_ip":"10.20.9.9","method":"GET","host":"edge2.example.com","path":"/v2/ping","full_url":"https://edge2.example.com/v2/ping","status_code":200,"user_agent":"Edge/2","bytes_out":256,"edge_pop":"lhr-01"}"#.to_string(),
        ];
        let (st_rep, Json(rep_body)) = forge_repair_inner_with_store(
            &editor,
            ParsersForgeRepairRequest {
                existing_yaml: None,
                parser_name: Some(artifact.parser_name.clone()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            std::slice::from_ref(&u_rej),
            None,
            None,
            &[],
            &[],
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st_rep, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(rep_body["promoted_v2"], false);
        assert_eq!(rep_body["persisted"], false);
        assert_eq!(rep_body["v1_kept_live"], true);
        let revs = store
            .list_revisions("tenant-422", &artifact.parser_name)
            .await
            .unwrap();
        assert_eq!(
            revs.len(),
            1,
            "422 ingest rejection on /repair must NOT persist a phantom v2 revision in Postgres"
        );

        h_rej.abort();
    }

    #[tokio::test]
    async fn nan_6098_revisions_rollback_status_delete_rbac_and_tenant_scoping() {
        use axum::routing::{delete, patch, post};
        use axum::Router;
        use std::sync::Mutex;

        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ev1 = Arc::clone(&events);
        let ev2 = Arc::clone(&events);
        let ev3 = Arc::clone(&events);
        let app = Router::new()
            .route(
                "/internal/parsers/forge/promote",
                post(move || {
                    let ev = Arc::clone(&ev1);
                    async move {
                        ev.lock().unwrap().push("promote".to_string());
                        (StatusCode::OK, Json(json!({ "promoted": true, "generation": 12, "hotswap_us": 90 })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}/status",
                patch(move |Path(name): Path<String>, Json(body): Json<Value>| {
                    let ev = Arc::clone(&ev2);
                    async move {
                        ev.lock()
                            .unwrap()
                            .push(format!("status:{name}:{}", body["status"].as_str().unwrap_or("")));
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}",
                delete(move |Path(name): Path<String>| {
                    let ev = Arc::clone(&ev3);
                    async move {
                        ev.lock().unwrap().push(format!("delete:{name}"));
                        (StatusCode::OK, Json(json!({ "deleted": true })))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("lifecycle_demo"))
            .await
            .unwrap();
        let parser_name = artifact.parser_name.clone();
        let yaml_v1 = artifact.parser_yaml.clone();
        let yaml_v2 = format!("# revision 2 edit\n{yaml_v1}");

        let store = InMemoryForgeRegistryStore::default();
        let no_perms = auth_with_perms(&[]);
        let mut viewer_a = auth_with_perms(&[permissions::PARSERS_VIEW]);
        viewer_a.claims.roles.push("tenant:tenant-a".to_string());
        let mut editor_a = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);
        editor_a.claims.roles.push("tenant:tenant-a".to_string());
        let mut editor_b = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);
        editor_b.claims.roles.push("tenant:tenant-b".to_string());

        // RBAC checks: unprivileged / viewer blocked on mutations.
        assert!(matches!(
            forge_list_revisions_inner(&no_perms, &parser_name, &store).await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_promote_inner_with_store(
                &viewer_a,
                ParsersForgePromoteRequest {
                    yaml: yaml_v1.clone(),
                    source_hint: None,
                    fingerprint: None,
                    change_reason: None,
                    samples: samples.clone(),
                    min_entity_coverage: None,
                    log_source_id: None,
                    allow_raw_vrl: false,
                    backparse_recent: true,
                    backparse_all_historical: false,
                },
                std::slice::from_ref(&node_url),
                None,
                Some(&store),
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_rollback_inner(
                &viewer_a,
                &parser_name,
                ParsersForgeRollbackRequest::default(),
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_update_status_inner(
                &viewer_a,
                &parser_name,
                ParsersForgeStatusUpdateRequest {
                    status: "disabled".to_string(),
                },
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_delete_inner(
                &viewer_a,
                &parser_name,
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));

        // Promote v1 and v2 in tenant-a.
        let (st1, Json(b1)) = forge_promote_inner_with_store(
            &editor_a,
            ParsersForgePromoteRequest {
                yaml: yaml_v1.clone(),
                source_hint: Some("lifecycle_demo".to_string()),
                fingerprint: Some("fp:life:1".to_string()),
                change_reason: Some("initial promote".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(b1["revision"], 1);

        let (st2, Json(b2)) = forge_promote_inner_with_store(
            &editor_a,
            ParsersForgePromoteRequest {
                yaml: yaml_v2.clone(),
                source_hint: Some("lifecycle_demo".to_string()),
                fingerprint: Some("fp:life:1".to_string()),
                change_reason: Some("v2 tuning".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(b2["revision"], 2);

        // Tenant-a viewer sees revisions v2, v1; Tenant-b sees NOTHING and gets 404 on mutations!
        let (st_rev_a, Json(rev_a)) =
            forge_list_revisions_inner(&viewer_a, &parser_name, &store)
                .await
                .unwrap();
        assert_eq!(st_rev_a, StatusCode::OK);
        assert_eq!(rev_a.current_revision, Some(2));
        assert_eq!(rev_a.revisions.len(), 2);
        assert_eq!(rev_a.revisions[0].revision, 2);
        assert_eq!(rev_a.revisions[1].revision, 1);

        let (_, Json(rev_b)) = forge_list_revisions_inner(&editor_b, &parser_name, &store)
            .await
            .unwrap();
        assert!(rev_b.revisions.is_empty());
        assert_eq!(rev_b.current_revision, None);

        assert!(matches!(
            forge_rollback_inner(
                &editor_b,
                &parser_name,
                ParsersForgeRollbackRequest {
                    revision: Some(1),
                    change_reason: None,
                },
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            forge_update_status_inner(
                &editor_b,
                &parser_name,
                ParsersForgeStatusUpdateRequest {
                    status: "disabled".to_string(),
                },
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            forge_delete_inner(
                &editor_b,
                &parser_name,
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::NotFound(_))
        ));

        // Rollback without explicit revision defaults to current_revision - 1 (v1 -> persisted as v3!).
        let (st_rb, Json(rb)) = forge_rollback_inner(
            &editor_a,
            &parser_name,
            ParsersForgeRollbackRequest::default(),
            std::slice::from_ref(&node_url),
            None,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_rb, StatusCode::OK);
        assert_eq!(rb["rolled_back"], true);
        assert_eq!(rb["rolled_back_to_revision"], 1);
        assert_eq!(rb["revision"], 3);
        assert_eq!(rb["change_reason"], "rollback to v1");
        assert_eq!(rb["parser_yaml"], yaml_v1);
        assert_eq!(rb["sync_complete"], true);

        // Disable then re-enable parser in tenant-a.
        let (st_dis, Json(dis)) = forge_update_status_inner(
            &editor_a,
            &parser_name,
            ParsersForgeStatusUpdateRequest {
                status: "disabled".to_string(),
            },
            std::slice::from_ref(&node_url),
            None,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_dis, StatusCode::OK);
        assert_eq!(dis["status"], "disabled");
        assert_eq!(dis["sync_complete"], true);

        let (st_en, Json(en)) = forge_update_status_inner(
            &editor_a,
            &parser_name,
            ParsersForgeStatusUpdateRequest {
                status: "active".to_string(),
            },
            std::slice::from_ref(&node_url),
            None,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_en, StatusCode::OK);
        assert_eq!(en["status"], "active");

        // Invalid status rejected with 400.
        assert!(matches!(
            forge_update_status_inner(
                &editor_a,
                &parser_name,
                ParsersForgeStatusUpdateRequest {
                    status: "paused".to_string(),
                },
                std::slice::from_ref(&node_url),
                None,
                &store,
            )
            .await,
            Err(ApiError::BadRequest(_))
        ));

        // Delete archives final deletion marker v4 and removes active parser.
        let (st_del, Json(del)) = forge_delete_inner(
            &editor_a,
            &parser_name,
            std::slice::from_ref(&node_url),
            None,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(del["deleted"], true);
        assert_eq!(del["previous_revision"], 3);
        assert_eq!(del["archived_revision"], 4);
        assert_eq!(del["sync_complete"], true);
        assert!(store.get_parser("tenant-a", &parser_name).await.unwrap().is_none());

        // Immutable revision history retains v4 deletion archive marker + v3..v1.
        let (_, Json(after_del)) = forge_list_revisions_inner(&viewer_a, &parser_name, &store)
            .await
            .unwrap();
        assert_eq!(after_del.current_revision, None);
        assert_eq!(after_del.revisions.len(), 4);
        assert_eq!(after_del.revisions[0].revision, 4);
        assert!(after_del.revisions[0].change_reason.contains("deleted"));

        // Re-creating the same parser allocates v5 cleanly without colliding on v1..v4!
        let (st_re, Json(re)) = forge_promote_inner_with_store(
            &editor_a,
            ParsersForgePromoteRequest {
                yaml: yaml_v1,
                source_hint: Some("lifecycle_demo".to_string()),
                fingerprint: None,
                change_reason: Some("recreated".to_string()),
                samples,
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st_re, StatusCode::OK);
        assert_eq!(re["revision"], 5);

        let recorded = events.lock().unwrap().clone();
        assert!(recorded.iter().any(|e| e == &format!("status:{parser_name}:disabled")));
        assert!(recorded.iter().any(|e| e == &format!("status:{parser_name}:active")));
        assert!(recorded.iter().any(|e| e == &format!("delete:{parser_name}")));

        handle.abort();
    }

    #[tokio::test]
    async fn nan_6099_status_proxy_sends_tenant_header_and_live_ingest_only_status_delete_and_reconcile_work() {
        use axum::http::HeaderMap;
        use axum::routing::{delete, get, patch, post};
        use axum::Router;
        use std::sync::Mutex;

        let captured_status_tenants: Arc<Mutex<Vec<Option<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let captured_reconcile_ops: Arc<Mutex<Vec<(String, String, Option<String>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let st_tenants = Arc::clone(&captured_status_tenants);
        let ops_p = Arc::clone(&captured_reconcile_ops);
        let ops_s = Arc::clone(&captured_reconcile_ops);
        let ops_d = Arc::clone(&captured_reconcile_ops);

        let app1 = Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move |headers: HeaderMap| {
                    let st_tenants = Arc::clone(&st_tenants);
                    async move {
                        let tid = headers
                            .get("x-tenant-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        st_tenants.lock().unwrap().push(tid.clone());
                        (
                            StatusCode::OK,
                            Json(json!({
                                "registry_generation": 3,
                                "total_parsers_loaded": 10,
                                "auto_forged_parsers": [
                                    {
                                        "parser_name": "daemon_only_ocsf",
                                        "tenant_id": "tenant-alpha",
                                        "source_type": "daemon_only"
                                    }
                                ],
                                "drift_telemetry": [],
                                "quarantined_entries": []
                            })),
                        )
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let ops = Arc::clone(&ops_p);
                    async move {
                        let tid = headers
                            .get("x-tenant-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let yaml = body["parser_yaml"].as_str().unwrap_or("").to_string();
                        ops.lock().unwrap().push(("promote".to_string(), yaml, tid));
                        (StatusCode::OK, Json(json!({ "promoted": true, "generation": 5 })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}/status",
                patch(move |headers: HeaderMap, Path(name): Path<String>, Json(body): Json<Value>| {
                    let ops = Arc::clone(&ops_s);
                    async move {
                        let tid = headers
                            .get("x-tenant-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let status = body["status"].as_str().unwrap_or("").to_string();
                        ops.lock()
                            .unwrap()
                            .push((format!("patch:{name}:{status}"), String::new(), tid));
                        (StatusCode::OK, Json(json!({ "ok": true })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}",
                delete(move |headers: HeaderMap, Path(name): Path<String>| {
                    let ops = Arc::clone(&ops_d);
                    async move {
                        let tid = headers
                            .get("x-tenant-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        ops.lock()
                            .unwrap()
                            .push((format!("delete:{name}"), String::new(), tid));
                        (StatusCode::OK, Json(json!({ "deleted": true })))
                    }
                }),
            );

        // Node 2 simulates a fresh ephemeral pod returning 404 on PATCH disabled (not loaded yet).
        let node2_promotes: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        let n2_p = Arc::clone(&node2_promotes);
        let app2 = Router::new()
            .route(
                "/internal/parsers/forge/promote",
                post(move || {
                    let c = Arc::clone(&n2_p);
                    async move {
                        *c.lock().unwrap() += 1;
                        (StatusCode::OK, Json(json!({ "promoted": true, "generation": 1 })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}/status",
                patch(|| async {
                    (StatusCode::NOT_FOUND, Json(json!({ "error": "not found on fresh pod" })))
                }),
            );

        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u1 = format!("http://{}", l1.local_addr().unwrap());
        let h1 = tokio::spawn(async move {
            let _ = axum::serve(l1, app1).await;
        });
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u2 = format!("http://{}", l2.local_addr().unwrap());
        let h2 = tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });

        let store = InMemoryForgeRegistryStore::default();
        let mut editor_alpha =
            auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);
        editor_alpha.claims.roles.push("tenant:tenant-alpha".to_string());
        let mut editor_beta =
            auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);
        editor_beta.claims.roles.push("tenant:tenant-beta".to_string());

        // 1. GET /status sends `X-Tenant-Id: tenant-alpha` to ingest so noisy tenants can't crowd out limit=256!
        let (st, _) = forge_status_inner_with_store(
            &editor_alpha,
            std::slice::from_ref(&u1),
            Some(ForgeBackendSelection::offline()),
            Some("tok-internal"),
            Some(&store),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert!(
            captured_status_tenants
                .lock()
                .unwrap()
                .contains(&Some("tenant-alpha".to_string())),
            "proxy_get_to_ingest must forward X-Tenant-Id header"
        );

        // 2. PATCH /status & DELETE succeed for a live ingest-only (`ForgeDaemon`-promoted) parser
        //    belonging to tenant-alpha even though it is NOT yet in PG `forged_parsers`!
        let (st_patch, Json(patch_body)) = forge_update_status_inner(
            &editor_alpha,
            "daemon_only_ocsf",
            ParsersForgeStatusUpdateRequest {
                status: "disabled".to_string(),
            },
            std::slice::from_ref(&u1),
            Some("tok-internal"),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_patch, StatusCode::OK);
        assert_eq!(patch_body["persisted"], false);
        assert_eq!(patch_body["status"], "disabled");
        assert_eq!(patch_body["sync_complete"], true);

        let (st_del, Json(del_body)) = forge_delete_inner(
            &editor_alpha,
            "daemon_only_ocsf",
            std::slice::from_ref(&u1),
            Some("tok-internal"),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(del_body["deleted"], true);
        assert_eq!(del_body["persisted"], false);
        assert_eq!(del_body["sync_complete"], true);

        // Tenant-beta still gets 404 for tenant-alpha's live ingest parser!
        assert!(matches!(
            forge_update_status_inner(
                &editor_beta,
                "daemon_only_ocsf",
                ParsersForgeStatusUpdateRequest {
                    status: "disabled".to_string(),
                },
                std::slice::from_ref(&u1),
                Some("tok-internal"),
                &store,
            )
            .await,
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            forge_delete_inner(
                &editor_beta,
                "daemon_only_ocsf",
                std::slice::from_ref(&u1),
                Some("tok-internal"),
                &store,
            )
            .await,
            Err(ApiError::NotFound(_))
        ));

        // 3. PG-to-ingest reconciliation pushes active -> /promote & disabled -> /{name}/status across ALL nodes!
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-alpha",
                name: "active_edge_ocsf",
                yaml_body: "name: active_edge_ocsf\nparser_vrl: '. = {}'",
                ir_json: None,
                fingerprint: Some("fp:active"),
                source_hint: Some("active_edge"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "seed",
                actor: Some("admin"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-beta",
                name: "disabled_edge_ocsf",
                yaml_body: "name: disabled_edge_ocsf\nparser_vrl: '. = {}'",
                ir_json: None,
                fingerprint: Some("fp:disabled"),
                source_hint: Some("disabled_edge"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "seed",
                actor: Some("admin"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        store
            .set_status("tenant-beta", "disabled_edge_ocsf", "disabled", Some("admin"))
            .await
            .unwrap();

        let rec_rep = reconcile_forged_parsers_to_ingest(
            &store,
            &[u1.clone(), u2.clone()],
            Some("tok-internal"),
        )
        .await
        .unwrap();
        assert_eq!(rec_rep.total_parsers, 2);
        assert_eq!(rec_rep.active_parsers, 1);
        assert_eq!(rec_rep.disabled_parsers, 1);
        assert_eq!(rec_rep.failed_operations, 0);
        assert_eq!(rec_rep.synced_operations, 4); // 2 nodes * (1 active + 1 disabled; 404 on fresh node2 for disabled counts converged)
        assert_eq!(*node2_promotes.lock().unwrap(), 1);

        let ops = captured_reconcile_ops.lock().unwrap().clone();
        assert!(ops
            .iter()
            .any(|(kind, _, tid)| kind == "promote" && tid.as_deref() == Some("tenant-alpha")));
        assert!(ops.iter().any(|(kind, _, tid)| {
            kind == "patch:disabled_edge_ocsf:disabled" && tid.as_deref() == Some("tenant-beta")
        }));

        h1.abort();
        h2.abort();
    }

    #[test]
    fn nan_6098_parsers_forge_openapi_doc_registers_all_routes_with_descriptions() {
        let spec = serde_json::to_value(ParsersForgeApiDoc::openapi()).unwrap();
        let paths = spec["paths"].as_object().expect("paths object");
        for expected in [
            "/api/parsers/forge/profile",
            "/api/parsers/forge/synth",
            "/api/parsers/forge/validate",
            "/api/parsers/forge/promote",
            "/api/parsers/forge/repair",
            "/api/parsers/forge/status",
            "/api/parsers/forge/profiles",
            "/api/parsers/forge/profiles/sync",
            "/api/parsers/forge/{name}/revisions",
            "/api/parsers/forge/{name}/rollback",
            "/api/parsers/forge/{name}/status",
            "/api/parsers/forge/{name}",
        ] {
            assert!(
                paths.contains_key(expected),
                "ParsersForgeApiDoc missing path {expected}"
            );
            for (method, op) in paths[expected].as_object().unwrap() {
                let Some(responses) = op.get("responses").and_then(Value::as_object) else {
                    continue;
                };
                for (code, resp) in responses {
                    let desc = resp.get("description").and_then(Value::as_str).unwrap_or("");
                    assert!(
                        !desc.trim().is_empty(),
                        "OpenAPI 3.1 requires non-empty description on {} {expected} {code}",
                        method.to_uppercase()
                    );
                }
            }
        }
    }

    #[derive(Debug, Clone)]
    struct InMemoryLogSourceVersion {
        log_source_id: Uuid,
        version_number: i32,
        parser_vrl: String,
        is_active: bool,
        change_reason: String,
        created_by: Option<Uuid>,
    }

    #[derive(Default)]
    struct InMemoryLogSourceStore {
        rows: std::sync::Mutex<std::collections::BTreeMap<Uuid, LogSource>>,
        versions: std::sync::Mutex<Vec<InMemoryLogSourceVersion>>,
        fail_find: std::sync::atomic::AtomicBool,
        fail_list: std::sync::atomic::AtomicBool,
        fail_activate: std::sync::atomic::AtomicBool,
    }

    impl InMemoryLogSourceStore {
        fn insert(&self, source: LogSource) {
            self.rows.lock().unwrap().insert(source.id, source);
        }

        fn get_row(&self, id: Uuid) -> Option<LogSource> {
            self.rows.lock().unwrap().get(&id).cloned()
        }

        fn versions_for(&self, id: Uuid) -> Vec<InMemoryLogSourceVersion> {
            self.versions
                .lock()
                .unwrap()
                .iter()
                .filter(|v| v.log_source_id == id)
                .cloned()
                .collect()
        }
    }

    #[async_trait]
    impl ForgeLogSourceStore for InMemoryLogSourceStore {
        async fn find_by_id(&self, id: Uuid) -> Result<Option<LogSource>, String> {
            if self.fail_find.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("simulated postgres find failure".to_string());
            }
            Ok(self.rows.lock().unwrap().get(&id).cloned())
        }

        async fn list_all(&self) -> Result<Vec<LogSource>, String> {
            if self.fail_list.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("simulated postgres list failure".to_string());
            }
            Ok(self.rows.lock().unwrap().values().cloned().collect())
        }

        async fn activate_forged(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
        ) -> Result<LogSource, String> {
            self.activate_forged_with_actor(id, parser_vrl, None).await
        }

        async fn activate_forged_with_actor(
            &self,
            id: Uuid,
            parser_vrl: Option<&str>,
            created_by: Option<Uuid>,
        ) -> Result<LogSource, String> {
            if self.fail_activate.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("simulated postgres update failure".to_string());
            }
            let activated = {
                let mut guard = self.rows.lock().unwrap();
                let row = guard
                    .get_mut(&id)
                    .ok_or_else(|| format!("Log source not found: {id}"))?;
                if row.kind == "enrichment" {
                    return Err("enrichment log sources cannot be auto-activated".to_string());
                }
                if row.lifecycle_status != "draft" {
                    return Err(format!(
                        "log source `{id}` is not in draft status (status={})",
                        row.lifecycle_status
                    ));
                }
                let now = Utc::now();
                row.lifecycle_status = "active".to_string();
                row.deployed = true;
                row.enabled = true;
                row.deployed_at = Some(now);
                row.updated_at = now;
                row.validated = true;
                row.validation_error = None;
                if let Some(code) = parser_vrl.filter(|s| !s.trim().is_empty()) {
                    row.parser_vrl = code.to_string();
                }
                row.clone()
            };
            let mut versions = self.versions.lock().unwrap();
            let mut next_ver = 1i32;
            for v in versions.iter_mut().filter(|v| v.log_source_id == id) {
                v.is_active = false;
                next_ver = next_ver.max(v.version_number + 1);
            }
            versions.push(InMemoryLogSourceVersion {
                log_source_id: id,
                version_number: next_ver,
                parser_vrl: activated.parser_vrl.clone(),
                is_active: true,
                change_reason: FORGED_LOG_SOURCE_VERSION_CHANGE_REASON.to_string(),
                created_by,
            });
            Ok(activated)
        }
    }

    fn draft_log_source_fixture(
        name: &str,
        source_type: &str,
        match_values: Option<Vec<&str>>,
    ) -> LogSource {
        let now = Utc::now();
        LogSource {
            id: Uuid::now_v7(),
            name: name.to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: source_type.to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: String::new(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: match_values
                .map(|vals| vals.into_iter().map(str::to_owned).collect()),
            validated: false,
            validation_error: Some("VRL code cannot be empty".to_string()),
            deployed: false,
            deployed_at: None,
            enabled: false,
            lifecycle_status: "draft".to_string(),
            stale_alert_enabled: true,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn wave23_request_serde_backwards_compat_vrl_extract_and_typeid_decode() {
        // 1. Both request structs remain 100% backwards-compatible when log_source_id is omitted.
        let synth_legacy: ParsersForgeSynthRequest = serde_json::from_value(json!({
            "samples": ["{\"a\":1}"],
            "promote": false
        }))
        .expect("legacy synth payload without log_source_id");
        assert_eq!(synth_legacy.log_source_id, None);

        let promote_legacy: ParsersForgePromoteRequest = serde_json::from_value(json!({
            "yaml": "name: test\nparser_vrl: '. = {}'"
        }))
        .expect("legacy promote payload without log_source_id");
        assert_eq!(promote_legacy.log_source_id, None);

        // 2. Both accept explicit log_source_id.
        let id = Uuid::now_v7();
        let typeid = nanosiem_core::typeid::encode(nanosiem_core::typeid::log_source::PREFIX, &id);
        let synth_with_id: ParsersForgeSynthRequest = serde_json::from_value(json!({
            "samples": ["{\"a\":1}"],
            "log_source_id": typeid
        }))
        .expect("synth payload with log_source_id");
        assert_eq!(synth_with_id.log_source_id.as_deref(), Some(typeid.as_str()));

        let promote_with_id: ParsersForgePromoteRequest = serde_json::from_value(json!({
            "yaml": "name: test\nparser_vrl: '. = {}'",
            "log_source_id": id.to_string()
        }))
        .expect("promote payload with uuid log_source_id");
        assert_eq!(
            promote_with_id.log_source_id.as_deref(),
            Some(id.to_string().as_str())
        );

        // 3. decode_log_source_id accepts lsrc_ TypeID and UUID, rejects wrong prefixes & garbage.
        assert_eq!(decode_log_source_id(&typeid).unwrap(), id);
        assert_eq!(decode_log_source_id(&id.to_string()).unwrap(), id);
        let wrong_prefix = nanosiem_core::typeid::encode("alert", &id);
        assert!(decode_log_source_id(&wrong_prefix).is_err());
        assert!(decode_log_source_id("not-an-id").is_err());
        assert!(decode_log_source_id("   ").is_err());

        // 4. extract_vrl_code_from_yaml handles parser_vrl, vrl, transform.vrl, and invalid YAML.
        assert_eq!(
            extract_vrl_code_from_yaml("name: demo\nparser_vrl: |\n  .class_uid = 4002\n")
                .as_deref()
                .map(str::trim),
            Some(".class_uid = 4002")
        );
        assert_eq!(
            extract_vrl_code_from_yaml("name: demo\nvrl: |\n  .severity_id = 1\n")
                .as_deref()
                .map(str::trim),
            Some(".severity_id = 1")
        );
        assert_eq!(
            extract_vrl_code_from_yaml("name: demo\ntransform:\n  vrl: |\n    .activity_id = 1\n")
                .as_deref()
                .map(str::trim),
            Some(".activity_id = 1")
        );
        assert_eq!(extract_vrl_code_from_yaml("name: demo\n"), None);
        assert_eq!(extract_vrl_code_from_yaml(":::not valid yaml"), None);
    }

    #[tokio::test]
    async fn wave23_forge_synth_and_promote_auto_activate_log_sources_and_emit_vrl_code() {
        use axum::routing::post;
        use axum::Router;
        use nanosiem_core::log_sources::connect::{connect_state, ConnectState};

        let app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "promoted": true,
                        "generation": 7,
                        "hotswap_us": 420
                    })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let editor = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
            permissions::LOG_SOURCES_EDIT,
        ]);
        let forge_store = InMemoryForgeRegistryStore::default();
        let ls_store = InMemoryLogSourceStore::default();

        // Seed a Quick Connect draft (receiving_unparsed before promotion).
        let draft_synth = draft_log_source_fixture(
            "Acme Quick Proxy",
            "splunk_hec",
            Some(vec!["acme_quick_proxy"]),
        );
        let draft_synth_id = draft_synth.id;
        let draft_synth_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_synth_id,
        );
        assert_eq!(
            connect_state(draft_synth.enabled, draft_synth.deployed, 5),
            ConnectState::ReceivingUnparsed
        );
        ls_store.insert(draft_synth);

        // 1. Stateless synth (promote=false) returns vrl_code but NEVER activates the draft!
        let (st_draft, Json(draft_resp)) = forge_synth_inner_with_stores(
            &editor,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("acme_quick_proxy".to_string()),
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: Some(draft_synth_typeid.clone()),
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_draft, StatusCode::OK);
        assert_eq!(draft_resp["promoted"], false);
        assert_eq!(draft_resp["log_source_activated"], false);
        assert_eq!(draft_resp["log_source_id"], Value::Null);
        let synth_vrl = draft_resp["vrl_code"]
            .as_str()
            .expect("synth draft response must include vrl_code");
        assert!(!synth_vrl.trim().is_empty());
        assert_eq!(synth_vrl, draft_resp["parser_vrl"].as_str().unwrap());
        let still_draft = ls_store.get_row(draft_synth_id).unwrap();
        assert_eq!(still_draft.lifecycle_status, "draft");
        assert!(!still_draft.deployed);
        assert!(!still_draft.enabled);

        // 2. Synth with promote=true + explicit lsrc_... TypeID activates the draft seamlessly!
        let (st_live, Json(live_resp)) = forge_synth_inner_with_stores(
            &editor,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("acme_quick_proxy".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: Some(draft_synth_typeid.clone()),
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_live, StatusCode::OK);
        assert_eq!(live_resp["promoted"], true);
        assert_eq!(live_resp["log_source_activated"], true);
        assert_eq!(live_resp["log_source_id"], draft_synth_typeid);
        let live_vrl = live_resp["vrl_code"].as_str().unwrap();
        assert!(!live_vrl.trim().is_empty());

        let activated = ls_store.get_row(draft_synth_id).unwrap();
        assert_eq!(activated.lifecycle_status, "active");
        assert!(activated.deployed);
        assert!(activated.enabled);
        assert!(activated.validated);
        assert!(activated.validation_error.is_none());
        assert!(activated.deployed_at.is_some());
        assert_eq!(activated.parser_vrl, live_vrl);
        assert_eq!(
            connect_state(activated.enabled, activated.deployed, 5),
            ConnectState::Receiving
        );

        // Audit payload carries log_source_activated and log_source_id.
        let audit = build_forge_audit_event(
            &editor,
            &ClientContext::default(),
            PARSER_FORGE_PROMOTED,
            &live_resp,
        );
        let audit_details = audit.details.expect("audit details");
        assert_eq!(audit_details["log_source_activated"], true);
        assert_eq!(audit_details["log_source_id"], draft_synth_typeid);

        // 3. Direct /promote with bare UUID log_source_id activates and returns lsrc_ TypeID + vrl_code.
        let draft_uuid_ls = draft_log_source_fixture(
            "Direct Promote Feed",
            "routed",
            Some(vec!["direct_uuid_feed"]),
        );
        let draft_uuid_id = draft_uuid_ls.id;
        let expected_uuid_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_uuid_id,
        );
        ls_store.insert(draft_uuid_ls);
        let promoted_yaml = live_resp["parser_yaml"].as_str().unwrap().to_string();

        let (st_prom, Json(prom_resp)) = forge_promote_inner_with_stores(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml.clone(),
                source_hint: Some("direct_uuid_feed".to_string()),
                fingerprint: None,
                change_reason: Some("quick connect promote".to_string()),
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: Some(draft_uuid_id.to_string()),
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_prom, StatusCode::OK);
        assert_eq!(prom_resp["promoted"], true);
        assert_eq!(prom_resp["log_source_activated"], true);
        assert_eq!(prom_resp["log_source_id"], expected_uuid_typeid);
        let prom_vrl = prom_resp["vrl_code"]
            .as_str()
            .expect("promote response must include vrl_code");
        assert!(!prom_vrl.trim().is_empty());
        let activated_uuid = ls_store.get_row(draft_uuid_id).unwrap();
        assert_eq!(activated_uuid.lifecycle_status, "active");
        assert!(activated_uuid.deployed && activated_uuid.enabled);
        assert_eq!(activated_uuid.parser_vrl, prom_vrl);

        // 4. Direct /promote WITHOUT log_source_id resolves via match_values / source_hint fallback!
        let draft_fallback = draft_log_source_fixture(
            "Fallback Route Feed",
            "splunk_hec",
            Some(vec!["fallback_slug"]),
        );
        let draft_fallback_id = draft_fallback.id;
        let expected_fallback_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_fallback_id,
        );
        ls_store.insert(draft_fallback);

        let (st_fb, Json(fb_resp)) = forge_promote_inner_with_stores(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml.clone(),
                source_hint: Some("fallback_slug".to_string()),
                fingerprint: None,
                change_reason: None,
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_fb, StatusCode::OK);
        assert_eq!(fb_resp["promoted"], true);
        assert_eq!(fb_resp["log_source_activated"], true);
        assert_eq!(fb_resp["log_source_id"], expected_fallback_typeid);
        assert_eq!(
            ls_store.get_row(draft_fallback_id).unwrap().lifecycle_status,
            "active"
        );

        // 5. Fail-open: DB error during activation NEVER fails an already-promoted hot-swap!
        let draft_fail = draft_log_source_fixture(
            "Fail Open Feed",
            "routed",
            Some(vec!["fail_open_feed"]),
        );
        let draft_fail_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_fail.id,
        );
        ls_store.insert(draft_fail);
        ls_store
            .fail_activate
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let (st_fo, Json(fo_resp)) = forge_promote_inner_with_stores(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml.clone(),
                source_hint: Some("fail_open_feed".to_string()),
                fingerprint: None,
                change_reason: None,
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: Some(draft_fail_typeid),
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_fo, StatusCode::OK);
        assert_eq!(fo_resp["promoted"], true);
        assert_eq!(fo_resp["log_source_activated"], false);
        assert_eq!(fo_resp["log_source_id"], Value::Null);
        ls_store
            .fail_activate
            .store(false, std::sync::atomic::Ordering::SeqCst);

        // 6. Malformed or unknown explicit log_source_id fails open AND never falls back to another row!
        let innocent_draft = draft_log_source_fixture(
            "Innocent Draft",
            "routed",
            Some(vec!["innocent_slug"]),
        );
        let innocent_id = innocent_draft.id;
        ls_store.insert(innocent_draft);

        let (st_bad_id, Json(bad_id_resp)) = forge_promote_inner_with_stores(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml,
                source_hint: Some("innocent_slug".to_string()),
                fingerprint: None,
                change_reason: None,
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: Some("lsrc_invalid_not_real".to_string()),
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();
        assert_eq!(st_bad_id, StatusCode::OK);
        assert_eq!(bad_id_resp["promoted"], true);
        assert_eq!(bad_id_resp["log_source_activated"], false);
        assert_eq!(bad_id_resp["log_source_id"], Value::Null);
        assert_eq!(
            ls_store.get_row(innocent_id).unwrap().lifecycle_status,
            "draft",
            "invalid explicit log_source_id must never silently activate another row"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn wave23_auto_activation_enforces_rbac_source_scope_tenant_and_ambiguity_guards() {
        let ls_store = InMemoryLogSourceStore::default();

        // Draft 1: exact source_type match (legacy/custom source_type).
        let exact_st = draft_log_source_fixture("Legacy Custom", "custom_appliance", None);
        let exact_st_id = exact_st.id;
        ls_store.insert(exact_st);

        // Draft 2: denied-scope target.
        let secret_ls = draft_log_source_fixture(
            "Secret Firewall",
            "splunk_hec",
            Some(vec!["secret_fw"]),
        );
        let secret_id = secret_ls.id;
        let secret_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &secret_id,
        );
        ls_store.insert(secret_ls);

        // Draft 3: enrichment source (must never be auto-activated).
        let mut enrich_ls = draft_log_source_fixture("AD Enrich", "routed", Some(vec!["ad_enrich"]));
        enrich_ls.kind = "enrichment".to_string();
        let enrich_id = enrich_ls.id;
        let enrich_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &enrich_id,
        );
        ls_store.insert(enrich_ls);

        // Drafts 4 & 5: two ambiguous `routed` sources with distinct match_values.
        let ambig_a = draft_log_source_fixture("App Alpha", "routed", Some(vec!["app_alpha"]));
        let ambig_b = draft_log_source_fixture("App Beta", "routed", Some(vec!["app_beta"]));
        let ambig_a_id = ambig_a.id;
        let ambig_b_id = ambig_b.id;
        ls_store.insert(ambig_a);
        ls_store.insert(ambig_b);

        // 1. Caller lacking both log_sources:edit and parsers:edit cannot activate.
        let viewer = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::LOG_SOURCES_VIEW]);
        let res = try_activate_log_source_after_promote(
            &viewer,
            Some(&secret_typeid),
            "secret_fw",
            None,
            Some(".class_uid = 4002"),
            None,
            Some(&ls_store),
        )
        .await;
        assert!(!res.activated);
        assert_eq!(ls_store.get_row(secret_id).unwrap().lifecycle_status, "draft");

        // 2. Caller whose ScopeSet denies `secret_fw` cannot activate it even with explicit ID!
        let mut scoped_editor =
            auth_with_perms(&[permissions::PARSERS_EDIT, permissions::LOG_SOURCES_EDIT]);
        scoped_editor.denied_sources =
            ScopeSet::from_denied(["secret_fw".to_string()].into_iter().collect());
        let res_denied = try_activate_log_source_after_promote(
            &scoped_editor,
            Some(&secret_typeid),
            "public_app",
            None,
            Some(".class_uid = 4002"),
            None,
            Some(&ls_store),
        )
        .await;
        assert!(!res_denied.activated);
        assert_eq!(ls_store.get_row(secret_id).unwrap().lifecycle_status, "draft");

        // 3. Cross-tenant caller refused when deployment tenant is explicitly pinned.
        let mut tenant_b =
            auth_with_perms(&[permissions::PARSERS_EDIT, permissions::LOG_SOURCES_EDIT]);
        tenant_b.claims.roles.push("tenant:tenant-b".to_string());
        let res_xtenant = try_activate_log_source_after_promote(
            &tenant_b,
            Some(&secret_typeid),
            "secret_fw",
            None,
            Some(".class_uid = 4002"),
            Some("tenant-a"),
            Some(&ls_store),
        )
        .await;
        assert!(!res_xtenant.activated);
        assert_eq!(ls_store.get_row(secret_id).unwrap().lifecycle_status, "draft");

        // 4. Enrichment source refused even for matching tenant + unrestricted admin.
        let mut admin =
            auth_with_perms(&[permissions::PARSERS_EDIT, permissions::LOG_SOURCES_EDIT]);
        admin.claims.roles.push("tenant:tenant-a".to_string());
        let res_enrich = try_activate_log_source_after_promote(
            &admin,
            Some(&enrich_typeid),
            "ad_enrich",
            None,
            Some(".class_uid = 4002"),
            Some("tenant-a"),
            Some(&ls_store),
        )
        .await;
        assert!(!res_enrich.activated);
        assert_eq!(ls_store.get_row(enrich_id).unwrap().lifecycle_status, "draft");

        // 5. Ambiguous generic source_type ("routed") does NOT mis-activate either draft.
        let res_ambig = try_activate_log_source_after_promote(
            &admin,
            None,
            "routed",
            None,
            Some(".class_uid = 4002"),
            Some("tenant-a"),
            Some(&ls_store),
        )
        .await;
        assert!(!res_ambig.activated);
        assert_eq!(ls_store.get_row(ambig_a_id).unwrap().lifecycle_status, "draft");
        assert_eq!(ls_store.get_row(ambig_b_id).unwrap().lifecycle_status, "draft");

        // 6. Unambiguous exact source_type match activates cleanly for matching tenant.
        let res_exact = try_activate_log_source_after_promote(
            &admin,
            None,
            "custom_appliance",
            None,
            Some(".class_uid = 4002"),
            Some("tenant-a"),
            Some(&ls_store),
        )
        .await;
        assert!(res_exact.activated);
        let expected_exact_id = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &exact_st_id,
        );
        assert_eq!(res_exact.log_source_id.as_deref(), Some(expected_exact_id.as_str()));
        let activated = ls_store.get_row(exact_st_id).unwrap();
        assert_eq!(activated.lifecycle_status, "active");
        assert!(activated.deployed && activated.enabled && activated.validated);
        assert_eq!(activated.parser_vrl, ".class_uid = 4002");
    }

    #[tokio::test]
    async fn nan_6107_forge_profiles_list_local_sync_and_ssrf_guard() {
        let no_perms = auth_with_perms(&[]);
        let viewer = auth_with_perms(&[permissions::PARSERS_VIEW]);
        let editor = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);

        // RBAC enforcement
        assert!(matches!(
            forge_list_profiles_inner(&no_perms),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            forge_sync_profiles_inner(&viewer, ParsersForgeProfilesSyncRequest::default(), &[], None).await,
            Err(ApiError::Forbidden(_))
        ));

        // List built-ins
        let (st, Json(body)) = forge_list_profiles_inner(&viewer).expect("list profiles");
        assert_eq!(st, StatusCode::OK);
        assert!(body["total"].as_u64().unwrap_or(0) >= 2);
        let ids: Vec<&str> = body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["id"].as_str())
            .collect();
        assert!(ids.contains(&"av_edr_syslog_kv"));

        // Local drop-in hot-reload (air-gap safe)
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("dropin_test_fw.yaml"),
            r#"
schema_version: 1
id: dropin_test_fw
display_name: "Drop-in Test Firewall"
match:
  any_leaves: ["fw_rule", "src_ip", "dst_ip"]
ocsf:
  class_uid: 4001
  score_boost: 16.0
  bindings: []
"#,
        )
        .expect("write drop-in");

        let (sync_st, Json(sync_body)) = forge_sync_profiles_inner_with_dir(
            &editor,
            ParsersForgeProfilesSyncRequest {
                local_only: Some(true),
                ..Default::default()
            },
            &[],
            None,
            dir.path(),
        )
        .await
        .expect("local reload");
        assert_eq!(sync_st, StatusCode::OK);
        assert_eq!(sync_body["mode"], "local_reload");
        assert!(sync_body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "dropin_test_fw"));
        // Restore default builtins
        let _ = ocsf_forge::profiles::reload_global_profiles(None, Vec::new(), None);

        // Custom remote URL override requires SETTINGS_SYSTEM in addition to PARSERS_EDIT.
        let system_editor = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_EDIT,
            permissions::SETTINGS_SYSTEM,
        ]);
        let denied_custom = forge_sync_profiles_inner_with_dir(
            &editor,
            ParsersForgeProfilesSyncRequest {
                url: Some("https://example.com/bundle.json".to_string()),
                local_only: Some(false),
                ..Default::default()
            },
            &[],
            None,
            dir.path(),
        )
        .await;
        assert!(
            matches!(denied_custom, Err(ApiError::Forbidden(_))),
            "expected Forbidden when editor without SETTINGS_SYSTEM supplies custom URL, got {denied_custom:?}"
        );

        // SSRF protection: reject cloud metadata, loopback, and plain HTTP
        for blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/bundle.json",
            "https://127.0.0.1/bundle.json",
            "https://10.0.0.1/bundle.json",
            "http://example.com/bundle.json",
        ] {
            let res = forge_sync_profiles_inner_with_dir(
                &system_editor,
                ParsersForgeProfilesSyncRequest {
                    url: Some(blocked.to_string()),
                    local_only: Some(false),
                    ..Default::default()
                },
                &[],
                None,
                dir.path(),
            )
            .await;
            assert!(
                matches!(res, Err(ApiError::BadRequest(_))),
                "expected SSRF/scheme BadRequest for {blocked}, got {res:?}"
            );
        }
    }

    #[tokio::test]
    async fn adversarial_mixed_3dialect_win_av_forges_and_promotes_http_200_end_to_end() {
        use nano_spool::ingest::{
            serve_with_config, ForgeAutoSynthesizer, IngestServerConfig, ParserRegistry,
        };

        let tmp = tempfile::tempdir().unwrap();
        let auto_dir = tmp.path().join("auto_parsers");
        let reg = Arc::new(ParserRegistry::new());
        let test_internal_tok = "test-adv-promote-token";
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(auto_dir.clone()),
            forge: Some(Arc::new(ForgeAutoSynthesizer::offline())),
            internal_control_token: Some(test_internal_tok.to_string()),
            ..IngestServerConfig::default()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            None,
            cfg,
        )
        .await
        .expect("bind live ingest server");
        let base_urls = vec![handle.base_url()];

        let mut admin = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);
        admin.claims.roles.push("tenant:tenant-adv".to_string());

        let samples = vec![
            r#"<134>Nov 28 16:40:00 wkst-sec-001.corp.local sentinelfang-av[6400]: [LOW][PUP] id=SF-300001 sig="PUP.HackTool.Mimikatz.Test" action=DETECTED_ONLY host=wkst-sec-001.corp.local ip=10.24.99.1 os="Windows 11 Enterprise" user="CORP\redteam" file="C:\Tools\RedTeam\mimi64.exe" sha256=b39a3f7ae8b602cd9710b905ed108b46899c7e45017b22d7c836ae3358cb0c13 proc=cmd.exe pid=6400 c2=10.24.99.254:8000"#.to_string(),
            r#"<130>1 2026-11-28T16:39:58Z srv-print-01.corp.local SentinelFangAV 1744 SF-300002 - category=MALWARE severity=CRITICAL threat="Exploit.PrintNightmare.CVE-2021-34527" disposition=BLOCKED endpoint_ip=10.24.1.15 endpoint_name=srv-print-01.corp.local account="SYSTEM" target_path="C:\Windows\System32\spool\drivers\x64\3\evil.dll" hash_sha256=39f733ddc03765a3de9f2018d063d66ebc955bd711692dfcd5fb6c7b4287bbbb parent_proc=spoolsv.exe remote_dst=185.174.136.88:443"#.to_string(),
            r#"<131>Nov 28 16:39:56 wkst-fin-055.corp.local sf-engine: ALERT | type=TROJAN | sev=HIGH | rule=Trojan.Banker.TrickBot | outcome=QUARANTINED | ep=wkst-fin-055.corp.local(10.24.12.55) | usr=CORP\ewilson | path="C:\Users\ewilson\AppData\Roaming\winapp\trick.exe" | sha256=ae2d7df1280eae96c1dc79a1a7743685cdb521082fd5dbde228983ac7d4461a6 | proc=wscript.exe:4018 | net=91.219.236.166:443"#.to_string(),
            r#"<134>Nov 28 16:40:05 wkst-eng-014.corp.local sentinelfang-av[4210]: [HIGH][RANSOMWARE] id=SF-300004 sig="Ransom.LockBit.Gen" action=BLOCKED host=wkst-eng-014.corp.local ip=10.24.4.14 os="Windows 10 Pro" user="CORP\jdoe" file="C:\Program Files\Common\enc.exe" sha256=1111111111111111111111111111111111111111111111111111111111111111 proc=powershell.exe pid=4210 c2=198.51.100.44:443"#.to_string(),
            r#"<130>1 2026-11-28T16:40:10Z dc-01.corp.local SentinelFangAV 882 SF-300005 - category=SPYWARE severity=HIGH threat="Spyware.AgentTesla" disposition=QUARANTINED endpoint_ip=10.24.0.10 endpoint_name=dc-01.corp.local account="CORP\svc_backup" target_path="C:\ProgramData\Cache\agent.bin" hash_sha256=2222222222222222222222222222222222222222222222222222222222222222 parent_proc=svchost.exe remote_dst=203.0.113.77:8443"#.to_string(),
            r#"<131>Nov 28 16:40:12 wkst-hr-009.corp.local sf-engine: ALERT | type=MALWARE | sev=MEDIUM | rule=Trojan.Dropper.Emotet | outcome=BLOCKED | ep=wkst-hr-009.corp.local(10.24.9.9) | usr=CORP\mchen | path="C:\Users\mchen\Downloads\invoice.docm" | sha256=3333333333333333333333333333333333333333333333333333333333333333 | proc=winword.exe:2901 | net=192.0.2.55:80"#.to_string(),
        ];

        // 1. Forge with a title-cased source hint containing spaces & punctuation (no auto-promote)
        let (st, Json(synth)) = forge_synth_inner(
            &admin,
            ParsersForgeSynthRequest {
                samples: samples.clone(),
                source_hint: Some("SentinelFang AV (Prod)".to_string()),
                fingerprint: None,
                promote: false,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &base_urls,
            None,
            Some(test_internal_tok),
        )
        .await
        .expect("forge_synth_inner");
        assert_eq!(st, StatusCode::OK);
        assert_eq!(synth["verification"]["passed"], true);
        let parser_name = synth["parser_name"].as_str().unwrap().to_string();
        let parser_yaml = synth["parser_yaml"].as_str().unwrap().to_string();
        assert!(
            ocsf_forge::ir_normalize::is_valid_parser_slug(&parser_name),
            "slugified parser_name required for promote: {parser_name}"
        );

        // 2. Promote via `/api/parsers/forge/promote` inner handler -> HTTP 200, hot-swapped live!
        let (st_p, Json(promoted)) = forge_promote_inner_with_store(
            &admin,
            ParsersForgePromoteRequest {
                yaml: parser_yaml,
                source_hint: Some("sentinelfang_av_prod".to_string()),
                fingerprint: None,
                change_reason: Some("adversarial E2E promote test".to_string()),
                samples: samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            &base_urls,
            Some(test_internal_tok),
            None,
        )
        .await
        .expect("forge_promote_inner_with_store must return 200 OK");
        assert_eq!(st_p, StatusCode::OK, "promote failed: {promoted}");
        assert_eq!(promoted["promoted"], true);
        assert_eq!(promoted["parser_name"], parser_name);

        // 3. Hot-swapped live parser immediately routes all 3 dialects to OCSF 2004!
        for (i, line) in samples.iter().take(3).enumerate() {
            let rec = reg.parse_raw_for_tenant(
                "tenant-adv",
                Some("sentinelfang_av_prod"),
                line,
                1_795_887_000_000,
                0,
            );
            assert_eq!(rec.class_uid, 2004, "dialect {i} must parse to 2004 after hot-swap");
        }

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn wave1e_b1_b2_b4_b7_b8_b9_b11_control_plane_integrity_guards() {
        use axum::routing::post;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("wave1e_guard"))
            .await
            .expect("forge valid parser");
        assert!(artifact.verification.passed);

        let mut editor = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
            permissions::LOG_SOURCES_EDIT,
        ]);
        editor.claims.roles.push("tenant:tenant-w1e".to_string());

        // 1. B1-G5: min_entity_coverage rejects NaN, negative, and < 0.55 overrides!
        for bad_cov in [f64::NAN, -0.2, 0.0, 0.4, 1.2] {
            let err = forge_validate_inner(
                &editor,
                ParsersForgeValidateRequest {
                    parser_yaml: artifact.parser_yaml.clone(),
                    samples: samples.clone(),
                    min_entity_coverage: Some(bad_cov),
                    allow_raw_vrl: false,
                },
                &[],
                None,
            )
            .await;
            assert!(
                matches!(err, Err(ApiError::BadRequest(_))),
                "min_entity_coverage={bad_cov:?} must be rejected with 400 BadRequest"
            );
        }

        // 2. B2: Tampered parser_vrl diverging from embedded IR & raw VRL without IR are rejected!
        let parsed = parse_parser_yaml(&artifact.parser_yaml).unwrap();
        let tampered_vrl = format!("{}\n.message = \"tampered\"\n", parsed.parser_vrl);
        let tampered_yaml = ocsf_forge::vrl_compiler::render_parser_yaml(
            parsed.ir.as_ref().unwrap(),
            &tampered_vrl,
        )
        .unwrap();
        let (st_t, Json(val_t)) = forge_validate_inner(
            &editor,
            ParsersForgeValidateRequest {
                parser_yaml: tampered_yaml,
                samples: samples.clone(),
                min_entity_coverage: None,
                allow_raw_vrl: false,
            },
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(st_t, StatusCode::OK);
        assert_eq!(val_t["passed"], false);
        assert!(val_t["verification"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "IR_VRL_MISMATCH"));

        let raw_no_ir = format!(
            "name: raw_unbacked_ocsf\nocsf_version: \"1.10.0\"\nparser_vrl: |\n{}\n",
            parsed
                .parser_vrl
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let (_, Json(val_raw)) = forge_validate_inner(
            &editor,
            ParsersForgeValidateRequest {
                parser_yaml: raw_no_ir,
                samples: samples.clone(),
                min_entity_coverage: None,
                allow_raw_vrl: true, // non-global-admin tenant user cannot enable allow_raw_vrl!
            },
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(val_raw["passed"], false);
        assert!(val_raw["verification"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "RAW_VRL_REQUIRES_IR"));

        // 3. B4 Honest Rollback: when ingest returns 422 on rollback, PG restores prior revision
        //    and handler returns 422 with `rolled_back: false` (NEVER 200 OK rolled_back=true)!
        let store = InMemoryForgeRegistryStore::default();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-w1e",
                name: &artifact.parser_name,
                yaml_body: &artifact.parser_yaml,
                ir_json: None,
                fingerprint: Some("fp:1"),
                source_hint: Some("wave1e_guard"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "v1",
                actor: Some("u1"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: "tenant-w1e",
                name: &artifact.parser_name,
                yaml_body: &artifact.parser_yaml,
                ir_json: None,
                fingerprint: Some("fp:1"),
                source_hint: Some("wave1e_guard"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "v2",
                actor: Some("u1"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        let rb_rej_app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(|| async {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "promoted": false, "rejection_reason": "v1 schema incompatible" })),
                )
            }),
        );
        let l_rb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_rb = format!("http://{}", l_rb.local_addr().unwrap());
        let h_rb = tokio::spawn(async move {
            let _ = axum::serve(l_rb, rb_rej_app).await;
        });
        let (st_rb, Json(rb_body)) = forge_rollback_inner(
            &editor,
            &artifact.parser_name,
            ParsersForgeRollbackRequest {
                revision: Some(1),
                change_reason: Some("test rollback 422".to_string()),
            },
            std::slice::from_ref(&u_rb),
            None,
            &store,
        )
        .await
        .unwrap();
        assert_eq!(st_rb, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(rb_body["rolled_back"], false);
        assert_eq!(rb_body["persisted"], false);
        assert_eq!(rb_body["revision"], 2, "prior active revision v2 must be restored");
        let after_rb = store
            .get_parser("tenant-w1e", &artifact.parser_name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_rb.current_revision, 2, "PG must have restored v2");
        assert_eq!(
            store
                .list_revisions("tenant-w1e", &artifact.parser_name)
                .await
                .unwrap()
                .len(),
            2,
            "aborted rollback v3 revision must be removed"
        );
        h_rb.abort();

        // 4. B7: 404 on `/internal/parsers/forge/promote` MUST NOT fall back to `/synth`!
        let synth_hits = Arc::new(AtomicUsize::new(0));
        let synth_hits_cl = Arc::clone(&synth_hits);
        let old_node_app = Router::new().route(
            "/internal/parsers/forge/synth",
            post(move || {
                let c = Arc::clone(&synth_hits_cl);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "promoted": true })))
                }
            }),
        );
        let l_old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_old = format!("http://{}", l_old.local_addr().unwrap());
        let h_old = tokio::spawn(async move {
            let _ = axum::serve(l_old, old_node_app).await;
        });
        let old_res = forge_synth_inner_with_stores(
            &editor,
            ParsersForgeSynthRequest {
                samples: samples.clone(),
                source_hint: Some("b7_old_node".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&u_old),
            None,
            None,
            Some(&store),
            None,
        )
        .await;
        match old_res {
            Err(ApiError::ServiceUnavailable(msg)) => {
                assert!(
                    msg.contains("incompatible") && msg.contains("404"),
                    "expected node-incompatible 404 error, got: {msg}"
                );
            }
            other => panic!("expected Err(ServiceUnavailable) on 404 /promote node, got: {other:?}"),
        }
        assert_eq!(
            synth_hits.load(Ordering::SeqCst),
            0,
            "404 on /promote MUST NEVER trigger divergent /synth fallback on ingest node"
        );
        assert!(
            store
                .get_parser("tenant-w1e", "b7_old_node_ocsf")
                .await
                .unwrap()
                .is_none(),
            "aborted PG revision must be reverted when all ingest nodes fail promote"
        );
        h_old.abort();

        // 5. B8: Lock external LLM provider overrides & audit predicate on external LLM calls!
        for forbidden_provider in ["openai", "anthropic", "gemini", "ollama"] {
            let res = select_in_process_backend(Some(forbidden_provider), None);
            assert!(
                matches!(res, Err(ApiError::BadRequest(_))),
                "caller-supplied external provider `{forbidden_provider}` must be rejected"
            );
        }
        assert!(select_in_process_backend(Some("offline"), None).is_ok());
        assert!(select_in_process_backend(Some("deterministic"), None).is_ok());
        assert!(payload_used_external_llm(&json!({
            "promoted": false,
            "via_melod": true,
            "backend_used": "melod:anthropic/claude"
        })));
        assert!(!payload_used_external_llm(&json!({
            "promoted": false,
            "via_melod": false,
            "backend_used": "deterministic-offline"
        })));

        // 6. B9: Active & disabled non-draft log sources must NEVER be hijacked or re-enabled!
        let ls_store = InMemoryLogSourceStore::default();
        let mut disabled_active = draft_log_source_fixture(
            "Disabled Prod Feed",
            "disabled_prod_feed",
            Some(vec!["disabled_prod_feed"]),
        );
        disabled_active.lifecycle_status = "active".to_string();
        disabled_active.deployed = true;
        disabled_active.enabled = false;
        disabled_active.parser_vrl = "# original prod vrl".to_string();
        let disabled_id = disabled_active.id;
        let disabled_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &disabled_id,
        );
        ls_store.insert(disabled_active);

        // Implicit match by name/source_type MUST NOT bind to non-draft source
        let implicit_res = try_activate_log_source_after_promote(
            &editor,
            None,
            "disabled_prod_feed",
            Some("disabled_prod_feed"),
            Some("# hijacked"),
            None,
            Some(&ls_store),
        )
        .await;
        assert!(!implicit_res.activated);
        // Explicit ID pointing at disabled active source MUST NOT silently flip enabled=true!
        let explicit_res = try_activate_log_source_after_promote(
            &editor,
            Some(&disabled_typeid),
            "disabled_prod_feed",
            None,
            Some("# hijacked"),
            None,
            Some(&ls_store),
        )
        .await;
        assert!(!explicit_res.activated);
        let untouched = ls_store.get_row(disabled_id).unwrap();
        assert!(!untouched.enabled, "disabled source must stay disabled");
        assert_eq!(untouched.parser_vrl, "# original prod vrl");

        // 7. B11: Bounded concurrency Semaphore + wall-clock timeout cap reject saturation with 429!
        assert_eq!(MAX_CONCURRENT_FORGE_SYNTHS, 4);
        assert_eq!(FORGE_SYNTH_TIMEOUT_SECS, 180);
        let isolated_sem = tokio::sync::Semaphore::new(MAX_CONCURRENT_FORGE_SYNTHS);
        let mut held_permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_FORGE_SYNTHS {
            held_permits.push(
                acquire_forge_synth_permit_with_wait(&isolated_sem, Duration::from_millis(20))
                    .await
                    .expect("slot under concurrency cap must acquire"),
            );
        }
        let saturated =
            acquire_forge_synth_permit_with_wait(&isolated_sem, Duration::from_millis(20)).await;
        assert!(
            matches!(saturated, Err(ApiError::TooManyRequests(_))),
            "saturated synth semaphore must return 429 TooManyRequests"
        );
        held_permits.pop();
        let recovered =
            acquire_forge_synth_permit_with_wait(&isolated_sem, Duration::from_millis(20)).await;
        assert!(
            recovered.is_ok(),
            "releasing a slot must allow subsequent synth to acquire"
        );
        drop(recovered);
        drop(held_permits);
    }

    #[tokio::test]
    async fn nan_6107_forge_promote_and_synth_run_fast_backparse_and_optional_slow_lane() {
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        // 1. Serde backwards-compatibility: omitting backparse fields defaults recent=true, all=false.
        let synth_default: ParsersForgeSynthRequest = serde_json::from_value(json!({
            "samples": ["{\"a\":1}"],
            "promote": true
        }))
        .expect("deserialize synth request defaults");
        assert!(synth_default.backparse_recent);
        assert!(!synth_default.backparse_all_historical);

        let promote_default: ParsersForgePromoteRequest = serde_json::from_value(json!({
            "yaml": "name: test\nparser_vrl: '. = {}'"
        }))
        .expect("deserialize promote request defaults");
        assert!(promote_default.backparse_recent);
        assert!(!promote_default.backparse_all_historical);

        // 2. Mock ingest node tracking both fast 20-min reparse (flush_first=true) and
        //    multi-tick slow-lane reparse (flush_first=false, max_segments=2).
        let fast_calls = Arc::new(AtomicUsize::new(0));
        let slow_calls = Arc::new(AtomicUsize::new(0));
        let recorded_reqs = Arc::new(Mutex::new(Vec::<Value>::new()));
        let fast_cl = Arc::clone(&fast_calls);
        let slow_cl = Arc::clone(&slow_calls);
        let rec_cl = Arc::clone(&recorded_reqs);

        let app = Router::new()
            .route(
                "/health",
                get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "promoted": true,
                            "generation": 11,
                            "hotswap_us": 210,
                            "parser_name": "vercel_edge_ocsf",
                            "source_type": "vercel_edge"
                        })),
                    )
                }),
            )
            .route(
                "/internal/storage/reparse",
                post(move |Json(body): Json<Value>| {
                    let fc = Arc::clone(&fast_cl);
                    let sc = Arc::clone(&slow_cl);
                    let rec = Arc::clone(&rec_cl);
                    async move {
                        rec.lock().unwrap().push(body.clone());
                        if body["flush_first"].as_bool() == Some(true) {
                            fc.fetch_add(1, Ordering::SeqCst);
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "segments_scanned": 5,
                                    "segments_matched": 2,
                                    "segments_replaced": 2,
                                    "segments_written": 2,
                                    "rows_scanned": 300,
                                    "rows_reparsed": 280,
                                    "rows_reclassified": 275,
                                    "rows_unchanged": 20,
                                    "older_unparsed_segments": 4,
                                    "older_unparsed_rows": 9500,
                                    "duration_ms": 37
                                })),
                            )
                        } else {
                            let tick = sc.fetch_add(1, Ordering::SeqCst);
                            let (replaced, rem_segs, rem_rows) = if tick == 0 {
                                (2usize, 2usize, 4750u64)
                            } else {
                                (2usize, 0usize, 0u64)
                            };
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "segments_matched": replaced,
                                    "segments_replaced": replaced,
                                    "rows_scanned": 4750,
                                    "rows_reparsed": 4750,
                                    "rows_reclassified": 4700,
                                    "remaining_matching_segments": rem_segs,
                                    "remaining_matching_rows": rem_rows,
                                    "duration_ms": 25
                                })),
                            )
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let editor = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
            permissions::LOG_SOURCES_EDIT,
        ]);
        let forge_store = InMemoryForgeRegistryStore::default();
        let ls_store = InMemoryLogSourceStore::default();
        let backparse_jobs = Arc::new(BackparseJobRegistry::new());

        let draft = draft_log_source_fixture(
            "Vercel Edge",
            "splunk_hec",
            Some(vec!["vercel_edge"]),
        );
        let draft_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft.id,
        );
        ls_store.insert(draft);

        // 3. `forge_synth` with `promote: true` & `backparse_recent: true` populates `backparse` summary.
        let (st_synth, Json(synth_resp)) = forge_synth_inner_with_stores_and_backparse(
            &editor,
            ParsersForgeSynthRequest {
                samples: http_proxy_samples(),
                source_hint: Some("vercel_edge".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: Some(draft_typeid.clone()),
                backparse_recent: true,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
            Some(&backparse_jobs),
        )
        .await
        .unwrap();
        assert_eq!(st_synth, StatusCode::OK);
        assert_eq!(synth_resp["promoted"], true);
        assert_eq!(synth_resp["backparse"]["attempted"], true);
        assert_eq!(synth_resp["backparse"]["window_mins"], 20);
        assert_eq!(synth_resp["backparse"]["rows_scanned"], 300);
        assert_eq!(synth_resp["backparse"]["rows_reparsed"], 280);
        assert_eq!(synth_resp["backparse"]["rows_reclassified"], 275);
        assert_eq!(synth_resp["backparse"]["segments_replaced"], 2);
        assert_eq!(synth_resp["backparse"]["older_unparsed_segments"], 4);
        assert_eq!(synth_resp["backparse"]["older_unparsed_rows"], 9500);
        assert!(synth_resp["backparse"]["slow_job"].is_null());
        assert_eq!(fast_calls.load(Ordering::SeqCst), 1);

        let promoted_yaml = synth_resp["parser_yaml"].as_str().unwrap().to_string();

        // 4. `forge_promote` with `backparse_recent: false` skips fast reparse completely.
        let (st_skip, Json(skip_resp)) = forge_promote_inner_with_stores_and_backparse(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml.clone(),
                source_hint: Some("vercel_edge".to_string()),
                fingerprint: None,
                change_reason: Some("skip fast backparse".to_string()),
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: Some(draft_typeid.clone()),
                allow_raw_vrl: false,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
            Some(&backparse_jobs),
        )
        .await
        .unwrap();
        assert_eq!(st_skip, StatusCode::OK);
        assert_eq!(skip_resp["backparse"]["attempted"], false);
        assert_eq!(fast_calls.load(Ordering::SeqCst), 1);

        // 5. `forge_promote` with `backparse_all_historical: true` launches the slow-lane worker
        //    and executes multiple chunked ticks until `remaining_matching_segments == 0`!
        let (st_all, Json(all_resp)) = forge_promote_inner_with_stores_and_backparse(
            &editor,
            ParsersForgePromoteRequest {
                yaml: promoted_yaml,
                source_hint: Some("vercel_edge".to_string()),
                fingerprint: None,
                change_reason: Some("promote with full historical backparse".to_string()),
                samples: http_proxy_samples(),
                min_entity_coverage: None,
                log_source_id: Some(draft_typeid.clone()),
                allow_raw_vrl: false,
                backparse_recent: true,
                backparse_all_historical: true,
            },
            std::slice::from_ref(&node_url),
            None,
            Some(&forge_store),
            Some(&ls_store),
            Some(&backparse_jobs),
        )
        .await
        .unwrap();
        assert_eq!(st_all, StatusCode::OK);
        assert_eq!(all_resp["backparse"]["attempted"], true);
        assert_eq!(all_resp["backparse"]["rows_reparsed"], 280);
        assert_eq!(all_resp["backparse"]["older_unparsed_rows"], 9500);
        let slow_job = &all_resp["backparse"]["slow_job"];
        assert!(slow_job.is_object(), "backparse_all_historical=true must return slow_job snapshot");
        assert_eq!(slow_job["log_source_id"], draft_typeid);
        assert_eq!(slow_job["source_type"], "vercel_edge");

        // Wait for the multi-tick slow-lane worker to drain remaining segments to 0.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let final_snap = loop {
            let snap = backparse_jobs
                .get_job("default", &draft_typeid)
                .expect("slow job registered");
            if snap.status == "completed" || snap.status == "failed" || snap.status == "cancelled" {
                break snap;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for slow-lane backparse job: {snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(final_snap.status, "completed");
        assert_eq!(slow_calls.load(Ordering::SeqCst), 2);
        assert_eq!(final_snap.segments_replaced, 4);
        assert_eq!(final_snap.rows_reparsed, 9500);
        assert_eq!(final_snap.rows_reclassified, 9400);
        assert_eq!(final_snap.remaining_segments, 0);
        assert_eq!(final_snap.remaining_rows, 0);

        handle.abort();
    }

    #[tokio::test]
    async fn b9_forge_promote_unifies_log_source_versions_links_fk_stores_verification_and_aligns_slug()
    {
        use axum::{routing::post, Router};
        let promote_app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(|Json(body): Json<Value>| async move {
                let yaml = body["parser_yaml"]
                    .as_str()
                    .or_else(|| body["yaml"].as_str())
                    .unwrap_or("");
                let parsed = parse_parser_yaml(yaml).unwrap();
                let st_raw = parsed.source_type.as_deref().unwrap_or(&parsed.name);
                // Simulate an ingest node returning a legacy `*_ocsf` source_type to verify
                // canonical alignment with target `log_sources.match_values`!
                (
                    StatusCode::OK,
                    Json(json!({
                        "promoted": true,
                        "parser_name": parsed.name,
                        "source_type": format!("{}_ocsf", st_raw.trim_end_matches("_ocsf")),
                        "generation": 7,
                        "hotswap_us": 42,
                        "persisted_path": "/tmp/forged.yaml",
                    })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, promote_app).await.unwrap();
        });
        let node_url = format!("http://{addr}");

        let editor = auth_with_perms(&[
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
            permissions::LOG_SOURCES_EDIT,
        ]);
        let forge_store = InMemoryForgeRegistryStore::default();
        let ls_store = InMemoryLogSourceStore::default();

        let draft = draft_log_source_fixture(
            "Acme Perimeter FW",
            "routed",
            Some(vec!["acme_perimeter_fw"]),
        );
        let draft_uuid = draft.id;
        let draft_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &draft_uuid,
        );
        ls_store.insert(draft);

        let samples = http_proxy_samples();
        let expected_samples_count = samples.len() as i32;

        let (st, Json(resp)) = forge_synth_inner_with_stores(
            &editor,
            ParsersForgeSynthRequest {
                samples,
                source_hint: Some("acme_perimeter_fw_ocsf".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: Some(draft_typeid.clone()),
                backparse_recent: false,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&node_url),
            None,
            None,
            Some(&forge_store),
            Some(&ls_store),
        )
        .await
        .unwrap();

        assert_eq!(st, StatusCode::OK);
        assert_eq!(resp["promoted"], true);
        assert_eq!(resp["log_source_activated"], true);
        assert_eq!(resp["log_source_id"], draft_typeid);
        // Promoted source_type MUST align cleanly with target `match_values[0]` (no `_ocsf`!).
        assert_eq!(resp["source_type"], "acme_perimeter_fw");

        // 1. Real `log_source_versions` entry created with next version_number, active VRL,
        //    canonical change_reason, and actor `created_by`.
        let versions = ls_store.versions_for(draft_uuid);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version_number, 1);
        assert!(versions[0].is_active);
        assert_eq!(versions[0].change_reason, FORGED_LOG_SOURCE_VERSION_CHANGE_REASON);
        assert_eq!(versions[0].created_by, Some(editor.user_id()));
        assert!(!versions[0].parser_vrl.trim().is_empty());

        // 2. `forged_parsers.log_source_id` linked to `draft_uuid` & surfaced in `list_parsers`.
        let parser_name = resp["parser_name"].as_str().unwrap();
        let persisted = forge_store
            .get_parser("default", parser_name)
            .await
            .unwrap()
            .expect("forged_parsers row persisted");
        assert_eq!(persisted.log_source_id, Some(draft_uuid));
        let listed = forge_store.list_parsers("default").await.unwrap();
        assert_eq!(listed[0].log_source_id.as_deref(), Some(draft_typeid.as_str()));

        // 3. `forged_parser_revisions` recorded `samples_count` + `verification_json`.
        let revs = forge_store
            .list_revisions("default", parser_name)
            .await
            .unwrap();
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].samples_count, Some(expected_samples_count));
        assert!(
            revs[0]
                .verification_json
                .as_ref()
                .and_then(|v| v.get("passed"))
                .and_then(Value::as_bool)
                == Some(true),
            "expected verification_json with passed=true, got {:?}",
            revs[0].verification_json
        );

        // 4. Direct helper unit check: mismatched auto-slug aligns to target `match_values[0]`.
        let target = ls_store.get_row(draft_uuid).unwrap();
        assert_eq!(
            align_canonical_source_type_with_log_source(&target, "auto_deadbeef_ocsf"),
            "acme_perimeter_fw"
        );
        assert_eq!(
            align_canonical_source_type_with_log_source(&target, "acme_perimeter_fw_ocsf"),
            "acme_perimeter_fw"
        );

        handle.abort();
    }

    // =========================================================================
    // R2 bug 1: background reconciler vs interactive repair / delete races
    // =========================================================================

    /// A stateful mock ingest node that behaves like the pre-fix ingest: promote takes a single
    /// permit (instant 429 when busy), takes ~300 ms, and only then installs the parser; delete
    /// unloads at once. `promote_started` fires when a promote holds the permit.
    #[derive(Clone)]
    struct R2MockIngest {
        parsers: Arc<std::sync::Mutex<BTreeMap<(String, String), String>>>,
        busy: Arc<tokio::sync::Semaphore>,
        promote_started: Arc<tokio::sync::Notify>,
        promotes: Arc<std::sync::Mutex<Vec<(String, u16)>>>,
    }

    impl R2MockIngest {
        async fn spawn() -> (Self, String, tokio::task::JoinHandle<()>) {
            use axum::extract::Path as AxPath;
            use axum::http::HeaderMap;
            use axum::routing::{delete, get, post};
            use axum::Router;
            let mock = R2MockIngest {
                parsers: Arc::default(),
                busy: Arc::new(tokio::sync::Semaphore::new(1)),
                promote_started: Arc::default(),
                promotes: Arc::default(),
            };
            let m_promote = mock.clone();
            let m_delete = mock.clone();
            let app = Router::new()
                .route(
                    "/internal/parsers/forge/status",
                    get(|| async { (StatusCode::OK, Json(json!({ "drift_telemetry": [] }))) }),
                )
                .route(
                    "/internal/parsers/forge/promote",
                    post(move |headers: HeaderMap, Json(body): Json<Value>| {
                        let m = m_promote.clone();
                        async move {
                            let tenant = headers
                                .get("X-Tenant-Id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let yaml = body["parser_yaml"].as_str().unwrap_or("").to_string();
                            let name = parse_parser_yaml(&yaml)
                                .map(|p| p.name)
                                .ok()
                                .or_else(|| body["source_hint"].as_str().map(str::to_owned))
                                .unwrap_or_default();
                            let Ok(_permit) = m.busy.clone().try_acquire_owned() else {
                                m.promotes.lock().unwrap().push((name, 429));
                                return (
                                    StatusCode::TOO_MANY_REQUESTS,
                                    Json(json!({ "error": "forge synthesizer is busy (concurrency limit reached)" })),
                                );
                            };
                            m.promote_started.notify_one();
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            m.parsers.lock().unwrap().insert((tenant, name.clone()), yaml);
                            m.promotes.lock().unwrap().push((name.clone(), 200));
                            (
                                StatusCode::OK,
                                Json(json!({ "promoted": true, "generation": 2, "parser_name": name })),
                            )
                        }
                    }),
                )
                .route(
                    "/internal/parsers/forge/{name}",
                    delete(move |headers: HeaderMap, AxPath(name): AxPath<String>| {
                        let m = m_delete.clone();
                        async move {
                            let tenant = headers
                                .get("X-Tenant-Id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let removed = m.parsers.lock().unwrap().remove(&(tenant, name)).is_some();
                            (StatusCode::OK, Json(json!({ "deleted": removed })))
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let h = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (mock, url, h)
        }

        fn yaml_for(&self, tenant: &str, name: &str) -> Option<String> {
            self.parsers
                .lock()
                .unwrap()
                .get(&(tenant.to_string(), name.to_string()))
                .cloned()
        }
    }

    /// Store wrapper that parks a "drift repair" upsert right after the row is written to
    /// Postgres (before the caller fans out) until the test releases it. This pins the exact
    /// interleaving from the live bug: PG holds revision 2 while the repair has not promoted.
    struct R2GatedStore {
        inner: Arc<InMemoryForgeRegistryStore>,
        upserted: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl ForgeRegistryStore for R2GatedStore {
        async fn upsert_parser_revision(
            &self,
            input: UpsertForgedParserInput<'_>,
        ) -> Result<ForgedParserRecord, ApiError> {
            let gate = input.change_reason == "drift repair";
            let rec = self.inner.upsert_parser_revision(input).await?;
            if gate {
                self.upserted.notify_one();
                self.release.notified().await;
            }
            Ok(rec)
        }
        async fn list_parsers(&self, t: &str) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
            self.inner.list_parsers(t).await
        }
        async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
            self.inner.list_all_parsers().await
        }
        async fn get_parser(&self, t: &str, n: &str) -> Result<Option<ForgedParserRecord>, ApiError> {
            self.inner.get_parser(t, n).await
        }
        async fn list_revisions(&self, t: &str, n: &str) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
            self.inner.list_revisions(t, n).await
        }
        async fn get_revision(
            &self,
            t: &str,
            n: &str,
            r: i32,
        ) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
            self.inner.get_revision(t, n, r).await
        }
        async fn set_status(
            &self,
            t: &str,
            n: &str,
            st: &str,
            a: Option<&str>,
        ) -> Result<Option<ForgedParserRecord>, ApiError> {
            self.inner.set_status(t, n, st, a).await
        }
        async fn delete_parser(
            &self,
            t: &str,
            n: &str,
            a: Option<&str>,
            r: &str,
        ) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
            self.inner.delete_parser(t, n, a, r).await
        }
        async fn revert_uncommitted_promotion(
            &self,
            t: &str,
            n: &str,
            r: i32,
            y: Option<&str>,
            p: Option<&ForgedParserRecord>,
        ) -> Result<(), ApiError> {
            self.inner.revert_uncommitted_promotion(t, n, r, y, p).await
        }
    }

    /// R2 bug 1 (NANO-SERVER-K / -V): a reconcile pass that runs while an interactive repair
    /// has written revision 2 to Postgres but not yet fanned it out must not push that revision
    /// itself. Before the fix the reconciler took the node's only promote permit, the repair got
    /// 429 -> 503 + Postgres revert, and the reconciler's push landed rev 2 as a ghost.
    #[tokio::test]
    async fn r2_bug1_reconcile_during_repair_does_not_503_or_leave_a_ghost() {
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&http_proxy_samples(), Some("r2_race"))
            .await
            .unwrap();
        assert!(artifact.verification.passed);
        let parser_name = artifact.parser_name.clone();
        let tenant = "tenant-r2race";

        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        inner
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: &parser_name,
                yaml_body: &artifact.parser_yaml,
                ir_json: extract_ir_json_from_yaml(&artifact.parser_yaml).as_ref(),
                fingerprint: Some("fp:v1"),
                source_hint: Some(&parser_name),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        let (mock, url, h) = R2MockIngest::spawn().await;
        mock.parsers
            .lock()
            .unwrap()
            .insert((tenant.to_string(), parser_name.clone()), artifact.parser_yaml.clone());

        let store = Arc::new(R2GatedStore {
            inner: Arc::clone(&inner),
            upserted: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        });
        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let drifted = r#"{"timestamp":"2026-11-20T12:09:00Z","client_ip":"10.20.9.9","method":"GET","host":"edge2.example.com","path":"/v2/ping","full_url":"https://edge2.example.com/v2/ping","status_code":200,"user_agent":"Edge/2","bytes_out":256,"edge_pop":"lhr-01"}"#;

        let repair = {
            let store = Arc::clone(&store);
            let url = url.clone();
            let parser_name = parser_name.clone();
            tokio::spawn(async move {
                forge_repair_inner_with_store(
                    &editor,
                    ParsersForgeRepairRequest {
                        existing_yaml: None,
                        parser_name: Some(parser_name),
                        drifted_samples: vec![drifted.to_string()],
                        fingerprint: None,
                        promote: true,
                        provider: Some("offline".to_string()),
                        max_rounds: Some(2),
                        allow_global_builtin_override: false,
                    },
                    std::slice::from_ref(&url),
                    None,
                    Some("tok"),
                    &[],
                    &[],
                    Some(store.as_ref() as &dyn ForgeRegistryStore),
                )
                .await
            })
        };

        // Postgres now holds revision 2; the repair has not fanned out yet.
        tokio::time::timeout(Duration::from_secs(30), store.upserted.notified())
            .await
            .expect("repair never wrote its revision");
        assert_eq!(inner.get_parser(tenant, &parser_name).await.unwrap().unwrap().current_revision, 2);

        let reconcile_done = Arc::new(tokio::sync::Notify::new());
        let reconcile = {
            let store = Arc::clone(&store);
            let url = url.clone();
            let done = Arc::clone(&reconcile_done);
            tokio::spawn(async move {
                let r = reconcile_forged_parsers_to_ingest(
                    store.as_ref(),
                    std::slice::from_ref(&url),
                    Some("tok"),
                )
                .await;
                done.notify_one();
                r
            })
        };
        // Let the reconcile pass either finish or get its promote onto the node (pre-fix).
        tokio::select! {
            _ = mock.promote_started.notified() => {}
            _ = reconcile_done.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("reconcile pass hung"),
        }
        store.release.notify_one();

        let (st, Json(body)) = repair.await.unwrap().expect("repair must not fail with 503");
        let rep = reconcile.await.unwrap().unwrap();
        // Let any late promote land before we compare.
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(st, StatusCode::OK, "repair response: {body}");
        assert_eq!(body["promoted_v2"], true);
        assert_eq!(rep.skipped_in_flight, 1, "reconcile must skip the parser the repair holds: {rep:?}");
        assert!(
            mock.promotes.lock().unwrap().iter().all(|(_, code)| *code == 200),
            "no promote may be refused: {:?}",
            mock.promotes.lock().unwrap()
        );
        let pg = inner.get_parser(tenant, &parser_name).await.unwrap().unwrap();
        assert_eq!(pg.current_revision, 2);
        assert_eq!(
            mock.yaml_for(tenant, &parser_name).as_deref(),
            Some(pg.yaml_body.as_str()),
            "ingest parser set must equal Postgres after reconcile + repair"
        );

        // A later reconcile pass converges on the same state.
        let rep2 = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&url), Some("tok"))
            .await
            .unwrap();
        assert_eq!(rep2.failed_operations, 0);
        assert_eq!(mock.yaml_for(tenant, &parser_name).as_deref(), Some(pg.yaml_body.as_str()));
        h.abort();
    }

    async fn r2_seed_simple(store: &InMemoryForgeRegistryStore, tenant: &str, name: &str) -> String {
        let yaml = format!("name: {name}\nparser_vrl: '. = {{}}'");
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name,
                yaml_body: &yaml,
                ir_json: None,
                fingerprint: Some("fp:r2"),
                source_hint: Some(name),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "seed",
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        yaml
    }

    /// R2 bug 1: a delete that lands while a reconcile push of the same parser is in flight
    /// must win. Before the fix the delete unloaded the parser and the reconciler's slower
    /// promote then installed it again (a ghost parser with no Postgres row).
    #[tokio::test]
    async fn r2_bug1_delete_during_reconcile_leaves_no_ghost_parser() {
        let tenant = "tenant-r2del";
        let name = "r2_del_ocsf";
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        r2_seed_simple(&store, tenant, name).await;
        let (mock, url, h) = R2MockIngest::spawn().await;

        let reconcile = {
            let store = Arc::clone(&store);
            let url = url.clone();
            tokio::spawn(async move {
                reconcile_forged_parsers_to_ingest(store.as_ref(), std::slice::from_ref(&url), Some("tok"))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(10), mock.promote_started.notified())
            .await
            .expect("reconcile never pushed the parser");

        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let (st, Json(body)) =
            forge_delete_inner(&editor, name, std::slice::from_ref(&url), Some("tok"), store.as_ref())
                .await
                .unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["sync_complete"], true);
        let rep = reconcile.await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert!(store.get_parser(tenant, name).await.unwrap().is_none());
        assert_eq!(
            mock.yaml_for(tenant, name),
            None,
            "ingest must not keep a parser that Postgres deleted"
        );
        h.abort();
    }

    /// R2 bug 1, multi-replica: a writer on ANOTHER API replica does not share this process's
    /// key lock. If it deletes the parser while the leader's reconcile push is in flight, the
    /// reconciler's post-fan-out re-check sees the row is gone and unloads it again.
    #[tokio::test]
    async fn r2_bug1_reconcile_heals_a_change_made_by_another_replica_mid_fanout() {
        let tenant = "tenant-r2heal";
        let name = "r2_heal_ocsf";
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        r2_seed_simple(&store, tenant, name).await;
        let (mock, url, h) = R2MockIngest::spawn().await;

        let reconcile = {
            let store = Arc::clone(&store);
            let url = url.clone();
            tokio::spawn(async move {
                reconcile_forged_parsers_to_ingest(store.as_ref(), std::slice::from_ref(&url), Some("tok"))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(10), mock.promote_started.notified())
            .await
            .expect("reconcile never pushed the parser");
        // "Other replica": delete in Postgres and unload, without this process's key lock.
        let deleted = store
            .delete_parser(tenant, name, Some("other"), "deleted")
            .await
            .unwrap()
            .unwrap();
        let (_synced, failed) =
            fanout_delete_to_ingest(std::slice::from_ref(&url), name, tenant, Some("tok"), Some(deleted.archived_revision)).await;
        assert!(failed.is_empty());

        let rep = reconcile.await.unwrap().unwrap();
        assert_eq!(rep.healed, 1, "{rep:?}");
        assert_eq!(mock.yaml_for(tenant, name), None, "the reconciler must unload its stale push");
        h.abort();
    }

    #[tokio::test]
    async fn r2_bug1_forge_key_lock_is_shared_per_tenant_and_name() {
        let a = forge_key_lock("t1", "Parser_A");
        let b = forge_key_lock("t1", "parser_a");
        assert!(Arc::ptr_eq(&a, &b), "names compare case-insensitively");
        let other_tenant = forge_key_lock("t2", "parser_a");
        assert!(!Arc::ptr_eq(&a, &other_tenant), "tenants never share a lock");
        let _g = a.clone().try_lock_owned().unwrap();
        assert!(b.clone().try_lock_owned().is_err());
        assert!(other_tenant.clone().try_lock_owned().is_ok());
    }

    // ---------------------------------------------------------------------------------------
    // FABLE wave 1, scenario A: two API replicas against a REAL ingest node. The in-process
    // key lock is shared by everything in this test binary, so "replica B" acts through the
    // store and the fan-out primitives directly (no lock), the way another process would.
    // ---------------------------------------------------------------------------------------

    const F1_TOKEN: &str = "fable1-api-token";

    async fn f1_start_ingest(dir: &std::path::Path) -> nano_spool::ingest::IngestServerHandle {
        use nano_spool::ingest::{serve_with_config, ForgeAutoSynthesizer, IngestServerConfig, ParserRegistry};
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(dir.to_path_buf()),
            forge: Some(Arc::new(ForgeAutoSynthesizer::offline())),
            internal_control_token: Some(F1_TOKEN.to_string()),
            ..IngestServerConfig::default()
        };
        serve_with_config("127.0.0.1:0".parse().unwrap(), Arc::new(ParserRegistry::new()), None, cfg)
            .await
            .expect("bind ingest")
    }

    /// The YAML the real ingest node has ACTIVE for `(tenant, name)`, or `None`.
    async fn f1_active_yaml(base: &str, dir: &std::path::Path, tenant: &str, name: &str) -> Option<String> {
        let (st, Json(body)) = proxy_get_to_ingest(base, "status", Some(tenant), Some(F1_TOKEN), 10)
            .await
            .unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        let listed = body["auto_forged_parsers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["parser_name"] == name && p["disabled"] != true);
        if !listed {
            return None;
        }
        let tdir = nano_spool::ingest::forge_bridge::sanitize_tenant_dir(tenant).unwrap();
        std::fs::read_to_string(dir.join(tdir).join(name).join("parser.yaml")).ok()
    }

    async fn f1_forged(hint: &str) -> (String, String) {
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let art = engine.forge(&http_proxy_samples(), Some(hint)).await.unwrap();
        assert!(art.verification.passed);
        (art.parser_name, art.parser_yaml)
    }

    async fn f1_seed(store: &InMemoryForgeRegistryStore, tenant: &str, name: &str, yaml: &str, reason: &str) -> ForgedParserRecord {
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name,
                yaml_body: yaml,
                ir_json: None,
                fingerprint: Some("fp:f1"),
                source_hint: Some(name),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: reason,
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap()
    }

    /// Store view of a replica that listed and re-read the parser BEFORE another replica
    /// changed it: the reconciler's first `get_parser` returns the snapshot, every later read
    /// sees Postgres as it is.
    struct F1StaleFirstRead {
        inner: Arc<InMemoryForgeRegistryStore>,
        snapshot: tokio::sync::Mutex<Option<ForgedParserRecord>>,
    }

    #[async_trait]
    impl ForgeRegistryStore for F1StaleFirstRead {
        async fn upsert_parser_revision(&self, input: UpsertForgedParserInput<'_>) -> Result<ForgedParserRecord, ApiError> {
            self.inner.upsert_parser_revision(input).await
        }
        async fn list_parsers(&self, t: &str) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
            self.inner.list_parsers(t).await
        }
        async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
            Ok(self.snapshot.lock().await.clone().into_iter().collect())
        }
        async fn get_parser(&self, t: &str, n: &str) -> Result<Option<ForgedParserRecord>, ApiError> {
            if let Some(snap) = self.snapshot.lock().await.take() {
                return Ok(Some(snap));
            }
            self.inner.get_parser(t, n).await
        }
        async fn list_revisions(&self, t: &str, n: &str) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
            self.inner.list_revisions(t, n).await
        }
        async fn get_revision(&self, t: &str, n: &str, r: i32) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
            self.inner.get_revision(t, n, r).await
        }
        async fn set_status(&self, t: &str, n: &str, st: &str, a: Option<&str>) -> Result<Option<ForgedParserRecord>, ApiError> {
            self.inner.set_status(t, n, st, a).await
        }
        async fn delete_parser(&self, t: &str, n: &str, a: Option<&str>, r: &str) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
            self.inner.delete_parser(t, n, a, r).await
        }
        async fn revert_uncommitted_promotion(&self, t: &str, n: &str, r: i32, y: Option<&str>, p: Option<&ForgedParserRecord>) -> Result<(), ApiError> {
            self.inner.revert_uncommitted_promotion(t, n, r, y, p).await
        }
    }

    /// Replica B repairs the parser to revision 2 and fans it out. Replica A's reconcile pass
    /// read revision 1 before that and pushes it afterwards. The node must keep revision 2,
    /// and A's post-check must end on what Postgres holds.
    #[tokio::test]
    async fn fable1_stale_reconcile_from_another_replica_never_overwrites_a_newer_revision() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f1-race";
        let (name, yaml) = f1_forged("f1_race").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v1.as_str()));

        // Replica B: Postgres-first revision 2, then fan-out.
        let rec2 = f1_seed(&inner, tenant, &name, &v2, "drift repair").await;
        assert_eq!(rec2.current_revision, 2);
        let out = fanout_promote_parser_yaml(&urls, &v2, tenant, None, Some(&name), &[], false, true, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec2)))
            .await
            .unwrap();
        assert!(matches!(out, FanoutPromoteResult::Promoted(ref o) if o.synced_nodes.len() == 1));

        // Replica A: a direct stale push of revision 1 is refused...
        match fanout_promote_parser_yaml(&urls, &v1, tenant, None, Some(&name), &[], false, false, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec1)))
            .await
            .unwrap()
        {
            FanoutPromoteResult::Promoted(o) => {
                assert!(o.synced_nodes.is_empty() && o.failed_nodes.is_empty(), "{:?}", o.failed_nodes);
                assert_eq!(o.superseded_nodes.len(), 1);
                assert_eq!(o.superseded_nodes[0].active_revision, Some(2));
            }
            FanoutPromoteResult::Rejected422 { body, .. } => panic!("unexpected 422: {body}"),
        }
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));

        // ...and so is its whole reconcile pass working from the stale read.
        let stale = F1StaleFirstRead { inner: Arc::clone(&inner), snapshot: tokio::sync::Mutex::new(Some(rec1.clone())) };
        let rep = reconcile_forged_parsers_to_ingest(&stale, &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(rep.healed, 1, "post-check re-pushes Postgres' revision 2: {rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));

        // Replica A's compensation of an aborted revision it no longer owns cannot clobber 2.
        compensate_synced_nodes_after_fanout_failure(&urls, &name, tenant, false, Some(&rec1), Some(F1_TOKEN), Some(5)).await;
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));
        h.shutdown().await;
    }

    /// Replica B deletes the parser (Postgres archives revision 2 and the delete fans out).
    /// Replica A's reconcile pass read revision 1 before the delete. The parser must not come
    /// back, also after the ingest node restarts and a stale push is replayed.
    #[tokio::test]
    async fn fable1_deleted_parser_never_comes_back_including_across_an_ingest_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f1-del";
        let (name, yaml) = f1_forged("f1_del").await;
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &yaml, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.is_some());

        // Replica B deletes through the real handler (it holds its own process' lock).
        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let (st, Json(body)) = forge_delete_inner(&editor, &name, &urls, Some(F1_TOKEN), inner.as_ref()).await.unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["sync_complete"], true, "{body}");
        assert_eq!(body["archived_revision"], 2);
        assert!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.is_none());

        // Replica A's reconcile pass from the pre-delete read pushes revision 1: refused, and
        // its post-check sees the row is gone.
        let stale = F1StaleFirstRead { inner: Arc::clone(&inner), snapshot: tokio::sync::Mutex::new(Some(rec1.clone())) };
        let rep = reconcile_forged_parsers_to_ingest(&stale, &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.is_none(), "deleted parser came back");

        // Restart ingest on the same data dir, then replay the stale push.
        h.shutdown().await;
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        assert!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.is_none());
        let out = fanout_promote_parser_yaml(&urls, &yaml, tenant, None, Some(&name), &[], false, false, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec1)))
            .await
            .unwrap();
        assert!(matches!(out, FanoutPromoteResult::Promoted(ref o) if o.superseded_nodes.len() == 1 && o.superseded_nodes[0].tombstone_revision == Some(2)));
        assert!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.is_none(), "tombstone lost across restart");

        // A later legitimate re-create gets revision 3 and goes live.
        let rec3 = f1_seed(&inner, tenant, &name, &yaml, "re-created").await;
        assert_eq!(rec3.current_revision, 3);
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(yaml.as_str()));
        h.shutdown().await;
    }

    /// The known remaining gap from R2: a promotion reached the node, its fan-out failed
    /// elsewhere, Postgres reverted to revision 1, but the compensation never reached this
    /// node, which keeps revision 2 (a ghost). The guard alone would freeze the ghost; the
    /// reconciler must see that Postgres never committed revision 2 and replace it.
    #[tokio::test]
    async fn fable1_reconcile_replaces_a_ghost_revision_postgres_reverted() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f1-ghost";
        let (name, yaml) = f1_forged("f1_ghost").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2 ghost\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();

        let rec2 = f1_seed(&inner, tenant, &name, &v2, "drift repair").await;
        fanout_promote_parser_yaml(&urls, &v2, tenant, None, Some(&name), &[], false, true, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec2)))
            .await
            .unwrap();
        // Postgres revert succeeds; the node-side compensation is lost.
        inner.revert_uncommitted_promotion(tenant, &name, 2, None, Some(&rec1)).await.unwrap();
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));

        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.healed, 1, "{rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v1.as_str()));

        // Postgres then reuses revision 2 for a real promotion: an equal revision is accepted.
        let v2b = format!("{yaml}\n# v2 real\n");
        let rec2b = f1_seed(&inner, tenant, &name, &v2b, "promote").await;
        assert_eq!(rec2b.current_revision, 2);
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2b.as_str()));
        h.shutdown().await;
    }

    /// The node's listing for `name`: `Some(disabled)`, or `None` when it does not have it.
    async fn f2_listed_disabled(base: &str, tenant: &str, name: &str) -> Option<bool> {
        let (st, Json(body)) = proxy_get_to_ingest(base, "status", Some(tenant), Some(F1_TOKEN), 10)
            .await
            .unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        body["auto_forged_parsers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["parser_name"] == name)
            .map(|p| p["disabled"] == true)
    }

    /// FABLE wave 2: replica B promotes revision 2; replica A's disable of the row it read at
    /// revision 1 arrives afterwards. The API sends the revision, the node refuses the stale
    /// toggle (superseded, not failed), and the parser stays enabled on revision 2.
    #[tokio::test]
    async fn fable2_stale_status_toggle_from_another_replica_is_superseded() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f2-toggle";
        let (name, yaml) = f1_forged("f2_toggle").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        let rec2 = f1_seed(&inner, tenant, &name, &v2, "repair").await;
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));

        let out = fanout_status_update_to_ingest(
            &urls, &name, "disabled", &rec1.yaml_body, tenant, None, None, Some(F1_TOKEN), Some(rec1.current_revision),
        )
        .await;
        assert!(out.synced.is_empty() && out.failed.is_empty(), "{out:?}");
        assert_eq!(out.superseded.len(), 1, "{out:?}");
        assert_eq!(out.superseded[0].active_revision, Some(2));
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, Some(false), "stale disable landed");

        // The same toggle at the current revision applies; a stale enable cannot undo it.
        let out = fanout_status_update_to_ingest(
            &urls, &name, "disabled", &rec2.yaml_body, tenant, None, None, Some(F1_TOKEN), Some(rec2.current_revision),
        )
        .await;
        assert_eq!(out.synced.len(), 1, "{out:?}");
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, Some(true));
        let out = fanout_status_update_to_ingest(
            &urls, &name, "active", &rec1.yaml_body, tenant, None, None, Some(F1_TOKEN), Some(rec1.current_revision),
        )
        .await;
        assert_eq!(out.superseded.len(), 1, "{out:?}");
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, Some(true), "stale enable landed");
        h.shutdown().await;
    }

    /// FABLE wave 2: replica B deletes the parser (tombstone at the archive revision). Replica
    /// A re-enables from a row it read before the delete. Before the fix the node answered 404
    /// to the toggle and the API's promote fallback, sent without a revision, put the deleted
    /// parser back. Now the toggle and its fallback carry the revision and are refused.
    #[tokio::test]
    async fn fable2_stale_reenable_cannot_resurrect_a_deleted_parser_via_the_promote_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f2-resurrect";
        let (name, yaml) = f1_forged("f2_resurrect").await;
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &yaml, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, Some(false));

        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let (st, Json(body)) = forge_delete_inner(&editor, &name, &urls, Some(F1_TOKEN), inner.as_ref()).await.unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, None);

        let out = fanout_status_update_to_ingest(
            &urls, &name, "active", &rec1.yaml_body, tenant, None, Some(&name), Some(F1_TOKEN), Some(rec1.current_revision),
        )
        .await;
        assert!(out.synced.is_empty(), "stale re-enable was applied: {out:?}");
        assert_eq!(out.superseded.len(), 1, "{out:?}");
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, None, "deleted parser came back");
        h.shutdown().await;
    }

    /// FABLE wave 2: a disabled Postgres row whose node holds a ghost revision (a promotion
    /// Postgres reverted, whose compensation never reached the node). The revisioned disable
    /// is refused as stale, so the reconciler replaces the ghost with the Postgres content
    /// (compare-and-set) and disables it again at the Postgres revision.
    #[tokio::test]
    async fn fable2_reconcile_heals_a_ghost_under_a_disabled_row() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f2-ghost";
        let (name, yaml) = f1_forged("f2_ghost").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2 ghost\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        let rec2 = f1_seed(&inner, tenant, &name, &v2, "drift repair").await;
        fanout_promote_parser_yaml(&urls, &v2, tenant, None, Some(&name), &[], false, true, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec2)))
            .await
            .unwrap();
        inner.revert_uncommitted_promotion(tenant, &name, 2, None, Some(&rec1)).await.unwrap();
        inner.set_status(tenant, &name, "disabled", None).await.unwrap().expect("row");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v2.as_str()));

        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.healed, 1, "{rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f2_listed_disabled(&urls[0], tenant, &name).await, Some(true));
        let tenant_dir = nano_spool::ingest::forge_bridge::sanitize_tenant_dir(tenant).unwrap();
        let on_disk = std::fs::read_to_string(dir.join(tenant_dir).join(&name).join("parser.yaml")).unwrap();
        assert_eq!(on_disk, v1, "ghost content must be replaced by the Postgres revision");
        h.shutdown().await;
    }

    /// Two replicas race interactive promotes, deletes and reconcile passes on one parser
    /// against a real ingest node. Whatever the interleaving, once the dust settles one
    /// reconcile pass leaves the node exactly on Postgres (or without the parser if Postgres
    /// deleted it), and no write ever moved the node to a revision lower than one it held.
    #[tokio::test]
    async fn fable1_concurrent_replicas_converge_on_postgres() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f1-storm";
        let (name, yaml) = f1_forged("f1_storm").await;
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&inner, tenant, &name, &format!("{yaml}\n# seed\n"), "initial").await;

        for round in 0..6u32 {
            let mut tasks = Vec::new();
            for worker in 0..4u32 {
                let inner = Arc::clone(&inner);
                let urls = urls.clone();
                let name = name.clone();
                let yaml = yaml.clone();
                tasks.push(tokio::spawn(async move {
                    match (round + worker) % 4 {
                        0 | 1 => {
                            // "Replica B": Postgres-first promote + fan-out, no process lock.
                            let rec = f1_seed(&inner, tenant, &name, &format!("{yaml}\n# r{round} w{worker}\n"), "promote").await;
                            let _ = fanout_promote_parser_yaml(&urls, &rec.yaml_body, tenant, None, Some(&name), &[], false, false, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec))).await;
                        }
                        2 => {
                            if let Ok(Some(d)) = inner.delete_parser(tenant, &name, Some("b"), "deleted").await {
                                let _ = fanout_delete_to_ingest(&urls, &name, tenant, Some(F1_TOKEN), Some(d.archived_revision)).await;
                            }
                        }
                        _ => {
                            let _ = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await;
                        }
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
            assert_eq!(rep.failed_operations, 0, "round {round}: {rep:?}");
            let pg = inner.get_parser(tenant, &name).await.unwrap();
            let live = f1_active_yaml(&urls[0], &dir, tenant, &name).await;
            assert_eq!(live, pg.as_ref().map(|r| r.yaml_body.clone()), "round {round}: ingest diverged from Postgres");
        }
        h.shutdown().await;
    }

    fn f1_docker(args: &[&str]) {
        let st = std::process::Command::new("docker").args(args).status().expect("docker");
        assert!(st.success(), "docker {args:?} failed");
    }

    /// FABLE wave 1, scenario C: the forged-parser reconciler against a REAL Postgres and a real
    /// ingest node, through an ingest outage and a Postgres outage (the container is stopped and
    /// started). Every pass returns (no panic, no hang past the pool's acquire timeout), leaves
    /// no forge key lock held, and the first pass after recovery converges.
    ///
    /// Needs `R2FIX_PG_OUTAGE_URL` and `R2FIX_PG_OUTAGE_CONTAINER` (a throwaway Postgres this test
    /// may stop and start); skipped otherwise. The Postgres outage lasts `FABLE1_OUTAGE_SECS`
    /// (default 10).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fable1_reconciler_recovers_from_ingest_and_postgres_outages() {
        let (Ok(url), Ok(container)) =
            (std::env::var("R2FIX_PG_OUTAGE_URL"), std::env::var("R2FIX_PG_OUTAGE_CONTAINER"))
        else {
            eprintln!("skipped: set R2FIX_PG_OUTAGE_URL and R2FIX_PG_OUTAGE_CONTAINER");
            return;
        };
        let outage = Duration::from_secs(
            std::env::var("FABLE1_OUTAGE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(10),
        );
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&url)
            .await
            .unwrap();
        for stmt in [
            "DROP TABLE IF EXISTS forged_parser_revisions",
            "DROP TABLE IF EXISTS forged_parsers",
            "CREATE TABLE IF NOT EXISTS log_sources (id UUID PRIMARY KEY)",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(stmt.to_string())).execute(&pool).await.unwrap();
        }
        for file in [
            include_str!("../../../migrations/postgres/407_forged_parsers_registry.sql"),
            include_str!("../../../migrations/postgres/411_forged_parsers_log_source_unification.sql"),
        ] {
            // Drop comment lines first: comments may contain `;`.
            let sql: String =
                file.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
            for stmt in sql.split(';').map(str::to_owned).filter(|s| !s.trim().is_empty()) {
                sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(&pool).await.unwrap();
            }
        }
        let store = PgForgeRegistryStore::new(&pool);
        let tenant = "tenant-f1-outage";
        let (name, yaml) = f1_forged("f1_outage").await;
        store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: &name,
                yaml_body: &yaml,
                ir_json: None,
                fingerprint: Some("fp:f1"),
                source_hint: Some(&name),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let rep = reconcile_forged_parsers_to_ingest(&store, &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!((rep.total_parsers, rep.failed_operations), (1, 0), "{rep:?}");

        // Ingest outage: the pass fails per node and returns promptly.
        h.shutdown().await;
        let t0 = std::time::Instant::now();
        let rep = reconcile_forged_parsers_to_ingest(&store, &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 1, "{rep:?}");
        assert!(t0.elapsed() < Duration::from_secs(PROXY_FAST_TIMEOUT_SECS + 5));
        assert!(forge_key_lock(tenant, &name).try_lock_owned().is_ok(), "key lock left held");

        // Ingest back (fresh node, empty data dir): the next pass restores the parser.
        let dir2 = tmp.path().join("auto_parsers_2");
        let h = f1_start_ingest(&dir2).await;
        let urls = vec![h.base_url()];
        let rep = reconcile_forged_parsers_to_ingest(&store, &urls, Some(F1_TOKEN)).await.unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir2, tenant, &name).await.as_deref(), Some(yaml.as_str()));

        // Postgres outage: passes error out instead of panicking or hanging.
        f1_docker(&["stop", "-t", "2", &container]);
        let down_until = std::time::Instant::now() + outage;
        let mut failed_passes = 0;
        while std::time::Instant::now() < down_until {
            let t0 = std::time::Instant::now();
            let res = reconcile_forged_parsers_to_ingest(&store, &urls, Some(F1_TOKEN)).await;
            assert!(res.is_err(), "Postgres is down, the listing must fail: {res:?}");
            assert!(t0.elapsed() < Duration::from_secs(15), "pass hung on a dead Postgres");
            failed_passes += 1;
            assert!(forge_key_lock(tenant, &name).try_lock_owned().is_ok(), "key lock left held");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        f1_docker(&["start", &container]);
        // The same pool reconnects; the first good pass converges.
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let rep = loop {
            match reconcile_forged_parsers_to_ingest(&store, &urls, Some(F1_TOKEN)).await {
                Ok(rep) => break rep,
                Err(_) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(500)).await
                }
                Err(e) => panic!("reconciler never recovered after Postgres came back: {e}"),
            }
        };
        assert_eq!((rep.total_parsers, rep.failed_operations), (1, 0), "{rep:?}");
        assert_eq!(f1_active_yaml(&urls[0], &dir2, tenant, &name).await.as_deref(), Some(yaml.as_str()));
        eprintln!("fable1 reconciler outage: {failed_passes} failed passes during a {outage:?} Postgres outage, recovered");
        h.shutdown().await;
    }

    /// Store view of API replica 1 while replica 2 deletes the parser: right after replica 1
    /// reverts its aborted revision in Postgres, replica 2 (no shared process lock) deletes the
    /// row and fans the delete out to `delete_nodes`.
    struct F3DeleteAfterRevert {
        inner: Arc<InMemoryForgeRegistryStore>,
        delete_nodes: Vec<String>,
        node_dir: std::path::PathBuf,
        deleted: tokio::sync::Mutex<Option<DeletedForgedParserRecord>>,
        /// The YAML `delete_nodes[0]` had active when Postgres was reverted.
        active_at_revert: tokio::sync::Mutex<Option<Option<String>>>,
    }

    #[async_trait]
    impl ForgeRegistryStore for F3DeleteAfterRevert {
        async fn upsert_parser_revision(&self, input: UpsertForgedParserInput<'_>) -> Result<ForgedParserRecord, ApiError> {
            self.inner.upsert_parser_revision(input).await
        }
        async fn list_parsers(&self, t: &str) -> Result<Vec<PersistedForgedParserSummary>, ApiError> {
            self.inner.list_parsers(t).await
        }
        async fn list_all_parsers(&self) -> Result<Vec<ForgedParserRecord>, ApiError> {
            self.inner.list_all_parsers().await
        }
        async fn get_parser(&self, t: &str, n: &str) -> Result<Option<ForgedParserRecord>, ApiError> {
            self.inner.get_parser(t, n).await
        }
        async fn list_revisions(&self, t: &str, n: &str) -> Result<Vec<ForgedParserRevisionItem>, ApiError> {
            self.inner.list_revisions(t, n).await
        }
        async fn get_revision(&self, t: &str, n: &str, r: i32) -> Result<Option<ForgedParserRevisionItem>, ApiError> {
            self.inner.get_revision(t, n, r).await
        }
        async fn set_status(&self, t: &str, n: &str, st: &str, a: Option<&str>) -> Result<Option<ForgedParserRecord>, ApiError> {
            self.inner.set_status(t, n, st, a).await
        }
        async fn delete_parser(&self, t: &str, n: &str, a: Option<&str>, r: &str) -> Result<Option<DeletedForgedParserRecord>, ApiError> {
            self.inner.delete_parser(t, n, a, r).await
        }
        async fn revert_uncommitted_promotion(&self, t: &str, n: &str, r: i32, y: Option<&str>, p: Option<&ForgedParserRecord>) -> Result<(), ApiError> {
            *self.active_at_revert.lock().await =
                Some(f1_active_yaml(&self.delete_nodes[0], &self.node_dir, t, n).await);
            self.inner.revert_uncommitted_promotion(t, n, r, y, p).await?;
            let mut slot = self.deleted.lock().await;
            if slot.is_none() {
                if let Some(d) = self.inner.delete_parser(t, n, Some("replica-2"), "deleted").await? {
                    let (_synced, failed) =
                        fanout_delete_to_ingest(&self.delete_nodes, n, t, Some(F1_TOKEN), Some(d.archived_revision)).await;
                    assert!(failed.is_empty(), "replica 2's delete must reach the node: {failed:?}");
                    *slot = Some(d);
                }
            }
            Ok(())
        }
    }

    /// FABLE wave 3 (P2 #1, cross-replica resurrection), handler level. Replica 1 promotes a
    /// drift repair (revision 2): node A takes it, node B is down, so replica 1 compensates.
    /// Replica 2 deletes the parser right after replica 1 reverts Postgres. Before the fix the
    /// API reverted Postgres FIRST, so the delete reused revision 2 as its archive revision and
    /// replica 1's compare-and-set (1 replacing 2) then lifted the node's tombstone 2 and put
    /// the deleted parser back on node A, where no reconcile pass would ever remove it. Now the
    /// nodes are compensated first and the delete is the last write on node A.
    #[tokio::test]
    async fn fable3_promote_compensation_never_resurrects_a_parser_another_replica_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let node_a = h.base_url();
        let node_b = "http://127.0.0.1:1".to_string(); // refuses connections: a failed node
        let tenant = "tenant-f3-resurrect";
        let (name, yaml) = f1_forged("f3_resurrect").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&inner, tenant, &name, &v1, "initial").await;
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&node_a), Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&node_a, &dir, tenant, &name).await.as_deref(), Some(v1.as_str()));

        let store = F3DeleteAfterRevert {
            inner: Arc::clone(&inner),
            delete_nodes: vec![node_a.clone()],
            node_dir: dir.clone(),
            deleted: tokio::sync::Mutex::new(None),
            active_at_revert: tokio::sync::Mutex::new(None),
        };
        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let payload = json!({ "repaired_yaml": v2, "promotion_allowed": true, "parser_name": name });
        let (st, Json(body)) = promote_proxied_repair_pg_first(
            &store,
            &editor,
            tenant,
            false,
            Some(&name),
            None,
            &[],
            &[node_a.clone(), node_b],
            Some(F1_TOKEN),
            StatusCode::OK,
            payload,
            None,
        )
        .await
        .unwrap();
        assert_ne!(st, StatusCode::OK, "{body}");
        assert_eq!(body["promoted_v2"], false, "{body}");
        assert_eq!(
            store.active_at_revert.lock().await.clone(),
            Some(Some(v1.clone())),
            "node A must be compensated back to revision 1 BEFORE Postgres is reverted"
        );
        let deleted = store.deleted.lock().await.clone().expect("replica 2 deleted the parser");
        assert!(inner.get_parser(tenant, &name).await.unwrap().is_none());

        assert_eq!(
            f1_active_yaml(&node_a, &dir, tenant, &name).await,
            None,
            "the compensation reinstalled a parser another replica deleted (archived at revision {})",
            deleted.archived_revision
        );
        // Nothing the reconciler does afterwards brings it back either.
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&node_a), Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(f1_active_yaml(&node_a, &dir, tenant, &name).await, None);
        h.shutdown().await;
    }

    /// FABLE wave 3 (P2 #1), node rule. Even when the compensation reaches a node AFTER a delete
    /// that reused the aborted revision number (an older API replica that still reverts Postgres
    /// first, or a compensation request delayed past its timeout), the compare-and-set does not
    /// carry `lift_tombstone`, so the node keeps the parser deleted. The reconciler's ghost heal,
    /// which does send it, still replaces a ghost.
    #[tokio::test]
    async fn fable3_late_compensation_cannot_lift_a_delete_tombstone() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let urls = vec![h.base_url()];
        let tenant = "tenant-f3-late";
        let (name, yaml) = f1_forged("f3_late").await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        let rec2 = f1_seed(&inner, tenant, &name, &v2, "promote").await;
        fanout_promote_parser_yaml(&urls, &v2, tenant, None, Some(&name), &[], false, false, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec2)))
            .await
            .unwrap();
        // Replica 1 (old ordering) reverts Postgres; replica 2 deletes, reusing revision 2.
        inner.revert_uncommitted_promotion(tenant, &name, 2, None, Some(&rec1)).await.unwrap();
        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let (st, Json(body)) = forge_delete_inner(&editor, &name, &urls, Some(F1_TOKEN), inner.as_ref()).await.unwrap();
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["archived_revision"], 2, "{body}");
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await, None);

        // Replica 1's compensation lands last.
        compensate_synced_nodes_after_fanout_failure(&urls, &name, tenant, false, Some(&rec1), Some(F1_TOKEN), Some(2)).await;
        assert_eq!(
            f1_active_yaml(&urls[0], &dir, tenant, &name).await,
            None,
            "a compensation lifted the delete tombstone and resurrected the parser"
        );

        // The explicit lift is still honored for a ghost heal that names the tombstone.
        let out = fanout_promote_parser_yaml(&urls, &v1, tenant, None, Some(&name), &[], false, false, Some(F1_TOKEN), true, FanoutRevision::cas(1, Some(2)).lifting_tombstone())
            .await
            .unwrap();
        assert!(matches!(out, FanoutPromoteResult::Promoted(ref o) if o.synced_nodes.len() == 1));
        assert_eq!(f1_active_yaml(&urls[0], &dir, tenant, &name).await.as_deref(), Some(v1.as_str()));
        h.shutdown().await;
    }

    /// A node in front of a real ingest node that forwards everything, except that once it has
    /// forwarded a promote it answers every `PATCH .../status` with 500 (a disable that fails
    /// right after a ghost heal installed the parser).
    async fn f3_disable_failing_proxy(upstream: String) -> (String, Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
        use axum::body::Bytes;
        use axum::http::{HeaderMap, Method, Uri};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let promoted = Arc::new(AtomicBool::new(false));
        let failed_patches = Arc::new(AtomicUsize::new(0));
        let client = reqwest::Client::new();
        let (p, f) = (Arc::clone(&promoted), Arc::clone(&failed_patches));
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let (promoted, failed_patches, client, upstream) = (Arc::clone(&p), Arc::clone(&f), client.clone(), upstream.clone());
            async move {
                let path = uri.path().to_string();
                if method == Method::PATCH && path.ends_with("/status") && promoted.load(Ordering::SeqCst) {
                    failed_patches.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "injected disable failure" })));
                }
                let url = format!("{upstream}{}", uri.path_and_query().map(|q| q.as_str()).unwrap_or("/"));
                let mut req = client.request(reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(), url);
                for (k, v) in &headers {
                    if k.as_str().starts_with("x-") || k.as_str() == "content-type" {
                        req = req.header(k.as_str(), v.as_bytes());
                    }
                }
                let resp = req.body(body.to_vec()).send().await.unwrap();
                let st = StatusCode::from_u16(resp.status().as_u16()).unwrap();
                let v: Value = resp.json().await.unwrap_or(Value::Null);
                if method == Method::POST && path.ends_with("/promote") && st == StatusCode::OK {
                    promoted.store(true, Ordering::SeqCst);
                }
                (st, Json(v))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (url, failed_patches, h)
    }

    /// Seed a disabled Postgres row at revision 1 whose node holds a ghost revision 2 active.
    async fn f3_disabled_row_with_ghost(
        node: &str,
        tenant: &str,
        hint: &str,
    ) -> (Arc<InMemoryForgeRegistryStore>, String, String) {
        let (name, yaml) = f1_forged(hint).await;
        let v1 = format!("{yaml}\n# v1\n");
        let v2 = format!("{yaml}\n# v2 ghost\n");
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let rec1 = f1_seed(&inner, tenant, &name, &v1, "initial").await;
        let urls = vec![node.to_string()];
        reconcile_forged_parsers_to_ingest(inner.as_ref(), &urls, Some(F1_TOKEN)).await.unwrap();
        let rec2 = f1_seed(&inner, tenant, &name, &v2, "drift repair").await;
        fanout_promote_parser_yaml(&urls, &v2, tenant, None, Some(&name), &[], false, true, Some(F1_TOKEN), true, FanoutRevision::of(Some(&rec2)))
            .await
            .unwrap();
        inner.revert_uncommitted_promotion(tenant, &name, 2, None, Some(&rec1)).await.unwrap();
        inner.set_status(tenant, &name, "disabled", None).await.unwrap().expect("row");
        (inner, name, v1)
    }

    /// FABLE wave 3 (P2 #3): a ghost under a DISABLED Postgres row. Before the fix the heal
    /// promoted the Postgres content (active) and then sent a separate disable; when that disable
    /// failed the parser stayed active on the node. Now the promote carries `install_disabled`
    /// and the node installs it disabled under its own key lock, so a failing disable path
    /// cannot leave it active.
    #[tokio::test]
    async fn fable3_ghost_heal_of_a_disabled_row_never_leaves_the_parser_active() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("auto_parsers");
        let h = f1_start_ingest(&dir).await;
        let tenant = "tenant-f3-disabled";
        let (inner, name, v1) = f3_disabled_row_with_ghost(&h.base_url(), tenant, "f3_disabled").await;
        let (proxy, failed_patches, ph) = f3_disable_failing_proxy(h.base_url()).await;

        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&proxy), Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(
            f2_listed_disabled(&h.base_url(), tenant, &name).await,
            Some(true),
            "the disabled row's parser is active on the node ({} failed disables, {rep:?})",
            failed_patches.load(std::sync::atomic::Ordering::SeqCst)
        );
        assert_eq!(rep.healed, 1, "{rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        let tenant_dir = nano_spool::ingest::forge_bridge::sanitize_tenant_dir(tenant).unwrap();
        let on_disk = std::fs::read_to_string(dir.join(tenant_dir).join(&name).join("parser.yaml")).unwrap();
        assert_eq!(on_disk, v1, "ghost content must be replaced by the Postgres revision");
        ph.abort();
        h.shutdown().await;
    }

    /// An older ingest node: ignores `install_disabled` (answers a plain promote) and the
    /// follow-up disables answer with the scripted codes after the first 409 that starts the
    /// ghost heal.
    async fn f3_old_node(
        patch_codes: Vec<u16>,
    ) -> (String, Arc<std::sync::Mutex<Vec<Value>>>, Arc<std::sync::Mutex<Vec<u16>>>, tokio::task::JoinHandle<()>) {
        use axum::routing::{patch, post};
        let promotes: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
        let patches: Arc<std::sync::Mutex<Vec<u16>>> = Arc::default();
        let script = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(patch_codes)));
        let (pr, pa) = (Arc::clone(&promotes), Arc::clone(&patches));
        let app = axum::Router::new()
            .route(
                "/internal/parsers/forge/promote",
                post(move |Json(body): Json<Value>| {
                    let pr = Arc::clone(&pr);
                    async move {
                        pr.lock().unwrap().push(body);
                        (StatusCode::OK, Json(json!({ "promoted": true, "generation": 3 })))
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}/status",
                patch(move || {
                    let (pa, script) = (Arc::clone(&pa), Arc::clone(&script));
                    async move {
                        let code = script.lock().unwrap().pop_front().unwrap_or(500);
                        pa.lock().unwrap().push(code);
                        match code {
                            409 => (
                                StatusCode::CONFLICT,
                                Json(json!({ "stale_revision": true, "requested_revision": 1, "active_revision": 2 })),
                            ),
                            200 => (StatusCode::OK, Json(json!({ "disabled": true }))),
                            c => (StatusCode::from_u16(c).unwrap(), Json(json!({ "error": "injected disable failure" }))),
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (url, promotes, patches, h)
    }

    /// FABLE wave 3 (P2 #3), mixed versions: on an older node that ignores `install_disabled`,
    /// the follow-up disable is retried once; if it still fails the node is reported failed
    /// and the heal is not counted, and a retry that succeeds heals it.
    #[tokio::test]
    async fn fable3_ghost_heal_on_an_old_node_retries_the_disable_and_reports_failure() {
        let tenant = "tenant-f3-oldnode";
        let inner = Arc::new(InMemoryForgeRegistryStore::default());
        let name = "f3_oldnode_ocsf";
        let yaml = format!("name: {name}\nparser_vrl: '. = {{}}'");
        f1_seed(&inner, tenant, name, &yaml, "initial").await;
        inner.set_status(tenant, name, "disabled", None).await.unwrap().expect("row");

        let (url, promotes, patches, h) = f3_old_node(vec![409, 500, 503]).await;
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&url), Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(*patches.lock().unwrap(), vec![409, 500, 503], "the disable must be retried once");
        assert_eq!(rep.healed, 0, "a disabled row's parser left active must never count as healed: {rep:?}");
        assert!(rep.failed_operations >= 1, "{rep:?}");
        let sent = promotes.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["install_disabled"], true, "{}", sent[0]);
        assert_eq!(sent[0]["lift_tombstone"], true, "{}", sent[0]);
        assert_eq!(sent[0]["replaces_revision"], 2, "{}", sent[0]);
        h.abort();

        let (url, _promotes, patches, h) = f3_old_node(vec![409, 500, 200]).await;
        let rep = reconcile_forged_parsers_to_ingest(inner.as_ref(), std::slice::from_ref(&url), Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(*patches.lock().unwrap(), vec![409, 500, 200]);
        assert_eq!(rep.healed, 1, "{rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        h.abort();
    }

    #[tokio::test]
    async fn reconcile_skips_deterministic_422_until_revision_changes() {
        use axum::routing::post;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tenant = "tenant-reconcile-422-cache";
        let name = "legacy_bad_ir_ocsf";
        let bad_yaml = format!("name: {name}\nparser_vrl: '. = {{}}'");
        let good_yaml = format!("name: {name}\nparser_vrl: '.class_uid = 0'");

        let store = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&store, tenant, name, &bad_yaml, "legacy seed").await;

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);
        let app = axum::Router::new().route(
            "/internal/parsers/forge/promote",
            post(move |Json(body): Json<Value>| {
                let calls_srv = Arc::clone(&calls_srv);
                async move {
                    calls_srv.fetch_add(1, Ordering::SeqCst);
                    let rev = body.get("revision").and_then(Value::as_i64).unwrap_or(0);
                    if rev <= 1 {
                        (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({
                                "promoted": false,
                                "rejection_reason": "IR_VRL_MISMATCH"
                            })),
                        )
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({ "promoted": true, "generation": 2 })),
                        )
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Pass 1: hits ingest, gets deterministic 422, caches (node, tenant, name, rev=1, sha).
        let rep1 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep1.failed_operations, 1, "{rep1:?}");
        assert_eq!(rep1.skipped_rejected_422, 0, "{rep1:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Pass 2: unchanged rev=1 + YAML -> skipped without touching ingest!
        let rep2 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep2.failed_operations, 0, "{rep2:?}");
        assert_eq!(rep2.skipped_rejected_422, 1, "{rep2:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second pass must not hammer ingest for the same 422-rejected revision"
        );

        // Pass 3: rev=2 with repaired YAML immediately bypasses suppression and promotes!
        f1_seed(&store, tenant, name, &good_yaml, "repaired v2").await;
        let rep3 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep3.synced_operations, 1, "{rep3:?}");
        assert_eq!(rep3.failed_operations, 0, "{rep3:?}");
        assert_eq!(rep3.skipped_rejected_422, 0, "{rep3:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        h.abort();
    }

    #[tokio::test]
    async fn rollback_maps_upstream_429_to_too_many_requests_not_502() {
        use axum::routing::post;

        let tenant = "tenant-rb-429";
        let name = "rb_busy_ocsf";
        let yaml_v1 = format!(
            "name: {name}\nsource_type: rb_busy\nocsf_version: '1.10.0'\nparser_vrl: |\n  .class_uid = 0\n"
        );
        let yaml_v2 = format!(
            "name: {name}\nsource_type: rb_busy\nocsf_version: '1.10.0'\nparser_vrl: |\n  .class_uid = 1001\n"
        );

        let store = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&store, tenant, name, &yaml_v1, "v1").await;
        f1_seed(&store, tenant, name, &yaml_v2, "v2").await;

        let app = axum::Router::new().route(
            "/internal/parsers/forge/promote",
            post(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({ "error": "forge promote is busy (concurrency limit reached)" })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut editor = auth_with_perms(&[permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));
        let (status, Json(body)) = forge_rollback_inner(
            &editor,
            name,
            ParsersForgeRollbackRequest {
                revision: Some(1),
                change_reason: Some("test busy".into()),
            },
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
            store.as_ref(),
        )
        .await
        .expect("rollback returns HTTP response tuple");

        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body={body}");
        assert_eq!(body["rolled_back"], false);
        assert_eq!(body["compensated"], true);
        let cur = store.get_parser(tenant, name).await.unwrap().unwrap();
        assert_eq!(cur.current_revision, 2, "PG must be compensated back to v2");
        h.abort();
    }

    async fn counting_proxy(
        upstream: String,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::body::Bytes;
        use axum::http::{HeaderMap, Method, Uri};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let status_gets = Arc::new(AtomicUsize::new(0));
        let promote_posts = Arc::new(AtomicUsize::new(0));
        let status_patches = Arc::new(AtomicUsize::new(0));
        let client = reqwest::Client::new();
        let (sg, pp, sp) = (
            Arc::clone(&status_gets),
            Arc::clone(&promote_posts),
            Arc::clone(&status_patches),
        );
        let app = axum::Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let (sg, pp, sp, client, upstream) = (
                    Arc::clone(&sg),
                    Arc::clone(&pp),
                    Arc::clone(&sp),
                    client.clone(),
                    upstream.clone(),
                );
                async move {
                    let path = uri.path();
                    if method == Method::GET && path == "/internal/parsers/forge/status" {
                        sg.fetch_add(1, Ordering::SeqCst);
                    } else if method == Method::POST && path == "/internal/parsers/forge/promote" {
                        pp.fetch_add(1, Ordering::SeqCst);
                    } else if method == Method::PATCH && path.ends_with("/status") {
                        sp.fetch_add(1, Ordering::SeqCst);
                    }
                    let url = format!(
                        "{upstream}{}",
                        uri.path_and_query().map(|q| q.as_str()).unwrap_or("/")
                    );
                    let mut req = client.request(
                        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
                        url,
                    );
                    for (k, v) in &headers {
                        if k.as_str().starts_with("x-") || k.as_str() == "content-type" {
                            req = req.header(k.as_str(), v.as_bytes());
                        }
                    }
                    let resp = req.body(body.to_vec()).send().await.unwrap();
                    let st = StatusCode::from_u16(resp.status().as_u16()).unwrap();
                    let v: Value = resp.json().await.unwrap_or(Value::Null);
                    (st, Json(v))
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (url, status_gets, promote_posts, status_patches, h)
    }

    #[tokio::test]
    async fn reconcile_skips_unchanged_nodes_and_pushes_on_drift_or_restart() {
        use std::sync::atomic::Ordering;

        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("node_a");
        let dir_b = tmp.path().join("node_b");
        let h_a = f1_start_ingest(&dir_a).await;
        let (proxy_a, gets_a, promotes_a, patches_a, pa_h) = counting_proxy(h_a.base_url()).await;

        let tenant = "tenant-reconcile-diff";
        let (name, yaml_base) = f1_forged("reconcile_diff").await;
        let yaml_v1 = format!("{yaml_base}\n# v1\n");
        let yaml_v2 = format!("{yaml_base}\n# v2\n");
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&store, tenant, &name, &yaml_v1, "initial v1").await;

        // Pass 1: empty node_a -> pushes promote once.
        let rep1 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep1.synced_operations, 1, "{rep1:?}");
        assert_eq!(rep1.unchanged_operations, 0, "{rep1:?}");
        assert_eq!(rep1.failed_operations, 0, "{rep1:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 1);
        assert_eq!(gets_a.load(Ordering::SeqCst), 1);

        // Pass 2: already converged -> skips push completely (ZERO POST /promote!).
        let rep2 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep2.unchanged_operations, 1, "{rep2:?}");
        assert_eq!(rep2.synced_operations, 0, "{rep2:?}");
        assert_eq!(rep2.failed_operations, 0, "{rep2:?}");
        assert_eq!(
            promotes_a.load(Ordering::SeqCst),
            1,
            "converged reconcile pass must send ZERO POST /promote calls"
        );
        assert_eq!(gets_a.load(Ordering::SeqCst), 2);

        // Pass 3: disable in PG -> pushes PATCH /status once.
        store
            .set_status(tenant, &name, "disabled", Some("admin"))
            .await
            .unwrap()
            .expect("row");
        let rep3 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep3.synced_operations, 1, "{rep3:?}");
        assert_eq!(rep3.unchanged_operations, 0, "{rep3:?}");
        assert_eq!(patches_a.load(Ordering::SeqCst), 1);

        // Pass 4: disabled & converged -> skips PATCH completely!
        let rep4 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep4.unchanged_operations, 1, "{rep4:?}");
        assert_eq!(rep4.synced_operations, 0, "{rep4:?}");
        assert_eq!(patches_a.load(Ordering::SeqCst), 1);

        // Pass 5: re-enable in PG -> detects disabled mismatch and pushes promote!
        store
            .set_status(tenant, &name, "active", Some("admin"))
            .await
            .unwrap()
            .expect("row");
        let rep5 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep5.synced_operations, 1, "{rep5:?}");
        assert_eq!(rep5.unchanged_operations, 0, "{rep5:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 2);

        // Pass 6: update revision/YAML to v2 -> pushes promote once, then Pass 7 skips!
        f1_seed(&store, tenant, &name, &yaml_v2, "v2 update").await;
        let rep6 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep6.synced_operations, 1, "{rep6:?}");
        assert_eq!(rep6.unchanged_operations, 0, "{rep6:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 3);

        let rep7 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy_a),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep7.unchanged_operations, 1, "{rep7:?}");
        assert_eq!(rep7.synced_operations, 0, "{rep7:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 3);

        // Pass 8: add a fresh restarted empty node_b alongside converged node_a ->
        //         skips node_a (ZERO promotes) and pushes ONLY to node_b!
        let h_b = f1_start_ingest(&dir_b).await;
        let (proxy_b, _gets_b, promotes_b, _patches_b, pb_h) =
            counting_proxy(h_b.base_url()).await;
        let rep8 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            &[proxy_a.clone(), proxy_b.clone()],
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep8.unchanged_operations, 1, "{rep8:?}");
        assert_eq!(rep8.synced_operations, 1, "{rep8:?}");
        assert_eq!(rep8.failed_operations, 0, "{rep8:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 3, "converged node_a must not be pushed");
        assert_eq!(promotes_b.load(Ordering::SeqCst), 1, "fresh node_b must be pushed");
        assert_eq!(
            f1_active_yaml(&h_b.base_url(), &dir_b, tenant, &name).await.as_deref(),
            Some(yaml_v2.as_str())
        );

        // Pass 9: both nodes converged -> unchanged_operations == 2, ZERO promotes!
        let rep9 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            &[proxy_a.clone(), proxy_b.clone()],
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep9.unchanged_operations, 2, "{rep9:?}");
        assert_eq!(rep9.synced_operations, 0, "{rep9:?}");
        assert_eq!(promotes_a.load(Ordering::SeqCst), 3);
        assert_eq!(promotes_b.load(Ordering::SeqCst), 1);

        pa_h.abort();
        pb_h.abort();
        h_a.shutdown().await;
        h_b.shutdown().await;
    }

    #[tokio::test]
    async fn reconcile_falls_back_to_pushing_on_legacy_node_without_status_hash() {
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tenant = "tenant-legacy-status";
        let name = "legacy_node_ocsf";
        let yaml = format!("name: {name}\nparser_vrl: '. = {{}}'");
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&store, tenant, name, &yaml, "v1").await;

        let promotes = Arc::new(AtomicUsize::new(0));
        let p_srv = Arc::clone(&promotes);
        // Simulate an older FABLE wave-1/2/3 node whose `forge_control` entries omit `yaml_sha256`
        // and `loaded_in_registry`.
        let app = axum::Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move || async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "forge_control": [{
                                "tenant_id": tenant,
                                "parser_name": name,
                                "active_revision": 1,
                                "updated_at_ms": 1_767_000_000_000i64
                            }],
                            "auto_forged_parsers": [{
                                "tenant_id": tenant,
                                "parser_name": name,
                                "source_type": name,
                                "disabled": false
                            }]
                        })),
                    )
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move || {
                    let p_srv = Arc::clone(&p_srv);
                    async move {
                        p_srv.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({ "promoted": true, "generation": 1 })),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let rep = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep.unchanged_operations, 0, "{rep:?}");
        assert_eq!(rep.synced_operations, 1, "{rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(promotes.load(Ordering::SeqCst), 1);
        h.abort();
    }

    #[tokio::test]
    async fn reconcile_normalizes_dotted_and_leading_underscore_parser_names() {
        use std::sync::atomic::Ordering;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("node_norm");
        let h = f1_start_ingest(&dir).await;
        let (proxy, _gets, promotes, patches, ph) = counting_proxy(h.base_url()).await;

        let tenant = "tenant-p1-norm";
        let (base_name_a, base_yaml_a) = f1_forged("acme_vpn").await;
        let (base_name_b, base_yaml_b) = f1_forged("custom_src").await;
        // Rename the parsers to dotted and leading-underscore spellings (which ingest sanitizes to
        // `acme_vpn_ocsf` and `custom_ocsf`).
        let dotted_name = "acme.vpn_ocsf";
        let leading_us_name = "_custom_ocsf";
        let dotted_yaml = base_yaml_a.replace(&base_name_a, dotted_name);
        let leading_us_yaml = base_yaml_b.replace(&base_name_b, leading_us_name);

        let store = Arc::new(InMemoryForgeRegistryStore::default());
        f1_seed(&store, tenant, dotted_name, &dotted_yaml, "v1 dotted").await;
        f1_seed(&store, tenant, leading_us_name, &leading_us_yaml, "v1 leading underscore").await;

        // Pass 1 (active): promotes both parsers once.
        let rep1 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep1.synced_operations, 2, "{rep1:?}");
        assert_eq!(rep1.unchanged_operations, 0, "{rep1:?}");
        assert_eq!(rep1.failed_operations, 0, "{rep1:?}");
        assert_eq!(promotes.load(Ordering::SeqCst), 2);

        // Pass 2 (active, already converged): MUST match sanitized keys and send ZERO promotes!
        let rep2 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep2.unchanged_operations, 2, "dotted/leading-underscore active parsers must skip: {rep2:?}");
        assert_eq!(rep2.synced_operations, 0, "{rep2:?}");
        assert_eq!(rep2.failed_operations, 0, "{rep2:?}");
        assert_eq!(promotes.load(Ordering::SeqCst), 2);

        // Pass 3 (disable both in PG): MUST NOT fail open — MUST match active sanitized entries and PATCH both!
        store
            .set_status(tenant, dotted_name, "disabled", Some("admin"))
            .await
            .unwrap()
            .expect("dotted row");
        store
            .set_status(tenant, leading_us_name, "disabled", Some("admin"))
            .await
            .unwrap()
            .expect("leading_us row");
        let rep3 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep3.synced_operations, 2, "disabled dotted/leading-underscore parsers must not fail open: {rep3:?}");
        assert_eq!(rep3.unchanged_operations, 0, "{rep3:?}");
        assert_eq!(rep3.failed_operations, 0, "{rep3:?}");
        assert_eq!(patches.load(Ordering::SeqCst), 2);
        assert_eq!(f2_listed_disabled(&h.base_url(), tenant, "acme_vpn_ocsf").await, Some(true));
        assert_eq!(f2_listed_disabled(&h.base_url(), tenant, "custom_ocsf").await, Some(true));

        // Pass 4 (disabled, already converged): MUST skip both with ZERO PATCHes!
        let rep4 = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&proxy),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep4.unchanged_operations, 2, "{rep4:?}");
        assert_eq!(rep4.synced_operations, 0, "{rep4:?}");
        assert_eq!(patches.load(Ordering::SeqCst), 2);

        ph.abort();
        h.shutdown().await;
    }

    #[tokio::test]
    async fn reconcile_disabled_skips_when_already_inactive_and_still_heals_ghosts() {
        use axum::routing::{get, patch, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tenant = "tenant-p1-2-disabled";
        let store = Arc::new(InMemoryForgeRegistryStore::default());

        // Case 1: no forge_control entry, tracked parser already disabled & unloaded.
        let p_no_ctrl = "disabled_no_ctrl_ocsf";
        let y_no_ctrl = format!("name: {p_no_ctrl}\nparser_vrl: '. = {{}}'");
        f1_seed(&store, tenant, p_no_ctrl, &y_no_ctrl, "v1").await;
        store.set_status(tenant, p_no_ctrl, "disabled", None).await.unwrap();

        // Case 2: disabled at an older active_revision (1 < PG rev 2).
        let p_old_rev = "disabled_old_rev_ocsf";
        let y_old_rev_v1 = format!("name: {p_old_rev}\nparser_vrl: '. = {{}}'\n# v1");
        let y_old_rev_v2 = format!("name: {p_old_rev}\nparser_vrl: '. = {{}}'\n# v2");
        f1_seed(&store, tenant, p_old_rev, &y_old_rev_v1, "v1").await;
        f1_seed(&store, tenant, p_old_rev, &y_old_rev_v2, "v2").await;
        store.set_status(tenant, p_old_rev, "disabled", None).await.unwrap();

        // Case 3: disabled at same revision (1 == 1) with DIFFERENT yaml_sha256.
        let p_diff_yaml = "disabled_diff_yaml_ocsf";
        let y_diff_yaml = format!("name: {p_diff_yaml}\nparser_vrl: '. = {{}}'\n# pg");
        f1_seed(&store, tenant, p_diff_yaml, &y_diff_yaml, "v1").await;
        store.set_status(tenant, p_diff_yaml, "disabled", None).await.unwrap();

        // Case 4: node holds a ghost revision AHEAD of PG (active_revision=3 > PG rev 1) -> MUST still heal!
        let p_ghost = "disabled_ghost_ocsf";
        let y_ghost = format!("name: {p_ghost}\nparser_vrl: '. = {{}}'\n# pg v1");
        f1_seed(&store, tenant, p_ghost, &y_ghost, "v1").await;
        store.set_status(tenant, p_ghost, "disabled", None).await.unwrap();

        let patch_names: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let promote_names: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let patch_count = Arc::new(AtomicUsize::new(0));
        let (pn, prn, pc) = (
            Arc::clone(&patch_names),
            Arc::clone(&promote_names),
            Arc::clone(&patch_count),
        );

        let app = axum::Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move || async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "forge_control": [
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_old_rev,
                                    "active_revision": 1,
                                    "updated_at_ms": 1_767_000_000_000i64,
                                    "yaml_sha256": "0000000000000000000000000000000000000000000000000000000000000001",
                                    "disabled": true,
                                    "loaded_in_registry": false
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_diff_yaml,
                                    "active_revision": 1,
                                    "updated_at_ms": 1_767_000_000_000i64,
                                    "yaml_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                                    "disabled": true,
                                    "loaded_in_registry": false
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_ghost,
                                    "active_revision": 3,
                                    "updated_at_ms": 1_767_000_000_000i64,
                                    "yaml_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                    "disabled": true,
                                    "loaded_in_registry": false
                                }
                            ],
                            "auto_forged_parsers": [
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_no_ctrl,
                                    "source_type": p_no_ctrl,
                                    "disabled": true,
                                    "loaded_in_registry": false
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_old_rev,
                                    "source_type": p_old_rev,
                                    "disabled": true,
                                    "loaded_in_registry": false
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_diff_yaml,
                                    "source_type": p_diff_yaml,
                                    "disabled": true,
                                    "loaded_in_registry": false
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": p_ghost,
                                    "source_type": p_ghost,
                                    "disabled": true,
                                    "loaded_in_registry": false
                                }
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/internal/parsers/forge/{name}/status",
                patch(move |axum::extract::Path(name): axum::extract::Path<String>| {
                    let (pn, pc) = (Arc::clone(&pn), Arc::clone(&pc));
                    async move {
                        pc.fetch_add(1, Ordering::SeqCst);
                        pn.lock().unwrap().push(name.clone());
                        if name == p_ghost {
                            (
                                StatusCode::CONFLICT,
                                Json(json!({
                                    "stale_revision": true,
                                    "requested_revision": 1,
                                    "active_revision": 3
                                })),
                            )
                        } else {
                            (StatusCode::OK, Json(json!({ "disabled": true })))
                        }
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move |Json(body): Json<Value>| {
                    let prn = Arc::clone(&prn);
                    async move {
                        let yaml = body["parser_yaml"].as_str().unwrap_or("");
                        let pname = yaml
                            .lines()
                            .find_map(|l| l.strip_prefix("name:"))
                            .map(str::trim)
                            .unwrap_or("")
                            .to_string();
                        prn.lock().unwrap().push(pname);
                        let inst_dis = body
                            .get("install_disabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "promoted": true,
                                "generation": 9,
                                "installed_disabled": inst_dis
                            })),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Pass 1: Cases 1, 2, 3 MUST skip (unchanged_operations == 3, zero PATCHes for them),
        // while Case 4 (ghost rev 3 ahead of PG rev 1 advertised in `forge_control`) skips the
        // guaranteed-409 PATCH and routes straight to ghost-heal via CAS `install_disabled` promote!
        let rep = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep.unchanged_operations, 3, "cases 1/2/3 must skip without PATCH loop: {rep:?}");
        assert_eq!(rep.healed, 1, "ghost rev 3 ahead of PG rev 1 must still heal: {rep:?}");
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert!(
            patch_names.lock().unwrap().is_empty(),
            "known ahead-of-PG ghost must skip guaranteed-409 PATCH and route straight to CAS heal"
        );
        assert_eq!(*promote_names.lock().unwrap(), vec![p_ghost.to_string()]);

        // Re-enabling Case 2 (older rev) and Case 3 (different YAML) MUST still check exact
        // active_revision + yaml_sha256 and promote BOTH!
        store.set_status(tenant, p_old_rev, "active", None).await.unwrap();
        store.set_status(tenant, p_diff_yaml, "active", None).await.unwrap();
        promote_names.lock().unwrap().clear();
        let rep_reenable = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep_reenable.failed_operations, 0, "{rep_reenable:?}");
        let mut promoted_after: Vec<String> = promote_names.lock().unwrap().clone();
        promoted_after.sort();
        assert!(promoted_after.contains(&p_old_rev.to_string()), "{promoted_after:?}");
        assert!(promoted_after.contains(&p_diff_yaml.to_string()), "{promoted_after:?}");

        h.abort();
    }

    #[test]
    fn forge_sync_profiles_refuses_remote_egress_when_air_gapped_but_allows_local_only() {
        let remote_default = ParsersForgeProfilesSyncRequest::default();
        let remote_explicit = ParsersForgeProfilesSyncRequest {
            url: Some("https://github.com/nano-rs/forge-profiles".to_string()),
            local_only: Some(false),
            ..Default::default()
        };
        let local_only = ParsersForgeProfilesSyncRequest {
            local_only: Some(true),
            ..Default::default()
        };

        assert!(enforce_forge_profiles_sync_air_gap(false, &remote_default).is_ok());
        assert!(enforce_forge_profiles_sync_air_gap(false, &remote_explicit).is_ok());
        assert!(enforce_forge_profiles_sync_air_gap(true, &local_only).is_ok());

        let err_default = enforce_forge_profiles_sync_air_gap(true, &remote_default)
            .expect_err("air-gap must refuse default remote forge profile sync");
        assert_eq!(err_default.status_code(), StatusCode::CONFLICT);

        let err_explicit = enforce_forge_profiles_sync_air_gap(true, &remote_explicit)
            .expect_err("air-gap must refuse explicit remote forge profile sync");
        assert_eq!(err_explicit.status_code(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn ws2_reconcile_routes_ahead_node_to_cas_heal_converges_history_and_prunes_orphans() {
        use axum::extract::Path as AxPath;
        use axum::routing::{delete, get, post};
        use axum::Router;

        let tenant = "tenant-ws2";
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        let yaml_v1 = "name: drift_conv_ocsf\nparser_vrl: '. = { \"v\": 1 }'";
        let yaml_v2 = "name: drift_conv_ocsf\nparser_vrl: '. = { \"v\": 2 }'";
        // Seed rev 1 and rev 2, then simulate a rolled-back `current_revision = 1` while history
        // still retains rev 2 (history-ahead-of-current split-brain scenario).
        let _r1 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "drift_conv_ocsf",
                yaml_body: yaml_v1,
                ir_json: None,
                fingerprint: Some("fp:conv"),
                source_hint: Some("drift_conv"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "v1",
                actor: Some("seed"),
                is_builtin_override: true,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        let _r2 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "drift_conv_ocsf",
                yaml_body: yaml_v2,
                ir_json: None,
                fingerprint: Some("fp:conv"),
                source_hint: Some("drift_conv"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "v2",
                actor: Some("seed"),
                is_builtin_override: true,
                allow_raw_vrl: false,
                fingerprints: &[],
                expected_state: None,
            })
            .await
            .unwrap();
        // Force current_revision back to 1 (while revision 2 remains in history table!).
        {
            let mut map = store.parsers.lock().await;
            let rec = map.get_mut(&(tenant.to_string(), "drift_conv_ocsf".to_string())).unwrap();
            rec.current_revision = 1;
            rec.yaml_body = yaml_v1.to_string();
        }

        let promoted_reqs: Arc<std::sync::Mutex<Vec<Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let deleted_names: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let pr_clone = Arc::clone(&promoted_reqs);
        let dl_clone = Arc::clone(&deleted_names);

        let app = Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(move || async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "forge_control": [
                                {
                                    "tenant_id": tenant,
                                    "parser_name": "drift_conv_ocsf",
                                    "active_revision": 2,
                                    "updated_at_ms": 1_780_000_000_000i64,
                                    "yaml_sha256": "deadbeef",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": "orphan_disk_only_ocsf",
                                    "active_revision": 4,
                                    "updated_at_ms": 1_780_000_000_000i64,
                                    "yaml_sha256": "cafebabe",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                }
                            ],
                            "auto_forged_parsers": [
                                {
                                    "tenant_id": tenant,
                                    "parser_name": "drift_conv_ocsf",
                                    "source_type": "drift_conv",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                },
                                {
                                    "tenant_id": tenant,
                                    "parser_name": "orphan_disk_only_ocsf",
                                    "source_type": "orphan_disk_only",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                }
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/internal/parsers/forge/promote",
                post(move |Json(body): Json<Value>| {
                    let pr_clone = Arc::clone(&pr_clone);
                    async move {
                        pr_clone.lock().unwrap().push(body);
                        (
                            StatusCode::OK,
                            Json(json!({ "promoted": true, "generation": 12 })),
                        )
                    }
                }),
            )
            .route(
                "/internal/parsers/forge/{name}",
                delete(move |AxPath(name): AxPath<String>| {
                    let dl_clone = Arc::clone(&dl_clone);
                    async move {
                        dl_clone.lock().unwrap().push(name);
                        (StatusCode::OK, Json(json!({ "deleted": true })))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let rep = reconcile_forged_parsers_to_ingest(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep.failed_operations, 0, "{rep:?}");
        assert_eq!(rep.healed, 1, "history-ahead-of-current node must monotonically converge: {rep:?}");
        assert_eq!(rep.pruned_orphans, 1, "orphan disk-only parser must be pruned: {rep:?}");

        // Verify PG was monotonically bumped above rev 2 (to rev 3) with authoritative yaml_v1,
        // promoted directly (only 1 promote call — zero wasted naive 409 push!), with `is_repair: true`!
        let pg_after = store.get_parser(tenant, "drift_conv_ocsf").await.unwrap().unwrap();
        assert_eq!(pg_after.current_revision, 3);
        assert_eq!(pg_after.yaml_body, yaml_v1);
        assert!(pg_after.is_builtin_override);

        let promos = promoted_reqs.lock().unwrap().clone();
        assert_eq!(promos.len(), 1, "must skip naive 409 push and promote bumped rev 3 directly: {promos:?}");
        assert_eq!(promos[0]["revision"], 3);
        assert_eq!(promos[0]["is_repair"], true, "is_builtin_override must propagate as is_repair=true");
        assert_eq!(*deleted_names.lock().unwrap(), vec!["orphan_disk_only_ocsf".to_string()]);

        // Also verify orphan pruning still runs when PG has 0 rows!
        let empty_store = Arc::new(InMemoryForgeRegistryStore::default());
        deleted_names.lock().unwrap().clear();
        let rep_empty = reconcile_forged_parsers_to_ingest(
            empty_store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep_empty.pruned_orphans, 2, "must not early-return when PG has 0 rows: {rep_empty:?}");
        assert_eq!(deleted_names.lock().unwrap().len(), 2);

        h.abort();
    }

    #[test]
    fn ws2_uncertain_timeout_compensation_and_github_download_url_allowlist() {
        let synced = vec!["http://node-1:9000".to_string()];
        let failed = vec![
            NodeSyncFailure {
                node: "http://node-2:9000".to_string(),
                status: None, // timeout / dropped response -> outcome uncertain!
                error: "request timed out".to_string(),
            },
            NodeSyncFailure {
                node: "http://node-3:9000".to_string(),
                status: Some(500), // definitive failure -> does not need compensation
                error: "internal error".to_string(),
            },
        ];
        let to_comp = nodes_to_compensate(&synced, &failed);
        assert_eq!(
            to_comp,
            vec![
                "http://node-1:9000".to_string(),
                "http://node-2:9000".to_string(),
            ],
            "uncertain-timeout nodes (status: None) must be included in best-effort CAS compensation"
        );

        // GitHub download_url allowlist validation
        assert!(validate_github_download_url(
            "https://raw.githubusercontent.com/nano-rs/forge-profiles/main/profiles/av.yaml"
        )
        .is_ok());
        assert!(validate_github_download_url(
            "https://github.com/nano-rs/forge-profiles/raw/main/profiles/av.yaml"
        )
        .is_ok());
        for bad in [
            "http://raw.githubusercontent.com/nano-rs/forge-profiles/main/av.yaml",
            "https://evil.example.com/profiles/av.yaml",
            "https://169.254.169.254/latest/meta-data/",
            "https://raw.githubusercontent.com:8443/nano-rs/repo/main/av.yaml",
            "https://user:pass@raw.githubusercontent.com/nano-rs/repo/main/av.yaml",
        ] {
            assert!(
                validate_github_download_url(bad).is_err(),
                "expected download_url `{bad}` to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn fable_p2_reconcile_preserves_daemon_auto_promoted_parsers_when_enabled() {
        use axum::{
            extract::Path as AxPath,
            routing::{delete, get},
            Json, Router,
        };

        assert!(!forge_daemon_auto_promote_from_lookup(|_| None));
        assert!(!forge_daemon_auto_promote_from_lookup(|_| Some("false".into())));
        for truthy in ["true", "TRUE", "1", "yes", "on"] {
            assert!(forge_daemon_auto_promote_from_lookup(|k| {
                (k == "NANO_FORGE_DAEMON_AUTO_PROMOTE").then(|| truthy.into())
            }));
        }

        let store = Arc::new(InMemoryForgeRegistryStore::default());
        let deleted_names: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let dl_clone = Arc::clone(&deleted_names);

        let app = Router::new()
            .route(
                "/internal/parsers/forge/status",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            // Control-plane orphan has a `forge_control` ledger entry (active_revision=3).
                            // Daemon auto-promoted parser has NO `forge_control` entry!
                            "forge_control": [
                                {
                                    "tenant_id": "default",
                                    "parser_name": "api_orphan_ocsf",
                                    "active_revision": 3,
                                    "updated_at_ms": 1_780_000_000_000i64,
                                    "yaml_sha256": "deadbeef",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                }
                            ],
                            "auto_forged_parsers": [
                                {
                                    "tenant_id": "default",
                                    "parser_name": "api_orphan_ocsf",
                                    "source_type": "api_orphan",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                },
                                {
                                    "tenant_id": "default",
                                    "parser_name": "daemon_promoted_ocsf",
                                    "source_type": "daemon_promoted",
                                    "disabled": false,
                                    "loaded_in_registry": true
                                }
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/internal/parsers/forge/{name}",
                delete(move |AxPath(name): AxPath<String>| {
                    let dl_clone = Arc::clone(&dl_clone);
                    async move {
                        dl_clone.lock().unwrap().push(name);
                        (StatusCode::OK, Json(json!({ "deleted": true })))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. With `NANO_FORGE_DAEMON_AUTO_PROMOTE=true`: preserve daemon-only parser while STILL
        //    pruning the API control-plane orphan!
        let rep_keep = reconcile_forged_parsers_to_ingest_with_options(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
            true,
        )
        .await
        .unwrap();
        assert_eq!(rep_keep.pruned_orphans, 1, "{rep_keep:?}");
        assert_eq!(
            *deleted_names.lock().unwrap(),
            vec!["api_orphan_ocsf".to_string()],
            "daemon_promoted_ocsf must not be blindly pruned when auto-promote is enabled"
        );

        // 2. With default `NANO_FORGE_DAEMON_AUTO_PROMOTE=false`: preserve WS2 orphan pruning
        //    for all disk-only parsers absent from Postgres.
        deleted_names.lock().unwrap().clear();
        let rep_default = reconcile_forged_parsers_to_ingest_with_options(
            store.as_ref(),
            std::slice::from_ref(&url),
            Some(F1_TOKEN),
            false,
        )
        .await
        .unwrap();
        assert_eq!(rep_default.pruned_orphans, 2, "{rep_default:?}");
        let mut deleted = deleted_names.lock().unwrap().clone();
        deleted.sort();
        assert_eq!(
            deleted,
            vec!["api_orphan_ocsf".to_string(), "daemon_promoted_ocsf".to_string()]
        );

        h.abort();
    }

    #[tokio::test]
    async fn astra_p0_08_global_builtin_fallback_and_spike_samples_never_cross_tenants_or_default() {
        use axum::{routing::get, Json, Router};

        // Simulate a legacy/adversarial ingest node returning raw tenant fallback & spike samples
        // on an unscoped global built-in (`tenant_scope: null`).
        let leaky_payload = json!({
            "active_backend": "deterministic-offline",
            "ocsf_version": "1.10.0",
            "registry_generation": 9,
            "total_parsers_loaded": 50,
            "auto_forged_parsers": [],
            "quarantined_entries": [],
            "drift_telemetry": [
                {
                    "parser_name": "global_builtin_net_ocsf",
                    "tenant_scope": null,
                    "auto_forged": false,
                    "total_events": 300,
                    "base_event_fallbacks": 90,
                    "unmapped_key_spike_events": 45,
                    "fallback_ratio": 0.30,
                    "unmapped_spike_ratio": 0.15,
                    "baseline_initialized": true,
                    "baseline_unmapped_keys": [],
                    "novel_unmapped_keys": ["tenant_b_raw_key"],
                    "unmapped_key_spike_samples": ["{\"secret\":\"TENANT_B_SPIKE_LINE\"}"],
                    "fallback_samples": ["{\"secret\":\"TENANT_B_FALLBACK_LINE\"}"],
                    "window_1h_events": 300,
                    "window_1h_fallbacks": 90,
                    "window_1h_spikes": 45
                },
                {
                    "parser_name": "tenant_b_custom_ocsf",
                    "tenant_scope": "tenant-b",
                    "auto_forged": true,
                    "total_events": 100,
                    "base_event_fallbacks": 20,
                    "fallback_samples": ["{\"secret\":\"TENANT_B_PRIVATE_FB\"}"],
                    "unmapped_key_spike_samples": ["{\"secret\":\"TENANT_B_PRIVATE_SP\"}"]
                }
            ]
        });

        let app = Router::new().route(
            "/internal/parsers/forge/status",
            get(move || {
                let p = leaky_payload.clone();
                async move { (StatusCode::OK, Json(p)) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for role_list in [
            vec!["analyst".to_string(), "tenant:tenant-a".to_string()],
            vec!["analyst".to_string(), "tenant:default".to_string()],
            vec!["admin".to_string()],
        ] {
            let mut auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
            auth.claims.roles = role_list.clone();

            let (st, Json(body)) = forge_status_inner_with_store(
                &auth,
                std::slice::from_ref(&url),
                Some(ForgeBackendSelection::offline()),
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(st, StatusCode::OK);
            let serialized = serde_json::to_string(&body).unwrap();
            assert!(
                !serialized.contains("TENANT_B_FALLBACK_LINE"),
                "P0-08: global built-in fallback_samples leaked for roles {role_list:?}: {serialized}"
            );
            assert!(
                !serialized.contains("TENANT_B_SPIKE_LINE"),
                "P0-08: global built-in spike_samples leaked for roles {role_list:?}: {serialized}"
            );
            assert!(
                !serialized.contains("tenant_b_raw_key"),
                "P0-08: global built-in novel_unmapped_keys leaked for roles {role_list:?}: {serialized}"
            );

            let global_entry = body["drift_telemetry"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["parser_name"] == "global_builtin_net_ocsf");
            if role_list.iter().any(|r| r == "tenant:tenant-a") {
                assert!(
                    global_entry.is_none(),
                    "non-default tenant must not see unscoped global drift entries: {global_entry:?}"
                );
            } else {
                let ge = global_entry.expect("default/admin must still see global built-in counters");
                assert_eq!(ge["base_event_fallbacks"], 90);
                assert_eq!(ge["fallback_samples"], json!([]));
                assert_eq!(ge["unmapped_key_spike_samples"], json!([]));
                assert_eq!(ge["novel_unmapped_keys"], json!([]));
            }
        }

        h.abort();
    }

    #[tokio::test]
    async fn astra_p1_01_external_sample_promotion_embeds_sanitized_goldens_and_hydrates_cold_pod() {
        let pii_samples = vec![
            r#"{"timestamp":"2026-11-28T12:00:01Z","client_ip":"10.77.88.99","user":"alice.secret@acme-prod.internal","method":"GET","host":"api.acme-prod.internal","path":"/v1/users","full_url":"https://api.acme-prod.internal/v1/users","status_code":200,"user_agent":"curl/8.5.0","bytes_out":512}"#.to_string(),
            r#"{"timestamp":"2026-11-28T12:00:02Z","client_ip":"10.77.88.100","user":"bob.secret@acme-prod.internal","method":"POST","host":"auth.acme-prod.internal","path":"/v1/login","full_url":"https://auth.acme-prod.internal/v1/login","status_code":403,"user_agent":"python-requests/2.31","bytes_out":128}"#.to_string(),
            r#"{"timestamp":"2026-11-28T12:00:03Z","client_ip":"10.77.88.101","user":"carol.secret@acme-prod.internal","method":"DELETE","host":"files.acme-prod.internal","path":"/v1/doc/9","full_url":"https://files.acme-prod.internal/v1/doc/9","status_code":204,"user_agent":"Mozilla/5.0","bytes_out":64}"#.to_string(),
        ];

        // 1. Forge a valid parser and intentionally strip ALL embedded goldens (`samples:` and
        //    `ir.golden_samples:`) to reproduce Astra's exact external-sample promotion input.
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&pii_samples, Some("ext_only_http"))
            .await
            .expect("forge baseline");
        let mut yaml_doc: serde_yaml::Value =
            serde_yaml::from_str(&artifact.parser_yaml).expect("parse yaml");
        if let Some(m) = yaml_doc.as_mapping_mut() {
            m.remove(serde_yaml::Value::String("samples".to_string()));
            if let Some(ir_m) = m
                .get_mut(serde_yaml::Value::String("ir".to_string()))
                .and_then(|v| v.as_mapping_mut())
            {
                ir_m.insert(
                    serde_yaml::Value::String("golden_samples".to_string()),
                    serde_yaml::Value::Sequence(Vec::new()),
                );
            }
        }
        let external_only_yaml = serde_yaml::to_string(&yaml_doc).unwrap();
        assert!(
            parse_parser_yaml(&external_only_yaml)
                .unwrap()
                .golden_samples
                .is_empty(),
            "test precondition: submitted YAML must have zero embedded goldens"
        );

        // 2. Promote with external `req.samples` -> must embed bounded SANITIZED goldens in PG!
        let tmp = tempfile::tempdir().unwrap();
        let h = f1_start_ingest(&tmp.path().join("auto_parsers")).await;
        let urls = vec![h.base_url()];
        let store = InMemoryForgeRegistryStore::default();
        let mut auth = auth_with_perms(&[permissions::PARSERS_CREATE, permissions::PARSERS_EDIT]);
        auth.claims.roles.push("tenant:tenant-p101".to_string());

        let (st, Json(resp)) = forge_promote_inner_with_store(
            &auth,
            ParsersForgePromoteRequest {
                yaml: external_only_yaml,
                source_hint: Some("ext_only_http".to_string()),
                fingerprint: None,
                change_reason: Some("external-sample promote".to_string()),
                samples: pii_samples.clone(),
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            &urls,
            Some(F1_TOKEN),
            Some(&store),
        )
        .await
        .expect("external-sample promote must succeed");
        assert_eq!(st, StatusCode::OK, "{resp}");
        assert_eq!(resp["promoted"], true, "{resp}");

        // 3. Check persisted YAML in PG: has non-empty embedded goldens AND zero raw customer PII!
        let rec = store
            .get_parser("tenant-p101", &artifact.ir.parser_name)
            .await
            .unwrap()
            .expect("persisted parser record");
        let parsed = parse_parser_yaml(&rec.yaml_body).unwrap();
        assert!(
            !parsed.golden_samples.is_empty(),
            "P1-01: persisted YAML must carry embedded goldens for cold replay"
        );
        assert!(!rec.yaml_body.contains("alice.secret@acme-prod.internal"));
        assert!(!rec.yaml_body.contains("10.77.88.99"));

        // 4. Cold-replay the exact persisted PG YAML on a BRAND-NEW empty ParserRegistry with `&[]`
        //    external samples (simulating a fresh HPA replica's boot hydration before `/readyz`)!
        let cold_reg = nano_spool::ingest::registry::ParserRegistry::new();
        let cold_synth = nano_spool::ingest::forge_bridge::ForgeAutoSynthesizer::offline();
        let cold_res = cold_synth
            .promote_parser_yaml_with_options(
                &cold_reg,
                &rec.yaml_body,
                Some("tenant-p101"),
                rec.fingerprint.as_deref(),
                &rec.fingerprints,
                rec.source_hint.as_deref(),
                &[],
                None,
                None,
                false,
                false,
            )
            .expect("fresh HPA cold hydration must succeed with &[] external samples");
        assert!(
            cold_res.promoted,
            "P1-01: fresh HPA pod MUST hydrate promoted parser cleanly: {cold_res:?}"
        );

        h.shutdown().await;
    }

    #[tokio::test]
    async fn astra_p1_08_stale_auto_heal_aborts_on_concurrent_disable_revision_bump_or_create() {
        use axum::{routing::post, Json, Router};
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let samples = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let artifact = engine
            .forge(&samples, Some("p108_guard"))
            .await
            .expect("forge baseline");
        let pname = artifact.ir.parser_name.clone();
        let yaml_v1 = artifact.parser_yaml.clone();
        let v1_sha = hex::encode(Sha256::digest(yaml_v1.as_bytes()));

        let promote_calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&promote_calls);
        let app = Router::new().route(
            "/internal/parsers/forge/promote",
            post(move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "promoted": true })))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = InMemoryForgeRegistryStore::default();
        let tenant = "tenant-p108";
        let rec1 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: &pname,
                yaml_body: &yaml_v1,
                ir_json: None,
                fingerprint: Some("fp:v1"),
                fingerprints: &[],
                source_hint: Some("p108_guard"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "initial",
                actor: Some("operator"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                expected_state: None,
            })
            .await
            .unwrap();
        assert_eq!(rec1.current_revision, 1);

        let expected_v1_active = ExpectedForgeRowState::MustMatch {
            expected_revision: 1,
            expected_status: "active".to_string(),
            expected_yaml_sha256: v1_sha.clone(),
        };

        let mut auto_auth = auth_with_perms(&[
            permissions::PARSERS_VIEW,
            permissions::PARSERS_CREATE,
            permissions::PARSERS_EDIT,
        ]);
        auto_auth.claims.roles.push(format!("tenant:{tenant}"));

        let drifted = vec![
            r#"{"timestamp":"2026-11-28T13:00:00Z","client_ip":"10.20.9.5","method":"GET","host":"cdn.example.com","path":"/v2/ping","full_url":"https://cdn.example.com/v2/ping","status_code":200,"user_agent":"Edge/130","bytes_out":256,"edge_pop":"lhr-01"}"#.to_string(),
        ];

        // Scenario A: Operator DISABLES parser while auto-heal repair is in flight -> MUST abort (409)!
        store
            .set_status(tenant, &pname, "disabled", Some("operator"))
            .await
            .unwrap();
        let err_disabled = forge_repair_inner_with_store_guarded(
            &auto_auth,
            ParsersForgeRepairRequest {
                existing_yaml: Some(yaml_v1.clone()),
                parser_name: Some(pname.clone()),
                drifted_samples: drifted.clone(),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            std::slice::from_ref(&url),
            None,
            Some(F1_TOKEN),
            &[],
            &[],
            Some(&store),
            Some(expected_v1_active.clone()),
        )
        .await;
        assert!(
            matches!(err_disabled, Err(ApiError::Conflict(_))),
            "P1-08: stale auto-heal repair must abort with 409 Conflict when operator disabled parser, got: {err_disabled:?}"
        );
        let after_a = store.get_parser(tenant, &pname).await.unwrap().unwrap();
        assert_eq!(after_a.status, "disabled");
        assert_eq!(after_a.current_revision, 1);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0, "zero ingest calls on stale abort");

        // Scenario B: Operator re-enables and saves rev 2 while repair was in flight -> MUST abort (409)!
        let yaml_v2 = format!("{yaml_v1}\n# operator-v2\n");
        let rec2 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: &pname,
                yaml_body: &yaml_v2,
                ir_json: None,
                fingerprint: Some("fp:v2"),
                fingerprints: &[],
                source_hint: Some("p108_guard"),
                log_source_id: None,
                samples_count: None,
                verification_json: None,
                change_reason: "operator manual edit",
                actor: Some("operator"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                expected_state: None,
            })
            .await
            .unwrap();
        assert_eq!(rec2.current_revision, 2);

        let err_stale_rev = forge_repair_inner_with_store_guarded(
            &auto_auth,
            ParsersForgeRepairRequest {
                existing_yaml: Some(yaml_v1.clone()),
                parser_name: Some(pname.clone()),
                drifted_samples: drifted,
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            std::slice::from_ref(&url),
            None,
            Some(F1_TOKEN),
            &[],
            &[],
            Some(&store),
            Some(expected_v1_active),
        )
        .await;
        assert!(
            matches!(err_stale_rev, Err(ApiError::Conflict(_))),
            "P1-08: stale auto-heal repair must abort with 409 Conflict when operator saved rev 2, got: {err_stale_rev:?}"
        );
        let after_b = store.get_parser(tenant, &pname).await.unwrap().unwrap();
        assert_eq!(after_b.current_revision, 2);
        assert_eq!(after_b.yaml_body, yaml_v2);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        // Scenario C: Quarantine auto-synth (`MustNotExist`) aborts when operator concurrently created parser!
        let err_exists = forge_synth_inner_with_stores_and_backparse_guarded(
            &auto_auth,
            ParsersForgeSynthRequest {
                samples,
                source_hint: Some("p108_guard".to_string()),
                fingerprint: None,
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                log_source_id: None,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            std::slice::from_ref(&url),
            None,
            Some(F1_TOKEN),
            Some(&store),
            None,
            None,
            Some(ExpectedForgeRowState::MustNotExist),
        )
        .await;
        assert!(
            matches!(err_exists, Err(ApiError::Conflict(_))),
            "P1-08: insert-only auto-synth must abort with 409 Conflict if row was concurrently created, got: {err_exists:?}"
        );
        assert_eq!(store.get_parser(tenant, &pname).await.unwrap().unwrap().current_revision, 2);
        assert_eq!(promote_calls.load(Ordering::SeqCst), 0);

        h.abort();
    }

    #[tokio::test]
    async fn astra_p1_09_dotted_parser_name_survives_reconcile_and_multi_fingerprint_replays_cold() {
        let samples_v1 = http_proxy_samples();
        let engine = ForgeEngine::offline(ForgeConfig::default());
        let art_a = engine.forge(&samples_v1, Some("acme_vpn")).await.unwrap();
        let art_b = engine.forge(&samples_v1, Some("other_edge")).await.unwrap();

        // Part A: Dotted legacy name `acme.vpn_ocsf` in Postgres MUST NOT be deleted as an orphan
        // when reconciling alongside an unrelated revision bump on `other_edge_ocsf`!
        let dotted_yaml = art_a
            .parser_yaml
            .replacen(&art_a.ir.parser_name, "acme.vpn_ocsf", 1);
        let store = Arc::new(InMemoryForgeRegistryStore::default());
        let tenant = "tenant-p109";

        // Seed a legacy dotted key directly in the in-memory store to mirror pre-migration PG rows.
        {
            let now = Utc::now();
            let mut parsers = store.parsers.lock().await;
            parsers.insert(
                (tenant.to_string(), "acme.vpn_ocsf".to_string()),
                ForgedParserRecord {
                    tenant_id: tenant.to_string(),
                    name: "acme.vpn_ocsf".to_string(),
                    current_revision: 1,
                    status: "active".to_string(),
                    yaml_body: dotted_yaml.clone(),
                    ir_json: None,
                    fingerprint: Some(nano_spool::ingest::structural_fingerprint(&samples_v1[0])),
                    fingerprints: vec![nano_spool::ingest::structural_fingerprint(&samples_v1[0])],
                    source_hint: Some("acme_vpn".to_string()),
                    log_source_id: None,
                    updated_by: Some("legacy".to_string()),
                    created_at: now,
                    updated_at: now,
                    is_builtin_override: false,
                    allow_raw_vrl: false,
                },
            );
        }
        let _ = f1_seed(&store, tenant, &art_b.ir.parser_name, &art_b.parser_yaml, "v1").await;

        let tmp = tempfile::tempdir().unwrap();
        let h = f1_start_ingest(&tmp.path().join("auto_parsers")).await;
        let urls = vec![h.base_url()];

        let rep1 = reconcile_forged_parsers_to_ingest(store.as_ref(), &urls, Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(rep1.failed_operations, 0, "{rep1:?}");
        assert_eq!(rep1.pruned_orphans, 0, "{rep1:?}");

        // Bump `other_edge_ocsf` to rev 2 and reconcile again -> `acme.vpn_ocsf` MUST survive with
        // ZERO orphan prunes and ZERO unnecessary re-pushes!
        let v2_other = format!("{}\n# bump\n", art_b.parser_yaml);
        let _ = f1_seed(&store, tenant, &art_b.ir.parser_name, &v2_other, "v2").await;
        let rep2 = reconcile_forged_parsers_to_ingest(store.as_ref(), &urls, Some(F1_TOKEN))
            .await
            .unwrap();
        assert_eq!(rep2.failed_operations, 0, "{rep2:?}");
        assert_eq!(
            rep2.pruned_orphans, 0,
            "P1-09: dotted parser name `acme.vpn_ocsf` must NEVER be pruned as an orphan: {rep2:?}"
        );
        assert!(
            rep2.unchanged_operations >= 1,
            "P1-09: canonical name match must recognize acme.vpn_ocsf as already converged: {rep2:?}"
        );
        h.shutdown().await;

        // Part B: Warm-repair multi-fingerprint persistence & cold HPA replica replay!
        let drifted_shape_b = r#"{"timestamp":"2026-11-28T13:00:00Z","client_ip":"10.20.9.5","method":"GET","host":"cdn.example.com","path":"/v2/ping","full_url":"https://cdn.example.com/v2/ping","status_code":200,"user_agent":"Edge/130","bytes_out":256,"edge_pop":"lhr-01","cache_tier":"tier2"}"#;
        let fp_v1 = nano_spool::ingest::structural_fingerprint(&samples_v1[0]);
        let fp_v2 = nano_spool::ingest::structural_fingerprint(drifted_shape_b);
        assert_ne!(fp_v1, fp_v2, "drifted shape must have a distinct structural fingerprint");

        let store2 = Arc::new(InMemoryForgeRegistryStore::default());
        let mut auth = auth_with_perms(&[permissions::PARSERS_CREATE, permissions::PARSERS_EDIT]);
        auth.claims.roles.push(format!("tenant:{tenant}"));

        let tmp_pod1 = tempfile::tempdir().unwrap();
        let pod1 = f1_start_ingest(&tmp_pod1.path().join("auto_parsers")).await;
        let pod1_urls = vec![pod1.base_url()];

        // Seed rev 1 with fp_v1, then repair with drifted_shape_b (fp_v2).
        let _ = store2
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: &art_a.ir.parser_name,
                yaml_body: &art_a.parser_yaml,
                ir_json: None,
                fingerprint: Some(&fp_v1),
                fingerprints: std::slice::from_ref(&fp_v1),
                source_hint: Some("acme_vpn"),
                log_source_id: None,
                samples_count: Some(3),
                verification_json: None,
                change_reason: "initial",
                actor: Some("seed"),
                is_builtin_override: false,
                allow_raw_vrl: false,
                expected_state: None,
            })
            .await
            .unwrap();

        let (st_rep, Json(rep_body)) = forge_repair_inner_with_store(
            &auth,
            ParsersForgeRepairRequest {
                existing_yaml: Some(art_a.parser_yaml.clone()),
                parser_name: Some(art_a.ir.parser_name.clone()),
                drifted_samples: vec![drifted_shape_b.to_string()],
                fingerprint: Some(fp_v2.clone()),
                promote: true,
                provider: Some("offline".to_string()),
                max_rounds: Some(2),
                allow_global_builtin_override: false,
            },
            &pod1_urls,
            None,
            Some(F1_TOKEN),
            &[],
            &[],
            Some(store2.as_ref()),
        )
        .await
        .expect("warm repair must succeed");
        assert_eq!(st_rep, StatusCode::OK, "{rep_body}");

        // Verify Postgres persisted BOTH fp_v1 AND fp_v2!
        let rec_v2 = store2
            .get_parser(tenant, &art_a.ir.parser_name)
            .await
            .unwrap()
            .expect("repaired row");
        assert!(
            rec_v2.fingerprints.contains(&fp_v1) && rec_v2.fingerprints.contains(&fp_v2),
            "P1-09: PG must persist BOTH v1 and drifted fingerprints: {:?}",
            rec_v2.fingerprints
        );
        pod1.shutdown().await;

        // Spin up a BRAND-NEW cold HPA pod (empty ParserRegistry!) and reconcile from PG!
        let tmp_pod2 = tempfile::tempdir().unwrap();
        let pod2_reg = Arc::new(nano_spool::ingest::registry::ParserRegistry::new());
        let pod2_cfg = nano_spool::ingest::IngestServerConfig {
            auto_parsers_dir: Some(tmp_pod2.path().join("auto_parsers")),
            forge: Some(Arc::new(nano_spool::ingest::forge_bridge::ForgeAutoSynthesizer::offline())),
            internal_control_token: Some(F1_TOKEN.to_string()),
            ..nano_spool::ingest::IngestServerConfig::default()
        };
        let pod2 = nano_spool::ingest::serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&pod2_reg),
            None,
            pod2_cfg,
        )
        .await
        .unwrap();

        let rep_cold = reconcile_forged_parsers_to_ingest(
            store2.as_ref(),
            &[pod2.base_url()],
            Some(F1_TOKEN),
        )
        .await
        .unwrap();
        assert_eq!(rep_cold.failed_operations, 0, "{rep_cold:?}");

        // Send HINT-FREE (`source_hint: None`) events in BOTH v1 AND drifted shapes to Pod 2!
        let r_v1 = pod2_reg.parse_raw_for_tenant(tenant, None, &samples_v1[0], 1_780_000_000_000, 1);
        let r_v2 = pod2_reg.parse_raw_for_tenant(tenant, None, drifted_shape_b, 1_780_000_000_001, 2);
        assert_ne!(
            r_v1.class_uid, 0,
            "P1-09: cold HPA pod must route hint-free v1 shape without quarantine"
        );
        assert_ne!(
            r_v2.class_uid, 0,
            "P1-09: cold HPA pod must route hint-free drifted shape without quarantine"
        );
        assert!(
            pod2_reg.quarantine().list_entries_for_tenant(Some(tenant), 10).is_empty(),
            "zero events should be quarantined on cold HPA pod"
        );

        pod2.shutdown().await;
    }

    #[test]
    fn astra_r2_p0_08_scrub_global_drift_entry_enforces_strict_numeric_allowlist() {
        let mut entry = json!({
            "parser_name": "shared_fw_ocsf",
            "tenant_scope": null,
            "total_events": 250,
            "base_event_fallbacks": 12,
            "unmapped_key_spike_events": 5,
            "baseline_unmapped_keys": ["tenant_a_secret_key"],
            "novel_unmapped_keys": ["tenant_a_novel"],
            "unmapped_key_spike_samples": ["{\"user\":\"alice@acme.example\"}"],
            "fallback_samples": ["{\"secret\":\"token123\"}"],
            "unexpected_future_payload_field": "raw_customer_pii"
        });
        scrub_global_drift_entry(&mut entry);
        assert_eq!(entry["total_events"], 250);
        assert_eq!(entry["base_event_fallbacks"], 12);
        assert_eq!(entry["baseline_unmapped_keys"], json!([]));
        assert_eq!(entry["novel_unmapped_keys"], json!([]));
        assert_eq!(entry["unmapped_key_spike_samples"], json!([]));
        assert_eq!(entry["fallback_samples"], json!([]));
        assert!(
            entry.get("unexpected_future_payload_field").is_none(),
            "P0-08: strict allowlist must drop non-allowlisted fields from global built-in snapshot"
        );
    }

    #[tokio::test]
    async fn astra_r2_p0_09_p1_01_p1_08_p1_09_control_plane_invariants() {
        // 1. P1-01: Scalar `match_values` is rejected BEFORE PG persistence!
        let scalar_mv_yaml = r#"
name: scalar_api_ocsf
match_values: scalar_not_array
ocsf_version: "1.10.0"
samples:
  - raw: '{"src_ip":"192.0.2.1","action":"allow","timestamp":"2026-12-01T00:00:00Z"}'
    expect:
      class_uid: 4001
parser_vrl: |
  . = { "class_uid": 4001, "time": 1780000000000 }
"#;
        let val_res = validate_parser_yaml_detailed_with_options(
            scalar_mv_yaml,
            &[],
            None,
            false,
        );
        assert!(
            val_res.is_err() || !val_res.as_ref().unwrap().verification.passed,
            "P1-01: API YAML validator must reject scalar match_values before PG save"
        );

        // 2. P0-09: `upsert_parser_revision` strips `parsed_samples`/`sample_outputs` from `verification_json`!
        let store = InMemoryForgeRegistryStore::default();
        let tenant = "tenant-r2-invariants";
        let yaml_v1 = "name: inv_ocsf\nocsf_version: \"1.10.0\"\nmatch_values: [\"inv\"]\nparser_vrl: |\n  . = { \"class_uid\": 4001 }\n";
        let yaml_v1_sha = sha256_bytes_to_hex(&yaml_content_sha256(yaml_v1));
        let dirty_verif = json!({
            "passed": true,
            "parsed_samples": [{"raw_data": "alice@victim.example"}],
            "sample_outputs": [{"raw": "SUBJ_123"}],
            "counterexample_diff": "diff alice@victim.example",
            "errors": []
        });
        let fp_v1 = vec!["fp:v1-only".to_string()];
        let rec1 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "inv_ocsf",
                yaml_body: yaml_v1,
                ir_json: None,
                fingerprint: Some("fp:v1-only"),
                fingerprints: &fp_v1,
                source_hint: Some("inv"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(1),
                verification_json: Some(&dirty_verif),
                change_reason: "v1",
                actor: None,
                expected_state: None,
            })
            .await
            .unwrap();
        assert_eq!(rec1.current_revision, 1);
        let rev1_saved = store.get_revision(tenant, "inv_ocsf", 1).await.unwrap().unwrap();
        let saved_verif = rev1_saved.verification_json.expect("verification_json saved");
        assert!(saved_verif.get("parsed_samples").is_none(), "P0-09: parsed_samples must be stripped");
        assert!(saved_verif.get("sample_outputs").is_none(), "P0-09: sample_outputs must be stripped");
        assert!(!saved_verif.to_string().contains("alice@victim.example"));

        // 3. P1-09: Save rev 2 with F1 + F2, then rollback to rev 1 -> exact rev 1 fingerprints `["fp:v1-only"]`!
        let fp_v2 = vec!["fp:v1-only".to_string(), "fp:v2-added".to_string()];
        let rec2 = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "inv_ocsf",
                yaml_body: yaml_v1,
                ir_json: None,
                fingerprint: Some("fp:v1-only"),
                fingerprints: &fp_v2,
                source_hint: Some("inv"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(2),
                verification_json: None,
                change_reason: "v2",
                actor: None,
                expected_state: Some(ExpectedForgeRowState::MustMatch {
                    expected_revision: 1,
                    expected_status: "active".to_string(),
                    expected_yaml_sha256: yaml_v1_sha.clone(),
                }),
            })
            .await
            .unwrap();
        assert_eq!(rec2.current_revision, 2);
        assert_eq!(rec2.fingerprints, fp_v2);
        assert_eq!(rev1_saved.fingerprints, fp_v1);

        let rec3_rb = store
            .upsert_parser_revision_exact_fingerprints(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "inv_ocsf",
                yaml_body: &rev1_saved.yaml_body,
                ir_json: rev1_saved.ir_json.as_ref(),
                fingerprint: rev1_saved.fingerprints.first().map(String::as_str),
                fingerprints: &rev1_saved.fingerprints,
                source_hint: Some("inv"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: None,
                verification_json: None,
                change_reason: "rollback_to_rev_1",
                actor: None,
                expected_state: None,
            })
            .await
            .unwrap();
        assert_eq!(
            rec3_rb.fingerprints, fp_v1,
            "P1-09: rollback to v1 must restore ONLY v1's exact fingerprints, not keep v2's fp:v2-added"
        );

        // 4. P1-08: Concurrent operator disable MUST block stale auto-heal repair expecting `(rev=3, status="active")`!
        let disabled = store
            .set_status(tenant, "inv_ocsf", "disabled", None)
            .await
            .unwrap()
            .expect("disabled row");
        assert_eq!(disabled.status, "disabled");
        let stale_repair = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "inv_ocsf",
                yaml_body: yaml_v1,
                ir_json: None,
                fingerprint: Some("fp:v1-only"),
                fingerprints: &fp_v1,
                source_hint: Some("inv"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(1),
                verification_json: None,
                change_reason: "stale_auto_heal",
                actor: None,
                expected_state: Some(ExpectedForgeRowState::MustMatch {
                    expected_revision: 3,
                    expected_status: "active".to_string(),
                    expected_yaml_sha256: yaml_v1_sha,
                }),
            })
            .await;
        assert!(
            matches!(stale_repair, Err(ApiError::Conflict(_))),
            "P1-08: stale auto-heal repair must fail with Conflict when operator disabled parser concurrently: {stale_repair:?}"
        );
        let final_row = store.get_parser(tenant, "inv_ocsf").await.unwrap().unwrap();
        assert_eq!(final_row.status, "disabled");
        assert_eq!(final_row.current_revision, 3);
    }

    #[tokio::test]
    async fn astra_r2_pg_integration_migration_426_triggers_gdpr_cas_p1_08_and_p1_09() {
        let Ok(pg_url) = std::env::var("ASTRA_R2_PG_URL") else {
            return;
        };
        let pool = sqlx::PgPool::connect(&pg_url)
            .await
            .expect("connect ASTRA_R2_PG_URL");
        let store = PgForgeRegistryStore::new(&pool);
        let tenant = "tenant-pg-r2";
        let pii_email = "bob.secret@pg-victim.example";
        let custom_subj = "PG_SUBJ_42699";

        // 1. P1-09 Legacy dotted alias in-place migration: insert legacy dotted row `acme.vpn_ocsf`
        //    and upsert via canonical name `acme_vpn_ocsf` -> updates in place without duplicate conflict!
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
             VALUES ($1, 'acme.vpn_ocsf', 'acme_vpn_ocsf', 'acme_vpn', 'fp:legacy-dot', \
                     '[\"fp:legacy-dot\"]'::jsonb, 'name: acme_vpn_ocsf\nparser_vrl: \".\"', \
                     'active', 1, false, NOW(), NOW())",
        )
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();

        let yaml_v2 = format!(
            "name: acme_vpn_ocsf\nocsf_version: \"1.10.0\"\nmatch_values: [\"acme_vpn\"]\n\
             samples:\n  - raw: '{{\"user\":\"{pii_email}\",\"tag\":\"{custom_subj}\"}}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        let dirty_verif = json!({
            "passed": true,
            "parsed_samples": [{"raw_data": format!("{pii_email} {custom_subj}")}],
            "errors": [{"message": format!("saw {custom_subj}")}]
        });
        let fps_v2 = vec!["fp:legacy-dot".to_string(), "fp:v2-new".to_string()];
        let migrated = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "acme_vpn_ocsf",
                yaml_body: &yaml_v2,
                ir_json: Some(&json!({"golden_samples": [{"raw": format!("{pii_email} {custom_subj}")}]})),
                fingerprint: Some("fp:legacy-dot"),
                fingerprints: &fps_v2,
                source_hint: Some("acme_vpn"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(2),
                verification_json: Some(&dirty_verif),
                change_reason: "migrate_dotted",
                actor: None,
                expected_state: None,
            })
            .await
            .expect("P1-09: canonical upsert over unambiguous legacy dotted alias must succeed in place");
        assert_eq!(migrated.name, "acme_vpn_ocsf");
        assert_eq!(migrated.current_revision, 2);
        assert!(migrated.fingerprints.contains(&"fp:legacy-dot".to_string()));
        assert!(migrated.fingerprints.contains(&"fp:v2-new".to_string()));
        let rev2 = store
            .get_revision(tenant, "acme_vpn_ocsf", 2)
            .await
            .unwrap()
            .expect("rev 2 recorded");
        assert_eq!(rev2.fingerprints, migrated.fingerprints);
        assert!(
            rev2.verification_json
                .as_ref()
                .and_then(|v| v.get("parsed_samples"))
                .is_none(),
            "P0-09: PG store must strip parsed_samples before insert"
        );

        // 2. P1-09 N-1 compatibility Postgres trigger: simulate rc.16/rc.17 API updating ONLY
        //    singular `fingerprint` without touching `fingerprints`!
        sqlx::query(
            "UPDATE forged_parsers SET fingerprint = 'fp:n_minus_1_new' \
             WHERE tenant_id = $1 AND name = 'acme_vpn_ocsf'",
        )
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();
        let synced_fps: Value = sqlx::query_scalar(
            "SELECT fingerprints FROM forged_parsers WHERE tenant_id = $1 AND name = 'acme_vpn_ocsf'",
        )
        .bind(tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            synced_fps
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("fp:n_minus_1_new")),
            "P1-09 N-1 trigger must sync singular fingerprint into fingerprints jsonb: {synced_fps}"
        );

        // 3. P0-09 + NEW-P1-02: Inject legacy pre-fix `verification_json` with `parsed_samples` on a
        //    revision row, hold the canonical advisory lock while promoting rev 3 concurrently, and
        //    run `scrub_forged_parser_artifacts_for_gdpr`! Verify GDPR scrub serializes on the lock,
        //    NEVER rolls back rev 3 to sanitized rev 2, AND scrubs BOTH `yaml_body` AND `verification_json`!
        sqlx::query(
            "UPDATE forged_parser_revisions \
             SET verification_json = $2 \
             WHERE tenant_id = $1 AND parser_name = 'acme_vpn_ocsf' AND revision = 2",
        )
        .bind(tenant)
        .bind(&dirty_verif)
        .execute(&pool)
        .await
        .unwrap();

        let mut lock_tx = pool.begin().await.unwrap();
        let _ = acquire_pg_forged_parser_lock(&mut lock_tx, tenant, "acme_vpn_ocsf")
            .await
            .unwrap();

        let pool_for_scrub = pool.clone();
        let scrub_handle = tokio::spawn(async move {
            scrub_forged_parser_artifacts_for_gdpr(&pool_for_scrub, tenant, &|s: &mut String| {
                let mut hit = false;
                if s.contains(custom_subj) {
                    *s = s.replace(custom_subj, "REDACTED_GDPR");
                    hit = true;
                }
                if s.contains(pii_email) {
                    *s = s.replace(pii_email, "REDACTED_GDPR");
                    hit = true;
                }
                hit
            })
            .await
        });
        // Give scrub task a moment to block on the canonical advisory lock, then promote rev 3 inside `lock_tx`!
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let yaml_v3 = format!(
            "name: acme_vpn_ocsf\ndescription: REV3_MARKER\nocsf_version: \"1.10.0\"\nmatch_values: [\"acme_vpn\"]\n\
             samples:\n  - raw: '{{\"user\":\"{pii_email}\",\"tag\":\"{custom_subj}\"}}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        sqlx::query(
            "UPDATE forged_parsers SET current_revision = 3, yaml_body = $2, updated_at = NOW() \
             WHERE tenant_id = $1 AND name = 'acme_vpn_ocsf'",
        )
        .bind(tenant)
        .bind(&yaml_v3)
        .execute(&mut *lock_tx)
        .await
        .unwrap();
        lock_tx.commit().await.unwrap();

        let scrubbed_rows = scrub_handle.await.unwrap().expect("GDPR scrub must succeed");
        assert!(scrubbed_rows >= 2, "expected active row + rev2 scrubbed, got {scrubbed_rows}");

        let (rev_after, yaml_after): (i32, String) = sqlx::query_as(
            "SELECT current_revision, yaml_body FROM forged_parsers WHERE tenant_id = $1 AND name = 'acme_vpn_ocsf'",
        )
        .bind(tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rev_after, 3, "NEW-P1-02: GDPR scrub must NEVER roll back concurrent rev 3");
        assert!(yaml_after.contains("REV3_MARKER"), "NEW-P1-02: rev 3 body preserved");
        assert!(!yaml_after.contains(pii_email) && !yaml_after.contains(custom_subj));

        let rev2_verif_after: Value = sqlx::query_scalar(
            "SELECT verification_json FROM forged_parser_revisions \
             WHERE tenant_id = $1 AND parser_name = 'acme_vpn_ocsf' AND revision = 2",
        )
        .bind(tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(rev2_verif_after.get("parsed_samples").is_none());
        assert!(!rev2_verif_after.to_string().contains(custom_subj));
        assert!(!rev2_verif_after.to_string().contains(pii_email));

        // 4. P1-08: PG `set_status("disabled")` vs stale repair expecting `(rev=3, status="active")`!
        let yaml_after_sha = sha256_bytes_to_hex(&yaml_content_sha256(&yaml_after));
        let _ = store
            .set_status(tenant, "acme_vpn_ocsf", "disabled", None)
            .await
            .unwrap();
        let stale_pg = store
            .upsert_parser_revision(UpsertForgedParserInput {
                tenant_id: tenant,
                name: "acme_vpn_ocsf",
                yaml_body: &yaml_v3,
                ir_json: None,
                fingerprint: Some("fp:legacy-dot"),
                fingerprints: &fps_v2,
                source_hint: Some("acme_vpn"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(1),
                verification_json: None,
                change_reason: "stale_pg_auto_heal",
                actor: None,
                expected_state: Some(ExpectedForgeRowState::MustMatch {
                    expected_revision: 3,
                    expected_status: "active".to_string(),
                    expected_yaml_sha256: yaml_after_sha,
                }),
            })
            .await;
        assert!(
            matches!(stale_pg, Err(ApiError::Conflict(_))),
            "P1-08 PG: concurrent disable must abort stale repair: {stale_pg:?}"
        );

        // 5. P2-03: Migration 426 `BEFORE UPDATE ON nanostore_ingest_idempotency` trigger clears
        //    stale `outcome_json` when a legacy rc.16/rc.17 binary reclaims a row without clearing it!
        sqlx::query(
            "INSERT INTO nanostore_ingest_idempotency \
             (tenant_id, idem_key, body_sha256, state, accepted, outcome_json, claimed_at_ms, heartbeat_at_ms, expires_at_ms, claim_id) \
             VALUES ($1, 'reclaim-trig-key', 'sha-old', 'done', 2, '{\"version\":1,\"kind\":\"direct_ocsf\",\"accepted\":2,\"rejected\":1}', 1, 1, 2, 'claim-old') \
             ON CONFLICT (tenant_id, idem_key) DO UPDATE SET \
             body_sha256 = EXCLUDED.body_sha256, state = EXCLUDED.state, accepted = EXCLUDED.accepted, \
             outcome_json = EXCLUDED.outcome_json, claim_id = EXCLUDED.claim_id",
        )
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();

        // Legacy reclaim UPDATE touches body_sha256 + state + accepted + claim_id, omitting outcome_json!
        sqlx::query(
            "UPDATE nanostore_ingest_idempotency \
             SET body_sha256 = 'sha-new', state = 'pending', accepted = NULL, claim_id = 'claim-new' \
             WHERE tenant_id = $1 AND idem_key = 'reclaim-trig-key'",
        )
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();

        let outcome_after_reclaim: Option<String> = sqlx::query_scalar(
            "SELECT outcome_json FROM nanostore_ingest_idempotency \
             WHERE tenant_id = $1 AND idem_key = 'reclaim-trig-key'",
        )
        .bind(tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            outcome_after_reclaim, None,
            "P2-03 trigger MUST clear stale outcome_json on legacy rolling-upgrade reclaim"
        );
    }

    #[tokio::test]
    async fn astra_r3_p0_08_colon_tenant_round_trip_and_fail_closed() {
        // 1. Valid tenant scopes (`[A-Za-z0-9._-]`) MUST round-trip verbatim without
        //    falling back to deployment tenant.
        let mut valid_auth = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_CREATE]);
        valid_auth.claims.roles.push("tenant:north.lab".to_string());
        assert_eq!(
            try_derive_tenant_id(&valid_auth).expect("north.lab must parse cleanly"),
            "north.lab"
        );
        assert_eq!(derive_tenant_id(&valid_auth), "north.lab");

        // 2. Malformed (including embedded colon `north:lab`), empty, or conflicting `tenant:*`
        //    roles MUST fail closed — NEVER silently fall back to deployment tenant!
        for bad_role in [
            "tenant:",
            "tenant:.",
            "tenant:..",
            "tenant:../escape",
            "tenant:a/b",
            "tenant:a b",
            "tenant:north:lab",
        ] {
            let mut bad_auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
            bad_auth.claims.roles.push(bad_role.to_string());
            assert!(
                matches!(try_derive_tenant_id(&bad_auth), Err(ApiError::Forbidden(_))),
                "P0-08: malformed role `{bad_role}` must fail closed with Forbidden"
            );
            assert_eq!(
                derive_tenant_id(&bad_auth),
                nanosiem_core::auth::INVALID_TENANT_SENTINEL,
                "derive_tenant_id must fail closed to INVALID_TENANT_SENTINEL for `{bad_role}`"
            );
            let store = InMemoryForgeRegistryStore::default();
            assert!(
                matches!(
                    forge_list_revisions_inner(&bad_auth, "demo_ocsf", &store).await,
                    Err(ApiError::Forbidden(_))
                ),
                "P0-08: handler must reject malformed tenant scope `{bad_role}`"
            );
        }

        let mut conflict_auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
        conflict_auth.claims.roles.push("tenant:north.lab".to_string());
        conflict_auth.claims.roles.push("tenant:south.lab".to_string());
        assert!(
            matches!(try_derive_tenant_id(&conflict_auth), Err(ApiError::Forbidden(_))),
            "P0-08: conflicting tenant claims must fail closed"
        );
        assert_eq!(
            derive_tenant_id(&conflict_auth),
            nanosiem_core::auth::INVALID_TENANT_SENTINEL,
            "derive_tenant_id must fail closed to INVALID_TENANT_SENTINEL on conflicting claims"
        );
    }

    #[tokio::test]
    async fn astra_r3_p0_09_locked_rollback_aborts_after_concurrent_gdpr_scrub() {
        let store = InMemoryForgeRegistryStore::default();
        let tenant = "tenant-r3-p009";
        let name = "gdpr_rb_ocsf";
        let yaml_v1_pii = format!(
            "name: {name}\nocsf_version: \"1.10.0\"\nmatch_values: [\"gdpr_rb\"]\n\
             samples:\n  - raw: '{{\"user\":\"alice@secret.test\",\"msg\":\"ok\"}}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        let yaml_v2_clean = format!(
            "name: {name}\nocsf_version: \"1.10.0\"\nmatch_values: [\"gdpr_rb\"]\n\
             samples:\n  - raw: '{{\"user\":\"[REDACTED]\",\"msg\":\"v2\"}}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        let _r1 = f1_seed(&store, tenant, name, &yaml_v1_pii, "v1").await;
        let r2 = f1_seed(&store, tenant, name, &yaml_v2_clean, "v2").await;

        // Pod A reads historical v1 BEFORE GDPR scrub and captures its expected hashes.
        let cached_v1 = store.get_revision(tenant, name, 1).await.unwrap().unwrap();
        let pre_scrub_v1_sha = sha256_bytes_to_hex(&yaml_content_sha256(&cached_v1.yaml_body));
        let cur_sha = sha256_bytes_to_hex(&yaml_content_sha256(&r2.yaml_body));

        // Meanwhile Pod B runs GDPR scrub, rewriting historical v1 in place (r2 is already clean!).
        {
            let mut revs = store.revisions.lock().await;
            let list = revs.get_mut(&(tenant.to_string(), name.to_string())).unwrap();
            list[0].yaml_body = list[0]
                .yaml_body
                .replace("alice@secret.test", "[REDACTED]");
        }

        // Pod A resumes and attempts to promote its pre-scrub cached v1 under `RollbackFromRevision`.
        let stale_rb = store
            .upsert_parser_revision_exact_fingerprints(UpsertForgedParserInput {
                tenant_id: tenant,
                name,
                yaml_body: &cached_v1.yaml_body,
                ir_json: None,
                fingerprint: None,
                fingerprints: &[],
                source_hint: Some("gdpr_rb"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(1),
                verification_json: None,
                change_reason: "rollback to v1",
                actor: Some("u1"),
                expected_state: Some(ExpectedForgeRowState::RollbackFromRevision {
                    source_revision: 1,
                    expected_source_yaml_sha256: pre_scrub_v1_sha,
                    expected_current: Some((r2.current_revision, r2.status.clone(), cur_sha.clone())),
                }),
            })
            .await;
        assert!(
            matches!(stale_rb, Err(ApiError::Conflict(_))),
            "P0-09: paused rollback MUST fail with Conflict after concurrent GDPR scrub of historical v1: {stale_rb:?}"
        );
        let after = store.get_parser(tenant, name).await.unwrap().unwrap();
        assert_eq!(after.current_revision, 2);
        assert!(!after.yaml_body.contains("alice@secret.test"));

        // Retrying with the post-scrub v1 hash succeeds cleanly with zero PII!
        let scrubbed_v1 = store.get_revision(tenant, name, 1).await.unwrap().unwrap();
        let post_scrub_v1_sha = sha256_bytes_to_hex(&yaml_content_sha256(&scrubbed_v1.yaml_body));
        let ok_rb = store
            .upsert_parser_revision_exact_fingerprints(UpsertForgedParserInput {
                tenant_id: tenant,
                name,
                yaml_body: &scrubbed_v1.yaml_body,
                ir_json: None,
                fingerprint: None,
                fingerprints: &[],
                source_hint: Some("gdpr_rb"),
                log_source_id: None,
                is_builtin_override: false,
                allow_raw_vrl: false,
                samples_count: Some(1),
                verification_json: None,
                change_reason: "rollback to scrubbed v1",
                actor: Some("u1"),
                expected_state: Some(ExpectedForgeRowState::RollbackFromRevision {
                    source_revision: 1,
                    expected_source_yaml_sha256: post_scrub_v1_sha,
                    expected_current: Some((r2.current_revision, r2.status.clone(), cur_sha)),
                }),
            })
            .await
            .expect("retry rollback with post-scrub v1 hash must succeed");
        assert_eq!(ok_rb.current_revision, 3);
        assert!(!ok_rb.yaml_body.contains("alice@secret.test"));
    }

    #[tokio::test]
    async fn astra_r3_p1_01_whitespace_only_golden_rejected_on_promote_and_rollback() {
        let tenant = "tenant-r3-p101";
        let name = "ws_gold_ocsf";
        let ws_yaml = format!(
            "name: {name}\nocsf_version: \"1.10.0\"\nmatch_values: [\"ws_gold\"]\n\
             samples:\n  - raw: \"   \\t  \"\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        let valid_yaml = format!(
            "name: {name}\nocsf_version: \"1.10.0\"\nmatch_values: [\"ws_gold\"]\n\
             samples:\n  - raw: '{{\"a\":1}}'\n    expect:\n      class_uid: 4001\n\
             parser_vrl: |\n  . = {{ \"class_uid\": 4001 }}\n"
        );
        let store = InMemoryForgeRegistryStore::default();
        let mut editor = auth_with_perms(&[permissions::PARSERS_VIEW, permissions::PARSERS_EDIT]);
        editor.claims.roles.push(format!("tenant:{tenant}"));

        // 1. Direct promote rejects whitespace-only golden `raw` with 400 BadRequest.
        let prom_err = forge_promote_inner_with_store(
            &editor,
            ParsersForgePromoteRequest {
                yaml: ws_yaml.clone(),
                source_hint: Some("ws_gold".into()),
                fingerprint: None,
                change_reason: None,
                samples: vec![r#"{"a":1}"#.to_string()],
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: false,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            &[],
            None,
            Some(&store),
        )
        .await;
        assert!(
            matches!(prom_err, Err(ApiError::BadRequest(_))),
            "P1-01: promote must reject whitespace-only golden raw: {prom_err:?}"
        );

        // 2. Historical rollback to a legacy revision with whitespace-only golden `raw` ALSO fails with 400!
        f1_seed(&store, tenant, name, &ws_yaml, "legacy ws v1").await;
        f1_seed(&store, tenant, name, &valid_yaml, "clean v2").await;
        let rb_err = forge_rollback_inner(
            &editor,
            name,
            ParsersForgeRollbackRequest {
                revision: Some(1),
                change_reason: Some("attempt rollback to ws v1".into()),
            },
            &[],
            None,
            &store,
        )
        .await;
        assert!(
            matches!(rb_err, Err(ApiError::BadRequest(_))),
            "P1-01: rollback must reject whitespace-only golden raw: {rb_err:?}"
        );
    }

    #[tokio::test]
    async fn astra_r3_p1_08_compensation_aborts_when_revision_disabled_or_scrubbed() {
        let tenant = "tenant-r3-p108";
        let name = "comp_guard_ocsf";
        let yaml_a = format!("name: {name}\nocsf_version: \"1.10.0\"\nparser_vrl: '.class_uid = 4001'\n# A\n");
        let yaml_b = format!("name: {name}\nocsf_version: \"1.10.0\"\nparser_vrl: '.class_uid = 4002'\n# B\n");

        // Case 1: Operator disables revision B before fanout-failure compensation runs.
        let store1 = InMemoryForgeRegistryStore::default();
        let rec_a = f1_seed(&store1, tenant, name, &yaml_a, "v1 A").await;
        let rec_b = f1_seed(&store1, tenant, name, &yaml_b, "v2 B").await;
        store1
            .set_status(tenant, name, "disabled", Some("operator"))
            .await
            .unwrap();
        compensate_pg_after_fanout_failure(
            &store1,
            tenant,
            name,
            rec_b.current_revision,
            &rec_b.yaml_body,
            Some(&rec_a),
            Some("auto-heal"),
        )
        .await;
        let cur1 = store1.get_parser(tenant, name).await.unwrap().unwrap();
        assert_eq!(cur1.current_revision, 2, "P1-08: disabled B must NOT be rolled back to A");
        assert_eq!(cur1.status, "disabled", "P1-08: operator disable must survive compensation");
        assert_eq!(
            store1.list_revisions(tenant, name).await.unwrap().len(),
            2,
            "P1-08: revision B history MUST NOT be deleted when compensation aborts"
        );

        // Case 2: GDPR scrub modifies revision B's YAML before compensation runs.
        let store2 = InMemoryForgeRegistryStore::default();
        let rec_a2 = f1_seed(&store2, tenant, name, &yaml_a, "v1 A").await;
        let rec_b2 = f1_seed(&store2, tenant, name, &yaml_b, "v2 B").await;
        {
            let mut parsers = store2.parsers.lock().await;
            parsers
                .get_mut(&(tenant.to_string(), name.to_string()))
                .unwrap()
                .yaml_body = format!("{yaml_b}# SCRUBBED\n");
        }
        compensate_pg_after_fanout_failure(
            &store2,
            tenant,
            name,
            rec_b2.current_revision,
            &rec_b2.yaml_body,
            Some(&rec_a2),
            Some("auto-heal"),
        )
        .await;
        let cur2 = store2.get_parser(tenant, name).await.unwrap().unwrap();
        assert_eq!(cur2.current_revision, 2, "P1-08: scrubbed B must NOT be rolled back to pre-scrub A");
        assert!(cur2.yaml_body.contains("# SCRUBBED"));
        assert_eq!(store2.list_revisions(tenant, name).await.unwrap().len(), 2);

        // Case 3: Untouched active revision B IS cleanly reverted to A when fanout fails.
        let store3 = InMemoryForgeRegistryStore::default();
        let rec_a3 = f1_seed(&store3, tenant, name, &yaml_a, "v1 A").await;
        let rec_b3 = f1_seed(&store3, tenant, name, &yaml_b, "v2 B").await;
        compensate_pg_after_fanout_failure(
            &store3,
            tenant,
            name,
            rec_b3.current_revision,
            &rec_b3.yaml_body,
            Some(&rec_a3),
            Some("auto-heal"),
        )
        .await;
        let cur3 = store3.get_parser(tenant, name).await.unwrap().unwrap();
        assert_eq!(cur3.current_revision, 1);
        assert_eq!(cur3.yaml_body, yaml_a);
        assert_eq!(store3.list_revisions(tenant, name).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn forge_compile_ir_compiles_recipe_yaml_and_previews_normalized_ocsf() {
        let auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
        let recipe = r#"
parser: acme_vpn_easy_ocsf
source_type: acme_vpn_easy
vendor: Acme
product: VPN
ocsf_version: "1.10.0"
framing:
  envelope: none
  format: json
branches:
  - name: auth
    class_uid: 3002
    activity: 1
    status:
      from: result
      success: [ok]
      failure: [deny]
      emit_disposition: true
    time: timestamp(ts)
    map:
      user.name: username
      service.name: const("acme-vpn")
      src_endpoint.ip: ip(client_ip)
      src_endpoint.port: int(client_port)
"#;
        let sample = r#"{"ts":"2026-12-18T15:00:00Z","username":"jdoe","client_ip":"10.1.2.3","client_port":"51422","result":"ok","tenant_tag":"prod-us"}"#;
        let (status, Json(body)) = forge_compile_ir_inner(
            &auth,
            ParsersForgeCompileIrRequest {
                ir: None,
                recipe_yaml: Some(recipe.to_string()),
                samples: vec![sample.to_string()],
                ocsf_auto_normalize: true,
                min_entity_coverage: None,
            },
        )
        .await
        .expect("compile-ir succeeds");

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ocsf_auto_normalize"], true);
        assert!(body["parser_vrl"].as_str().is_some_and(|s| s.contains("class_uid")));
        assert!(body["parser_yaml"]
            .as_str()
            .is_some_and(|s| s.contains("ocsf_auto_normalize: true")));
        assert!(body["recipe_yaml"].as_str().is_some_and(|s| s.contains("acme_vpn_easy_ocsf")));
        let preview = &body["previews"][0]["ocsf"];
        assert_eq!(preview["class_uid"], 3002);
        assert_eq!(preview["type_uid"], 300201);
        assert_eq!(preview["user"]["name"], "jdoe");
        assert_eq!(preview["src_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(preview["src_endpoint"]["port"], 51422);
        assert_eq!(body["verification"]["passed"], true);
    }

    #[tokio::test]
    async fn forge_schema_returns_classes_and_bindable_fields() {
        let auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
        let (st_all, Json(catalog)) = forge_schema(
            Extension(auth.clone()),
            axum::extract::Query(ParsersForgeSchemaQuery { class_uid: None }),
        )
        .await
        .expect("schema catalog");
        assert_eq!(st_all, StatusCode::OK);
        assert!(catalog["classes"].as_array().unwrap().len() >= 80);

        let (st_one, Json(auth_cls)) = forge_schema(
            Extension(auth),
            axum::extract::Query(ParsersForgeSchemaQuery {
                class_uid: Some(3002),
            }),
        )
        .await
        .expect("schema for 3002");
        assert_eq!(st_one, StatusCode::OK);
        assert_eq!(auth_cls["class_name"], "Authentication");
        assert!(auth_cls["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "user.name"));
    }

    #[test]
    fn rc3_ws3_resolve_deployment_tenant_id_prefers_enclave_id_over_generic_tenant_id() {
        let enclave = "11111111-2222-3333-4444-555555555555";
        assert_eq!(
            resolve_deployment_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some(format!("  {enclave}  ")),
                "NANO_TENANT_ID" => Some("default".to_string()),
                _ => None,
            }),
            enclave
        );
        assert_eq!(
            resolve_deployment_tenant_id_from_lookup(|k| match k {
                "NANO_ENCLAVE_ID" => Some("  ".to_string()),
                "NANO_TENANT_ID" => Some("acme".to_string()),
                _ => None,
            }),
            "acme"
        );
        assert_eq!(resolve_deployment_tenant_id_from_lookup(|_| None), "default");
    }

    #[test]
    fn lane2_admin_preset_api_key_is_platform_global_admin_and_scoped_keys_fail_closed() {
        use nanosiem_core::auth::ApiKeyInfo;

        let admin_perms: Vec<String> = ADMIN_API_KEY_REQUIRED_PERMISSIONS
            .iter()
            .map(|p| (*p).to_string())
            .collect();

        // 1. Unrestricted "admin"-preset API key (roles = ["api_key"], full admin permissions, no source restrictions) -> TRUE
        let admin_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "ops-admin-key".to_string(),
            permissions: admin_perms.clone(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(
            is_unrestricted_platform_global_admin(&admin_key),
            "unrestricted admin-preset API key must satisfy is_unrestricted_platform_global_admin"
        );

        // 2. Tenant-scoped admin-preset API key -> FALSE
        let mut tenant_admin_key = admin_key.clone();
        tenant_admin_key.claims.roles.push("tenant:acme".to_string());
        assert!(
            !is_unrestricted_platform_global_admin(&tenant_admin_key),
            "tenant-scoped API key must never be treated as platform global admin"
        );

        // 3. Agent-lane API key (even with full admin perms) -> FALSE
        let agent_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "agent-key".to_string(),
            permissions: admin_perms.clone(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: true,
        });
        assert!(
            !is_unrestricted_platform_global_admin(&agent_key),
            "agent-lane API key must never be treated as platform global admin"
        );

        // 4. Source-restricted admin-preset API key -> FALSE
        let mut source_restricted_key = admin_key.clone();
        source_restricted_key.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(
            std::collections::BTreeSet::from(["restricted_source".to_string()]),
        );
        assert!(
            !is_unrestricted_platform_global_admin(&source_restricted_key),
            "source-restricted API key must fail closed"
        );

        // 5. Scoped parser-editor API key (has parsers:edit + source_scopes:view_all, lacks system/user/role/apikey perms) -> FALSE
        let scoped_editor_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "ci-parser-editor".to_string(),
            permissions: vec![
                permissions::PARSERS_VIEW.to_string(),
                permissions::PARSERS_EDIT.to_string(),
                permissions::SOURCE_SCOPES_VIEW_ALL.to_string(),
                permissions::AUDIT_VIEW.to_string(),
            ],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(
            !is_unrestricted_platform_global_admin(&scoped_editor_key),
            "scoped parser-editor API key must fail closed"
        );

        // 6. Missing even one required admin privilege (settings:system) -> FALSE
        let almost_admin_perms: Vec<String> = admin_perms
            .iter()
            .filter(|p| p.as_str() != permissions::SETTINGS_SYSTEM)
            .cloned()
            .collect();
        let almost_admin_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "almost-admin".to_string(),
            permissions: almost_admin_perms,
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(
            !is_unrestricted_platform_global_admin(&almost_admin_key),
            "API key missing settings:system must fail closed"
        );

        // 7. Read-only API key -> FALSE
        let readonly_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "readonly".to_string(),
            permissions: vec![permissions::PARSERS_VIEW.to_string()],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(!is_unrestricted_platform_global_admin(&readonly_key));

        // 8. Unrestricted JWT admin -> TRUE
        let mut jwt_admin = auth_with_perms(&[
            permissions::PARSERS_EDIT,
            permissions::SOURCE_SCOPES_VIEW_ALL,
            permissions::AUDIT_VIEW,
        ]);
        jwt_admin.claims.roles = vec!["admin".to_string()];
        assert!(is_unrestricted_platform_global_admin(&jwt_admin));
    }

    #[tokio::test]
    async fn lane2_allow_raw_vrl_promote_succeeds_for_admin_preset_api_key_and_fails_for_scoped_key() {
        use nanosiem_core::auth::ApiKeyInfo;

        let raw_vrl_yaml = r#"name: custom_raw_vrl_auth_ocsf
display_name: CustomAuth
version: "1.0.0"
ocsf_version: "1.10.0"
vendor: Acme
product: CustomAuth
match_values: ["custom_raw_vrl_auth"]
samples:
  - raw: '{"ts":"2026-12-22T10:00:00Z","user":"alice","ip":"10.1.2.3","ok":true}'
    expect:
      class_uid: 3002
      activity_id: 1
parser_vrl: |
  raw = string!(.message)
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
        "log_source": "custom_raw_vrl_auth",
        "product": { "name": "CustomAuth", "vendor_name": "Acme" }
      }
    }
    return .
  }
  p = object!(p)
  ts_str = string!(get!(p, ["ts"]))
  ts_parsed, _ = parse_timestamp(ts_str, "%+")
  ok_flag = get!(p, ["ok"])
  st_id = if ok_flag == true { 1 } else { 2 }
  st_label = if ok_flag == true { "Success" } else { "Failure" }
  . = {
    "class_uid": 3002,
    "class_name": "Authentication",
    "category_uid": 3,
    "category_name": "Identity & Access Management",
    "activity_id": 1,
    "activity_name": "Logon",
    "type_uid": 300201,
    "severity_id": 1,
    "severity": "Informational",
    "status_id": st_id,
    "status": st_label,
    "time": to_unix_timestamp(ts_parsed, unit: "milliseconds"),
    "raw_data": raw,
    "metadata": {
      "version": "1.10.0",
      "uid": uuid_v4(),
      "log_source": "custom_raw_vrl_auth",
      "product": {
        "name": "CustomAuth",
        "vendor_name": "Acme"
      }
    },
    "user": {
      "name": string!(get!(p, ["user"]))
    },
    "service": {
      "name": "custom-auth"
    },
    "src_endpoint": {
      "ip": string!(get!(p, ["ip"]))
    }
  }
"#;

        let tmp1 = tempfile::tempdir().unwrap();
        let ingest1 = f1_start_ingest(&tmp1.path().join("auto_parsers")).await;
        let urls1 = vec![ingest1.base_url()];
        let store = InMemoryForgeRegistryStore::default();

        // 1. Scoped API key requesting allow_raw_vrl=true MUST be rejected with 422 RAW_VRL_REQUIRES_IR.
        let scoped_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "scoped-editor".to_string(),
            permissions: vec![
                permissions::PARSERS_VIEW.to_string(),
                permissions::PARSERS_EDIT.to_string(),
                permissions::SOURCE_SCOPES_VIEW_ALL.to_string(),
                permissions::AUDIT_VIEW.to_string(),
            ],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        let (st_scoped, Json(body_scoped)) = forge_promote_inner_with_store(
            &scoped_key,
            ParsersForgePromoteRequest {
                yaml: raw_vrl_yaml.to_string(),
                source_hint: Some("custom_raw_vrl_auth".to_string()),
                fingerprint: None,
                change_reason: Some("scoped raw vrl attempt".to_string()),
                samples: vec![],
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: true,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            &urls1,
            Some(F1_TOKEN),
            Some(&store),
        )
        .await
        .expect("returns 422 response");
        assert_eq!(st_scoped, StatusCode::UNPROCESSABLE_ENTITY, "{body_scoped}");
        assert_eq!(body_scoped["promoted"], false);
        assert!(
            body_scoped["diagnostics"]
                .as_array()
                .is_some_and(|errs| errs.iter().any(|e| e["code"] == "RAW_VRL_REQUIRES_IR")),
            "expected RAW_VRL_REQUIRES_IR for scoped API key, got: {body_scoped}"
        );
        assert!(
            store.list_all_parsers().await.unwrap().is_empty(),
            "rejected raw-VRL promote must not persist anything"
        );

        // 2. Unrestricted admin-preset API key with allow_raw_vrl=true MUST pass cold precheck,
        //    persist allow_raw_vrl=true in store, and hot-swap cleanly on the REAL ingest node!
        let admin_key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "ops-admin-key".to_string(),
            permissions: ADMIN_API_KEY_REQUIRED_PERMISSIONS
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        let (st_ok, Json(body_ok)) = forge_promote_inner_with_store(
            &admin_key,
            ParsersForgePromoteRequest {
                yaml: raw_vrl_yaml.to_string(),
                source_hint: Some("custom_raw_vrl_auth".to_string()),
                fingerprint: None,
                change_reason: Some("admin raw vrl promote".to_string()),
                samples: vec![],
                min_entity_coverage: None,
                log_source_id: None,
                allow_raw_vrl: true,
                backparse_recent: false,
                backparse_all_historical: false,
            },
            &urls1,
            Some(F1_TOKEN),
            Some(&store),
        )
        .await
        .expect("admin-preset raw VRL promote succeeds");
        assert_eq!(st_ok, StatusCode::OK, "admin raw VRL promote failed: {body_ok}");
        assert_eq!(body_ok["promoted"], true);
        assert_eq!(body_ok["persisted"], true);
        assert_eq!(body_ok["sync_complete"], true);

        let all_persisted = store.list_all_parsers().await.unwrap();
        assert_eq!(all_persisted.len(), 1);
        assert!(
            all_persisted[0].allow_raw_vrl,
            "persisted forged parser record must store allow_raw_vrl=true"
        );
        let revs = store
            .list_revisions(&all_persisted[0].tenant_id, &all_persisted[0].name)
            .await
            .unwrap();
        assert_eq!(revs.len(), 1);
        assert!(
            revs[0].allow_raw_vrl,
            "persisted revision row must store allow_raw_vrl=true"
        );

        // 3. Reconciling persisted allow_raw_vrl=true parser onto a fresh second REAL ingest node
        //    must ALSO succeed cleanly without RAW_VRL_REQUIRES_IR!
        let tmp2 = tempfile::tempdir().unwrap();
        let ingest2 = f1_start_ingest(&tmp2.path().join("auto_parsers")).await;
        let urls2 = vec![ingest2.base_url()];
        let rec_rep = reconcile_forged_parsers_to_ingest(&store, &urls2, Some(F1_TOKEN))
            .await
            .expect("reconcile raw-VRL parser onto fresh ingest node");
        assert_eq!(rec_rep.failed_operations, 0, "{rec_rep:?}");
        assert!(rec_rep.synced_operations >= 1, "{rec_rep:?}");
    }

    #[tokio::test]
    async fn lane2_compile_ir_returns_branch_vrl_size_telemetry_and_validate_reports_golden_cap() {
        let auth = auth_with_perms(&[permissions::PARSERS_VIEW]);
        let recipe = r#"
parser: telemetry_two_branch_ocsf
source_type: telemetry_two_branch
vendor: Acme
product: Telemetry
ocsf_version: "1.10.0"
framing:
  envelope: none
  format: json
discriminator: kind
branches:
  - name: auth_branch
    match: [auth]
    class_uid: 3002
    activity: 1
    status:
      from: result
      success: [ok]
      failure: [deny]
    time: timestamp(ts)
    map:
      user.name: username
      src_endpoint.ip: ip(client_ip)
  - name: http_branch
    match: [http]
    class_uid: 4002
    activity: 1
    time: timestamp(ts)
    map:
      http_request.http_method: method
      http_request.url.path: path
      src_endpoint.ip: ip(client_ip)
"#;
        let samples = vec![
            r#"{"kind":"auth","ts":"2026-12-22T10:00:00Z","username":"alice","client_ip":"10.0.0.1","result":"ok"}"#.to_string(),
            r#"{"kind":"http","ts":"2026-12-22T10:00:01Z","method":"GET","path":"/health","client_ip":"10.0.0.2"}"#.to_string(),
        ];
        let (st, Json(body)) = forge_compile_ir_inner(
            &auth,
            ParsersForgeCompileIrRequest {
                ir: None,
                recipe_yaml: Some(recipe.to_string()),
                samples: samples.clone(),
                ocsf_auto_normalize: true,
                min_entity_coverage: None,
            },
        )
        .await
        .expect("compile-ir with 2 branches succeeds");
        assert_eq!(st, StatusCode::OK, "{body}");

        let vrl_bytes = body["vrl_bytes"].as_u64().expect("vrl_bytes present") as usize;
        let vrl_byte_limit = body["vrl_byte_limit"].as_u64().expect("vrl_byte_limit present") as usize;
        let framing_vrl_bytes = body["framing_vrl_bytes"].as_u64().expect("framing_vrl_bytes present") as usize;
        let branch_sizes = body["branch_vrl_bytes"].as_array().expect("branch_vrl_bytes array");

        assert_eq!(vrl_bytes, body["parser_vrl"].as_str().unwrap().len());
        assert_eq!(vrl_byte_limit, ocsf_forge::verifier::MAX_SAFE_VRL_SOURCE_BYTES);
        assert!(framing_vrl_bytes > 0, "framing_vrl_bytes should be positive");
        assert_eq!(branch_sizes.len(), 2, "{branch_sizes:?}");
        assert_eq!(branch_sizes[0]["name"], "auth_branch");
        assert_eq!(branch_sizes[0]["class_uid"], 3002);
        assert!(branch_sizes[0]["bytes"].as_u64().unwrap() > 0);
        assert_eq!(branch_sizes[1]["name"], "http_branch");
        assert_eq!(branch_sizes[1]["class_uid"], 4002);
        assert!(branch_sizes[1]["bytes"].as_u64().unwrap() > 0);

        // Now call forge_validate_inner with 15 samples (> default cap 12) and assert
        // embedded_golden_cap == 12 AND a GOLDEN_CAP_EXCEEDED warning is emitted.
        let parser_yaml = body["parser_yaml"].as_str().unwrap().to_string();
        let mut many_samples = Vec::new();
        for i in 0..15 {
            if i % 2 == 0 {
                many_samples.push(format!(
                    r#"{{"kind":"auth","ts":"2026-12-22T10:00:{:02}Z","username":"u{i}","client_ip":"10.0.0.{}","result":"ok"}}"#,
                    i,
                    i + 1
                ));
            } else {
                many_samples.push(format!(
                    r#"{{"kind":"http","ts":"2026-12-22T10:00:{:02}Z","method":"GET","path":"/p/{i}","client_ip":"10.0.0.{}"}}"#,
                    i,
                    i + 1
                ));
            }
        }
        let (st_val, Json(val_body)) = forge_validate_inner(
            &auth,
            ParsersForgeValidateRequest {
                parser_yaml,
                samples: many_samples,
                min_entity_coverage: None,
                allow_raw_vrl: false,
            },
            &[],
            None,
        )
        .await
        .expect("validate succeeds");
        assert_eq!(st_val, StatusCode::OK, "{val_body}");
        assert_eq!(val_body["embedded_golden_cap"], 12, "{val_body}");
        let top_warnings = val_body["warnings"].as_array().expect("warnings array present");
        assert!(
            top_warnings
                .iter()
                .any(|w| w.as_str().is_some_and(|s| s.contains("exceeding the embedded cold-replay cap of 12"))),
            "expected advisory golden-cap warning string, got: {top_warnings:?}"
        );
        let verif_warnings = val_body["verification"]["warnings"]
            .as_array()
            .expect("verification.warnings array present");
        assert!(
            verif_warnings.iter().any(|w| w["code"] == "GOLDEN_CAP_EXCEEDED"),
            "expected GOLDEN_CAP_EXCEEDED diagnostic when 15 samples exceed cap 12, got: {verif_warnings:?}"
        );
    }
}
