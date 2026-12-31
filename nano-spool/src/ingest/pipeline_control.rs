// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal control-plane endpoints, revision guard, and atomic disk persistence for
//! tenant-scoped Nano Pipe / Log Source VRL pipelines (`POST /internal/parsers/pipeline/promote`,
//! `DELETE /internal/parsers/pipeline/{name}`, `GET /internal/parsers/pipeline/status`).
//!
//! Persists active pipelines atomically (temp file + `0600` + `fsync` + `rename`) under
//! `<auto_parsers_dir>/pipelines/<sanitized_tenant>/<sanitized_name>.json` so active tenant
//! pipelines survive `nano-spool` restarts immediately, even before `nanosiem-api` reconciles.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result};
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use ocsf_forge::vrl_sandbox::{check_installable, check_published, CompileError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::ingest::forge_bridge::sanitize_tenant_dir;
use crate::ingest::registry::{
    compile_vrl_program, is_privileged_internal_source_type, CompileFailure, ParserRegistry,
};
use crate::ingest::server::{internal_unauthorized_response, ServerState};

/// Reserved dot-prefixed subdirectory under `<auto_parsers_dir>` storing persisted tenant pipeline
/// overrides. Using a leading dot guarantees zero collision with Forge tenant directories.
pub const PIPELINES_SUBDIR: &str = ".pipelines";
/// Maximum compiled VRL source length accepted for a pipeline override (256 KiB).
pub const MAX_PIPELINE_VRL_BYTES: usize = 256 * 1024;
/// Maximum byte length for a pipeline name.
pub const MAX_PIPELINE_NAME_BYTES: usize = 128;
/// Maximum byte length for a pipeline tenant identifier.
pub const MAX_PIPELINE_TENANT_BYTES: usize = 128;
/// Maximum number of `match_values` aliases per pipeline override.
pub const MAX_PIPELINE_MATCH_VALUES: usize = 64;
/// Default OCSF schema version stamped on promoted pipeline overrides when omitted.
pub const DEFAULT_PIPELINE_OCSF_VERSION: &str = "1.10.0";

/// Takes the place of the program's hash in [`ActivePipelineMeta`] while its events are withheld, so
/// that no program counts as installed.
const WITHHELD_SHA256: &str = "FAILED_LOAD_QUARANTINE_STUB";

static PIPELINE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Request payload for `POST /internal/parsers/pipeline/promote`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinePromoteRequest {
    pub tenant_id: String,
    pub name: String,
    #[serde(default)]
    pub match_values: Vec<String>,
    pub vrl_source: String,
    #[serde(default)]
    pub ocsf_version: Option<String>,
    #[serde(default)]
    pub revision: Option<i64>,
    #[serde(default)]
    pub log_source_id: Option<String>,
    /// Explicitly bypass the monotonic revision guard (used for revert/compensation/reconcile).
    #[serde(default)]
    pub force: bool,
}

/// Response payload for `POST /internal/parsers/pipeline/promote`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinePromoteResponse {
    pub ok: bool,
    pub tenant_id: String,
    pub name: String,
    pub generation: u64,
    pub match_values: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_source_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrl_sha256: String,
    #[serde(default)]
    pub unchanged: bool,
}

/// Response payload for `DELETE /internal/parsers/pipeline/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineDeleteResponse {
    pub ok: bool,
    pub removed: bool,
    pub tenant_id: String,
    pub name: String,
    pub generation: u64,
}

/// Single active pipeline entry returned by `GET /internal/parsers/pipeline/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStatusItem {
    pub tenant_id: String,
    pub name: String,
    pub match_values: Vec<String>,
    pub ocsf_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_source_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrl_sha256: String,
    pub vrl_bytes: usize,
    pub updated_at_ms: i64,
}

/// Response payload for `GET /internal/parsers/pipeline/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStatusResponse {
    pub ok: bool,
    pub pipelines: Vec<PipelineStatusItem>,
    pub pipeline_dropped_events: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Summary returned by [`PipelineControlStore::load_persisted_pipelines`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PipelineLoadReport {
    pub dir: String,
    pub total_found: usize,
    pub loaded_ok: usize,
    pub loaded_pipelines: Vec<String>,
    pub failures: Vec<CompileFailure>,
}

/// Query parameters accepted by `DELETE /internal/parsers/pipeline/{name}` and
/// `GET /internal/parsers/pipeline/status`.
#[derive(Debug, Default, Deserialize)]
pub struct PipelineTenantQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Optional ownership guard on `DELETE`: when provided, refuse (409) if the active pipeline
    /// belongs to a different `log_source_id`.
    #[serde(default)]
    pub log_source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPipelineFile {
    version: u32,
    tenant_id: String,
    name: String,
    match_values: Vec<String>,
    vrl_source: String,
    ocsf_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_source_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    vrl_sha256: String,
    updated_at_ms: i64,
}

#[derive(Debug, Clone)]
struct ActivePipelineMeta {
    tenant_id: String,
    name: String,
    match_values: Vec<String>,
    ocsf_version: String,
    revision: Option<i64>,
    log_source_id: Option<String>,
    vrl_sha256: String,
    vrl_bytes: usize,
    updated_at_ms: i64,
}

/// Structured error from pipeline control-plane operations.
#[derive(Debug, Clone)]
pub enum PipelineControlError {
    BadRequest(String),
    /// The program does not compile, or a new one needs too much memory.
    Refused(String),
    Conflict(String),
    StaleRevision {
        tenant_id: String,
        name: String,
        requested_revision: i64,
        active_revision: i64,
    },
    Internal(String),
}

impl PipelineControlError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::BadRequest(msg) | Self::Refused(msg) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            )
                .into_response(),
            Self::Conflict(msg) => (
                StatusCode::CONFLICT,
                Json(json!({ "ok": false, "error": msg })),
            )
                .into_response(),
            Self::StaleRevision {
                tenant_id,
                name,
                requested_revision,
                active_revision,
            } => (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "error": format!(
                        "stale pipeline revision for ({tenant_id}, {name}): requested {requested_revision} < active {active_revision}"
                    ),
                    "tenant_id": tenant_id,
                    "name": name,
                    "requested_revision": requested_revision,
                    "active_revision": active_revision,
                })),
            )
                .into_response(),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": msg })),
            )
                .into_response(),
        }
    }
}

/// Compute full lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Build an injective, case-insensitive-filesystem-safe tenant directory name combining the
/// sanitized tenant prefix with a 12-hex-char SHA-256 tag of the exact `tenant_id` so two distinct
/// tenant IDs (even differing only by case or `_` vs `-`) can NEVER collide on disk.
pub fn pipeline_tenant_dir_name(tenant_id: &str) -> std::result::Result<String, String> {
    let base = sanitize_tenant_dir(tenant_id).map_err(|e| e.to_string())?;
    let hash12 = &sha256_hex(tenant_id.as_bytes())[..12];
    Ok(format!("{base}--{hash12}"))
}

/// Validate a non-empty `tenant_id` (rejecting path traversal, slashes, NULs, and control chars)
/// and return `(logical_tenant_id, injective_safe_disk_dir_name)`.
pub fn validate_pipeline_tenant_id(raw: &str) -> std::result::Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("tenant_id must not be empty".to_string());
    }
    if trimmed.len() > MAX_PIPELINE_TENANT_BYTES {
        return Err(format!(
            "tenant_id exceeds maximum length of {MAX_PIPELINE_TENANT_BYTES} bytes"
        ));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!(
            "unsafe tenant_id `{trimmed}`: path traversal and control characters are forbidden"
        ));
    }
    let safe_dir = pipeline_tenant_dir_name(trimmed)?;
    Ok((trimmed.to_string(), safe_dir))
}

/// Validate and normalize a pipeline name (rejecting path traversal, leading dots, slashes,
/// control characters, privileged internal source types, or empty/oversized identifiers).
/// Returns lowercased safe identifier.
pub fn validate_pipeline_name(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("pipeline name must not be empty".to_string());
    }
    if trimmed.len() > MAX_PIPELINE_NAME_BYTES {
        return Err(format!(
            "pipeline name exceeds maximum length of {MAX_PIPELINE_NAME_BYTES} bytes"
        ));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(format!(
            "unsafe pipeline name `{trimmed}`: path traversal and control characters are forbidden"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut chars = lower.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !first_ok || !rest_ok || lower == "." || lower == ".." {
        return Err(format!(
            "invalid pipeline name `{trimmed}`: must start with ASCII alphanumeric and contain only [a-z0-9._-]"
        ));
    }
    if is_privileged_internal_source_type(&lower) {
        return Err(format!(
            "pipeline name `{trimmed}` cannot claim a privileged internal source type"
        ));
    }
    // P2-1: Reserve static control-plane sub-routes so DELETE `/internal/parsers/pipeline/{name}`
    // can never collide with fixed GET/POST paths and return 405 Method Not Allowed.
    if matches!(lower.as_str(), "status" | "promote") {
        return Err(format!(
            "pipeline name `{trimmed}` is reserved by the pipeline control-plane API"
        ));
    }
    Ok(lower)
}

fn normalize_match_values(raw: &[String], canonical_name: &str) -> std::result::Result<Vec<String>, String> {
    if raw.len() > MAX_PIPELINE_MATCH_VALUES {
        return Err(format!(
            "match_values exceeds maximum of {MAX_PIPELINE_MATCH_VALUES} entries"
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for val in raw {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_PIPELINE_NAME_BYTES || trimmed.chars().any(char::is_control) {
            return Err("match_values entries must be bounded and contain no control characters".to_string());
        }
        let lc = trimmed.to_ascii_lowercase();
        if is_privileged_internal_source_type(&lc) {
            return Err(format!(
                "match_values entry `{trimmed}` cannot claim a privileged internal source type"
            ));
        }
        if seen.insert(lc.clone()) {
            out.push(lc);
        }
    }
    if seen.insert(canonical_name.to_string()) {
        out.push(canonical_name.to_string());
    }
    Ok(out)
}

fn ensure_not_symlink(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to follow symlink at {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn persisted_pipeline_path(auto_parsers_dir: &Path, safe_tenant_dir: &str, safe_name: &str) -> PathBuf {
    auto_parsers_dir
        .join(PIPELINES_SUBDIR)
        .join(safe_tenant_dir)
        .join(format!("{safe_name}.json"))
}

/// Atomically write `bytes` to `path` via unique sibling temp file (mode `0600` on Unix) +
/// `fsync` + `rename` + parent dir `fsync`, refusing symlinks along the pipelines tree.
fn write_pipeline_file_atomic(auto_parsers_dir: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let pipelines_root = auto_parsers_dir.join(PIPELINES_SUBDIR);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "pipeline path has no parent")
    })?;
    ensure_not_symlink(&pipelines_root)?;
    ensure_not_symlink(parent)?;
    ensure_not_symlink(path)?;
    fs::create_dir_all(parent)?;
    ensure_not_symlink(&pipelines_root)?;
    ensure_not_symlink(parent)?;
    let seq = PIPELINE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pipeline.json");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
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
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

type Key = (String, String);

type InstallCheck = dyn Fn(&str) -> std::result::Result<(), CompileError>;

/// In-memory revision tracker and per-`(tenant, name)` lock manager for live Nano Pipe overrides.
#[derive(Default)]
pub struct PipelineControlStore {
    entries: Mutex<BTreeMap<Key, ActivePipelineMeta>>,
    key_locks: Mutex<HashMap<Key, Weak<Mutex<()>>>>,
}

impl PipelineControlStore {
    pub fn new() -> Self {
        #[cfg(test)]
        ocsf_forge::vrl_sandbox::permit_in_process_for_test_harness();
        Self::default()
    }

    fn lock_key(&self, tenant_id: &str, name_lc: &str) -> Arc<Mutex<()>> {
        let key = (tenant_id.to_string(), name_lc.to_string());
        let mut map = self.key_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= 256 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&lock));
        lock
    }

    /// Validate, compile, persist atomically (when `auto_parsers_dir` is `Some`), and hot-swap a
    /// tenant-scoped pipeline override into `registry`.
    pub fn promote_pipeline(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        req: PipelinePromoteRequest,
    ) -> std::result::Result<PipelinePromoteResponse, PipelineControlError> {
        self.promote_pipeline_checked_by(registry, auto_parsers_dir, req, &check_installable)
    }

    fn promote_pipeline_checked_by(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        req: PipelinePromoteRequest,
        check: &InstallCheck,
    ) -> std::result::Result<PipelinePromoteResponse, PipelineControlError> {
        let (tenant_id, safe_tenant_dir) = validate_pipeline_tenant_id(&req.tenant_id)
            .map_err(PipelineControlError::BadRequest)?;
        let name = validate_pipeline_name(&req.name)
            .map_err(PipelineControlError::BadRequest)?;
        if req.vrl_source.trim().is_empty() {
            return Err(PipelineControlError::BadRequest(
                "vrl_source must not be empty".to_string(),
            ));
        }
        if req.vrl_source.len() > MAX_PIPELINE_VRL_BYTES {
            return Err(PipelineControlError::BadRequest(format!(
                "vrl_source exceeds maximum size of {MAX_PIPELINE_VRL_BYTES} bytes"
            )));
        }
        let match_values = normalize_match_values(&req.match_values, &name)
            .map_err(PipelineControlError::BadRequest)?;
        let ocsf_version = req
            .ocsf_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_PIPELINE_OCSF_VERSION)
            .to_string();
        let log_source_id = req
            .log_source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        // Compile BEFORE acquiring per-key lock or mutating disk/registry so invalid VRL leaves
        // existing pipelines 100% untouched.
        let vrl_sha256 = sha256_hex(req.vrl_source.as_bytes());
        let invalid =
            |err| PipelineControlError::Refused(format!("pipeline VRL compile failed: {err}"));
        // NAN-6314: a worker process compiles new text first and measures what that takes.
        let installed = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(tenant_id.clone(), name.clone()))
            .is_some_and(|active| active.vrl_sha256 == vrl_sha256);
        if !installed {
            check(&req.vrl_source).map_err(|err| match err {
                CompileError::Rejected(err) => invalid(err),
                CompileError::NotChecked(err) => {
                    PipelineControlError::Internal(format!("pipeline VRL was not checked: {err}"))
                }
            })?;
        }
        let compiled = compile_vrl_program(&req.vrl_source).map_err(invalid)?;

        let key_lock = self.lock_key(&tenant_id, &name);
        let _guard = key_lock.lock().unwrap_or_else(|e| e.into_inner());
        let key = (tenant_id.clone(), name.clone());

        let effective_revision = {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = entries.get(&key) {
                // P1-5 / P2-4: Ownership check ALWAYS enforced — even when `force: true` (revert /
                // reconciler / compensation) — so one log source can NEVER overwrite another log
                // source's live pipeline.
                if let (Some(existing_owner), Some(req_owner)) =
                    (active.log_source_id.as_deref(), log_source_id.as_deref())
                {
                    if existing_owner != req_owner {
                        return Err(PipelineControlError::Conflict(format!(
                            "pipeline ({tenant_id}, {name}) is already owned by log_source_id `{existing_owner}` (requested by `{req_owner}`)"
                        )));
                    }
                }

                // P2-1 / P2-3: Strict monotonic revision + content SHA guard + zero-write no-op
                // when an identical revision & VRL & match_values is re-pushed (e.g. reconciler tick).
                if !req.force {
                    match (active.revision, req.revision) {
                        (Some(active_rev), None) => {
                            return Err(PipelineControlError::Conflict(format!(
                                "cannot overwrite revisioned pipeline ({tenant_id}, {name}) (active revision {active_rev}) without a revision or force=true"
                            )));
                        }
                        (Some(active_rev), Some(req_rev)) if req_rev < active_rev => {
                            return Err(PipelineControlError::StaleRevision {
                                tenant_id,
                                name,
                                requested_revision: req_rev,
                                active_revision: active_rev,
                            });
                        }
                        (Some(active_rev), Some(req_rev))
                            if req_rev == active_rev && vrl_sha256 != active.vrl_sha256 =>
                        {
                            return Err(PipelineControlError::Conflict(format!(
                                "conflicting VRL content for ({tenant_id}, {name}) at revision {req_rev}: use a newer revision or force=true"
                            )));
                        }
                        (Some(active_rev), Some(req_rev))
                            if req_rev == active_rev
                                && vrl_sha256 == active.vrl_sha256
                                && match_values == active.match_values
                                && ocsf_version == active.ocsf_version
                                && log_source_id == active.log_source_id =>
                        {
                            return Ok(PipelinePromoteResponse {
                                ok: true,
                                tenant_id,
                                name,
                                generation: registry.generation(),
                                match_values,
                                revision: active.revision,
                                log_source_id,
                                vrl_sha256,
                                unchanged: true,
                            });
                        }
                        (None, None)
                            if vrl_sha256 == active.vrl_sha256
                                && match_values == active.match_values
                                && ocsf_version == active.ocsf_version
                                && log_source_id == active.log_source_id =>
                        {
                            return Ok(PipelinePromoteResponse {
                                ok: true,
                                tenant_id,
                                name,
                                generation: registry.generation(),
                                match_values,
                                revision: None,
                                log_source_id,
                                vrl_sha256,
                                unchanged: true,
                            });
                        }
                        _ => {}
                    }
                    req.revision.or(active.revision)
                } else {
                    // On force=true, preserve active.revision if req.revision is None so revision
                    // protection cannot be accidentally stripped.
                    req.revision.or(active.revision)
                }
            } else {
                req.revision
            }
        };

        let updated_at_ms = chrono::Utc::now().timestamp_millis();
        let vrl_bytes = req.vrl_source.len();

        // Snapshot prior disk bytes before persisting so if `hot_swap_pipeline_parser` fails we
        // restore disk state cleanly and disk never gets ahead of memory (P2-6).
        let mut prior_disk_bytes: Option<Vec<u8>> = None;
        let persisted_path = auto_parsers_dir
            .map(|dir| persisted_pipeline_path(dir, &safe_tenant_dir, &name));
        if let (Some(dir), Some(path)) = (auto_parsers_dir, persisted_path.as_ref()) {
            ensure_not_symlink(path).map_err(|e| {
                PipelineControlError::Internal(format!("unsafe pipeline path {}: {e}", path.display()))
            })?;
            prior_disk_bytes = fs::read(path).ok();
            let doc = PersistedPipelineFile {
                version: 1,
                tenant_id: tenant_id.clone(),
                name: name.clone(),
                match_values: match_values.clone(),
                vrl_source: req.vrl_source.clone(),
                ocsf_version: ocsf_version.clone(),
                revision: effective_revision,
                log_source_id: log_source_id.clone(),
                vrl_sha256: vrl_sha256.clone(),
                updated_at_ms,
            };
            let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| {
                PipelineControlError::Internal(format!("serialize persisted pipeline: {e}"))
            })?;
            write_pipeline_file_atomic(dir, path, &bytes).map_err(|e| {
                PipelineControlError::Internal(format!(
                    "persist pipeline `{name}` to {}: {e}",
                    path.display()
                ))
            })?;
        }

        let generation = match registry.hot_swap_pipeline_compiled_parser(
            &tenant_id,
            &name,
            compiled,
            vrl_bytes,
            Some(req.vrl_source.as_bytes()),
            &ocsf_version,
            &match_values,
        ) {
            Ok(g) => g,
            Err(err) => {
                // Restore previous disk file (or unlink new file) so disk never diverges from memory!
                if let (Some(dir), Some(path)) = (auto_parsers_dir, persisted_path.as_ref()) {
                    if let Some(prev) = prior_disk_bytes.as_deref() {
                        let _ = write_pipeline_file_atomic(dir, path, prev);
                    } else {
                        let _ = fs::remove_file(path);
                    }
                }
                return Err(PipelineControlError::BadRequest(err));
            }
        };

        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            entries.insert(
                key,
                ActivePipelineMeta {
                    tenant_id: tenant_id.clone(),
                    name: name.clone(),
                    match_values: match_values.clone(),
                    ocsf_version,
                    revision: effective_revision,
                    log_source_id: log_source_id.clone(),
                    vrl_sha256: vrl_sha256.clone(),
                    vrl_bytes,
                    updated_at_ms,
                },
            );
        }

        Ok(PipelinePromoteResponse {
            ok: true,
            tenant_id,
            name,
            generation,
            match_values,
            revision: effective_revision,
            log_source_id,
            vrl_sha256,
            unchanged: false,
        })
    }

    /// Idempotently unload a tenant-scoped pipeline override from `registry` and unlink its
    /// persisted file under `<auto_parsers_dir>/.pipelines/<safe_tenant>/<safe_name>.json`.
    pub fn delete_pipeline(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        raw_tenant_id: &str,
        raw_name: &str,
    ) -> std::result::Result<PipelineDeleteResponse, PipelineControlError> {
        self.delete_pipeline_owned(registry, auto_parsers_dir, raw_tenant_id, raw_name, None)
    }

    /// Ownership-aware delete: when `expected_log_source_id` is `Some(owner)` and the active
    /// pipeline is owned by a different `log_source_id`, returns `409 Conflict` instead of
    /// deleting another log source's live pipeline.
    pub fn delete_pipeline_owned(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        raw_tenant_id: &str,
        raw_name: &str,
        expected_log_source_id: Option<&str>,
    ) -> std::result::Result<PipelineDeleteResponse, PipelineControlError> {
        let (tenant_id, safe_tenant_dir) = validate_pipeline_tenant_id(raw_tenant_id)
            .map_err(PipelineControlError::BadRequest)?;
        let name = validate_pipeline_name(raw_name)
            .map_err(PipelineControlError::BadRequest)?;
        let expected_owner = expected_log_source_id
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let key_lock = self.lock_key(&tenant_id, &name);
        let _guard = key_lock.lock().unwrap_or_else(|e| e.into_inner());
        let key = (tenant_id.clone(), name.clone());

        if let Some(req_owner) = expected_owner {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = entries.get(&key) {
                if let Some(existing_owner) = active.log_source_id.as_deref() {
                    if existing_owner != req_owner {
                        return Err(PipelineControlError::Conflict(format!(
                            "pipeline ({tenant_id}, {name}) is owned by log_source_id `{existing_owner}`, refusing delete by `{req_owner}`"
                        )));
                    }
                }
            }
        }

        let mut file_removed = false;
        if let Some(dir) = auto_parsers_dir {
            let path = persisted_pipeline_path(dir, &safe_tenant_dir, &name);
            ensure_not_symlink(&path).map_err(|e| {
                PipelineControlError::Internal(format!("unsafe pipeline path {}: {e}", path.display()))
            })?;
            match fs::remove_file(&path) {
                Ok(()) => {
                    file_removed = true;
                    #[cfg(unix)]
                    if let Some(parent) = path.parent() {
                        if let Ok(d) = fs::File::open(parent) {
                            let _ = d.sync_all();
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(PipelineControlError::Internal(format!(
                        "unlink persisted pipeline {}: {err}",
                        path.display()
                    )));
                }
            }
        }

        let removed_gen = registry.remove_pipeline_parser(&tenant_id, &name);
        let meta_removed = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
            .is_some();

        Ok(PipelineDeleteResponse {
            ok: true,
            removed: removed_gen.is_some() || meta_removed || file_removed,
            tenant_id,
            name,
            generation: removed_gen.unwrap_or_else(|| registry.generation()),
        })
    }

    /// Snapshot active tenant-scoped pipeline overrides + `pipeline_dropped_events`.
    pub fn status(
        &self,
        registry: &ParserRegistry,
        tenant_filter: Option<&str>,
    ) -> PipelineStatusResponse {
        let filter = tenant_filter.map(str::trim).filter(|s| !s.is_empty());
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut pipelines: Vec<PipelineStatusItem> = entries
            .values()
            .filter(|m| filter.is_none_or(|f| f.eq_ignore_ascii_case(&m.tenant_id)))
            .map(|m| PipelineStatusItem {
                tenant_id: m.tenant_id.clone(),
                name: m.name.clone(),
                match_values: m.match_values.clone(),
                ocsf_version: m.ocsf_version.clone(),
                revision: m.revision,
                log_source_id: m.log_source_id.clone(),
                vrl_sha256: m.vrl_sha256.clone(),
                vrl_bytes: m.vrl_bytes,
                updated_at_ms: m.updated_at_ms,
            })
            .collect();

        // Also surface any pipeline registered directly into `ParserRegistry` (e.g. unit tests)
        // that is not tracked in `self.entries`.
        let tracked: HashSet<(String, String)> = pipelines
            .iter()
            .map(|p| (p.tenant_id.clone(), p.name.clone()))
            .collect();
        for info in registry.list_pipeline_parsers(filter) {
            let tid = info.tenant_scope.unwrap_or_default();
            let name_lc = info.name.to_ascii_lowercase();
            if !tracked.contains(&(tid.clone(), name_lc.clone())) {
                pipelines.push(PipelineStatusItem {
                    tenant_id: tid,
                    name: name_lc,
                    match_values: info.match_values,
                    ocsf_version: info.ocsf_version,
                    revision: None,
                    log_source_id: None,
                    vrl_sha256: String::new(),
                    vrl_bytes: info.vrl_bytes,
                    updated_at_ms: 0,
                });
            }
        }
        pipelines.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id).then_with(|| a.name.cmp(&b.name)));

        PipelineStatusResponse {
            ok: true,
            pipelines,
            pipeline_dropped_events: registry.stats().pipeline_dropped_events,
            warnings: Vec::new(),
        }
    }

    /// Make the pipelines of this node match a complete snapshot from PostgreSQL.
    ///
    /// NAN-6314: a program that this node refuses for good withholds its own events (see
    /// [`Self::withhold_events`]) and is not an error: retrying cannot help, and the node must not
    /// stay closed for every other source. A program that could not be checked is an error, so
    /// that the caller tries again.
    ///
    /// The API publishes nothing over the memory limit for new programs, so one that is over it
    /// was published before that limit existed, and still runs ([`check_published`]). The loop
    /// compiles one program after the other, so their memory does not add up.
    pub fn apply_snapshot(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        pipelines: Vec<PipelinePromoteRequest>,
    ) -> Result<()> {
        self.apply_snapshot_checked_by(registry, auto_parsers_dir, pipelines, &check_published)
    }

    fn apply_snapshot_checked_by(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: Option<&Path>,
        pipelines: Vec<PipelinePromoteRequest>,
        check: &InstallCheck,
    ) -> Result<()> {
        let mut desired_keys: HashSet<Key> = HashSet::new();
        let mut promote_failures: Vec<String> = Vec::new();
        for mut req in pipelines {
            req.force = true;
            let tenant_norm = req.tenant_id.trim().to_string();
            let name_norm = req.name.trim().to_ascii_lowercase();
            // Always reserve `(tenant, name)` BEFORE promoting so a transient compile/apply error
            // NEVER causes the prune loop below to strip the existing working redaction/filter
            // pipeline!
            desired_keys.insert((tenant_norm.clone(), name_norm.clone()));
            let result = self
                .promote_pipeline_checked_by(registry, auto_parsers_dir, req.clone(), check)
                .map(|resp| (resp.tenant_id, resp.name.to_ascii_lowercase()));
            let result = match result {
                Err(PipelineControlError::Refused(reason)) => {
                    self.keep_or_withhold(registry, &req, &reason)
                }
                other => other,
            };
            match result {
                Ok(key) => {
                    desired_keys.insert(key);
                }
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_norm,
                        pipeline = %name_norm,
                        error = ?err,
                        "Failed hydrating pipeline from PG control state; preserving existing pipeline"
                    );
                    promote_failures.push(format!("{tenant_norm}/{name_norm}: {err:?}"));
                }
            }
        }
        for item in self.status(registry, None).pipelines {
            // Never prune locally managed pipelines without a `log_source_id` (matching the HTTP
            // reconciler's ownership guard).
            if item.log_source_id.is_none() {
                continue;
            }
            let key = (item.tenant_id.clone(), item.name.to_ascii_lowercase());
            if !desired_keys.contains(&key) {
                let _ = self.delete_pipeline(registry, auto_parsers_dir, &item.tenant_id, &item.name);
            }
        }
        if !promote_failures.is_empty() {
            anyhow::bail!(
                "failed hydrating {} pipeline(s) from PG: {}",
                promote_failures.len(),
                promote_failures.join("; ")
            );
        }
        Ok(())
    }

    /// `req`'s program is refused for good. An earlier program of the same source stays if it
    /// takes all of the source's events; otherwise they are withheld.
    fn keep_or_withhold(
        &self,
        registry: &ParserRegistry,
        req: &PipelinePromoteRequest,
        reason: &str,
    ) -> std::result::Result<Key, PipelineControlError> {
        let (tenant_id, _) = validate_pipeline_tenant_id(&req.tenant_id)
            .map_err(PipelineControlError::BadRequest)?;
        let name = validate_pipeline_name(&req.name).map_err(PipelineControlError::BadRequest)?;
        let match_values = normalize_match_values(&req.match_values, &name)
            .map_err(PipelineControlError::BadRequest)?;
        let key = (tenant_id.clone(), name.clone());
        let key_lock = self.lock_key(&tenant_id, &name);
        let _guard = key_lock.lock().unwrap_or_else(|e| e.into_inner());
        let active = self.entries.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned();
        if let Some(active) = &active {
            if active.log_source_id.is_some()
                && req.log_source_id.is_some()
                && active.log_source_id != req.log_source_id
            {
                return Err(PipelineControlError::Conflict(format!(
                    "pipeline ({tenant_id}, {name}) is already owned by another log source"
                )));
            }
            if active.vrl_sha256 != WITHHELD_SHA256
                && match_values.iter().all(|value| active.match_values.contains(value))
            {
                tracing::error!(
                    %tenant_id, pipeline = %name, reason,
                    "This node cannot run the parser's program. The parser's previous program stays in use. Fix the parser and publish it again"
                );
                return Ok(key);
            }
        }
        self.withhold_events(
            registry,
            ActivePipelineMeta {
                tenant_id,
                name,
                match_values,
                ocsf_version: req
                    .ocsf_version
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PIPELINE_OCSF_VERSION.to_string()),
                revision: req.revision,
                log_source_id: req.log_source_id.clone(),
                vrl_sha256: String::new(),
                vrl_bytes: 0,
                updated_at_ms: chrono::Utc::now().timestamp_millis(),
            },
            reason,
        )
        .map_err(PipelineControlError::Internal)?;
        Ok(key)
    }

    /// Fail CLOSED (P2-6 & P1-1): a stub takes the events of a pipeline whose program this node
    /// refuses and stores them without their text, instead of letting them fall open to a parser
    /// that does not mask what the pipeline may have masked.
    fn withhold_events(
        &self,
        registry: &ParserRegistry,
        mut meta: ActivePipelineMeta,
        reason: &str,
    ) -> std::result::Result<(), String> {
        registry.hot_swap_failed_pipeline_stub(
            &meta.tenant_id,
            &meta.name,
            &meta.ocsf_version,
            &meta.match_values,
        )?;
        tracing::error!(
            tenant_id = %meta.tenant_id, pipeline = %meta.name, reason,
            "This node cannot run the parser's program. Its events are stored WITHOUT their text until the parser is fixed and published again"
        );
        meta.vrl_sha256 = WITHHELD_SHA256.to_string();
        meta.vrl_bytes = 0;
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((meta.tenant_id.clone(), meta.name.clone()), meta);
        Ok(())
    }

    /// Startup disk loader: scan `<auto_parsers_dir>/.pipelines/*/*.json`, reject symlinks and
    /// directory/filename mismatches, compile each persisted pipeline VRL, hot-swap it into
    /// `registry`, and hydrate in-memory revision + SHA tracking.
    ///
    /// Must run AFTER built-in parsers and forged parsers are loaded so active tenant pipelines
    /// immediately override them on restart.
    pub fn load_persisted_pipelines(
        &self,
        registry: &ParserRegistry,
        auto_parsers_dir: &Path,
    ) -> Result<PipelineLoadReport> {
        let pipelines_root = auto_parsers_dir.join(PIPELINES_SUBDIR);
        let dir_str = pipelines_root.display().to_string();
        match fs::symlink_metadata(&pipelines_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("refusing to load persisted pipelines from symlink {dir_str}");
            }
            Ok(meta) if !meta.is_dir() => {
                anyhow::bail!("persisted pipelines path {dir_str} is not a directory");
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PipelineLoadReport {
                    dir: dir_str,
                    ..Default::default()
                });
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to stat pipelines dir {dir_str}"));
            }
        }

        let mut files: Vec<(String, String, PathBuf)> = Vec::new();
        let mut failures: Vec<CompileFailure> = Vec::new();
        for tenant_entry in fs::read_dir(&pipelines_root)
            .with_context(|| format!("failed to read pipelines dir {dir_str}"))?
        {
            let tenant_entry = tenant_entry?;
            let tenant_path = tenant_entry.path();
            let dir_name = tenant_entry.file_name().to_string_lossy().into_owned();
            if dir_name.starts_with('.') {
                continue;
            }
            let Ok(t_meta) = fs::symlink_metadata(&tenant_path) else {
                continue;
            };
            if t_meta.file_type().is_symlink() {
                failures.push(CompileFailure {
                    path: tenant_path.display().to_string(),
                    name: dir_name,
                    error: "refusing to follow symlink tenant directory".to_string(),
                });
                continue;
            }
            if !t_meta.is_dir() {
                continue;
            }
            if let Ok(sub_iter) = fs::read_dir(&tenant_path) {
                for sub in sub_iter.flatten() {
                    let p = sub.path();
                    let fname = sub.file_name().to_string_lossy().into_owned();
                    if fname.starts_with('.') || !fname.ends_with(".json") {
                        continue;
                    }
                    let Ok(f_meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if f_meta.file_type().is_symlink() {
                        failures.push(CompileFailure {
                            path: p.display().to_string(),
                            name: fname,
                            error: "refusing to follow symlink pipeline file".to_string(),
                        });
                        continue;
                    }
                    if !f_meta.is_file() {
                        continue;
                    }
                    let stem = fname.trim_end_matches(".json").to_string();
                    files.push((dir_name.clone(), stem, p));
                }
            }
        }
        files.sort_by(|a, b| a.2.cmp(&b.2));

        let total_found = files.len() + failures.len();
        let mut loaded_ok = 0usize;
        let mut loaded_pipelines = Vec::new();

        for (dir_name, file_stem, path) in files {
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name: file_stem,
                        error: format!("read error: {err}"),
                    });
                    continue;
                }
            };
            let doc: PersistedPipelineFile = match serde_json::from_slice(&bytes) {
                Ok(d) => d,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name: file_stem,
                        error: format!("JSON parse error: {err}"),
                    });
                    continue;
                }
            };
            let (tenant_id, expected_dir) = match validate_pipeline_tenant_id(&doc.tenant_id) {
                Ok(v) => v,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name: doc.name,
                        error: err,
                    });
                    continue;
                }
            };
            if expected_dir != dir_name {
                failures.push(CompileFailure {
                    path: path.display().to_string(),
                    name: doc.name,
                    error: format!(
                        "persisted pipeline tenant_id `{tenant_id}` does not match directory `{dir_name}` (expected `{expected_dir}`)"
                    ),
                });
                continue;
            }
            let name = match validate_pipeline_name(&doc.name) {
                Ok(v) => v,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name: doc.name,
                        error: err,
                    });
                    continue;
                }
            };
            if name != file_stem {
                failures.push(CompileFailure {
                    path: path.display().to_string(),
                    name,
                    error: format!(
                        "persisted pipeline name does not match filename stem `{file_stem}`"
                    ),
                });
                continue;
            }
            if doc.vrl_source.trim().is_empty() || doc.vrl_source.len() > MAX_PIPELINE_VRL_BYTES {
                failures.push(CompileFailure {
                    path: path.display().to_string(),
                    name,
                    error: "persisted pipeline vrl_source is empty or exceeds 256 KiB".to_string(),
                });
                continue;
            }
            let match_values = match normalize_match_values(&doc.match_values, &name) {
                Ok(v) => v,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name,
                        error: err,
                    });
                    continue;
                }
            };
            let ocsf_version = if doc.ocsf_version.trim().is_empty() {
                DEFAULT_PIPELINE_OCSF_VERSION.to_string()
            } else {
                doc.ocsf_version.trim().to_string()
            };
            let program = match compile_vrl_program(&doc.vrl_source) {
                Ok(p) => p,
                Err(err) => {
                    failures.push(CompileFailure {
                        path: path.display().to_string(),
                        name: name.clone(),
                        error: format!("VRL compile error: {err}"),
                    });
                    let _ = self.withhold_events(
                        registry,
                        ActivePipelineMeta {
                            tenant_id,
                            name,
                            match_values,
                            ocsf_version,
                            revision: doc.revision,
                            log_source_id: doc.log_source_id,
                            vrl_sha256: String::new(),
                            vrl_bytes: 0,
                            updated_at_ms: doc.updated_at_ms,
                        },
                        &err,
                    );
                    continue;
                }
            };
            let vrl_sha256 = sha256_hex(doc.vrl_source.as_bytes());
            if let Err(err) = registry.hot_swap_pipeline_compiled_parser(
                &tenant_id,
                &name,
                program,
                doc.vrl_source.len(),
                Some(doc.vrl_source.as_bytes()),
                &ocsf_version,
                &match_values,
            ) {
                failures.push(CompileFailure {
                    path: path.display().to_string(),
                    name,
                    error: err,
                });
                continue;
            }
            {
                let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                entries.insert(
                    (tenant_id.clone(), name.clone()),
                    ActivePipelineMeta {
                        tenant_id: tenant_id.clone(),
                        name: name.clone(),
                        match_values,
                        ocsf_version,
                        revision: doc.revision,
                        log_source_id: doc.log_source_id,
                        vrl_sha256,
                        vrl_bytes: doc.vrl_source.len(),
                        updated_at_ms: doc.updated_at_ms,
                    },
                );
            }
            loaded_ok += 1;
            loaded_pipelines.push(format!("{tenant_id}/{name}"));
        }

        Ok(PipelineLoadReport {
            dir: dir_str,
            total_found,
            loaded_ok,
            loaded_pipelines,
            failures,
        })
    }
}

/// Convenience helper for startup/test code that only holds a [`ParserRegistry`] and directory.
pub fn load_persisted_pipelines_into_registry(
    registry: &ParserRegistry,
    auto_parsers_dir: &Path,
) -> Result<PipelineLoadReport> {
    PipelineControlStore::new().load_persisted_pipelines(registry, auto_parsers_dir)
}

/// Middleware enforcing fail-closed internal control-plane authentication STRICTLY BEFORE Axum
/// reads or parses JSON request bodies (P2-9).
pub(crate) async fn require_internal_auth_middleware(
    State(state): State<ServerState>,
    req: Request,
    next: Next,
) -> axum::response::Response {
    if !state.authorize_internal(req.headers()) {
        return internal_unauthorized_response().into_response();
    }
    next.run(req).await
}

/// Build the sub-router for `/internal/parsers/pipeline/*` with fail-closed auth middleware
/// running before body parsing.
pub(crate) fn pipeline_internal_router(state: ServerState) -> Router<ServerState> {
    Router::new()
        .route("/internal/parsers/pipeline/promote", post(handle_pipeline_promote))
        .route("/internal/parsers/pipeline/status", get(handle_pipeline_status))
        .route("/internal/parsers/pipeline/{name}", delete(handle_pipeline_delete))
        .route_layer(middleware::from_fn_with_state(
            state,
            require_internal_auth_middleware,
        ))
}

fn extract_tenant_from_query_or_header(
    query: &PipelineTenantQuery,
    headers: &HeaderMap,
) -> Option<String> {
    query
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("x-tenant-id")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
}

/// `POST /internal/parsers/pipeline/promote` — validate, compile, persist, and atomically hot-swap
/// a tenant-scoped Nano Pipe / Log Source VRL override.
pub(crate) async fn handle_pipeline_promote(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<PipelinePromoteRequest>,
) -> axum::response::Response {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let registry = Arc::clone(&state.registry);
    let store = Arc::clone(&state.pipeline_control);
    let auto_dir = state.auto_parsers_dir.clone();

    match ocsf_forge::vrl_sandbox::run_job(move || {
        store.promote_pipeline(&registry, auto_dir.as_deref(), req)
    })
    .await
    {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err(err)) => err.into_response(),
        Err(err) => PipelineControlError::Internal(format!("pipeline promote failed: {err}"))
            .into_response(),
    }
}

/// `DELETE /internal/parsers/pipeline/{name}` — atomically remove a tenant-scoped pipeline override
/// and unlink its persisted JSON file (idempotent; enforces optional `log_source_id` ownership).
pub(crate) async fn handle_pipeline_delete(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Query(query): Query<PipelineTenantQuery>,
) -> axum::response::Response {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let Some(tenant_id) = extract_tenant_from_query_or_header(&query, &headers) else {
        return PipelineControlError::BadRequest(
            "tenant_id query parameter or X-Tenant-Id header is required".to_string(),
        )
        .into_response();
    };
    let expected_owner = query.log_source_id.clone();
    let registry = Arc::clone(&state.registry);
    let store = Arc::clone(&state.pipeline_control);
    let auto_dir = state.auto_parsers_dir.clone();

    match tokio::task::spawn_blocking(move || {
        store.delete_pipeline_owned(
            &registry,
            auto_dir.as_deref(),
            &tenant_id,
            &name,
            expected_owner.as_deref(),
        )
    })
    .await
    {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err(err)) => err.into_response(),
        Err(err) => PipelineControlError::Internal(format!("pipeline delete worker panicked: {err}"))
            .into_response(),
    }
}

/// `GET /internal/parsers/pipeline/status` — list active tenant-scoped pipeline overrides and
/// intentional pipeline drop counters.
pub(crate) async fn handle_pipeline_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(query): Query<PipelineTenantQuery>,
) -> axum::response::Response {
    if !state.authorize_internal(&headers) {
        return internal_unauthorized_response().into_response();
    }
    let tenant_filter = extract_tenant_from_query_or_header(&query, &headers);
    let mut resp = state
        .pipeline_control
        .status(&state.registry, tenant_filter.as_deref());
    // P2-2: Surface a clear warning when non-"default" pipelines are configured on a node whose
    // static ingest keys ignore `X-Tenant-Id` (static-key traffic lands in tenant "default" and
    // will not match non-"default" pipelines unless tenant-bound ingest tokens or
    // `allow_static_key_tenant_header` are used).
    if state.static_key_ignores_tenant_header() {
        let effective_static_tenant = super::server::resolve_default_http_tenant_id();
        let mut non_default_tenants: Vec<String> = resp
            .pipelines
            .iter()
            .filter(|p| !p.tenant_id.eq_ignore_ascii_case(&effective_static_tenant))
            .map(|p| p.tenant_id.clone())
            .collect();
        if let Some(ref tf) = tenant_filter {
            if !tf.eq_ignore_ascii_case(&effective_static_tenant) {
                non_default_tenants.push(tf.clone());
            }
        }
        non_default_tenants.sort();
        non_default_tenants.dedup();
        if !non_default_tenants.is_empty() {
            resp.warnings.push(format!(
                "Static ingest keys are active with allow_static_key_tenant_header=false: static-key traffic routes to tenant '{}' and will NOT execute pipelines scoped to {:?} (use tenant-bound ingest tokens or align NANO_TENANT_ID)",
                effective_static_tenant,
                non_default_tenants
            ));
        }
    }
    (StatusCode::OK, Json(resp)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::registry::{compile_vrl, HotSwapParserMetadata};
    use crate::ingest::server::{serve_with_config, IngestServerConfig};
    use crate::ingest::syslog::syslog_line_to_ocsf_record;
    use crate::ingest::vector_v2::{
        convert_vector_event_to_ocsf, event_wrapper, proto_value, EventWrapper, Log, ProtoValue,
    };
    use crate::types::OcsfRecord;
    use serde_json::{json, Value as JsonValue};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex as StdMutex};

    const TEST_INTERNAL_TOKEN: &str = "test-pipeline-internal-secret-999";

    fn builtin_okta_vrl() -> &'static str {
        r#"
parsed = parse_json!(.message)
. = {
    "class_uid": 3002,
    "category_uid": 3,
    "activity_id": 1,
    "time": 1700000000000,
    "metadata": {
        "version": "1.10.0",
        "log_source": "okta",
        "product": { "name": "Okta Builtin" }
    },
    "user": { "name": string!(parsed.actor_name) },
    "unmapped": { "origin": "builtin", "secret": to_string(parsed.secret) ?? "" }
}
"#
    }

    fn registry_with_builtin_okta() -> Arc<ParserRegistry> {
        let reg = Arc::new(ParserRegistry::new());
        let prog = compile_vrl(builtin_okta_vrl()).expect("compile builtin okta");
        reg.try_hot_swap_compiled_parser_with_metadata(
            "okta_ocsf",
            prog,
            builtin_okta_vrl().len(),
            "1.10.0",
            &["okta".to_string(), "okta_system_log".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                is_pipeline: false,
                ..Default::default()
            },
        )
        .expect("install builtin okta");
        reg
    }

    const SNAPSHOT_TENANT: &str = "default";
    const RAW_EVENT: &str = r#"{"actor_name":"alice","secret":"MUST_NOT_LEAK"}"#;

    fn snapshot_entry(name: &str, revision: i64, vrl_source: String) -> PipelinePromoteRequest {
        PipelinePromoteRequest {
            tenant_id: SNAPSHOT_TENANT.to_string(),
            name: name.to_string(),
            match_values: vec![name.to_string()],
            vrl_source,
            ocsf_version: None,
            revision: Some(revision),
            log_source_id: Some(format!("lsrc_{name}")),
            force: false,
        }
    }

    fn working_vrl(origin: &str) -> String {
        builtin_okta_vrl().replace("\"builtin\"", &format!("\"{origin}\""))
    }

    /// Reads a file on the host, which no program may do (NAN-6314).
    fn refused_vrl() -> String {
        format!(
            ". = parse_groks!(string!(.message), patterns: [\"%{{SECRET}}\"], alias_sources: [\"/etc/hosts\"])\n{}",
            working_vrl("refused")
        )
    }

    fn event_of(registry: &ParserRegistry, name: &str) -> JsonValue {
        registry
            .try_parse_raw_for_tenant_outcome(SNAPSHOT_TENANT, Some(name), RAW_EVENT, 1_700_000_000_000, 0)
            .expect("parse")
            .expect("record")
            .payload
    }

    fn assert_withheld(registry: &ParserRegistry, name: &str) {
        let event = event_of(registry, name);
        assert_eq!(event["message"], format!("[withheld: pipeline {name} failed]"));
        assert!(!event.to_string().contains("MUST_NOT_LEAK"), "{event}");
    }

    fn assert_parsed_by(registry: &ParserRegistry, name: &str, origin: &str) {
        let event = event_of(registry, name);
        assert_eq!(event["unmapped"]["origin"], origin, "{event}");
    }

    #[test]
    fn a_refused_program_in_a_snapshot_withholds_only_its_own_events() {
        let registry = registry_with_builtin_okta();
        let store = PipelineControlStore::new();
        let dir = tempfile::tempdir().unwrap();
        let apply = |okta: Option<PipelinePromoteRequest>, check: &InstallCheck| {
            let mut pipelines = vec![snapshot_entry("first", 1, working_vrl("first"))];
            pipelines.extend(okta);
            pipelines.push(snapshot_entry("last", 1, working_vrl("last")));
            store.apply_snapshot_checked_by(&registry, Some(dir.path()), pipelines, check).unwrap();
            assert_parsed_by(&registry, "first", "first");
            assert_parsed_by(&registry, "last", "last");
        };
        let check: &InstallCheck = &|_| Ok(());

        for refused in [refused_vrl(), "if (unclosed {{{".to_string()] {
            apply(Some(snapshot_entry("okta", 1, refused)), check);
            assert_withheld(&registry, "okta");
        }
        // Publishing a repaired parser brings it back.
        apply(Some(snapshot_entry("okta", 2, working_vrl("repaired"))), check);
        assert_parsed_by(&registry, "okta", "repaired");
        // A program that works is not given up for one that does not ...
        apply(Some(snapshot_entry("okta", 3, refused_vrl())), check);
        assert_parsed_by(&registry, "okta", "repaired");
        // ... unless events would then pass by it.
        let mut wider = snapshot_entry("okta", 4, refused_vrl());
        wider.match_values.push("okta_system_log".to_string());
        apply(Some(wider), check);
        assert_withheld(&registry, "okta");
        // Removing the source removes the stub.
        apply(None, check);
        assert_parsed_by(&registry, "okta", "builtin");
    }

    #[test]
    fn an_unchecked_program_is_tried_again_and_its_events_are_not_withheld() {
        let registry = registry_with_builtin_okta();
        let store = PipelineControlStore::new();
        let snapshot = || {
            vec![
                snapshot_entry("okta", 1, working_vrl("okta")),
                snapshot_entry("last", 1, working_vrl("last")),
            ]
        };
        let busy: &InstallCheck = &|source| match source.contains("\"origin\": \"okta\"") {
            true => Err(CompileError::NotChecked("every worker is busy".to_string())),
            false => Ok(()),
        };
        // The error keeps a starting node closed, so no event arrives before the next attempt.
        let error = store.apply_snapshot_checked_by(&registry, None, snapshot(), busy).unwrap_err();
        assert!(error.to_string().contains("every worker is busy"), "{error}");
        assert_parsed_by(&registry, "last", "last");
        let names: Vec<_> =
            store.status(&registry, None).pipelines.into_iter().map(|item| item.name).collect();
        assert_eq!(names, ["last"], "no stub");
        store.apply_snapshot_checked_by(&registry, None, snapshot(), &|_| Ok(())).unwrap();
        assert_parsed_by(&registry, "okta", "okta");
    }

    #[test]
    fn a_refused_program_on_disk_withholds_only_its_own_events_until_it_is_repaired() {
        let dir = tempfile::tempdir().unwrap();
        let before = PipelineControlStore::new();
        let old_registry = registry_with_builtin_okta();
        for name in ["first", "okta", "zlast"] {
            before
                .promote_pipeline(&old_registry, Some(dir.path()), snapshot_entry(name, 1, working_vrl(name)))
                .unwrap();
        }
        // The version before the upgrade accepted this program.
        let path = persisted_pipeline_path(
            dir.path(),
            &pipeline_tenant_dir_name(SNAPSHOT_TENANT).unwrap(),
            "okta",
        );
        let mut doc: JsonValue = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        doc["vrl_source"] = json!(refused_vrl());
        fs::write(&path, doc.to_string()).unwrap();

        let registry = registry_with_builtin_okta();
        let store = PipelineControlStore::new();
        let report = store.load_persisted_pipelines(&registry, dir.path()).unwrap();
        assert_eq!((report.loaded_ok, report.failures.len()), (2, 1), "{:?}", report.failures);
        assert_withheld(&registry, "okta");
        assert_parsed_by(&registry, "first", "first");
        assert_parsed_by(&registry, "zlast", "zlast");

        store
            .promote_pipeline(&registry, Some(dir.path()), snapshot_entry("okta", 2, working_vrl("repaired")))
            .unwrap();
        assert_parsed_by(&registry, "okta", "repaired");
    }

    #[test]
    fn pipeline_filter_and_sample_drops_skip_indexing_and_quarantine() {
        let reg = ParserRegistry::new();
        // Mirrors Nano Pipe `filter` (`. = []`) and `sample` (`. = []`) compiled VRL.
        let vrl = r#"
parsed = parse_json!(.message)
. = {
    "class_uid": 3002,
    "category_uid": 3,
    "activity_id": 1,
    "time": 1700000000000,
    "metadata": { "version": "1.10.0", "log_source": "app_auth" },
    "user": { "name": string!(parsed.user) },
    "severity_id": int!(parsed.sev)
}
if (.severity_id == 1) {
  . = []
}
if is_object(.) {
  if (.user.name == "null_drop") {
    . = null
  }
}
"#;
        let store = PipelineControlStore::new();
        store
            .promote_pipeline(
                &reg,
                None,
                PipelinePromoteRequest {
                    tenant_id: "tenant-a".to_string(),
                    name: "app_auth".to_string(),
                    match_values: vec!["app_auth".to_string()],
                    vrl_source: vrl.to_string(),
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(1),
                    log_source_id: None,
                    force: false,
                },
            )
            .expect("promote filter pipeline");

        let now = 1_700_000_000_000i64;
        // 1. Filtered via `. = []` -> Ok(None)
        let dropped_arr = reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-a",
                Some("app_auth"),
                r#"{"user":"alice","sev":1}"#,
                now,
                0,
            )
            .expect("parse");
        assert!(dropped_arr.is_none(), "filter `. = []` must return Ok(None)");

        // 2. Dropped via `. = null` -> Ok(None)
        let dropped_null = reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-a",
                Some("app_auth"),
                r#"{"user":"null_drop","sev":3}"#,
                now,
                0,
            )
            .expect("parse");
        assert!(dropped_null.is_none(), "drop `. = null` must return Ok(None)");

        // 3. Retained event -> Ok(Some(rec))
        let kept = reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-a",
                Some("app_auth"),
                r#"{"user":"bob","sev":4}"#,
                now,
                0,
            )
            .expect("parse")
            .expect("retained event must produce OcsfRecord");
        assert_eq!(kept.class_uid, 3002);
        assert_eq!(kept.payload["user"]["name"], "bob");

        let stats = reg.stats();
        assert_eq!(stats.pipeline_dropped_events, 2);
        assert_eq!(stats.vrl_error_events, 0);
        assert_eq!(stats.unknown_events, 0);
        assert_eq!(stats.unknown_quarantined_events, 0);
        assert_eq!(reg.quarantine().fingerprint_count(), 0);
    }

    #[test]
    fn pipeline_mutations_redact_mask_set_rename_remove_apply_live() {
        let reg = ParserRegistry::new();
        let vrl = r#"
parsed = parse_json!(.message)
. = {
    "class_uid": 4002,
    "category_uid": 4,
    "activity_id": 1,
    "time": 1700000000000,
    "metadata": { "version": "1.10.0", "log_source": "acme_web" },
    "unmapped": {
        "api_key": string!(parsed.api_key),
        "old_name": string!(parsed.tag),
        "drop_me": "secret_temp",
        "email": string!(parsed.email)
    }
}
."unmapped"."api_key" = "[REDACTED]"
."unmapped"."new_name" = del(."unmapped"."old_name")
del(."unmapped"."drop_me")
."unmapped"."env" = "prod"
."unmapped"."email" = sha2(string!(."unmapped"."email"), variant: "SHA-256")
"#;
        let store = PipelineControlStore::new();
        store
            .promote_pipeline(
                &reg,
                None,
                PipelinePromoteRequest {
                    tenant_id: "tenant-m".to_string(),
                    name: "acme_web".to_string(),
                    match_values: vec!["acme_web".to_string()],
                    vrl_source: vrl.to_string(),
                    ocsf_version: None,
                    revision: Some(1),
                    log_source_id: None,
                    force: false,
                },
            )
            .expect("promote mutation pipeline");

        let rec = reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-m",
                Some("acme_web"),
                r#"{"api_key":"sk-live-123","tag":"v1","email":"alice@example.com"}"#,
                1_700_000_000_000,
                0,
            )
            .expect("parse")
            .expect("kept record");
        assert_eq!(rec.class_uid, 4002);
        assert_eq!(rec.payload["unmapped"]["api_key"], "[REDACTED]");
        assert_eq!(rec.payload["unmapped"]["new_name"], "v1");
        assert!(rec.payload["unmapped"].get("old_name").is_none());
        assert!(rec.payload["unmapped"].get("drop_me").is_none());
        assert_eq!(rec.payload["unmapped"]["env"], "prod");
        let hashed = rec.payload["unmapped"]["email"].as_str().expect("hashed email");
        assert_eq!(hashed.len(), 64);
        assert_ne!(hashed, "alice@example.com");
    }

    #[test]
    fn tenant_pipeline_overrides_builtin_for_that_tenant_only_and_delete_restores_builtin() {
        let reg = registry_with_builtin_okta();
        let store = PipelineControlStore::new();
        let pipeline_vrl = format!(
            "{}\n.\"unmapped\".\"secret\" = \"[REDACTED]\"\n.\"unmapped\".\"origin\" = \"tenant_a_pipeline\"",
            builtin_okta_vrl()
        );

        let promoted = store
            .promote_pipeline(
                &reg,
                None,
                PipelinePromoteRequest {
                    tenant_id: "tenant-a".to_string(),
                    name: "okta".to_string(),
                    match_values: vec!["okta".to_string(), "okta_system_log".to_string()],
                    vrl_source: pipeline_vrl,
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(1),
                    log_source_id: Some("lsrc_test1".to_string()),
                    force: false,
                },
            )
            .expect("tenant-a pipeline override over builtin okta must succeed");
        assert!(promoted.ok);

        let raw = r#"{"actor_name":"alice","secret":"top-secret-token"}"#;
        let now = 1_700_000_000_000i64;

        // Tenant A gets pipeline override (both via "okta" and "okta_system_log" and "okta_ocsf").
        for hint in ["okta", "okta_system_log", "okta_ocsf"] {
            let rec_a = reg
                .try_parse_raw_for_tenant_outcome("tenant-a", Some(hint), raw, now, 0)
                .expect("parse")
                .expect("record");
            assert_eq!(rec_a.payload["unmapped"]["origin"], "tenant_a_pipeline");
            assert_eq!(rec_a.payload["unmapped"]["secret"], "[REDACTED]");
        }

        // Tenant B STILL gets unmodified global built-in!
        let rec_b = reg
            .try_parse_raw_for_tenant_outcome("tenant-b", Some("okta"), raw, now, 0)
            .expect("parse")
            .expect("record");
        assert_eq!(rec_b.payload["unmapped"]["origin"], "builtin");
        assert_eq!(rec_b.payload["unmapped"]["secret"], "top-secret-token");

        // Deleting tenant-a's pipeline immediately restores global built-in for tenant-a!
        let del = store
            .delete_pipeline(&reg, None, "tenant-a", "okta")
            .expect("delete pipeline");
        assert!(del.ok && del.removed);

        let rec_a_after = reg
            .try_parse_raw_for_tenant_outcome("tenant-a", Some("okta"), raw, now, 0)
            .expect("parse")
            .expect("record");
        assert_eq!(rec_a_after.payload["unmapped"]["origin"], "builtin");
        assert_eq!(rec_a_after.payload["unmapped"]["secret"], "top-secret-token");

        // Idempotent second delete returns ok: true, removed: false.
        let del2 = store
            .delete_pipeline(&reg, None, "tenant-a", "okta")
            .expect("idempotent delete");
        assert!(del2.ok && !del2.removed);
    }

    #[test]
    fn direct_ocsf_fast_path_does_not_bypass_active_tenant_pipeline() {
        let reg = ParserRegistry::new();
        let store = PipelineControlStore::new();
        // Pipeline directly redacts `.user.name` and drops `.severity_id == 1` on OCSF-native events.
        let vrl = r#"
if (.severity_id == 1) {
  . = []
}
if is_object(.) {
  ."user"."name" = "[REDACTED]"
  ."unmapped"."pipelined" = true
}
"#;
        store
            .promote_pipeline(
                &reg,
                None,
                PipelinePromoteRequest {
                    tenant_id: "tenant-a".to_string(),
                    name: "my_ocsf_feed".to_string(),
                    match_values: vec!["my_ocsf_feed".to_string()],
                    vrl_source: vrl.to_string(),
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(1),
                    log_source_id: None,
                    force: false,
                },
            )
            .expect("promote ocsf pipeline");

        let now = 1_700_000_000_000i64;
        let ocsf_keep = r#"{"class_uid":3002,"category_uid":3,"activity_id":1,"severity_id":4,"time":1700000000000,"metadata":{"version":"1.10.0","log_source":"my_ocsf_feed"},"user":{"name":"alice@corp.com"}}"#;
        let ocsf_drop = r#"{"class_uid":3002,"category_uid":3,"activity_id":1,"severity_id":1,"time":1700000000000,"metadata":{"version":"1.10.0","log_source":"my_ocsf_feed"},"user":{"name":"bot@corp.com"}}"#;

        // 1. Even with `source_hint = None`, matching via `metadata.log_source` runs the pipeline!
        let rec_a = reg
            .try_parse_raw_for_tenant_outcome("tenant-a", None, ocsf_keep, now, 0)
            .expect("parse")
            .expect("kept");
        assert_eq!(rec_a.class_uid, 3002);
        assert_eq!(rec_a.payload["user"]["name"], "[REDACTED]");
        assert_eq!(rec_a.payload["unmapped"]["pipelined"], true);
        // P2-7: injected helper `timestamp` / `message` keys MUST NOT leak into direct-OCSF payloads!
        assert!(
            rec_a.payload.get("timestamp").is_none(),
            "injected helper `timestamp` must be stripped from direct-OCSF payload: {}",
            rec_a.payload
        );
        assert!(
            rec_a.payload.get("message").is_none(),
            "injected helper `message` must be stripped from direct-OCSF payload"
        );

        // 2. Direct-OCSF event dropped by tenant-a's filter returns Ok(None)!
        let dropped = reg
            .try_parse_raw_for_tenant_outcome("tenant-a", Some("my_ocsf_feed"), ocsf_drop, now, 0)
            .expect("parse");
        assert!(dropped.is_none(), "direct-OCSF event must be dropped by active tenant filter");
        assert_eq!(reg.stats().pipeline_dropped_events, 1);

        // 3. Tenant B has NO pipeline -> still takes direct-OCSF fast path unmodified!
        let rec_b = reg
            .try_parse_raw_for_tenant_outcome("tenant-b", None, ocsf_keep, now, 0)
            .expect("parse")
            .expect("kept");
        assert_eq!(rec_b.payload["user"]["name"], "alice@corp.com");
        assert_eq!(reg.stats().direct_ocsf_events, 1);
    }

    #[test]
    fn disk_persistence_round_trip_and_revision_guard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg1 = registry_with_builtin_okta();
        let store1 = PipelineControlStore::new();

        let v1_vrl = format!("{}\n.\"unmapped\".\"ver\" = \"v1\"", builtin_okta_vrl());
        let v2_vrl = format!("{}\n.\"unmapped\".\"ver\" = \"v2\"", builtin_okta_vrl());

        // Promote v2
        store1
            .promote_pipeline(
                &reg1,
                Some(dir.path()),
                PipelinePromoteRequest {
                    tenant_id: "tenant-disk".to_string(),
                    name: "okta".to_string(),
                    match_values: vec!["okta".to_string()],
                    vrl_source: v2_vrl,
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(2),
                    log_source_id: Some("lsrc_disk1".to_string()),
                    force: false,
                },
            )
            .expect("promote v2");

        // File exists under `.pipelines/<injective_tenant_dir>/okta.json` with 0600 permissions on Unix
        let expected_tenant_dir = pipeline_tenant_dir_name("tenant-disk").unwrap();
        let persisted = persisted_pipeline_path(dir.path(), &expected_tenant_dir, "okta");
        assert!(persisted.is_file(), "persisted pipeline JSON must exist");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&persisted).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persisted pipeline file must be mode 0600");
        }

        // Stale revision (1 < 2) rejected without force!
        let stale = store1.promote_pipeline(
            &reg1,
            Some(dir.path()),
            PipelinePromoteRequest {
                tenant_id: "tenant-disk".to_string(),
                name: "okta".to_string(),
                match_values: vec!["okta".to_string()],
                vrl_source: v1_vrl.clone(),
                ocsf_version: Some("1.10.0".to_string()),
                revision: Some(1),
                log_source_id: None,
                force: false,
            },
        );
        assert!(matches!(stale, Err(PipelineControlError::StaleRevision { .. })));

        // Reload into a brand-new ParserRegistry + PipelineControlStore (simulating pod restart)
        let reg2 = registry_with_builtin_okta();
        let store2 = PipelineControlStore::new();
        let load_rep = store2
            .load_persisted_pipelines(&reg2, dir.path())
            .expect("reload persisted pipelines");
        assert_eq!(load_rep.loaded_ok, 1);
        assert!(load_rep.failures.is_empty());

        let raw = r#"{"actor_name":"alice","secret":"x"}"#;
        let rec = reg2
            .try_parse_raw_for_tenant_outcome("tenant-disk", Some("okta"), raw, 1_700_000_000_000, 0)
            .expect("parse")
            .expect("record");
        assert_eq!(rec.payload["unmapped"]["ver"], "v2");

        // `force: true` allows explicit revert to v1!
        store2
            .promote_pipeline(
                &reg2,
                Some(dir.path()),
                PipelinePromoteRequest {
                    tenant_id: "tenant-disk".to_string(),
                    name: "okta".to_string(),
                    match_values: vec!["okta".to_string()],
                    vrl_source: v1_vrl,
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(1),
                    log_source_id: None,
                    force: true,
                },
            )
            .expect("force revert to v1");

        let rec_reverted = reg2
            .try_parse_raw_for_tenant_outcome("tenant-disk", Some("okta"), raw, 1_700_000_000_000, 0)
            .expect("parse")
            .expect("record");
        assert_eq!(rec_reverted.payload["unmapped"]["ver"], "v1");

        // Delete removes file from disk; fresh reload restores builtin!
        store2
            .delete_pipeline(&reg2, Some(dir.path()), "tenant-disk", "okta")
            .expect("delete");
        assert!(!persisted.exists(), "delete must unlink persisted pipeline JSON");

        let reg3 = registry_with_builtin_okta();
        let store3 = PipelineControlStore::new();
        let rep3 = store3.load_persisted_pipelines(&reg3, dir.path()).expect("reload empty");
        assert_eq!(rep3.loaded_ok, 0);
        let rec3 = reg3
            .try_parse_raw_for_tenant_outcome("tenant-disk", Some("okta"), raw, 1_700_000_000_000, 0)
            .expect("parse")
            .expect("record");
        assert_eq!(rec3.payload["unmapped"]["origin"], "builtin");
    }

    #[test]
    fn syslog_and_vector_v2_respect_intentional_pipeline_drops() {
        let reg = ParserRegistry::new();
        let store = PipelineControlStore::new();
        // Override `linux_syslog` for `tenant-sys` to drop lines containing "HEALTHCHECK".
        let vrl = r#"
if contains(string!(.message), "HEALTHCHECK") {
  . = []
} else {
  . = {
    "class_uid": 3002,
    "category_uid": 3,
    "activity_id": 1,
    "time": 1700000000000,
    "metadata": { "version": "1.10.0", "log_source": "linux_syslog" },
    "message": string!(.message)
  }
}
"#;
        store
            .promote_pipeline(
                &reg,
                None,
                PipelinePromoteRequest {
                    tenant_id: "tenant-sys".to_string(),
                    name: "linux_syslog".to_string(),
                    match_values: vec!["linux_syslog".to_string(), "syslog".to_string()],
                    vrl_source: vrl.to_string(),
                    ocsf_version: Some("1.10.0".to_string()),
                    revision: Some(1),
                    log_source_id: None,
                    force: false,
                },
            )
            .expect("promote syslog pipeline");

        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5514);
        let dropped_syslog = syslog_line_to_ocsf_record(
            &reg,
            "tenant-sys",
            "<38>Dec  2 10:00:00 web01 sshd[1234]: HEALTHCHECK ping",
            "udp",
            peer,
            1_700_000_000_000,
            0,
        );
        assert!(
            dropped_syslog.is_none(),
            "syslog path must return None on intentional pipeline drop (not fallback record!)"
        );

        let kept_syslog = syslog_line_to_ocsf_record(
            &reg,
            "tenant-sys",
            "<38>Dec  2 10:00:00 web01 sshd[1234]: Accepted publickey for alice from 10.0.0.1",
            "udp",
            peer,
            1_700_000_000_000,
            0,
        );
        assert!(kept_syslog.is_some());

        // Vector Native v2 trusted source_type drop check:
        let wrapper = EventWrapper {
            event: Some(event_wrapper::Event::Log(Log {
                fields: HashMap::from([
                    (
                        "message".to_string(),
                        ProtoValue {
                            kind: Some(proto_value::Kind::RawBytes(
                                b"HEALTHCHECK vector ping".to_vec(),
                            )),
                        },
                    ),
                    (
                        "source_type".to_string(),
                        ProtoValue {
                            kind: Some(proto_value::Kind::RawBytes(b"linux_syslog".to_vec())),
                        },
                    ),
                ]),
                value: None,
                metadata: None,
                metadata_full: None,
            })),
        };
        let vec_res = convert_vector_event_to_ocsf(
            &reg,
            "tenant-sys",
            &wrapper,
            true,
            1_700_000_000_000,
            0,
        )
        .expect("vector convert");
        assert!(
            vec_res.is_none(),
            "vector_v2 path must return Ok(None) on intentional pipeline drop"
        );
        assert_eq!(reg.stats().pipeline_dropped_events, 2);
    }

    #[tokio::test]
    async fn http_internal_pipeline_control_auth_validation_and_live_ingest_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = registry_with_builtin_okta();
        let captured: Arc<StdMutex<Vec<OcsfRecord>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink_cap = Arc::clone(&captured);
        let sink: crate::ingest::server::IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_cap.lock().unwrap().extend(batch);
        });

        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(dir.path().to_path_buf()),
            internal_control_token: Some(TEST_INTERNAL_TOKEN.to_string()),
            allow_unauthenticated_internal: false,
            allow_unauthenticated_ingest: true,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            cfg,
        )
        .await
        .expect("bind ingest test server");
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. Unauthenticated requests MUST fail closed with 401!
        let resp = client
            .get(format!("{base}/internal/parsers/pipeline/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        let resp = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .json(&json!({"tenant_id":"t1","name":"okta","vrl_source":"."}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        let resp = client
            .delete(format!("{base}/internal/parsers/pipeline/okta?tenant_id=t1"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Path traversal in tenant_id and name MUST return 400!
        for (tenant, name) in [
            ("../evil", "okta"),
            ("tenant-a", "../etc"),
            ("", "okta"),
            ("tenant-a", ".hidden"),
        ] {
            let resp = client
                .post(format!("{base}/internal/parsers/pipeline/promote"))
                .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
                .json(&json!({
                    "tenant_id": tenant,
                    "name": name,
                    "vrl_source": "."
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "must reject tenant={tenant:?} name={name:?}"
            );
        }

        // 3. Invalid VRL MUST return 400 and leave registry untouched!
        let resp = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "vrl_source": "if (unclosed {{{"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // 4. Promote valid filter + redact pipeline for tenant "default"
        let pipe_vrl = format!(
            "{}\nif (.user.name == \"drop_bot\") {{\n  . = []\n}}\nif is_object(.) {{\n  .\"unmapped\".\"secret\" = \"[MASKED]\"\n}}",
            builtin_okta_vrl()
        );
        let resp = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": pipe_vrl,
                "revision": 3,
                "log_source_id": "lsrc_http1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // 5. Ingest 2 NDJSON events via HTTP `/ingest`: 1 dropped, 1 retained & redacted!
        let ndjson = "{\"actor_name\":\"drop_bot\",\"secret\":\"s1\"}\n{\"actor_name\":\"alice\",\"secret\":\"s2\"}\n";
        let ingest_resp = client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body(ndjson)
            .send()
            .await
            .unwrap();
        assert_eq!(ingest_resp.status(), reqwest::StatusCode::OK);
        let ingest_json: JsonValue = ingest_resp.json().await.unwrap();
        assert_eq!(ingest_json["accepted"], 1);
        assert_eq!(ingest_json["pipeline_dropped_events"], 1);
        assert_eq!(ingest_json["unknown_quarantined"], 0);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 1, "dropped event must NOT be indexed");
            assert_eq!(recs[0].payload["user"]["name"], "alice");
            assert_eq!(recs[0].payload["unmapped"]["secret"], "[MASKED]");
        }

        // 6. GET /internal/parsers/pipeline/status reports active pipeline + drop counter!
        let status_resp = client
            .get(format!("{base}/internal/parsers/pipeline/status"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(status_resp.status(), reqwest::StatusCode::OK);
        let status_json: JsonValue = status_resp.json().await.unwrap();
        assert_eq!(status_json["ok"], true);
        assert_eq!(status_json["pipeline_dropped_events"], 1);
        assert_eq!(status_json["pipelines"].as_array().unwrap().len(), 1);
        assert_eq!(status_json["pipelines"][0]["name"], "okta");
        assert_eq!(status_json["pipelines"][0]["revision"], 3);

        // 7. DELETE /internal/parsers/pipeline/okta?tenant_id=default unloads pipeline cleanly!
        let del_resp = client
            .delete(format!("{base}/internal/parsers/pipeline/okta?tenant_id=default"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::OK);
        let del_json: JsonValue = del_resp.json().await.unwrap();
        assert_eq!(del_json["ok"], true);
        assert_eq!(del_json["removed"], true);
    }

    #[test]
    fn non_pipeline_parser_returning_null_or_empty_array_quarantines_never_drops() {
        let reg = ParserRegistry::new();
        // Register a NON-pipeline (built-in / forged) parser that returns `null` or `[]` on bugs.
        let buggy_vrl = r#"
parsed = parse_json!(.message)
if (parsed.mode == "null") {
  . = null
} else {
  . = []
}
"#;
        let prog = compile_vrl(buggy_vrl).expect("compile buggy parser");
        reg.try_hot_swap_compiled_parser_with_metadata(
            "buggy_builtin",
            prog,
            buggy_vrl.len(),
            "1.10.0",
            &["buggy_builtin".to_string()],
            None,
            HotSwapParserMetadata {
                tenant_scope: None,
                auto_forged: false,
                is_pipeline: false,
                ..Default::default()
            },
        )
        .expect("register non-pipeline parser");

        let now = 1_700_000_000_000i64;
        for raw in [r#"{"mode":"null"}"#, r#"{"mode":"empty_arr"}"#] {
            let out = reg
                .try_parse_raw_for_tenant_outcome("tenant-a", Some("buggy_builtin"), raw, now, 0)
                .expect("parse");
            let rec = out.expect("non-pipeline parser returning null/[] MUST NOT silently drop!");
            assert_eq!(rec.class_uid, 0, "must be quarantined as unknown class_uid=0");
        }
        let stats = reg.stats();
        assert_eq!(stats.pipeline_dropped_events, 0, "must NOT count as intentional pipeline drop");
        assert_eq!(stats.vrl_error_events, 2, "must count as VRL error");
        assert_eq!(stats.unknown_events, 2, "must quarantine both events");
    }

    #[tokio::test]
    async fn hec_otlp_and_all_dropped_batches_return_200_and_fail_closed_on_otlp_vrl_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = registry_with_builtin_okta();
        let captured: Arc<StdMutex<Vec<OcsfRecord>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink_cap = Arc::clone(&captured);
        let sink: crate::ingest::server::IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_cap.lock().unwrap().extend(batch);
        });

        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(dir.path().to_path_buf()),
            internal_control_token: Some(TEST_INTERNAL_TOKEN.to_string()),
            allow_unauthenticated_internal: false,
            allow_unauthenticated_ingest: true,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            cfg,
        )
        .await
        .expect("bind ingest server");
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // Promote Okta pipeline that drops actor_name == "drop_all"
        let okta_pipe = format!(
            "{}\nif (.user.name == \"drop_all\") {{\n  . = []\n}}",
            builtin_okta_vrl()
        );
        let resp = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": okta_pipe,
                "revision": 1,
                "log_source_id": "lsrc_hec1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // 1. All-dropped batch on `/ingest` MUST return HTTP 200 with accepted=0, pipeline_dropped_events=2!
        let all_drop_ndjson = "{\"actor_name\":\"drop_all\",\"secret\":\"a\"}\n{\"actor_name\":\"drop_all\",\"secret\":\"b\"}\n";
        let resp = client
            .post(format!("{base}/ingest"))
            .header("x-source-type", "okta")
            .body(all_drop_ndjson)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "all-dropped /ingest batch must return 200");
        let body: JsonValue = resp.json().await.unwrap();
        assert_eq!(body["accepted"], 0);
        assert_eq!(body["pipeline_dropped_events"], 2);
        assert_eq!(body["unknown_quarantined"], 0);
        assert!(captured.lock().unwrap().is_empty());

        // 2. HEC `/services/collector/event` all-dropped batch MUST return HTTP 200 with accepted=0, pipeline_dropped_events=2!
        let hec_all_drop = concat!(
            r#"{"time":1700000000,"sourcetype":"okta","event":{"actor_name":"drop_all","secret":"s1"}}"#,
            "\n",
            r#"{"time":1700000001,"sourcetype":"okta","event":{"actor_name":"drop_all","secret":"s2"}}"#,
            "\n"
        );
        let hec_resp = client
            .post(format!("{base}/services/collector/event"))
            .body(hec_all_drop)
            .send()
            .await
            .unwrap();
        assert_eq!(hec_resp.status(), reqwest::StatusCode::OK, "all-dropped HEC batch must return 200");
        let hec_body: JsonValue = hec_resp.json().await.unwrap();
        assert_eq!(hec_body["accepted"], 0);
        assert_eq!(hec_body["pipeline_dropped_events"], 2);
        assert!(captured.lock().unwrap().is_empty());

        // 3. OTLP `/v1/logs`: pipeline drops "drop_otlp", redacts "keep_otlp", and FAILS CLOSED
        //    (quarantines with class_uid=0, NEVER indexes unredacted event!) when VRL errors!
        let otlp_vrl = r#"
msg = to_string(.message) ?? ""
if (contains(msg, "drop_otlp")) {
  . = []
} else if (contains(msg, "boom_secret")) {
  parsed = parse_json!(msg)
  .unmapped.parsed = parsed
} else {
  .message = "[OTLP_REDACTED]"
}
"#;
        let otlp_prom = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "otlp_logs",
                "match_values": ["otlp_logs", "otlp"],
                "vrl_source": otlp_vrl,
                "revision": 1,
                "log_source_id": "lsrc_otlp1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(otlp_prom.status(), reqwest::StatusCode::OK);

        let otlp_payload = json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "checkout" } }] },
                "scopeLogs": [{
                    "logRecords": [
                        { "timeUnixNano": "1700000000000000000", "body": { "stringValue": "drop_otlp healthcheck" } },
                        { "timeUnixNano": "1700000001000000000", "body": { "stringValue": "keep_otlp token=secret123" } },
                        { "timeUnixNano": "1700000002000000000", "body": { "stringValue": "boom_secret api_key=SUPERSECRET" } }
                    ]
                }]
            }]
        });
        let otlp_resp = client
            .post(format!("{base}/v1/logs"))
            .header("content-type", "application/json")
            .json(&otlp_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(otlp_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            otlp_resp
                .headers()
                .get("x-nano-pipeline-dropped")
                .and_then(|v| v.to_str().ok()),
            Some("1"),
            "OTLP response must report dropped count via X-Nano-Pipeline-Dropped"
        );

        let recs = captured.lock().unwrap();
        assert_eq!(recs.len(), 2, "1 dropped, 1 kept+redacted, 1 fail-closed quarantined");
        let kept = recs.iter().find(|r| r.class_uid != 0).expect("kept redacted OTLP record");
        assert_eq!(kept.payload["message"], "[OTLP_REDACTED]");
        let quarantined = recs
            .iter()
            .find(|r| r.class_uid == 0)
            .expect("VRL error must quarantine, NOT pass through!");
        let q_json = serde_json::to_string(&quarantined.payload).unwrap();
        assert!(
            !q_json.contains("SUPERSECRET"),
            "P1-1: unredacted OTLP secret must NEVER appear anywhere in failed-pipeline quarantine record: {q_json}"
        );
        assert_eq!(
            quarantined.payload["message"],
            "[withheld: pipeline otlp_logs failed]"
        );
        assert_eq!(
            quarantined.payload["raw_data"],
            "[withheld: pipeline otlp_logs failed]"
        );
        assert_eq!(
            quarantined.payload["unmapped"]["_vrl_error"],
            "vrl_runtime_error"
        );
        assert_eq!(quarantined.payload["unmapped"]["_pipeline"], "otlp_logs");
        assert_eq!(
            quarantined.payload["unmapped"]["_raw_hmac"]
                .as_str()
                .map(str::len),
            Some(64)
        );
        assert!(
            quarantined.payload["unmapped"].get("_raw_sha256").is_none(),
            "unsalted _raw_sha256 must not be emitted; use keyed _raw_hmac"
        );
        assert!(
            quarantined.payload["unmapped"]["_raw_bytes"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        // Verify ZERO unredacted OTLP secrets leaked into quarantine or drift sample buffers!
        let q_entries = serde_json::to_string(&reg.quarantine().list()).unwrap();
        assert!(
            !q_entries.contains("SUPERSECRET"),
            "P1-1: quarantine sample store must NEVER retain failed-pipeline raw secret"
        );
        let d_entries = serde_json::to_string(&reg.all_drift_snapshots()).unwrap();
        assert!(
            !d_entries.contains("SUPERSECRET"),
            "P1-1: drift sample store must NEVER retain failed-pipeline raw secret"
        );
    }

    #[tokio::test]
    async fn auth_middleware_before_json_privileged_names_ownership_revision_and_symlink_guards() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = registry_with_builtin_okta();
        let cfg = IngestServerConfig {
            auto_parsers_dir: Some(dir.path().to_path_buf()),
            internal_control_token: Some(TEST_INTERNAL_TOKEN.to_string()),
            allow_unauthenticated_internal: false,
            allow_unauthenticated_ingest: true,
            ..IngestServerConfig::for_unauthenticated_tests()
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

        // 1. P2-9: Unauthenticated request with MALFORMED JSON & wrong Content-Type MUST return
        //    401 Unauthorized (NOT 400/415/422!), proving auth runs BEFORE JSON extraction.
        let bad_unauth = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("content-type", "text/plain")
            .body("<<<not-json-at-all>>>")
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_unauth.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "auth middleware must reject with 401 before JSON/content-type extraction"
        );

        // 2. P1-13 & P2-1: Privileged internal source types and reserved route names rejected!
        for (name, mvs) in [
            ("signals", vec!["signals"]),
            ("audit", vec!["audit"]),
            ("detection_finding", vec!["detection_finding"]),
            ("findings", vec!["findings"]),
            ("synthetics", vec!["synthetics"]),
            ("safe_name", vec!["safe_name", "signals"]),
            ("audit_ocsf", vec!["audit_ocsf"]),
            ("status", vec!["status"]),
            ("promote", vec!["promote"]),
        ] {
            let r = client
                .post(format!("{base}/internal/parsers/pipeline/promote"))
                .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
                .json(&json!({
                    "tenant_id": "default",
                    "name": name,
                    "match_values": mvs,
                    "vrl_source": ".",
                    "revision": 1
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "must reject privileged source type name={name} mvs={mvs:?}"
            );
        }

        // 3. P1-5 & P2-1 & P2-3: Ownership guard (409), strict revision guard (409 on None or
        //    same-rev different VRL), and zero-generation-bump no-op on identical promote!
        let r1: JsonValue = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": builtin_okta_vrl(),
                "revision": 2,
                "log_source_id": "lsrc_owner_a"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let gen1 = r1["generation"].as_u64().unwrap();
        assert_eq!(r1["unchanged"], false);

        // Identical re-promote (reconciler tick) -> 200 OK with unchanged=true and SAME generation!
        let r_noop: JsonValue = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": builtin_okta_vrl(),
                "revision": 2,
                "log_source_id": "lsrc_owner_a"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_noop["unchanged"], true);
        assert_eq!(r_noop["generation"].as_u64().unwrap(), gen1, "identical promote must not bump generation");

        // Same revision (2) with DIFFERENT VRL -> 409 Conflict!
        let r_diff = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": format!("{}\n.unmapped.extra = 1", builtin_okta_vrl()),
                "revision": 2,
                "log_source_id": "lsrc_owner_a"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_diff.status(), reqwest::StatusCode::CONFLICT);

        // revision: None against revisioned pipeline without force -> 409 Conflict!
        let r_none = client
            .post(format!("{base}/internal/parsers/pipeline/promote"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .json(&json!({
                "tenant_id": "default",
                "name": "okta",
                "match_values": ["okta"],
                "vrl_source": builtin_okta_vrl(),
                "log_source_id": "lsrc_owner_a"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_none.status(), reqwest::StatusCode::CONFLICT);

        // Different log_source_id trying to overwrite (even with force=true! P2-4) -> 409 Conflict!
        for force in [false, true] {
            let r_steal = client
                .post(format!("{base}/internal/parsers/pipeline/promote"))
                .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
                .json(&json!({
                    "tenant_id": "default",
                    "name": "okta",
                    "match_values": ["okta"],
                    "vrl_source": builtin_okta_vrl(),
                    "revision": 3,
                    "log_source_id": "lsrc_owner_b",
                    "force": force
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_steal.status(),
                reqwest::StatusCode::CONFLICT,
                "cross-owner overwrite must return 409 even when force={force}"
            );
        }

        // Different log_source_id trying to DELETE -> 409 Conflict!
        let r_del_steal = client
            .delete(format!("{base}/internal/parsers/pipeline/okta?tenant_id=default&log_source_id=lsrc_owner_b"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r_del_steal.status(), reqwest::StatusCode::CONFLICT);

        // 4. P2-5: Symlink inside `.pipelines` is rejected on startup load!
        #[cfg(unix)]
        {
            let target_file = dir.path().join("outside.json");
            fs::write(&target_file, "{}").unwrap();
            let tenant_dir = dir
                .path()
                .join(PIPELINES_SUBDIR)
                .join(pipeline_tenant_dir_name("default").unwrap());
            let link_path = tenant_dir.join("evil.json");
            std::os::unix::fs::symlink(&target_file, &link_path).unwrap();
            let reload_reg = registry_with_builtin_okta();
            let reload_store = PipelineControlStore::new();
            let rep = reload_store
                .load_persisted_pipelines(&reload_reg, dir.path())
                .expect("load skips symlink with failure entry");
            assert_eq!(rep.loaded_ok, 1, "legitimate okta pipeline still loads");
            assert!(
                rep.failures.iter().any(|f| f.error.contains("symlink")),
                "symlink file must be rejected: {:?}",
                rep.failures
            );
        }

        // 5. P2-6: Persisted pipeline that fails to compile on startup installs a fail-closed
        //    quarantine stub instead of falling open to unredacted Okta Builtin!
        let bad_dir = tempfile::tempdir().expect("tempdir");
        let tenant_sub = bad_dir
            .path()
            .join(PIPELINES_SUBDIR)
            .join(pipeline_tenant_dir_name("tenant-failclosed").unwrap());
        fs::create_dir_all(&tenant_sub).unwrap();
        let corrupt_doc = json!({
            "version": 1,
            "tenant_id": "tenant-failclosed",
            "name": "okta",
            "match_values": ["okta"],
            "vrl_source": "if (unclosed {{{",
            "ocsf_version": "1.10.0",
            "revision": 4,
            "log_source_id": "lsrc_corrupt",
            "updated_at_ms": 1700000000000i64
        });
        fs::write(
            tenant_sub.join("okta.json"),
            serde_json::to_vec_pretty(&corrupt_doc).unwrap(),
        )
        .unwrap();
        let boot_reg = registry_with_builtin_okta();
        let boot_store = PipelineControlStore::new();
        let boot_rep = boot_store
            .load_persisted_pipelines(&boot_reg, bad_dir.path())
            .expect("load persisted");
        assert_eq!(boot_rep.loaded_ok, 0);
        assert_eq!(boot_rep.failures.len(), 1);
        let rec = boot_reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-failclosed",
                Some("okta"),
                r#"{"actor_name":"alice","secret":"MUST_NOT_LEAK_UNREDACTED"}"#,
                1_700_000_000_000,
                0,
            )
            .expect("parse")
            .expect("quarantine record");
        assert_eq!(
            rec.class_uid, 0,
            "corrupt persisted pipeline must fail closed into redacted quarantine (class_uid=0), NOT Okta Builtin (3002)"
        );
        let rec_json = serde_json::to_string(&rec.payload).unwrap();
        assert!(
            !rec_json.contains("MUST_NOT_LEAK_UNREDACTED"),
            "P1-1: startup quarantine stub must NEVER store unredacted secret in message/raw_data/unmapped: {rec_json}"
        );
        assert_eq!(rec.payload["message"], "[withheld: pipeline okta failed]");
        assert_eq!(rec.payload["raw_data"], "[withheld: pipeline okta failed]");
        assert_eq!(rec.payload["unmapped"]["_vrl_error"], "pipeline_load_failed");
        assert_eq!(rec.payload["unmapped"]["_pipeline"], "okta");
        assert!(
            !serde_json::to_string(&boot_reg.quarantine().list())
                .unwrap()
                .contains("MUST_NOT_LEAK_UNREDACTED"),
            "P1-1: quarantine sample store must NEVER retain raw secret from failed load stub"
        );
        assert!(
            !serde_json::to_string(&boot_reg.all_drift_snapshots())
                .unwrap()
                .contains("MUST_NOT_LEAK_UNREDACTED"),
            "P1-1: drift sample store must NEVER retain raw secret from failed load stub"
        );
        // Other tenants remain completely unaffected (still get Okta Builtin class_uid=3002)!
        let other = boot_reg
            .try_parse_raw_for_tenant_outcome(
                "tenant-other",
                Some("okta"),
                r#"{"actor_name":"bob","secret":"ok"}"#,
                1_700_000_000_000,
                0,
            )
            .expect("parse")
            .expect("record");
        assert_eq!(other.class_uid, 3002);

        // 6. P1-1: Regular pipeline VRL runtime error AND non-object output ALSO withhold raw
        //    secrets across the entire serialized record, quarantine store, and drift store!
        let err_reg = registry_with_builtin_okta();
        let err_pipe = compile_vrl(
            r#"
parsed = parse_json!(.message)
if (string!(parsed.mode) == "non_obj") {
  . = 42
} else {
  _boom = parse_int!(string!(parsed.secret))
  . = { "class_uid": 3002 }
}
"#,
        )
        .expect("compile failing pipeline");
        err_reg
            .hot_swap_pipeline_parser(
                "tenant-sec",
                "okta",
                err_pipe,
                128,
                None,
                "1.10.0",
                &["okta".to_string()],
            )
            .expect("install failing pipeline");
        for (mode, secret, expected_class) in [
            ("boom", "TOP_SECRET_RUNTIME_999", "vrl_runtime_error"),
            ("non_obj", "TOP_SECRET_NONOBJ_888", "vrl_non_object_output"),
        ] {
            let raw = format!(r#"{{"mode":"{mode}","secret":"{secret}"}}"#);
            let out = err_reg
                .try_parse_raw_for_tenant_outcome("tenant-sec", Some("okta"), &raw, 1_700_000_000_000, 0)
                .expect("parse")
                .expect("quarantine record");
            assert_eq!(out.class_uid, 0);
            assert_ne!(out.source_type_id, 0, "RBAC source_type_id must be preserved");
            let full = serde_json::to_string(&out.payload).unwrap();
            assert!(
                !full.contains(secret),
                "P1-1: failed pipeline ({expected_class}) must NEVER leak raw secret: {full}"
            );
            assert_eq!(out.payload["unmapped"]["_vrl_error"], expected_class);
            assert_eq!(out.payload["message"], "[withheld: pipeline okta failed]");
            assert_eq!(out.payload["raw_data"], "[withheld: pipeline okta failed]");
            assert!(
                !serde_json::to_string(&err_reg.quarantine().list())
                    .unwrap()
                    .contains(secret)
            );
            assert!(
                !serde_json::to_string(&err_reg.all_drift_snapshots())
                    .unwrap()
                    .contains(secret)
            );
        }

        // 7. P2-2: `/internal/parsers/pipeline/status` warns when static ingest keys ignore
        //    `X-Tenant-Id` and a non-"default" pipeline tenant is configured!
        let warn_dir = tempfile::tempdir().expect("tempdir");
        let warn_reg = registry_with_builtin_okta();
        let warn_cfg = IngestServerConfig {
            auto_parsers_dir: Some(warn_dir.path().to_path_buf()),
            internal_control_token: Some(TEST_INTERNAL_TOKEN.to_string()),
            allow_unauthenticated_internal: false,
            ingest_tokens: vec!["static-ingest-key-abc".to_string()],
            allow_static_key_tenant_header: false,
            allow_unauthenticated_ingest: false,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let warn_srv = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&warn_reg),
            None,
            warn_cfg,
        )
        .await
        .expect("bind warn server");
        let wbase = warn_srv.base_url();
        let wclient = reqwest::Client::new();
        let status_acme: PipelineStatusResponse = wclient
            .get(format!("{wbase}/internal/parsers/pipeline/status?tenant_id=acme"))
            .header("x-nano-internal-token", TEST_INTERNAL_TOKEN)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            status_acme
                .warnings
                .iter()
                .any(|w| w.contains("acme") && w.contains("allow_static_key_tenant_header")),
            "P2-2: status must warn when static keys ignore tenant header for non-default tenant: {:?}",
            status_acme.warnings
        );
    }

    /// f149: native syslog kept the raw line when a masking pipeline failed or produced a Base Event.
    #[test]
    fn f149_syslog_keeps_a_pipelines_withheld_or_masked_result() {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5514);
        let line = "<38>Dec  2 10:00:00 web01 sshd[1234]: Accepted password for alice from 10.0.0.1 token=hunter2";
        let sd_line = "<38>1 2026-12-02T10:00:00Z web01 sshd 1234 - [x@1 token=\"hunter2\"] Accepted password for alice from 10.0.0.1";
        let failing = r#". = parse_json!(string!(.message))"#;
        let masked_base = r#". = {"class_uid": 0, "time": 1700000000000, "metadata": {"version": "1.10.0"}, "message": "[masked]"}"#;
        let masked_auth = r#". = {"class_uid": 3002, "category_uid": 3, "activity_id": 1, "time": 1700000000000, "metadata": {"version": "1.10.0"}, "message": "[masked]"}"#;
        // A pipeline may also give the event another source name.
        let renamed_base = masked_base.replace(r#""version""#, r#""log_source": "masked_auth", "version""#);
        let renamed_auth = masked_auth.replace(r#""version""#, r#""log_source": "masked_auth", "version""#);
        for (vrl, withheld) in [
            (failing, true),
            (masked_base, false),
            (masked_auth, false),
            (&renamed_base, false),
            (&renamed_auth, false),
        ] {
            let reg = ParserRegistry::new();
            PipelineControlStore::new()
                .promote_pipeline(
                    &reg,
                    None,
                    PipelinePromoteRequest {
                        tenant_id: "tenant-sys".to_string(),
                        name: "linux_syslog".to_string(),
                        match_values: vec!["linux_syslog".to_string(), "syslog".to_string()],
                        vrl_source: vrl.to_string(),
                        ocsf_version: Some("1.10.0".to_string()),
                        revision: Some(1),
                        log_source_id: None,
                        force: false,
                    },
                )
                .expect("promote pipeline");
            for raw in [line, sd_line] {
                let rec = syslog_line_to_ocsf_record(&reg, "tenant-sys", raw, "tcp", peer, 1_700_000_000_000, 0)
                    .expect("the event is kept, never dropped");
                // The whole stored record, not only its payload.
                let text = format!("{rec:?} {}", rec.payload);
                assert!(!text.contains("hunter2"), "{vrl}: {text}");
                assert_eq!(rec.source_type, "syslog");
                assert_eq!(rec.payload["unmapped"]["syslog_transport"], "tcp");
                assert_eq!(rec.payload["src_endpoint"]["ip"], "127.0.0.1");
                assert_eq!(crate::ingest::registry::is_pipeline_failure_record(&rec), withheld, "{text}");
                // Another tenant without the pipeline still gets the full event.
                let other = syslog_line_to_ocsf_record(&reg, "other", raw, "tcp", peer, 1_700_000_000_000, 0).unwrap();
                assert!(other.payload.to_string().contains("hunter2"));
            }
        }
    }
}
