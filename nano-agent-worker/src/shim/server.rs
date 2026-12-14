// SPDX-License-Identifier: AGPL-3.0-or-later

//! Supervisor-owned per-sweep Unix domain socket proxy (`shim.sock`, mode `0600`).
//!
//! Mediates every query and hunt capture write for a child CLI process so the
//! child holds ZERO API tokens, ZERO network sockets to the SIEM, and cannot
//! tamper with the supervisor-owned capture JSONL file outside its workbench.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

use crate::adapters::meter::BudgetLimits;
use crate::adapters::stream::{next_bounded_line, BoundedLine};
use crate::shim::{
    build_safe_artifact_filename, normalize_sha256_hex, validate_action_propose,
    validate_action_run, validate_artifact_id, validate_note_trail, validate_propose_detection,
    validate_record_knowledge, validate_record_lead, validate_record_suppression,
    DownloadedArtifactBytes, RemoteActionRunResponse, ShimActionArtifactLocal, ShimActionBudget,
    ShimActionListResponse, ShimActionProposeParams, ShimActionProposeResponse,
    ShimActionRunParams, ShimActionRunResponse, ShimQueryParams, ShimQueryResult, ShimRequest,
    ShimResponse, DEFAULT_MAX_SINGLE_SOAR_ARTIFACT_BYTES, DEFAULT_MAX_SOAR_ACTIONS,
    DEFAULT_MAX_SOAR_ARTIFACTS, DEFAULT_MAX_SOAR_ARTIFACT_BYTES, MAX_SHIM_FRAME_BYTES,
};

/// Structured error code returned when a sweep exceeds its server-side query/row/wall/action/artifact budget.
pub const BUDGET_EXCEEDED_CODE: &str = "BudgetExceeded";

fn default_max_soar_actions() -> u32 {
    DEFAULT_MAX_SOAR_ACTIONS
}

fn default_max_soar_artifacts() -> u32 {
    DEFAULT_MAX_SOAR_ARTIFACTS
}

fn default_max_soar_artifact_bytes() -> u64 {
    DEFAULT_MAX_SOAR_ARTIFACT_BYTES
}

fn default_max_single_soar_artifact_bytes() -> u64 {
    DEFAULT_MAX_SINGLE_SOAR_ARTIFACT_BYTES
}

fn min_nonzero_u32(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn min_nonzero_u64(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

/// Server-side per-sweep query and SOAR action/artifact budgets enforced inside
/// `shim/server.rs` BEFORE forwarding requests to `nano-api`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimBudgetLimits {
    /// Maximum queries executed in this sweep (`0` = unlimited).
    #[serde(default)]
    pub max_queries: u32,
    /// Maximum cumulative rows read in this sweep (`0` = unlimited).
    #[serde(default)]
    pub max_rows_read: u64,
    /// Maximum sweep wall-clock time in milliseconds (`0` = unlimited).
    #[serde(default)]
    pub max_wall_time_ms: u64,
    /// Maximum SOAR actions (runs + proposals) in this sweep (`0` = unlimited; default 20).
    #[serde(default = "default_max_soar_actions")]
    pub max_actions: u32,
    /// Maximum downloaded SOAR artifacts in this sweep (`0` = unlimited; default 5).
    #[serde(default = "default_max_soar_artifacts")]
    pub max_artifacts: u32,
    /// Maximum cumulative downloaded SOAR artifact bytes in this sweep (`0` = unlimited; default 50 MiB).
    #[serde(default = "default_max_soar_artifact_bytes")]
    pub max_artifact_bytes: u64,
    /// Maximum single downloaded SOAR artifact size in bytes (`0` = unlimited; default 25 MiB).
    #[serde(default = "default_max_single_soar_artifact_bytes")]
    pub max_single_artifact_bytes: u64,
}

impl Default for ShimBudgetLimits {
    fn default() -> Self {
        Self {
            max_queries: 0,
            max_rows_read: 0,
            max_wall_time_ms: 0,
            max_actions: DEFAULT_MAX_SOAR_ACTIONS,
            max_artifacts: DEFAULT_MAX_SOAR_ARTIFACTS,
            max_artifact_bytes: DEFAULT_MAX_SOAR_ARTIFACT_BYTES,
            max_single_artifact_bytes: DEFAULT_MAX_SINGLE_SOAR_ARTIFACT_BYTES,
        }
    }
}

impl ShimBudgetLimits {
    pub fn from_budget_limits(limits: &BudgetLimits) -> Self {
        Self {
            max_queries: limits.max_tool_calls,
            max_rows_read: limits.max_rows,
            max_wall_time_ms: limits.max_wall_seconds.saturating_mul(1_000),
            ..Self::default()
        }
    }

    /// Extract optional `limits` from a fetched `SweepContext` JSON object, taking the
    /// stricter (minimum positive) ceiling when combined with `base`.
    pub fn merged_with_context(context: &Value, base: Option<Self>) -> Option<Self> {
        let ctx_limits = context.get("limits").and_then(Value::as_object).map(|obj| {
            let max_queries = obj
                .get("max_queries")
                .or_else(|| obj.get("max_tool_calls"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            let max_rows_read = obj
                .get("max_rows_read")
                .or_else(|| obj.get("max_rows"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let max_wall_time_ms = obj
                .get("max_wall_time_ms")
                .and_then(Value::as_u64)
                .or_else(|| {
                    obj.get("max_wall_seconds")
                        .and_then(Value::as_u64)
                        .map(|s| s.saturating_mul(1_000))
                })
                .unwrap_or(0);
            let max_actions = obj
                .get("max_actions")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            let max_artifacts = obj
                .get("max_artifacts")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            let max_artifact_bytes = obj
                .get("max_artifact_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let max_single_artifact_bytes = obj
                .get("max_single_artifact_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Self {
                max_queries,
                max_rows_read,
                max_wall_time_ms,
                max_actions,
                max_artifacts,
                max_artifact_bytes,
                max_single_artifact_bytes,
            }
        });

        match (base, ctx_limits) {
            (Some(a), Some(b)) => Some(Self {
                max_queries: min_nonzero_u32(a.max_queries, b.max_queries),
                max_rows_read: min_nonzero_u64(a.max_rows_read, b.max_rows_read),
                max_wall_time_ms: min_nonzero_u64(a.max_wall_time_ms, b.max_wall_time_ms),
                max_actions: min_nonzero_u32(a.max_actions, b.max_actions),
                max_artifacts: min_nonzero_u32(a.max_artifacts, b.max_artifacts),
                max_artifact_bytes: min_nonzero_u64(a.max_artifact_bytes, b.max_artifact_bytes),
                max_single_artifact_bytes: min_nonzero_u64(
                    a.max_single_artifact_bytes,
                    b.max_single_artifact_bytes,
                ),
            }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => {
                if b.max_queries == 0
                    && b.max_rows_read == 0
                    && b.max_wall_time_ms == 0
                    && b.max_actions == 0
                    && b.max_artifacts == 0
                    && b.max_artifact_bytes == 0
                    && b.max_single_artifact_bytes == 0
                {
                    None
                } else {
                    let defaults = Self::default();
                    Some(Self {
                        max_queries: b.max_queries,
                        max_rows_read: b.max_rows_read,
                        max_wall_time_ms: b.max_wall_time_ms,
                        max_actions: min_nonzero_u32(defaults.max_actions, b.max_actions),
                        max_artifacts: min_nonzero_u32(defaults.max_artifacts, b.max_artifacts),
                        max_artifact_bytes: min_nonzero_u64(
                            defaults.max_artifact_bytes,
                            b.max_artifact_bytes,
                        ),
                        max_single_artifact_bytes: min_nonzero_u64(
                            defaults.max_single_artifact_bytes,
                            b.max_single_artifact_bytes,
                        ),
                    })
                }
            }
            (None, None) => None,
        }
    }
}

/// Optional spawn configuration for the per-sweep UDS shim server.
#[derive(Debug, Clone, Default)]
pub struct ShimServerOptions {
    pub budget_limits: Option<ShimBudgetLimits>,
    /// When true (2-container UID 999 / UID 1000 mode sharing GID 999), chmod `shim.sock`
    /// to `0660` so `cli-runner` can connect while `capture.jsonl` stays `0600` (UID 999 only).
    pub allow_group_access: bool,
    /// Disposable sweep workbench root where verified SOAR action artifacts are stored under
    /// `<workbench_dir>/artifacts/` (non-executable `0640`, readable by `cli-runner` GID 999).
    pub workbench_dir: Option<PathBuf>,
}

#[derive(Debug)]
struct ShimBudgetTracker {
    limits: ShimBudgetLimits,
    started_at: Instant,
    queries_executed: u32,
    rows_read: u64,
    actions_used: u32,
    artifacts_used: u32,
    artifact_bytes_used: u64,
}

impl ShimBudgetTracker {
    fn new(limits: Option<ShimBudgetLimits>) -> Self {
        Self {
            limits: limits.unwrap_or_default(),
            started_at: Instant::now(),
            queries_executed: 0,
            rows_read: 0,
            actions_used: 0,
            artifacts_used: 0,
            artifact_bytes_used: 0,
        }
    }

    fn check_wall_time(&self) -> std::result::Result<(), String> {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        if self.limits.max_wall_time_ms > 0 && elapsed_ms >= self.limits.max_wall_time_ms {
            return Err(format!(
                "sweep wall-clock budget exceeded ({elapsed_ms}ms >= {}ms)",
                self.limits.max_wall_time_ms
            ));
        }
        Ok(())
    }

    /// Check all server-side sweep budgets and atomically reserve one query slot
    /// BEFORE forwarding to `nano-api`. Returns an optional clamped row limit.
    fn reserve_query(&mut self, requested_limit: u32) -> std::result::Result<u32, String> {
        self.check_wall_time()?;
        if self.limits.max_queries > 0 && self.queries_executed >= self.limits.max_queries {
            return Err(format!(
                "sweep query count budget exceeded ({}/{} queries executed)",
                self.queries_executed, self.limits.max_queries
            ));
        }
        if self.limits.max_rows_read > 0 && self.rows_read >= self.limits.max_rows_read {
            return Err(format!(
                "sweep row budget exceeded ({}/{} rows read)",
                self.rows_read, self.limits.max_rows_read
            ));
        }

        self.queries_executed = self.queries_executed.saturating_add(1);
        let clamped_limit = if self.limits.max_rows_read > 0 {
            let remaining = self.limits.max_rows_read.saturating_sub(self.rows_read);
            requested_limit.min(remaining.min(u32::MAX as u64) as u32).max(1)
        } else {
            requested_limit
        };
        Ok(clamped_limit)
    }

    fn record_rows_read(&mut self, rows: u64) {
        self.rows_read = self.rows_read.saturating_add(rows);
    }

    /// Atomically reserve one SOAR action slot (run or propose) BEFORE calling `nano-api`.
    fn reserve_action(&mut self) -> std::result::Result<(), String> {
        self.check_wall_time()?;
        if self.limits.max_actions > 0 && self.actions_used >= self.limits.max_actions {
            return Err(format!(
                "sweep SOAR action budget exceeded ({}/{} actions used)",
                self.actions_used, self.limits.max_actions
            ));
        }
        self.actions_used = self.actions_used.saturating_add(1);
        Ok(())
    }

    /// Atomically reserve one artifact download slot + declared bytes BEFORE fetching bytes
    /// from `nano-api`. Returns the maximum number of bytes the download stream may accept.
    fn reserve_artifact(&mut self, declared_size_bytes: u64) -> std::result::Result<u64, String> {
        self.check_wall_time()?;
        if self.limits.max_artifacts > 0 && self.artifacts_used >= self.limits.max_artifacts {
            return Err(format!(
                "sweep SOAR artifact count budget exceeded ({}/{} artifacts downloaded)",
                self.artifacts_used, self.limits.max_artifacts
            ));
        }
        if self.limits.max_single_artifact_bytes > 0
            && declared_size_bytes > self.limits.max_single_artifact_bytes
        {
            return Err(format!(
                "SOAR artifact size ({declared_size_bytes} bytes) exceeds single-artifact limit ({} bytes)",
                self.limits.max_single_artifact_bytes
            ));
        }
        if self.limits.max_artifact_bytes > 0
            && self
                .artifact_bytes_used
                .saturating_add(declared_size_bytes)
                > self.limits.max_artifact_bytes
        {
            return Err(format!(
                "sweep SOAR cumulative artifact byte budget exceeded ({} + {} > {} bytes)",
                self.artifact_bytes_used, declared_size_bytes, self.limits.max_artifact_bytes
            ));
        }

        let mut download_cap = u64::MAX;
        if self.limits.max_single_artifact_bytes > 0 {
            download_cap = download_cap.min(self.limits.max_single_artifact_bytes);
        }
        if self.limits.max_artifact_bytes > 0 {
            let remaining = self
                .limits
                .max_artifact_bytes
                .saturating_sub(self.artifact_bytes_used);
            download_cap = download_cap.min(remaining);
        }

        self.artifacts_used = self.artifacts_used.saturating_add(1);
        self.artifact_bytes_used = self
            .artifact_bytes_used
            .saturating_add(declared_size_bytes);
        Ok(download_cap)
    }

    fn rollback_artifact_reservation(&mut self, reserved_bytes: u64) {
        self.artifacts_used = self.artifacts_used.saturating_sub(1);
        self.artifact_bytes_used = self.artifact_bytes_used.saturating_sub(reserved_bytes);
    }

    /// Reconcile a pre-reserved artifact download against the actual downloaded byte length.
    /// Rolls back the reservation if the actual payload violates single or cumulative caps.
    fn reconcile_artifact_bytes(
        &mut self,
        reserved_bytes: u64,
        actual_bytes: u64,
    ) -> std::result::Result<(), String> {
        let base_bytes = self.artifact_bytes_used.saturating_sub(reserved_bytes);
        if self.limits.max_single_artifact_bytes > 0
            && actual_bytes > self.limits.max_single_artifact_bytes
        {
            self.artifacts_used = self.artifacts_used.saturating_sub(1);
            self.artifact_bytes_used = base_bytes;
            return Err(format!(
                "downloaded SOAR artifact ({actual_bytes} bytes) exceeds single-artifact limit ({} bytes)",
                self.limits.max_single_artifact_bytes
            ));
        }
        if self.limits.max_artifact_bytes > 0
            && base_bytes.saturating_add(actual_bytes) > self.limits.max_artifact_bytes
        {
            self.artifacts_used = self.artifacts_used.saturating_sub(1);
            self.artifact_bytes_used = base_bytes;
            return Err(format!(
                "downloaded SOAR artifact ({actual_bytes} bytes) exceeds cumulative artifact byte budget ({} + {} > {} bytes)",
                base_bytes, actual_bytes, self.limits.max_artifact_bytes
            ));
        }
        self.artifact_bytes_used = base_bytes.saturating_add(actual_bytes);
        Ok(())
    }

    /// Overlay supervisor local usage & stricter local ceilings onto an `ActionList` budget view.
    fn overlay_action_budget(&self, remote: &mut ShimActionBudget) {
        remote.actions_used = remote.actions_used.max(self.actions_used);
        remote.artifacts_used = remote.artifacts_used.max(self.artifacts_used);
        remote.artifact_bytes_used = remote.artifact_bytes_used.max(self.artifact_bytes_used);
        if self.limits.max_actions > 0 {
            remote.max_actions = min_nonzero_u32(remote.max_actions, self.limits.max_actions);
        }
        if self.limits.max_artifacts > 0 {
            remote.max_artifacts = min_nonzero_u32(remote.max_artifacts, self.limits.max_artifacts);
        }
        if self.limits.max_artifact_bytes > 0 {
            remote.max_artifact_bytes =
                min_nonzero_u64(remote.max_artifact_bytes, self.limits.max_artifact_bytes);
        }
    }
}

/// Backend query & SOAR action proxy implemented by `SweepApiQueryProxy` (`NanoApiClient`)
/// in production, or test doubles in unit/integration tests.
#[async_trait]
pub trait ShimQueryBackend: Send + Sync {
    async fn execute_query(&self, params: &ShimQueryParams) -> Result<ShimQueryResult>;

    async fn list_actions(&self) -> Result<ShimActionListResponse> {
        anyhow::bail!("SOAR actions are unavailable on this backend")
    }

    async fn run_action(&self, _params: &ShimActionRunParams) -> Result<RemoteActionRunResponse> {
        anyhow::bail!("SOAR actions are unavailable on this backend")
    }

    async fn download_action_artifact(
        &self,
        _artifact_id: &str,
        _max_bytes: u64,
    ) -> Result<DownloadedArtifactBytes> {
        anyhow::bail!("SOAR action artifact download is unavailable on this backend")
    }

    async fn propose_action(
        &self,
        _params: &ShimActionProposeParams,
    ) -> Result<ShimActionProposeResponse> {
        anyhow::bail!("SOAR actions are unavailable on this backend")
    }
}

/// Shared state served by one per-sweep UDS proxy.
struct ShimServerState {
    context_summary: Value,
    capture_file: PathBuf,
    capture_lock: Mutex<()>,
    budget: Mutex<ShimBudgetTracker>,
    backend: Arc<dyn ShimQueryBackend>,
    workbench_dir: Option<PathBuf>,
}

/// Running handle to a per-sweep UDS shim server. Dropping it shuts the listener down
/// and removes the socket file cleanly.
pub struct ShimServerHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ShimServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for ShimServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Spawn a supervisor-owned UDS server at `socket_path` with mode `0600`.
pub async fn spawn_shim_server(
    socket_path: PathBuf,
    capture_file: PathBuf,
    context_summary: Value,
    backend: Arc<dyn ShimQueryBackend>,
) -> Result<ShimServerHandle> {
    spawn_shim_server_with_options(
        socket_path,
        capture_file,
        context_summary,
        backend,
        ShimServerOptions::default(),
    )
    .await
}

/// Spawn a supervisor-owned UDS server with explicit budget limits and socket permissions.
pub async fn spawn_shim_server_with_options(
    socket_path: PathBuf,
    capture_file: PathBuf,
    context_summary: Value,
    backend: Arc<dyn ShimQueryBackend>,
    options: ShimServerOptions,
) -> Result<ShimServerHandle> {
    if let Some(parent) = socket_path.parent() {
        if options.allow_group_access {
            // In 2-container mode, enforce a supervisor-owned `0750` control directory
            // (not a symlink, owned by supervisor UID) so `cli-runner` (UID 1000, GID 999)
            // can `connect()` ONLY and gets EACCES on unlink/rename/symlink/rebind!
            crate::exec_daemon::ensure_supervisor_ctrl_dir(parent)?;
        } else {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create socket parent dir {}", parent.display()))?;
        }
    }
    if let Some(parent) = capture_file.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create capture parent dir {}", parent.display()))?;
    }
    if std::fs::symlink_metadata(&socket_path).is_ok() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind shim UDS at {}", socket_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if options.allow_group_access {
            0o660
        } else {
            0o600
        };
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:o} {}", socket_path.display()))?;
    }

    let expected_peer_uid = if options.allow_group_access {
        crate::exec_daemon::default_expected_peer_uid()
    } else {
        crate::exec_daemon::current_effective_uid()
    };
    let supervisor_uid = crate::exec_daemon::current_effective_uid();

    let effective_limits =
        ShimBudgetLimits::merged_with_context(&context_summary, options.budget_limits);
    let state = Arc::new(ShimServerState {
        context_summary,
        capture_file,
        capture_lock: Mutex::new(()),
        budget: Mutex::new(ShimBudgetTracker::new(effective_limits)),
        backend,
        workbench_dir: options.workbench_dir,
    });

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let sock_for_task = socket_path.clone();

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _addr)) => {
                            #[cfg(unix)]
                            {
                                match stream.peer_cred() {
                                    Ok(cred)
                                        if cred.uid() == expected_peer_uid
                                            || cred.uid() == supervisor_uid => {}
                                    Ok(cred) => {
                                        tracing::warn!(
                                            socket = %sock_for_task.display(),
                                            peer_uid = cred.uid(),
                                            expected_uid = expected_peer_uid,
                                            "rejected unauthorized UDS peer on shim.sock"
                                        );
                                        drop(stream);
                                        continue;
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            socket = %sock_for_task.display(),
                                            error = %err,
                                            "failed to read peer credentials on shim.sock"
                                        );
                                        drop(stream);
                                        continue;
                                    }
                                }
                            }
                            let state = Arc::clone(&state);
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(stream, state).await {
                                    tracing::debug!(error = %e, "shim UDS client connection ended");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(
                                socket = %sock_for_task.display(),
                                error = %e,
                                "shim UDS accept failed"
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(ShimServerHandle {
        socket_path,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

async fn handle_connection(stream: UnixStream, state: Arc<ShimServerState>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        match next_bounded_line(&mut reader, MAX_SHIM_FRAME_BYTES).await? {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let resp = ShimResponse::error("request frame exceeded maximum UDS size");
                write_response(&mut write_half, &resp).await?;
                break;
            }
            BoundedLine::Line(bytes) => {
                let line = std::str::from_utf8(&bytes).unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<ShimRequest>(line) {
                    Ok(req) => dispatch_request(req, &state).await,
                    Err(e) => ShimResponse::error(format!("invalid shim request JSON: {e}")),
                };
                write_response(&mut write_half, &resp).await?;
            }
        }
    }
    Ok(())
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &ShimResponse,
) -> Result<()> {
    let mut line = serde_json::to_vec(resp)?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await?;
    Ok(())
}

async fn dispatch_request(req: ShimRequest, state: &ShimServerState) -> ShimResponse {
    match req {
        ShimRequest::Query(mut params) => {
            if params.npl.trim().is_empty() {
                return ShimResponse::error("nPL query must be non-empty");
            }
            params.limit = params.limit.clamp(1, 5_000);

            // Enforce server-side sweep budgets (max_queries, max_rows_read, max_wall_time_ms)
            // BEFORE forwarding any query to `nano-api`!
            let effective_limit = {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match tracker.reserve_query(params.limit) {
                    Ok(clamped) => clamped,
                    Err(reason) => {
                        return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, reason);
                    }
                }
            };
            params.limit = effective_limit;

            match state.backend.execute_query(&params).await {
                Ok(mut res) => {
                    let actual_rows = res.results.len() as u64;
                    if res.row_count == 0 {
                        res.row_count = actual_rows;
                    }
                    {
                        let mut tracker = state
                            .budget
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        tracker.record_rows_read(res.row_count);
                    }
                    if res.total_count < res.row_count {
                        res.total_count = res.row_count;
                    }
                    if res.total_count > res.row_count {
                        res.truncated = true;
                    }
                    if res.truncated && res.warning.is_none() {
                        res.warning = Some(format!(
                            "TRUNCATED: returned {} of {} matching rows (limit={}). Narrow your query or aggregate with `| stats`.",
                            res.row_count, res.total_count, params.limit
                        ));
                    }
                    ShimResponse::Ok {
                        data: serde_json::to_value(res).unwrap_or_else(|_| json!({})),
                    }
                }
                Err(e) => ShimResponse::error(format!("query failed: {e}")),
            }
        }
        ShimRequest::Context => ShimResponse::Ok {
            data: state.context_summary.clone(),
        },
        ShimRequest::RecordLead(p) => {
            if let Err(msg) = validate_record_lead(&p) {
                return ShimResponse::error(msg);
            }
            let record = json!({
                "entity_type": p.entity_type.trim().to_ascii_lowercase(),
                "entity_value": p.entity_value.trim(),
                "mitre_technique": p.mitre_technique,
                "signals": p.signals,
                "evidence_event_ids": p.evidence_event_ids,
                "narrative": p.narrative,
            });
            append_capture_record(state, &record, "lead")
        }
        ShimRequest::NoteTrail(p) => {
            if let Err(msg) = validate_note_trail(&p) {
                return ShimResponse::error(msg);
            }
            let record = json!({
                "kind": "trail",
                "at": Utc::now().to_rfc3339(),
                "note": p.note.trim(),
            });
            append_capture_record(state, &record, "trail")
        }
        ShimRequest::RecordKnowledge(p) => {
            if let Err(msg) = validate_record_knowledge(&p) {
                return ShimResponse::error(msg);
            }
            let record = json!({
                "kind": "knowledge",
                "category": p.category.trim(),
                "subject": p.subject.trim(),
                "fact": p.fact.trim(),
                "confidence": p.confidence,
                "evidence_event_ids": p.evidence_event_ids,
                "ttl_days": p.ttl_days,
            });
            append_capture_record(state, &record, "knowledge")
        }
        ShimRequest::RecordSuppression(p) => {
            if let Err(msg) = validate_record_suppression(&p) {
                return ShimResponse::error(msg);
            }
            let record = json!({
                "kind": "suppression",
                "entity_type": p.entity_type.trim().to_ascii_lowercase(),
                "entity_value": p.entity_value.trim(),
                "reason": p.reason.trim(),
                "ttl_days": p.ttl_days,
                "evidence_event_ids": p.evidence_event_ids,
            });
            append_capture_record(state, &record, "suppression")
        }
        ShimRequest::ProposeDetection(p) => {
            if let Err(msg) = validate_propose_detection(&p) {
                return ShimResponse::error(msg);
            }
            let record = json!({
                "kind": "detection_proposal",
                "title": p.title.trim(),
                "query": p.query.trim(),
                "severity": p.severity,
                "mitre_technique": p.mitre_technique,
                "rationale": p.rationale,
                "evidence_event_ids": p.evidence_event_ids,
            });
            append_capture_record(state, &record, "detection_proposal")
        }
        ShimRequest::ActionList => match state.backend.list_actions().await {
            Ok(mut resp) => {
                {
                    let tracker = state
                        .budget
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    tracker.overlay_action_budget(&mut resp.budget);
                }
                ShimResponse::Ok {
                    data: serde_json::to_value(resp).unwrap_or_else(|_| json!({})),
                }
            }
            Err(e) => ShimResponse::error(format!("action list failed: {e}")),
        },
        ShimRequest::ActionRun {
            action,
            connection_id,
            inputs,
        } => {
            handle_action_run(
                state,
                ShimActionRunParams {
                    action: action.trim().to_string(),
                    connection_id: connection_id
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    inputs,
                },
            )
            .await
        }
        ShimRequest::ActionPropose {
            action,
            connection_id,
            inputs,
            rationale,
            evidence_event_ids,
        } => {
            let params = ShimActionProposeParams {
                action: action.trim().to_string(),
                connection_id: connection_id
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                inputs,
                rationale: rationale.trim().to_string(),
                evidence_event_ids,
            };
            if let Err(msg) = validate_action_propose(&params.action, &params.inputs, &params.rationale)
            {
                return ShimResponse::error(msg);
            }
            {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Err(reason) = tracker.reserve_action() {
                    return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, reason);
                }
            }
            match state.backend.propose_action(&params).await {
                Ok(resp) => ShimResponse::Ok {
                    data: serde_json::to_value(resp).unwrap_or_else(|_| json!({})),
                },
                Err(e) => ShimResponse::error(format!("action propose failed: {e}")),
            }
        }
    }
}

async fn handle_action_run(state: &ShimServerState, params: ShimActionRunParams) -> ShimResponse {
    if let Err(msg) = validate_action_run(&params.action, &params.inputs) {
        return ShimResponse::error(msg);
    }

    // Enforce local per-sweep action & wall-clock budgets BEFORE hitting `nano-api`.
    {
        let mut tracker = state
            .budget
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(reason) = tracker.reserve_action() {
            return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, reason);
        }
    }

    let remote = match state.backend.run_action(&params).await {
        Ok(r) => r,
        Err(e) => return ShimResponse::error(format!("action run failed: {e}")),
    };

    let local_artifact = if let Some(meta) = remote.artifact {
        let Some(workbench_dir) = state.workbench_dir.as_deref() else {
            return ShimResponse::error(
                "action returned an artifact, but no workbench directory is configured on supervisor",
            );
        };
        let artifact_id = match validate_artifact_id(&meta.artifact_id) {
            Ok(id) => id,
            Err(msg) => return ShimResponse::error(format!("invalid remote artifact metadata: {msg}")),
        };
        let expected_sha256 = match normalize_sha256_hex(&meta.sha256) {
            Ok(h) => h,
            Err(msg) => return ShimResponse::error(format!("invalid remote artifact sha256: {msg}")),
        };

        // Step 1: Reserve artifact slot + check declared size against single & cumulative caps BEFORE downloading.
        let download_cap = {
            let mut tracker = state
                .budget
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match tracker.reserve_artifact(meta.size_bytes) {
                Ok(cap) => cap,
                Err(reason) => {
                    return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, reason);
                }
            }
        };

        // Step 2: Download raw bytes into bounded buffer (aborting immediately on oversize).
        let downloaded = match state
            .backend
            .download_action_artifact(artifact_id, download_cap)
            .await
        {
            Ok(d) => d,
            Err(e) => {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tracker.rollback_artifact_reservation(meta.size_bytes);
                let msg = e.to_string();
                if msg.contains(BUDGET_EXCEEDED_CODE) {
                    let clean = msg
                        .strip_prefix(&format!("{BUDGET_EXCEEDED_CODE}: "))
                        .unwrap_or(&msg);
                    return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, clean);
                }
                return ShimResponse::error(format!("artifact download failed: {msg}"));
            }
        };

        let actual_len = downloaded.bytes.len() as u64;

        // Re-verify actual downloaded byte count against caps (defends against dishonest metadata or mocks).
        {
            let mut tracker = state
                .budget
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(reason) = tracker.reconcile_artifact_bytes(meta.size_bytes, actual_len) {
                return ShimResponse::coded_error(BUDGET_EXCEEDED_CODE, reason);
            }
        }

        // Step 3: Verify SHA-256 BEFORE writing a single byte to disk (fail closed on mismatch!).
        let actual_sha256 = hex::encode(Sha256::digest(&downloaded.bytes));
        let meta_matches = bool::from(actual_sha256.as_bytes().ct_eq(expected_sha256.as_bytes()));
        if !meta_matches {
            let mut tracker = state
                .budget
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker.rollback_artifact_reservation(actual_len);
            return ShimResponse::error(format!(
                "artifact SHA-256 verification failed: expected {expected_sha256}, computed {actual_sha256}"
            ));
        }
        if let Some(hdr_sha) = downloaded.header_sha256.as_deref() {
            let hdr_norm = match normalize_sha256_hex(hdr_sha) {
                Ok(h) => h,
                Err(msg) => {
                    let mut tracker = state
                        .budget
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    tracker.rollback_artifact_reservation(actual_len);
                    return ShimResponse::error(format!(
                        "artifact X-Content-Sha256 header invalid: {msg}"
                    ));
                }
            };
            if !bool::from(actual_sha256.as_bytes().ct_eq(hdr_norm.as_bytes())) {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tracker.rollback_artifact_reservation(actual_len);
                return ShimResponse::error(format!(
                    "artifact X-Content-Sha256 mismatch: header {hdr_norm}, computed {actual_sha256}"
                ));
            }
        }
        if actual_len != meta.size_bytes {
            let mut tracker = state
                .budget
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker.rollback_artifact_reservation(actual_len);
            return ShimResponse::error(format!(
                "artifact size mismatch: metadata declared {} bytes, downloaded {} bytes",
                meta.size_bytes, actual_len
            ));
        }

        // Step 4 & 5: Sanitize filename and write via O_CREAT | O_EXCL | O_NOFOLLOW (mode 0640)
        // inside `<workbench_dir>/artifacts/` (refusing any symlinked `artifacts/` dir).
        let safe_filename = match build_safe_artifact_filename(
            &params.action,
            &actual_sha256,
            &meta.filename,
        ) {
            Ok(name) => name,
            Err(msg) => {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tracker.rollback_artifact_reservation(actual_len);
                return ShimResponse::error(format!("invalid artifact filename: {msg}"));
            }
        };

        let rel_path = match write_verified_workbench_artifact(
            workbench_dir,
            &safe_filename,
            &downloaded.bytes,
        ) {
            Ok(p) => p,
            Err(e) => {
                let mut tracker = state
                    .budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                tracker.rollback_artifact_reservation(actual_len);
                return ShimResponse::error(format!("failed to write verified artifact: {e}"));
            }
        };

        let content_type = if !meta.content_type.trim().is_empty() {
            meta.content_type
        } else {
            downloaded
                .content_type
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "application/octet-stream".to_string())
        };

        Some(ShimActionArtifactLocal {
            path: rel_path,
            sha256: actual_sha256,
            size_bytes: actual_len,
            content_type,
        })
    } else {
        None
    };

    // Step 6: Return local artifact reference over `shim.sock` — binary payload NEVER crosses UDS!
    ShimResponse::Ok {
        data: serde_json::to_value(ShimActionRunResponse {
            run_id: remote.run_id,
            status: remote.status,
            outputs: remote.outputs,
            local_artifact,
            error: remote.error,
        })
        .unwrap_or_else(|_| json!({})),
    }
}

/// Safely write verified artifact bytes to `<workbench_dir>/artifacts/<safe_filename>` using
/// `O_DIRECTORY | O_NOFOLLOW` on `artifacts/` (strictly mode `0750`: supervisor `rwx`, shared GID
/// `r-x` so `cli-runner` can list/read but cannot create, rename, tamper with, or unlink files)
/// and `O_CREAT | O_EXCL | O_NOFOLLOW` (`0640`) via `openat(2)` + `fchmod(2)` to eliminate
/// symlink and TOCTOU races.
fn write_verified_workbench_artifact(
    workbench_dir: &Path,
    safe_filename: &str,
    bytes: &[u8],
) -> Result<String> {
    if safe_filename.is_empty()
        || safe_filename.contains('/')
        || safe_filename.contains('\\')
        || safe_filename.contains("..")
        || safe_filename.contains('\0')
    {
        anyhow::bail!("refusing unsafe artifact filename '{safe_filename}'");
    }

    let wb_meta = std::fs::symlink_metadata(workbench_dir)
        .with_context(|| format!("stat workbench dir {}", workbench_dir.display()))?;
    if wb_meta.file_type().is_symlink() || !wb_meta.is_dir() {
        anyhow::bail!(
            "refusing to write artifact: workbench path {} is not a real directory",
            workbench_dir.display()
        );
    }

    let artifacts_dir = workbench_dir.join("artifacts");
    match std::fs::symlink_metadata(&artifacts_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "refusing to write artifact into symlinked artifacts directory: {}",
                    artifacts_dir.display()
                );
            }
            if !meta.is_dir() {
                anyhow::bail!(
                    "refusing to write artifact: {} exists and is not a directory",
                    artifacts_dir.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                // Always `0750` (supervisor `rwx`, group `r-x`, other `---`) — never group-writable
                // so `cli-runner` (UID 1000, GID 999) cannot unlink or tamper with verified artifacts.
                let dir_mode = 0o750;
                std::fs::DirBuilder::new()
                    .mode(dir_mode)
                    .create(&artifacts_dir)
                    .with_context(|| format!("create artifacts dir {}", artifacts_dir.display()))?;
                std::fs::set_permissions(&artifacts_dir, std::fs::Permissions::from_mode(dir_mode))
                    .with_context(|| {
                        format!("chmod {dir_mode:o} {}", artifacts_dir.display())
                    })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir(&artifacts_dir)
                    .with_context(|| format!("create artifacts dir {}", artifacts_dir.display()))?;
            }
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat artifacts dir {}", artifacts_dir.display()));
        }
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let c_dir = CString::new(artifacts_dir.as_os_str().as_bytes())
            .context("artifacts dir path contains NUL byte")?;
        // SAFETY: `c_dir` is a valid NUL-terminated path; O_DIRECTORY | O_NOFOLLOW refuses symlinks atomically.
        let raw_dir_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_dir_fd < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "refusing to open artifacts dir {} with O_DIRECTORY|O_NOFOLLOW: {err}",
                artifacts_dir.display()
            );
        }
        // SAFETY: `raw_dir_fd` is a valid newly opened file descriptor.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

        let mut dir_stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is open and `dir_stat` is valid writable memory.
        if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut dir_stat) } != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("fstat artifacts dir failed: {err}");
        }
        if (dir_stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            anyhow::bail!("artifacts descriptor is not a directory");
        }
        let my_uid = crate::exec_daemon::current_effective_uid();
        if dir_stat.st_uid != my_uid {
            anyhow::bail!(
                "refusing to write artifact into artifacts dir owned by uid={} (expected supervisor uid={my_uid})",
                dir_stat.st_uid
            );
        }
        if (dir_stat.st_mode & 0o7777) != 0o750 {
            // Atomically enforce `0750` on the verified, supervisor-owned directory fd.
            // SAFETY: `dir_fd` is a valid open directory fd owned by `my_uid`.
            if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o750) } != 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("fchmod 0750 on artifacts dir failed: {err}");
            }
        }

        let c_name = CString::new(safe_filename).context("artifact filename contains NUL byte")?;
        // SAFETY: `dir_fd` is an open directory fd and `c_name` is a validated basename with no slashes.
        // Mode is promoted to `libc::c_uint` for C varargs compatibility across Linux & macOS ARM64.
        let raw_file_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o640 as libc::c_uint,
            )
        };
        if raw_file_fd < 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "openat(O_CREAT|O_EXCL|O_NOFOLLOW) failed for artifacts/{safe_filename}: {err}"
            );
        }
        // SAFETY: `raw_file_fd` is a valid newly opened file descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(raw_file_fd) };

        let write_result = (|| -> std::io::Result<()> {
            // Enforce exact 0640 permissions on the open fd regardless of umask (non-executable, group-readable by GID 999).
            // SAFETY: `file` holds a valid open fd.
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o640) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            file.write_all(bytes)?;
            file.sync_data()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            drop(file);
            // SAFETY: Best-effort cleanup of partially written file inside our pinned `dir_fd`.
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0);
            }
            anyhow::bail!("write artifact artifacts/{safe_filename}: {err}");
        }

        Ok(format!("artifacts/{safe_filename}"))
    }

    #[cfg(not(unix))]
    {
        let full_path = artifacts_dir.join(safe_filename);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full_path)
            .with_context(|| format!("create artifact {}", full_path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("write artifact {}", full_path.display()))?;
        file.sync_data()
            .with_context(|| format!("sync artifact {}", full_path.display()))?;
        Ok(format!("artifacts/{safe_filename}"))
    }
}

fn append_capture_record(state: &ShimServerState, record: &Value, kind: &str) -> ShimResponse {
    let _guard = state
        .capture_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut line = match serde_json::to_string(record) {
        Ok(s) => s,
        Err(e) => {
            return ShimResponse::error(format!("serialize capture record: {e}"));
        }
    };
    line.push('\n');

    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&state.capture_file)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&state.capture_file)?;

        f.write_all(line.as_bytes())?;
        f.sync_data()?;
        Ok(())
    })();

    match res {
        Ok(()) => ShimResponse::Ok {
            data: json!({ "recorded": true, "kind": kind }),
        },
        Err(e) => ShimResponse::error(format!("failed to persist {kind} capture record: {e}")),
    }
}

/// Ensure `BufRead` import stays clean across platforms.
#[allow(dead_code)]
fn _assert_buf_read<R: AsyncBufReadExt>() {}
