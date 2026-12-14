// SPDX-License-Identifier: AGPL-3.0-or-later

//! Isolated `cli-runner` execution daemon (`nano-agent-worker exec-daemon`) and
//! `supervisor`-side Unix domain socket RPC server/client (`ExecServer` / `ExecClient`).
//!
//! Enforces a 4-layer zero-credential boundary across 2 containers:
//! 1. **Supervisor-owned control directory & sockets (`0750` / `0660`, UID 999:999)**:
//!    - `supervisor` (UID 999) creates `/var/run/nano-worker/ctrl` (`mode 0750`, owned by `999:999`)
//!      and binds BOTH `/var/run/nano-worker/ctrl/exec.sock` (`mode 0660`) and per-sweep
//!      `/var/run/nano-worker/ctrl/shim-<sweep_id>.sock` (`mode 0660`).
//!    - `cli-runner` (UID 1000, GID 999) has `r-x` on `ctrl/` (`connect()` ONLY — `unlink`,
//!      `rename`, `symlink`, and `bind` fail with `EACCES`!).
//! 2. **Reverse persistent connection + `SO_PEERCRED` + single-client pin**:
//!    - `exec-daemon` (`cli-runner`, PID 1, UID 1000) dials OUTBOUND to
//!      `/var/run/nano-worker/ctrl/exec.sock` on startup (with clean retry backoff and
//!      auto-reconnect if `supervisor` restarts).
//!    - `supervisor` verifies peer UID (`SO_PEERCRED` on Linux / `getpeereid` on Unix: defaults
//!      to UID `1000` when running as UID `999`, overridable via `NANO_CLI_EXEC_EXPECTED_UID`)
//!      and pins **ONE** active `exec-daemon` connection at a time — rejecting any rogue
//!      second concurrent connection immediately!
//! 3. **Strict task serialization + full PID-namespace reap between tasks**:
//!    - `exec-daemon` runs ONE CLI task at a time (serialized via mutex) so two vendors'
//!      credentials NEVER coexist in `/tmp` even briefly.
//!    - For each task, `exec-daemon` creates a `0700` ephemeral temp dir under
//!      `/tmp/nano-task-<uuid>`, stages ONLY that task's `active_auth` (and non-secret
//!      `home_files`), spawns the CLI with strictly scrubbed env + process-group guard +
//!      `RLIMIT_FSIZE`, streams stdout/stderr under wall-clock timeout & cancellation,
//!      reaps EVERY other process in the container PID namespace (`pid > 1 && pid != getpid()`)
//!      when running as Linux PID 1 (eliminating `setsid` / double-forked orphans!), and
//!      immediately deletes `/tmp/nano-task-<uuid>` BEFORE returning `Complete`!

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};

use crate::adapters::claude::spawn_bounded_stderr;
use crate::adapters::stream::{
    next_bounded_line, BoundedLine, StreamByteBudget, MAX_EVENT_LINE_BYTES,
};
use crate::adapters::{
    harvest_cli_models_from_home, redact_discovered_models, AgentEngine, DiscoveredCliModel,
};
use crate::sandbox::{
    apply_autonomous_process_limits, check_exec_daemon_secret_isolation, configure_process_group,
    disable_core_dumps_and_ptrace, inject_scoped_engine_api_key, scrub_child_env,
    verify_enclave_posture, write_secret_file_atomic, AuthMode, EnclavePostureReport,
    ProcessGroupGuard, SniProxyConfig, FORBIDDEN_EXEC_DAEMON_SECRET_DIRS,
};
use crate::shim::{SHIM_SOCK_ENV, SHIM_SOCKET_ENV};

/// Maximum incoming RPC request frame size (16 MiB).
pub const MAX_EXEC_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum single response frame size (64 MiB).
pub const MAX_EXEC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Placeholder inside `ExecRequest::args` rewritten by `exec-daemon` to the task's ephemeral `HOME`.
pub const TASK_HOME_PLACEHOLDER: &str = "{{TASK_HOME}}";

/// Placeholder inside `ExecRequest::args` rewritten by `exec-daemon` to the task's ephemeral `TMPDIR`.
pub const TASK_TMP_PLACEHOLDER: &str = "{{TASK_TMP}}";

/// Default maximum time `supervisor` waits for `cli-runner` to connect outbound on startup.
const DEFAULT_DAEMON_CONNECT_WAIT: Duration = Duration::from_secs(10);

/// Maximum time `supervisor` waits for a cancelled task to finish reaping & send `Complete`.
const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Relative file staged inside the per-task `0700` ephemeral home directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralFile {
    pub rel_path: String,
    pub content_b64: String,
}

impl EphemeralFile {
    pub fn from_bytes(rel_path: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            rel_path: rel_path.into(),
            content_b64: BASE64_STD.encode(bytes),
        }
    }

    pub fn decode_bytes(&self) -> Result<Vec<u8>> {
        BASE64_STD
            .decode(self.content_b64.as_bytes())
            .with_context(|| format!("decode base64 for ephemeral file '{}'", self.rel_path))
    }
}

/// Ephemeral single-vendor authentication staged ONLY for one CLI execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EphemeralVendorAuth {
    /// Stage single-vendor OAuth credential files (`0600`) inside the task's `0700` home dir.
    OAuth { files: Vec<EphemeralFile> },
    /// Inject a single vendor API key env var (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `GEMINI_API_KEY`).
    ApiKey { env_var: String, api_key: String },
}

/// Framed JSON RPC execution request sent by `supervisor` to `cli-runner` over `ctrl/exec.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    pub engine: AgentEngine,
    pub binary_path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_socket_path: Option<String>,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_auth: Option<EphemeralVendorAuth>,
    /// Non-secret per-task config files staged into `HOME` (e.g., `mcp.json`, `config.toml`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub home_files: Vec<EphemeralFile>,
    /// Non-secret extra env vars (still filtered by `is_forbidden_child_env`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_env: Vec<(String, String)>,
    /// Explicit outbound SNI proxy configuration (never inherited from ambient env).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_proxy: Option<SniProxyConfig>,
    /// When true, emit newline-delimited [`ExecStreamFrame::StdoutLine`] messages before `Complete`.
    #[serde(default)]
    pub stream: bool,
}

/// Framed JSON RPC execution response returned by `cli-runner` over `ctrl/exec.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Any OAuth credential files rotated by the CLI during execution (e.g. Codex `auth.json`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotated_auth_files: Vec<EphemeralFile>,
    /// Non-secret CLI-native model catalog entries harvested from `$HOME` before wiping `task_dir`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_models: Vec<DiscoveredCliModel>,
    /// Path of the ephemeral `/tmp/nano-task-<uuid>` directory that was created and deleted before responding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_task_dir: Option<String>,
}

/// Control frame sent by `supervisor` -> `cli-runner` over the persistent reverse connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecControlFrame {
    /// Dispatch a single serialized CLI execution request.
    Run {
        request_id: String,
        request: Box<ExecRequest>,
    },
    /// Cancel the active CLI execution matching `request_id`.
    Cancel { request_id: String },
}

/// Response/streaming frame sent by `cli-runner` -> `supervisor` over the persistent reverse connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecStreamFrame {
    StdoutLine {
        request_id: String,
        line: String,
    },
    Complete {
        request_id: String,
        response: ExecResponse,
    },
}

// ============================================================================
// Supervisor-owned control directory (0750), SO_PEERCRED, and PID-ns reaping
// ============================================================================

/// Return the current effective UID on Unix (`0` placeholder on non-Unix).
pub fn current_effective_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: geteuid(2) is always safe and has no preconditions.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Pure helper resolving the expected peer UID verified via `SO_PEERCRED`:
/// 1. Explicit `NANO_CLI_EXEC_EXPECTED_UID` override (if valid `u32`).
/// 2. Production `supervisor` (`UID 999`) expects `cli-runner` (`UID 1000`).
/// 3. Local dev / unit tests expect `current_euid`.
pub fn resolve_expected_peer_uid(env_override: Option<&str>, current_euid: u32) -> u32 {
    if let Some(raw) = env_override {
        if let Ok(uid) = raw.trim().parse::<u32>() {
            return uid;
        }
    }
    if current_euid == 999 {
        1000
    } else {
        current_euid
    }
}

/// Resolve the default expected peer UID from `NANO_CLI_EXEC_EXPECTED_UID` and `geteuid()`.
pub fn default_expected_peer_uid() -> u32 {
    let env_val = std::env::var(crate::CLI_EXEC_EXPECTED_UID_ENV).ok();
    resolve_expected_peer_uid(env_val.as_deref(), current_effective_uid())
}

/// Verify the connecting peer's effective UID via kernel socket credentials
/// (`SO_PEERCRED` on Linux, `getpeereid` on macOS/BSD).
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<u32> {
    #[cfg(unix)]
    {
        let cred = stream
            .peer_cred()
            .context("read UDS peer credentials (SO_PEERCRED)")?;
        let peer_uid = cred.uid();
        if peer_uid != expected_uid {
            anyhow::bail!(
                "rejecting UDS peer uid={peer_uid} (expected uid={expected_uid})"
            );
        }
        Ok(peer_uid)
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        Ok(expected_uid)
    }
}

/// Create or verify a supervisor-owned `0750` control directory (refusing symlinks or
/// foreign-owned directories so `cli-runner` UID 1000 can NEVER unlink/rebind sockets inside it).
pub fn ensure_supervisor_ctrl_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let my_uid = current_effective_uid();
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "refusing to use symlink as supervisor control directory: {}",
                        dir.display()
                    );
                }
                if !meta.is_dir() {
                    anyhow::bail!(
                        "supervisor control path exists and is not a directory: {}",
                        dir.display()
                    );
                }
                if meta.uid() != my_uid {
                    anyhow::bail!(
                        "refusing to bind in control directory {} owned by uid={} (expected supervisor uid={my_uid})",
                        dir.display(),
                        meta.uid()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(grandparent) = dir.parent() {
                    if !grandparent.as_os_str().is_empty() {
                        std::fs::create_dir_all(grandparent).with_context(|| {
                            format!("create runtime parent dir {}", grandparent.display())
                        })?;
                    }
                }
                std::fs::DirBuilder::new()
                    .mode(0o750)
                    .create(dir)
                    .with_context(|| format!("create 0750 ctrl dir {}", dir.display()))?;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("stat supervisor ctrl dir {}", dir.display()));
            }
        }

        // Explicitly enforce 0750 (overriding any permissive umask) and re-verify ownership.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
            .with_context(|| format!("chmod 0750 {}", dir.display()))?;
        let verified = std::fs::symlink_metadata(dir)
            .with_context(|| format!("re-verify ctrl dir {}", dir.display()))?;
        if verified.file_type().is_symlink() || !verified.is_dir() || verified.uid() != my_uid {
            anyhow::bail!(
                "supervisor ctrl dir {} failed ownership/type verification",
                dir.display()
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create ctrl dir {}", dir.display()))?;
        Ok(())
    }
}

/// Resolve the supervisor-owned `0750` `ctrl/` directory for a given `runtime_dir`
/// (used for per-sweep `shim-<sweep_id>.sock` alongside `exec.sock`).
pub fn ctrl_dir_for_runtime(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("ctrl")
}

/// Pure filter selecting every numeric process ID from a `/proc` directory listing that
/// must be `SIGKILL`ed after a CLI task completes inside `cli-runner`'s PID namespace:
/// selects EVERY valid numeric `pid > 1 && pid != self_pid`, excluding PID 1, `self_pid`,
/// non-numeric `/proc` entries, and zero/negative values.
pub fn reap_other_pids_from_proc_list<'a, I>(entries: I, self_pid: i32) -> Vec<i32>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut pids: Vec<i32> = entries
        .into_iter()
        .filter_map(|name| {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let pid = name.parse::<i32>().ok()?;
            (pid > 1 && pid != self_pid).then_some(pid)
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Returns true when full PID-namespace reaping should walk `/proc` and SIGKILL every
/// other PID (`pid > 1 && pid != getpid()`): active automatically when `exec-daemon`
/// runs as Linux container PID 1, or when `NANO_EXEC_DAEMON_REAP_PIDNS=true` on Linux.
pub fn should_reap_pidns() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getpid(2) is always safe and has no preconditions.
        if unsafe { libc::getpid() } == 1 {
            return true;
        }
        matches!(
            std::env::var("NANO_EXEC_DAEMON_REAP_PIDNS")
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes" | "on")
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn reap_zombies_nonblocking() {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid(-1, &mut status, WNOHANG) is safe and non-blocking.
        let rc = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if rc <= 0 {
            break;
        }
    }
}

/// Exit code used when `exec-daemon` (PID 1) fails to prove the PID namespace is clean after
/// a CLI task completes (fail-closed so Kubernetes/Compose restarts the container cleanly).
pub const EXEC_DAEMON_REAP_FAILED_EXIT_CODE: i32 = 79;

/// Maximum convergence iterations for the PID-namespace `kill(-1, SIGKILL)` reap loop.
#[cfg(target_os = "linux")]
const PIDNS_REAP_MAX_PASSES: usize = 50;

/// Pure helper checking whether a PID-namespace reap pass has converged (zero surviving processes
/// other than PID 1 and `self_pid`).
pub fn pidns_reap_converged<'a, I>(proc_entry_names: I, self_pid: i32) -> bool
where
    I: IntoIterator<Item = &'a str>,
{
    reap_other_pids_from_proc_list(proc_entry_names, self_pid).is_empty()
}

/// Reap EVERY other process in the container PID namespace (`pid > 1 && pid != getpid()`)
/// after a CLI task completes, ensuring ZERO `setsid()` / double-forked orphan children
/// or fork-and-exit loops can survive past task completion to observe future tasks'
/// credentials in `/tmp` or hijack reconnection.
///
/// When running as true Linux container PID 1 (`self_pid == 1`), calls atomic
/// `kill(-1, SIGKILL)` in a convergence loop until `/proc` contains ONLY PID 1. If the
/// loop does not converge (or `/proc` is unreadable), fails closed by terminating the
/// daemon (`exit(79)`) so the orchestrator restarts `cli-runner` cleanly.
///
/// Outside Linux PID 1 (and when `NANO_EXEC_DAEMON_REAP_PIDNS` is not set), this is a
/// safe no-op (the task's `ProcessGroupGuard` already reaped `-pgid`).
pub fn reap_all_other_processes_in_pidns() -> usize {
    #[cfg(target_os = "linux")]
    {
        if !should_reap_pidns() {
            return 0;
        }
        // SAFETY: getpid(2) is always safe.
        let self_pid = unsafe { libc::getpid() };
        let mut total_killed = 0usize;
        let mut converged = false;

        for pass in 0..PIDNS_REAP_MAX_PASSES {
            if self_pid == 1 {
                // Atomic kernel-wide broadcast SIGKILL to every process in our PID namespace
                // except PID 1 (`kill(-1, SIGKILL)` cannot be outrun by a fork-and-exit loop!).
                // SAFETY: `self_pid == 1` guarantees we are container PID 1 in our own PID ns.
                let rc = unsafe { libc::kill(-1, libc::SIGKILL) };
                if rc == 0 {
                    total_killed = total_killed.saturating_add(1);
                }
                reap_zombies_nonblocking();
            }

            let names: Vec<String> = match std::fs::read_dir("/proc") {
                Ok(rd) => rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect(),
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        self_pid,
                        "failed to read /proc during exec-daemon PID-namespace reap"
                    );
                    if self_pid == 1 {
                        std::process::exit(EXEC_DAEMON_REAP_FAILED_EXIT_CODE);
                    }
                    return total_killed;
                }
            };
            let pids =
                reap_other_pids_from_proc_list(names.iter().map(String::as_str), self_pid);
            if pids.is_empty() {
                reap_zombies_nonblocking();
                converged = true;
                break;
            }
            if self_pid != 1 {
                // Non-PID-1 explicit override (never call kill(-1, SIGKILL) outside PID 1).
                for pid in &pids {
                    // SAFETY: `reap_other_pids_from_proc_list` guarantees pid > 1 && pid != self_pid.
                    let rc = unsafe { libc::kill(*pid, libc::SIGKILL) };
                    if rc == 0 {
                        total_killed += 1;
                    }
                }
                reap_zombies_nonblocking();
            }
            if pass + 1 < PIDNS_REAP_MAX_PASSES {
                std::thread::sleep(Duration::from_millis(20));
                reap_zombies_nonblocking();
            }
        }

        if !converged {
            tracing::error!(
                self_pid,
                passes = PIDNS_REAP_MAX_PASSES,
                "exec-daemon PID-namespace reap did not converge; failing closed to protect future vendor credentials"
            );
            if self_pid == 1 {
                std::process::exit(EXEC_DAEMON_REAP_FAILED_EXIT_CODE);
            }
        } else if total_killed > 0 {
            tracing::warn!(
                killed = total_killed,
                "reaped surviving descendant/orphan process(es) in cli-runner PID namespace"
            );
        }
        total_killed
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// RAII guard guaranteeing PID-namespace reaping runs even if a task fails early.
struct PidNsReapGuard;

impl Drop for PidNsReapGuard {
    fn drop(&mut self) {
        let _ = reap_all_other_processes_in_pidns();
    }
}

// ============================================================================
// Supervisor-side ExecServer / ExecBroker (binds ctrl/exec.sock, pins 1 client)
// ============================================================================

/// Configuration for the supervisor-side `exec.sock` listener (`ExecServer`).
#[derive(Debug, Clone)]
pub struct ExecServerConfig {
    pub socket_path: PathBuf,
    /// Optional explicit peer UID for `SO_PEERCRED` verification.
    /// `None` resolves via [`default_expected_peer_uid`] (`1000` for UID `999`, else current UID).
    pub expected_peer_uid: Option<u32>,
}

impl ExecServerConfig {
    pub fn for_socket(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
        }
    }
}

impl Default for ExecServerConfig {
    fn default() -> Self {
        let socket_path = std::env::var(crate::CLI_EXEC_SOCKET_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(crate::DEFAULT_CLI_EXEC_SOCKET));
        Self::for_socket(socket_path)
    }
}

struct BrokerExecCommand {
    request: ExecRequest,
    cancel: Arc<AtomicBool>,
    line_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    resp_tx: oneshot::Sender<Result<ExecResponse>>,
}

struct PinnedConnection {
    id: u64,
    cmd_tx: mpsc::Sender<BrokerExecCommand>,
}

struct ExecBroker {
    socket_path: PathBuf,
    expected_peer_uid: u32,
    exec_lock: tokio::sync::Mutex<()>,
    active: Mutex<Option<PinnedConnection>>,
    connected_notify: Notify,
    next_conn_id: AtomicU64,
    rejected_connections: AtomicU64,
}

impl std::fmt::Debug for ExecBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecBroker")
            .field("socket_path", &self.socket_path)
            .field("expected_peer_uid", &self.expected_peer_uid)
            .field("daemon_connected", &self.is_daemon_connected())
            .field("rejected_connections", &self.rejected_connections())
            .finish()
    }
}

impl ExecBroker {
    fn new(socket_path: PathBuf, expected_peer_uid: u32) -> Self {
        Self {
            socket_path,
            expected_peer_uid,
            exec_lock: tokio::sync::Mutex::new(()),
            active: Mutex::new(None),
            connected_notify: Notify::new(),
            next_conn_id: AtomicU64::new(1),
            rejected_connections: AtomicU64::new(0),
        }
    }

    fn is_daemon_connected(&self) -> bool {
        let guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .is_some_and(|conn| !conn.cmd_tx.is_closed())
    }

    fn rejected_connections(&self) -> u64 {
        self.rejected_connections.load(Ordering::Relaxed)
    }

    fn current_sender(&self) -> Option<mpsc::Sender<BrokerExecCommand>> {
        let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref conn) = *guard {
            if !conn.cmd_tx.is_closed() {
                return Some(conn.cmd_tx.clone());
            }
            *guard = None;
        }
        None
    }

    async fn wait_for_sender(&self, max_wait: Duration) -> Result<mpsc::Sender<BrokerExecCommand>> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            // Register notification BEFORE checking `active` to prevent missed wakeups.
            let notified = self.connected_notify.notified();
            if let Some(tx) = self.current_sender() {
                return Ok(tx);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!(
                    "no cli-runner exec-daemon connected to supervisor UDS at {} after {:?}",
                    self.socket_path.display(),
                    max_wait
                );
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    fn try_accept_connection(self: &Arc<Self>, stream: UnixStream) {
        // 1. Verify kernel peer UID (`SO_PEERCRED` on Linux / `getpeereid` on Unix).
        if let Err(err) = verify_peer_uid(&stream, self.expected_peer_uid) {
            self.rejected_connections.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                socket = %self.socket_path.display(),
                error = %err,
                "rejected unauthorized UDS peer on exec.sock"
            );
            drop(stream);
            return;
        }

        // 2. Pin ONE active `exec-daemon` connection at a time!
        let (conn_id, cmd_rx) = {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ref existing) = *guard {
                if !existing.cmd_tx.is_closed() {
                    self.rejected_connections.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        socket = %self.socket_path.display(),
                        pinned_conn_id = existing.id,
                        "rejecting concurrent connection on exec.sock: trusted exec-daemon already pinned"
                    );
                    drop(stream);
                    return;
                }
            }
            let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
            let (cmd_tx, cmd_rx) = mpsc::channel(1);
            *guard = Some(PinnedConnection {
                id: conn_id,
                cmd_tx,
            });
            (conn_id, cmd_rx)
        };

        self.connected_notify.notify_waiters();
        tracing::info!(
            socket = %self.socket_path.display(),
            conn_id,
            expected_peer_uid = self.expected_peer_uid,
            "pinned trusted cli-runner exec-daemon reverse connection"
        );

        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            run_supervisor_conn_driver(conn_id, stream, cmd_rx, weak).await;
        });
    }

    fn clear_pinned(&self, conn_id: u64) {
        let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|c| c.id == conn_id) {
            *guard = None;
        }
    }

    async fn dispatch_exec<F>(
        &self,
        req: &ExecRequest,
        stream_mode: bool,
        cancel: Arc<AtomicBool>,
        mut on_line: Option<F>,
    ) -> Result<ExecResponse>
    where
        F: FnMut(Vec<u8>) -> bool,
    {
        // Serialize RPC execution across all supervisor callers so only ONE CLI task
        // runs in `cli-runner` at any instant.
        let _exec_guard = self.exec_lock.lock().await;

        let mut req_clone = req.clone();
        req_clone.stream = stream_mode;

        let connect_wait = DEFAULT_DAEMON_CONNECT_WAIT.min(
            Duration::from_millis(req_clone.timeout_ms.max(1_000)),
        );
        let connect_deadline = tokio::time::Instant::now() + connect_wait;

        let (line_rx, resp_rx) = loop {
            let remaining = connect_deadline.saturating_duration_since(tokio::time::Instant::now());
            let tx = self.wait_for_sender(remaining).await?;
            let (line_tx, line_rx) = if stream_mode {
                let (lt, lr) = mpsc::unbounded_channel();
                (Some(lt), Some(lr))
            } else {
                (None, None)
            };
            let (resp_tx, resp_rx) = oneshot::channel();
            let cmd = BrokerExecCommand {
                request: req_clone.clone(),
                cancel: Arc::clone(&cancel),
                line_tx,
                resp_tx,
            };
            match tx.send(cmd).await {
                Ok(()) => break (line_rx, resp_rx),
                Err(_) => {
                    // Pinned connection died right before dispatch; retry until connect_deadline.
                    if tokio::time::Instant::now() >= connect_deadline {
                        anyhow::bail!(
                            "cli-runner exec-daemon disconnected before request dispatch on {}",
                            self.socket_path.display()
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        };

        if let (Some(mut lr), Some(cb)) = (line_rx, on_line.as_mut()) {
            while let Some(bytes) = lr.recv().await {
                if !cb(bytes) {
                    cancel.store(true, Ordering::Relaxed);
                    drop(lr);
                    break;
                }
            }
        }

        resp_rx
            .await
            .context("cli-runner exec-daemon connection dropped before completion")?
    }
}

enum DaemonFrameEvent {
    Line(Vec<u8>),
    TooLong,
    Eof,
    Err(String),
}

async fn wait_line_tx_closed(tx: &Option<mpsc::UnboundedSender<Vec<u8>>>) {
    match tx {
        Some(sender) => sender.closed().await,
        None => std::future::pending::<()>().await,
    }
}

async fn run_supervisor_conn_driver(
    conn_id: u64,
    stream: UnixStream,
    mut cmd_rx: mpsc::Receiver<BrokerExecCommand>,
    broker_weak: Weak<ExecBroker>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let (frame_tx, mut frame_rx) = mpsc::channel::<DaemonFrameEvent>(64);

    // Dedicated cancel-safe reader task for frames arriving from `exec-daemon`.
    let reader_task = tokio::spawn(async move {
        let mut reader = BufReader::new(read_half);
        loop {
            match next_bounded_line(&mut reader, MAX_EXEC_RESPONSE_BYTES).await {
                Ok(BoundedLine::Line(bytes)) => {
                    if frame_tx.send(DaemonFrameEvent::Line(bytes)).await.is_err() {
                        break;
                    }
                }
                Ok(BoundedLine::TooLong) => {
                    let _ = frame_tx.send(DaemonFrameEvent::TooLong).await;
                    break;
                }
                Ok(BoundedLine::Eof) => {
                    let _ = frame_tx.send(DaemonFrameEvent::Eof).await;
                    break;
                }
                Err(e) => {
                    let _ = frame_tx.send(DaemonFrameEvent::Err(e.to_string())).await;
                    break;
                }
            }
        }
    });

    'conn: loop {
        // While IDLE, wait for either a supervisor command OR immediate disconnect detection.
        let cmd = tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(cmd) => cmd,
                    None => break 'conn,
                }
            }
            maybe_ev = frame_rx.recv() => {
                match maybe_ev {
                    Some(DaemonFrameEvent::Eof) | None => {
                        tracing::info!(conn_id, "pinned cli-runner exec-daemon disconnected");
                    }
                    Some(DaemonFrameEvent::Err(e)) => {
                        tracing::warn!(conn_id, error = %e, "pinned cli-runner exec-daemon read error while idle");
                    }
                    Some(DaemonFrameEvent::Line(_)) | Some(DaemonFrameEvent::TooLong) => {
                        tracing::warn!(conn_id, "unexpected unsolicited frame from idle exec-daemon; dropping connection");
                    }
                }
                break 'conn;
            }
        };

        let BrokerExecCommand {
            request,
            cancel,
            mut line_tx,
            mut resp_tx,
        } = cmd;

        let request_id = uuid::Uuid::now_v7().to_string();
        let run_frame = ExecControlFrame::Run {
            request_id: request_id.clone(),
            request: Box::new(request),
        };
        if let Err(err) = write_json_line(&mut write_half, &run_frame).await {
            let _ = resp_tx.send(Err(err.context("write exec request to cli-runner")));
            break 'conn;
        }

        let mut cancel_sent = false;
        let mut cancel_deadline: Option<tokio::time::Instant> = None;
        let mut check_tick = tokio::time::interval(Duration::from_millis(50));
        check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if !cancel_sent && cancel.load(Ordering::Relaxed) {
                cancel_sent = true;
                cancel_deadline = Some(tokio::time::Instant::now() + CANCEL_DRAIN_TIMEOUT);
                if let Err(err) = write_json_line(
                    &mut write_half,
                    &ExecControlFrame::Cancel {
                        request_id: request_id.clone(),
                    },
                )
                .await
                {
                    let _ = resp_tx.send(Err(err.context("write cancel frame to cli-runner")));
                    break 'conn;
                }
            }

            tokio::select! {
                _ = check_tick.tick() => {
                    if !cancel_sent && cancel.load(Ordering::Relaxed) {
                        cancel_sent = true;
                        cancel_deadline = Some(tokio::time::Instant::now() + CANCEL_DRAIN_TIMEOUT);
                        if let Err(err) = write_json_line(
                            &mut write_half,
                            &ExecControlFrame::Cancel {
                                request_id: request_id.clone(),
                            },
                        ).await {
                            let _ = resp_tx.send(Err(err.context("write cancel frame to cli-runner")));
                            break 'conn;
                        }
                    }
                }
                _ = wait_line_tx_closed(&line_tx), if !cancel_sent && line_tx.is_some() => {
                    line_tx = None;
                    cancel_sent = true;
                    cancel_deadline = Some(tokio::time::Instant::now() + CANCEL_DRAIN_TIMEOUT);
                    if let Err(err) = write_json_line(
                        &mut write_half,
                        &ExecControlFrame::Cancel {
                            request_id: request_id.clone(),
                        },
                    ).await {
                        let _ = resp_tx.send(Err(err.context("write cancel frame to cli-runner")));
                        break 'conn;
                    }
                }
                _ = resp_tx.closed(), if !cancel_sent => {
                    line_tx = None;
                    cancel_sent = true;
                    cancel_deadline = Some(tokio::time::Instant::now() + CANCEL_DRAIN_TIMEOUT);
                    if write_json_line(
                        &mut write_half,
                        &ExecControlFrame::Cancel {
                            request_id: request_id.clone(),
                        },
                    ).await.is_err() {
                        break 'conn;
                    }
                }
                _ = async {
                    if let Some(dl) = cancel_deadline {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if cancel_deadline.is_some() => {
                    let _ = resp_tx.send(Err(anyhow::anyhow!(
                        "cli-runner exec-daemon did not acknowledge cancellation within {:?}",
                        CANCEL_DRAIN_TIMEOUT
                    )));
                    break 'conn;
                }
                maybe_ev = frame_rx.recv() => {
                    match maybe_ev {
                        Some(DaemonFrameEvent::Line(bytes)) => {
                            let frame: ExecStreamFrame = match serde_json::from_slice(&bytes) {
                                Ok(f) => f,
                                Err(e) => {
                                    let _ = resp_tx.send(Err(anyhow::anyhow!(
                                        "decode exec-daemon stream frame: {e}"
                                    )));
                                    break 'conn;
                                }
                            };
                            match frame {
                                ExecStreamFrame::StdoutLine {
                                    request_id: fid,
                                    line,
                                } => {
                                    if fid != request_id {
                                        tracing::warn!(
                                            conn_id,
                                            got = %fid,
                                            expected = %request_id,
                                            "mismatched request_id from exec-daemon; dropping connection"
                                        );
                                        let _ = resp_tx.send(Err(anyhow::anyhow!(
                                            "protocol mismatch from exec-daemon"
                                        )));
                                        break 'conn;
                                    }
                                    if let Some(ref tx) = line_tx {
                                        if tx.send(line.into_bytes()).is_err() {
                                            line_tx = None;
                                            if !cancel_sent {
                                                cancel_sent = true;
                                                cancel_deadline = Some(
                                                    tokio::time::Instant::now()
                                                        + CANCEL_DRAIN_TIMEOUT,
                                                );
                                                if write_json_line(
                                                    &mut write_half,
                                                    &ExecControlFrame::Cancel {
                                                        request_id: request_id.clone(),
                                                    },
                                                )
                                                .await
                                                .is_err()
                                                {
                                                    let _ = resp_tx.send(Err(anyhow::anyhow!(
                                                        "failed to send cancel to exec-daemon"
                                                    )));
                                                    break 'conn;
                                                }
                                            }
                                        }
                                    }
                                }
                                ExecStreamFrame::Complete {
                                    request_id: fid,
                                    response,
                                } => {
                                    if fid != request_id {
                                        tracing::warn!(
                                            conn_id,
                                            got = %fid,
                                            expected = %request_id,
                                            "mismatched completion request_id from exec-daemon; dropping connection"
                                        );
                                        let _ = resp_tx.send(Err(anyhow::anyhow!(
                                            "protocol mismatch from exec-daemon"
                                        )));
                                        break 'conn;
                                    }
                                    drop(line_tx);
                                    let _ = resp_tx.send(Ok(response));
                                    break;
                                }
                            }
                        }
                        Some(DaemonFrameEvent::TooLong) => {
                            let _ = resp_tx.send(Err(anyhow::anyhow!(
                                "exec-daemon response frame exceeded maximum size"
                            )));
                            break 'conn;
                        }
                        Some(DaemonFrameEvent::Eof) | None => {
                            let _ = resp_tx.send(Err(anyhow::anyhow!(
                                "exec-daemon closed connection before completion frame"
                            )));
                            break 'conn;
                        }
                        Some(DaemonFrameEvent::Err(e)) => {
                            let _ = resp_tx.send(Err(anyhow::anyhow!(
                                "read from exec-daemon failed: {e}"
                            )));
                            break 'conn;
                        }
                    }
                }
            }
        }
    }

    reader_task.abort();
    if let Some(broker) = broker_weak.upgrade() {
        broker.clear_pinned(conn_id);
    }
}

/// Process-local registry mapping bound `exec.sock` paths to live supervisor `ExecBroker`s
/// so `ExecClient::new(path)` seamlessly dispatches over the active reverse listener.
fn broker_registry() -> &'static Mutex<HashMap<PathBuf, Weak<ExecBroker>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Weak<ExecBroker>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn canonical_socket_key(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let file_name = path.file_name()?;
    let canon_parent = std::fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(file_name))
}

fn register_broker(socket_path: &Path, broker: &Arc<ExecBroker>) {
    let mut map = broker_registry().lock().unwrap_or_else(|p| p.into_inner());
    map.insert(socket_path.to_path_buf(), Arc::downgrade(broker));
    if let Some(canon) = canonical_socket_key(socket_path) {
        if canon != socket_path {
            map.insert(canon, Arc::downgrade(broker));
        }
    }
}

fn unregister_broker(socket_path: &Path, broker: &Arc<ExecBroker>) {
    let mut map = broker_registry().lock().unwrap_or_else(|p| p.into_inner());
    let ptr = Arc::as_ptr(broker);
    let mut remove_if_same = |key: &Path| {
        if let Some(existing) = map.get(key) {
            if existing.as_ptr() == ptr || existing.strong_count() == 0 {
                map.remove(key);
            }
        }
    };
    remove_if_same(socket_path);
    if let Some(canon) = canonical_socket_key(socket_path) {
        remove_if_same(&canon);
    }
}

fn lookup_broker(socket_path: &Path) -> Option<Arc<ExecBroker>> {
    let map = broker_registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(b) = map.get(socket_path).and_then(Weak::upgrade) {
        return Some(b);
    }
    if let Some(canon) = canonical_socket_key(socket_path) {
        if let Some(b) = map.get(&canon).and_then(Weak::upgrade) {
            return Some(b);
        }
    }
    None
}

/// Running handle for the supervisor-side `exec.sock` listener (`0750` `ctrl/` dir, `0660` socket).
pub struct ExecServerHandle {
    socket_path: PathBuf,
    broker: Arc<ExecBroker>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ExecServerHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn client(&self) -> ExecClient {
        ExecClient {
            socket_path: self.socket_path.clone(),
            broker: Some(Arc::clone(&self.broker)),
        }
    }

    pub fn is_daemon_connected(&self) -> bool {
        self.broker.is_daemon_connected()
    }

    pub fn rejected_connections(&self) -> u64 {
        self.broker.rejected_connections()
    }

    pub async fn wait_for_daemon(&self, timeout: Duration) -> Result<()> {
        let _ = self.broker.wait_for_sender(timeout).await?;
        Ok(())
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        {
            let mut active = self.broker.active.lock().unwrap_or_else(|p| p.into_inner());
            *active = None;
        }
        unregister_broker(&self.socket_path, &self.broker);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for ExecServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        {
            let mut active = self.broker.active.lock().unwrap_or_else(|p| p.into_inner());
            *active = None;
        }
        unregister_broker(&self.socket_path, &self.broker);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Bind the supervisor-owned `/var/run/nano-worker/ctrl/exec.sock` listener (`ctrl/` mode `0750`,
/// `exec.sock` mode `0660`, `SO_PEERCRED` verified, single-client pinned).
pub fn spawn_exec_server(cfg: ExecServerConfig) -> Result<ExecServerHandle> {
    if let Some(parent) = cfg.socket_path.parent() {
        ensure_supervisor_ctrl_dir(parent)?;
    }
    if std::fs::symlink_metadata(&cfg.socket_path).is_ok() {
        let _ = std::fs::remove_file(&cfg.socket_path);
    }

    let listener = UnixListener::bind(&cfg.socket_path)
        .with_context(|| format!("bind supervisor exec UDS at {}", cfg.socket_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660))
            .with_context(|| format!("chmod 0660 {}", cfg.socket_path.display()))?;
    }

    let expected_uid = cfg
        .expected_peer_uid
        .unwrap_or_else(default_expected_peer_uid);
    let broker = Arc::new(ExecBroker::new(cfg.socket_path.clone(), expected_uid));
    register_broker(&cfg.socket_path, &broker);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let broker_for_task = Arc::clone(&broker);
    let sock_for_log = cfg.socket_path.clone();

    tracing::info!(
        socket = %sock_for_log.display(),
        expected_peer_uid = expected_uid,
        "supervisor exec server listening (0750 ctrl dir, 0660 socket, single-client pin)"
    );

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _addr)) => {
                            broker_for_task.try_accept_connection(stream);
                        }
                        Err(e) => {
                            tracing::warn!(
                                socket = %sock_for_log.display(),
                                error = %e,
                                "supervisor exec UDS accept failed"
                            );
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(ExecServerHandle {
        socket_path: cfg.socket_path,
        broker,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

/// Supervisor-side client dispatching CLI executions to the pinned `cli-runner` reverse connection.
#[derive(Debug, Clone)]
pub struct ExecClient {
    socket_path: PathBuf,
    broker: Option<Arc<ExecBroker>>,
}

impl ExecClient {
    pub fn new(socket_path: PathBuf) -> Self {
        let broker = lookup_broker(&socket_path);
        Self {
            socket_path,
            broker,
        }
    }

    pub fn from_env() -> Option<Self> {
        std::env::var(crate::CLI_EXEC_SOCKET_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|p| Self::new(PathBuf::from(p)))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn resolve_broker(&self) -> Result<Arc<ExecBroker>> {
        if let Some(ref b) = self.broker {
            return Ok(Arc::clone(b));
        }
        lookup_broker(&self.socket_path).ok_or_else(|| {
            anyhow::anyhow!(
                "no active supervisor ExecServer bound at {} (supervisor must bind ctrl/exec.sock first)",
                self.socket_path.display()
            )
        })
    }

    /// Execute a request and wait for its single framed [`ExecResponse`].
    pub async fn exec(&self, req: &ExecRequest) -> Result<ExecResponse> {
        let broker = self.resolve_broker()?;
        let cancel = Arc::new(AtomicBool::new(false));
        broker
            .dispatch_exec::<fn(Vec<u8>) -> bool>(req, false, cancel, None)
            .await
    }

    /// Execute a request in streaming mode, invoking `on_line` for every stdout line
    /// as soon as `cli-runner` produces it. Returning `false` from `on_line` or setting
    /// `cancel` immediately sends `ExecControlFrame::Cancel` to `exec-daemon` so the
    /// remote process group + PID namespace are reaped and the ephemeral task dir is wiped.
    pub async fn exec_streaming<F>(
        &self,
        req: &ExecRequest,
        cancel: Arc<AtomicBool>,
        on_line: F,
    ) -> Result<ExecResponse>
    where
        F: FnMut(Vec<u8>) -> bool,
    {
        let broker = self.resolve_broker()?;
        broker
            .dispatch_exec(req, true, cancel, Some(on_line))
            .await
    }
}

// ============================================================================
// cli-runner ExecDaemon (connects OUTBOUND to supervisor's ctrl/exec.sock)
// ============================================================================

/// Configuration for `nano-agent-worker exec-daemon` (`cli-runner`).
#[derive(Debug, Clone)]
pub struct ExecDaemonConfig {
    /// Supervisor-owned Unix domain socket path to dial outbound (`/var/run/nano-worker/ctrl/exec.sock`).
    pub socket_path: PathBuf,
    pub require_sandbox: bool,
    /// Secret directories that MUST NOT exist in `cli-runner`'s mount namespace.
    pub forbidden_secret_dirs: Vec<PathBuf>,
    /// Root directory for per-task ephemeral `nano-task-<uuid>` dirs (defaults to `/tmp`).
    pub task_tmp_root: PathBuf,
}

impl Default for ExecDaemonConfig {
    fn default() -> Self {
        let socket_path = std::env::var(crate::CLI_EXEC_SOCKET_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(crate::DEFAULT_CLI_EXEC_SOCKET));
        let task_tmp_root = std::env::var("NANO_EXEC_TMP_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        Self {
            socket_path,
            require_sandbox: crate::sandbox::require_sandbox_from_env(),
            forbidden_secret_dirs: FORBIDDEN_EXEC_DAEMON_SECRET_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            task_tmp_root,
        }
    }
}

/// Startup failure for `exec-daemon`.
#[derive(Debug)]
pub enum ExecDaemonError {
    PostureFailed {
        report: Option<EnclavePostureReport>,
        secret_violations: Vec<String>,
    },
    Runtime(anyhow::Error),
}

impl std::fmt::Display for ExecDaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecDaemonError::PostureFailed {
                report,
                secret_violations,
            } => {
                write!(f, "exec-daemon posture/secret isolation check failed")?;
                if !secret_violations.is_empty() {
                    write!(f, "; secret violations: {}", secret_violations.join("; "))?;
                }
                if let Some(r) = report {
                    if !r.violations.is_empty() {
                        write!(f, "; enclave violations: {}", r.violations.join("; "))?;
                    }
                }
                Ok(())
            }
            ExecDaemonError::Runtime(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ExecDaemonError {}

/// Running handle for an outbound-connecting `exec-daemon` (`cli-runner`).
/// Note: `exec-daemon` NEVER owns or removes `exec.sock` — `supervisor` owns `ctrl/exec.sock`!
pub struct ExecDaemonHandle {
    socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ExecDaemonHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ExecDaemonHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Validate `exec-daemon` startup security posture and spawn its outbound reverse-connection loop.
pub async fn spawn_exec_daemon(
    cfg: ExecDaemonConfig,
) -> std::result::Result<ExecDaemonHandle, ExecDaemonError> {
    if let Err(err) = disable_core_dumps_and_ptrace() {
        tracing::warn!(error = %err, "prctl(PR_SET_DUMPABLE, 0) failed in exec-daemon");
    }

    // 1. Verify ZERO supervisor secret mounts/dirs and ZERO credential env vars exist in cli-runner!
    let forbidden_refs: Vec<&Path> = cfg
        .forbidden_secret_dirs
        .iter()
        .map(PathBuf::as_path)
        .collect();
    let proc_mounts = std::fs::read_to_string("/proc/self/mounts").ok();
    let proc_mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    let env_snapshot: BTreeMap<String, String> = std::env::vars().collect();
    let secret_violations = check_exec_daemon_secret_isolation(
        &forbidden_refs,
        proc_mounts.as_deref(),
        proc_mountinfo.as_deref(),
        &env_snapshot,
    );

    // 2. Verify kernel sandbox posture when require_sandbox=true
    let posture_res = verify_enclave_posture(cfg.require_sandbox).await;
    match (&posture_res, secret_violations.is_empty()) {
        (Err(report), _) => {
            return Err(ExecDaemonError::PostureFailed {
                report: Some(report.clone()),
                secret_violations,
            });
        }
        (Ok(report), false) if cfg.require_sandbox => {
            return Err(ExecDaemonError::PostureFailed {
                report: Some(report.clone()),
                secret_violations,
            });
        }
        (Ok(report), false) => {
            tracing::warn!(
                violations = ?secret_violations,
                runtime = %report.sandbox_runtime,
                "NANO_AGENT_REQUIRE_SANDBOX=false: continuing exec-daemon with secret-isolation warnings"
            );
        }
        (Ok(report), true) => {
            if !report.ok {
                tracing::warn!(
                    runtime = %report.sandbox_runtime,
                    violations = ?report.violations,
                    "NANO_AGENT_REQUIRE_SANDBOX=false: continuing exec-daemon with posture warnings"
                );
            } else {
                tracing::info!(
                    runtime = %report.sandbox_runtime,
                    "exec-daemon enclave posture and zero-secret mount verification passed"
                );
            }
        }
    }

    // 3. Connect OUTBOUND to supervisor's `/var/run/nano-worker/ctrl/exec.sock` (never bind or create ctrl/).
    let socket_path = cfg.socket_path.clone();
    let task_tmp_root = Arc::new(cfg.task_tmp_root);
    let task_lock = Arc::new(tokio::sync::Mutex::new(()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tracing::info!(
        socket = %socket_path.display(),
        pid_ns_reap = should_reap_pidns(),
        "cli-runner exec-daemon starting outbound reverse connection loop"
    );

    let sock_for_task = socket_path.clone();
    let join_handle = tokio::spawn(async move {
        exec_daemon_connect_loop(sock_for_task, task_tmp_root, task_lock, shutdown_rx).await;
    });

    Ok(ExecDaemonHandle {
        socket_path,
        shutdown_tx,
        join_handle: Some(join_handle),
    })
}

/// Run `exec-daemon` until SIGINT/SIGTERM.
pub async fn run_exec_daemon(cfg: ExecDaemonConfig) -> std::result::Result<(), ExecDaemonError> {
    let handle = spawn_exec_daemon(cfg).await?;
    wait_for_shutdown_signal().await;
    handle.shutdown().await;
    Ok(())
}

async fn exec_daemon_connect_loop(
    socket_path: PathBuf,
    task_tmp_root: Arc<PathBuf>,
    task_lock: Arc<tokio::sync::Mutex<()>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_millis(50);
    let max_backoff = Duration::from_millis(500);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let connect_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = UnixStream::connect(&socket_path) => res,
        };

        match connect_res {
            Ok(stream) => {
                backoff = Duration::from_millis(50);
                tracing::info!(
                    socket = %socket_path.display(),
                    "cli-runner exec-daemon connected outbound to supervisor"
                );
                serve_reverse_connection(stream, &task_tmp_root, &task_lock, &mut shutdown_rx)
                    .await;
                if *shutdown_rx.borrow() {
                    break;
                }
                tracing::info!(
                    socket = %socket_path.display(),
                    "supervisor reverse connection closed; reconnecting"
                );
            }
            Err(err) => {
                tracing::debug!(
                    socket = %socket_path.display(),
                    error = %err,
                    retry_ms = backoff.as_millis() as u64,
                    "waiting for supervisor ctrl/exec.sock"
                );
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

enum PeerControlEvent {
    Frame(ExecControlFrame),
    Invalid(String),
    Disconnected,
}

async fn serve_reverse_connection(
    stream: UnixStream,
    task_tmp_root: &Path,
    task_lock: &Arc<tokio::sync::Mutex<()>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PeerControlEvent>(16);

    // Dedicated cancel-safe reader task for supervisor control frames.
    let reader_task = tokio::spawn(async move {
        let mut reader = BufReader::new(read_half);
        loop {
            match next_bounded_line(&mut reader, MAX_EXEC_REQUEST_BYTES).await {
                Ok(BoundedLine::Eof) => {
                    let _ = ctrl_tx.send(PeerControlEvent::Disconnected).await;
                    break;
                }
                Ok(BoundedLine::TooLong) => {
                    let _ = ctrl_tx
                        .send(PeerControlEvent::Invalid(
                            "exec request exceeded maximum frame size".to_string(),
                        ))
                        .await;
                    break;
                }
                Ok(BoundedLine::Line(bytes)) => match serde_json::from_slice::<ExecControlFrame>(&bytes) {
                    Ok(frame) => {
                        if ctrl_tx.send(PeerControlEvent::Frame(frame)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = ctrl_tx
                            .send(PeerControlEvent::Invalid(format!(
                                "invalid exec control frame JSON: {e}"
                            )))
                            .await;
                        break;
                    }
                },
                Err(_) => {
                    let _ = ctrl_tx.send(PeerControlEvent::Disconnected).await;
                    break;
                }
            }
        }
    });

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let ev = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            maybe_ev = ctrl_rx.recv() => maybe_ev,
        };

        match ev {
            Some(PeerControlEvent::Frame(ExecControlFrame::Run {
                request_id,
                request,
            })) => {
                // Serialize every task strictly one-at-a-time so two vendors' credentials
                // NEVER coexist in `/tmp` even briefly!
                let _task_guard = task_lock.lock().await;
                let (resp, peer_broken) = execute_request(
                    &request_id,
                    *request,
                    task_tmp_root,
                    &mut ctrl_rx,
                    &mut write_half,
                    shutdown_rx,
                )
                .await;

                if peer_broken {
                    break;
                }
                if write_json_line(
                    &mut write_half,
                    &ExecStreamFrame::Complete {
                        request_id,
                        response: resp,
                    },
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            Some(PeerControlEvent::Frame(ExecControlFrame::Cancel { .. })) => {
                // Stale cancel for an already-completed request; ignore harmlessly.
            }
            Some(PeerControlEvent::Invalid(msg)) => {
                tracing::warn!(error = %msg, "invalid frame on supervisor connection; reconnecting");
                break;
            }
            Some(PeerControlEvent::Disconnected) | None => {
                break;
            }
        }
    }

    reader_task.abort();
}

/// RAII `0700` ephemeral per-task workspace under `/tmp/nano-task-<uuid>`.
/// Immediately deleted on normal exit, error, timeout, cancel, or drop!
struct EphemeralTaskDir {
    root: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    cwd: PathBuf,
}

impl EphemeralTaskDir {
    fn create(base_root: &Path) -> Result<Self> {
        std::fs::create_dir_all(base_root)
            .with_context(|| format!("create task tmp root {}", base_root.display()))?;
        let root = base_root.join(format!("nano-task-{}", uuid::Uuid::now_v7()));
        create_dir_0700(&root)?;
        let home = root.join("home");
        let tmp = root.join("tmp");
        let cwd = root.join("cwd");
        create_dir_0700(&home)?;
        create_dir_0700(&tmp)?;
        create_dir_0700(&cwd)?;
        create_dir_0700(&home.join(".config"))?;
        create_dir_0700(&tmp.join("cache"))?;
        Ok(Self {
            root,
            home,
            tmp,
            cwd,
        })
    }
}

impl Drop for EphemeralTaskDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn create_dir_0700(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("create 0700 dir {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
            .with_context(|| format!("create dir {}", path.display()))?;
    }
    Ok(())
}

fn safe_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        anyhow::bail!("ephemeral file path must be non-empty and free of NUL bytes");
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        anyhow::bail!("ephemeral file path must be relative: '{rel}'");
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => anyhow::bail!("ephemeral file path contains forbidden traversal: '{rel}'"),
        }
    }
    if clean.as_os_str().is_empty() {
        anyhow::bail!("ephemeral file path resolves to empty path: '{rel}'");
    }
    Ok(clean)
}

async fn write_json_line<W: tokio::io::AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    val: &T,
) -> Result<()> {
    let mut buf = serde_json::to_vec(val)?;
    buf.push(b'\n');
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

enum ChildStdoutEvent {
    Line(Vec<u8>),
    TooLong,
    Eof,
    Err(String),
}

async fn execute_request<W>(
    request_id: &str,
    req: ExecRequest,
    task_tmp_root: &Path,
    ctrl_rx: &mut mpsc::Receiver<PeerControlEvent>,
    peer_writer: &mut W,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> (ExecResponse, bool)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut ephemeral_dir_record: Option<String> = None;
    let mut peer_broken = false;

    // Ensures PID-namespace reaping ALWAYS runs before returning even on early error.
    let _pidns_guard = PidNsReapGuard;

    // Inner scope guarantees `task_dir` is dropped (and `/tmp/nano-task-<uuid>` deleted!)
    // AND all stray processes in the PID namespace are SIGKILLed BEFORE responding!
    let outcome: Result<ExecResponse> = async {
        // Defense-in-depth: validate single-vendor API key matches the requested engine.
        if let Some(EphemeralVendorAuth::ApiKey { ref env_var, .. }) = req.active_auth {
            let expected = req.engine.vendor_api_key_env();
            if env_var != expected {
                anyhow::bail!(
                    "refusing cross-vendor API key env_var '{env_var}' for engine '{}' (expected '{expected}')",
                    req.engine.id()
                );
            }
        }

        let task_dir = EphemeralTaskDir::create(task_tmp_root)?;
        let task_root_str = task_dir.root.to_string_lossy().to_string();
        ephemeral_dir_record = Some(task_root_str.clone());

        // Stage ONLY this task's active vendor auth first!
        let mut initial_codex_auth: Option<Vec<u8>> = None;
        let mut api_key_to_inject: Option<(String, String)> = None;
        match &req.active_auth {
            Some(EphemeralVendorAuth::OAuth { files }) => {
                for file in files {
                    let rel = safe_relative_path(&file.rel_path)?;
                    let bytes = file.decode_bytes()?;
                    if req.engine == AgentEngine::Codex && rel == Path::new("auth.json") {
                        initial_codex_auth = Some(bytes.clone());
                    }
                    let dst = task_dir.home.join(rel);
                    write_secret_file_atomic(&dst, &bytes)?;
                }
            }
            Some(EphemeralVendorAuth::ApiKey { env_var, api_key }) => {
                api_key_to_inject = Some((env_var.clone(), api_key.clone()));
            }
            None => {}
        }

        // Stage non-secret per-task config files AFTER active auth so supervisor-managed
        // files (e.g. `.claude/settings.json` for `/model` selection, `.gemini/settings.json`,
        // `mcp.json`, `config.toml`) always win over any stale settings file in mounted OAuth dirs.
        for file in &req.home_files {
            let rel = safe_relative_path(&file.rel_path)?;
            let bytes = file.decode_bytes()?;
            let dst = task_dir.home.join(rel);
            write_secret_file_atomic(&dst, &bytes)?;
        }

        let home_str = task_dir.home.to_string_lossy().to_string();
        let tmp_str = task_dir.tmp.to_string_lossy().to_string();
        let xdg_config_str = task_dir.home.join(".config").to_string_lossy().to_string();
        let xdg_cache_str = task_dir.tmp.join("cache").to_string_lossy().to_string();

        // Rewrite `{{TASK_HOME}}` and `{{TASK_TMP}}` placeholders inside args.
        let resolved_args: Vec<String> = req
            .args
            .iter()
            .map(|a| {
                a.replace(TASK_HOME_PLACEHOLDER, &home_str)
                    .replace(TASK_TMP_PLACEHOLDER, &tmp_str)
            })
            .collect();

        let effective_cwd = req
            .cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| task_dir.cwd.clone());

        let mut cmd = tokio::process::Command::new(&req.binary_path);
        cmd.current_dir(&effective_cwd)
            .args(&resolved_args)
            .stdin(if req.prompt.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let mut extra_owned: Vec<(String, String)> = vec![
            ("HOME".to_string(), home_str.clone()),
            ("TMPDIR".to_string(), tmp_str.clone()),
            ("XDG_CONFIG_HOME".to_string(), xdg_config_str),
            ("XDG_CACHE_HOME".to_string(), xdg_cache_str),
        ];
        if std::env::var_os("PATH").is_none() {
            extra_owned.push((
                "PATH".to_string(),
                "/var/lib/nano-worker/cli-current:/usr/local/bin:/usr/bin:/bin".to_string(),
            ));
        }
        if req.engine == AgentEngine::Codex {
            extra_owned.push(("CODEX_HOME".to_string(), home_str.clone()));
        }
        if let Some(ref sock) = req.shim_socket_path {
            let trimmed = sock.trim();
            if !trimmed.is_empty() {
                extra_owned.push((SHIM_SOCK_ENV.to_string(), trimmed.to_string()));
                extra_owned.push((SHIM_SOCKET_ENV.to_string(), trimmed.to_string()));
            }
        }
        for (k, v) in &req.extra_env {
            extra_owned.push((k.clone(), v.clone()));
        }
        let extra_refs: Vec<(&str, &str)> = extra_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        scrub_child_env(&mut cmd, &extra_refs, req.sni_proxy.as_ref());
        if let Some((ref env_var, ref api_key)) = api_key_to_inject {
            inject_scoped_engine_api_key(&mut cmd, AuthMode::ApiKey, env_var, Some(api_key));
        }
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {} CLI at {}", req.engine.id(), req.binary_path))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        if let Some(prompt_text) = req.prompt.as_deref() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(prompt_text.as_bytes()).await;
                let _ = stdin.shutdown().await;
            }
        }

        let stdout = child.stdout.take().context("child stdout missing")?;
        let stderr_handle = spawn_bounded_stderr(child.stderr.take());

        // Dedicated cancel-safe stdout reader task.
        let (stdout_tx, mut stdout_rx) = mpsc::channel::<ChildStdoutEvent>(64);
        let stdout_task = tokio::spawn(async move {
            let mut stdout_reader = BufReader::new(stdout);
            loop {
                match next_bounded_line(&mut stdout_reader, MAX_EVENT_LINE_BYTES).await {
                    Ok(BoundedLine::Eof) => {
                        let _ = stdout_tx.send(ChildStdoutEvent::Eof).await;
                        break;
                    }
                    Ok(BoundedLine::TooLong) => {
                        if stdout_tx.send(ChildStdoutEvent::TooLong).await.is_err() {
                            break;
                        }
                    }
                    Ok(BoundedLine::Line(bytes)) => {
                        if stdout_tx.send(ChildStdoutEvent::Line(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = stdout_tx.send(ChildStdoutEvent::Err(e.to_string())).await;
                        break;
                    }
                }
            }
        });

        let mut byte_budget = StreamByteBudget::default();
        let mut collected_stdout = String::new();

        let timeout = Duration::from_millis(req.timeout_ms.max(100));
        let deadline = tokio::time::Instant::now() + timeout;
        let mut timed_out = false;
        let mut cancelled_by_peer = false;
        let mut stream_err: Option<String> = None;

        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    timed_out = true;
                    break;
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        cancelled_by_peer = true;
                        peer_broken = true;
                        break;
                    }
                }
                ctrl_ev = ctrl_rx.recv() => {
                    match ctrl_ev {
                        Some(PeerControlEvent::Frame(ExecControlFrame::Cancel { request_id: cid })) => {
                            if cid == request_id {
                                cancelled_by_peer = true;
                                break;
                            }
                        }
                        Some(PeerControlEvent::Frame(ExecControlFrame::Run { .. })) => {
                            tracing::warn!("unexpected pipelined Run frame while task in flight; resetting connection");
                            cancelled_by_peer = true;
                            peer_broken = true;
                            break;
                        }
                        Some(PeerControlEvent::Invalid(_))
                        | Some(PeerControlEvent::Disconnected)
                        | None => {
                            cancelled_by_peer = true;
                            peer_broken = true;
                            break;
                        }
                    }
                }
                ev = stdout_rx.recv() => {
                    match ev {
                        Some(ChildStdoutEvent::Eof) | None => break,
                        Some(ChildStdoutEvent::TooLong) => {
                            tracing::warn!(engine = %req.engine, "CLI stdout line exceeded 8 MiB limit; skipping");
                            continue;
                        }
                        Some(ChildStdoutEvent::Err(e)) => {
                            stream_err = Some(format!("read child stdout: {e}"));
                            break;
                        }
                        Some(ChildStdoutEvent::Line(bytes)) => {
                            if byte_budget.record(bytes.len()).is_err() {
                                stream_err = Some("CLI stdout exceeded 64 MiB stream budget".to_string());
                                break;
                            }
                            let line_str = String::from_utf8_lossy(&bytes).to_string();
                            if req.stream {
                                if write_json_line(
                                    peer_writer,
                                    &ExecStreamFrame::StdoutLine {
                                        request_id: request_id.to_string(),
                                        line: line_str,
                                    },
                                ).await.is_err() {
                                    cancelled_by_peer = true;
                                    peer_broken = true;
                                    break;
                                }
                            } else {
                                if !collected_stdout.is_empty() {
                                    collected_stdout.push('\n');
                                }
                                collected_stdout.push_str(&line_str);
                            }
                        }
                    }
                }
            }
        }

        stdout_task.abort();

        let exit_code = if timed_out || cancelled_by_peer || stream_err.is_some() {
            guard
                .terminate_gracefully(
                    &mut child,
                    Duration::from_millis(300),
                    Duration::from_secs(1),
                )
                .await;
            None
        } else {
            match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
                Ok(Ok(status)) => {
                    guard.kill_now();
                    guard.disarm();
                    status.code()
                }
                _ => {
                    guard
                        .terminate_gracefully(
                            &mut child,
                            Duration::from_millis(300),
                            Duration::from_secs(1),
                        )
                        .await;
                    timed_out = true;
                    None
                }
            }
        };

        // Reap EVERY surviving process in the container PID namespace (`setsid` / double-fork
        // orphans) BEFORE reading rotated auth or wiping `/tmp/nano-task-<uuid>` so no rogue
        // background child can outlive this task or race cleanup!
        let _ = reap_all_other_processes_in_pidns();

        // Capture any rotated Codex `auth.json` BEFORE dropping/deleting `task_dir`.
        let mut rotated_auth_files = Vec::new();
        if req.engine == AgentEngine::Codex {
            let codex_auth_path = task_dir.home.join("auth.json");
            if let Ok(new_bytes) = std::fs::read(&codex_auth_path) {
                if !new_bytes.is_empty()
                    && initial_codex_auth.as_deref() != Some(new_bytes.as_slice())
                {
                    rotated_auth_files.push(EphemeralFile::from_bytes("auth.json", &new_bytes));
                }
            }
        }

        // Harvest non-secret CLI-native model catalog caches (`$HOME/.claude/cache/model-catalog/*-cc.json`
        // for Claude Code, `$CODEX_HOME/models_cache.json` for Codex CLI) BEFORE wiping `task_dir`,
        // redacting any secrets (including the active vendor API key) before returning to supervisor.
        let active_key_ref: Vec<&str> = match req.active_auth.as_ref() {
            Some(EphemeralVendorAuth::ApiKey { api_key, .. }) => vec![api_key.as_str()],
            _ => Vec::new(),
        };
        let discovered_models = redact_discovered_models(
            harvest_cli_models_from_home(req.engine, &task_dir.home),
            &active_key_ref,
        );

        // Immediately wipe the ephemeral task dir BEFORE returning the response!
        drop(task_dir);

        let stderr_text = stderr_handle.await.unwrap_or_default();
        let error = if timed_out {
            Some(format!(
                "{} timed out after {}ms",
                req.engine.id(),
                req.timeout_ms
            ))
        } else if cancelled_by_peer {
            Some("cancelled".to_string())
        } else {
            stream_err
        };

        let ok = error.is_none() && exit_code == Some(0);
        Ok(ExecResponse {
            ok,
            exit_code,
            stdout: collected_stdout,
            stderr: stderr_text,
            timed_out,
            error,
            rotated_auth_files,
            discovered_models,
            ephemeral_task_dir: Some(task_root_str),
        })
    }
    .await;

    let resp = match outcome {
        Ok(resp) => resp,
        Err(err) => ExecResponse {
            ok: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            error: Some(err.to_string()),
            rotated_auth_files: Vec::new(),
            discovered_models: Vec::new(),
            ephemeral_task_dir: ephemeral_dir_record,
        },
    };

    (resp, peer_broken)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
