// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dual-mode enclave daemon orchestrating:
//! 1. Internal OpenAI-compatible AI Bridge (`--bridge-listen 0.0.0.0:8090`, enabled by default)
//! 2. Autonomous Multi-Turn Hunt Runner Loop (enabled whenever `NANO_API_URL` + `NANO_RUNNER_ID` + runner token are configured)
//! 3. Periodic auth refresh sync & canary `--probe` health loop.

pub mod client;
pub mod sweep;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;

use crate::adapters::AdapterConfig;
use crate::bridge::{build_bridge_router, BridgeState};
use crate::exec_daemon::{spawn_exec_server, ExecServerConfig};
use crate::lifecycle::probe::{spawn_periodic_probe_loop, DEFAULT_PROBE_INTERVAL, DEFAULT_PROBE_TIMEOUT};
use crate::lifecycle::{AuthStatus, EngineHealthState};
use crate::sandbox::{
    disable_core_dumps_and_ptrace, verify_enclave_posture, AuthMode, EnclavePostureReport,
};
use crate::worker::client::{HeartbeatPayload, NanoApiClient};
use crate::worker::sweep::execute_claimed_sweep;

/// Load the hunt runner bearer token, preferring mounted secret files FIRST
/// (`/var/run/nano-worker-secrets/runner_token`) and falling back to env vars
/// ONLY when the secret file does not exist (local dev/tests).
pub fn load_runner_token() -> Option<String> {
    let secrets_dir = std::env::var("NANO_WORKER_SECRETS_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::DEFAULT_SECRETS_DIR.to_string());
    for candidate in [
        Path::new(&secrets_dir).join("runner_token"),
        PathBuf::from(crate::DEFAULT_RUNNER_TOKEN_FILE),
    ] {
        if let Ok(raw) = std::fs::read_to_string(&candidate) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    for var in [
        "NANO_AGENT_WORKER_RUNNER_TOKEN",
        "NANO_WORKER_TOKEN",
        "NANO_RUNNER_TOKEN",
    ] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Load the hunt runner ID, preferring mounted secret files FIRST
/// (`/var/run/nano-worker-secrets/runner_id`) and falling back to `NANO_RUNNER_ID`.
pub fn load_runner_id() -> Option<String> {
    let secrets_dir = std::env::var("NANO_WORKER_SECRETS_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::DEFAULT_SECRETS_DIR.to_string());
    for candidate in [
        Path::new(&secrets_dir).join("runner_id"),
        PathBuf::from(crate::DEFAULT_RUNNER_ID_FILE),
    ] {
        if let Ok(raw) = std::fs::read_to_string(&candidate) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    std::env::var("NANO_RUNNER_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

const HEARTBEAT_EVERY: Duration = Duration::from_secs(60);
const CLAIM_TICK: Duration = Duration::from_secs(15);
const DEFAULT_LEASE_SECONDS: i64 = 1800;

/// Configuration for `nano-agent-worker serve`.
#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub require_sandbox: bool,
    pub bridge_listen: Option<SocketAddr>,
    pub bridge_token: Option<String>,
    pub bridge_max_concurrency: usize,
    pub bridge_timeout: Duration,
    pub engine_order: Vec<crate::adapters::AgentEngine>,
    pub failover_enabled: bool,
    pub probe_interval: Duration,
    pub probe_timeout: Duration,
    pub adapter_config: AdapterConfig,
    pub runtime_dir: PathBuf,
    pub shim_bin_path: PathBuf,
    /// Autonomous hunt runner settings (enabled when all three are present).
    pub nano_api_url: Option<String>,
    pub runner_id: Option<String>,
    pub runner_token: Option<String>,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            require_sandbox: crate::sandbox::require_sandbox_from_env(),
            bridge_listen: Some(
                crate::bridge::DEFAULT_BRIDGE_LISTEN
                    .parse()
                    .expect("static bridge listen addr"),
            ),
            bridge_token: crate::bridge::load_bridge_token(),
            bridge_max_concurrency: crate::bridge::DEFAULT_BRIDGE_MAX_CONCURRENCY,
            bridge_timeout: Duration::from_secs(crate::bridge::DEFAULT_BRIDGE_TIMEOUT_SECS),
            engine_order: crate::adapters::parse_engine_order(
                std::env::var("NANO_AGENT_ENGINE_ORDER").ok().as_deref(),
            ),
            failover_enabled: std::env::var("NANO_AGENT_FAILOVER_ENABLED")
                .ok()
                .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
                .unwrap_or(true),
            probe_interval: std::env::var("NANO_AGENT_PROBE_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_PROBE_INTERVAL),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            adapter_config: AdapterConfig::default(),
            runtime_dir: PathBuf::from(crate::DEFAULT_RUNTIME_DIR),
            shim_bin_path: resolve_default_shim_bin(),
            nano_api_url: std::env::var("NANO_API_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            runner_id: load_runner_id(),
            runner_token: load_runner_token(),
        }
    }
}

fn resolve_default_shim_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("NANO_SHIM_BIN") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit.trim());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("nano-shim");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from("nano-shim")
}

/// Startup outcome: either enclave posture failed closed (caller should exit code `78`),
/// or daemon ran cleanly to shutdown.
#[derive(Debug)]
pub enum ServeError {
    EnclavePostureFailed(EnclavePostureReport),
    Runtime(anyhow::Error),
}

/// Start the dual-mode `nano-agent-worker` enclave daemon (`supervisor`).
pub async fn run_serve(cfg: ServeConfig) -> std::result::Result<(), ServeError> {
    // 0. Block non-root ptrace / `/proc/<pid>/mem` reads and core dumps on Linux
    if let Err(err) = disable_core_dumps_and_ptrace() {
        tracing::warn!(error = %err, "prctl(PR_SET_DUMPABLE, 0) failed in supervisor");
    }

    // 1. Fail-closed enclave posture self-check
    let posture = match verify_enclave_posture(cfg.require_sandbox).await {
        Ok(report) => {
            if !report.ok {
                tracing::warn!(
                    runtime = %report.sandbox_runtime,
                    violations = ?report.violations,
                    "NANO_AGENT_REQUIRE_SANDBOX=false: continuing with enclave posture warnings"
                );
            } else {
                tracing::info!(
                    runtime = %report.sandbox_runtime,
                    "enclave posture self-check passed"
                );
            }
            report
        }
        Err(report) => return Err(ServeError::EnclavePostureFailed(report)),
    };

    // 1b. In 2-container mode (`NANO_CLI_EXEC_SOCKET`), supervisor creates `ctrl/` (0750, UID 999)
    //     and binds `ctrl/exec.sock` (0660) BEFORE starting probes, hunt runner, or bridge so
    //     `cli-runner` (`exec-daemon`, UID 1000) connects outbound and is single-client pinned!
    let exec_server = match cfg.adapter_config.exec_socket.clone() {
        Some(sock_path) => {
            let server = spawn_exec_server(ExecServerConfig::for_socket(sock_path))
                .map_err(ServeError::Runtime)?;
            Some(server)
        }
        None => None,
    };

    let health = EngineHealthState::new(
        cfg.engine_order.clone(),
        cfg.failover_enabled,
        posture.sandbox_runtime,
        cfg.adapter_config.clone(),
    );

    // 2. Start periodic canary probe loop (runs initial probe immediately)
    let probe_handle = spawn_periodic_probe_loop(
        health.clone(),
        cfg.probe_interval,
        cfg.probe_timeout,
    );

    let shutdown = Arc::new(AtomicBool::new(false));

    // 3. Optional Autonomous Multi-Turn Hunt Runner Loop
    let runner_handle = match (
        cfg.nano_api_url.clone(),
        cfg.runner_id.clone(),
        cfg.runner_token.clone(),
    ) {
        (Some(api_url), explicit_runner_id, Some(runner_token)) => {
            let client = NanoApiClient::new(api_url, runner_token).map_err(ServeError::Runtime)?;
            let resolved_runner_id = match explicit_runner_id {
                Some(id) => Some(id),
                None => match client.discover_runner_id().await {
                    Ok(Some(id)) => {
                        tracing::info!(
                            runner_id = %id,
                            "auto-discovered sdk hunt runner_id via nano-api"
                        );
                        Some(id)
                    }
                    Ok(None) => {
                        tracing::warn!(
                            "runner_token is configured without runner_id and auto-discovery found no matching sdk runner; \
                             set agentWorker.runnerId / NANO_RUNNER_ID or /var/run/nano-worker-secrets/runner_id to enable the autonomous hunt runner loop"
                        );
                        None
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "runner_token is configured without runner_id and auto-discovery failed; \
                             set agentWorker.runnerId / NANO_RUNNER_ID or /var/run/nano-worker-secrets/runner_id to enable the autonomous hunt runner loop"
                        );
                        None
                    }
                },
            };

            resolved_runner_id.map(|runner_id| {
                let health = health.clone();
                let runtime_dir = cfg.runtime_dir.clone();
                let shim_bin = cfg.shim_bin_path.clone();
                let shutdown_flag = Arc::clone(&shutdown);
                tracing::info!(runner_id = %runner_id, "autonomous hunt runner loop enabled");
                tokio::spawn(async move {
                    run_hunt_loop(
                        client,
                        runner_id,
                        runtime_dir,
                        shim_bin,
                        health,
                        shutdown_flag,
                    )
                    .await;
                })
            })
        }
        _ => {
            tracing::info!(
                "autonomous hunt runner loop disabled (configure NANO_API_URL + runner_token + runner_id to enable)"
            );
            None
        }
    };

    // 4. Internal OpenAI-Compatible AI Bridge (enabled by default)
    let bridge_res: Result<()> = if let Some(addr) = cfg.bridge_listen {
        let token = cfg.bridge_token.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "OpenAI bridge requires a bearer token via NANO_AGENT_WORKER_BRIDGE_TOKEN, \
                 NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE, NANO_BRIDGE_TOKEN, or {}",
                crate::DEFAULT_BRIDGE_TOKEN_FILE
            )
        });
        let token = match token {
            Ok(t) => t,
            Err(e) => {
                probe_handle.abort();
                if let Some(h) = runner_handle {
                    h.abort();
                }
                return Err(ServeError::Runtime(e));
            }
        };

        let bridge_state = BridgeState::new(
            token,
            health.clone(),
            cfg.bridge_max_concurrency,
            cfg.bridge_timeout,
        );
        let router = build_bridge_router(bridge_state);
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind OpenAI bridge on {addr}"))
            .map_err(ServeError::Runtime)?;
        tracing::info!(listen = %addr, "OpenAI-compatible CLI harness bridge listening");

        let shutdown_signal = Arc::clone(&shutdown);
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                wait_for_shutdown_signal().await;
                shutdown_signal.store(true, Ordering::Relaxed);
            })
            .await
            .context("serve OpenAI bridge")
    } else {
        wait_for_shutdown_signal().await;
        shutdown.store(true, Ordering::Relaxed);
        Ok(())
    };

    probe_handle.abort();
    if let Some(handle) = runner_handle {
        let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
    }
    if let Some(server) = exec_server {
        server.shutdown().await;
    }

    bridge_res.map_err(ServeError::Runtime)
}

async fn run_hunt_loop(
    client: NanoApiClient,
    runner_id: String,
    runtime_dir: PathBuf,
    shim_bin_path: PathBuf,
    health: EngineHealthState,
    shutdown: Arc<AtomicBool>,
) {
    let mut hb_tick = tokio::time::interval(HEARTBEAT_EVERY);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut claim_tick = tokio::time::interval(CLAIM_TICK);
    claim_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !shutdown.load(Ordering::Relaxed) {
        tokio::select! {
            _ = hb_tick.tick() => {
                let payload = build_heartbeat_payload(&health);
                if let Err(e) = client.heartbeat(&runner_id, &payload).await {
                    tracing::warn!(runner_id = %runner_id, error = %e, "runner heartbeat failed");
                }
            }
            _ = claim_tick.tick() => {
                if health.active_engine().is_none() {
                    tracing::debug!("skipping sweep claim: no healthy CLI engine available");
                    continue;
                }
                match client.claim_sweep(&runner_id, DEFAULT_LEASE_SECONDS).await {
                    Ok(Some(claimed)) => {
                        tracing::info!(
                            sweep_id = %claimed.sweep.id,
                            hunt = %claimed.hunt.name,
                            "claimed autonomous hunt sweep"
                        );
                        if let Err(e) = execute_claimed_sweep(
                            &client,
                            &runner_id,
                            &runtime_dir,
                            &shim_bin_path,
                            &health,
                            claimed,
                            Arc::clone(&shutdown),
                        )
                        .await
                        {
                            tracing::error!(error = %e, "sweep execution failed");
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(runner_id = %runner_id, error = %e, "claim sweep failed");
                    }
                }
            }
        }
    }
}

pub fn build_heartbeat_payload(health: &EngineHealthState) -> HeartbeatPayload {
    let active = health.active_engine();
    let snap = active
        .map(|e| health.get_engine(e))
        .or_else(|| health.snapshots_in_order().into_iter().next());

    let (auth_status, auth_mode, auth_expires_at, cli_version, last_probe_at) = match snap {
        Some(s) => (
            s.auth_status,
            s.auth_mode,
            s.auth_expires_at,
            s.cli_version,
            s.last_probe_at,
        ),
        None => (AuthStatus::Unconfigured, AuthMode::OAuth, None, None, None),
    };

    HeartbeatPayload {
        auth_status,
        auth_mode,
        auth_expires_at,
        cli_version,
        last_probe_at,
        sandbox_runtime: health.sandbox_runtime,
        agent_tool: active.map(|e| e.id().to_string()),
        agent_model: None,
        unavailable_reason: health.unavailable_reason(),
    }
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
