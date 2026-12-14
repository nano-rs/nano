// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-agent-worker` — Main hardened sandbox enclave daemon and ops CLI.
//!
//! Subcommands:
//! - `serve`: start the OpenAI-compatible AI bridge + optional autonomous hunt runner loop (`supervisor`)
//! - `exec-daemon`: start the zero-credential Unix-socket CLI execution daemon (`cli-runner`)
//! - `healthcheck`: lightweight local HTTP `/v1/health` readiness check (zero LLM API spend)
//! - `probe`: run live one-turn canary probes against one or all engines
//! - `auth status`: inspect OAuth/JWT expiry & API-key posture across engines
//! - `auth push`: atomically push credentials (`0600`) for hot-reload (+ optional k8s Secret)
//! - `update`: canary-gated staged CLI binary update with atomic symlink swap & rollback

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

use nano_agent_worker::adapters::{parse_engine_order, AdapterConfig, AgentEngine};
use nano_agent_worker::bridge::{
    load_bridge_token, DEFAULT_BRIDGE_LISTEN, DEFAULT_BRIDGE_MAX_CONCURRENCY,
    DEFAULT_BRIDGE_TIMEOUT_SECS,
};
use nano_agent_worker::exec_daemon::{run_exec_daemon, ExecDaemonConfig, ExecDaemonError};
use nano_agent_worker::lifecycle::auth::{auth_push, auth_status_all};
use nano_agent_worker::lifecycle::probe::{run_engine_probe, DEFAULT_PROBE_TIMEOUT};
use nano_agent_worker::lifecycle::updater::stage_and_promote_cli_update;
use nano_agent_worker::sandbox::{
    disable_core_dumps_and_ptrace, require_sandbox_from_env, ENCLAVE_POSTURE_EXIT_CODE,
};
use nano_agent_worker::worker::{run_serve, ServeConfig, ServeError};

#[derive(Parser, Debug)]
#[command(
    name = "nano-agent-worker",
    version,
    about = "Hardened zero-cred sandboxed CLI-harness AI bridge & autonomous hunt worker"
)]
struct Cli {
    /// Managed state directory (`cli-current`, `cli-staging`, `cli-versions`, `auth`).
    #[arg(long, env = "NANO_WORKER_STATE_DIR", default_value = nano_agent_worker::DEFAULT_STATE_DIR)]
    state_dir: PathBuf,

    /// Mounted read-only auth root (`<dir>/{claude,codex,agy}`).
    #[arg(long, env = "NANO_WORKER_AUTH_DIR", default_value = nano_agent_worker::DEFAULT_AUTH_MOUNT_DIR)]
    auth_mount_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the OpenAI-compatible AI bridge and (when configured) the autonomous hunt runner loop.
    Serve {
        /// Address for the internal OpenAI-compatible AI bridge (pass "none" to disable).
        #[arg(long, env = "NANO_AGENT_BRIDGE_LISTEN", default_value = DEFAULT_BRIDGE_LISTEN)]
        bridge_listen: String,

        /// Maximum concurrent one-shot completions through the OpenAI bridge.
        #[arg(long, env = "NANO_BRIDGE_MAX_CONCURRENCY", default_value_t = DEFAULT_BRIDGE_MAX_CONCURRENCY)]
        bridge_max_concurrency: usize,

        /// Timeout in seconds for one-shot bridge completions.
        #[arg(long, env = "NANO_BRIDGE_TIMEOUT_SECS", default_value_t = DEFAULT_BRIDGE_TIMEOUT_SECS)]
        bridge_timeout_secs: u64,

        /// Ordered engine failover chain (e.g. "claude,codex,agy").
        #[arg(long, env = "NANO_AGENT_ENGINE_ORDER", default_value = "claude,codex,agy")]
        engine_order: String,

        /// Runtime directory for per-sweep UDS sockets (`sweeps/<swp>/shim.sock`).
        #[arg(long, env = "NANO_WORKER_RUN_DIR", default_value = nano_agent_worker::DEFAULT_RUNTIME_DIR)]
        runtime_dir: PathBuf,

        /// Override sandbox enforcement (defaults to NANO_AGENT_REQUIRE_SANDBOX=true).
        #[arg(long)]
        no_require_sandbox: bool,
    },

    /// Run the isolated zero-credential `cli-runner` Unix socket execution daemon.
    ExecDaemon {
        /// Supervisor-owned Unix domain socket path to connect outbound to (`/var/run/nano-worker/ctrl/exec.sock`).
        #[arg(
            long = "connect",
            alias = "socket",
            env = "NANO_CLI_EXEC_SOCKET",
            default_value = nano_agent_worker::DEFAULT_CLI_EXEC_SOCKET
        )]
        connect: PathBuf,

        /// Override sandbox & secret-mount enforcement (defaults to NANO_AGENT_REQUIRE_SANDBOX=true).
        #[arg(long)]
        no_require_sandbox: bool,
    },

    /// Lightweight local HTTP healthcheck against `GET /v1/health` (zero LLM spend).
    Healthcheck {
        /// Local bridge health URL to query.
        #[arg(long, default_value = "http://127.0.0.1:8090/v1/health")]
        url: String,

        /// Timeout in seconds.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },

    /// Run an immediate one-turn canary probe ("Reply with exactly: ok").
    Probe {
        /// Engine to probe (omit to probe all configured engines in order).
        #[arg(long)]
        engine: Option<AgentEngine>,

        /// Optional binary path override to test a specific CLI executable.
        #[arg(long)]
        binary: Option<PathBuf>,

        /// Timeout in seconds per probe.
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,

        /// Suppress JSON stdout output (used by Kubernetes readinessProbe).
        #[arg(long, short)]
        quiet: bool,
    },

    /// Inspect or push CLI harness authentication profiles.
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },

    /// Stage, canary-probe, and atomically swap a managed CLI binary.
    Update {
        /// Engine being updated (`claude`, `codex`, or `agy`).
        #[arg(long)]
        engine: AgentEngine,

        /// Path to the candidate executable binary to stage and verify.
        #[arg(long)]
        binary: PathBuf,

        /// Optional version tag (defaults to SHA-256 short digest).
        #[arg(long)]
        version: Option<String>,

        /// Canary probe timeout in seconds.
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
    },
}

#[derive(Subcommand, Debug)]
enum AuthCommands {
    /// Inspect credential expiry and auth_mode across claude, codex, and agy.
    Status,

    /// Atomically push credentials (`0600`) to a running enclave auth directory (+ optional k8s secret).
    Push {
        /// Target engine (`claude`, `codex`, or `agy`).
        #[arg(long)]
        engine: AgentEngine,

        /// Target mounted/writable directory to receive atomic `0600` credential files.
        #[arg(long)]
        dir: PathBuf,

        /// Optional local source directory (defaults to `~/.claude`, `~/.codex`, or `~/.gemini`).
        #[arg(long)]
        source_dir: Option<PathBuf>,

        /// Optional Kubernetes Secret `<namespace>/<name>` to upsert via kubectl.
        #[arg(long)]
        k8s_secret: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let mut auth_mount_dir = cli.auth_mount_dir.clone();
    if auth_mount_dir == std::path::Path::new(nano_agent_worker::DEFAULT_AUTH_MOUNT_DIR) {
        if let Ok(alt) = std::env::var("NANO_AGENT_AUTH_DIR") {
            if !alt.trim().is_empty() {
                auth_mount_dir = PathBuf::from(alt.trim());
            }
        }
    }

    let adapter_config = AdapterConfig {
        state_dir: cli.state_dir.clone(),
        auth_mount_dir,
        ..AdapterConfig::default()
    };

    match cli.command {
        Commands::Serve {
            bridge_listen,
            bridge_max_concurrency,
            bridge_timeout_secs,
            engine_order,
            runtime_dir,
            no_require_sandbox,
        } => {
            let effective_listen = if bridge_listen == DEFAULT_BRIDGE_LISTEN {
                std::env::var("NANO_BRIDGE_LISTEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(bridge_listen)
            } else {
                bridge_listen
            };
            let parsed_listen = if effective_listen.eq_ignore_ascii_case("none")
                || effective_listen.trim().is_empty()
            {
                None
            } else {
                Some(effective_listen.parse::<SocketAddr>()?)
            };

            let effective_runtime_dir =
                if runtime_dir == std::path::Path::new(nano_agent_worker::DEFAULT_RUNTIME_DIR) {
                    std::env::var("NANO_WORKER_RUNTIME_DIR")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                        .unwrap_or(runtime_dir)
                } else {
                    runtime_dir
                };

            let cfg = ServeConfig {
                require_sandbox: if no_require_sandbox {
                    false
                } else {
                    require_sandbox_from_env()
                },
                bridge_listen: parsed_listen,
                bridge_token: load_bridge_token(),
                bridge_max_concurrency: bridge_max_concurrency.max(1),
                bridge_timeout: Duration::from_secs(bridge_timeout_secs.max(5)),
                engine_order: parse_engine_order(Some(&engine_order)),
                adapter_config,
                runtime_dir: effective_runtime_dir,
                ..ServeConfig::default()
            };

            match run_serve(cfg).await {
                Ok(()) => Ok(()),
                Err(ServeError::EnclavePostureFailed(report)) => {
                    eprintln!(
                        "FATAL: enclave posture verification failed (exit {ENCLAVE_POSTURE_EXIT_CODE}):\n{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    std::process::exit(ENCLAVE_POSTURE_EXIT_CODE);
                }
                Err(ServeError::Runtime(err)) => Err(err),
            }
        }

        Commands::ExecDaemon {
            connect,
            no_require_sandbox,
        } => {
            if let Err(err) = disable_core_dumps_and_ptrace() {
                tracing::warn!(error = %err, "prctl(PR_SET_DUMPABLE, 0) failed");
            }
            let cfg = ExecDaemonConfig {
                socket_path: connect,
                require_sandbox: if no_require_sandbox {
                    false
                } else {
                    require_sandbox_from_env()
                },
                ..ExecDaemonConfig::default()
            };
            match run_exec_daemon(cfg).await {
                Ok(()) => Ok(()),
                Err(ExecDaemonError::PostureFailed {
                    report,
                    secret_violations,
                }) => {
                    eprintln!(
                        "FATAL: exec-daemon posture/secret isolation verification failed (exit {ENCLAVE_POSTURE_EXIT_CODE}):\n{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "secret_violations": secret_violations,
                            "enclave_posture": report,
                        }))
                        .unwrap_or_default()
                    );
                    std::process::exit(ENCLAVE_POSTURE_EXIT_CODE);
                }
                Err(ExecDaemonError::Runtime(err)) => Err(err),
            }
        }

        Commands::Healthcheck { url, timeout_secs } => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(timeout_secs.max(1)))
                .build()?;
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                anyhow::bail!("healthcheck failed: HTTP {}", resp.status());
            }
            Ok(())
        }

        Commands::Probe {
            engine,
            binary,
            timeout_secs,
            quiet,
        } => {
            let timeout = Duration::from_secs(timeout_secs.max(5));
            let engines = match engine {
                Some(e) => vec![e],
                None => parse_engine_order(std::env::var("NANO_AGENT_ENGINE_ORDER").ok().as_deref()),
            };
            let mut results = Vec::new();
            let mut any_ok = false;
            let mut all_ok = true;
            for eng in engines {
                let outcome =
                    run_engine_probe(eng, &adapter_config, binary.clone(), timeout).await;
                if outcome.ok {
                    any_ok = true;
                } else {
                    all_ok = false;
                }
                results.push(outcome);
            }
            if !quiet {
                println!("{}", serde_json::to_string_pretty(&results)?);
            }
            // Single-engine probe requires that engine to pass; multi-engine readiness probe passes if at least one engine is healthy!
            let passed = if engine.is_some() { all_ok } else { any_ok };
            if !passed {
                std::process::exit(1);
            }
            Ok(())
        }

        Commands::Auth { action } => match action {
            AuthCommands::Status => {
                let statuses = auth_status_all(&adapter_config);
                println!("{}", serde_json::to_string_pretty(&statuses)?);
                Ok(())
            }
            AuthCommands::Push {
                engine,
                dir,
                source_dir,
                k8s_secret,
            } => {
                let pushed =
                    auth_push(engine, source_dir.as_deref(), &dir, k8s_secret.as_deref()).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "engine": engine.id(),
                        "pushed_files": pushed,
                        "k8s_secret": k8s_secret,
                    }))?
                );
                Ok(())
            }
        },

        Commands::Update {
            engine,
            binary,
            version,
            timeout_secs,
        } => {
            let timeout = if timeout_secs == 0 {
                DEFAULT_PROBE_TIMEOUT
            } else {
                Duration::from_secs(timeout_secs)
            };
            let report = stage_and_promote_cli_update(
                engine,
                &binary,
                version.as_deref(),
                &adapter_config,
                timeout,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}
