// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-agent-worker` — Hardened sandboxed CLI-harness enclave daemon and zero-cred shim.
//!
//! This crate is deliberately isolated from `nanosiem-core`, `sqlx`, `clickhouse`, and `duckdb`:
//! it holds zero database drivers and zero raw data-plane credentials, talking only to:
//! - Local coding-agent CLIs (`claude`, `codex`, `agy`) under strict env scrubbing,
//!   process-group lifecycle management, file-size limits, and bounded stream parsing;
//! - An internal OpenAI-compatible HTTP bridge (`POST /v1/chat/completions`, `GET /v1/models`,
//!   `GET /v1/health`, `POST /v1/probe`) secured by constant-time bearer auth;
//! - The `nanosiem-api` runner protocol (heartbeat, claim, context, query proxy, renew, report)
//!   with per-sweep Unix domain socket (`nano-shim`) mediation so the child CLI never receives
//!   any API token, bridge token, or database credential.

pub mod adapters;
pub mod bridge;
pub mod exec_daemon;
pub mod lifecycle;
pub mod sandbox;
pub mod shim;
pub mod worker;

/// Default state root for managed CLI binaries and auth refresh state.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/nano-worker";

/// Default runtime directory for per-sweep UDS sockets (`shim.sock`) and `exec.sock`.
pub const DEFAULT_RUNTIME_DIR: &str = "/var/run/nano-worker";

/// Default mounted read-only auth root (`<root>/{claude,codex,agy}`).
pub const DEFAULT_AUTH_MOUNT_DIR: &str = "/var/run/nano-agent-auth";

/// Default mounted read-only API keys root (`<root>/{claude,codex,agy}` or `{anthropic,openai,gemini}_api_key`).
pub const DEFAULT_API_KEYS_MOUNT_DIR: &str = "/var/run/nano-agent-api-keys";

/// Default mounted read-only supervisor secrets directory.
pub const DEFAULT_SECRETS_DIR: &str = "/var/run/nano-worker-secrets";

/// Default mounted read-only secret file for the OpenAI bridge bearer token.
pub const DEFAULT_BRIDGE_TOKEN_FILE: &str = "/var/run/nano-worker-secrets/bridge_token";

/// Default mounted read-only secret file for the hunt runner bearer token.
pub const DEFAULT_RUNNER_TOKEN_FILE: &str = "/var/run/nano-worker-secrets/runner_token";

/// Default mounted read-only secret file for the hunt runner ID.
pub const DEFAULT_RUNNER_ID_FILE: &str = "/var/run/nano-worker-secrets/runner_id";

/// Default Unix domain socket path bound by `supervisor` inside a `0750` `ctrl/` directory
/// (`/var/run/nano-worker/ctrl/exec.sock`, mode `0660`, owned by UID 999:999).
/// `cli-runner` (`exec-daemon`, UID 1000:999) connects OUTBOUND to this socket.
pub const DEFAULT_CLI_EXEC_SOCKET: &str = "/var/run/nano-worker/ctrl/exec.sock";

/// Environment variable configuring the `exec.sock` path shared between `supervisor` and `cli-runner`.
pub const CLI_EXEC_SOCKET_ENV: &str = "NANO_CLI_EXEC_SOCKET";

/// Optional environment variable overriding the expected `SO_PEERCRED` peer UID accepted on `exec.sock`
/// (defaults to `1000` when `supervisor` runs as UID `999`, or current effective UID in local tests).
pub const CLI_EXEC_EXPECTED_UID_ENV: &str = "NANO_CLI_EXEC_EXPECTED_UID";
