// SPDX-License-Identifier: AGPL-3.0-or-later

//! `CliHarnessAdapter` trait and shared model/prompt/tool abstractions for
//! `claude`, `codex`, and `agy`.

pub mod agy;
pub mod claude;
pub mod codex;
pub mod meter;
pub mod stream;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::adapters::meter::{BudgetLimits, BudgetUsage, TimedStep};
use crate::adapters::stream::{StreamDelta, TokenUsage};
use crate::exec_daemon::{EphemeralFile, EphemeralVendorAuth, ExecClient, ExecRequest};
use crate::sandbox::{AuthMode, SniProxyConfig};

/// First-class coding-agent CLI harnesses supported by `nano-agent-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentEngine {
    Claude,
    Codex,
    Agy,
}

impl AgentEngine {
    pub const ALL: [AgentEngine; 3] = [AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy];

    pub fn id(self) -> &'static str {
        match self {
            AgentEngine::Claude => "claude",
            AgentEngine::Codex => "codex",
            AgentEngine::Agy => "agy",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            AgentEngine::Claude => "Claude Code",
            AgentEngine::Codex => "Codex",
            AgentEngine::Agy => "Antigravity",
        }
    }

    pub fn from_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(AgentEngine::Claude),
            "codex" => Some(AgentEngine::Codex),
            "agy" | "antigravity" => Some(AgentEngine::Agy),
            _ => None,
        }
    }

    pub fn binary_env_var(self) -> &'static str {
        match self {
            AgentEngine::Claude => "NANO_CLAUDE_BIN",
            AgentEngine::Codex => "NANO_CODEX_BIN",
            AgentEngine::Agy => "NANO_AGY_BIN",
        }
    }

    /// The single vendor environment variable injected into this CLI's parent
    /// process when running in `auth_mode = "api_key"`.
    pub fn vendor_api_key_env(self) -> &'static str {
        match self {
            AgentEngine::Claude => "ANTHROPIC_API_KEY",
            AgentEngine::Codex => "OPENAI_API_KEY",
            AgentEngine::Agy => "GEMINI_API_KEY",
        }
    }

    /// Canonical vendor-named secret filename under `/var/run/nano-agent-api-keys/`
    /// (aligned with Helm `values.yaml` documentation alongside `{claude,codex,agy}`).
    pub fn vendor_api_key_filename(self) -> &'static str {
        match self {
            AgentEngine::Claude => "anthropic_api_key",
            AgentEngine::Codex => "openai_api_key",
            AgentEngine::Agy => "gemini_api_key",
        }
    }

    /// The enclave-scoped environment variable holding an optional per-engine API key.
    pub fn scoped_api_key_env(self) -> &'static str {
        match self {
            AgentEngine::Claude => "NANO_AGENT_CLAUDE_API_KEY",
            AgentEngine::Codex => "NANO_AGENT_CODEX_API_KEY",
            AgentEngine::Agy => "NANO_AGENT_AGY_API_KEY",
        }
    }

    /// Optional per-engine auth mode env override (`oauth` | `api_key`).
    pub fn auth_mode_env(self) -> &'static str {
        match self {
            AgentEngine::Claude => "NANO_AGENT_CLAUDE_AUTH_MODE",
            AgentEngine::Codex => "NANO_AGENT_CODEX_AUTH_MODE",
            AgentEngine::Agy => "NANO_AGENT_AGY_AUTH_MODE",
        }
    }

    /// Advertised `cli_harness/<id>` models for `GET /v1/models`.
    pub fn advertised_models(self) -> &'static [&'static str] {
        match self {
            AgentEngine::Claude => &[
                "cli_harness/claude-sonnet",
                "cli_harness/claude-opus",
                "cli_harness/claude-haiku",
                "cli_harness/claude/fable",
            ],
            AgentEngine::Codex => &["cli_harness/codex", "cli_harness/codex-mini"],
            AgentEngine::Agy => &["cli_harness/agy"],
        }
    }
}

impl std::fmt::Display for AgentEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

impl std::str::FromStr for AgentEngine {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        AgentEngine::from_id(s)
            .ok_or_else(|| format!("unknown engine '{s}' (expected claude, codex, or agy)"))
    }
}

/// Parse `NANO_AGENT_ENGINE_ORDER` (default: `claude,codex,agy`).
pub fn parse_engine_order(raw: Option<&str>) -> Vec<AgentEngine> {
    let mut order = Vec::new();
    if let Some(raw) = raw {
        for part in raw.split(',') {
            if let Some(engine) = AgentEngine::from_id(part) {
                if !order.contains(&engine) {
                    order.push(engine);
                }
            }
        }
    }
    if order.is_empty() {
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy]
    } else {
        order
    }
}

/// Sanitize and validate a model argument / slug against a strict allowlist
/// before passing to a CLI flag or accepting from a model catalog.
///
/// Rules:
/// - trimmed length in `1..=160`
/// - MUST start with an ASCII alphanumeric character (blocks leading `-` CLI flag injection)
/// - EVERY character MUST be in `[A-Za-z0-9._:@/+-]` (no whitespace, `{`/`}`, or control chars)
/// - MUST NOT contain `".."`
pub fn sanitize_model_arg(model: Option<&str>) -> Option<String> {
    let m = model.map(str::trim).filter(|m| !m.is_empty())?;
    if m.len() > 160 || m.contains("..") {
        return None;
    }
    let bytes = m.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'+' | b'-')
    }) {
        return None;
    }
    Some(m.to_string())
}

/// Sanitize a `reasoning_effort` value (`low` | `medium` | `high` | `xhigh` | `max`).
pub fn sanitize_reasoning_effort(effort: Option<&str>) -> Option<&'static str> {
    match effort.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("low") => Some("low"),
        Some("medium") => Some("medium"),
        Some("high") => Some("high"),
        Some("xhigh") => Some("xhigh"),
        Some("max") => Some("max"),
        _ => None,
    }
}

/// Resolve an optional mounted / configured API key for `engine`
/// (checks `engine_api_keys`, `NANO_WORKER_API_KEYS_DIR`, auth dirs, and scoped env vars).
pub fn load_api_key_for_engine(config: &AdapterConfig, engine: AgentEngine) -> Option<String> {
    config.resolve_engine_api_key(engine, None)
}

/// Shared runtime paths & isolation settings for an adapter instance.
#[derive(Debug, Clone)]
pub struct AdapterConfig {
    pub binary_override: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub auth_mount_dir: PathBuf,
    /// Read-only API keys mount dir (defaults to `NANO_WORKER_API_KEYS_DIR` or `/var/run/nano-agent-api-keys`).
    pub api_keys_mount_dir: PathBuf,
    /// Optional Unix socket of the isolated `cli-runner` (`exec-daemon`) container (`NANO_CLI_EXEC_SOCKET`).
    /// When `Some(...)`, ALL CLI executions (completions, sweeps, probes, version checks) are
    /// dispatched over this socket instead of spawning CLIs inside `supervisor`.
    pub exec_socket: Option<PathBuf>,
    pub sni_proxy: Option<SniProxyConfig>,
    /// Explicit auth mode override (defaults to env `NANO_AGENT_AUTH_MODE`, or `OAuth`).
    pub auth_mode: Option<AuthMode>,
    /// Optional explicit per-engine API keys (primarily for tests or programmatic config).
    pub engine_api_keys: std::collections::HashMap<AgentEngine, String>,
}

impl Default for AdapterConfig {
    fn default() -> Self {
        let api_keys_mount_dir = std::env::var("NANO_WORKER_API_KEYS_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(crate::DEFAULT_API_KEYS_MOUNT_DIR));
        let exec_socket = std::env::var(crate::CLI_EXEC_SOCKET_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            binary_override: None,
            state_dir: PathBuf::from(crate::DEFAULT_STATE_DIR),
            auth_mount_dir: PathBuf::from(crate::DEFAULT_AUTH_MOUNT_DIR),
            api_keys_mount_dir,
            exec_socket,
            sni_proxy: SniProxyConfig::from_env(),
            auth_mode: None,
            engine_api_keys: std::collections::HashMap::new(),
        }
    }
}

impl AdapterConfig {
    /// Resolve the executable path for `engine`:
    /// 1. Explicit `binary_override` (used by staged canary updater / tests)
    /// 2. Env var `NANO_{CLAUDE,CODEX,AGY}_BIN`
    /// 3. Managed symlink `<state_dir>/cli-current/<engine>`
    /// 4. Bare binary name resolved via `PATH`
    pub fn resolve_binary(&self, engine: AgentEngine) -> PathBuf {
        if let Some(ref p) = self.binary_override {
            return p.clone();
        }
        if let Ok(env_bin) = std::env::var(engine.binary_env_var()) {
            let trimmed = env_bin.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        let managed = self.state_dir.join("cli-current").join(engine.id());
        if managed.exists() {
            return managed;
        }
        PathBuf::from(engine.id())
    }

    pub fn auth_dir_for(&self, engine: AgentEngine) -> PathBuf {
        let env_key = match engine {
            AgentEngine::Claude => "NANO_CLAUDE_AUTH_DIR",
            AgentEngine::Codex => "NANO_CODEX_AUTH_DIR",
            AgentEngine::Agy => "NANO_AGY_AUTH_DIR",
        };
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        self.auth_mount_dir.join(engine.id())
    }

    pub fn writable_auth_state_dir(&self, engine: AgentEngine) -> PathBuf {
        self.state_dir.join("auth").join(engine.id())
    }

    /// Resolve an optional per-engine API key from:
    /// 1. Per-request authenticated header (`X-Nano-Harness-Api-Key`)
    /// 2. Programmatic `engine_api_keys` map
    /// 3. Mounted secret file `<auth_dir>/api_key` or `<state_dir>/auth/<engine>/api_key`
    /// 4. Scoped env var `NANO_AGENT_{CLAUDE,CODEX,AGY}_API_KEY`
    pub fn resolve_engine_api_key(
        &self,
        engine: AgentEngine,
        request_header_key: Option<&str>,
    ) -> Option<String> {
        if let Some(k) = request_header_key.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(k.to_string());
        }
        if let Some(k) = self
            .engine_api_keys
            .get(&engine)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(k.to_string());
        }
        let mut key_paths = vec![
            self.writable_auth_state_dir(engine).join("api_key"),
            self.auth_dir_for(engine).join("api_key"),
        ];
        let mut api_key_dirs = vec![self.api_keys_mount_dir.clone()];
        if let Ok(dir) = std::env::var("NANO_WORKER_API_KEYS_DIR") {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                let env_dir = PathBuf::from(trimmed);
                if !api_key_dirs.contains(&env_dir) {
                    api_key_dirs.push(env_dir);
                }
            }
        }
        for base in api_key_dirs {
            // Support BOTH engine-named (`claude`, `codex`, `agy`) AND vendor-named
            // (`anthropic_api_key`, `openai_api_key`, `gemini_api_key`) secret keys seamlessly!
            key_paths.push(base.join(engine.id()));
            key_paths.push(base.join(engine.vendor_api_key_filename()));
            key_paths.push(base.join(format!("{}_api_key", engine.id())));
            key_paths.push(base.join(engine.id()).join("api_key"));
            key_paths.push(base.join(engine.vendor_api_key_env()));
        }
        for path in key_paths {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        if let Ok(raw) = std::env::var(engine.scoped_api_key_env()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    }

    /// Determine effective `(AuthMode, Option<api_key>)` for `engine`.
    ///
    /// - If `request_header_key` is supplied (via authenticated `X-Nano-Harness-Api-Key`),
    ///   uses `AuthMode::ApiKey` with that key.
    /// - Otherwise respects explicit `self.auth_mode`, per-engine `NANO_AGENT_<ENG>_AUTH_MODE`,
    ///   or global `NANO_AGENT_AUTH_MODE`.
    /// - When no explicit mode is set: defaults to `AuthMode::OAuth` unless a dedicated
    ///   `api_key` file or `NANO_AGENT_<ENG>_API_KEY` is configured.
    /// - When resolved to `AuthMode::OAuth`, ALWAYS returns `(AuthMode::OAuth, None)` so
    ///   API keys are never injected into the child process!
    pub fn resolve_auth_mode_and_key(
        &self,
        engine: AgentEngine,
        request_header_key: Option<&str>,
    ) -> (AuthMode, Option<String>) {
        if let Some(header_key) = request_header_key.map(str::trim).filter(|s| !s.is_empty()) {
            return (AuthMode::ApiKey, Some(header_key.to_string()));
        }

        let explicit_mode = self
            .auth_mode
            .or_else(|| AuthMode::parse(std::env::var(engine.auth_mode_env()).ok().as_deref()))
            .or_else(|| AuthMode::parse(std::env::var("NANO_AGENT_AUTH_MODE").ok().as_deref()));

        let configured_key = self.resolve_engine_api_key(engine, None);

        match explicit_mode {
            Some(AuthMode::OAuth) => (AuthMode::OAuth, None),
            Some(AuthMode::ApiKey) => (AuthMode::ApiKey, configured_key),
            None => {
                if let Some(key) = configured_key {
                    (AuthMode::ApiKey, Some(key))
                } else {
                    (AuthMode::OAuth, None)
                }
            }
        }
    }

    /// Collect ONLY the single active vendor's ephemeral auth material for dispatch over
    /// `exec.sock` to `cli-runner` — NEVER reads other vendors' credentials or supervisor tokens!
    pub fn collect_active_vendor_auth(
        &self,
        engine: AgentEngine,
        request_header_key: Option<&str>,
    ) -> Result<(AuthMode, Option<String>, Option<EphemeralVendorAuth>)> {
        let (auth_mode, scoped_key) = self.resolve_auth_mode_and_key(engine, request_header_key);
        if auth_mode == AuthMode::ApiKey {
            let active = scoped_key.as_ref().map(|key| EphemeralVendorAuth::ApiKey {
                env_var: engine.vendor_api_key_env().to_string(),
                api_key: key.clone(),
            });
            return Ok((AuthMode::ApiKey, scoped_key, active));
        }

        // OAuth mode: read ONLY this single engine's OAuth files into memory for ephemeral staging.
        let mut file_map: std::collections::BTreeMap<String, Vec<u8>> =
            std::collections::BTreeMap::new();
        let mount_auth = self.auth_dir_for(engine);
        let state_auth = self.writable_auth_state_dir(engine);

        match engine {
            AgentEngine::Claude => {
                let src = if mount_auth.join(".claude").is_dir() {
                    mount_auth.join(".claude")
                } else {
                    mount_auth
                };
                collect_dir_auth_files(&src, ".claude", &mut file_map)?;
                collect_dir_auth_files(&state_auth, ".claude", &mut file_map)?;
            }
            AgentEngine::Codex => {
                // Pick newest `auth.json` across mounted RO dir and writable state dir.
                let mount_file = mount_auth.join("auth.json");
                let state_file = state_auth.join("auth.json");
                let chosen = match (
                    mount_file.metadata().and_then(|m| m.modified()).ok(),
                    state_file.metadata().and_then(|m| m.modified()).ok(),
                ) {
                    (Some(mt), Some(st)) => {
                        if st >= mt {
                            Some(&state_file)
                        } else {
                            Some(&mount_file)
                        }
                    }
                    (Some(_), None) => Some(&mount_file),
                    (None, Some(_)) => Some(&state_file),
                    (None, None) => None,
                };
                if let Some(path) = chosen {
                    if let Ok(bytes) = std::fs::read(path) {
                        if !bytes.is_empty() {
                            file_map.insert("auth.json".to_string(), bytes);
                        }
                    }
                }
            }
            AgentEngine::Agy => {
                let src = if mount_auth.join(".gemini").is_dir() {
                    mount_auth.join(".gemini")
                } else {
                    mount_auth
                };
                collect_dir_auth_files(&src, ".gemini", &mut file_map)?;
                collect_dir_auth_files(&state_auth, ".gemini", &mut file_map)?;
            }
        }

        let files: Vec<EphemeralFile> = file_map
            .into_iter()
            .map(|(rel, bytes)| EphemeralFile::from_bytes(rel, &bytes))
            .collect();
        let active = (!files.is_empty()).then_some(EphemeralVendorAuth::OAuth { files });
        Ok((AuthMode::OAuth, None, active))
    }

    /// Query `<cli> --version`, routing through `exec-daemon` when `exec_socket` is configured.
    pub async fn probe_engine_version(&self, engine: AgentEngine) -> Result<String> {
        let binary = self.resolve_binary(engine);
        if let Some(ref sock) = self.exec_socket {
            let client = ExecClient::new(sock.clone());
            let req = ExecRequest {
                engine,
                binary_path: binary.to_string_lossy().to_string(),
                args: vec!["--version".to_string()],
                prompt: None,
                cwd: None,
                shim_socket_path: None,
                timeout_ms: 5_000,
                active_auth: None,
                home_files: Vec::new(),
                extra_env: Vec::new(),
                sni_proxy: self.sni_proxy.clone(),
                stream: false,
            };
            let resp = client.exec(&req).await?;
            if resp.timed_out {
                anyhow::bail!("{} --version timed out", binary.display());
            }
            let text = if !resp.stdout.trim().is_empty() {
                resp.stdout.trim().to_string()
            } else {
                resp.stderr.trim().to_string()
            };
            if text.is_empty() {
                if let Some(err) = resp.error {
                    anyhow::bail!("{err}");
                }
                return Ok("unknown".to_string());
            }
            return Ok(text.lines().next().unwrap_or("unknown").trim().to_string());
        }
        probe_cli_version(&binary, self.sni_proxy.as_ref()).await
    }
}

fn collect_dir_auth_files(
    src_dir: &Path,
    dest_prefix: &str,
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    if !src_dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip k8s secret internal metadata dirs and never copy `api_key` files in OAuth mode!
        if name_str.starts_with("..") || name_str.eq_ignore_ascii_case("api_key") {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            if let Ok(bytes) = std::fs::read(&path) {
                let rel = if dest_prefix.is_empty() {
                    name_str.to_string()
                } else {
                    format!("{dest_prefix}/{name_str}")
                };
                out.insert(rel, bytes);
            }
        }
    }
    Ok(())
}

/// One message in an OpenAI chat-completions request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneShotMessage {
    pub role: String,
    #[serde(default)]
    pub content: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<OpenAiToolCall>>,
}

impl OneShotMessage {
    pub fn text_content(&self) -> String {
        match &self.content {
            Value::String(s) => s.clone(),
            Value::Array(parts) => parts
                .iter()
                .filter_map(|p| {
                    if p.get("type").and_then(Value::as_str) == Some("text") {
                        p.get("text").and_then(Value::as_str)
                    } else {
                        p.as_str()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"),
            Value::Null => String::new(),
            other => other.to_string(),
        }
    }
}

/// OpenAI-shaped tool call returned in `choices[0].message.tool_calls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub call_type: String,
    pub function: OpenAiToolFunction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiToolFunction {
    pub name: String,
    pub arguments: String,
}

/// Request for bounded one-shot completion (OpenAI bridge & `--probe` canary).
#[derive(Debug, Clone)]
pub struct OneShotRequest {
    pub model: Option<String>,
    pub messages: Vec<OneShotMessage>,
    pub tools: Vec<Value>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub reasoning_effort: Option<String>,
    pub response_format: Option<Value>,
    pub timeout: Duration,
    /// Optional per-request vendor API key supplied via authenticated `X-Nano-Harness-Api-Key`.
    pub api_key_override: Option<String>,
    pub extra_secrets_to_redact: Vec<String>,
}

impl OneShotRequest {
    pub fn simple_probe(timeout: Duration) -> Self {
        Self {
            model: None,
            messages: vec![OneShotMessage {
                role: "user".to_string(),
                content: Value::String("Reply with exactly: ok".to_string()),
                name: None,
                tool_call_id: None,
                tool_calls: None,
            }],
            tools: Vec::new(),
            max_tokens: Some(32),
            temperature: Some(0.0),
            reasoning_effort: None,
            response_format: None,
            timeout,
            api_key_override: None,
            extra_secrets_to_redact: Vec::new(),
        }
    }
}

/// Non-secret model catalog entry harvested from a CLI's local cache
/// (`$HOME/.claude/cache/model-catalog/*-cc.json` for Claude Code,
/// `$CODEX_HOME/models_cache.json` for Codex CLI) or vendor `/models` API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCliModel {
    /// Engine-native model ID / slug (e.g., `claude-opus-5-5`, `claude-fable-5-2`, `gpt-6.3-astra`).
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effort_levels: Vec<String>,
}

/// Maximum size of a single CLI model-catalog cache file read from disk (2 MiB).
const MAX_CLI_CATALOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum number of discovered models parsed from a single CLI catalog file.
const MAX_HARVESTED_CLI_MODELS: usize = 200;

/// Verify `root` and every relative subdirectory component under `root` is a real
/// directory (NEVER a symlink) using `symlink_metadata`, preventing symlinked cache
/// directories from escaping the ephemeral task home.
fn resolve_non_symlink_subdir(root: &Path, components: &[&str]) -> Option<PathBuf> {
    let root_meta = std::fs::symlink_metadata(root).ok()?;
    if !root_meta.file_type().is_dir() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for component in components {
        cur = cur.join(component);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if !meta.file_type().is_dir() {
            return None;
        }
    }
    Some(cur)
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Option<String> {
    // Open with `O_NOFOLLOW | O_NONBLOCK` on Unix and verify `file.metadata()` on the
    // opened FD so symlinks and non-regular files (FIFOs, devices, dirs) are rejected
    // atomically with zero TOCTOU race.
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .ok()?
        }
        #[cfg(not(unix))]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            std::fs::File::open(path).ok()?
        }
    };
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = String::new();
    use std::io::Read as _;
    file.take(max_bytes + 1).read_to_string(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(buf)
}

fn sanitize_catalog_str(raw: Option<&str>, max_len: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.chars().take(max_len).collect())
}

/// Parse a Claude Code `$HOME/.claude/cache/model-catalog/*-cc.json` catalog file.
///
/// Expected schema:
/// `{ "catalog": { "config": { "models": [{ "id": "claude-opus-5-5", "name": "Opus 5.5",
///    "short_name": "Opus", "description": "...", "section": "main"|"overflow",
///    "runtime": { "max_input_tokens": 1000000, "max_output_tokens": 128000,
///    "effort_levels": ["low","medium","high","xhigh","max"] } }] } } }`
pub fn parse_claude_model_catalog_json(raw: &str) -> Vec<DiscoveredCliModel> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let models_arr = val
        .pointer("/catalog/config/models")
        .or_else(|| val.pointer("/config/models"))
        .or_else(|| val.get("models"))
        .and_then(Value::as_array);
    let Some(items) = models_arr else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in items {
        let Some(id) = sanitize_model_arg(item.get("id").and_then(Value::as_str)) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let display_name = sanitize_catalog_str(item.get("name").and_then(Value::as_str), 200)
            .or_else(|| sanitize_catalog_str(item.get("display_name").and_then(Value::as_str), 200))
            .or_else(|| sanitize_catalog_str(item.get("short_name").and_then(Value::as_str), 200));
        let description =
            sanitize_catalog_str(item.get("description").and_then(Value::as_str), 500);
        let runtime = item.get("runtime");
        let context_window = runtime
            .and_then(|r| r.get("max_input_tokens"))
            .or_else(|| item.get("max_input_tokens"))
            .or_else(|| item.get("context_window"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        let max_output_tokens = runtime
            .and_then(|r| r.get("max_output_tokens"))
            .or_else(|| item.get("max_output_tokens"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        let effort_levels: Vec<String> = runtime
            .and_then(|r| r.get("effort_levels"))
            .or_else(|| item.get("effort_levels"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| sanitize_catalog_str(v.as_str(), 32))
                    .take(16)
                    .collect()
            })
            .unwrap_or_default();

        out.push(DiscoveredCliModel {
            id,
            display_name,
            description,
            context_window,
            max_output_tokens,
            effort_levels,
        });
        if out.len() >= MAX_HARVESTED_CLI_MODELS {
            break;
        }
    }
    out
}

/// Parse a Codex CLI `$CODEX_HOME/models_cache.json` catalog file.
///
/// Expected schema:
/// `{ "models": [{ "slug": "gpt-6.3-astra", "display_name": "GPT-6.3-Astra",
///    "description": "...", "default_reasoning_level": "medium",
///    "supported_reasoning_levels": [{"effort": "low", ...}] }] }`
pub fn parse_codex_models_cache_json(raw: &str) -> Vec<DiscoveredCliModel> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(items) = val.get("models").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in items {
        let Some(id) = sanitize_model_arg(
            item.get("slug")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str),
        ) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let display_name =
            sanitize_catalog_str(item.get("display_name").and_then(Value::as_str), 200)
                .or_else(|| sanitize_catalog_str(item.get("name").and_then(Value::as_str), 200));
        let description =
            sanitize_catalog_str(item.get("description").and_then(Value::as_str), 500);
        let context_window = item
            .get("context_window")
            .or_else(|| item.get("max_context_tokens"))
            .or_else(|| item.get("input_token_limit"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        let max_output_tokens = item
            .get("max_output_tokens")
            .or_else(|| item.get("output_token_limit"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        let effort_levels: Vec<String> = item
            .get("supported_reasoning_levels")
            .and_then(Value::as_array)
            .map(|arr| {
                let mut levels = Vec::new();
                for entry in arr {
                    let level = entry
                        .as_str()
                        .or_else(|| entry.get("effort").and_then(Value::as_str));
                    if let Some(clean) = sanitize_catalog_str(level, 32) {
                        if !levels.contains(&clean) {
                            levels.push(clean);
                        }
                    }
                    if levels.len() >= 16 {
                        break;
                    }
                }
                levels
            })
            .unwrap_or_default();

        out.push(DiscoveredCliModel {
            id,
            display_name,
            description,
            context_window,
            max_output_tokens,
            effort_levels,
        });
        if out.len() >= MAX_HARVESTED_CLI_MODELS {
            break;
        }
    }
    out
}

/// Harvest Claude Code's account-entitled model catalog from
/// `$HOME/.claude/cache/model-catalog/*-cc.json` (excluding `*.badges.json`).
pub fn harvest_claude_models_from_home(home: &Path) -> Vec<DiscoveredCliModel> {
    let Some(dir) = resolve_non_symlink_subdir(home, &[".claude", "cache", "model-catalog"])
    else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut files: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with("-cc.json") || lower.ends_with(".badges.json") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        files.push((mtime, name, path));
    }

    // Prefer newest catalog file first; tie-break by filename for deterministic tests.
    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (_, _, path) in files {
        let Some(raw) = read_regular_file_capped(&path, MAX_CLI_CATALOG_FILE_BYTES) else {
            continue;
        };
        for model in parse_claude_model_catalog_json(&raw) {
            if seen.insert(model.id.clone()) {
                out.push(model);
                if out.len() >= MAX_HARVESTED_CLI_MODELS {
                    return out;
                }
            }
        }
    }
    out
}

/// Harvest Codex CLI's account-entitled model catalog from `$CODEX_HOME/models_cache.json`.
pub fn harvest_codex_models_from_home(codex_home: &Path) -> Vec<DiscoveredCliModel> {
    let Some(dir) = resolve_non_symlink_subdir(codex_home, &[]) else {
        return Vec::new();
    };
    let path = dir.join("models_cache.json");
    let Some(raw) = read_regular_file_capped(&path, MAX_CLI_CATALOG_FILE_BYTES) else {
        return Vec::new();
    };
    parse_codex_models_cache_json(&raw)
}

/// Harvest non-secret CLI-native model catalog entries from a task `HOME` / `CODEX_HOME`
/// directory immediately after execution and before wiping the ephemeral workspace.
pub fn harvest_cli_models_from_home(engine: AgentEngine, home: &Path) -> Vec<DiscoveredCliModel> {
    match engine {
        AgentEngine::Claude => harvest_claude_models_from_home(home),
        AgentEngine::Codex => harvest_codex_models_from_home(home),
        AgentEngine::Agy => Vec::new(),
    }
}

/// Redact secrets from harvested `DiscoveredCliModel` metadata (`display_name`, `description`)
/// using both built-in credential regexes and exact per-request/vendor secret strings.
pub fn redact_discovered_models(
    models: Vec<DiscoveredCliModel>,
    extra_secrets: &[&str],
) -> Vec<DiscoveredCliModel> {
    models
        .into_iter()
        .map(|mut m| {
            m.display_name = m
                .display_name
                .map(|s| crate::sandbox::redact_secrets(&s, extra_secrets));
            m.description = m
                .description
                .map(|s| crate::sandbox::redact_secrets(&s, extra_secrets));
            m
        })
        .collect()
}

/// Result of a bounded one-shot CLI completion.
#[derive(Debug, Clone)]
pub struct OneShotResponse {
    pub engine: AgentEngine,
    pub model: String,
    pub content: String,
    pub tool_calls: Vec<OpenAiToolCall>,
    pub usage: TokenUsage,
    pub cost_usd: Option<f64>,
    pub finish_reason: String,
    pub raw_frames: Vec<Value>,
    /// Account-entitled models harvested from the CLI's local catalog cache during this run.
    pub discovered_models: Vec<DiscoveredCliModel>,
}

/// Request for an autonomous multi-turn hunt sweep execution.
#[derive(Debug, Clone)]
pub struct AutonomousRunRequest {
    pub workbench_dir: PathBuf,
    pub shim_sock_path: PathBuf,
    pub shim_bin_path: PathBuf,
    pub system_prompt: String,
    pub user_prompt: String,
    pub claude_md: String,
    pub agents_md: String,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub limits: BudgetLimits,
    pub wall_timeout: Duration,
    pub extra_secrets_to_redact: Vec<String>,
}

/// Result of an autonomous multi-turn hunt sweep execution.
#[derive(Debug, Clone)]
pub struct AutonomousRunResult {
    pub engine: AgentEngine,
    pub model: Option<String>,
    pub exit_code: Option<i32>,
    pub budget_usage: BudgetUsage,
    pub token_usage: TokenUsage,
    pub cost_usd: Option<f64>,
    pub trail: Vec<TimedStep>,
    pub final_text: String,
    pub transcript: Vec<Value>,
    pub terminated_reason: Option<String>,
}

/// Unified interface implemented by `ClaudeAdapter`, `CodexAdapter`, and `AgyAdapter`.
#[async_trait]
pub trait CliHarnessAdapter: Send + Sync {
    fn engine(&self) -> AgentEngine;
    fn binary_path(&self) -> PathBuf;

    /// Query `<cli> --version` cleanly with scrubbed environment.
    async fn cli_version(&self) -> Result<String>;

    /// Run a bounded one-shot completion (zero shell/file tools, empty MCP config, max-turns 1).
    async fn run_one_shot(
        &self,
        req: &OneShotRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamDelta>>,
    ) -> Result<OneShotResponse>;

    /// Run an autonomous multi-turn sweep inside `req.workbench_dir` mediated ONLY through `nano-shim`.
    async fn run_autonomous(
        &self,
        req: &AutonomousRunRequest,
        event_tx: Option<mpsc::UnboundedSender<Value>>,
        cancel: Arc<AtomicBool>,
    ) -> Result<AutonomousRunResult>;
}

/// Build the concrete adapter for `engine`.
pub fn build_adapter(engine: AgentEngine, config: AdapterConfig) -> Box<dyn CliHarnessAdapter> {
    match engine {
        AgentEngine::Claude => Box::new(claude::ClaudeAdapter::new(config)),
        AgentEngine::Codex => Box::new(codex::CodexAdapter::new(config)),
        AgentEngine::Agy => Box::new(agy::AgyAdapter::new(config)),
    }
}

/// Query `<bin> --version` with a scrubbed env and 5s timeout.
pub async fn probe_cli_version(binary: &Path, sni_proxy: Option<&SniProxyConfig>) -> Result<String> {
    let mut cmd = tokio::process::Command::new(binary);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::sandbox::scrub_child_env(&mut cmd, &[], sni_proxy);
    crate::sandbox::configure_process_group(&mut cmd);

    let child = cmd.spawn()?;
    let mut guard = crate::sandbox::ProcessGroupGuard::new(child.id());
    let out = match tokio::time::timeout(Duration::from_secs(5), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            guard.disarm();
            out
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            guard.kill_now();
            anyhow::bail!("{} --version timed out", binary.display());
        }
    };
    let text = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        String::from_utf8_lossy(&out.stderr).trim().to_string()
    };
    if text.is_empty() {
        Ok("unknown".to_string())
    } else {
        Ok(text.lines().next().unwrap_or("unknown").trim().to_string())
    }
}

/// Split system messages and render conversation + tool definitions cleanly for one-shot CLI mode.
pub fn render_one_shot_prompt(req: &OneShotRequest) -> (Option<String>, String) {
    let mut system_parts = Vec::new();
    let mut convo_parts = Vec::new();

    for msg in &req.messages {
        let text = msg.text_content();
        match msg.role.to_ascii_lowercase().as_str() {
            "system" | "developer" => {
                if !text.trim().is_empty() {
                    system_parts.push(text);
                }
            }
            "user" => {
                convo_parts.push(format!("USER:\n{text}"));
            }
            "assistant" => {
                let mut body = text;
                if let Some(calls) = &msg.tool_calls {
                    if !calls.is_empty() {
                        let rendered = serde_json::to_string(calls).unwrap_or_default();
                        if !body.is_empty() {
                            body.push('\n');
                        }
                        body.push_str(&format!("TOOL_CALLS: {rendered}"));
                    }
                }
                convo_parts.push(format!("ASSISTANT:\n{body}"));
            }
            "tool" => {
                let id = msg.tool_call_id.as_deref().unwrap_or("unknown");
                convo_parts.push(format!("TOOL_RESULT (call_id={id}):\n{text}"));
            }
            other => {
                convo_parts.push(format!("{}:\n{text}", other.to_ascii_uppercase()));
            }
        }
    }

    if !req.tools.is_empty() {
        let tools_json = serde_json::to_string_pretty(&req.tools).unwrap_or_default();
        system_parts.push(format!(
            "You have NO direct shell or MCP tools in this turn. Instead, if you need to call \
             one of the declared OpenAI tools below, reply ONLY with a JSON object of shape \
             {{\"tool_calls\": [{{\"name\": \"<tool_name>\", \"arguments\": {{...}}}}]}}.\n\
             If you can answer directly without calling a tool, reply with your normal answer.\n\
             Declared tools:\n{tools_json}"
        ));
    }

    if let Some(fmt) = &req.response_format {
        if fmt.get("type").and_then(Value::as_str) == Some("json_object")
            || fmt.get("type").and_then(Value::as_str) == Some("json_schema")
        {
            system_parts.push(format!(
                "Respond with valid JSON only matching this response_format specification: {}",
                serde_json::to_string(fmt).unwrap_or_default()
            ));
        }
    }

    let system = if system_parts.is_empty() {
        None
    } else {
        Some(system_parts.join("\n\n"))
    };

    // For a single plain user message with no prior history, pass it directly without artificial labels.
    let prompt = if convo_parts.len() == 1
        && req
            .messages
            .iter()
            .filter(|m| !matches!(m.role.as_str(), "system" | "developer"))
            .count()
            == 1
        && req
            .messages
            .iter()
            .find(|m| !matches!(m.role.as_str(), "system" | "developer"))
            .is_some_and(|m| m.role == "user")
    {
        req.messages
            .iter()
            .find(|m| m.role == "user")
            .map(OneShotMessage::text_content)
            .unwrap_or_default()
    } else {
        convo_parts.join("\n\n")
    };

    (system, prompt)
}

/// Attempt to parse structured OpenAI `tool_calls` JSON when tools were declared in the request.
pub fn extract_one_shot_tool_calls(text: &str, declared_tools: &[Value]) -> Vec<OpenAiToolCall> {
    if declared_tools.is_empty() {
        return Vec::new();
    }
    let trimmed = text.trim();
    let candidate = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|s| s.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed);

    let Ok(val) = serde_json::from_str::<Value>(candidate) else {
        return Vec::new();
    };
    let Some(calls) = val.get("tool_calls").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, call) in calls.iter().enumerate() {
        let name = call
            .get("name")
            .or_else(|| call.pointer("/function/name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let args_val = call
            .get("arguments")
            .or_else(|| call.pointer("/function/arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let arguments = match args_val {
            Value::String(s) => s,
            other => other.to_string(),
        };
        let id = call
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("call_{}_{}", uuid::Uuid::now_v7().simple(), idx));
        out.push(OpenAiToolCall {
            id,
            call_type: "function".to_string(),
            function: OpenAiToolFunction {
                name: name.to_string(),
                arguments,
            },
        });
    }
    out
}

/// Build the air-gapped MCP JSON pointing BOTH `nano` and `hunt` ONLY at `nano-shim mcp-stdio`.
pub fn build_shim_mcp_json(shim_bin: &Path, shim_sock: &Path) -> Value {
    let bin = shim_bin.to_string_lossy().to_string();
    let sock = shim_sock.to_string_lossy().to_string();
    json!({
        "mcpServers": {
            "nano": {
                "command": bin,
                "args": ["mcp-stdio", "--server", "nano"],
                "env": {
                    "NANO_SHIM_SOCK": sock
                }
            },
            "hunt": {
                "command": bin,
                "args": ["mcp-stdio", "--server", "hunt"],
                "env": {
                    "NANO_SHIM_SOCK": sock
                }
            }
        }
    })
}

/// Copy or symlink read-only auth files from `src_dir` into `dst_dir` so the isolated
/// CLI task home can read credentials without modifying the mounted secret volume.
pub fn link_or_copy_auth_files(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    if !src_dir.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(dst_dir)?;
    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip Kubernetes Secret projection internal metadata dirs (`..data`, `..2026_...`).
        if name_str.starts_with("..") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if src_path.is_file() {
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&dst_path);
                if std::os::unix::fs::symlink(&src_path, &dst_path).is_err() {
                    let bytes = std::fs::read(&src_path)?;
                    crate::sandbox::write_secret_file_atomic(&dst_path, &bytes)?;
                }
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(&src_path, &dst_path)?;
            }
        }
    }
    Ok(())
}
