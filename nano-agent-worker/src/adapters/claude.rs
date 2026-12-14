// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ClaudeAdapter` (`claude -p --output-format stream-json --verbose`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::adapters::meter::SweepMeter;
use crate::adapters::stream::{
    extract_assistant_frame_text, extract_usage_and_cost, next_bounded_line,
    parse_and_redact_frame, BoundedLine, StreamByteBudget, StreamDelta, TokenUsage,
    MAX_EVENT_LINE_BYTES,
};
use crate::adapters::{
    build_shim_mcp_json, extract_one_shot_tool_calls, harvest_cli_models_from_home,
    link_or_copy_auth_files, redact_discovered_models, render_one_shot_prompt, sanitize_model_arg,
    sanitize_reasoning_effort, AdapterConfig, AgentEngine, AutonomousRunRequest,
    AutonomousRunResult, CliHarnessAdapter, OneShotRequest, OneShotResponse,
};
use crate::exec_daemon::{EphemeralFile, ExecClient, ExecRequest, TASK_HOME_PLACEHOLDER};
use crate::sandbox::{
    apply_autonomous_process_limits, configure_process_group, detect_sandbox_runtime,
    inject_scoped_engine_api_key, redact_secrets, scrub_child_env, write_secret_file_atomic,
    ProcessGroupGuard, SandboxRuntime,
};

/// Pure helper computing `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` from platform/enclave posture.
pub fn resolve_claude_subprocess_env_scrub_value(
    is_macos: bool,
    sandbox_runtime: SandboxRuntime,
    has_bwrap: bool,
) -> &'static str {
    if is_macos {
        return "1";
    }
    if matches!(sandbox_runtime, SandboxRuntime::GVisor) {
        return "0";
    }
    if has_bwrap {
        "1"
    } else {
        "0"
    }
}

/// Compute (and memoize) the safe `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` value for the current OS/enclave.
///
/// Claude Code v2.1+ on Linux fails fast on startup with `"bubblewrap is required"` when
/// `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` is set without a runnable `bwrap` binary (and
/// gVisor + `drop: ["ALL"]` + `allowPrivilegeEscalation: false` forbids nested user-ns
/// `bwrap` anyway, while already providing stronger kernel-level enclave isolation).
/// On macOS (native Seatbelt) and non-gVisor Linux hosts that have `bwrap` installed,
/// keep `"1"` enabled for defense-in-depth.
pub fn claude_subprocess_env_scrub_value() -> &'static str {
    static CACHED: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    CACHED.get_or_init(|| {
        if cfg!(target_os = "macos") {
            return resolve_claude_subprocess_env_scrub_value(
                true,
                SandboxRuntime::Unverified,
                false,
            );
        }
        let runtime = detect_sandbox_runtime();
        let has_bwrap = ["/usr/bin/bwrap", "/bin/bwrap"]
            .iter()
            .any(|p| Path::new(p).is_file())
            || std::env::var_os("PATH")
                .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join("bwrap").is_file()))
                .unwrap_or(false);
        resolve_claude_subprocess_env_scrub_value(false, runtime, has_bwrap)
    })
}

pub struct ClaudeAdapter {
    config: AdapterConfig,
}

impl ClaudeAdapter {
    pub fn new(config: AdapterConfig) -> Self {
        Self { config }
    }

    /// Render `$HOME/.claude/settings.json` for an explicit model selection so
    /// `/model`-only models (e.g. `claude-mythos-5-2`) follow Claude Code's exact
    /// `/model` persistence path even under `--setting-sources ""`.
    pub fn render_model_settings_json(model: Option<&str>) -> Option<Vec<u8>> {
        let m = sanitize_model_arg(model)?;
        serde_json::to_vec_pretty(&json!({ "model": m })).ok()
    }

    /// Prepare an isolated per-task `HOME` directory OUTSIDE any workbench and
    /// link/copy read-only `.claude` credentials from the mounted auth dir,
    /// optionally staging `.claude/settings.json` when a model is selected.
    fn prepare_isolated_home(
        &self,
        mcp_config: &Value,
        model: Option<&str>,
    ) -> Result<(tempfile::TempDir, PathBuf, Option<PathBuf>)> {
        let isolated = tempfile::Builder::new()
            .prefix("nano-claude-home-")
            .tempdir()
            .context("create isolated Claude HOME")?;

        let dot_claude = isolated.path().join(".claude");
        std::fs::create_dir_all(&dot_claude)?;

        // Mount RO credentials from `/var/run/nano-agent-auth/claude` (or override)
        let mount_auth = self.config.auth_dir_for(AgentEngine::Claude);
        if mount_auth.join(".claude").is_dir() {
            link_or_copy_auth_files(&mount_auth.join(".claude"), &dot_claude)?;
        } else {
            link_or_copy_auth_files(&mount_auth, &dot_claude)?;
        }

        // Also overlay writable refreshed auth state if present
        let state_auth = self.config.writable_auth_state_dir(AgentEngine::Claude);
        if state_auth.is_dir() {
            link_or_copy_auth_files(&state_auth, &dot_claude)?;
        }

        // Stage `.claude/settings.json` atomically AFTER auth files so it never
        // follows a symlink into the mounted RO volume and always overrides any
        // stale `settings.json` from the host/mount.
        let settings_path = if let Some(settings_bytes) = Self::render_model_settings_json(model) {
            let path = dot_claude.join("settings.json");
            let _ = std::fs::remove_file(&path);
            write_secret_file_atomic(&path, &settings_bytes)?;
            Some(path)
        } else {
            None
        };

        let mcp_path = isolated.path().join("mcp.json");
        std::fs::write(&mcp_path, serde_json::to_vec_pretty(mcp_config)?)?;

        Ok((isolated, mcp_path, settings_path))
    }

    /// Build the exact `claude -p` argv for one-shot bridge / probe mode (pure helper for testing).
    pub fn build_one_shot_args(
        mcp_config_path: &Path,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        system_prompt: Option<&str>,
    ) -> Vec<String> {
        Self::build_one_shot_args_with_settings(
            mcp_config_path,
            None,
            model,
            reasoning_effort,
            system_prompt,
        )
    }

    /// Build the exact `claude -p` argv for one-shot mode, optionally passing
    /// `--settings <path>` alongside `--model <id>`.
    pub fn build_one_shot_args_with_settings(
        mcp_config_path: &Path,
        settings_path: Option<&Path>,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        system_prompt: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec![
            "-p".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
            "--strict-mcp-config".to_string(),
            "--mcp-config".to_string(),
            mcp_config_path.to_string_lossy().to_string(),
            "--disable-slash-commands".to_string(),
            "--setting-sources".to_string(),
            String::new(),
            "--permission-mode".to_string(),
            "dontAsk".to_string(),
            "--tools".to_string(),
            String::new(),
            "--disallowed-tools".to_string(),
            "WebFetch,WebSearch".to_string(),
            "--max-turns".to_string(),
            "1".to_string(),
        ];
        if let Some(settings) = settings_path {
            args.push("--settings".to_string());
            args.push(settings.to_string_lossy().to_string());
        }
        if let Some(m) = sanitize_model_arg(model) {
            args.push("--model".to_string());
            args.push(m);
        }
        if let Some(effort) = sanitize_reasoning_effort(reasoning_effort) {
            args.push("--effort".to_string());
            args.push(effort.to_string());
        }
        if let Some(sys) = system_prompt.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--append-system-prompt".to_string());
            args.push(sys.to_string());
        }
        args
    }

    /// Build the exact `claude -p` argv for autonomous multi-turn hunt sweeps.
    pub fn build_autonomous_args(
        mcp_config_path: &Path,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        system_prompt: &str,
        max_turns: u32,
    ) -> Vec<String> {
        Self::build_autonomous_args_with_settings(
            mcp_config_path,
            None,
            model,
            reasoning_effort,
            system_prompt,
            max_turns,
        )
    }

    /// Build the exact `claude -p` argv for autonomous sweeps, optionally passing
    /// `--settings <path>` alongside `--model <id>`.
    pub fn build_autonomous_args_with_settings(
        mcp_config_path: &Path,
        settings_path: Option<&Path>,
        model: Option<&str>,
        reasoning_effort: Option<&str>,
        system_prompt: &str,
        max_turns: u32,
    ) -> Vec<String> {
        let mut args = vec![
            "-p".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
            "--strict-mcp-config".to_string(),
            "--mcp-config".to_string(),
            mcp_config_path.to_string_lossy().to_string(),
            "--disable-slash-commands".to_string(),
            "--setting-sources".to_string(),
            String::new(),
            "--permission-mode".to_string(),
            "dontAsk".to_string(),
            "--disallowed-tools".to_string(),
            "WebFetch,WebSearch".to_string(),
            "--max-turns".to_string(),
            max_turns.max(1).to_string(),
        ];
        if let Some(settings) = settings_path {
            args.push("--settings".to_string());
            args.push(settings.to_string_lossy().to_string());
        }
        if let Some(m) = sanitize_model_arg(model) {
            args.push("--model".to_string());
            args.push(m);
        }
        if let Some(effort) = sanitize_reasoning_effort(reasoning_effort) {
            args.push("--effort".to_string());
            args.push(effort.to_string());
        }
        if !system_prompt.trim().is_empty() {
            args.push("--append-system-prompt".to_string());
            args.push(system_prompt.to_string());
        }
        args
    }

    async fn run_one_shot_via_exec_daemon(
        &self,
        exec_sock: &Path,
        req: &OneShotRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamDelta>>,
    ) -> Result<OneShotResponse> {
        let empty_mcp = json!({ "mcpServers": {} });
        let mcp_bytes = serde_json::to_vec_pretty(&empty_mcp)?;
        let mcp_placeholder = PathBuf::from(format!("{TASK_HOME_PLACEHOLDER}/mcp.json"));
        let mut home_files = vec![EphemeralFile::from_bytes("mcp.json", &mcp_bytes)];
        let settings_placeholder = Self::render_model_settings_json(req.model.as_deref()).map(
            |settings_bytes| {
                home_files.push(EphemeralFile::from_bytes(
                    ".claude/settings.json",
                    &settings_bytes,
                ));
                PathBuf::from(format!("{TASK_HOME_PLACEHOLDER}/.claude/settings.json"))
            },
        );
        let (system, prompt) = render_one_shot_prompt(req);
        let args = Self::build_one_shot_args_with_settings(
            &mcp_placeholder,
            settings_placeholder.as_deref(),
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
            system.as_deref(),
        );

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Claude, req.api_key_override.as_deref())?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: Some(prompt),
            cwd: None,
            shim_socket_path: None,
            timeout_ms: req.timeout.as_millis().max(100) as u64,
            active_auth,
            home_files,
            extra_env: vec![(
                "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB".to_string(),
                claude_subprocess_env_scrub_value().to_string(),
            )],
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let mut byte_budget = StreamByteBudget::default();
        let mut raw_frames = Vec::new();
        let mut streamed_text = String::new();
        let mut result_text: Option<String> = None;
        let mut result_is_error = false;
        let mut usage = TokenUsage::default();
        let mut cost_usd: Option<f64> = None;

        let client = ExecClient::new(exec_sock.to_path_buf());
        let cancel = Arc::new(AtomicBool::new(false));
        let exec_resp = client
            .exec_streaming(&exec_req, cancel, |bytes| {
                if byte_budget.record(bytes.len()).is_err() {
                    tracing::warn!("claude stream exceeded 64 MiB limit; terminating");
                    return false;
                }
                let Some(frame) = parse_and_redact_frame(&bytes, &extra_refs) else {
                    return true;
                };
                if let Some(text) = extract_assistant_frame_text(&frame) {
                    if let Some(tx) = &stream_tx {
                        let _ = tx.send(StreamDelta::Content(text.clone()));
                    }
                    if !streamed_text.is_empty() {
                        streamed_text.push('\n');
                    }
                    streamed_text.push_str(&text);
                }
                let (frame_usage, frame_cost) = extract_usage_and_cost(&frame);
                if let Some(u) = frame_usage {
                    usage = u;
                }
                if let Some(c) = frame_cost {
                    cost_usd = Some(c);
                }
                if frame.get("type").and_then(Value::as_str) == Some("result") {
                    if frame.get("is_error").and_then(Value::as_bool) == Some(true)
                        || frame.get("subtype").and_then(Value::as_str) == Some("error")
                    {
                        result_is_error = true;
                    }
                    if let Some(r) = frame.get("result").and_then(Value::as_str) {
                        result_text = Some(r.to_string());
                    }
                }
                raw_frames.push(frame);
                true
            })
            .await?;

        if let Some(tx) = &stream_tx {
            let _ = tx.send(StreamDelta::Done);
        }

        if exec_resp.timed_out {
            anyhow::bail!("claude one-shot timed out after {:?}", req.timeout);
        }
        if !exec_resp.ok || result_is_error {
            let detail = result_text
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    let s = redact_secrets(exec_resp.stderr.trim(), &extra_refs);
                    (!s.is_empty()).then_some(s)
                })
                .or(exec_resp.error)
                .unwrap_or_else(|| format!("claude exited with status {:?}", exec_resp.exit_code));
            anyhow::bail!("claude completion failed: {detail}");
        }
        if raw_frames.is_empty() {
            anyhow::bail!("claude produced no valid stream-json frames");
        }

        let content = result_text
            .filter(|s| !s.is_empty())
            .unwrap_or(streamed_text);
        let content = redact_secrets(&content, &extra_refs);
        let tool_calls = extract_one_shot_tool_calls(&content, &req.tools);
        let finish_reason = if tool_calls.is_empty() {
            "stop".to_string()
        } else {
            "tool_calls".to_string()
        };

        usage.recompute_total();
        let resolved_model = req
            .model
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| "claude-sonnet".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Claude,
            model: resolved_model,
            content: if tool_calls.is_empty() {
                content
            } else {
                String::new()
            },
            tool_calls,
            usage,
            cost_usd,
            finish_reason,
            raw_frames,
            discovered_models: redact_discovered_models(exec_resp.discovered_models, &extra_refs),
        })
    }

    async fn run_autonomous_via_exec_daemon(
        &self,
        exec_sock: &Path,
        req: &AutonomousRunRequest,
        event_tx: Option<mpsc::UnboundedSender<Value>>,
        cancel: Arc<AtomicBool>,
    ) -> Result<AutonomousRunResult> {
        std::fs::create_dir_all(&req.workbench_dir)?;
        std::fs::write(req.workbench_dir.join("CLAUDE.md"), &req.claude_md)?;

        let mcp_json = build_shim_mcp_json(&req.shim_bin_path, &req.shim_sock_path);
        let mcp_bytes = serde_json::to_vec_pretty(&mcp_json)?;
        let mcp_placeholder = PathBuf::from(format!("{TASK_HOME_PLACEHOLDER}/mcp.json"));
        let mut home_files = vec![EphemeralFile::from_bytes("mcp.json", &mcp_bytes)];
        let settings_placeholder = Self::render_model_settings_json(req.model.as_deref()).map(
            |settings_bytes| {
                home_files.push(EphemeralFile::from_bytes(
                    ".claude/settings.json",
                    &settings_bytes,
                ));
                PathBuf::from(format!("{TASK_HOME_PLACEHOLDER}/.claude/settings.json"))
            },
        );

        let args = Self::build_autonomous_args_with_settings(
            &mcp_placeholder,
            settings_placeholder.as_deref(),
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
            &req.system_prompt,
            req.limits.max_turns,
        );

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Claude, None)?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: Some(req.user_prompt.clone()),
            cwd: Some(req.workbench_dir.to_string_lossy().to_string()),
            shim_socket_path: Some(req.shim_sock_path.to_string_lossy().to_string()),
            timeout_ms: req.wall_timeout.as_millis().max(100) as u64,
            active_auth,
            home_files,
            extra_env: vec![(
                "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB".to_string(),
                claude_subprocess_env_scrub_value().to_string(),
            )],
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let started = Instant::now();
        let mut byte_budget = StreamByteBudget::default();
        let mut meter = SweepMeter::default();
        let mut token_usage = TokenUsage::default();
        let mut cost_usd: Option<f64> = None;
        let mut final_text = String::new();
        let mut transcript = Vec::new();
        let mut terminated_reason: Option<String> = None;

        let client = ExecClient::new(exec_sock.to_path_buf());
        let exec_resp = client
            .exec_streaming(&exec_req, Arc::clone(&cancel), |bytes| {
                if byte_budget.record(bytes.len()).is_err() {
                    terminated_reason = Some("stream_byte_limit_exceeded".to_string());
                    return false;
                }
                let Some(frame) = parse_and_redact_frame(&bytes, &extra_refs) else {
                    return true;
                };
                meter.observe_with_row_budget(&frame, req.limits.max_rows);
                if let Some(txt) = extract_assistant_frame_text(&frame) {
                    final_text = txt;
                }
                let (u, c) = extract_usage_and_cost(&frame);
                if let Some(u) = u {
                    token_usage = u;
                }
                if let Some(c) = c {
                    cost_usd = Some(c);
                }
                if frame.get("type").and_then(Value::as_str) == Some("result") {
                    if let Some(r) = frame.get("result").and_then(Value::as_str) {
                        if !r.trim().is_empty() {
                            final_text = r.to_string();
                        }
                    }
                }
                if let Some(tx) = &event_tx {
                    let _ = tx.send(frame.clone());
                }
                transcript.push(frame);

                if req.limits.breached(&meter.usage(started.elapsed().as_secs())) {
                    terminated_reason = Some("budget_exhausted".to_string());
                    return false;
                }
                true
            })
            .await?;

        if terminated_reason.is_none() {
            if cancel.load(Ordering::Relaxed) {
                terminated_reason = Some("cancelled".to_string());
            } else if exec_resp.timed_out {
                terminated_reason = Some("wall_timeout".to_string());
            } else if let Some(err) = exec_resp.error {
                terminated_reason = Some(err);
            }
        }

        token_usage.recompute_total();
        Ok(AutonomousRunResult {
            engine: AgentEngine::Claude,
            model: req.model.clone(),
            exit_code: exec_resp.exit_code,
            budget_usage: meter.usage(started.elapsed().as_secs()),
            token_usage,
            cost_usd,
            trail: meter.trail,
            final_text: redact_secrets(&final_text, &extra_refs),
            transcript,
            terminated_reason,
        })
    }
}

#[async_trait]
impl CliHarnessAdapter for ClaudeAdapter {
    fn engine(&self) -> AgentEngine {
        AgentEngine::Claude
    }

    fn binary_path(&self) -> PathBuf {
        self.config.resolve_binary(AgentEngine::Claude)
    }

    async fn cli_version(&self) -> Result<String> {
        self.config.probe_engine_version(AgentEngine::Claude).await
    }

    async fn run_one_shot(
        &self,
        req: &OneShotRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamDelta>>,
    ) -> Result<OneShotResponse> {
        if let Some(ref exec_sock) = self.config.exec_socket {
            return self
                .run_one_shot_via_exec_daemon(exec_sock, req, stream_tx)
                .await;
        }
        let empty_mcp = json!({ "mcpServers": {} });
        let (isolated_home, mcp_path, settings_path) =
            self.prepare_isolated_home(&empty_mcp, req.model.as_deref())?;
        let scratch_cwd = tempfile::Builder::new()
            .prefix("nano-claude-oneshot-")
            .tempdir()
            .context("create one-shot cwd")?;
        let tmp_dir = scratch_cwd.path().join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let (system, prompt) = render_one_shot_prompt(req);
        let args = Self::build_one_shot_args_with_settings(
            &mcp_path,
            settings_path.as_deref(),
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
            system.as_deref(),
        );

        let home_str = isolated_home.path().to_string_lossy().to_string();
        let tmp_str = tmp_dir.to_string_lossy().to_string();
        let mut cmd = tokio::process::Command::new(self.binary_path());
        cmd.current_dir(scratch_cwd.path())
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let (auth_mode, scoped_key) = self
            .config
            .resolve_auth_mode_and_key(AgentEngine::Claude, req.api_key_override.as_deref());

        scrub_child_env(
            &mut cmd,
            &[
                ("HOME", &home_str),
                ("TMPDIR", &tmp_str),
                (
                    "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
                    claude_subprocess_env_scrub_value(),
                ),
            ],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Claude.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn claude CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let stdout = child.stdout.take().context("claude stdout missing")?;
        let stderr_handle = spawn_bounded_stderr(child.stderr.take());

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let mut reader = BufReader::new(stdout);
        let mut byte_budget = StreamByteBudget::default();
        let mut raw_frames = Vec::new();
        let mut streamed_text = String::new();
        let mut result_text: Option<String> = None;
        let mut result_is_error = false;
        let mut usage = TokenUsage::default();
        let mut cost_usd: Option<f64> = None;

        let deadline = tokio::time::Instant::now() + req.timeout;
        let mut timed_out = false;

        loop {
            let next = tokio::time::timeout_at(
                deadline,
                next_bounded_line(&mut reader, MAX_EVENT_LINE_BYTES),
            )
            .await;

            match next {
                Err(_) => {
                    timed_out = true;
                    break;
                }
                Ok(Err(e)) => {
                    guard
                        .terminate_gracefully(
                            &mut child,
                            Duration::from_millis(300),
                            Duration::from_secs(1),
                        )
                        .await;
                    return Err(e).context("read claude stdout stream");
                }
                Ok(Ok(BoundedLine::Eof)) => break,
                Ok(Ok(BoundedLine::TooLong)) => {
                    tracing::warn!("claude stream-json line exceeded 8 MiB limit; skipping");
                    continue;
                }
                Ok(Ok(BoundedLine::Line(bytes))) => {
                    if byte_budget.record(bytes.len()).is_err() {
                        tracing::warn!("claude stream exceeded 64 MiB limit; terminating");
                        break;
                    }
                    let Some(frame) = parse_and_redact_frame(&bytes, &extra_refs) else {
                        continue;
                    };

                    if let Some(text) = extract_assistant_frame_text(&frame) {
                        if let Some(tx) = &stream_tx {
                            let _ = tx.send(StreamDelta::Content(text.clone()));
                        }
                        if !streamed_text.is_empty() {
                            streamed_text.push('\n');
                        }
                        streamed_text.push_str(&text);
                    }

                    let (frame_usage, frame_cost) = extract_usage_and_cost(&frame);
                    if let Some(u) = frame_usage {
                        usage = u;
                    }
                    if let Some(c) = frame_cost {
                        cost_usd = Some(c);
                    }

                    if frame.get("type").and_then(Value::as_str) == Some("result") {
                        if frame.get("is_error").and_then(Value::as_bool) == Some(true)
                            || frame.get("subtype").and_then(Value::as_str) == Some("error")
                        {
                            result_is_error = true;
                        }
                        if let Some(r) = frame.get("result").and_then(Value::as_str) {
                            result_text = Some(r.to_string());
                        }
                    }

                    raw_frames.push(frame);
                }
            }
        }

        if timed_out {
            guard
                .terminate_gracefully(
                    &mut child,
                    Duration::from_millis(300),
                    Duration::from_secs(1),
                )
                .await;
            anyhow::bail!("claude one-shot timed out after {:?}", req.timeout);
        }

        let status = match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
            Ok(Ok(status)) => {
                guard.kill_now();
                guard.disarm();
                status
            }
            _ => {
                guard
                    .terminate_gracefully(
                        &mut child,
                        Duration::from_millis(300),
                        Duration::from_secs(1),
                    )
                    .await;
                anyhow::bail!("claude child did not exit after stdout EOF");
            }
        };

        // Harvest Claude Code's local model catalog cache BEFORE `isolated_home` drops.
        let discovered_models = redact_discovered_models(
            harvest_cli_models_from_home(AgentEngine::Claude, isolated_home.path()),
            &extra_refs,
        );

        let stderr_text = stderr_handle.await.unwrap_or_default();
        if let Some(tx) = &stream_tx {
            let _ = tx.send(StreamDelta::Done);
        }

        if !status.success() || result_is_error {
            let detail = result_text
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    let s = redact_secrets(stderr_text.trim(), &extra_refs);
                    (!s.is_empty()).then_some(s)
                })
                .unwrap_or_else(|| format!("claude exited with status {:?}", status.code()));
            anyhow::bail!("claude completion failed: {detail}");
        }

        if raw_frames.is_empty() {
            anyhow::bail!("claude produced no valid stream-json frames");
        }

        let content = result_text
            .filter(|s| !s.is_empty())
            .unwrap_or(streamed_text);
        let content = redact_secrets(&content, &extra_refs);
        let tool_calls = extract_one_shot_tool_calls(&content, &req.tools);
        let finish_reason = if tool_calls.is_empty() {
            "stop".to_string()
        } else {
            "tool_calls".to_string()
        };

        usage.recompute_total();
        let resolved_model = req
            .model
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| "claude-sonnet".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Claude,
            model: resolved_model,
            content: if tool_calls.is_empty() {
                content
            } else {
                String::new()
            },
            tool_calls,
            usage,
            cost_usd,
            finish_reason,
            raw_frames,
            discovered_models,
        })
    }

    async fn run_autonomous(
        &self,
        req: &AutonomousRunRequest,
        event_tx: Option<mpsc::UnboundedSender<Value>>,
        cancel: Arc<AtomicBool>,
    ) -> Result<AutonomousRunResult> {
        if let Some(ref exec_sock) = self.config.exec_socket {
            return self
                .run_autonomous_via_exec_daemon(exec_sock, req, event_tx, cancel)
                .await;
        }
        std::fs::create_dir_all(&req.workbench_dir)?;
        std::fs::write(req.workbench_dir.join("CLAUDE.md"), &req.claude_md)?;

        let mcp_json = build_shim_mcp_json(&req.shim_bin_path, &req.shim_sock_path);
        let (isolated_home, mcp_path, settings_path) =
            self.prepare_isolated_home(&mcp_json, req.model.as_deref())?;
        let tmp_dir = req.workbench_dir.join(".tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let args = Self::build_autonomous_args_with_settings(
            &mcp_path,
            settings_path.as_deref(),
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
            &req.system_prompt,
            req.limits.max_turns,
        );

        let home_str = isolated_home.path().to_string_lossy().to_string();
        let tmp_str = tmp_dir.to_string_lossy().to_string();
        let sock_str = req.shim_sock_path.to_string_lossy().to_string();

        let mut cmd = tokio::process::Command::new(self.binary_path());
        cmd.current_dir(&req.workbench_dir)
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let (auth_mode, scoped_key) = self
            .config
            .resolve_auth_mode_and_key(AgentEngine::Claude, None);

        scrub_child_env(
            &mut cmd,
            &[
                ("HOME", &home_str),
                ("TMPDIR", &tmp_str),
                ("NANO_SHIM_SOCK", &sock_str),
                (
                    "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
                    claude_subprocess_env_scrub_value(),
                ),
            ],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Claude.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn claude CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(req.user_prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let stdout = child.stdout.take().context("claude stdout missing")?;
        let _stderr = spawn_bounded_stderr(child.stderr.take());

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + req.wall_timeout;
        let mut reader = BufReader::new(stdout);
        let mut byte_budget = StreamByteBudget::default();
        let mut meter = SweepMeter::default();
        let mut token_usage = TokenUsage::default();
        let mut cost_usd: Option<f64> = None;
        let mut final_text = String::new();
        let mut transcript = Vec::new();
        let mut terminated_reason: Option<String> = None;

        let mut check_tick = tokio::time::interval(Duration::from_millis(250));
        check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if cancel.load(Ordering::Relaxed) {
                terminated_reason = Some("cancelled".to_string());
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                terminated_reason = Some("wall_timeout".to_string());
                break;
            }

            tokio::select! {
                _ = check_tick.tick() => {
                    if cancel.load(Ordering::Relaxed) {
                        terminated_reason = Some("cancelled".to_string());
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        terminated_reason = Some("wall_timeout".to_string());
                        break;
                    }
                }
                line = next_bounded_line(&mut reader, MAX_EVENT_LINE_BYTES) => {
                    match line {
                        Ok(BoundedLine::Eof) => break,
                        Ok(BoundedLine::TooLong) => {
                            tracing::warn!("claude autonomous line exceeded 8 MiB; skipping");
                        }
                        Err(e) => {
                            terminated_reason = Some(format!("stream_read_error: {e}"));
                            break;
                        }
                        Ok(BoundedLine::Line(bytes)) => {
                            if byte_budget.record(bytes.len()).is_err() {
                                terminated_reason = Some("stream_byte_limit_exceeded".to_string());
                                break;
                            }
                            let Some(frame) = parse_and_redact_frame(&bytes, &extra_refs) else {
                                continue;
                            };
                            meter.observe_with_row_budget(&frame, req.limits.max_rows);
                            if let Some(txt) = extract_assistant_frame_text(&frame) {
                                final_text = txt;
                            }
                            let (u, c) = extract_usage_and_cost(&frame);
                            if let Some(u) = u {
                                token_usage = u;
                            }
                            if let Some(c) = c {
                                cost_usd = Some(c);
                            }
                            if frame.get("type").and_then(Value::as_str) == Some("result") {
                                if let Some(r) = frame.get("result").and_then(Value::as_str) {
                                    if !r.trim().is_empty() {
                                        final_text = r.to_string();
                                    }
                                }
                            }
                            if let Some(tx) = &event_tx {
                                let _ = tx.send(frame.clone());
                            }
                            transcript.push(frame);

                            let usage_now = meter.usage(started.elapsed().as_secs());
                            if req.limits.breached(&usage_now) {
                                terminated_reason = Some("budget_exhausted".to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }

        let exit_code = if terminated_reason.is_some() {
            guard
                .terminate_gracefully(
                    &mut child,
                    Duration::from_millis(400),
                    Duration::from_secs(2),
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
                            Duration::from_millis(400),
                            Duration::from_secs(2),
                        )
                        .await;
                    None
                }
            }
        };

        token_usage.recompute_total();
        Ok(AutonomousRunResult {
            engine: AgentEngine::Claude,
            model: req.model.clone(),
            exit_code,
            budget_usage: meter.usage(started.elapsed().as_secs()),
            token_usage,
            cost_usd,
            trail: meter.trail,
            final_text: redact_secrets(&final_text, &extra_refs),
            transcript,
            terminated_reason,
        })
    }
}

pub(crate) fn spawn_bounded_stderr(
    stderr: Option<tokio::process::ChildStderr>,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let Some(mut err) = stderr else {
            return String::new();
        };
        let mut kept = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        const MAX_STDERR: usize = 64 * 1024;
        loop {
            match err.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let rem = MAX_STDERR.saturating_sub(kept.len());
                    if rem > 0 {
                        kept.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&kept).to_string()
    })
}
