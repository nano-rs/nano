// SPDX-License-Identifier: AGPL-3.0-or-later

//! `CodexAdapter` (`codex -a never exec --json --color never --skip-git-repo-check`),
//! newest-wins `auth.json` rotation sync (`sync_newer_codex_auth`), and `codex_translate`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::adapters::claude::spawn_bounded_stderr;
use crate::adapters::meter::SweepMeter;
use crate::adapters::stream::{
    extract_assistant_frame_text, extract_usage_and_cost, next_bounded_line,
    parse_and_redact_frame, BoundedLine, StreamByteBudget, StreamDelta, TokenUsage,
    MAX_EVENT_LINE_BYTES,
};
use crate::adapters::{
    extract_one_shot_tool_calls, harvest_cli_models_from_home, redact_discovered_models,
    render_one_shot_prompt, sanitize_model_arg, sanitize_reasoning_effort, AdapterConfig,
    AgentEngine, AutonomousRunRequest, AutonomousRunResult, CliHarnessAdapter, OneShotRequest,
    OneShotResponse,
};
use crate::exec_daemon::{EphemeralFile, ExecClient, ExecRequest};
use crate::sandbox::{
    apply_autonomous_process_limits, configure_process_group, inject_scoped_engine_api_key,
    redact_secrets, scrub_child_env, write_secret_file_atomic, ProcessGroupGuard,
};

pub struct CodexAdapter {
    config: AdapterConfig,
}

impl CodexAdapter {
    pub fn new(config: AdapterConfig) -> Self {
        Self { config }
    }

    /// Generate isolated `CODEX_HOME/config.toml` pointing MCP ONLY to `nano-shim mcp-stdio`
    /// (or zero MCP servers for one-shot mode) with `shell_environment_policy.inherit = "none"`.
    pub fn render_config_toml(shim: Option<(&Path, &Path)>) -> String {
        let mut toml = String::from(
            "allow_login_shell = false\n\
             \n\
             [shell_environment_policy]\n\
             inherit = \"none\"\n\
             include_only = [\"PATH\", \"LANG\", \"LC_ALL\", \"TMPDIR\"]\n",
        );
        if let Some((shim_bin, shim_sock)) = shim {
            let bin = serde_json::to_string(&shim_bin.to_string_lossy().to_string())
                .unwrap_or_else(|_| "\"nano-shim\"".to_string());
            let sock = serde_json::to_string(&shim_sock.to_string_lossy().to_string())
                .unwrap_or_else(|_| "\"\"".to_string());
            toml.push_str(&format!(
                "\n\
                 [mcp_servers.nano]\n\
                 command = {bin}\n\
                 args = [\"mcp-stdio\", \"--server\", \"nano\"]\n\
                 env = {{ NANO_SHIM_SOCK = {sock} }}\n\
                 \n\
                 [mcp_servers.hunt]\n\
                 command = {bin}\n\
                 args = [\"mcp-stdio\", \"--server\", \"hunt\"]\n\
                 env = {{ NANO_SHIM_SOCK = {sock} }}\n"
            ));
        }
        toml
    }

    fn prepare_isolated_codex_home(
        &self,
        shim: Option<(&Path, &Path)>,
    ) -> Result<tempfile::TempDir> {
        let isolated = tempfile::Builder::new()
            .prefix("nano-codex-home-")
            .tempdir()
            .context("create isolated CODEX_HOME")?;

        // Sync newest auth.json from mounted RO secret dir AND writable state dir
        let mount_auth = self.config.auth_dir_for(AgentEngine::Codex);
        let state_auth = self.config.writable_auth_state_dir(AgentEngine::Codex);
        let _ = sync_newer_codex_auth(&mount_auth, isolated.path());
        let _ = sync_newer_codex_auth(&state_auth, isolated.path());

        let config_toml = Self::render_config_toml(shim);
        std::fs::write(isolated.path().join("config.toml"), config_toml)?;

        Ok(isolated)
    }

    fn sync_back_rotated_auth(&self, isolated_home: &Path) {
        let state_auth = self.config.writable_auth_state_dir(AgentEngine::Codex);
        if std::fs::create_dir_all(&state_auth).is_ok() {
            if let Err(e) = sync_newer_codex_auth(isolated_home, &state_auth) {
                tracing::warn!(error = %e, "failed to sync rotated codex auth.json back to state dir");
            }
        }
    }

    /// Codex features that give a run a tool (NAN-6321). Codex aborts on a feature
    /// name it does not know, so a CLI bump that renames one fails the request
    /// instead of quietly keeping the tool.
    pub const TOOL_FEATURES: &'static [&'static str] = &[
        "shell_tool",
        "unified_exec",
        "code_mode_host",
        "apps",
        "plugins",
        "remote_plugin",
        "browser_use",
        "browser_use_external",
        "browser_use_full_cdp_access",
        "computer_use",
        "in_app_browser",
        "image_generation",
        "view_image",
        "multi_agent",
        "hooks",
        "goals",
        "tool_suggest",
        "skill_mcp_dependency_install",
        "sleep_tool",
        "workspace_dependencies",
        "shell_snapshot",
    ];

    /// Build `codex` argv for one-shot mode: text in, text out, no tools. The
    /// read-only sandbox alone still offers a shell that can read every file.
    pub fn build_one_shot_args(
        model: Option<&str>,
        reasoning_effort: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec![
            "-a".to_string(),
            "never".to_string(),
            "exec".to_string(),
            "--json".to_string(),
            "--color".to_string(),
            "never".to_string(),
            "--skip-git-repo-check".to_string(),
            "-s".to_string(),
            "read-only".to_string(),
            "-c".to_string(),
            "allow_login_shell=false".to_string(),
            "-c".to_string(),
            "shell_environment_policy.inherit=none".to_string(),
            "--strict-config".to_string(),
            "--ignore-rules".to_string(),
            "--ephemeral".to_string(),
            "-c".to_string(),
            "web_search=\"disabled\"".to_string(),
            "-c".to_string(),
            "agents.enabled=false".to_string(),
        ];
        for feature in Self::TOOL_FEATURES {
            args.push("--disable".to_string());
            args.push(feature.to_string());
        }
        if let Some(m) = sanitize_model_arg(model) {
            args.push("-m".to_string());
            args.push(m);
        }
        if let Some(effort) = sanitize_reasoning_effort(reasoning_effort) {
            args.push("-c".to_string());
            args.push(format!("model_reasoning_effort={effort}"));
        }
        args.push("-".to_string());
        args
    }

    /// Build `codex` argv for autonomous multi-turn sweeps.
    pub fn build_autonomous_args(
        model: Option<&str>,
        reasoning_effort: Option<&str>,
    ) -> Vec<String> {
        let mut args = vec![
            "-a".to_string(),
            "never".to_string(),
            "exec".to_string(),
            "--json".to_string(),
            "--color".to_string(),
            "never".to_string(),
            "--skip-git-repo-check".to_string(),
            "-c".to_string(),
            "allow_login_shell=false".to_string(),
            "-c".to_string(),
            "shell_environment_policy.inherit=none".to_string(),
        ];
        if let Some(m) = sanitize_model_arg(model) {
            args.push("-m".to_string());
            args.push(m);
        }
        if let Some(effort) = sanitize_reasoning_effort(reasoning_effort) {
            args.push("-c".to_string());
            args.push(format!("model_reasoning_effort={effort}"));
        }
        args.push("-".to_string());
        args
    }

    fn persist_rotated_auth_files(&self, rotated: &[EphemeralFile]) {
        if rotated.is_empty() {
            return;
        }
        let state_auth = self.config.writable_auth_state_dir(AgentEngine::Codex);
        if std::fs::create_dir_all(&state_auth).is_err() {
            return;
        }
        for file in rotated {
            if file.rel_path == "auth.json" {
                if let Ok(bytes) = file.decode_bytes() {
                    if let Err(e) = write_secret_file_atomic(&state_auth.join("auth.json"), &bytes) {
                        tracing::warn!(error = %e, "failed to persist rotated codex auth.json");
                    }
                }
            }
        }
    }

    async fn run_one_shot_via_exec_daemon(
        &self,
        exec_sock: &Path,
        req: &OneShotRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamDelta>>,
    ) -> Result<OneShotResponse> {
        let config_toml = Self::render_config_toml(None);
        let (system, user_prompt) = render_one_shot_prompt(req);
        let combined_prompt = match system {
            Some(sys) => format!("{sys}\n\n{user_prompt}"),
            None => user_prompt,
        };
        let args = Self::build_one_shot_args(
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
        );

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Codex, req.api_key_override.as_deref())?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Codex,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: Some(combined_prompt),
            cwd: None,
            shim_socket_path: None,
            timeout_ms: req.timeout.as_millis().max(100) as u64,
            active_auth,
            home_files: vec![EphemeralFile::from_bytes("config.toml", config_toml.as_bytes())],
            extra_env: Vec::new(),
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let mut byte_budget = StreamByteBudget::default();
        let mut session = None;
        let mut last_text = None;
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
                    return false;
                }
                let Some(raw) = parse_and_redact_frame(&bytes, &extra_refs) else {
                    return true;
                };
                let (u, c) = extract_usage_and_cost(&raw);
                if let Some(u) = u {
                    usage.add_assign(&u);
                }
                if let Some(c) = c {
                    cost_usd = Some(c);
                }
                for frame in codex_translate(&raw, &mut session, &mut last_text) {
                    if let Some(txt) = extract_assistant_frame_text(&frame) {
                        if let Some(tx) = &stream_tx {
                            let _ = tx.send(StreamDelta::Content(txt.clone()));
                        }
                        if !streamed_text.is_empty() {
                            streamed_text.push('\n');
                        }
                        streamed_text.push_str(&txt);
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
                true
            })
            .await?;

        self.persist_rotated_auth_files(&exec_resp.rotated_auth_files);
        if let Some(tx) = &stream_tx {
            let _ = tx.send(StreamDelta::Done);
        }

        if exec_resp.timed_out {
            anyhow::bail!("codex one-shot timed out after {:?}", req.timeout);
        }
        if !exec_resp.ok || result_is_error {
            let detail = result_text
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    let s = redact_secrets(exec_resp.stderr.trim(), &extra_refs);
                    (!s.is_empty()).then_some(s)
                })
                .or(exec_resp.error)
                .unwrap_or_else(|| format!("codex exited with status {:?}", exec_resp.exit_code));
            anyhow::bail!("codex completion failed: {detail}");
        }
        if raw_frames.is_empty() {
            anyhow::bail!("codex produced no valid json stream frames");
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
            .unwrap_or_else(|| "codex".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Codex,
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
        std::fs::write(req.workbench_dir.join("AGENTS.md"), &req.agents_md)?;

        let config_toml = Self::render_config_toml(Some((&req.shim_bin_path, &req.shim_sock_path)));
        let args = Self::build_autonomous_args(
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
        );
        let combined_prompt = if req.system_prompt.trim().is_empty() {
            req.user_prompt.clone()
        } else {
            format!("{}\n\n{}", req.system_prompt, req.user_prompt)
        };

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Codex, None)?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Codex,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: Some(combined_prompt),
            cwd: Some(req.workbench_dir.to_string_lossy().to_string()),
            shim_socket_path: Some(req.shim_sock_path.to_string_lossy().to_string()),
            timeout_ms: req.wall_timeout.as_millis().max(100) as u64,
            active_auth,
            home_files: vec![EphemeralFile::from_bytes("config.toml", config_toml.as_bytes())],
            extra_env: Vec::new(),
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let started = Instant::now();
        let mut byte_budget = StreamByteBudget::default();
        let mut meter = SweepMeter::default();
        let mut session = None;
        let mut last_text = None;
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
                let Some(raw) = parse_and_redact_frame(&bytes, &extra_refs) else {
                    return true;
                };
                let (u, c) = extract_usage_and_cost(&raw);
                if let Some(u) = u {
                    token_usage.add_assign(&u);
                }
                if let Some(c) = c {
                    cost_usd = Some(c);
                }
                let mut breached = false;
                for frame in codex_translate(&raw, &mut session, &mut last_text) {
                    meter.observe_with_row_budget(&frame, req.limits.max_rows);
                    if let Some(txt) = extract_assistant_frame_text(&frame) {
                        final_text = txt;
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
                        breached = true;
                    }
                }
                if breached {
                    terminated_reason = Some("budget_exhausted".to_string());
                    return false;
                }
                true
            })
            .await?;

        self.persist_rotated_auth_files(&exec_resp.rotated_auth_files);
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
            engine: AgentEngine::Codex,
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

/// Copy `src_home/auth.json` over `dst_home/auth.json` when it is newer and different,
/// via atomic `0600` temp-file + rename so readers never observe half a rotated refresh token.
pub fn sync_newer_codex_auth(src_home: &Path, dst_home: &Path) -> Result<bool> {
    let src = src_home.join("auth.json");
    let dst = dst_home.join("auth.json");
    let modified = |path: &Path| path.metadata().and_then(|m| m.modified()).ok();
    let Some(src_time) = modified(&src) else {
        return Ok(false);
    };
    if modified(&dst).is_some_and(|dst_time| dst_time >= src_time) {
        return Ok(false);
    }
    let bytes = std::fs::read(&src).with_context(|| format!("read {}", src.display()))?;
    if std::fs::read(&dst).is_ok_and(|existing| existing == bytes) {
        return Ok(false);
    }
    write_secret_file_atomic(&dst, &bytes)
        .with_context(|| format!("atomic write {}", dst.display()))?;
    Ok(true)
}

/// Translate one `codex exec --json` frame into zero or more Claude-shaped frames.
pub fn codex_translate(
    raw: &Value,
    session: &mut Option<String>,
    last_text: &mut Option<String>,
) -> Vec<Value> {
    let item = raw.get("item");
    let item_type = || item.and_then(|i| i.get("type")).and_then(Value::as_str);

    match raw.get("type").and_then(Value::as_str) {
        Some("thread.started") => {
            let Some(id) = raw.get("thread_id").and_then(Value::as_str) else {
                return vec![];
            };
            *session = Some(id.to_string());
            vec![json!({ "type": "system", "subtype": "init", "session_id": id })]
        }
        Some("item.started") if item_type() == Some("mcp_tool_call") => {
            item.map(codex_tool_use).into_iter().collect()
        }
        Some("item.completed") => match item_type() {
            Some("agent_message") => {
                let text = item
                    .and_then(|i| i.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if text.trim().is_empty() {
                    return vec![];
                }
                *last_text = Some(text.to_string());
                vec![json!({
                    "type": "assistant",
                    "message": { "content": [{ "type": "text", "text": text }] }
                })]
            }
            Some("mcp_tool_call") => item.map(codex_tool_result).into_iter().collect(),
            Some("command_execution") => item
                .map(|i| vec![codex_command_use(i), codex_command_result(i)])
                .unwrap_or_default(),
            _ => vec![],
        },
        Some("turn.completed") => {
            let text = last_text.take().unwrap_or_default();
            let mut frame = json!({
                "type": "result",
                "subtype": "success",
                "result": text,
            });
            if let Some(usage) = raw.get("usage") {
                frame["usage"] = usage.clone();
            }
            vec![frame]
        }
        Some("turn.failed") | Some("error") => {
            let msg = raw
                .pointer("/error/message")
                .or_else(|| raw.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("codex turn failed");
            vec![json!({
                "type": "result",
                "subtype": "error",
                "is_error": true,
                "result": msg,
            })]
        }
        _ => vec![],
    }
}

fn codex_tool_use(item: &Value) -> Value {
    let server = item.get("server").and_then(Value::as_str).unwrap_or("nano");
    let tool = item.get("tool").and_then(Value::as_str).unwrap_or("tool");
    json!({
        "type": "assistant",
        "message": { "content": [{
            "type": "tool_use",
            "id": item.get("id"),
            "name": format!("mcp__{server}__{tool}"),
            "input": item.get("arguments"),
        }] }
    })
}

fn codex_tool_result(item: &Value) -> Value {
    let failed = item.get("status").and_then(Value::as_str) == Some("failed");
    let content = if failed {
        item.pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or("tool call failed")
            .to_string()
    } else {
        codex_result_text(item.get("result"))
    };
    json!({
        "type": "user",
        "message": { "content": [{
            "type": "tool_result",
            "tool_use_id": item.get("id"),
            "is_error": failed,
            "content": content,
        }] }
    })
}

fn codex_command_use(item: &Value) -> Value {
    json!({
        "type": "assistant",
        "message": { "content": [{
            "type": "tool_use",
            "id": item.get("id"),
            "name": "Shell",
            "input": { "command": item.get("command") },
        }] }
    })
}

fn codex_command_result(item: &Value) -> Value {
    let failed = item
        .get("exit_code")
        .and_then(Value::as_i64)
        .is_some_and(|code| code != 0);
    let output = item
        .get("aggregated_output")
        .and_then(Value::as_str)
        .unwrap_or("");
    json!({
        "type": "user",
        "message": { "content": [{
            "type": "tool_result",
            "tool_use_id": item.get("id"),
            "is_error": failed,
            "content": output,
        }] }
    })
}

fn codex_result_text(result: Option<&Value>) -> String {
    let Some(result) = result else {
        return String::new();
    };
    if let Some(text) = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|blocks| blocks.first())
        .and_then(|block| block.get("text"))
        .and_then(Value::as_str)
    {
        return text.to_string();
    }
    result.to_string()
}

#[async_trait]
impl CliHarnessAdapter for CodexAdapter {
    fn engine(&self) -> AgentEngine {
        AgentEngine::Codex
    }

    fn binary_path(&self) -> PathBuf {
        self.config.resolve_binary(AgentEngine::Codex)
    }

    async fn cli_version(&self) -> Result<String> {
        self.config.probe_engine_version(AgentEngine::Codex).await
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
        let isolated_codex_home = self.prepare_isolated_codex_home(None)?;
        let scratch_cwd = tempfile::Builder::new()
            .prefix("nano-codex-oneshot-")
            .tempdir()
            .context("create codex one-shot cwd")?;
        let tmp_dir = scratch_cwd.path().join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let (system, user_prompt) = render_one_shot_prompt(req);
        let combined_prompt = match system {
            Some(sys) => format!("{sys}\n\n{user_prompt}"),
            None => user_prompt,
        };
        let args = Self::build_one_shot_args(
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
        );

        let codex_home_str = isolated_codex_home.path().to_string_lossy().to_string();
        let tmp_str = tmp_dir.to_string_lossy().to_string();
        let mut cmd = tokio::process::Command::new(self.binary_path());
        cmd.current_dir(scratch_cwd.path())
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let (auth_mode, scoped_key) = self
            .config
            .resolve_auth_mode_and_key(AgentEngine::Codex, req.api_key_override.as_deref());

        scrub_child_env(
            &mut cmd,
            &[
                ("HOME", &codex_home_str),
                ("CODEX_HOME", &codex_home_str),
                ("TMPDIR", &tmp_str),
            ],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Codex.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn codex CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(combined_prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let stdout = child.stdout.take().context("codex stdout missing")?;
        let stderr_handle = spawn_bounded_stderr(child.stderr.take());
        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let mut reader = BufReader::new(stdout);
        let mut byte_budget = StreamByteBudget::default();
        let mut session = None;
        let mut last_text = None;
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
                    return Err(e).context("read codex stdout stream");
                }
                Ok(Ok(BoundedLine::Eof)) => break,
                Ok(Ok(BoundedLine::TooLong)) => continue,
                Ok(Ok(BoundedLine::Line(bytes))) => {
                    if byte_budget.record(bytes.len()).is_err() {
                        break;
                    }
                    let Some(raw) = parse_and_redact_frame(&bytes, &extra_refs) else {
                        continue;
                    };
                    let (u, c) = extract_usage_and_cost(&raw);
                    if let Some(u) = u {
                        usage.add_assign(&u);
                    }
                    if let Some(c) = c {
                        cost_usd = Some(c);
                    }

                    for frame in codex_translate(&raw, &mut session, &mut last_text) {
                        if let Some(txt) = extract_assistant_frame_text(&frame) {
                            if let Some(tx) = &stream_tx {
                                let _ = tx.send(StreamDelta::Content(txt.clone()));
                            }
                            if !streamed_text.is_empty() {
                                streamed_text.push('\n');
                            }
                            streamed_text.push_str(&txt);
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
        }

        if timed_out {
            guard
                .terminate_gracefully(
                    &mut child,
                    Duration::from_millis(300),
                    Duration::from_secs(1),
                )
                .await;
            anyhow::bail!("codex one-shot timed out after {:?}", req.timeout);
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
                anyhow::bail!("codex child did not exit after stdout EOF");
            }
        };

        self.sync_back_rotated_auth(isolated_codex_home.path());
        let discovered_models = redact_discovered_models(
            harvest_cli_models_from_home(AgentEngine::Codex, isolated_codex_home.path()),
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
                .unwrap_or_else(|| format!("codex exited with status {:?}", status.code()));
            anyhow::bail!("codex completion failed: {detail}");
        }

        if raw_frames.is_empty() {
            anyhow::bail!("codex produced no valid json stream frames");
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
            .unwrap_or_else(|| "codex".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Codex,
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
        std::fs::write(req.workbench_dir.join("AGENTS.md"), &req.agents_md)?;

        let isolated_codex_home =
            self.prepare_isolated_codex_home(Some((&req.shim_bin_path, &req.shim_sock_path)))?;
        let tmp_dir = req.workbench_dir.join(".tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let args = Self::build_autonomous_args(
            req.model.as_deref(),
            req.reasoning_effort.as_deref(),
        );
        let codex_home_str = isolated_codex_home.path().to_string_lossy().to_string();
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
            .resolve_auth_mode_and_key(AgentEngine::Codex, None);

        scrub_child_env(
            &mut cmd,
            &[
                ("HOME", &codex_home_str),
                ("CODEX_HOME", &codex_home_str),
                ("TMPDIR", &tmp_str),
                ("NANO_SHIM_SOCK", &sock_str),
            ],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Codex.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn codex CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        let combined_prompt = if req.system_prompt.trim().is_empty() {
            req.user_prompt.clone()
        } else {
            format!("{}\n\n{}", req.system_prompt, req.user_prompt)
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(combined_prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }

        let stdout = child.stdout.take().context("codex stdout missing")?;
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
        let mut session = None;
        let mut last_text = None;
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
                        Ok(BoundedLine::TooLong) => continue,
                        Err(e) => {
                            terminated_reason = Some(format!("stream_read_error: {e}"));
                            break;
                        }
                        Ok(BoundedLine::Line(bytes)) => {
                            if byte_budget.record(bytes.len()).is_err() {
                                terminated_reason = Some("stream_byte_limit_exceeded".to_string());
                                break;
                            }
                            let Some(raw) = parse_and_redact_frame(&bytes, &extra_refs) else {
                                continue;
                            };
                            let (u, c) = extract_usage_and_cost(&raw);
                            if let Some(u) = u {
                                token_usage.add_assign(&u);
                            }
                            if let Some(c) = c {
                                cost_usd = Some(c);
                            }

                            let mut breached = false;
                            for frame in codex_translate(&raw, &mut session, &mut last_text) {
                                meter.observe_with_row_budget(&frame, req.limits.max_rows);
                                if let Some(txt) = extract_assistant_frame_text(&frame) {
                                    final_text = txt;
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
                                    breached = true;
                                }
                            }
                            if breached {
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

        self.sync_back_rotated_auth(isolated_codex_home.path());
        token_usage.recompute_total();

        Ok(AutonomousRunResult {
            engine: AgentEngine::Codex,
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
