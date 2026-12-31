// SPDX-License-Identifier: AGPL-3.0-or-later

//! `AgyAdapter` (`agy -p --output-format stream-json --disable-slash-commands --new-project --print-timeout <secs>s`).
//!
//! NEVER passes `--dangerously-skip-permissions`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::BufReader;
use tokio::sync::mpsc;

use crate::adapters::claude::spawn_bounded_stderr;
use crate::adapters::meter::SweepMeter;
use crate::adapters::stream::{
    extract_assistant_frame_text, extract_usage_and_cost, next_bounded_line,
    parse_and_redact_frame, BoundedLine, StreamByteBudget, StreamDelta, TokenUsage,
    MAX_EVENT_LINE_BYTES,
};
use crate::adapters::{
    build_shim_mcp_json, extract_one_shot_tool_calls, link_or_copy_auth_files,
    redact_discovered_models, render_one_shot_prompt, sanitize_model_arg, AdapterConfig,
    AgentEngine, AutonomousRunRequest, AutonomousRunResult, CliHarnessAdapter, OneShotRequest,
    OneShotResponse,
};
use crate::exec_daemon::{EphemeralFile, ExecClient, ExecRequest};
use crate::sandbox::{
    apply_autonomous_process_limits, configure_process_group, inject_scoped_engine_api_key,
    redact_secrets, scrub_child_env, ProcessGroupGuard,
};

pub struct AgyAdapter {
    config: AdapterConfig,
}

impl AgyAdapter {
    pub fn new(config: AdapterConfig) -> Self {
        Self { config }
    }

    fn prepare_isolated_home(&self, mcp_config: &Value, one_shot: bool) -> Result<tempfile::TempDir> {
        let isolated = tempfile::Builder::new()
            .prefix("nano-agy-home-")
            .tempdir()
            .context("create isolated Agy HOME")?;

        let gemini_dir = isolated.path().join(".gemini");
        let config_dir = gemini_dir.join("config");
        std::fs::create_dir_all(&config_dir)?;

        // Link/copy read-only auth credentials from `/var/run/nano-agent-auth/agy`
        let mount_auth = self.config.auth_dir_for(AgentEngine::Agy);
        if mount_auth.join(".gemini").is_dir() {
            link_or_copy_auth_files(&mount_auth.join(".gemini"), &gemini_dir)?;
        } else {
            link_or_copy_auth_files(&mount_auth, &gemini_dir)?;
        }
        let state_auth = self.config.writable_auth_state_dir(AgentEngine::Agy);
        if state_auth.is_dir() {
            link_or_copy_auth_files(&state_auth, &gemini_dir)?;
        }

        // Write isolated MCP config pointing ONLY to nano-shim (or empty `{}` in one-shot)
        std::fs::write(
            config_dir.join("mcp_config.json"),
            serde_json::to_vec_pretty(mcp_config)?,
        )?;

        for (rel, bytes) in Self::settings_files(one_shot)? {
            let path = isolated.path().join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, bytes)?;
        }

        Ok(isolated)
    }

    /// Build exact `agy` argv. NEVER includes `--dangerously-skip-permissions`.
    pub fn build_args(
        prompt: &str,
        model: Option<&str>,
        timeout_secs: u64,
    ) -> Vec<String> {
        let mut args = vec![
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--disable-slash-commands".to_string(),
            "--sandbox".to_string(),
            "--new-project".to_string(),
            "--print-timeout".to_string(),
            format!("{}s", timeout_secs.max(5)),
        ];
        if let Some(m) = sanitize_model_arg(model) {
            args.push("--model".to_string());
            args.push(m);
        }
        args.push("-p".to_string());
        args.push(prompt.to_string());
        args
    }

    /// Settings files for the isolated HOME, as (path under HOME, content).
    ///
    /// One-shot runs are text in, text out (NAN-6321). agy does not apply a bare `*`
    /// rule, so every tool family is denied by name, and it reads settings from
    /// `.gemini/antigravity-cli/`, not `.gemini/`.
    fn settings_files(one_shot: bool) -> Result<Vec<(&'static str, Vec<u8>)>> {
        let settings = if one_shot {
            json!({
                "permissions": {
                    "allow": [],
                    "deny": [
                        "command(*)",
                        "read_file(*)",
                        "write_file(*)",
                        "read_url(*)",
                        "execute_url(*)",
                        "mcp(*)"
                    ]
                }
            })
        } else {
            json!({
                "permissions": {
                    "allow": ["mcp(nano/*)", "mcp(hunt/*)"]
                }
            })
        };
        let bytes = serde_json::to_vec_pretty(&settings)?;
        let mut files = vec![(".gemini/settings.json", bytes.clone())];
        if one_shot {
            files.push((".gemini/antigravity-cli/settings.json", bytes));
        }
        Ok(files)
    }

    pub fn build_home_files(mcp_config: &Value, one_shot: bool) -> Result<Vec<EphemeralFile>> {
        let mut files = vec![EphemeralFile::from_bytes(
            ".gemini/config/mcp_config.json",
            &serde_json::to_vec_pretty(mcp_config)?,
        )];
        for (rel, bytes) in Self::settings_files(one_shot)? {
            files.push(EphemeralFile::from_bytes(rel, &bytes));
        }
        Ok(files)
    }

    async fn run_one_shot_via_exec_daemon(
        &self,
        exec_sock: &Path,
        req: &OneShotRequest,
        stream_tx: Option<mpsc::UnboundedSender<StreamDelta>>,
    ) -> Result<OneShotResponse> {
        let empty_mcp = json!({ "mcpServers": {} });
        let home_files = Self::build_home_files(&empty_mcp, true)?;
        let (system, user_prompt) = render_one_shot_prompt(req);
        let combined = match system {
            Some(sys) => format!("{sys}\n\n{user_prompt}"),
            None => user_prompt,
        };
        let args = Self::build_args(
            &combined,
            req.model.as_deref(),
            req.timeout.as_secs().max(5),
        );

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Agy, req.api_key_override.as_deref())?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Agy,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: req.timeout.as_millis().max(100) as u64,
            active_auth,
            home_files,
            extra_env: Vec::new(),
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let mut byte_budget = StreamByteBudget::default();
        let mut st = AgyStreamState::default();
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
                    if raw.get("event").and_then(Value::as_str) == Some("result") {
                        usage = u;
                    } else {
                        usage.add_assign(&u);
                    }
                }
                if let Some(c) = c {
                    cost_usd = Some(c);
                }
                for frame in agy_stream_translate(&raw, &mut st) {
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

        if let Some(tx) = &stream_tx {
            let _ = tx.send(StreamDelta::Done);
        }

        if exec_resp.timed_out {
            anyhow::bail!("agy one-shot timed out after {:?}", req.timeout);
        }
        if !exec_resp.ok || result_is_error {
            let detail = result_text
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    let s = redact_secrets(exec_resp.stderr.trim(), &extra_refs);
                    (!s.is_empty()).then_some(s)
                })
                .or(exec_resp.error)
                .unwrap_or_else(|| format!("agy exited with status {:?}", exec_resp.exit_code));
            anyhow::bail!("agy completion failed: {detail}");
        }
        if raw_frames.is_empty() {
            anyhow::bail!("agy produced no valid stream-json frames");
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
            .unwrap_or_else(|| "agy".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Agy,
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

        let mcp_json = build_shim_mcp_json(&req.shim_bin_path, &req.shim_sock_path);
        let home_files = Self::build_home_files(&mcp_json, false)?;
        let combined = if req.system_prompt.trim().is_empty() {
            req.user_prompt.clone()
        } else {
            format!("{}\n\n{}", req.system_prompt, req.user_prompt)
        };
        let args = Self::build_args(
            &combined,
            req.model.as_deref(),
            req.wall_timeout.as_secs().max(5),
        );

        let (_auth_mode, scoped_key, active_auth) = self
            .config
            .collect_active_vendor_auth(AgentEngine::Agy, None)?;

        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let exec_req = ExecRequest {
            engine: AgentEngine::Agy,
            binary_path: self.binary_path().to_string_lossy().to_string(),
            args,
            prompt: None,
            cwd: Some(req.workbench_dir.to_string_lossy().to_string()),
            shim_socket_path: Some(req.shim_sock_path.to_string_lossy().to_string()),
            timeout_ms: req.wall_timeout.as_millis().max(100) as u64,
            active_auth,
            home_files,
            extra_env: Vec::new(),
            sni_proxy: self.config.sni_proxy.clone(),
            stream: true,
        };

        let started = Instant::now();
        let mut byte_budget = StreamByteBudget::default();
        let mut meter = SweepMeter::default();
        let mut st = AgyStreamState::default();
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
                    if raw.get("event").and_then(Value::as_str) == Some("result") {
                        token_usage = u;
                    } else {
                        token_usage.add_assign(&u);
                    }
                }
                if let Some(c) = c {
                    cost_usd = Some(c);
                }
                let mut breached = false;
                for frame in agy_stream_translate(&raw, &mut st) {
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
            engine: AgentEngine::Agy,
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

fn agy_step_settled(state: &str) -> bool {
    matches!(state, "DONE" | "ERROR")
}

/// Per-run state for [`agy_stream_translate`].
#[derive(Default)]
pub struct AgyStreamState {
    pub session: Option<String>,
    pub last_text: Option<String>,
    open_steps: HashSet<u64>,
}

/// Translate one `agy -p --output-format stream-json` event into zero or more Claude-shaped frames.
pub fn agy_stream_translate(raw: &Value, st: &mut AgyStreamState) -> Vec<Value> {
    match raw.get("event").and_then(Value::as_str) {
        Some("init") => {
            vec![json!({ "type": "system", "subtype": "init", "session_id": Value::Null })]
        }
        Some("step_update") => {
            let step = raw.get("step_update").unwrap_or(&Value::Null);
            if st.session.is_none() {
                if let Some(id) = step.get("conversation_id").and_then(Value::as_str) {
                    st.session = Some(id.to_string());
                }
            }
            let state = step.get("state").and_then(Value::as_str).unwrap_or("");
            match step.get("step_type").and_then(Value::as_str) {
                Some("agent_response") if agy_step_settled(state) => {
                    let text = step.get("text_delta").and_then(Value::as_str).unwrap_or("");
                    if text.trim().is_empty() {
                        return vec![];
                    }
                    st.last_text = Some(text.to_string());
                    vec![json!({
                        "type": "assistant",
                        "message": { "content": [{ "type": "text", "text": text }] }
                    })]
                }
                Some("tool") => agy_tool_frames(step, state, st),
                _ => vec![],
            }
        }
        Some("result") => {
            let result = raw.get("result").unwrap_or(&Value::Null);
            let text = result
                .get("response")
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|t| !t.trim().is_empty())
                .or_else(|| st.last_text.take())
                .unwrap_or_default();
            let failed = result.get("status").and_then(Value::as_str) == Some("ERROR");
            let mut frame = json!({
                "type": "result",
                "subtype": if failed { "error" } else { "success" },
                "is_error": failed,
                "result": text,
            });
            if let Some(usage) = result.get("usage") {
                frame["usage"] = usage.clone();
            }
            vec![frame]
        }
        _ => vec![],
    }
}

fn agy_tool_frames(step: &Value, state: &str, st: &mut AgyStreamState) -> Vec<Value> {
    let Some(index) = step.get("step_index").and_then(Value::as_u64) else {
        return vec![];
    };
    let id = format!("agy-{index}");
    let info = step.get("tool_info").unwrap_or(&Value::Null);
    if !agy_step_settled(state) {
        let (name, input) = agy_tool_identity(step, info);
        st.open_steps.insert(index);
        return vec![json!({
            "type": "assistant",
            "message": { "content": [{
                "type": "tool_use",
                "id": id,
                "name": name,
                "input": input,
            }] }
        })];
    }
    if !st.open_steps.remove(&index) {
        return vec![];
    }
    let output = info.get("output").cloned().unwrap_or(Value::Null);
    let content = match &output {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    vec![json!({
        "type": "user",
        "message": { "content": [{
            "type": "tool_result",
            "tool_use_id": id,
            "is_error": state == "ERROR",
            "content": content,
        }] }
    })]
}

fn agy_tool_identity(step: &Value, info: &Value) -> (String, Value) {
    let tool_name = step
        .get("tool_name")
        .and_then(Value::as_str)
        .or_else(|| info.get("name").and_then(Value::as_str))
        .unwrap_or("tool");
    let params = info.get("parameters").unwrap_or(&Value::Null);
    if tool_name == "call_mcp_tool" {
        let server = params
            .get("ServerName")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tool = params.get("ToolName").and_then(Value::as_str).unwrap_or("");
        if !server.is_empty() && !tool.is_empty() {
            let input = params
                .get("Arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            return (format!("mcp__{server}__{tool}"), input);
        }
    }
    (format!("mcp__agy__{tool_name}"), params.clone())
}

#[async_trait]
impl CliHarnessAdapter for AgyAdapter {
    fn engine(&self) -> AgentEngine {
        AgentEngine::Agy
    }

    fn binary_path(&self) -> PathBuf {
        self.config.resolve_binary(AgentEngine::Agy)
    }

    async fn cli_version(&self) -> Result<String> {
        self.config.probe_engine_version(AgentEngine::Agy).await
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
        let isolated_home = self.prepare_isolated_home(&empty_mcp, true)?;
        let scratch_cwd = tempfile::Builder::new()
            .prefix("nano-agy-oneshot-")
            .tempdir()
            .context("create agy one-shot cwd")?;
        let tmp_dir = scratch_cwd.path().join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let (system, user_prompt) = render_one_shot_prompt(req);
        let combined = match system {
            Some(sys) => format!("{sys}\n\n{user_prompt}"),
            None => user_prompt,
        };
        let args = Self::build_args(
            &combined,
            req.model.as_deref(),
            req.timeout.as_secs().max(5),
        );

        let home_str = isolated_home.path().to_string_lossy().to_string();
        let tmp_str = tmp_dir.to_string_lossy().to_string();
        let mut cmd = tokio::process::Command::new(self.binary_path());
        cmd.current_dir(scratch_cwd.path())
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let (auth_mode, scoped_key) = self
            .config
            .resolve_auth_mode_and_key(AgentEngine::Agy, req.api_key_override.as_deref());

        scrub_child_env(
            &mut cmd,
            &[("HOME", &home_str), ("TMPDIR", &tmp_str)],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Agy.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn agy CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        let stdout = child.stdout.take().context("agy stdout missing")?;
        let stderr_handle = spawn_bounded_stderr(child.stderr.take());
        let mut extra_secrets = req.extra_secrets_to_redact.clone();
        if let Some(k) = scoped_key {
            extra_secrets.push(k);
        }
        let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();

        let mut reader = BufReader::new(stdout);
        let mut byte_budget = StreamByteBudget::default();
        let mut st = AgyStreamState::default();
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
                    return Err(e).context("read agy stdout stream");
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
                        // Prefer result usage totals if present, otherwise accumulate step updates.
                        if raw.get("event").and_then(Value::as_str) == Some("result") {
                            usage = u;
                        } else {
                            usage.add_assign(&u);
                        }
                    }
                    if let Some(c) = c {
                        cost_usd = Some(c);
                    }

                    for frame in agy_stream_translate(&raw, &mut st) {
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
            anyhow::bail!("agy one-shot timed out after {:?}", req.timeout);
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
                anyhow::bail!("agy child did not exit after stdout EOF");
            }
        };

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
                .unwrap_or_else(|| format!("agy exited with status {:?}", status.code()));
            anyhow::bail!("agy completion failed: {detail}");
        }

        if raw_frames.is_empty() {
            anyhow::bail!("agy produced no valid stream-json frames");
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
            .unwrap_or_else(|| "agy".to_string());

        Ok(OneShotResponse {
            engine: AgentEngine::Agy,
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
            discovered_models: Vec::new(),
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

        let mcp_json = build_shim_mcp_json(&req.shim_bin_path, &req.shim_sock_path);
        let isolated_home = self.prepare_isolated_home(&mcp_json, false)?;
        let tmp_dir = req.workbench_dir.join(".tmp");
        std::fs::create_dir_all(&tmp_dir)?;

        let combined = if req.system_prompt.trim().is_empty() {
            req.user_prompt.clone()
        } else {
            format!("{}\n\n{}", req.system_prompt, req.user_prompt)
        };
        let args = Self::build_args(
            &combined,
            req.model.as_deref(),
            req.wall_timeout.as_secs().max(5),
        );

        let home_str = isolated_home.path().to_string_lossy().to_string();
        let tmp_str = tmp_dir.to_string_lossy().to_string();
        let sock_str = req.shim_sock_path.to_string_lossy().to_string();

        let mut cmd = tokio::process::Command::new(self.binary_path());
        cmd.current_dir(&req.workbench_dir)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let (auth_mode, scoped_key) = self
            .config
            .resolve_auth_mode_and_key(AgentEngine::Agy, None);

        scrub_child_env(
            &mut cmd,
            &[
                ("HOME", &home_str),
                ("TMPDIR", &tmp_str),
                ("NANO_SHIM_SOCK", &sock_str),
            ],
            self.config.sni_proxy.as_ref(),
        );
        inject_scoped_engine_api_key(
            &mut cmd,
            auth_mode,
            AgentEngine::Agy.vendor_api_key_env(),
            scoped_key.as_deref(),
        );
        configure_process_group(&mut cmd);
        apply_autonomous_process_limits(&mut cmd);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn agy CLI at {}", self.binary_path().display()))?;
        let mut guard = ProcessGroupGuard::new(child.id());

        let stdout = child.stdout.take().context("agy stdout missing")?;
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
        let mut st = AgyStreamState::default();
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
                                if raw.get("event").and_then(Value::as_str) == Some("result") {
                                    token_usage = u;
                                } else {
                                    token_usage.add_assign(&u);
                                }
                            }
                            if let Some(c) = c {
                                cost_usd = Some(c);
                            }

                            let mut breached = false;
                            for frame in agy_stream_translate(&raw, &mut st) {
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

        token_usage.recompute_total();
        Ok(AutonomousRunResult {
            engine: AgentEngine::Agy,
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
