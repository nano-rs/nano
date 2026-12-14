// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP client speaking the `nanosiem-api` hunt runner protocol:
//! heartbeat, claim, sweep context, fenced query proxy, lease renewal,
//! periodic transcript upload, fenced sweep report, and agent suppressions.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::adapters::meter::{
    KnowledgeCandidate, LeadCandidate, SuppressionCandidate, TrailStep,
};
use crate::lifecycle::AuthStatus;
use crate::sandbox::{AuthMode, SandboxRuntime};
use crate::shim::server::{ShimQueryBackend, BUDGET_EXCEEDED_CODE};
use crate::shim::{
    validate_artifact_id, DownloadedArtifactBytes, RemoteActionRunResponse, ShimActionListResponse,
    ShimActionProposeParams, ShimActionProposeResponse, ShimActionRunParams, ShimQueryParams,
    ShimQueryResult,
};

/// Heartbeat payload sent to `POST /api/hunts/runners/{id}/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub auth_status: AuthStatus,
    pub auth_mode: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_probe_at: Option<DateTime<Utc>>,
    pub sandbox_runtime: SandboxRuntime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// Wire mirror of `nanosiem_core::hunts::Hunt` fields needed by the worker.
#[derive(Debug, Clone, Deserialize)]
pub struct WireHunt {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub doc: Option<String>,
    pub sweep_query: String,
    #[serde(default)]
    pub mitre_tactic: Option<String>,
    #[serde(default)]
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub required_source_types: Vec<String>,
    #[serde(default = "default_turns")]
    pub budget_max_turns: i32,
    #[serde(default = "default_tool_calls")]
    pub budget_max_tool_calls: i32,
    #[serde(default = "default_rows")]
    pub budget_max_rows: i32,
    #[serde(default = "default_wall")]
    pub budget_max_wall_seconds: i32,
}

fn default_turns() -> i32 {
    40
}
fn default_tool_calls() -> i32 {
    120
}
fn default_rows() -> i32 {
    5_000
}
fn default_wall() -> i32 {
    900
}

#[derive(Debug, Clone, Deserialize)]
pub struct WireSweep {
    pub id: String,
    #[serde(default)]
    pub window_start: Option<String>,
    #[serde(default)]
    pub window_end: Option<String>,
    #[serde(default)]
    pub trigger: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct LeasePolicy {
    pub renew_every_seconds: i64,
    pub renewal_lease_seconds: i64,
    pub wall_deadline_at: String,
    #[serde(default)]
    pub renew_until: Option<String>,
    #[serde(default)]
    pub wall_remaining_seconds: Option<i64>,
    #[serde(default)]
    pub renew_until_remaining_seconds: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClaimedSweep {
    pub sweep: WireSweep,
    pub hunt: WireHunt,
    pub runner_fence: i64,
    pub lease_expires_at: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub lease_policy: Option<LeasePolicy>,
    #[serde(skip)]
    pub received_at: Option<Instant>,
}

#[derive(Debug, Clone, Deserialize)]
struct ClaimOutcomeEnvelope {
    sweep: Option<ClaimedSweep>,
}

/// Outcome of calling `POST /api/hunts/runners/{id}/sweeps/{sweep_id}/renew`.
#[derive(Debug, Clone)]
pub enum RenewOutcome {
    Renewed(Value),
    LeaseLost(String),
}

/// Self-reported attribution attached to `SweepReport`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweepAttribution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_usd_est: Option<f64>,
}

/// Narrow wire report matching `nanosiem_core::hunts::report::SweepReport`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SweepReportPayload {
    pub candidates: Vec<LeadCandidate>,
    pub knowledge: Vec<KnowledgeCandidate>,
    pub trail: Vec<TrailStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<SweepAttribution>,
    pub suppressions: Vec<SuppressionCandidate>,
}

/// Wire mirror of `nanosiem_core::hunts::SubmitSweepReportRequest`.
#[derive(Debug, Clone, Serialize)]
pub struct SubmitSweepReportRequest {
    pub runner_id: String,
    pub runner_fence: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub turns_used: u32,
    pub tool_calls_used: u32,
    pub rows_read: u64,
    pub wall_seconds: u64,
    pub report: SweepReportPayload,
}

/// Authenticated HTTP client to `nanosiem-api` used exclusively by the supervisor.
/// Its runner token NEVER enters any child CLI process environment.
#[derive(Clone)]
pub struct NanoApiClient {
    base_url: String,
    runner_token: String,
    http: reqwest::Client,
}

impl NanoApiClient {
    pub fn new(base_url: impl Into<String>, runner_token: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .context("build reqwest client for nano API")?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            runner_token: runner_token.into(),
            http,
        })
    }

    pub fn runner_token(&self) -> &str {
        &self.runner_token
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Best-effort runner ID auto-discovery when `runner_token` is mounted without an
    /// explicit `NANO_RUNNER_ID` / `/var/run/nano-worker-secrets/runner_id`.
    ///
    /// Tries `GET /api/hunts/runners/self` first, then falls back to `GET /api/hunts/runners`
    /// matching an enabled `sdk` runner by `HOSTNAME` (or the sole enabled `sdk` runner).
    pub async fn discover_runner_id(&self) -> Result<Option<String>> {
        if let Ok(resp) = self
            .http
            .get(self.url("/api/hunts/runners/self"))
            .bearer_auth(&self.runner_token)
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(id) = val
                        .get("id")
                        .or_else(|| val.pointer("/runner/id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        return Ok(Some(id.to_string()));
                    }
                }
            }
        }

        let resp = self
            .http
            .get(self.url("/api/hunts/runners"))
            .bearer_auth(&self.runner_token)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("auto-discover runner via GET /api/hunts/runners")?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let val: Value = resp.json().await.context("decode runners list JSON")?;
        let runners = val
            .get("runners")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let sdk_enabled: Vec<&Value> = runners
            .iter()
            .filter(|r| {
                r.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case("sdk"))
                    && r.get("enabled").and_then(Value::as_bool).unwrap_or(true)
            })
            .collect();

        if let Ok(hostname) = std::env::var("HOSTNAME") {
            let host_trimmed = hostname.trim();
            if !host_trimmed.is_empty() {
                if let Some(id) = sdk_enabled
                    .iter()
                    .find(|r| {
                        r.get("hostname")
                            .and_then(Value::as_str)
                            .is_some_and(|h| h.eq_ignore_ascii_case(host_trimmed))
                    })
                    .and_then(|r| r.get("id").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(Some(id.to_string()));
                }
            }
        }

        if sdk_enabled.len() == 1 {
            if let Some(id) = sdk_enabled[0]
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Ok(Some(id.to_string()));
            }
        }

        Ok(None)
    }

    pub async fn heartbeat(&self, runner_id: &str, payload: &HeartbeatPayload) -> Result<Value> {
        let resp = self
            .http
            .post(self.url(&format!("/api/hunts/runners/{runner_id}/heartbeat")))
            .bearer_auth(&self.runner_token)
            .json(payload)
            .send()
            .await
            .context("send runner heartbeat")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("heartbeat failed ({status}): {text}");
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({})))
    }

    pub async fn claim_sweep(
        &self,
        runner_id: &str,
        lease_seconds: i64,
    ) -> Result<Option<ClaimedSweep>> {
        let resp = self
            .http
            .post(self.url(&format!("/api/hunts/runners/{runner_id}/claim")))
            .bearer_auth(&self.runner_token)
            .json(&json!({ "lease_seconds": lease_seconds }))
            .send()
            .await
            .context("claim hunt sweep")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("claim sweep failed ({status}): {text}");
        }
        let env: ClaimOutcomeEnvelope =
            serde_json::from_str(&text).context("decode claim sweep response")?;
        Ok(env.sweep.map(|mut s| {
            s.received_at = Some(Instant::now());
            s
        }))
    }

    pub async fn fetch_sweep_context(&self, sweep_id: &str) -> Result<Option<Value>> {
        let resp = self
            .http
            .get(self.url(&format!("/api/hunts/sweeps/{sweep_id}/context")))
            .bearer_auth(&self.runner_token)
            .send()
            .await
            .context("fetch sweep context")?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("fetch sweep context failed ({status}): {text}");
        }
        let val: Value = serde_json::from_str(&text).context("decode sweep context JSON")?;
        Ok(Some(val))
    }

    pub async fn renew_lease(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        lease_seconds: i64,
        task_id: Option<&str>,
        timeout: Duration,
    ) -> Result<RenewOutcome> {
        let mut body = json!({
            "runner_fence": runner_fence,
            "lease_seconds": lease_seconds,
        });
        if let Some(tid) = task_id {
            body["task_id"] = json!(tid);
        }
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/renew"
            )))
            .bearer_auth(&self.runner_token)
            .timeout(timeout)
            .json(&body)
            .send()
            .await
            .context("renew sweep lease")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::CONFLICT {
            return Ok(RenewOutcome::LeaseLost(text));
        }
        if !status.is_success() {
            anyhow::bail!("renew lease failed ({status}): {text}");
        }
        Ok(RenewOutcome::Renewed(
            serde_json::from_str(&text).unwrap_or_else(|_| json!({})),
        ))
    }

    pub async fn proxy_sweep_query(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        params: &ShimQueryParams,
    ) -> Result<ShimQueryResult> {
        let body = json!({
            "runner_fence": runner_fence,
            "npl": params.npl,
            "limit": params.limit,
            "earliest": params.earliest,
            "latest": params.latest,
            "include_exits": params.include_exits,
            "dataset": params.dataset.as_str(),
        });
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/query"
            )))
            .bearer_auth(&self.runner_token)
            .json(&body)
            .send()
            .await
            .context("proxy sweep query to nano API")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("sweep query failed ({status}): {text}");
        }
        let val: Value = serde_json::from_str(&text).context("decode query response JSON")?;
        let results = val
            .get("rows")
            .or_else(|| val.get("results"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let row_count = val
            .get("rows_returned")
            .or_else(|| val.get("row_count"))
            .and_then(Value::as_u64)
            .unwrap_or(results.len() as u64);
        let total_count = val
            .get("total_count")
            .or_else(|| val.get("total"))
            .and_then(Value::as_u64)
            .unwrap_or(row_count)
            .max(row_count);
        let truncated = val
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(total_count > row_count);
        let warning = val
            .get("warning")
            .and_then(Value::as_str)
            .map(str::to_string);

        Ok(ShimQueryResult {
            results,
            row_count,
            total_count,
            truncated,
            warning,
        })
    }

    pub async fn upload_transcript(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        frames: &[Value],
    ) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/transcript"
            )))
            .bearer_auth(&self.runner_token)
            .json(&json!({
                "runner_fence": runner_fence,
                "frames": frames,
            }))
            .send()
            .await
            .context("upload sweep transcript")?;
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            tracing::debug!(
                sweep_id = %sweep_id,
                status = %resp.status(),
                "transcript upload returned non-2xx"
            );
        }
        Ok(())
    }

    pub async fn submit_report(
        &self,
        sweep_id: &str,
        req: &SubmitSweepReportRequest,
        timeout: Duration,
    ) -> Result<Value> {
        let resp = self
            .http
            .post(self.url(&format!("/api/hunts/sweeps/{sweep_id}/report")))
            .bearer_auth(&self.runner_token)
            .timeout(timeout)
            .json(req)
            .send()
            .await
            .context("submit fenced sweep report")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::CONFLICT {
            anyhow::bail!("report rejected by fence (409 lease lost): {text}");
        }
        if !status.is_success() {
            anyhow::bail!("submit report failed ({status}): {text}");
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({})))
    }

    /// `GET /api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions?runner_fence={u64}`
    pub async fn list_sweep_actions(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
    ) -> Result<ShimActionListResponse> {
        let fence = u64::try_from(runner_fence).context("runner_fence must be non-negative")?;
        let resp = self
            .http
            .get(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions?runner_fence={fence}"
            )))
            .bearer_auth(&self.runner_token)
            .send()
            .await
            .context("list sweep SOAR actions from nano API")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("list sweep actions failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("decode SOAR action list JSON")
    }

    /// `POST /api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/run`
    pub async fn run_sweep_action(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        params: &ShimActionRunParams,
    ) -> Result<RemoteActionRunResponse> {
        let fence = u64::try_from(runner_fence).context("runner_fence must be non-negative")?;
        let body = json!({
            "runner_fence": fence,
            "action": params.action,
            "connection_id": params.connection_id,
            "inputs": params.inputs,
        });
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/run"
            )))
            .bearer_auth(&self.runner_token)
            .json(&body)
            .send()
            .await
            .context("run sweep SOAR action via nano API")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("run sweep action failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("decode SOAR action run JSON")
    }

    /// `GET /api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/artifacts/{artifact_id}?runner_fence={u64}`
    ///
    /// Streams raw bytes into a bounded buffer, aborting immediately if `Content-Length` or
    /// accumulated chunks exceed `max_bytes`.
    pub async fn download_sweep_action_artifact(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        artifact_id: &str,
        max_bytes: u64,
    ) -> Result<DownloadedArtifactBytes> {
        let fence = u64::try_from(runner_fence).context("runner_fence must be non-negative")?;
        let safe_artifact_id = validate_artifact_id(artifact_id)
            .map_err(|msg| anyhow::anyhow!("invalid artifact_id: {msg}"))?;
        let mut resp = self
            .http
            .get(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/artifacts/{safe_artifact_id}?runner_fence={fence}"
            )))
            .bearer_auth(&self.runner_token)
            .send()
            .await
            .context("download SOAR action artifact from nano API")?;

        let status = resp.status();
        if !status.is_success() {
            let mut err_buf = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                let remaining = 4_096usize.saturating_sub(err_buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                err_buf.extend_from_slice(&chunk[..take]);
            }
            let text = String::from_utf8_lossy(&err_buf);
            anyhow::bail!("download action artifact failed ({status}): {text}");
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let header_sha256 = resp
            .headers()
            .get("x-content-sha256")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if max_bytes > 0 {
            if let Some(content_len) = resp.content_length() {
                if content_len > max_bytes {
                    anyhow::bail!(
                        "{BUDGET_EXCEEDED_CODE}: artifact download Content-Length ({content_len} bytes) exceeds limit ({max_bytes} bytes)"
                    );
                }
            }
        }

        let initial_cap = resp
            .content_length()
            .unwrap_or(0)
            .min(if max_bytes > 0 { max_bytes } else { 1024 * 1024 })
            .min(1024 * 1024) as usize;
        let mut buf = Vec::with_capacity(initial_cap);

        while let Some(chunk) = resp
            .chunk()
            .await
            .context("stream SOAR action artifact bytes")?
        {
            let next_len = (buf.len() as u64).checked_add(chunk.len() as u64);
            if max_bytes > 0 && next_len.is_none_or(|n| n > max_bytes) {
                anyhow::bail!(
                    "{BUDGET_EXCEEDED_CODE}: artifact download stream exceeded limit ({max_bytes} bytes)"
                );
            }
            buf.extend_from_slice(&chunk);
        }

        Ok(DownloadedArtifactBytes {
            bytes: buf,
            content_type,
            header_sha256,
        })
    }

    /// `POST /api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/propose`
    pub async fn propose_sweep_action(
        &self,
        runner_id: &str,
        sweep_id: &str,
        runner_fence: i64,
        params: &ShimActionProposeParams,
    ) -> Result<ShimActionProposeResponse> {
        let fence = u64::try_from(runner_fence).context("runner_fence must be non-negative")?;
        let body = json!({
            "runner_fence": fence,
            "action": params.action,
            "connection_id": params.connection_id,
            "inputs": params.inputs,
            "rationale": params.rationale,
            "evidence_event_ids": params.evidence_event_ids,
        });
        let resp = self
            .http
            .post(self.url(&format!(
                "/api/hunts/runners/{runner_id}/sweeps/{sweep_id}/actions/propose"
            )))
            .bearer_auth(&self.runner_token)
            .json(&body)
            .send()
            .await
            .context("propose sweep SOAR action via nano API")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("propose sweep action failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("decode SOAR action propose JSON")
    }
}

/// Bridges supervisor UDS query & SOAR action calls directly onto `NanoApiClient`.
pub struct SweepApiQueryProxy {
    pub client: NanoApiClient,
    pub runner_id: String,
    pub sweep_id: String,
    pub runner_fence: i64,
}

#[async_trait]
impl ShimQueryBackend for SweepApiQueryProxy {
    async fn execute_query(&self, params: &ShimQueryParams) -> Result<ShimQueryResult> {
        self.client
            .proxy_sweep_query(&self.runner_id, &self.sweep_id, self.runner_fence, params)
            .await
    }

    async fn list_actions(&self) -> Result<ShimActionListResponse> {
        self.client
            .list_sweep_actions(&self.runner_id, &self.sweep_id, self.runner_fence)
            .await
    }

    async fn run_action(&self, params: &ShimActionRunParams) -> Result<RemoteActionRunResponse> {
        self.client
            .run_sweep_action(&self.runner_id, &self.sweep_id, self.runner_fence, params)
            .await
    }

    async fn download_action_artifact(
        &self,
        artifact_id: &str,
        max_bytes: u64,
    ) -> Result<DownloadedArtifactBytes> {
        self.client
            .download_sweep_action_artifact(
                &self.runner_id,
                &self.sweep_id,
                self.runner_fence,
                artifact_id,
                max_bytes,
            )
            .await
    }

    async fn propose_action(
        &self,
        params: &ShimActionProposeParams,
    ) -> Result<ShimActionProposeResponse> {
        self.client
            .propose_sweep_action(&self.runner_id, &self.sweep_id, self.runner_fence, params)
            .await
    }
}
