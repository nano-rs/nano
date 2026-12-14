// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal OpenAI-compatible HTTP AI Bridge (`POST /v1/chat/completions`,
//! `GET /v1/models`, `GET /v1/health`, `POST /v1/probe`).
//!
//! Secured with constant-time bearer token authentication (`NANO_AGENT_WORKER_BRIDGE_TOKEN`
//! / `NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE` / `NANO_BRIDGE_TOKEN` / `/var/run/nano-worker-secrets/bridge_token`),
//! concurrency-bounded via semaphore (`NANO_BRIDGE_MAX_CONCURRENCY`), and supports
//! direct per-agent model routing (`cli_harness/claude-opus`, `cli_harness/codex`,
//! `cli_harness/agy`, `cli_harness/auto`), `reasoning_effort`, optional authenticated
//! `X-Nano-Harness-Api-Key`, both JSON and SSE streaming, and automatic engine failover.

use std::collections::HashSet;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};

use crate::adapters::stream::StreamDelta;
use crate::adapters::{
    build_adapter, sanitize_model_arg, AgentEngine, DiscoveredCliModel, OneShotMessage,
    OneShotRequest, OpenAiToolCall,
};
use crate::lifecycle::failover::{
    parse_model_target, resolve_engine_with_failover, RoutedEngine,
};
use crate::lifecycle::probe::{
    probe_all_engines_with_key, run_engine_probe_with_key, ProbeOutcome, DEFAULT_PROBE_TIMEOUT,
};
use crate::lifecycle::{AuthStatus, EngineHealthSnapshot, EngineHealthState};
use crate::sandbox::{constant_time_eq, AuthMode, SniProxyConfig};

/// Default bridge bind address.
pub const DEFAULT_BRIDGE_LISTEN: &str = "0.0.0.0:8090";

/// Default maximum concurrent one-shot completions through the bridge.
pub const DEFAULT_BRIDGE_MAX_CONCURRENCY: usize = 4;

/// Default per-request one-shot completion timeout.
pub const DEFAULT_BRIDGE_TIMEOUT_SECS: u64 = 120;

/// Authenticated internal header carrying a per-request vendor API key from `nanosiem-api`.
pub const HARNESS_API_KEY_HEADER: &str = "x-nano-harness-api-key";

/// Resolve the internal bridge bearer token, preferring mounted secret files FIRST
/// and falling back to env vars ONLY when the secret files do not exist (local dev/tests):
/// 1. `NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE`
/// 2. `<NANO_WORKER_SECRETS_DIR>/bridge_token` (default `/var/run/nano-worker-secrets/bridge_token`)
/// 3. `NANO_AGENT_WORKER_BRIDGE_TOKEN` (env fallback)
/// 4. `NANO_BRIDGE_TOKEN` (env fallback)
pub fn load_bridge_token() -> Option<String> {
    if let Ok(path) = std::env::var("NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if let Some(tok) = read_nonempty_token_file(Path::new(trimmed)) {
                return Some(tok);
            }
        }
    }
    let secrets_dir = std::env::var("NANO_WORKER_SECRETS_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::DEFAULT_SECRETS_DIR.to_string());
    if let Some(tok) = read_nonempty_token_file(&Path::new(&secrets_dir).join("bridge_token")) {
        return Some(tok);
    }
    if secrets_dir != crate::DEFAULT_SECRETS_DIR {
        if let Some(tok) = read_nonempty_token_file(Path::new(crate::DEFAULT_BRIDGE_TOKEN_FILE)) {
            return Some(tok);
        }
    }
    for var in ["NANO_AGENT_WORKER_BRIDGE_TOKEN", "NANO_BRIDGE_TOKEN"] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Timeout for fast live upstream vendor `/models` discovery fetches.
pub const LIVE_MODELS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum response body size read from a vendor `/models` endpoint (4 MiB).
const MAX_VENDOR_MODELS_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum models kept per upstream vendor `/models` response.
const MAX_VENDOR_MODELS_PER_ENGINE: usize = 200;

/// Default Anthropic API models list endpoint.
pub const DEFAULT_ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models?limit=100";

/// Default OpenAI API models list endpoint.
pub const DEFAULT_OPENAI_MODELS_URL: &str = "https://api.openai.com/v1/models";

/// Default Google Gemini API models list endpoint.
pub const DEFAULT_GOOGLE_MODELS_URL: &str =
    "https://generativelanguage.googleapis.com/v1beta/models";

/// Configurable upstream vendor `/models` endpoints (defaults to public vendor APIs;
/// overridable in tests to target local mock HTTP servers).
#[derive(Debug, Clone)]
pub struct VendorModelsEndpoints {
    pub anthropic_url: String,
    pub openai_url: String,
    pub google_url: String,
}

impl Default for VendorModelsEndpoints {
    fn default() -> Self {
        Self {
            anthropic_url: DEFAULT_ANTHROPIC_MODELS_URL.to_string(),
            openai_url: DEFAULT_OPENAI_MODELS_URL.to_string(),
            google_url: DEFAULT_GOOGLE_MODELS_URL.to_string(),
        }
    }
}

/// Infer the target vendor engine from a known API key prefix:
/// - `sk-ant-*` -> [`AgentEngine::Claude`]
/// - `AIza*` -> [`AgentEngine::Agy`]
/// - `sk-proj-*` / `sk-svcacct-*` / `sk-*` -> [`AgentEngine::Codex`]
/// - opaque / custom proxy key -> `None`
pub fn infer_engine_from_api_key(key: &str) -> Option<AgentEngine> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("sk-ant-") {
        return Some(AgentEngine::Claude);
    }
    if trimmed.starts_with("AIza") {
        return Some(AgentEngine::Agy);
    }
    if trimmed.starts_with("sk-proj-")
        || trimmed.starts_with("sk-svcacct-")
        || trimmed.starts_with("sk-")
    {
        return Some(AgentEngine::Codex);
    }
    None
}

/// Check whether a raw API key prefix is compatible with `target_engine`.
///
/// Prevents cross-vendor credential leakage (e.g. never pass an Anthropic `sk-ant-*`
/// key to Codex/`OPENAI_API_KEY`, an OpenAI `sk-proj-*` key to Claude/`ANTHROPIC_API_KEY`,
/// or a Google `AIza*` key to Claude/Codex).
pub fn api_key_compatible_with_engine(key: &str, target_engine: AgentEngine) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    match infer_engine_from_api_key(trimmed) {
        Some(inferred) => inferred == target_engine,
        None => true,
    }
}

/// Determine whether the per-request `X-Nano-Harness-Api-Key` header may be forwarded
/// to `routed`.
///
/// Strictly returns `None` when:
/// - failover occurred (`routed.failed_over_from.is_some()`),
/// - the caller explicitly requested a different engine than `routed.engine`,
/// - `model` was `auto`/omitted, the key does not have a vendor prefix matching `routed.engine`,
///   and `routed.engine` is not the primary configured engine, or
/// - the key's vendor prefix contradicts `routed.engine`.
pub fn scoped_api_key_for_route(
    requested_model: Option<&str>,
    routed: &RoutedEngine,
    primary_engine: Option<AgentEngine>,
    header_api_key: Option<&str>,
) -> Option<String> {
    let key = header_api_key.map(str::trim).filter(|k| !k.is_empty())?;
    if routed.failed_over_from.is_some() {
        tracing::warn!(
            from = ?routed.failed_over_from,
            to = %routed.engine,
            "dropping per-request X-Nano-Harness-Api-Key across engine failover to prevent cross-vendor key leak"
        );
        return None;
    }
    let parsed = parse_model_target(requested_model);
    match parsed.engine {
        Some(req_engine) if req_engine != routed.engine => return None,
        None if infer_engine_from_api_key(key) != Some(routed.engine)
            && primary_engine.is_some()
            && primary_engine != Some(routed.engine) =>
        {
            return None;
        }
        _ => {}
    }
    if !api_key_compatible_with_engine(key, routed.engine) {
        tracing::warn!(
            engine = %routed.engine,
            "dropping per-request X-Nano-Harness-Api-Key whose vendor prefix does not match target engine"
        );
        return None;
    }
    Some(key.to_string())
}

fn read_nonempty_token_file(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Shared state held by the OpenAI-compatible HTTP bridge router.
#[derive(Clone)]
pub struct BridgeState {
    pub bearer_token: String,
    pub health: EngineHealthState,
    pub semaphore: Arc<Semaphore>,
    pub completion_timeout: Duration,
    pub probe_timeout: Duration,
    pub vendor_models_endpoints: VendorModelsEndpoints,
    pub vendor_models_client: Option<reqwest::Client>,
}

impl BridgeState {
    pub fn new(
        bearer_token: String,
        health: EngineHealthState,
        max_concurrency: usize,
        completion_timeout: Duration,
    ) -> Self {
        let sni_proxy = health
            .adapter_config
            .sni_proxy
            .clone()
            .or_else(SniProxyConfig::from_env);
        let vendor_models_client = build_vendor_models_client(sni_proxy.as_ref());
        Self {
            bearer_token,
            health,
            semaphore: Arc::new(Semaphore::new(max_concurrency.max(1))),
            completion_timeout,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            vendor_models_endpoints: VendorModelsEndpoints::default(),
            vendor_models_client,
        }
    }
}

/// Build the Axum router for the OpenAI-compatible AI bridge.
pub fn build_bridge_router(state: BridgeState) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/models", get(list_models))
        .route("/v1/health", get(health))
        .route("/v1/probe", post(trigger_probe))
        .with_state(state)
}

/// OpenAI `POST /v1/chat/completions` request payload.
#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionRequest {
    #[serde(default)]
    pub model: Option<String>,
    pub messages: Vec<OneShotMessage>,
    #[serde(default)]
    pub tools: Vec<Value>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub response_format: Option<Value>,
}

/// OpenAI `POST /v1/chat/completions` non-streaming response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub model: String,
    pub choices: Vec<ChatCompletionChoice>,
    pub usage: ChatCompletionUsage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChoice {
    pub index: u32,
    pub message: ChatCompletionAssistantMessage,
    pub finish_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionAssistantMessage {
    pub role: String,
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<OpenAiToolCall>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// Optional body for `POST /v1/probe`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProbeRequestBody {
    #[serde(default)]
    pub engine: Option<String>,
}

/// Response for `GET /v1/health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeHealthResponse {
    pub ok: bool,
    pub sandbox_runtime: String,
    pub active_engine: Option<String>,
    pub auth_mode: AuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub engines: Vec<EngineHealthSnapshot>,
}

/// Verify constant-time bearer auth on `Authorization: Bearer <token>`.
fn verify_bearer(headers: &HeaderMap, expected_token: &str) -> Result<(), Box<Response>> {
    if expected_token.trim().is_empty() {
        return Err(Box::new(openai_error(
            StatusCode::UNAUTHORIZED,
            "bridge bearer token is not configured",
            "authentication_error",
        )));
    }
    let Some(raw) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return Err(Box::new(openai_error(
            StatusCode::UNAUTHORIZED,
            "missing Authorization bearer token",
            "authentication_error",
        )));
    };
    let Some(provided) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    else {
        return Err(Box::new(openai_error(
            StatusCode::UNAUTHORIZED,
            "Authorization header must use Bearer scheme",
            "authentication_error",
        )));
    };
    if !constant_time_eq(provided.trim(), expected_token.trim()) {
        return Err(Box::new(openai_error(
            StatusCode::UNAUTHORIZED,
            "invalid bearer token",
            "authentication_error",
        )));
    }
    Ok(())
}

fn extract_harness_api_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get(HARNESS_API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn openai_error(status: StatusCode, message: impl Into<String>, err_type: &str) -> Response {
    let body = json!({
        "error": {
            "message": message.into(),
            "type": err_type,
        }
    });
    (status, Json(body)).into_response()
}

/// `GET /v1/health`
///
/// - When called WITHOUT an `Authorization` header (e.g., Kubernetes kubelet
///   `httpGet: { path: /v1/health, port: bridge }` `readinessProbe`), returns a
///   minimal `200 OK` `{ "status": "ok" }` with ZERO sensitive engine details
///   and ZERO LLM API spend.
/// - When called WITH an `Authorization` header, validates the bearer token in
///   constant time (`401` on mismatch) and returns the full [`BridgeHealthResponse`].
async fn health(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if !headers.contains_key("authorization") {
        return (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response();
    }
    if let Err(resp) = verify_bearer(&headers, &state.bearer_token) {
        return *resp;
    }

    let engines = state.health.snapshots_in_order();
    let active = state.health.active_engine();
    let active_auth_mode = active
        .map(|e| state.health.get_engine(e).auth_mode)
        .or_else(|| engines.first().map(|e| e.auth_mode))
        .unwrap_or(AuthMode::OAuth);

    let body = BridgeHealthResponse {
        ok: active.is_some(),
        sandbox_runtime: state.health.sandbox_runtime.as_str().to_string(),
        active_engine: active.map(|e| e.id().to_string()),
        auth_mode: active_auth_mode,
        unavailable_reason: state.health.unavailable_reason(),
        engines,
    };

    (StatusCode::OK, Json(body)).into_response()
}

fn clean_vendor_str(raw: Option<&str>, max_len: usize) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.chars().take(max_len).collect())
}

/// Parse Anthropic `GET /v1/models` JSON (`{"data":[{"id":"...","display_name":"..."}]}`).
pub fn parse_anthropic_models_response(body: &Value) -> Vec<DiscoveredCliModel> {
    let Some(items) = body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(id) = sanitize_model_arg(item.get("id").and_then(Value::as_str)) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let display_name = clean_vendor_str(item.get("display_name").and_then(Value::as_str), 200);
        out.push(DiscoveredCliModel {
            id,
            display_name,
            description: None,
            context_window: None,
            max_output_tokens: None,
            effort_levels: Vec::new(),
        });
        if out.len() >= MAX_VENDOR_MODELS_PER_ENGINE {
            break;
        }
    }
    out
}

/// Returns true if an OpenAI model ID is a chat / reasoning / codex model suitable for Codex CLI.
pub fn is_openai_codex_model_id(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    let matches_family = lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("codex")
        || lower.starts_with("chatgpt");
    if !matches_family {
        return false;
    }
    // Exclude non-chat audio/image/realtime/tts/transcribe/moderation endpoints.
    const EXCLUDED: &[&str] = &[
        "-audio",
        "-realtime",
        "-transcribe",
        "-tts",
        "-image",
        "image-1",
        "moderation",
    ];
    !EXCLUDED.iter().any(|tok| lower.contains(tok))
}

/// Parse OpenAI `GET /v1/models` JSON (`{"data":[{"id":"..."}]}`), filtering to chat/reasoning/codex models.
pub fn parse_openai_models_response(body: &Value) -> Vec<DiscoveredCliModel> {
    let Some(items) = body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(id) = sanitize_model_arg(item.get("id").and_then(Value::as_str)) else {
            continue;
        };
        if !is_openai_codex_model_id(&id) {
            continue;
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let display_name = clean_vendor_str(item.get("display_name").and_then(Value::as_str), 200);
        out.push(DiscoveredCliModel {
            id,
            display_name,
            description: None,
            context_window: None,
            max_output_tokens: None,
            effort_levels: Vec::new(),
        });
        if out.len() >= MAX_VENDOR_MODELS_PER_ENGINE {
            break;
        }
    }
    out
}

/// Parse Google Gemini `GET /v1beta/models` JSON (`{"models":[{"name":"models/gemini-...","displayName":"..."}]}`).
pub fn parse_google_models_response(body: &Value) -> Vec<DiscoveredCliModel> {
    let Some(items) = body.get("models").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        if let Some(methods) = item
            .get("supportedGenerationMethods")
            .and_then(Value::as_array)
        {
            if !methods.is_empty()
                && !methods
                    .iter()
                    .any(|m| m.as_str().is_some_and(|s| s == "generateContent"))
            {
                continue;
            }
        }
        let Some(raw_name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let stripped = raw_name.trim().strip_prefix("models/").unwrap_or(raw_name);
        let Some(id) = sanitize_model_arg(Some(stripped)) else {
            continue;
        };
        if !seen.insert(id.clone()) {
            continue;
        }
        let display_name = clean_vendor_str(
            item.get("displayName")
                .or_else(|| item.get("display_name"))
                .and_then(Value::as_str),
            200,
        );
        let description = clean_vendor_str(item.get("description").and_then(Value::as_str), 500);
        let context_window = item
            .get("inputTokenLimit")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        let max_output_tokens = item
            .get("outputTokenLimit")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        out.push(DiscoveredCliModel {
            id,
            display_name,
            description,
            context_window,
            max_output_tokens,
            effort_levels: Vec::new(),
        });
        if out.len() >= MAX_VENDOR_MODELS_PER_ENGINE {
            break;
        }
    }
    out
}

/// Build the `reqwest::Client` used for live vendor `/models` discovery.
///
/// Fails closed (returns `None`) if an explicit `sni_proxy` is configured with an invalid URL,
/// so the worker NEVER bypasses the SNI proxy onto direct internet egress.
pub fn build_vendor_models_client(sni_proxy: Option<&SniProxyConfig>) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(LIVE_MODELS_FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy_cfg) = sni_proxy {
        match reqwest::Proxy::all(&proxy_cfg.https_proxy) {
            Ok(mut proxy) => {
                if let Some(ref no_proxy) = proxy_cfg.no_proxy {
                    proxy = proxy.no_proxy(reqwest::NoProxy::from_string(no_proxy));
                }
                builder = builder.proxy(proxy);
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "invalid NANO_AGENT_SNI_PROXY_URL for live model discovery; failing closed"
                );
                return None;
            }
        }
    } else {
        // Never inherit ambient HTTPS_PROXY/NO_PROXY env vars.
        builder = builder.no_proxy();
    }
    builder.build().ok()
}

async fn read_json_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Option<Value> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len() + chunk.len() > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

async fn fetch_live_vendor_models_with_client(
    client: &reqwest::Client,
    endpoints: &VendorModelsEndpoints,
    engine: AgentEngine,
    api_key: &str,
) -> Vec<DiscoveredCliModel> {
    let key = api_key.trim();
    if infer_engine_from_api_key(key) != Some(engine) {
        return Vec::new();
    }

    let req = match engine {
        AgentEngine::Claude => client
            .get(&endpoints.anthropic_url)
            .header("x-api-key", key)
            .header("anthropic-version", "2023-06-01"),
        AgentEngine::Codex => client
            .get(&endpoints.openai_url)
            .header("Authorization", format!("Bearer {key}")),
        AgentEngine::Agy => client
            .get(&endpoints.google_url)
            .header("x-goog-api-key", key),
    };

    let resp = match req.send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::debug!(
                engine = %engine,
                status = r.status().as_u16(),
                "live vendor /models fetch returned non-2xx; falling back to CLI cache + aliases"
            );
            return Vec::new();
        }
        Err(err) => {
            tracing::debug!(
                engine = %engine,
                error = %err,
                "live vendor /models fetch failed or timed out; falling back to CLI cache + aliases"
            );
            return Vec::new();
        }
    };

    let Some(body) = read_json_body_capped(resp, MAX_VENDOR_MODELS_BODY_BYTES).await else {
        return Vec::new();
    };

    match engine {
        AgentEngine::Claude => parse_anthropic_models_response(&body),
        AgentEngine::Codex => parse_openai_models_response(&body),
        AgentEngine::Agy => parse_google_models_response(&body),
    }
}

/// Fast live vendor `/models` fetch (5s timeout, respecting explicit SNI proxy, never fails `/v1/models`).
pub async fn fetch_live_vendor_models(
    endpoints: &VendorModelsEndpoints,
    sni_proxy: Option<&SniProxyConfig>,
    engine: AgentEngine,
    api_key: &str,
) -> Vec<DiscoveredCliModel> {
    let key = api_key.trim();
    if infer_engine_from_api_key(key) != Some(engine) {
        return Vec::new();
    }
    let Some(client) = build_vendor_models_client(sni_proxy) else {
        return Vec::new();
    };
    fetch_live_vendor_models_with_client(&client, endpoints, engine, key).await
}

fn alias_display_name(model_id: &str) -> Option<&'static str> {
    match model_id {
        "cli_harness/claude-sonnet" => Some("Claude Sonnet"),
        "cli_harness/claude-opus" => Some("Claude Opus"),
        "cli_harness/claude-haiku" => Some("Claude Haiku"),
        "cli_harness/claude/fable" => Some("Claude Fable"),
        "cli_harness/codex" => Some("Codex"),
        "cli_harness/codex-mini" => Some("Codex Mini"),
        "cli_harness/agy" => Some("Antigravity (Agy)"),
        _ => None,
    }
}

fn build_discovered_model_entry(
    eng: AgentEngine,
    model: &DiscoveredCliModel,
    now: i64,
    auth_mode: AuthMode,
    auth_status: AuthStatus,
    source: &str,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "id".to_string(),
        json!(format!("cli_harness/{}/{}", eng.id(), model.id)),
    );
    obj.insert("object".to_string(), json!("model"));
    obj.insert("created".to_string(), json!(now));
    obj.insert("owned_by".to_string(), json!("cli_harness"));
    obj.insert("engine".to_string(), json!(eng.id()));
    obj.insert("source".to_string(), json!(source));
    obj.insert("auth_mode".to_string(), json!(auth_mode));
    obj.insert("auth_status".to_string(), json!(auth_status));
    if let Some(ref name) = model.display_name {
        obj.insert("display_name".to_string(), json!(name));
    }
    if let Some(ref desc) = model.description {
        obj.insert("description".to_string(), json!(desc));
    }
    if let Some(ctx) = model.context_window {
        obj.insert("context_window".to_string(), json!(ctx));
    }
    if let Some(max_out) = model.max_output_tokens {
        obj.insert("max_output_tokens".to_string(), json!(max_out));
    }
    if !model.effort_levels.is_empty() {
        obj.insert("effort_levels".to_string(), json!(model.effort_levels));
    }
    Value::Object(obj)
}

/// `GET /v1/models`
async fn list_models(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(resp) = verify_bearer(&headers, &state.bearer_token) {
        return *resp;
    }

    let now = Utc::now().timestamp();
    let header_api_key = extract_harness_api_key(&headers);
    let primary_engine = state.health.engine_order.first().copied();

    // Determine eligible engines (either healthy in `state.health` OR backed by an
    // active resolved API key via `resolve_auth_mode_and_key`, honoring explicit OAuth mode).
    struct EligibleEngine {
        engine: AgentEngine,
        auth_mode: AuthMode,
        auth_status: AuthStatus,
        api_key: Option<String>,
        cli_models: Vec<DiscoveredCliModel>,
    }

    let mut eligible = Vec::new();
    for &eng in &state.health.engine_order {
        let snap = state.health.get_engine(eng);
        let header_key_for_eng = header_api_key.as_deref().filter(|k| {
            if let Some(inferred) = infer_engine_from_api_key(k) {
                inferred == eng
            } else {
                api_key_compatible_with_engine(k, eng) && primary_engine == Some(eng)
            }
        });
        let (resolved_mode, effective_key) = state
            .health
            .adapter_config
            .resolve_auth_mode_and_key(eng, header_key_for_eng);

        let is_healthy = snap.auth_status.is_usable();
        if !is_healthy && effective_key.is_none() {
            continue;
        }

        let auth_mode = if effective_key.is_some() {
            resolved_mode
        } else {
            snap.auth_mode
        };
        let auth_status = if is_healthy {
            snap.auth_status
        } else {
            AuthStatus::Healthy
        };
        let cli_models = state.health.get_discovered_models(eng);
        eligible.push(EligibleEngine {
            engine: eng,
            auth_mode,
            auth_status,
            api_key: effective_key,
            cli_models,
        });
    }

    // Fetch live upstream vendor `/models` concurrently across eligible key-backed engines
    // reusing the cached `vendor_models_client` (bounded to 5s total; falls back gracefully
    // to CLI cache + static aliases on any error).
    let live_fetches = eligible.iter().map(|entry| {
        let client = state.vendor_models_client.clone();
        let endpoints = state.vendor_models_endpoints.clone();
        let engine = entry.engine;
        let key = entry.api_key.clone();
        async move {
            match (client.as_ref(), key.as_deref()) {
                (Some(c), Some(k)) => {
                    fetch_live_vendor_models_with_client(c, &endpoints, engine, k).await
                }
                _ => Vec::new(),
            }
        }
    });
    let live_results: Vec<Vec<DiscoveredCliModel>> = futures::future::join_all(live_fetches).await;

    let mut data = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut first_eligible_engine: Option<AgentEngine> = None;

    for (entry, live_models) in eligible.into_iter().zip(live_results) {
        if first_eligible_engine.is_none() {
            first_eligible_engine = Some(entry.engine);
        }

        // 1. CLI-native harvested catalog models (richest metadata; works in OAuth AND API-key mode).
        for m in &entry.cli_models {
            let full_id = format!("cli_harness/{}/{}", entry.engine.id(), m.id);
            if seen_ids.insert(full_id) {
                data.push(build_discovered_model_entry(
                    entry.engine,
                    m,
                    now,
                    entry.auth_mode,
                    entry.auth_status,
                    "cli_catalog",
                ));
            }
        }

        // 2. Live upstream vendor `/models` entries (secondary merge / pre-probe API-key discovery).
        for m in &live_models {
            let full_id = format!("cli_harness/{}/{}", entry.engine.id(), m.id);
            if seen_ids.insert(full_id) {
                data.push(build_discovered_model_entry(
                    entry.engine,
                    m,
                    now,
                    entry.auth_mode,
                    entry.auth_status,
                    "vendor_api",
                ));
            }
        }

        // 3. Built-in CLI baseline aliases (`advertised_models()`).
        for &model_id in entry.engine.advertised_models() {
            if seen_ids.insert(model_id.to_string()) {
                let mut obj = serde_json::Map::new();
                obj.insert("id".to_string(), json!(model_id));
                obj.insert("object".to_string(), json!("model"));
                obj.insert("created".to_string(), json!(now));
                obj.insert("owned_by".to_string(), json!("cli_harness"));
                obj.insert("engine".to_string(), json!(entry.engine.id()));
                obj.insert("source".to_string(), json!("alias"));
                obj.insert("auth_mode".to_string(), json!(entry.auth_mode));
                obj.insert("auth_status".to_string(), json!(entry.auth_status));
                if let Some(name) = alias_display_name(model_id) {
                    obj.insert("display_name".to_string(), json!(name));
                }
                data.push(Value::Object(obj));
            }
        }
    }

    if first_eligible_engine.is_some() {
        let auto_engine = state
            .health
            .active_engine()
            .or(first_eligible_engine)
            .map(|e| e.id());
        data.push(json!({
            "id": "cli_harness/auto",
            "object": "model",
            "created": now,
            "owned_by": "cli_harness",
            "display_name": "CLI Harness Auto",
            "engine": auto_engine,
            "source": "alias",
            "auth_status": "healthy",
        }));
    }

    (
        StatusCode::OK,
        Json(json!({
            "object": "list",
            "data": data
        })),
    )
        .into_response()
}

/// `POST /v1/probe` — triggers immediate canary probe on demand (Settings -> pivt & AI "Test Connection").
async fn trigger_probe(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    body: Option<Json<ProbeRequestBody>>,
) -> Response {
    if let Err(resp) = verify_bearer(&headers, &state.bearer_token) {
        return *resp;
    }
    let header_api_key = extract_harness_api_key(&headers);
    let requested_engine = body.and_then(|Json(b)| b.engine);

    // When `POST /v1/probe` receives `X-Nano-Harness-Api-Key` with no explicit `engine`,
    // infer the single matching vendor engine from the key prefix (`sk-ant-` -> Claude,
    // `AIza` -> Agy, `sk-` -> Codex) and probe ONLY that engine (~2-3s instead of 15-30s).
    let target_single_engine: Option<AgentEngine> = if let Some(eng_str) = requested_engine {
        let Some(engine) = AgentEngine::from_id(&eng_str) else {
            return openai_error(
                StatusCode::BAD_REQUEST,
                format!("unknown engine '{eng_str}' (expected claude, codex, or agy)"),
                "invalid_request_error",
            );
        };
        if let Some(ref key) = header_api_key {
            if !api_key_compatible_with_engine(key, engine) {
                return openai_error(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "X-Nano-Harness-Api-Key vendor prefix is incompatible with requested engine '{}'",
                        engine.id()
                    ),
                    "invalid_request_error",
                );
            }
        }
        Some(engine)
    } else {
        header_api_key
            .as_deref()
            .and_then(infer_engine_from_api_key)
    };

    let results: Vec<ProbeOutcome> = if let Some(engine) = target_single_engine {
        let auth_meta =
            crate::lifecycle::auth::inspect_engine_auth(engine, &state.health.adapter_config);
        let outcome = run_engine_probe_with_key(
            engine,
            &state.health.adapter_config,
            None,
            header_api_key,
            state.probe_timeout,
        )
        .await;
        let auth_expires_at = match outcome.auth_mode {
            AuthMode::ApiKey => None,
            AuthMode::OAuth => auth_meta.expires_at,
        };
        state.health.update_engine(
            engine,
            EngineHealthSnapshot {
                id: engine.id().to_string(),
                auth_mode: outcome.auth_mode,
                auth_status: outcome.auth_status,
                auth_expires_at,
                cli_version: outcome.cli_version.clone(),
                last_probe_at: Some(Utc::now()),
                last_error: outcome.error.clone(),
            },
        );
        state
            .health
            .update_discovered_models(engine, outcome.discovered_models.clone());
        vec![outcome]
    } else {
        probe_all_engines_with_key(
            &state.health,
            header_api_key.as_deref(),
            state.probe_timeout,
        )
        .await
    };

    let any_ok = results.iter().any(|r| r.ok);
    let resp = json!({
        "ok": any_ok,
        "sandbox_runtime": state.health.sandbox_runtime.as_str(),
        "active_engine": state.health.active_engine().map(|e| e.id()),
        "results": results,
        "engines": state.health.snapshots_in_order(),
    });
    (StatusCode::OK, Json(resp)).into_response()
}

/// Resolve route for `POST /v1/chat/completions`, accounting for per-request API key overrides.
fn route_chat_request(
    req: &ChatCompletionRequest,
    header_api_key: Option<&str>,
    health: &EngineHealthState,
) -> Result<RoutedEngine, String> {
    match resolve_engine_with_failover(req.model.as_deref(), health) {
        Ok(routed) => Ok(routed),
        Err(err) => {
            // If an authenticated caller explicitly passed `X-Nano-Harness-Api-Key`, allow
            // direct dispatch to the requested engine (or key-inferred / first configured engine)
            // even before a background OAuth probe marked an ambient profile healthy.
            if header_api_key.is_some() {
                let parsed = parse_model_target(req.model.as_deref());
                let engine = parsed
                    .engine
                    .or_else(|| header_api_key.and_then(infer_engine_from_api_key))
                    .or_else(|| health.engine_order.first().copied())
                    .unwrap_or(AgentEngine::Claude);
                return Ok(RoutedEngine {
                    engine,
                    cli_model: parsed.cli_model,
                    failed_over_from: None,
                    failover_reason: None,
                });
            }
            Err(err.unavailable_reason)
        }
    }
}

/// `POST /v1/chat/completions` (both non-streaming JSON and SSE streaming).
async fn chat_completions(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Json(req): Json<ChatCompletionRequest>,
) -> Response {
    if let Err(resp) = verify_bearer(&headers, &state.bearer_token) {
        return *resp;
    }
    if req.messages.is_empty() {
        return openai_error(
            StatusCode::BAD_REQUEST,
            "messages array must not be empty",
            "invalid_request_error",
        );
    }

    let header_api_key = extract_harness_api_key(&headers);
    let routed = match route_chat_request(&req, header_api_key.as_deref(), &state.health) {
        Ok(r) => r,
        Err(reason) => {
            return openai_error(
                StatusCode::SERVICE_UNAVAILABLE,
                reason,
                "service_unavailable",
            );
        }
    };

    let permit = match state.semaphore.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            return openai_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "bridge concurrency limiter closed",
                "service_unavailable",
            );
        }
    };

    let mut extra_secrets = vec![state.bearer_token.clone()];
    if let Some(ref k) = header_api_key {
        extra_secrets.push(k.clone());
    }

    // Security invariant: ONLY forward `X-Nano-Harness-Api-Key` when invoking the
    // matching/primary requested engine — NEVER leak an Anthropic key to Codex or
    // an OpenAI key to Claude on failover!
    let scoped_api_key = scoped_api_key_for_route(
        req.model.as_deref(),
        &routed,
        state.health.engine_order.first().copied(),
        header_api_key.as_deref(),
    );

    let one_shot_req = OneShotRequest {
        model: routed.cli_model.clone(),
        messages: req.messages,
        tools: req.tools,
        max_tokens: req.max_tokens,
        temperature: req.temperature,
        reasoning_effort: req.reasoning_effort,
        response_format: req.response_format,
        timeout: state.completion_timeout,
        api_key_override: scoped_api_key,
        extra_secrets_to_redact: extra_secrets,
    };

    let completion_id = format!("chatcmpl-{}", uuid::Uuid::now_v7().simple());
    let created = Utc::now().timestamp();
    let advertised_model = req.model.unwrap_or_else(|| {
        format!(
            "cli_harness/{}",
            routed
                .cli_model
                .as_deref()
                .unwrap_or_else(|| routed.engine.id())
        )
    });

    if req.stream {
        let adapter = build_adapter(routed.engine, state.health.adapter_config.clone());
        let (tx, rx) = mpsc::unbounded_channel::<StreamDelta>();
        let stream_id = completion_id.clone();
        let stream_model = advertised_model.clone();
        let health_for_task = state.health.clone();
        let engine = routed.engine;

        let task = tokio::spawn(async move {
            let _permit = permit;
            let res = adapter.run_one_shot(&one_shot_req, Some(tx)).await;
            match &res {
                Ok(out) => {
                    health_for_task.update_discovered_models(engine, out.discovered_models.clone());
                }
                Err(err) => {
                    mark_runtime_failure(&health_for_task, engine, &err.to_string());
                }
            }
            res
        });

        let sse_stream = build_openai_sse_stream(rx, task, stream_id, created, stream_model);
        let mut resp = Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response();
        attach_routing_headers(&mut resp, &routed);
        return resp;
    }

    // Non-streaming JSON response
    let adapter = build_adapter(routed.engine, state.health.adapter_config.clone());
    let result = adapter.run_one_shot(&one_shot_req, None).await;
    drop(permit);

    match result {
        Ok(out) => {
            state
                .health
                .update_discovered_models(routed.engine, out.discovered_models);
            let tool_calls = (!out.tool_calls.is_empty()).then_some(out.tool_calls);
            let content = if tool_calls.is_some() && out.content.is_empty() {
                None
            } else {
                Some(out.content)
            };
            let payload = ChatCompletionResponse {
                id: completion_id,
                object: "chat.completion".to_string(),
                created,
                model: advertised_model,
                choices: vec![ChatCompletionChoice {
                    index: 0,
                    message: ChatCompletionAssistantMessage {
                        role: "assistant".to_string(),
                        content,
                        tool_calls,
                    },
                    finish_reason: out.finish_reason,
                }],
                usage: ChatCompletionUsage {
                    prompt_tokens: out.usage.prompt_tokens,
                    completion_tokens: out.usage.completion_tokens,
                    total_tokens: out.usage.total_tokens,
                },
            };
            let mut resp = (StatusCode::OK, Json(payload)).into_response();
            attach_routing_headers(&mut resp, &routed);
            resp
        }
        Err(err) => {
            mark_runtime_failure(&state.health, routed.engine, &err.to_string());
            openai_error(
                StatusCode::BAD_GATEWAY,
                format!("CLI harness {} failed: {err}", routed.engine.id()),
                "harness_error",
            )
        }
    }
}

fn attach_routing_headers(resp: &mut Response, routed: &RoutedEngine) {
    if let Ok(v) = HeaderValue::from_str(routed.engine.id()) {
        resp.headers_mut().insert("x-nano-engine", v);
    }
    if let Some(from) = routed.failed_over_from {
        if let Ok(v) = HeaderValue::from_str(from.id()) {
            resp.headers_mut().insert("x-nano-failover-from", v);
        }
    }
}

fn mark_runtime_failure(health: &EngineHealthState, engine: AgentEngine, err: &str) {
    let lower = err.to_ascii_lowercase();
    let new_status = if lower.contains("401")
        || lower.contains("unauthorized")
        || lower.contains("expired")
        || lower.contains("login required")
    {
        Some(AuthStatus::Expired)
    } else if lower.contains("no valid") || lower.contains("unknown option") {
        Some(AuthStatus::CliIncompatible)
    } else {
        None
    };

    if let Some(status) = new_status {
        let mut snap = health.get_engine(engine);
        snap.auth_status = status;
        snap.last_error = Some(err.to_string());
        health.update_engine(engine, snap);
    }
}

fn build_openai_sse_stream(
    mut rx: mpsc::UnboundedReceiver<StreamDelta>,
    task: tokio::task::JoinHandle<anyhow::Result<crate::adapters::OneShotResponse>>,
    id: String,
    created: i64,
    model: String,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();

    tokio::spawn(async move {
        // Initial role chunk
        let role_chunk = json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": { "role": "assistant" },
                "finish_reason": Value::Null
            }]
        });
        let _ = out_tx.send(Ok(Event::default().data(role_chunk.to_string())));

        let mut sent_any_content = false;
        while let Some(delta) = rx.recv().await {
            match delta {
                StreamDelta::Content(text) => {
                    if text.is_empty() {
                        continue;
                    }
                    sent_any_content = true;
                    let chunk = json!({
                        "id": id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{
                            "index": 0,
                            "delta": { "content": text },
                            "finish_reason": Value::Null
                        }]
                    });
                    let _ = out_tx.send(Ok(Event::default().data(chunk.to_string())));
                }
                StreamDelta::Done => break,
            }
        }

        // Wait for the adapter task to settle so we capture final text (if only in `result`),
        // tool calls, and token usage.
        match task.await {
            Ok(Ok(final_resp)) => {
                if !sent_any_content && !final_resp.content.is_empty() {
                    let chunk = json!({
                        "id": id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{
                            "index": 0,
                            "delta": { "content": final_resp.content },
                            "finish_reason": Value::Null
                        }]
                    });
                    let _ = out_tx.send(Ok(Event::default().data(chunk.to_string())));
                }
                if !final_resp.tool_calls.is_empty() {
                    let tc_chunk = json!({
                        "id": id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{
                            "index": 0,
                            "delta": { "tool_calls": final_resp.tool_calls },
                            "finish_reason": Value::Null
                        }]
                    });
                    let _ = out_tx.send(Ok(Event::default().data(tc_chunk.to_string())));
                }
                let stop_chunk = json!({
                    "id": id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": final_resp.finish_reason
                    }],
                    "usage": {
                        "prompt_tokens": final_resp.usage.prompt_tokens,
                        "completion_tokens": final_resp.usage.completion_tokens,
                        "total_tokens": final_resp.usage.total_tokens,
                    }
                });
                let _ = out_tx.send(Ok(Event::default().data(stop_chunk.to_string())));
            }
            Ok(Err(err)) => {
                let err_chunk = json!({
                    "error": {
                        "message": err.to_string(),
                        "type": "harness_error"
                    }
                });
                let _ = out_tx.send(Ok(Event::default().data(err_chunk.to_string())));
            }
            Err(join_err) => {
                let err_chunk = json!({
                    "error": {
                        "message": format!("stream task panicked: {join_err}"),
                        "type": "internal_error"
                    }
                });
                let _ = out_tx.send(Ok(Event::default().data(err_chunk.to_string())));
            }
        }

        let _ = out_tx.send(Ok(Event::default().data("[DONE]")));
    });

    futures::stream::poll_fn(move |cx| out_rx.poll_recv(cx))
}
