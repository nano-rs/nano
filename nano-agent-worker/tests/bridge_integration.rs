// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end HTTP integration tests for the OpenAI-compatible AI Bridge:
//! - `POST /v1/chat/completions` (non-streaming JSON AND SSE `stream: true`)
//! - Direct model routing (`cli_harness/claude-opus`, `cli_harness/codex`, `cli_harness/agy`, `cli_harness/auto`) + `reasoning_effort`
//! - `GET /v1/models`
//! - `GET /v1/health` (including `auth_mode: "oauth" | "api_key"`)
//! - `POST /v1/probe` (including `X-Nano-Harness-Api-Key`)
//! - Constant-time bearer auth `401 Unauthorized` rejection
//! - Automatic failover from `expired` `claude` to healthy `codex`

use std::path::{Path, PathBuf};
use std::time::Duration;

use nano_agent_worker::adapters::{AdapterConfig, AgentEngine};
use nano_agent_worker::bridge::{build_bridge_router, BridgeState, HARNESS_API_KEY_HEADER};
use nano_agent_worker::lifecycle::{AuthStatus, EngineHealthSnapshot, EngineHealthState};
use nano_agent_worker::sandbox::{AuthMode, SandboxRuntime};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn install_managed_mock(state_dir: &Path, engine: AgentEngine, script: &str) -> PathBuf {
    let dir = state_dir.join("cli-current");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(engine.id());
    std::fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

async fn spawn_test_bridge(state: BridgeState) -> (String, tokio::task::JoinHandle<()>) {
    let router = build_bridge_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn bridge_json_sse_models_health_auth_and_failover() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let auth_dir = tmp.path().join("auth");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();

    // Mock Claude CLI: echoes received --model and --effort in assistant text + result
    install_managed_mock(
        &state_dir,
        AgentEngine::Claude,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 2.2.0"; exit 0; fi
MODEL="default"
EFFORT="none"
while [ $# -gt 0 ]; do
  case "$1" in
    --model) MODEL="$2"; shift 2 ;;
    --effort) EFFORT="$2"; shift 2 ;;
    *) shift ;;
  esac
done
PROMPT=$(cat)
if printf '%s' "$PROMPT" | grep -qi "Reply with exactly: ok"; then
  printf '{"type":"assistant","message":{"content":[{"type":"text","text":"ok"}]}}\n'
  printf '{"type":"result","subtype":"success","result":"ok","usage":{"input_tokens":5,"output_tokens":1}}\n'
  exit 0
fi
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"chunk1:model=%s;"}]}}\n' "$MODEL"
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"chunk2:effort=%s"}]}}\n' "$EFFORT"
printf '{"type":"result","subtype":"success","result":"chunk1:model=%s; chunk2:effort=%s","usage":{"input_tokens":42,"output_tokens":18},"total_cost_usd":0.004}\n' "$MODEL" "$EFFORT"
"#,
    );

    // Mock Codex CLI: echoes received -m flag (verifying failover does NOT pass claude model!)
    install_managed_mock(
        &state_dir,
        AgentEngine::Codex,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.147.0"; exit 0; fi
MODEL="default"
while [ $# -gt 0 ]; do
  case "$1" in
    -m) MODEL="$2"; shift 2 ;;
    *) shift ;;
  esac
done
PROMPT=$(cat)
if printf '%s' "$PROMPT" | grep -qi "Reply with exactly: ok"; then
  printf '{"type":"thread.started","thread_id":"t_probe"}\n'
  printf '{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}\n'
  printf '{"type":"turn.completed","usage":{"input_tokens":4,"output_tokens":1}}\n'
  exit 0
fi
printf '{"type":"thread.started","thread_id":"t_1"}\n'
printf '{"type":"item.completed","item":{"type":"agent_message","text":"codex-served:model=%s"}}\n' "$MODEL"
printf '{"type":"turn.completed","usage":{"input_tokens":30,"output_tokens":11}}\n'
"#,
    );

    let adapter_cfg = AdapterConfig {
        binary_override: None,
        state_dir: state_dir.clone(),
        auth_mount_dir: auth_dir.clone(),
        sni_proxy: None,
        auth_mode: Some(AuthMode::OAuth),
        engine_api_keys: Default::default(),
        ..AdapterConfig::default()
    };

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy],
        true,
        SandboxRuntime::GVisor,
        adapter_cfg,
    );
    health.update_engine(
        AgentEngine::Claude,
        EngineHealthSnapshot {
            id: "claude".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Healthy,
            auth_expires_at: None,
            cli_version: Some("claude 2.2.0".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: None,
        },
    );
    health.update_engine(
        AgentEngine::Codex,
        EngineHealthSnapshot {
            id: "codex".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Healthy,
            auth_expires_at: None,
            cli_version: Some("codex 0.147.0".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: None,
        },
    );

    let token = "test-bridge-secret-token-999";
    let bridge_state = BridgeState::new(token.to_string(), health.clone(), 4, Duration::from_secs(15));
    let (base, server) = spawn_test_bridge(bridge_state).await;
    let http = reqwest::Client::new();

    // 1. Lightweight unauthenticated GET /v1/health returns minimal 200 OK for k8s readinessProbe
    //    (zero sensitive engine details, zero LLM spend), while invalid token -> 401 and
    //    unauthenticated /v1/models or /v1/chat/completions -> 401 Unauthorized!
    let k8s_probe = http.get(format!("{base}/v1/health")).send().await.unwrap();
    assert_eq!(k8s_probe.status(), StatusCode::OK);
    let probe_body: Value = k8s_probe.json().await.unwrap();
    assert_eq!(probe_body["status"], "ok");
    assert!(probe_body.get("engines").is_none());
    assert!(probe_body.get("sandbox_runtime").is_none());

    let bad_health = http
        .get(format!("{base}/v1/health"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_health.status(), StatusCode::UNAUTHORIZED);

    let unauth_models = http.get(format!("{base}/v1/models")).send().await.unwrap();
    assert_eq!(unauth_models.status(), StatusCode::UNAUTHORIZED);

    let bad_tok = http
        .get(format!("{base}/v1/models"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // 2. GET /v1/health
    let health_resp: Value = http
        .get(format!("{base}/v1/health"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_resp["ok"], true);
    assert_eq!(health_resp["sandbox_runtime"], "gvisor");
    assert_eq!(health_resp["active_engine"], "claude");
    assert_eq!(health_resp["auth_mode"], "oauth");

    // 3. GET /v1/models advertises cli_harness/* IDs for healthy engines + auto
    let models_resp: Value = http
        .get(format!("{base}/v1/models"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let model_ids: Vec<&str> = models_resp["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(model_ids.contains(&"cli_harness/claude-opus"));
    assert!(model_ids.contains(&"cli_harness/claude-sonnet"));
    assert!(model_ids.contains(&"cli_harness/codex"));
    assert!(model_ids.contains(&"cli_harness/auto"));
    assert!(!model_ids.contains(&"cli_harness/agy"));

    // 4. POST /v1/chat/completions (non-streaming JSON with cli_harness/claude-opus + reasoning_effort)
    let json_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .json(&json!({
            "model": "cli_harness/claude-opus",
            "reasoning_effort": "high",
            "messages": [{"role": "user", "content": "Analyze alert"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::OK);
    assert_eq!(json_resp.headers().get("x-nano-engine").unwrap(), "claude");
    let body: Value = json_resp.json().await.unwrap();
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(body["choices"][0]["finish_reason"], "stop");
    let content = body["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(content.contains("model=opus"), "unexpected content: {content}");
    assert!(content.contains("effort=high"), "unexpected content: {content}");
    assert_eq!(body["usage"]["prompt_tokens"], 42);
    assert_eq!(body["usage"]["completion_tokens"], 18);
    assert_eq!(body["usage"]["total_tokens"], 60);

    // 5. POST /v1/chat/completions (SSE stream: true)
    let sse_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .json(&json!({
            "model": "cli_harness/claude-sonnet",
            "stream": true,
            "messages": [{"role": "user", "content": "Stream analysis"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let ct = sse_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.contains("text/event-stream"), "got content-type: {ct}");
    let sse_body = sse_resp.text().await.unwrap();
    assert!(sse_body.contains("chat.completion.chunk"));
    assert!(sse_body.contains("model=sonnet"));
    assert!(sse_body.contains("data: [DONE]"));

    // 6. Automatic failover from expired Claude -> healthy Codex
    health.update_engine(
        AgentEngine::Claude,
        EngineHealthSnapshot {
            id: "claude".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Expired,
            auth_expires_at: None,
            cli_version: Some("claude 2.2.0".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: Some("OAuth token expired".to_string()),
        },
    );

    let failover_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .json(&json!({
            "model": "cli_harness/claude-opus",
            "messages": [{"role": "user", "content": "Run after claude expired"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(failover_resp.status(), StatusCode::OK);
    assert_eq!(failover_resp.headers().get("x-nano-engine").unwrap(), "codex");
    assert_eq!(
        failover_resp.headers().get("x-nano-failover-from").unwrap(),
        "claude"
    );
    let failover_body: Value = failover_resp.json().await.unwrap();
    // Crucial: `opus` was NOT leaked to codex — codex used its own `default`!
    assert_eq!(
        failover_body["choices"][0]["message"]["content"],
        "codex-served:model=default"
    );

    // 7. POST /v1/probe with X-Nano-Harness-Api-Key reports auth_mode=api_key & auth_expires_at=null
    let probe_resp: Value = http
        .post(format!("{base}/v1/probe"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-ant-test-key-999999999")
        .json(&json!({ "engine": "claude" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe_resp["ok"], true);
    assert_eq!(probe_resp["results"][0]["auth_mode"], "api_key");
    assert_eq!(probe_resp["results"][0]["auth_status"], "healthy");
    let claude_snap = probe_resp["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "claude")
        .unwrap();
    assert_eq!(claude_snap["auth_mode"], "api_key");
    assert!(claude_snap["auth_expires_at"].is_null());
    assert_eq!(claude_snap["auth_status"], "healthy");

    // 8. When all engines are down, POST /v1/chat/completions returns 503 with unavailable_reason
    for eng in AgentEngine::ALL {
        health.update_engine(
            eng,
            EngineHealthSnapshot {
                id: eng.id().to_string(),
                auth_mode: AuthMode::OAuth,
                auth_status: AuthStatus::Expired,
                auth_expires_at: None,
                cli_version: None,
                last_probe_at: Some(chrono::Utc::now()),
                last_error: Some("token expired".to_string()),
            },
        );
    }
    let down_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .json(&json!({
            "model": "cli_harness/auto",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(down_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let down_body: Value = down_resp.json().await.unwrap();
    assert!(down_body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("no healthy CLI engines"));

    server.abort();
}

#[test]
fn model_routing_parses_all_cli_harness_aliases_cleanly() {
    use nano_agent_worker::lifecycle::failover::parse_model_target;

    let cases = [
        ("cli_harness/claude-opus", Some(AgentEngine::Claude), Some("opus")),
        ("cli_harness/claude-sonnet", Some(AgentEngine::Claude), Some("sonnet")),
        ("cli_harness/claude-haiku", Some(AgentEngine::Claude), Some("haiku")),
        ("cli_harness/claude/fable", Some(AgentEngine::Claude), Some("fable")),
        ("fable", Some(AgentEngine::Claude), Some("fable")),
        ("claude-fable", Some(AgentEngine::Claude), Some("fable")),
        ("claude-fable-5-2", Some(AgentEngine::Claude), Some("claude-fable-5-2")),
        (
            "cli_harness/claude/claude-fable-5-2",
            Some(AgentEngine::Claude),
            Some("claude-fable-5-2"),
        ),
        ("mythos", Some(AgentEngine::Claude), Some("mythos")),
        ("mythos-5.2", Some(AgentEngine::Claude), Some("mythos-5.2")),
        ("claude/mythos-5.2", Some(AgentEngine::Claude), Some("mythos-5.2")),
        (
            "cli_harness/claude/mythos-5.2",
            Some(AgentEngine::Claude),
            Some("mythos-5.2"),
        ),
        (
            "cli_harness/claude/claude-mythos-5-2",
            Some(AgentEngine::Claude),
            Some("claude-mythos-5-2"),
        ),
        (
            "cli_harness/claude/future-model-999",
            Some(AgentEngine::Claude),
            Some("future-model-999"),
        ),
        ("claude-opus-4-6", Some(AgentEngine::Claude), Some("claude-opus-4-6")),
        ("cli_harness/codex", Some(AgentEngine::Codex), None),
        ("cli_harness/codex-mini", Some(AgentEngine::Codex), Some("codex-mini")),
        (
            "cli_harness/codex/gpt-6.3-astra",
            Some(AgentEngine::Codex),
            Some("gpt-6.3-astra"),
        ),
        ("gpt-5", Some(AgentEngine::Codex), Some("gpt-5")),
        ("o1-pro", Some(AgentEngine::Codex), Some("o1-pro")),
        ("o3-mini", Some(AgentEngine::Codex), Some("o3-mini")),
        ("chatgpt-4o-latest", Some(AgentEngine::Codex), Some("chatgpt-4o-latest")),
        ("cli_harness/agy", Some(AgentEngine::Agy), None),
        (
            "cli_harness/agy/gemini-3.0-pro",
            Some(AgentEngine::Agy),
            Some("gemini-3.0-pro"),
        ),
        ("gemini-2.5-pro", Some(AgentEngine::Agy), Some("gemini-2.5-pro")),
        ("cli_harness/auto", None, None),
        ("auto", None, None),
        ("", None, None),
    ];

    for (raw, expected_engine, expected_model) in cases {
        let parsed = parse_model_target(Some(raw));
        assert_eq!(parsed.engine, expected_engine, "engine mismatch for {raw}");
        assert_eq!(
            parsed.cli_model.as_deref(),
            expected_model,
            "cli_model mismatch for {raw}"
        );
    }
}

#[tokio::test]
async fn failover_never_leaks_per_request_vendor_api_key_across_engines() {
    use nano_agent_worker::bridge::{api_key_compatible_with_engine, scoped_api_key_for_route};
    use nano_agent_worker::lifecycle::failover::RoutedEngine;

    // 1. Unit checks on `api_key_compatible_with_engine` & `scoped_api_key_for_route`
    assert!(api_key_compatible_with_engine("sk-ant-abc123", AgentEngine::Claude));
    assert!(!api_key_compatible_with_engine("sk-ant-abc123", AgentEngine::Codex));
    assert!(!api_key_compatible_with_engine("sk-ant-abc123", AgentEngine::Agy));
    assert!(api_key_compatible_with_engine("sk-proj-xyz789", AgentEngine::Codex));
    assert!(!api_key_compatible_with_engine("sk-proj-xyz789", AgentEngine::Claude));
    assert!(api_key_compatible_with_engine("AIzaSyTestKey", AgentEngine::Agy));
    assert!(!api_key_compatible_with_engine("AIzaSyTestKey", AgentEngine::Claude));

    let failed_over = RoutedEngine {
        engine: AgentEngine::Codex,
        cli_model: None,
        failed_over_from: Some(AgentEngine::Claude),
        failover_reason: Some("claude expired".to_string()),
    };
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/claude-opus"),
            &failed_over,
            Some(AgentEngine::Claude),
            Some("sk-ant-must-not-leak")
        ),
        None
    );

    let direct_claude = RoutedEngine {
        engine: AgentEngine::Claude,
        cli_model: Some("opus".to_string()),
        failed_over_from: None,
        failover_reason: None,
    };
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/claude-opus"),
            &direct_claude,
            Some(AgentEngine::Claude),
            Some("sk-ant-valid-for-claude")
        )
        .as_deref(),
        Some("sk-ant-valid-for-claude")
    );
    // Even without failover, passing an OpenAI key for a Claude model is rejected!
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/claude-opus"),
            &direct_claude,
            Some(AgentEngine::Claude),
            Some("sk-proj-wrong-vendor")
        ),
        None
    );
    // Auto routing that fell back off primary engine drops header key!
    let auto_secondary = RoutedEngine {
        engine: AgentEngine::Codex,
        cli_model: None,
        failed_over_from: None,
        failover_reason: None,
    };
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/auto"),
            &auto_secondary,
            Some(AgentEngine::Claude),
            Some("opaque-primary-key")
        ),
        None
    );

    // 2. End-to-end HTTP bridge test: Claude is Expired, Codex is Healthy.
    //    Sending `model: cli_harness/claude-opus` with `X-Nano-Harness-Api-Key: sk-ant-...`
    //    fails over to Codex and Codex MUST receive OPENAI_API_KEY=NONE!
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let auth_dir = tmp.path().join("auth");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();

    install_managed_mock(
        &state_dir,
        AgentEngine::Codex,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.177.4"; exit 0; fi
cat >/dev/null
printf '{"type":"thread.started","thread_id":"t_fo"}\n'
printf '{"type":"item.completed","item":{"type":"agent_message","text":"OPENAI=%s ANTHROPIC=%s"}}\n' "${OPENAI_API_KEY:-NONE}" "${ANTHROPIC_API_KEY:-NONE}"
printf '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}\n'
"#,
    );

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir,
            auth_mount_dir: auth_dir,
            auth_mode: Some(AuthMode::OAuth),
            ..AdapterConfig::default()
        },
    );
    health.update_engine(
        AgentEngine::Claude,
        EngineHealthSnapshot {
            id: "claude".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Expired,
            auth_expires_at: None,
            cli_version: None,
            last_probe_at: Some(chrono::Utc::now()),
            last_error: Some("expired".to_string()),
        },
    );
    health.update_engine(
        AgentEngine::Codex,
        EngineHealthSnapshot {
            id: "codex".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Healthy,
            auth_expires_at: None,
            cli_version: Some("codex 0.177.4".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: None,
        },
    );

    let token = "bridge-tok-failover-key-check";
    let (base, server) = spawn_test_bridge(BridgeState::new(
        token.to_string(),
        health,
        2,
        Duration::from_secs(10),
    ))
    .await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-ant-do-not-leak-to-openai-99999")
        .json(&json!({
            "model": "cli_harness/claude-opus",
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-nano-engine").unwrap(), "codex");
    assert_eq!(resp.headers().get("x-nano-failover-from").unwrap(), "claude");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "OPENAI=NONE ANTHROPIC=NONE"
    );

    server.abort();
}

#[tokio::test]
async fn probe_narrows_by_vendor_key_prefix_uses_haiku_and_fast_skips_unconfigured() {
    use nano_agent_worker::bridge::infer_engine_from_api_key;
    use std::time::Instant;

    // 1. Unit checks on vendor key prefix inference
    assert_eq!(infer_engine_from_api_key("sk-ant-api03-xyz"), Some(AgentEngine::Claude));
    assert_eq!(infer_engine_from_api_key("AIzaSyGeminiKey"), Some(AgentEngine::Agy));
    assert_eq!(infer_engine_from_api_key("sk-proj-openai123"), Some(AgentEngine::Codex));
    assert_eq!(infer_engine_from_api_key("sk-svcacct-openai"), Some(AgentEngine::Codex));
    assert_eq!(infer_engine_from_api_key("sk-legacy-openai"), Some(AgentEngine::Codex));
    assert_eq!(infer_engine_from_api_key("opaque-proxy-token"), None);
    assert_eq!(infer_engine_from_api_key("   "), None);

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let auth_dir = tmp.path().join("auth");
    let api_keys_dir = tmp.path().join("api-keys");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();
    std::fs::create_dir_all(&api_keys_dir).unwrap();

    let observed_model_file = tmp.path().join("claude_probe_model.txt");
    // Mock Claude: records --model arg AND writes a Claude Code *-cc.json model catalog!
    install_managed_mock(
        &state_dir,
        AgentEngine::Claude,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 2.3.0"; exit 0; fi
MODEL="none"
while [ $# -gt 0 ]; do
  case "$1" in
    --model) MODEL="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s' "$MODEL" > "{obs}"
mkdir -p "$HOME/.claude/cache/model-catalog"
cat > "$HOME/.claude/cache/model-catalog/acct-cc.json" <<'EOF'
{{"catalog":{{"config":{{"models":[{{"id":"claude-opus-5-5","name":"Opus 5.5","runtime":{{"max_input_tokens":1000000,"max_output_tokens":128000,"effort_levels":["low","medium","high","xhigh","max"]}}}},{{"id":"claude-fable-5-2","name":"Fable 5.2","runtime":{{"max_input_tokens":1000000}}}},{{"id":"claude-mythos-5-2","name":"Mythos 5.2","section":"overflow","runtime":{{"max_input_tokens":1000000}}}}]}}}}}}
EOF
cat >/dev/null
printf '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"ok"}}]}}}}\n'
printf '{{"type":"result","subtype":"success","result":"ok","usage":{{"input_tokens":3,"output_tokens":1}}}}\n'
"#,
            obs = observed_model_file.display()
        ),
    );

    // Hung Codex & Agy mocks (sleep 30s) — if either is spawned, the test fails on elapsed time!
    install_managed_mock(&state_dir, AgentEngine::Codex, "#!/bin/sh\nsleep 30\n");
    install_managed_mock(&state_dir, AgentEngine::Agy, "#!/bin/sh\nsleep 30\n");

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir: state_dir.clone(),
            auth_mount_dir: auth_dir.clone(),
            api_keys_mount_dir: api_keys_dir,
            sni_proxy: None,
            auth_mode: None,
            ..AdapterConfig::default()
        },
    );

    let token = "probe-fast-token";
    let (base, server) = spawn_test_bridge(BridgeState::new(
        token.to_string(),
        health.clone(),
        2,
        Duration::from_secs(10),
    ))
    .await;
    let http = reqwest::Client::new();

    // 2. POST /v1/probe with sk-ant-* key and NO explicit engine probes ONLY Claude (never spawns codex/agy!)
    let started = Instant::now();
    let probe_resp: Value = http
        .post(format!("{base}/v1/probe"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-ant-fast-probe-key-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "vendor-narrowed probe took too long: {:?}",
        started.elapsed()
    );
    assert_eq!(probe_resp["ok"], true);
    assert_eq!(probe_resp["active_engine"], "claude");
    let results = probe_resp["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "must only probe matching vendor engine");
    assert_eq!(results[0]["engine"], "claude");
    assert_eq!(results[0]["auth_mode"], "api_key");
    assert_eq!(results[0]["auth_status"], "healthy");
    assert_eq!(
        std::fs::read_to_string(&observed_model_file).unwrap(),
        "haiku",
        "Claude probe must use fast lightweight --model haiku by default"
    );

    // Harvested CLI-native models were returned on ProbeOutcome AND cached in EngineHealthState!
    let cached = health.get_discovered_models(AgentEngine::Claude);
    let cached_ids: Vec<&str> = cached.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        cached_ids,
        vec!["claude-opus-5-5", "claude-fable-5-2", "claude-mythos-5-2"]
    );
    assert_eq!(cached[0].display_name.as_deref(), Some("Opus 5.5"));
    assert_eq!(cached[0].context_window, Some(1_000_000));

    // 3. Multi-engine probe (no key header, no engine): stage OAuth credentials ONLY for Claude;
    //    Codex & Agy have no credentials and MUST fast-skip in 0ms without spawning hung binaries!
    let claude_auth_dir = auth_dir.join("claude");
    std::fs::create_dir_all(&claude_auth_dir).unwrap();
    let future_ms = (chrono::Utc::now().timestamp() + 72 * 3600) * 1000;
    std::fs::write(
        claude_auth_dir.join(".credentials.json"),
        format!(r#"{{"claudeAiOauth":{{"expiresAt":{future_ms}}}}}"#),
    )
    .unwrap();

    let started_all = Instant::now();
    let all_resp: Value = http
        .post(format!("{base}/v1/probe"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        started_all.elapsed() < Duration::from_secs(5),
        "fast-skip multi-engine probe took too long: {:?}",
        started_all.elapsed()
    );
    assert_eq!(all_resp["ok"], true);
    let all_results = all_resp["results"].as_array().unwrap();
    assert_eq!(all_results.len(), 3);
    assert_eq!(all_results[0]["engine"], "claude");
    assert_eq!(all_results[0]["ok"], true);
    assert_eq!(all_results[1]["engine"], "codex");
    assert_eq!(all_results[1]["auth_status"], "unconfigured");
    assert_eq!(all_results[1]["duration_ms"], 0);
    assert_eq!(all_results[2]["engine"], "agy");
    assert_eq!(all_results[2]["auth_status"], "unconfigured");
    assert_eq!(all_results[2]["duration_ms"], 0);

    server.abort();
}

#[tokio::test]
async fn live_models_discovery_merges_cli_catalog_vendor_apis_and_aliases_with_fallback() {
    use axum::{http::HeaderMap, routing::get, Json, Router};
    use nano_agent_worker::adapters::DiscoveredCliModel;
    use nano_agent_worker::bridge::VendorModelsEndpoints;

    // Spin up a local mock HTTP server simulating Anthropic, OpenAI, and Google /models APIs
    let vendor_router = Router::new()
        .route(
            "/anthropic/v1/models",
            get(|headers: HeaderMap| async move {
                let key_ok = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|k| k.starts_with("sk-ant-"));
                let ver_ok = headers
                    .get("anthropic-version")
                    .and_then(|v| v.to_str().ok())
                    == Some("2023-06-01");
                if !key_ok || !ver_ok {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad headers"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "data": [
                            { "id": "claude-sonnet-4-6", "display_name": "Claude Sonnet 4.6" },
                            { "id": "claude-haiku-4-5-20251001", "display_name": "Claude Haiku 4.5" }
                        ]
                    })),
                )
            }),
        )
        .route(
            "/openai/v1/models",
            get(|headers: HeaderMap| async move {
                let auth_ok = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|h| h.starts_with("Bearer sk-proj-"));
                if !auth_ok {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad bearer"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "data": [
                            { "id": "gpt-5.4" },
                            { "id": "o1-pro" },
                            { "id": "o3-mini" },
                            { "id": "o4-mini" },
                            { "id": "codex-mini-latest" },
                            { "id": "chatgpt-4o-latest" },
                            { "id": "text-embedding-3-large" },
                            { "id": "whisper-1" },
                            { "id": "gpt-4o-audio-preview" }
                        ]
                    })),
                )
            }),
        )
        .route(
            "/google/v1beta/models",
            get(|headers: HeaderMap| async move {
                let key_ok = headers
                    .get("x-goog-api-key")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|k| k.starts_with("AIza"));
                if !key_ok {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad goog key"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "models": [
                            {
                                "name": "models/gemini-2.5-pro",
                                "displayName": "Gemini 2.5 Pro",
                                "inputTokenLimit": 1048576,
                                "outputTokenLimit": 65536,
                                "supportedGenerationMethods": ["generateContent"]
                            },
                            {
                                "name": "models/embedding-001",
                                "displayName": "Embedding 001",
                                "supportedGenerationMethods": ["embedContent"]
                            }
                        ]
                    })),
                )
            }),
        )
        .route(
            "/broken/models",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "boom"}))) }),
        );

    let vendor_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vendor_addr = vendor_listener.local_addr().unwrap();
    let vendor_server = tokio::spawn(async move {
        axum::serve(vendor_listener, vendor_router).await.unwrap();
    });

    let tmp = TempDir::new().unwrap();
    let api_keys_dir = tmp.path().join("api-keys");
    std::fs::create_dir_all(&api_keys_dir).unwrap();

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir: tmp.path().join("state"),
            auth_mount_dir: tmp.path().join("auth"),
            api_keys_mount_dir: api_keys_dir.clone(),
            sni_proxy: None,
            ..AdapterConfig::default()
        },
    );

    let token = "live-models-bridge-tok";
    let mut bridge_state = BridgeState::new(token.to_string(), health.clone(), 4, Duration::from_secs(10));
    bridge_state.vendor_models_endpoints = VendorModelsEndpoints {
        anthropic_url: format!("http://{vendor_addr}/anthropic/v1/models?limit=100"),
        openai_url: format!("http://{vendor_addr}/openai/v1/models"),
        google_url: format!("http://{vendor_addr}/google/v1beta/models"),
    };
    let (base, bridge_server) = spawn_test_bridge(bridge_state.clone()).await;
    let http = reqwest::Client::new();

    // 1. BEFORE any probe has run (all engines Unconfigured), supplying X-Nano-Harness-Api-Key
    //    returns live Anthropic models + Claude baseline aliases (incl. fable) + auto!
    let pre_probe: Value = http
        .get(format!("{base}/v1/models"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-ant-preprobe-key-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pre_data = pre_probe["data"].as_array().unwrap();
    let pre_ids: Vec<&str> = pre_data.iter().filter_map(|m| m["id"].as_str()).collect();
    assert!(pre_ids.contains(&"cli_harness/claude/claude-sonnet-4-6"));
    assert!(pre_ids.contains(&"cli_harness/claude/claude-haiku-4-5-20251001"));
    assert!(pre_ids.contains(&"cli_harness/claude/fable"));
    assert!(pre_ids.contains(&"cli_harness/claude-opus"));
    assert!(pre_ids.contains(&"cli_harness/auto"));
    assert!(!pre_ids.iter().any(|id| id.contains("codex") || id.contains("agy")));
    let sonnet_entry = pre_data
        .iter()
        .find(|m| m["id"] == "cli_harness/claude/claude-sonnet-4-6")
        .unwrap();
    assert_eq!(sonnet_entry["display_name"], "Claude Sonnet 4.6");

    // 2. With CLI-harvested models + mounted API keys for all 3 vendors:
    //    merges & deduplicates CLI catalog (richest metadata) + vendor APIs + aliases!
    health.update_discovered_models(
        AgentEngine::Claude,
        vec![
            DiscoveredCliModel {
                id: "claude-opus-5-5".to_string(),
                display_name: Some("Opus 5.5".to_string()),
                description: Some("Flagship".to_string()),
                context_window: Some(1_000_000),
                max_output_tokens: Some(128_000),
                effort_levels: vec!["low".into(), "medium".into(), "high".into(), "max".into()],
            },
            DiscoveredCliModel {
                id: "claude-fable-5-2".to_string(),
                display_name: Some("Fable 5.2".to_string()),
                description: None,
                context_window: Some(1_000_000),
                max_output_tokens: None,
                effort_levels: vec![],
            },
            DiscoveredCliModel {
                id: "claude-sonnet-4-6".to_string(),
                display_name: Some("Sonnet 4.6 (CLI)".to_string()),
                description: None,
                context_window: Some(1_000_000),
                max_output_tokens: None,
                effort_levels: vec![],
            },
        ],
    );
    health.update_discovered_models(
        AgentEngine::Codex,
        vec![DiscoveredCliModel {
            id: "gpt-6.3-astra".to_string(),
            display_name: Some("GPT-6.3-Astra".to_string()),
            description: None,
            context_window: Some(400_000),
            max_output_tokens: None,
            effort_levels: vec!["low".into(), "medium".into(), "high".into()],
        }],
    );
    std::fs::write(api_keys_dir.join("anthropic_api_key"), "sk-ant-mounted-key").unwrap();
    std::fs::write(api_keys_dir.join("openai_api_key"), "sk-proj-mounted-key").unwrap();
    std::fs::write(api_keys_dir.join("gemini_api_key"), "AIzaSyMountedKey").unwrap();

    let merged: Value = http
        .get(format!("{base}/v1/models"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let merged_data = merged["data"].as_array().unwrap();
    let merged_ids: Vec<&str> = merged_data.iter().filter_map(|m| m["id"].as_str()).collect();

    // CLI catalog entries win on dedup & preserve rich metadata
    assert_eq!(
        merged_ids
            .iter()
            .filter(|&&id| id == "cli_harness/claude/claude-sonnet-4-6")
            .count(),
        1,
        "duplicate IDs must be deduplicated"
    );
    let sonnet_merged = merged_data
        .iter()
        .find(|m| m["id"] == "cli_harness/claude/claude-sonnet-4-6")
        .unwrap();
    assert_eq!(sonnet_merged["display_name"], "Sonnet 4.6 (CLI)");
    assert_eq!(sonnet_merged["context_window"], 1_000_000);
    assert!(merged_ids.contains(&"cli_harness/claude/claude-opus-5-5"));
    assert!(merged_ids.contains(&"cli_harness/claude/claude-fable-5-2"));
    assert!(merged_ids.contains(&"cli_harness/claude/claude-haiku-4-5-20251001"));
    assert!(merged_ids.contains(&"cli_harness/codex/gpt-6.3-astra"));

    // OpenAI filter keeps chat/reasoning/codex and drops embeddings/whisper/audio
    for expected in [
        "cli_harness/codex/gpt-5.4",
        "cli_harness/codex/o1-pro",
        "cli_harness/codex/o3-mini",
        "cli_harness/codex/o4-mini",
        "cli_harness/codex/codex-mini-latest",
        "cli_harness/codex/chatgpt-4o-latest",
    ] {
        assert!(merged_ids.contains(&expected), "missing expected {expected}");
    }
    for excluded in [
        "cli_harness/codex/text-embedding-3-large",
        "cli_harness/codex/whisper-1",
        "cli_harness/codex/gpt-4o-audio-preview",
    ] {
        assert!(!merged_ids.contains(&excluded), "must exclude non-chat {excluded}");
    }

    // Google strips `models/` prefix and drops embedContent-only models
    let gemini = merged_data
        .iter()
        .find(|m| m["id"] == "cli_harness/agy/gemini-2.5-pro")
        .expect("gemini-2.5-pro discovered");
    assert_eq!(gemini["display_name"], "Gemini 2.5 Pro");
    assert_eq!(gemini["context_window"], 1_048_576);
    assert!(!merged_ids.contains(&"cli_harness/agy/embedding-001"));

    // 3. Upstream errors gracefully fall back to CLI cache + static aliases (never fail /v1/models!)
    let mut fallback_state = bridge_state;
    fallback_state.vendor_models_endpoints = VendorModelsEndpoints {
        anthropic_url: format!("http://{vendor_addr}/broken/models"),
        openai_url: format!("http://{vendor_addr}/broken/models"),
        google_url: format!("http://{vendor_addr}/broken/models"),
    };
    let (fb_base, fb_server) = spawn_test_bridge(fallback_state).await;
    let fb_resp = http
        .get(format!("{fb_base}/v1/models"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(fb_resp.status(), StatusCode::OK);
    let fb_body: Value = fb_resp.json().await.unwrap();
    let fb_ids: Vec<&str> = fb_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(fb_ids.contains(&"cli_harness/claude/claude-opus-5-5"));
    assert!(fb_ids.contains(&"cli_harness/claude/fable"));
    assert!(fb_ids.contains(&"cli_harness/auto"));

    fb_server.abort();
    bridge_server.abort();
    vendor_server.abort();
}

#[tokio::test]
async fn probe_rejects_mismatched_vendor_key_for_explicit_engine_with_400() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let auth_dir = tmp.path().join("auth");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();

    let leaked_marker = tmp.path().join("codex_was_spawned.txt");
    install_managed_mock(
        &state_dir,
        AgentEngine::Codex,
        &format!(
            "#!/bin/sh\necho \"$OPENAI_API_KEY\" > \"{}\"\nexit 0\n",
            leaked_marker.display()
        ),
    );
    install_managed_mock(
        &state_dir,
        AgentEngine::Claude,
        &format!(
            "#!/bin/sh\necho \"$ANTHROPIC_API_KEY\" > \"{}\"\nexit 0\n",
            leaked_marker.display()
        ),
    );

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir,
            auth_mount_dir: auth_dir,
            sni_proxy: None,
            ..AdapterConfig::default()
        },
    );

    let token = "probe-mismatch-tok";
    let (base, server) = spawn_test_bridge(BridgeState::new(
        token.to_string(),
        health,
        2,
        Duration::from_secs(10),
    ))
    .await;
    let http = reqwest::Client::new();

    // Anthropic key with explicit engine=codex MUST fail with 400 Bad Request!
    let resp = http
        .post(format!("{base}/v1/probe"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-ant-do-not-send-to-openai")
        .json(&json!({ "engine": "codex" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert!(!leaked_marker.exists(), "codex must NEVER be spawned with an Anthropic key");

    // OpenAI key with explicit engine=claude MUST fail with 400 Bad Request!
    let resp2 = http
        .post(format!("{base}/v1/probe"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-proj-do-not-send-to-anthropic")
        .json(&json!({ "engine": "claude" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
    assert!(!leaked_marker.exists(), "claude must NEVER be spawned with an OpenAI key");

    server.abort();
}

#[tokio::test]
async fn auto_route_with_openai_harness_api_key_routes_to_codex_and_forwards_key() {
    use nano_agent_worker::bridge::scoped_api_key_for_route;
    use nano_agent_worker::lifecycle::failover::RoutedEngine;

    // 1. Unit check: `cli_harness/auto` routed to Codex with `sk-proj-...` preserves the key,
    //    while untyped opaque keys still drop when routed off primary engine.
    let routed_codex = RoutedEngine {
        engine: AgentEngine::Codex,
        cli_model: None,
        failed_over_from: None,
        failover_reason: None,
    };
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/auto"),
            &routed_codex,
            Some(AgentEngine::Claude),
            Some("sk-proj-openai-auto-key")
        )
        .as_deref(),
        Some("sk-proj-openai-auto-key")
    );
    assert_eq!(
        scoped_api_key_for_route(
            Some("cli_harness/auto"),
            &routed_codex,
            Some(AgentEngine::Claude),
            Some("opaque-untyped-key")
        ),
        None
    );

    // 2. End-to-end HTTP check: fresh unprobed enclave (`engine_order = [Claude, Codex, Agy]`),
    //    POST /v1/chat/completions with `model: "cli_harness/auto"` and `sk-proj-...` routes
    //    to Codex AND forwards `OPENAI_API_KEY`!
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let auth_dir = tmp.path().join("auth");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();

    let observed_key_file = tmp.path().join("codex_observed_openai_key.txt");
    install_managed_mock(
        &state_dir,
        AgentEngine::Codex,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.177.4"; exit 0; fi
cat >/dev/null
printf '%s' "${{OPENAI_API_KEY:-NONE}}" > "{obs}"
printf '{{"type":"thread.started","thread_id":"t_auto_oai"}}\n'
printf '{{"type":"item.completed","item":{{"type":"agent_message","text":"codex-ok"}}}}\n'
printf '{{"type":"turn.completed","usage":{{"input_tokens":5,"output_tokens":2}}}}\n'
"#,
            obs = observed_key_file.display()
        ),
    );

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude, AgentEngine::Codex, AgentEngine::Agy],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir,
            auth_mount_dir: auth_dir,
            sni_proxy: None,
            ..AdapterConfig::default()
        },
    );

    let token = "auto-codex-key-tok";
    let (base, server) = spawn_test_bridge(BridgeState::new(
        token.to_string(),
        health,
        2,
        Duration::from_secs(10),
    ))
    .await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .header(HARNESS_API_KEY_HEADER, "sk-proj-auto-routed-codex-key-999")
        .json(&json!({
            "model": "cli_harness/auto",
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-nano-engine").unwrap(), "codex");
    assert_eq!(
        std::fs::read_to_string(&observed_key_file).unwrap(),
        "sk-proj-auto-routed-codex-key-999"
    );

    server.abort();
}

#[tokio::test]
async fn list_models_honors_explicit_oauth_mode_and_sni_proxy_fails_closed() {
    use axum::{routing::get, Json, Router};
    use nano_agent_worker::bridge::{build_vendor_models_client, VendorModelsEndpoints};
    use nano_agent_worker::sandbox::SniProxyConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // 1. Invalid SNI proxy URL MUST fail closed (`None`) instead of direct egress!
    let bad_proxy = SniProxyConfig {
        https_proxy: "http://[::1:bad-port".to_string(),
        no_proxy: None,
    };
    assert!(
        build_vendor_models_client(Some(&bad_proxy)).is_none(),
        "invalid SNI proxy URL must fail closed and return None"
    );

    // 2. Explicit `AuthMode::OAuth` on AdapterConfig MUST ignore stale mounted API key files
    //    and never call upstream vendor `/v1/models` with them!
    let vendor_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&vendor_hits);
    let vendor_router = Router::new().route(
        "/anthropic/v1/models",
        get(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({"data": [{"id": "claude-should-not-be-fetched"}]})),
                )
            }
        }),
    );
    let vendor_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vendor_addr = vendor_listener.local_addr().unwrap();
    let vendor_server = tokio::spawn(async move {
        axum::serve(vendor_listener, vendor_router).await.unwrap();
    });

    let tmp = TempDir::new().unwrap();
    let api_keys_dir = tmp.path().join("api-keys");
    std::fs::create_dir_all(&api_keys_dir).unwrap();
    std::fs::write(api_keys_dir.join("anthropic_api_key"), "sk-ant-stale-mounted-key").unwrap();

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir: tmp.path().join("state"),
            auth_mount_dir: tmp.path().join("auth"),
            api_keys_mount_dir: api_keys_dir,
            auth_mode: Some(AuthMode::OAuth),
            sni_proxy: None,
            ..AdapterConfig::default()
        },
    );
    health.update_engine(
        AgentEngine::Claude,
        EngineHealthSnapshot {
            id: "claude".to_string(),
            auth_mode: AuthMode::OAuth,
            auth_status: AuthStatus::Healthy,
            auth_expires_at: None,
            cli_version: Some("claude 2.3.0".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: None,
        },
    );

    let token = "oauth-models-tok";
    let mut bridge_state = BridgeState::new(token.to_string(), health, 2, Duration::from_secs(10));
    bridge_state.vendor_models_endpoints = VendorModelsEndpoints {
        anthropic_url: format!("http://{vendor_addr}/anthropic/v1/models"),
        openai_url: format!("http://{vendor_addr}/openai/v1/models"),
        google_url: format!("http://{vendor_addr}/google/v1beta/models"),
    };
    let (base, bridge_server) = spawn_test_bridge(bridge_state).await;

    let resp: Value = reqwest::Client::new()
        .get(format!("{base}/v1/models"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        vendor_hits.load(Ordering::SeqCst),
        0,
        "explicit AuthMode::OAuth must never fetch vendor /v1/models using a stale mounted API key"
    );
    let data = resp["data"].as_array().unwrap();
    assert!(!data.iter().any(|m| m["id"] == "cli_harness/claude/claude-should-not-be-fetched"));
    let sonnet = data
        .iter()
        .find(|m| m["id"] == "cli_harness/claude-sonnet")
        .unwrap();
    assert_eq!(sonnet["auth_mode"], "oauth");

    bridge_server.abort();
    vendor_server.abort();
}
