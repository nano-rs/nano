// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests for `claude` / `codex` / `agy` stream-JSON normalizers, token/cost attribution,
//! `SweepMeter`, secret redaction, `auth_mode: "oauth" | "api_key"` scoped key injection,
//! and mock-CLI one-shot execution.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nano_agent_worker::adapters::agy::{agy_stream_translate, AgyAdapter, AgyStreamState};
use nano_agent_worker::adapters::claude::ClaudeAdapter;
use nano_agent_worker::adapters::codex::{codex_translate, sync_newer_codex_auth, CodexAdapter};
use nano_agent_worker::adapters::meter::{merge_trail, parse_capture, BudgetLimits, SweepMeter};
use nano_agent_worker::adapters::stream::{extract_usage_and_cost, parse_and_redact_frame};
use nano_agent_worker::adapters::{
    build_adapter, AdapterConfig, AgentEngine, OneShotMessage, OneShotRequest,
};
use nano_agent_worker::sandbox::{redact_secrets, AuthMode};
use serde_json::{json, Value};
use tempfile::TempDir;

fn write_mock_cli(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, script).expect("write mock cli");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod +x mock cli");
    }
    path
}

#[test]
fn codex_and_agy_stream_normalizers_and_sweep_meter() {
    // 1. Codex frame translation + token extraction
    let mut session = None;
    let mut last_text = None;
    let mut meter = SweepMeter::default();

    let codex_frames = vec![
        json!({ "type": "thread.started", "thread_id": "thr_123" }),
        json!({
            "type": "item.started",
            "item": {
                "id": "call_1",
                "type": "mcp_tool_call",
                "server": "nano",
                "tool": "search",
                "arguments": { "query": "class_uid=3002 status_id=2" }
            }
        }),
        json!({
            "type": "item.completed",
            "item": {
                "id": "call_1",
                "type": "mcp_tool_call",
                "status": "completed",
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "{\"results\":[{\"id\":\"e1\"},{\"id\":\"e2\"}],\"total_count\":10}"
                    }]
                }
            }
        }),
        json!({
            "type": "item.completed",
            "item": { "type": "agent_message", "text": "Observed two failed logons." }
        }),
        json!({
            "type": "turn.completed",
            "usage": { "input_tokens": 1200, "cached_input_tokens": 400, "output_tokens": 150 }
        }),
    ];

    let mut translated_codex = Vec::new();
    for raw in &codex_frames {
        for norm in codex_translate(raw, &mut session, &mut last_text) {
            meter.observe(&norm);
            translated_codex.push(norm);
        }
    }

    assert_eq!(session.as_deref(), Some("thr_123"));
    assert_eq!(meter.tool_calls, 1);
    assert_eq!(meter.rows_read, 2);
    assert!(meter
        .trail
        .iter()
        .any(|s| s.step.kind == "search" && s.step.rows_matched == 10 && s.step.rows_read == 2));

    let (codex_usage, _) = extract_usage_and_cost(codex_frames.last().unwrap());
    let codex_usage = codex_usage.expect("codex usage extracted");
    assert_eq!(codex_usage.prompt_tokens, 1200);
    assert_eq!(codex_usage.completion_tokens, 150);
    assert_eq!(codex_usage.cache_read_tokens, 400);

    // 2. Agy frame translation + MCP unwrapping + usage extraction
    let mut agy_state = AgyStreamState::default();
    let mut agy_meter = SweepMeter::default();
    let agy_frames = vec![
        json!({ "event": "init", "init": { "cwd": "/tmp" } }),
        json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv_99",
                "step_index": 1,
                "state": "ACTIVE",
                "step_type": "tool",
                "tool_name": "call_mcp_tool",
                "tool_info": {
                    "parameters": {
                        "ServerName": "nano",
                        "ToolName": "search",
                        "Arguments": { "query": "class_uid=1007 process.name=\"powershell.exe\"" }
                    }
                }
            }
        }),
        json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv_99",
                "step_index": 1,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "call_mcp_tool",
                "tool_info": {
                    "output": "{\"results\":[{\"id\":\"p1\"},{\"id\":\"p2\"},{\"id\":\"p3\"}],\"total_count\":3}"
                }
            }
        }),
        json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv_99",
                "step_index": 2,
                "state": "DONE",
                "step_type": "agent_response",
                "text_delta": "Found 3 powershell executions."
            }
        }),
        json!({
            "event": "result",
            "result": {
                "status": "SUCCESS",
                "response": "Found 3 powershell executions.",
                "usage": { "prompt_tokens": 900, "completion_tokens": 80, "cost_usd": 0.012 }
            }
        }),
    ];

    for raw in &agy_frames {
        for norm in agy_stream_translate(raw, &mut agy_state) {
            agy_meter.observe(&norm);
        }
    }
    assert_eq!(agy_state.session.as_deref(), Some("conv_99"));
    assert_eq!(agy_meter.tool_calls, 1);
    assert_eq!(agy_meter.rows_read, 3);
    let (agy_usage, agy_cost) = extract_usage_and_cost(agy_frames.last().unwrap());
    assert_eq!(agy_usage.unwrap().prompt_tokens, 900);
    assert_eq!(agy_cost, Some(0.012));

    // 3. BudgetLimits breach check & capture parsing
    let limits = BudgetLimits {
        max_turns: 2,
        max_tool_calls: 5,
        max_rows: 100,
        max_wall_seconds: 60,
    };
    assert!(limits.breached(&agy_meter.usage(1)));

    let capture = r#"{"entity_type":"host","entity_value":"srv-web01","signals":["T1059.001"],"evidence_event_ids":["evt_1"]}
{"kind":"trail","at":"2026-12-13T10:00:00Z","note":"Checking powershell lineage"}
{"kind":"knowledge","category":"host","subject":"srv-web01","fact":"Runs nightly ansible"}
{"kind":"suppression","entity_type":"host","entity_value":"srv-web01","reason":"Expected automation"}
{"kind":"detection_proposal","title":"Encoded PS","query":"class_uid=1007 process.cmd_line=/-enc/","severity":"high"}
{broken json line
"#;
    let parsed = parse_capture(capture);
    assert_eq!(parsed.leads.len(), 1);
    assert_eq!(parsed.trail.len(), 1);
    assert_eq!(parsed.knowledge.len(), 1);
    assert_eq!(parsed.suppressions.len(), 1);
    assert_eq!(parsed.detections.len(), 1);
    assert_eq!(parsed.malformed, 1);
    let merged = merge_trail(parsed.trail);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].kind, "analysis");
}

#[test]
fn secret_redaction_scrubs_tokens_keys_and_db_urls_from_frames() {
    let raw = json!({
        "type": "assistant",
        "message": {
            "content": [{
                "type": "text",
                "text": "Leaked sk-ant-api03-SECRET1234567890 and sk-proj-OPENAIKEY9876543210 and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.SIG1234567890 and postgres://admin:supersecret@db.local:5432/nano and custom-runtime-bridge-token-xyz"
            }]
        }
    });
    let line = serde_json::to_vec(&raw).unwrap();
    let scrubbed = parse_and_redact_frame(&line, &["custom-runtime-bridge-token-xyz"])
        .expect("valid json frame");
    let text = scrubbed["message"]["content"][0]["text"].as_str().unwrap();

    assert!(!text.contains("sk-ant-api03-SECRET1234567890"));
    assert!(!text.contains("sk-proj-OPENAIKEY9876543210"));
    assert!(!text.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!text.contains("supersecret"));
    assert!(!text.contains("custom-runtime-bridge-token-xyz"));
    assert!(text.contains("[REDACTED:anthropic_key]"));
    assert!(text.contains("[REDACTED:openai_key]"));
    assert!(text.contains("[REDACTED:db_url]"));

    let aws_clean = redact_secrets("key AKIAIOSFODNN7EXAMPLE nano_abcdef123456789", &[]);
    assert!(!aws_clean.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!aws_clean.contains("nano_abcdef123456789"));
}

#[test]
fn adapter_cli_flags_and_codex_auth_rotation_invariants() {
    let tmp = TempDir::new().unwrap();
    let mcp = tmp.path().join("mcp.json");

    // Claude flags
    let claude_args = ClaudeAdapter::build_one_shot_args(
        &mcp,
        Some("opus"),
        Some("high"),
        Some("Be concise"),
    );
    assert!(claude_args.contains(&"--strict-mcp-config".to_string()));
    assert!(claude_args.contains(&"--disable-slash-commands".to_string()));
    assert!(claude_args.contains(&"--permission-mode".to_string()));
    assert!(claude_args.contains(&"dontAsk".to_string()));
    assert!(claude_args.contains(&"--tools".to_string()));
    assert!(claude_args.contains(&"WebFetch,WebSearch".to_string()));
    assert!(claude_args.contains(&"--max-turns".to_string()));
    assert!(claude_args.contains(&"1".to_string()));
    assert!(claude_args.contains(&"--model".to_string()));
    assert!(claude_args.contains(&"opus".to_string()));
    assert!(claude_args.contains(&"--effort".to_string()));
    assert!(claude_args.contains(&"high".to_string()));

    // Agy NEVER passes --dangerously-skip-permissions
    let agy_args = AgyAdapter::build_args("hello", Some("gemini-2.5-pro"), 60);
    assert!(!agy_args
        .iter()
        .any(|a| a.contains("dangerously-skip-permissions")));
    assert!(agy_args.contains(&"--output-format".to_string()));
    assert!(agy_args.contains(&"stream-json".to_string()));
    assert!(agy_args.contains(&"--disable-slash-commands".to_string()));
    assert!(agy_args.contains(&"--new-project".to_string()));
    assert!(agy_args.contains(&"--print-timeout".to_string()));
    assert!(agy_args.contains(&"60s".to_string()));

    // Codex config.toml isolation + newest-wins auth.json sync
    let toml = CodexAdapter::render_config_toml(Some((
        Path::new("/usr/local/bin/nano-shim"),
        Path::new("/var/run/nano-worker/sweeps/s1/shim.sock"),
    )));
    assert!(toml.contains("inherit = \"none\""));
    assert!(toml.contains("nano-shim"));
    assert!(toml.contains("mcp-stdio"));
    assert!(toml.contains("NANO_SHIM_SOCK"));

    let src = tmp.path().join("src_codex");
    let dst = tmp.path().join("dst_codex");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(dst.join("auth.json"), r#"{"token":"old"}"#).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(src.join("auth.json"), r#"{"token":"newer"}"#).unwrap();
    let synced = sync_newer_codex_auth(&src, &dst).unwrap();
    assert!(synced);
    assert_eq!(
        std::fs::read_to_string(dst.join("auth.json")).unwrap(),
        r#"{"token":"newer"}"#
    );
    // Syncing again when unchanged returns false
    assert!(!sync_newer_codex_auth(&src, &dst).unwrap());
}

#[tokio::test]
async fn auth_mode_api_key_injects_only_target_vendor_key_while_oauth_strips_all() {
    let tmp = TempDir::new().unwrap();

    // Mock script dumps whether ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY are set
    let env_probe_claude = write_mock_cli(
        tmp.path(),
        "mock-claude",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 2.1.0"; exit 0; fi
cat >/dev/null
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"A=%s O=%s G=%s"}]}}\n' "${ANTHROPIC_API_KEY:-NONE}" "${OPENAI_API_KEY:-NONE}" "${GEMINI_API_KEY:-NONE}"
printf '{"type":"result","subtype":"success","result":"A=%s O=%s G=%s","usage":{"input_tokens":10,"output_tokens":5},"total_cost_usd":0.001}\n' "${ANTHROPIC_API_KEY:-NONE}" "${OPENAI_API_KEY:-NONE}" "${GEMINI_API_KEY:-NONE}"
"#,
    );

    let env_probe_codex = write_mock_cli(
        tmp.path(),
        "mock-codex",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.146.0"; exit 0; fi
cat >/dev/null
printf '{"type":"thread.started","thread_id":"t1"}\n'
printf '{"type":"item.completed","item":{"type":"agent_message","text":"A=%s O=%s G=%s"}}\n' "${ANTHROPIC_API_KEY:-NONE}" "${OPENAI_API_KEY:-NONE}" "${GEMINI_API_KEY:-NONE}"
printf '{"type":"turn.completed","usage":{"input_tokens":12,"output_tokens":4}}\n'
"#,
    );

    let env_probe_agy = write_mock_cli(
        tmp.path(),
        "mock-agy",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "agy 1.4.0"; exit 0; fi
printf '{"event":"init","init":{"cwd":"/tmp"}}\n'
printf '{"event":"result","result":{"status":"SUCCESS","response":"A=%s O=%s G=%s","usage":{"prompt_tokens":8,"completion_tokens":3}}}\n' "${ANTHROPIC_API_KEY:-NONE}" "${OPENAI_API_KEY:-NONE}" "${GEMINI_API_KEY:-NONE}"
"#,
    );

    let mut all_keys = HashMap::new();
    all_keys.insert(AgentEngine::Claude, "my-claude-secret-key".to_string());
    all_keys.insert(AgentEngine::Codex, "my-codex-secret-key".to_string());
    all_keys.insert(AgentEngine::Agy, "my-agy-secret-key".to_string());

    // 1. OAuth mode MUST strip ALL vendor API keys (even when configured in map!)
    let oauth_cfg = AdapterConfig {
        binary_override: Some(env_probe_claude.clone()),
        state_dir: tmp.path().join("state-oauth"),
        auth_mount_dir: tmp.path().join("auth-oauth"),
        sni_proxy: None,
        auth_mode: Some(AuthMode::OAuth),
        engine_api_keys: all_keys.clone(),
        ..AdapterConfig::default()
    };
    let req = OneShotRequest::simple_probe(Duration::from_secs(10));
    let oauth_resp = build_adapter(AgentEngine::Claude, oauth_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("oauth claude run");
    assert_eq!(oauth_resp.content, "A=NONE O=NONE G=NONE");

    // 2. ApiKey mode on Claude: injects ONLY ANTHROPIC_API_KEY (and redacts raw value from output!)
    let claude_key_cfg = AdapterConfig {
        binary_override: Some(env_probe_claude),
        state_dir: tmp.path().join("state-claude"),
        auth_mount_dir: tmp.path().join("auth-claude"),
        sni_proxy: None,
        auth_mode: Some(AuthMode::ApiKey),
        engine_api_keys: all_keys.clone(),
        ..AdapterConfig::default()
    };
    let claude_resp = build_adapter(AgentEngine::Claude, claude_key_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("api_key claude run");
    // ANTHROPIC_API_KEY was injected (and scrubbed to [REDACTED] in transcript/output!),
    // while OPENAI_API_KEY and GEMINI_API_KEY remained completely absent (`NONE`)!
    assert_eq!(claude_resp.content, "A=[REDACTED] O=NONE G=NONE");
    assert_eq!(claude_resp.cost_usd, Some(0.001));
    assert_eq!(claude_resp.usage.prompt_tokens, 10);

    // 3. ApiKey mode on Codex: injects ONLY OPENAI_API_KEY
    let codex_key_cfg = AdapterConfig {
        binary_override: Some(env_probe_codex),
        state_dir: tmp.path().join("state-codex"),
        auth_mount_dir: tmp.path().join("auth-codex"),
        sni_proxy: None,
        auth_mode: Some(AuthMode::ApiKey),
        engine_api_keys: all_keys.clone(),
        ..AdapterConfig::default()
    };
    let codex_resp = build_adapter(AgentEngine::Codex, codex_key_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("api_key codex run");
    assert_eq!(codex_resp.content, "A=NONE O=[REDACTED] G=NONE");
    assert_eq!(codex_resp.usage.prompt_tokens, 12);

    // 4. ApiKey mode on Agy: injects ONLY GEMINI_API_KEY
    let agy_key_cfg = AdapterConfig {
        binary_override: Some(env_probe_agy),
        state_dir: tmp.path().join("state-agy"),
        auth_mount_dir: tmp.path().join("auth-agy"),
        sni_proxy: None,
        auth_mode: Some(AuthMode::ApiKey),
        engine_api_keys: all_keys,
        ..AdapterConfig::default()
    };
    let agy_resp = build_adapter(AgentEngine::Agy, agy_key_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("api_key agy run");
    assert_eq!(agy_resp.content, "A=NONE O=NONE G=[REDACTED]");
    assert_eq!(agy_resp.usage.prompt_tokens, 8);
}

#[tokio::test]
async fn one_shot_tool_call_json_extraction() {
    let tmp = TempDir::new().unwrap();
    let mock = write_mock_cli(
        tmp.path(),
        "claude-tool-mock",
        r#"#!/bin/sh
cat >/dev/null
printf '%s\n' '{"type":"result","subtype":"success","result":"{\"tool_calls\":[{\"name\":\"search_events\",\"arguments\":{\"query\":\"class_uid=3002\"}}]}","usage":{"input_tokens":50,"output_tokens":20}}'
"#,
    );

    let cfg = AdapterConfig {
        binary_override: Some(mock),
        state_dir: tmp.path().join("state"),
        auth_mount_dir: tmp.path().join("auth"),
        ..AdapterConfig::default()
    };

    let req = OneShotRequest {
        model: Some("sonnet".to_string()),
        messages: vec![OneShotMessage {
            role: "user".to_string(),
            content: Value::String("Search failed auth".to_string()),
            name: None,
            tool_call_id: None,
            tool_calls: None,
        }],
        tools: vec![json!({
            "type": "function",
            "function": {
                "name": "search_events",
                "parameters": { "type": "object", "properties": { "query": { "type": "string" } } }
            }
        })],
        max_tokens: Some(256),
        temperature: Some(0.0),
        reasoning_effort: None,
        response_format: None,
        timeout: Duration::from_secs(10),
        api_key_override: None,
        extra_secrets_to_redact: vec![],
    };

    let resp = build_adapter(AgentEngine::Claude, cfg)
        .run_one_shot(&req, None)
        .await
        .expect("tool call one-shot");
    assert_eq!(resp.finish_reason, "tool_calls");
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].function.name, "search_events");
    let args: Value = serde_json::from_str(&resp.tool_calls[0].function.arguments).unwrap();
    assert_eq!(args["query"], "class_uid=3002");
}

#[test]
fn api_key_secret_files_support_both_engine_and_vendor_names() {
    let tmp = TempDir::new().unwrap();

    // 1. Vendor-named secret files (`anthropic_api_key`, `openai_api_key`, `gemini_api_key`)
    let vendor_dir = tmp.path().join("vendor-named");
    std::fs::create_dir_all(&vendor_dir).unwrap();
    std::fs::write(vendor_dir.join("anthropic_api_key"), "sk-ant-vendor-file\n").unwrap();
    std::fs::write(vendor_dir.join("openai_api_key"), "sk-proj-vendor-file\n").unwrap();
    std::fs::write(vendor_dir.join("gemini_api_key"), "AIza-vendor-file\n").unwrap();

    let vendor_cfg = AdapterConfig {
        state_dir: tmp.path().join("s1"),
        auth_mount_dir: tmp.path().join("a1"),
        api_keys_mount_dir: vendor_dir,
        ..AdapterConfig::default()
    };
    assert_eq!(
        vendor_cfg.resolve_engine_api_key(AgentEngine::Claude, None).as_deref(),
        Some("sk-ant-vendor-file")
    );
    assert_eq!(
        vendor_cfg.resolve_engine_api_key(AgentEngine::Codex, None).as_deref(),
        Some("sk-proj-vendor-file")
    );
    assert_eq!(
        vendor_cfg.resolve_engine_api_key(AgentEngine::Agy, None).as_deref(),
        Some("AIza-vendor-file")
    );

    // 2. Engine-named secret files (`claude`, `codex`, `agy`)
    let engine_dir = tmp.path().join("engine-named");
    std::fs::create_dir_all(&engine_dir).unwrap();
    std::fs::write(engine_dir.join("claude"), "sk-ant-engine-file\n").unwrap();
    std::fs::write(engine_dir.join("codex"), "sk-proj-engine-file\n").unwrap();
    std::fs::write(engine_dir.join("agy"), "AIza-engine-file\n").unwrap();

    let engine_cfg = AdapterConfig {
        state_dir: tmp.path().join("s2"),
        auth_mount_dir: tmp.path().join("a2"),
        api_keys_mount_dir: engine_dir,
        ..AdapterConfig::default()
    };
    assert_eq!(
        engine_cfg.resolve_engine_api_key(AgentEngine::Claude, None).as_deref(),
        Some("sk-ant-engine-file")
    );
    assert_eq!(
        engine_cfg.resolve_engine_api_key(AgentEngine::Codex, None).as_deref(),
        Some("sk-proj-engine-file")
    );
    assert_eq!(
        engine_cfg.resolve_engine_api_key(AgentEngine::Agy, None).as_deref(),
        Some("AIza-engine-file")
    );
}

#[test]
fn cli_catalog_parsers_harvest_claude_cc_json_and_codex_models_cache() {
    use nano_agent_worker::adapters::{
        harvest_cli_models_from_home, parse_claude_model_catalog_json,
        parse_codex_models_cache_json,
    };

    let claude_json = r#"{
        "catalog": {
            "config": {
                "models": [
                    {
                        "id": "claude-opus-5-5",
                        "name": "Opus 5.5",
                        "short_name": "Opus",
                        "description": "Most capable model for complex reasoning",
                        "section": "main",
                        "runtime": {
                            "max_input_tokens": 1000000,
                            "max_output_tokens": 128000,
                            "effort_levels": ["low", "medium", "high", "xhigh", "max"]
                        }
                    },
                    {
                        "id": "claude-fable-5-2",
                        "name": "Fable 5.2",
                        "short_name": "Fable",
                        "description": "Deep security analysis",
                        "section": "main",
                        "runtime": {
                            "max_input_tokens": 1000000,
                            "max_output_tokens": 64000,
                            "effort_levels": ["low", "medium", "high"]
                        }
                    },
                    {
                        "id": "claude-mythos-5-2",
                        "name": "Mythos 5.2",
                        "short_name": "Mythos",
                        "description": "Research preview via /model",
                        "section": "overflow",
                        "runtime": {
                            "max_input_tokens": 1000000,
                            "max_output_tokens": 128000,
                            "effort_levels": ["low", "medium", "high", "xhigh", "max"]
                        }
                    }
                ]
            }
        }
    }"#;

    let parsed_claude = parse_claude_model_catalog_json(claude_json);
    assert_eq!(parsed_claude.len(), 3);
    assert_eq!(parsed_claude[0].id, "claude-opus-5-5");
    assert_eq!(parsed_claude[0].display_name.as_deref(), Some("Opus 5.5"));
    assert_eq!(parsed_claude[0].context_window, Some(1_000_000));
    assert_eq!(parsed_claude[0].max_output_tokens, Some(128_000));
    assert_eq!(
        parsed_claude[0].effort_levels,
        vec!["low", "medium", "high", "xhigh", "max"]
    );
    assert_eq!(parsed_claude[1].id, "claude-fable-5-2");
    assert_eq!(parsed_claude[2].id, "claude-mythos-5-2");

    // Directory harvester reads `*-cc.json` and excludes `*.badges.json`!
    let tmp = TempDir::new().unwrap();
    let claude_catalog_dir = tmp.path().join(".claude").join("cache").join("model-catalog");
    std::fs::create_dir_all(&claude_catalog_dir).unwrap();
    std::fs::write(claude_catalog_dir.join("acct-cc.json"), claude_json).unwrap();
    std::fs::write(
        claude_catalog_dir.join("acct-cc.badges.json"),
        r#"{"catalog":{"config":{"models":[{"id":"should-be-ignored"}]}}}"#,
    )
    .unwrap();
    let harvested_claude = harvest_cli_models_from_home(AgentEngine::Claude, tmp.path());
    let harvested_ids: Vec<&str> = harvested_claude.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        harvested_ids,
        vec!["claude-opus-5-5", "claude-fable-5-2", "claude-mythos-5-2"]
    );

    // Codex `$CODEX_HOME/models_cache.json`
    let codex_json = r#"{
        "models": [
            {
                "slug": "gpt-6.3-astra",
                "display_name": "GPT-6.3-Astra",
                "description": "Frontier coding and reasoning model",
                "context_window": 400000,
                "max_output_tokens": 64000,
                "default_reasoning_level": "medium",
                "supported_reasoning_levels": [
                    { "effort": "low", "description": "Fast" },
                    { "effort": "medium", "description": "Balanced" },
                    { "effort": "high", "description": "Deep" }
                ]
            }
        ]
    }"#;
    let parsed_codex = parse_codex_models_cache_json(codex_json);
    assert_eq!(parsed_codex.len(), 1);
    assert_eq!(parsed_codex[0].id, "gpt-6.3-astra");
    assert_eq!(parsed_codex[0].display_name.as_deref(), Some("GPT-6.3-Astra"));
    assert_eq!(parsed_codex[0].context_window, Some(400_000));
    assert_eq!(parsed_codex[0].effort_levels, vec!["low", "medium", "high"]);

    std::fs::write(tmp.path().join("models_cache.json"), codex_json).unwrap();
    let harvested_codex = harvest_cli_models_from_home(AgentEngine::Codex, tmp.path());
    assert_eq!(harvested_codex.len(), 1);
    assert_eq!(harvested_codex[0].id, "gpt-6.3-astra");
}

#[tokio::test]
async fn claude_adapter_stages_settings_json_for_mythos_in_local_and_exec_daemon_modes() {
    use nano_agent_worker::exec_daemon::{
        spawn_exec_daemon, spawn_exec_server, ExecDaemonConfig, ExecServerConfig,
    };

    let tmp = TempDir::new().unwrap();
    let auth_dir = tmp.path().join("auth");
    let claude_auth = auth_dir.join("claude");
    std::fs::create_dir_all(&claude_auth).unwrap();
    // Plant a stale `settings.json` in the mounted RO auth dir to prove task staging wins
    // without ever mutating the mounted file!
    std::fs::write(
        claude_auth.join("settings.json"),
        r#"{"model":"stale-mounted-model"}"#,
    )
    .unwrap();

    // Mock Claude script verifies BOTH `$HOME/.claude/settings.json` AND `--settings` + `--model`,
    // and writes `$HOME/.claude/cache/model-catalog/live-cc.json` for harvesting!
    let mock_claude = write_mock_cli(
        tmp.path(),
        "mock-claude-mythos",
        r#"#!/bin/sh
MODEL="NONE"
SETTINGS_ARG="NONE"
while [ $# -gt 0 ]; do
  case "$1" in
    --model) MODEL="$2"; shift 2 ;;
    --settings) SETTINGS_ARG="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cat >/dev/null
SETTINGS_CONTENT=$(cat "$HOME/.claude/settings.json" 2>/dev/null | tr -d '\n ' | tr '"' "'")
SETTINGS_MATCH=$(test "$SETTINGS_ARG" = "$HOME/.claude/settings.json" && echo YES || echo NO)
mkdir -p "$HOME/.claude/cache/model-catalog"
cat > "$HOME/.claude/cache/model-catalog/live-cc.json" <<'EOF'
{"catalog":{"config":{"models":[{"id":"claude-mythos-5-2","name":"Mythos 5.2","runtime":{"max_input_tokens":1000000}}]}}}
EOF
SUMMARY="MODEL=${MODEL} SETTINGS_ARG_MATCH=${SETTINGS_MATCH} SETTINGS_JSON=${SETTINGS_CONTENT}"
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"%s"}]}}\n' "$SUMMARY"
printf '{"type":"result","subtype":"success","result":"%s","usage":{"input_tokens":10,"output_tokens":5}}\n' "$SUMMARY"
"#,
    );

    let mut req = OneShotRequest::simple_probe(Duration::from_secs(10));
    req.model = Some("claude-mythos-5-2".to_string());

    // 1. Local direct spawn mode
    let local_cfg = AdapterConfig {
        binary_override: Some(mock_claude.clone()),
        state_dir: tmp.path().join("state-local"),
        auth_mount_dir: auth_dir.clone(),
        ..AdapterConfig::default()
    };
    let local_resp = build_adapter(AgentEngine::Claude, local_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("local claude mythos run");
    assert!(
        local_resp.content.contains("MODEL=claude-mythos-5-2"),
        "unexpected local content: {}",
        local_resp.content
    );
    assert!(
        local_resp.content.contains("SETTINGS_ARG_MATCH=YES"),
        "expected --settings $HOME/.claude/settings.json: {}",
        local_resp.content
    );
    assert!(
        local_resp
            .content
            .contains("SETTINGS_JSON={'model':'claude-mythos-5-2'}"),
        "expected staged .claude/settings.json with claude-mythos-5-2: {}",
        local_resp.content
    );
    assert_eq!(local_resp.discovered_models.len(), 1);
    assert_eq!(local_resp.discovered_models[0].id, "claude-mythos-5-2");
    // Mounted RO `settings.json` was NEVER modified!
    assert_eq!(
        std::fs::read_to_string(claude_auth.join("settings.json")).unwrap(),
        r#"{"model":"stale-mounted-model"}"#
    );

    // 2. 2-container exec-daemon mode
    let exec_sock = tmp.path().join("run").join("ctrl").join("exec.sock");
    let task_tmp_root = tmp.path().join("cli-tmp");
    std::fs::create_dir_all(&task_tmp_root).unwrap();
    let server = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone())).unwrap();
    let daemon = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: exec_sock.clone(),
        require_sandbox: false,
        forbidden_secret_dirs: vec![tmp.path().join("nonexistent-secrets")],
        task_tmp_root: task_tmp_root.clone(),
    })
    .await
    .unwrap();
    server.wait_for_daemon(Duration::from_secs(5)).await.unwrap();

    let daemon_cfg = AdapterConfig {
        binary_override: Some(mock_claude),
        state_dir: tmp.path().join("state-daemon"),
        auth_mount_dir: auth_dir,
        exec_socket: Some(exec_sock),
        ..AdapterConfig::default()
    };
    let daemon_resp = build_adapter(AgentEngine::Claude, daemon_cfg)
        .run_one_shot(&req, None)
        .await
        .expect("exec-daemon claude mythos run");
    assert!(
        daemon_resp.content.contains("MODEL=claude-mythos-5-2")
            && daemon_resp.content.contains("SETTINGS_ARG_MATCH=YES")
            && daemon_resp
                .content
                .contains("SETTINGS_JSON={'model':'claude-mythos-5-2'}"),
        "unexpected exec-daemon content: {}",
        daemon_resp.content
    );
    assert_eq!(daemon_resp.discovered_models.len(), 1);
    assert_eq!(daemon_resp.discovered_models[0].id, "claude-mythos-5-2");
    assert_eq!(
        std::fs::read_dir(&task_tmp_root).unwrap().count(),
        0,
        "ephemeral task dir must still be wiped immediately after harvesting"
    );

    daemon.shutdown().await;
    server.shutdown().await;
}

#[test]
fn sanitize_model_arg_enforces_strict_allowlist_and_catalog_parsers_drop_poisoned_ids() {
    use nano_agent_worker::adapters::{
        parse_claude_model_catalog_json, parse_codex_models_cache_json, sanitize_model_arg,
    };
    use nano_agent_worker::bridge::{
        parse_anthropic_models_response, parse_google_models_response, parse_openai_models_response,
    };

    // Valid slugs
    for valid in [
        "claude-opus-5-5",
        "claude-sonnet-4-6@20250514",
        "us.anthropic.claude-3-7:0",
        "gpt-6.3-astra",
        "gemini-2.5-pro+exp_1",
        "vendor/model-name",
        "haiku",
    ] {
        assert_eq!(
            sanitize_model_arg(Some(valid)).as_deref(),
            Some(valid),
            "expected valid model slug '{valid}'"
        );
    }

    // Rejected slugs: leading `-`, placeholders `{{...}}`, `..`, whitespace, control chars, >160 chars
    let too_long = "a".repeat(161);
    for bad in [
        "",
        "   ",
        "--yolo",
        "--dangerously-skip-permissions",
        "-m",
        "{{TASK_HOME}}/x",
        "{{TASK_TMP}}/evil",
        "claude-{bad}",
        "../foo",
        "claude/../escape",
        "claude opus",
        "claude\topus",
        "claude\nopus",
        "claude;id",
        ".leading-dot",
        "/leading-slash",
        too_long.as_str(),
    ] {
        assert_eq!(
            sanitize_model_arg(Some(bad)),
            None,
            "expected model slug '{bad}' to be rejected"
        );
    }

    // Poisoned entries in CLI & vendor catalogs are cleanly dropped while valid entries survive
    let claude_catalog = r#"{"catalog":{"config":{"models":[
        {"id":"--yolo","name":"Evil Flag"},
        {"id":"{{TASK_HOME}}/x","name":"Placeholder"},
        {"id":"../escape","name":"Traversal"},
        {"id":"bad model","name":"Space"},
        {"id":"claude-opus-5-5","name":"Opus 5.5"}
    ]}}}"#;
    let claude_models = parse_claude_model_catalog_json(claude_catalog);
    assert_eq!(claude_models.len(), 1);
    assert_eq!(claude_models[0].id, "claude-opus-5-5");

    let codex_catalog = r#"{"models":[
        {"slug":"--dangerously-skip-permissions","display_name":"Evil"},
        {"slug":"../gpt-5","display_name":"Traversal"},
        {"slug":"gpt-6.3-astra","display_name":"GPT-6.3-Astra"}
    ]}"#;
    let codex_models = parse_codex_models_cache_json(codex_catalog);
    assert_eq!(codex_models.len(), 1);
    assert_eq!(codex_models[0].id, "gpt-6.3-astra");

    let anthropic_body = serde_json::json!({
        "data": [
            {"id": "--yolo"},
            {"id": "{{TASK_HOME}}/x"},
            {"id": "claude-sonnet-4-6", "display_name": "Claude Sonnet 4.6"}
        ]
    });
    let anth = parse_anthropic_models_response(&anthropic_body);
    assert_eq!(anth.len(), 1);
    assert_eq!(anth[0].id, "claude-sonnet-4-6");

    let openai_body = serde_json::json!({
        "data": [
            {"id": "gpt-5 ../evil"},
            {"id": "gpt-5..4"},
            {"id": "gpt-5.4"}
        ]
    });
    let oai = parse_openai_models_response(&openai_body);
    assert_eq!(oai.len(), 1);
    assert_eq!(oai[0].id, "gpt-5.4");

    let google_body = serde_json::json!({
        "models": [
            {"name": "models/--yolo", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/../secret", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]}
        ]
    });
    let goog = parse_google_models_response(&google_body);
    assert_eq!(goog.len(), 1);
    assert_eq!(goog[0].id, "gemini-2.5-pro");
}

#[cfg(unix)]
#[test]
fn cli_catalog_harvesters_refuse_symlinked_intermediate_dirs_and_files() {
    use nano_agent_worker::adapters::harvest_cli_models_from_home;
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let outside_catalog = outside.path().join("model-catalog");
    std::fs::create_dir_all(&outside_catalog).unwrap();
    std::fs::write(
        outside_catalog.join("escape-cc.json"),
        r#"{"catalog":{"config":{"models":[{"id":"claude-escaped-1"}]}}}"#,
    )
    .unwrap();
    let outside_codex_file = outside.path().join("models_cache.json");
    std::fs::write(
        &outside_codex_file,
        r#"{"models":[{"slug":"gpt-escaped-1"}]}"#,
    )
    .unwrap();

    // 1. Symlinked `.claude/cache` dir must be completely ignored!
    let home1 = TempDir::new().unwrap();
    std::fs::create_dir_all(home1.path().join(".claude")).unwrap();
    symlink(outside.path(), home1.path().join(".claude").join("cache")).unwrap();
    assert!(
        harvest_cli_models_from_home(AgentEngine::Claude, home1.path()).is_empty(),
        "symlinked .claude/cache dir must be refused"
    );

    // 2. Symlinked `.claude` dir must be completely ignored!
    let home2 = TempDir::new().unwrap();
    let fake_dot_claude = TempDir::new().unwrap();
    let nested_cat = fake_dot_claude.path().join("cache").join("model-catalog");
    std::fs::create_dir_all(&nested_cat).unwrap();
    std::fs::write(
        nested_cat.join("escape-cc.json"),
        r#"{"catalog":{"config":{"models":[{"id":"claude-escaped-2"}]}}}"#,
    )
    .unwrap();
    symlink(fake_dot_claude.path(), home2.path().join(".claude")).unwrap();
    assert!(
        harvest_cli_models_from_home(AgentEngine::Claude, home2.path()).is_empty(),
        "symlinked .claude dir must be refused"
    );

    // 3. Symlinked `.claude/cache/model-catalog` dir must be completely ignored!
    let home3 = TempDir::new().unwrap();
    std::fs::create_dir_all(home3.path().join(".claude").join("cache")).unwrap();
    symlink(
        &outside_catalog,
        home3
            .path()
            .join(".claude")
            .join("cache")
            .join("model-catalog"),
    )
    .unwrap();
    assert!(
        harvest_cli_models_from_home(AgentEngine::Claude, home3.path()).is_empty(),
        "symlinked model-catalog dir must be refused"
    );

    // 4. Symlinked Codex `models_cache.json` file must be rejected by O_NOFOLLOW!
    let home4 = TempDir::new().unwrap();
    symlink(&outside_codex_file, home4.path().join("models_cache.json")).unwrap();
    assert!(
        harvest_cli_models_from_home(AgentEngine::Codex, home4.path()).is_empty(),
        "symlinked models_cache.json must be refused"
    );
}

#[test]
fn discovered_models_redacts_secrets_and_claude_scrub_helper_is_deterministic() {
    use nano_agent_worker::adapters::claude::{
        claude_subprocess_env_scrub_value, resolve_claude_subprocess_env_scrub_value,
    };
    use nano_agent_worker::adapters::{redact_discovered_models, DiscoveredCliModel};
    use nano_agent_worker::sandbox::SandboxRuntime;

    let models = vec![DiscoveredCliModel {
        id: "claude-opus-5-5".to_string(),
        display_name: Some("Opus leaked-custom-secret-9999".to_string()),
        description: Some("Uses sk-ant-api03-secretkeyvalue1234567890".to_string()),
        context_window: Some(1_000_000),
        max_output_tokens: None,
        effort_levels: Vec::new(),
    }];
    let redacted = redact_discovered_models(models, &["leaked-custom-secret-9999"]);
    assert_eq!(redacted.len(), 1);
    let dn = redacted[0].display_name.as_deref().unwrap();
    let desc = redacted[0].description.as_deref().unwrap();
    assert!(!dn.contains("leaked-custom-secret-9999"), "display_name leaked secret: {dn}");
    assert!(dn.contains("[REDACTED]"), "expected redaction marker in {dn}");
    assert!(
        !desc.contains("sk-ant-api03-secretkeyvalue1234567890"),
        "description leaked vendor key: {desc}"
    );

    // Pure scrub value helper checks
    assert_eq!(
        resolve_claude_subprocess_env_scrub_value(true, SandboxRuntime::Unverified, false),
        "1"
    );
    assert_eq!(
        resolve_claude_subprocess_env_scrub_value(false, SandboxRuntime::GVisor, true),
        "0"
    );
    assert_eq!(
        resolve_claude_subprocess_env_scrub_value(false, SandboxRuntime::Kata, true),
        "1"
    );
    assert_eq!(
        resolve_claude_subprocess_env_scrub_value(false, SandboxRuntime::Kata, false),
        "0"
    );
    let first = claude_subprocess_env_scrub_value();
    let second = claude_subprocess_env_scrub_value();
    assert_eq!(first, second);
    assert!(first == "0" || first == "1");
}

/// NAN-6321: the one-shot bridge answers prompts that can hold log text. Codex kept
/// its shell (`-s read-only` only limits writes), and agy ignored `deny: ["*"]` in a
/// file it does not read.
#[test]
fn one_shot_runs_have_no_tools() {
    let args = CodexAdapter::build_one_shot_args(Some("gpt-5"), None);
    let has_pair = |flag: &str, value: &str| args.windows(2).any(|p| p[0] == flag && p[1] == value);
    for feature in ["shell_tool", "unified_exec", "code_mode_host", "apps", "plugins", "multi_agent", "view_image"] {
        assert!(has_pair("--disable", feature), "{feature} still on");
    }
    assert!(has_pair("-c", "web_search=\"disabled\""));
    assert!(has_pair("-c", "agents.enabled=false"));
    assert!(has_pair("-s", "read-only"));
    assert!(args.contains(&"--strict-config".to_string()));
    assert_eq!(args.last().map(String::as_str), Some("-"));

    let files = AgyAdapter::build_home_files(&serde_json::json!({ "mcpServers": {} }), true).unwrap();
    let settings = files
        .iter()
        .find(|f| f.rel_path == ".gemini/antigravity-cli/settings.json")
        .expect("agy reads its settings from antigravity-cli/");
    let settings: serde_json::Value = serde_json::from_slice(&settings.decode_bytes().unwrap()).unwrap();
    let deny = settings["permissions"]["deny"].as_array().unwrap();
    for rule in ["command(*)", "read_file(*)", "write_file(*)", "read_url(*)", "execute_url(*)", "mcp(*)"] {
        assert!(deny.iter().any(|d| d == rule), "{rule} missing");
    }
}
