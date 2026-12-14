// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end 2-container zero-credential boundary integration tests:
//! - `supervisor` creates `ctrl/` (`0750`) and binds `ctrl/exec.sock` (`0660`)
//! - `cli-runner` (`exec-daemon`) connects OUTBOUND to `ctrl/exec.sock` over a persistent
//!   reverse connection verified via `SO_PEERCRED` / `getpeereid` and single-client pinned
//! - Rogue second client connecting while `exec-daemon` is pinned is rejected immediately
//! - Unauthorized UID peer is rejected immediately by `SO_PEERCRED` check
//! - `reap_other_pids_from_proc_list` selects every `pid > 1 && pid != self_pid`
//!   (including `setsid` detached children) while excluding PID 1 and `self_pid`
//! - Child CLI sees ZERO `bridge_token` / `runner_token` / `NANO_API_URL`,
//!   sees ONLY the single active vendor's ephemeral auth dir (`0700`) which is immediately
//!   deleted BEFORE `exec-daemon` returns `Complete`,
//! - Autonomous sweep binds `ctrl/shim-<id>.sock` (`0660` inside `0750` `ctrl/`) and
//!   dispatches cleanly over `ctrl/exec.sock` + `ctrl/shim-<id>.sock`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Path as AxumPath;
use axum::routing::{get, post};
use axum::{Json, Router};
use nano_agent_worker::adapters::{
    build_adapter, AdapterConfig, AgentEngine, OneShotRequest,
};
use nano_agent_worker::exec_daemon::{
    current_effective_uid, reap_other_pids_from_proc_list, resolve_expected_peer_uid,
    spawn_exec_daemon, spawn_exec_server, EphemeralVendorAuth, ExecDaemonConfig, ExecDaemonError,
    ExecRequest, ExecServerConfig,
};
use nano_agent_worker::lifecycle::{AuthStatus, EngineHealthSnapshot, EngineHealthState};
use nano_agent_worker::sandbox::{
    check_exec_daemon_secret_isolation, AuthMode, SandboxRuntime,
};
use nano_agent_worker::worker::client::{ClaimedSweep, NanoApiClient, WireHunt, WireSweep};
use nano_agent_worker::worker::sweep::execute_claimed_sweep;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UnixStream};

fn write_exec_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[tokio::test]
async fn exec_daemon_isolates_credentials_deletes_ephemeral_dir_and_bridges_shim_sock() {
    let tmp = TempDir::new().unwrap();
    let ctrl_dir = tmp.path().join("run").join("ctrl");
    let exec_sock = ctrl_dir.join("exec.sock");
    let task_tmp_root = tmp.path().join("cli-tmp");
    std::fs::create_dir_all(&task_tmp_root).unwrap();

    // 1. `supervisor` owns `ctrl/` (0750) and binds `ctrl/exec.sock` (0660)!
    let server = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone()))
        .expect("spawn supervisor exec server");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ctrl_mode = std::fs::metadata(&ctrl_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(ctrl_mode, 0o750, "supervisor ctrl/ dir must be mode 0750");
        let sock_mode = std::fs::metadata(&exec_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o660, "ctrl/exec.sock must be mode 0660");
    }

    // 2. `cli-runner` (`exec-daemon`) connects OUTBOUND to supervisor's `ctrl/exec.sock`!
    let daemon = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: exec_sock.clone(),
        require_sandbox: false,
        forbidden_secret_dirs: vec![tmp.path().join("nonexistent-secrets")],
        task_tmp_root: task_tmp_root.clone(),
    })
    .await
    .expect("spawn exec-daemon");

    server
        .wait_for_daemon(Duration::from_secs(5))
        .await
        .expect("exec-daemon connected outbound to supervisor");
    assert!(server.is_daemon_connected());

    // Stage multi-vendor OAuth credentials on `supervisor`'s side ONLY
    let auth_dir = tmp.path().join("supervisor-auth");
    std::fs::create_dir_all(auth_dir.join("claude")).unwrap();
    std::fs::create_dir_all(auth_dir.join("codex")).unwrap();
    std::fs::create_dir_all(auth_dir.join("agy")).unwrap();
    std::fs::write(
        auth_dir.join("claude").join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"claude-only-oauth-token"}}"#,
    )
    .unwrap();
    std::fs::write(
        auth_dir.join("codex").join("auth.json"),
        r#"{"tokens":{"access_token":"codex-secret-must-not-appear-in-claude"}}"#,
    )
    .unwrap();
    std::fs::write(
        auth_dir.join("agy").join("oauth_creds.json"),
        r#"{"access_token":"agy-secret-must-not-appear-in-claude"}"#,
    )
    .unwrap();

    // Mock Claude script inspects its own env, $HOME contents, and ephemeral dir permissions
    let observed_home_file = tmp.path().join("observed_home.txt");
    let observed_perm_file = tmp.path().join("observed_perm.txt");
    let mock_claude = tmp.path().join("mock-claude");
    write_exec_script(
        &mock_claude,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 2.1.332"; exit 0; fi
cat >/dev/null
printf '%s' "$HOME" > "{obs}"
ls -ld "$HOME" | awk '{{print $1}}' > "{perm}"
HAS_CLAUDE=$(test -f "$HOME/.claude/.credentials.json" && echo YES || echo NO)
HAS_CODEX=$(test -f "$HOME/auth.json" && echo YES || echo NO)
HAS_AGY=$(test -f "$HOME/.gemini/oauth_creds.json" && echo YES || echo NO)
BRIDGE_TOK="${{NANO_AGENT_WORKER_BRIDGE_TOKEN:-NONE}}"
RUNNER_TOK="${{NANO_AGENT_WORKER_RUNNER_TOKEN:-NONE}}"
API_URL="${{NANO_API_URL:-NONE}}"
OPENAI_K="${{OPENAI_API_KEY:-NONE}}"
ANTHROPIC_K="${{ANTHROPIC_API_KEY:-NONE}}"
SUMMARY="CLAUDE=$HAS_CLAUDE CODEX=$HAS_CODEX AGY=$HAS_AGY BRIDGE=$BRIDGE_TOK RUNNER=$RUNNER_TOK API=$API_URL OAI=$OPENAI_K ANT=$ANTHROPIC_K"
printf '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"%s"}}]}}}}\n' "$SUMMARY"
printf '{{"type":"result","subtype":"success","result":"%s","usage":{{"input_tokens":10,"output_tokens":5}}}}\n' "$SUMMARY"
"#,
            obs = observed_home_file.display(),
            perm = observed_perm_file.display()
        ),
    );

    let cfg = AdapterConfig {
        binary_override: Some(mock_claude.clone()),
        state_dir: tmp.path().join("state"),
        auth_mount_dir: auth_dir.clone(),
        api_keys_mount_dir: tmp.path().join("api-keys"),
        exec_socket: Some(exec_sock.clone()),
        sni_proxy: None,
        auth_mode: Some(AuthMode::OAuth),
        engine_api_keys: HashMap::from([
            (AgentEngine::Claude, "unused-claude-key".to_string()),
            (AgentEngine::Codex, "unused-codex-key".to_string()),
        ]),
    };

    // 3. Version probe routes over reverse `ctrl/exec.sock` cleanly
    let adapter = build_adapter(AgentEngine::Claude, cfg.clone());
    let ver = adapter.cli_version().await.expect("version via exec-daemon");
    assert_eq!(ver, "claude 2.1.332");

    // 4. One-shot completion over reverse `ctrl/exec.sock`:
    //    - sees ONLY Claude OAuth file, ZERO Codex/Agy files
    //    - sees ZERO bridge_token / runner_token / NANO_API_URL / vendor API keys
    //    - ephemeral HOME was created `0700` (drwx------)
    //    - ephemeral `/tmp/nano-task-<uuid>` dir is deleted IMMEDIATELY BEFORE completion returns!
    let req = OneShotRequest::simple_probe(Duration::from_secs(10));
    let resp = adapter
        .run_one_shot(&req, None)
        .await
        .expect("one-shot via exec-daemon");
    assert_eq!(
        resp.content,
        "CLAUDE=YES CODEX=NO AGY=NO BRIDGE=NONE RUNNER=NONE API=NONE OAI=NONE ANT=NONE"
    );

    let perm_str = std::fs::read_to_string(&observed_perm_file).unwrap();
    assert!(
        perm_str.trim().starts_with("drwx------"),
        "ephemeral task HOME must be mode 0700 (drwx------), got: {perm_str}"
    );

    let observed_home = PathBuf::from(std::fs::read_to_string(&observed_home_file).unwrap());
    let ephemeral_task_root = observed_home.parent().unwrap();
    assert!(
        ephemeral_task_root.starts_with(&task_tmp_root),
        "expected task dir under {}, got {}",
        task_tmp_root.display(),
        ephemeral_task_root.display()
    );
    assert!(
        !ephemeral_task_root.exists(),
        "ephemeral task dir {} MUST be deleted immediately on exit",
        ephemeral_task_root.display()
    );
    assert_eq!(
        std::fs::read_dir(&task_tmp_root).unwrap().count(),
        0,
        "cli-tmp must have zero leftover ephemeral task dirs"
    );

    // 5. Direct ExecClient refuses cross-vendor API key (defense-in-depth inside exec-daemon!)
    let exec_client = server.client();
    let bad_vendor_resp = exec_client
        .exec(&ExecRequest {
            engine: AgentEngine::Codex,
            binary_path: mock_claude.to_string_lossy().to_string(),
            args: vec!["--version".to_string()],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 5_000,
            active_auth: Some(EphemeralVendorAuth::ApiKey {
                env_var: "ANTHROPIC_API_KEY".to_string(),
                api_key: "sk-ant-wrong-vendor".to_string(),
            }),
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("rpc roundtrip");
    assert!(!bad_vendor_resp.ok);
    assert!(bad_vendor_resp
        .error
        .as_deref()
        .unwrap_or("")
        .contains("cross-vendor"));

    // 6. Timeout inside exec-daemon ALSO deletes the ephemeral task dir immediately!
    let slow_script = tmp.path().join("slow-cli");
    write_exec_script(&slow_script, "#!/bin/sh\nsleep 30\n");
    let timeout_resp = exec_client
        .exec(&ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: slow_script.to_string_lossy().to_string(),
            args: vec![],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 300,
            active_auth: None,
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("timeout rpc roundtrip");
    assert!(timeout_resp.timed_out);
    let timed_out_dir = PathBuf::from(timeout_resp.ephemeral_task_dir.expect("recorded dir"));
    assert!(
        !timed_out_dir.exists(),
        "ephemeral task dir MUST be deleted immediately on timeout"
    );

    // 7. Full autonomous sweep dispatched through `ctrl/exec.sock` talking cleanly to
    //    supervisor-owned `ctrl/shim-<id>.sock` (inside 0750 ctrl/ dir)!
    let submitted_report: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let report_sink = Arc::clone(&submitted_report);
    let api_router = Router::new()
        .route(
            "/api/hunts/sweeps/{id}/context",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(json!({ "sweep_id": id, "pivots": ["device.hostname"] }))
            }),
        )
        .route(
            "/api/hunts/runners/{rid}/sweeps/{sid}/query",
            post(|| async {
                Json(json!({
                    "rows": [{"event_id": "evt_2c_1", "class_uid": 1007}],
                    "rows_returned": 1,
                    "total_count": 1,
                    "truncated": false
                }))
            }),
        )
        .route(
            "/api/hunts/runners/{rid}/sweeps/{sid}/transcript",
            post(|| async { Json(json!({"ok": true})) }),
        )
        .route(
            "/api/hunts/sweeps/{id}/report",
            post(move |Json(body): Json<Value>| {
                let sink = Arc::clone(&report_sink);
                async move {
                    *sink.lock().unwrap() = Some(body);
                    Json(json!({ "ok": true }))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let api_task = tokio::spawn(async move {
        axum::serve(listener, api_router).await.unwrap();
    });

    let observed_shim_sock_file = tmp.path().join("observed_shim_sock.txt");
    let shim_bin = PathBuf::from(env!("CARGO_BIN_EXE_nano-shim"));
    let sweep_cli = tmp.path().join("state").join("cli-current").join("claude");
    std::fs::create_dir_all(sweep_cli.parent().unwrap()).unwrap();
    write_exec_script(
        &sweep_cli,
        &format!(
            r#"#!/bin/sh
set -e
cat >/dev/null
# Verify zero supervisor secrets leaked into cli-runner child
test -z "${{NANO_AGENT_WORKER_BRIDGE_TOKEN:-}}"
test -z "${{NANO_AGENT_WORKER_RUNNER_TOKEN:-}}"
test -z "${{NANO_API_URL:-}}"
# Verify both NANO_SHIM_SOCK and NANO_SHIM_SOCKET are wired and point into supervisor ctrl/
test -n "${{NANO_SHIM_SOCK:-}}"
test -n "${{NANO_SHIM_SOCKET:-}}"
printf '%s' "$NANO_SHIM_SOCK" > "{obs_shim}"
# Talk cleanly to supervisor's ctrl/shim-<id>.sock via real nano-shim binary!
"{shim}" query "class_uid=1007" --limit 5 >/dev/null
"{shim}" record-lead --entity-type host --entity-value enclave-host-01 --signal two_container_ok --evidence evt_2c_1 --narrative "Verified over ctrl/exec.sock + ctrl/shim.sock" >/dev/null
printf '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"2-container sweep complete."}}]}}}}\n'
printf '{{"type":"result","subtype":"success","result":"2-container sweep complete.","usage":{{"input_tokens":50,"output_tokens":15}}}}\n'
"#,
            shim = shim_bin.display(),
            obs_shim = observed_shim_sock_file.display()
        ),
    );

    let health = EngineHealthState::new(
        vec![AgentEngine::Claude],
        true,
        SandboxRuntime::GVisor,
        AdapterConfig {
            state_dir: tmp.path().join("state"),
            auth_mount_dir: auth_dir,
            api_keys_mount_dir: tmp.path().join("api-keys"),
            exec_socket: Some(exec_sock.clone()),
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
            cli_version: Some("claude 2.1.332".to_string()),
            last_probe_at: Some(chrono::Utc::now()),
            last_error: None,
        },
    );

    let claimed = ClaimedSweep {
        sweep: WireSweep {
            id: "hsweep_2c_1".to_string(),
            window_start: Some("2026-12-13T00:00:00Z".to_string()),
            window_end: Some("2026-12-13T01:00:00Z".to_string()),
            trigger: None,
        },
        hunt: WireHunt {
            id: "hunt_2c".to_string(),
            name: "Two Container Enclave Hunt".to_string(),
            description: None,
            doc: None,
            sweep_query: "class_uid=1007".to_string(),
            mitre_tactic: None,
            mitre_technique: None,
            required_source_types: vec![],
            budget_max_turns: 10,
            budget_max_tool_calls: 20,
            budget_max_rows: 1000,
            budget_max_wall_seconds: 30,
        },
        runner_fence: 11,
        lease_expires_at: "2026-12-13T02:00:00Z".to_string(),
        task_id: None,
        lease_policy: None,
        received_at: Some(std::time::Instant::now()),
    };

    let run_dir = tmp.path().join("sweep-run");
    let api_client =
        NanoApiClient::new(format!("http://{api_addr}"), "runner-secret-never-in-cli").unwrap();
    execute_claimed_sweep(
        &api_client,
        "runner_2c",
        &run_dir,
        &shim_bin,
        &health,
        claimed,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
    .await
    .expect("2-container sweep succeeded");

    // Verify per-sweep shim socket lived in supervisor's 0750 ctrl/ dir and was removed on finish
    let observed_shim_sock =
        PathBuf::from(std::fs::read_to_string(&observed_shim_sock_file).unwrap());
    assert_eq!(
        observed_shim_sock.parent().unwrap(),
        run_dir.join("ctrl"),
        "per-sweep shim socket must live inside supervisor-owned ctrl/ dir"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sweep_ctrl_mode = std::fs::metadata(run_dir.join("ctrl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sweep_ctrl_mode, 0o750, "sweep ctrl/ dir must be mode 0750");
    }
    assert!(
        !observed_shim_sock.exists(),
        "per-sweep shim socket must be cleaned up on sweep completion"
    );

    let report = submitted_report
        .lock()
        .unwrap()
        .clone()
        .expect("fenced report submitted");
    assert_eq!(report["runner_fence"], 11);
    assert_eq!(
        report["report"]["candidates"][0]["entity_value"],
        "enclave-host-01"
    );
    assert!(!run_dir.join("sweeps").join("hsweep_2c_1").exists());
    assert_eq!(std::fs::read_dir(&task_tmp_root).unwrap().count(), 0);

    api_task.abort();
    daemon.shutdown().await;
    server.shutdown().await;
    assert!(!exec_sock.exists(), "ctrl/exec.sock removed on supervisor shutdown");
}

#[tokio::test]
async fn rogue_second_client_and_mismatched_uid_rejected_immediately() {
    let tmp = TempDir::new().unwrap();
    let ctrl_dir = tmp.path().join("run").join("ctrl");
    let exec_sock = ctrl_dir.join("exec.sock");
    let task_tmp_root = tmp.path().join("cli-tmp");
    std::fs::create_dir_all(&task_tmp_root).unwrap();

    // 1. Supervisor binds ctrl/exec.sock (0750 ctrl/, 0660 socket)
    let server = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone()))
        .expect("spawn supervisor exec server");

    // 2. Trusted exec-daemon connects outbound and gets pinned
    let daemon = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: exec_sock.clone(),
        require_sandbox: false,
        forbidden_secret_dirs: vec![tmp.path().join("nonexistent-secrets")],
        task_tmp_root: task_tmp_root.clone(),
    })
    .await
    .expect("spawn exec-daemon");

    server
        .wait_for_daemon(Duration::from_secs(5))
        .await
        .expect("trusted exec-daemon pinned");

    // 3. Rogue second client attempts to connect while trusted exec-daemon is connected:
    //    supervisor MUST immediately close/reject the rogue stream without sending any dispatch!
    let mut rogue = UnixStream::connect(&exec_sock)
        .await
        .expect("kernel UDS connect before userspace reject");
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), rogue.read(&mut buf))
        .await
        .expect("rogue client must observe immediate close, not hang")
        .expect("read EOF on rejected rogue stream");
    assert_eq!(n, 0, "rogue second client MUST be closed immediately (EOF)");
    assert!(
        server.rejected_connections() >= 1,
        "expected supervisor to record rejected concurrent client, got {}",
        server.rejected_connections()
    );
    assert!(
        server.is_daemon_connected(),
        "trusted exec-daemon must remain pinned after rogue rejection"
    );

    // 4. Trusted exec-daemon continues serving RPCs cleanly after rogue rejection!
    let echo_cli = tmp.path().join("echo-cli");
    write_exec_script(&echo_cli, "#!/bin/sh\necho trusted-ok\n");
    let resp = server
        .client()
        .exec(&ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: echo_cli.to_string_lossy().to_string(),
            args: vec![],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 5_000,
            active_auth: None,
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("trusted exec-daemon still serves after rogue rejection");
    assert!(resp.ok);
    assert_eq!(resp.stdout.trim(), "trusted-ok");

    daemon.shutdown().await;
    server.shutdown().await;

    // 5. SO_PEERCRED / getpeereid UID mismatch rejects unauthorized peer immediately!
    let my_uid = current_effective_uid();
    let other_uid = if my_uid == 1000 { 1001 } else { 1000 };
    let uid_sock = tmp.path().join("uid-test").join("ctrl").join("exec.sock");
    let strict_server = spawn_exec_server(ExecServerConfig {
        socket_path: uid_sock.clone(),
        expected_peer_uid: Some(other_uid),
    })
    .expect("spawn strict UID server");

    let mut wrong_uid_client = UnixStream::connect(&uid_sock).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), wrong_uid_client.read(&mut buf))
        .await
        .expect("wrong-UID peer must observe immediate close")
        .expect("read EOF");
    assert_eq!(n, 0, "wrong-UID peer MUST be rejected immediately");
    assert!(!strict_server.is_daemon_connected());
    assert!(strict_server.rejected_connections() >= 1);
    strict_server.shutdown().await;
}

#[test]
fn pidns_reap_filter_and_peer_uid_resolution() {
    // 1. `reap_other_pids_from_proc_list` selects every `pid > 1 && pid != self_pid`
    //    (including setsid-detached children) and excludes PID 1, self_pid, and non-numeric entries!
    let proc_entries = [
        "1",
        "2",
        "17",
        "42",
        "1337",
        "self",
        "thread-self",
        "net",
        "sys",
        "0",
        "-5",
        "+99",
        "42",
        "uptime",
    ];
    // Production PID 1 case (exec-daemon is container PID 1)
    assert_eq!(
        reap_other_pids_from_proc_list(proc_entries, 1),
        vec![2, 17, 42, 1337]
    );
    // Non-PID-1 case (excludes both PID 1 and self_pid=42)
    assert_eq!(
        reap_other_pids_from_proc_list(proc_entries, 42),
        vec![2, 17, 1337]
    );

    // 2. Peer UID resolution: supervisor UID 999 expects cli-runner UID 1000 by default,
    //    local test UIDs match themselves, and explicit env override wins!
    assert_eq!(resolve_expected_peer_uid(None, 999), 1000);
    assert_eq!(resolve_expected_peer_uid(None, 501), 501);
    assert_eq!(resolve_expected_peer_uid(Some("1005"), 999), 1005);
    assert_eq!(resolve_expected_peer_uid(Some("not-a-uid"), 999), 1000);
}

#[tokio::test]
async fn exec_daemon_auto_reconnects_when_supervisor_restarts() {
    let tmp = TempDir::new().unwrap();
    let exec_sock = tmp.path().join("restart-run").join("ctrl").join("exec.sock");
    let task_tmp_root = tmp.path().join("cli-tmp");
    std::fs::create_dir_all(&task_tmp_root).unwrap();

    // Start exec-daemon BEFORE supervisor is even listening (verifies startup retry backoff!)
    let daemon = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: exec_sock.clone(),
        require_sandbox: false,
        forbidden_secret_dirs: vec![tmp.path().join("nonexistent-secrets")],
        task_tmp_root,
    })
    .await
    .expect("spawn exec-daemon before supervisor");

    // Supervisor generation 1 boots and binds ctrl/exec.sock
    let server1 = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone()))
        .expect("spawn supervisor gen 1");
    server1
        .wait_for_daemon(Duration::from_secs(5))
        .await
        .expect("exec-daemon connects to gen 1 supervisor");

    let echo_cli = tmp.path().join("echo-cli");
    write_exec_script(&echo_cli, "#!/bin/sh\necho gen-ok\n");
    let r1 = server1
        .client()
        .exec(&ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: echo_cli.to_string_lossy().to_string(),
            args: vec![],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 5_000,
            active_auth: None,
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("gen 1 exec");
    assert!(r1.ok);

    // Supervisor gen 1 shuts down; gen 2 starts and binds the same path
    server1.shutdown().await;
    let server2 = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone()))
        .expect("spawn supervisor gen 2");
    server2
        .wait_for_daemon(Duration::from_secs(5))
        .await
        .expect("exec-daemon auto-reconnects to gen 2 supervisor");

    let r2 = server2
        .client()
        .exec(&ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: echo_cli.to_string_lossy().to_string(),
            args: vec![],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 5_000,
            active_auth: None,
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("gen 2 exec after auto-reconnect");
    assert!(r2.ok);
    assert_eq!(r2.stdout.trim(), "gen-ok");

    daemon.shutdown().await;
    server2.shutdown().await;
}

#[tokio::test]
async fn exec_streaming_mid_task_cancel_cleans_ephemeral_dir_and_keeps_persistent_conn_in_sync() {
    let tmp = TempDir::new().unwrap();
    let exec_sock = tmp.path().join("cancel-run").join("ctrl").join("exec.sock");
    let task_tmp_root = tmp.path().join("cli-tmp");
    std::fs::create_dir_all(&task_tmp_root).unwrap();

    // Verify `ensure_supervisor_ctrl_dir` refuses a symlinked `ctrl/` path!
    #[cfg(unix)]
    {
        let decoy_target = tmp.path().join("decoy-target");
        std::fs::create_dir_all(&decoy_target).unwrap();
        let symlink_ctrl = tmp.path().join("symlink-ctrl");
        std::os::unix::fs::symlink(&decoy_target, &symlink_ctrl).unwrap();
        let err = spawn_exec_server(ExecServerConfig::for_socket(symlink_ctrl.join("exec.sock")))
            .err()
            .expect("supervisor MUST refuse symlinked ctrl/ directory");
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection error, got: {err}"
        );
    }

    let server = spawn_exec_server(ExecServerConfig::for_socket(exec_sock.clone()))
        .expect("spawn supervisor exec server");
    let daemon = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: exec_sock.clone(),
        require_sandbox: false,
        forbidden_secret_dirs: vec![tmp.path().join("nonexistent-secrets")],
        task_tmp_root: task_tmp_root.clone(),
    })
    .await
    .expect("spawn exec-daemon");
    server.wait_for_daemon(Duration::from_secs(5)).await.unwrap();

    let streaming_cli = tmp.path().join("streaming-cli");
    write_exec_script(
        &streaming_cli,
        "#!/bin/sh\necho line-1\necho line-2\nsleep 30\n",
    );

    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut seen = Vec::new();
    let started = std::time::Instant::now();
    let resp = server
        .client()
        .exec_streaming(
            &ExecRequest {
                engine: AgentEngine::Claude,
                binary_path: streaming_cli.to_string_lossy().to_string(),
                args: vec![],
                prompt: None,
                cwd: None,
                shim_socket_path: None,
                timeout_ms: 30_000,
                active_auth: None,
                home_files: vec![],
                extra_env: vec![],
                sni_proxy: None,
                stream: true,
            },
            cancel,
            |line| {
                seen.push(String::from_utf8_lossy(&line).to_string());
                false // abort immediately after first stdout line!
            },
        )
        .await
        .expect("cancelled streaming call completes cleanly");

    assert_eq!(seen, vec!["line-1"]);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "cancel took too long: {:?}",
        started.elapsed()
    );
    assert_eq!(resp.error.as_deref(), Some("cancelled"));
    let cancelled_dir = PathBuf::from(resp.ephemeral_task_dir.expect("recorded dir"));
    assert!(
        !cancelled_dir.exists(),
        "ephemeral task dir MUST be deleted immediately on cancel"
    );
    assert_eq!(std::fs::read_dir(&task_tmp_root).unwrap().count(), 0);

    // Crucial: persistent connection MUST still be cleanly in sync for the NEXT request!
    let next_cli = tmp.path().join("next-cli");
    write_exec_script(&next_cli, "#!/bin/sh\necho after-cancel-ok\n");
    let next_resp = server
        .client()
        .exec(&ExecRequest {
            engine: AgentEngine::Claude,
            binary_path: next_cli.to_string_lossy().to_string(),
            args: vec![],
            prompt: None,
            cwd: None,
            shim_socket_path: None,
            timeout_ms: 5_000,
            active_auth: None,
            home_files: vec![],
            extra_env: vec![],
            sni_proxy: None,
            stream: false,
        })
        .await
        .expect("subsequent task on same persistent connection succeeds");
    assert!(next_resp.ok);
    assert_eq!(next_resp.stdout.trim(), "after-cancel-ok");

    daemon.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn exec_daemon_cli_accepts_both_connect_and_socket_flags() {
    let bin = env!("CARGO_BIN_EXE_nano-agent-worker");
    for flag in ["--connect", "--socket"] {
        let out = tokio::process::Command::new(bin)
            .args(["exec-daemon", flag, "/tmp/nonexistent-ctrl/exec.sock"])
            .env("NANO_AGENT_REQUIRE_SANDBOX", "true")
            .output()
            .await
            .expect("spawn nano-agent-worker exec-daemon");
        // Must NOT fail with clap argument parse error (exit 2); should reach posture check (exit 78)!
        assert_eq!(
            out.status.code(),
            Some(nano_agent_worker::sandbox::ENCLAVE_POSTURE_EXIT_CODE),
            "flag {flag} must parse cleanly and reach enclave posture exit 78, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn exec_daemon_refuses_startup_when_supervisor_secret_dir_or_mount_exists() {
    let tmp = TempDir::new().unwrap();
    let leaked_secrets_dir = tmp.path().join("var-run-nano-worker-secrets");
    std::fs::create_dir_all(&leaked_secrets_dir).unwrap();

    // 1. Live spawn_exec_daemon with require_sandbox=true refuses to start!
    let res = spawn_exec_daemon(ExecDaemonConfig {
        socket_path: tmp.path().join("ctrl").join("exec.sock"),
        require_sandbox: true,
        forbidden_secret_dirs: vec![leaked_secrets_dir.clone()],
        task_tmp_root: tmp.path().join("tmp"),
    })
    .await;
    match res {
        Err(ExecDaemonError::PostureFailed {
            secret_violations, ..
        }) => {
            assert!(
                secret_violations
                    .iter()
                    .any(|v| v.contains("supervisor secret directory exists")),
                "expected secret dir violation, got: {secret_violations:?}"
            );
        }
        Ok(_) => panic!("exec-daemon MUST refuse to start when secret dir exists"),
        Err(other) => panic!("unexpected error variant: {other}"),
    }

    // 2. Pure mount-table & env-var isolation check catches `/proc/self/mounts`, `/proc/self/mountinfo`, and tokens
    let mut env = BTreeMap::new();
    env.insert("NANO_API_URL".to_string(), "http://nano-api:3000".to_string());
    env.insert(
        "NANO_AGENT_WORKER_BRIDGE_TOKEN".to_string(),
        "leaked-tok".to_string(),
    );
    let violations = check_exec_daemon_secret_isolation(
        &[
            Path::new("/var/run/nano-worker-secrets"),
            Path::new("/var/run/nano-agent-auth"),
            Path::new("/var/run/nano-agent-api-keys"),
        ],
        Some("tmpfs /var/run/nano-worker-secrets tmpfs ro,relatime 0 0\n"),
        Some("45 22 0:42 / /var/run/nano-agent-auth ro - tmpfs tmpfs ro\n"),
        &env,
    );
    assert!(violations
        .iter()
        .any(|v| v.contains("/var/run/nano-worker-secrets")));
    assert!(violations
        .iter()
        .any(|v| v.contains("/var/run/nano-agent-auth")));
    assert!(violations.iter().any(|v| v.contains("NANO_API_URL")));
    assert!(violations
        .iter()
        .any(|v| v.contains("NANO_AGENT_WORKER_BRIDGE_TOKEN")));
}

#[tokio::test]
async fn runner_id_auto_discovery_supports_self_and_list_endpoints() {
    // 1. `/api/hunts/runners/self` direct match
    let self_router = Router::new().route(
        "/api/hunts/runners/self",
        get(|| async { Json(json!({ "id": "hrun_from_self" })) }),
    );
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let t1 = tokio::spawn(async move { axum::serve(l1, self_router).await.unwrap() });
    let c1 = NanoApiClient::new(format!("http://{a1}"), "tok").unwrap();
    assert_eq!(
        c1.discover_runner_id().await.unwrap().as_deref(),
        Some("hrun_from_self")
    );
    t1.abort();

    // 2. Fallback to `/api/hunts/runners` when `/self` returns 404 (picks sole enabled sdk runner)
    let list_router = Router::new().route(
        "/api/hunts/runners",
        get(|| async {
            Json(json!({
                "runners": [
                    { "id": "hrun_desktop_1", "kind": "desktop", "enabled": true, "hostname": "laptop" },
                    { "id": "hrun_sdk_only", "kind": "sdk", "enabled": true, "hostname": "agent-worker-0" }
                ]
            }))
        }),
    );
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let t2 = tokio::spawn(async move { axum::serve(l2, list_router).await.unwrap() });
    let c2 = NanoApiClient::new(format!("http://{a2}"), "tok").unwrap();
    assert_eq!(
        c2.discover_runner_id().await.unwrap().as_deref(),
        Some("hrun_sdk_only")
    );
    t2.abort();
}

#[test]
fn pidns_reap_convergence_and_max_procs_defaults() {
    use nano_agent_worker::exec_daemon::{pidns_reap_converged, EXEC_DAEMON_REAP_FAILED_EXIT_CODE};
    use nano_agent_worker::sandbox::{configured_autonomous_max_procs, DEFAULT_AUTONOMOUS_MAX_PROCS};

    assert_eq!(EXEC_DAEMON_REAP_FAILED_EXIT_CODE, 79);
    assert!(pidns_reap_converged(["1", "self", "cpuinfo", "mounts"], 1));
    assert!(!pidns_reap_converged(["1", "42", "self"], 1));
    assert!(configured_autonomous_max_procs() >= 16);
    assert_eq!(DEFAULT_AUTONOMOUS_MAX_PROCS, 128);
}
