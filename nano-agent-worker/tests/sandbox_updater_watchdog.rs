// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests for:
//! - `sandbox.rs` gVisor & AKS Kata detection + fail-closed posture rejection
//! - Auth metadata parsing (`expires_at` from JWT/OAuth JSON) & atomic `0600` `auth push`
//! - Canary-gated staged updater (passing binary swaps symlink; broken-JSON binary rolls back & cleans staging)
//! - Process-group watchdog cleanly killing a hung mock CLI + its spawned grandchild

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use nano_agent_worker::adapters::{
    build_adapter, AdapterConfig, AgentEngine, OneShotRequest,
};
use nano_agent_worker::lifecycle::auth::{
    auth_push, classify_expiry, parse_expires_at_from_json, parse_jwt_exp,
};
use nano_agent_worker::lifecycle::updater::stage_and_promote_cli_update;
use nano_agent_worker::lifecycle::AuthStatus;
use nano_agent_worker::sandbox::{
    detect_sandbox_runtime_from, is_rootfs_mount_readonly, verify_enclave_posture_with,
    EnclaveProbeInputs, SandboxRuntime,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn write_exec_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn sandbox_runtime_detection_supports_gvisor_and_aks_kata() {
    // gVisor via /proc/version
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 4.4.0 (gVisor) #1 SMP"),
            None,
            None,
            None
        ),
        SandboxRuntime::GVisor
    );
    // Real GKE Sandbox (gVisor / runsc) hardcoded pkg/sentry/kernel/version/version.go
    // timestamp without literal "gvisor"
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016"),
            None,
            None,
            None
        ),
        SandboxRuntime::GVisor
    );
    // gVisor via /proc/self/mountinfo lisafs
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 6.1.0"),
            Some("22 1 0:21 / / rw - lisafs none rw"),
            None,
            None
        ),
        SandboxRuntime::GVisor
    );
    // AKS Kata via /proc/version
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 6.6.14-microsoft-standard-kata"),
            None,
            None,
            None
        ),
        SandboxRuntime::Kata
    );
    // Kata via virtiofs mountinfo
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 6.6.0"),
            Some("30 1 0:25 / / rw - virtiofs kataShared rw"),
            None,
            None
        ),
        SandboxRuntime::Kata
    );
    // Kata via DMI product_name (`/sys/devices/virtual/dmi/id/product_name`)
    assert_eq!(
        detect_sandbox_runtime_from(None, None, Some("Cloud Hypervisor"), None),
        SandboxRuntime::Kata
    );
    // gVisor / Kata via `/proc/1/cgroup`
    assert_eq!(
        detect_sandbox_runtime_from(None, None, None, Some("0::/kubepods/pod123/kata-sandbox")),
        SandboxRuntime::Kata
    );
    assert_eq!(
        detect_sandbox_runtime_from(None, None, None, Some("0::/gvisor/runsc-pod")),
        SandboxRuntime::GVisor
    );
    // Unverified standard host (normal cgroup/mounts/kernel)
    assert_eq!(
        detect_sandbox_runtime_from(
            Some("Linux version 6.8.0-generic"),
            Some("22 1 8:1 / / rw - ext4 /dev/sda1 rw"),
            Some("MacBookPro"),
            Some("0::/init.scope")
        ),
        SandboxRuntime::Unverified
    );

    // Genuine `/proc/self/mounts` read-only rootfs parsing (never fooled by EACCES!)
    assert_eq!(
        is_rootfs_mount_readonly("overlay / overlay ro,relatime 0 0\ntmpfs /tmp tmpfs rw 0 0\n"),
        Some(true)
    );
    assert_eq!(
        is_rootfs_mount_readonly("overlay / overlay rw,relatime 0 0\n"),
        Some(false)
    );
    // Stacked mounts on `/`: last entry wins
    assert_eq!(
        is_rootfs_mount_readonly(
            "rootfs / rootfs rw 0 0\noverlay / overlay ro,nosuid,nodev 0 0\n"
        ),
        Some(true)
    );
}

#[tokio::test]
async fn enclave_posture_fails_closed_on_violations_and_passes_when_hardened() {
    // Bind and drop a listener to grab an unused localhost port (guaranteed connection refused = IMDS unreachable)
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let mut clean_env = BTreeMap::new();
    clean_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    // Scoped per-engine API key is allowed in api_key mode (NOT forbidden!)
    clean_env.insert(
        "NANO_AGENT_CLAUDE_API_KEY".to_string(),
        "sk-ant-scoped-test-1234567890".to_string(),
    );

    let hardened = EnclaveProbeInputs {
        require_sandbox: true,
        is_non_root: true,
        euid_detail: "geteuid()=10001".to_string(),
        rootfs_readonly: true,
        rootfs_detail: "access(\"/\", W_OK) refused with EROFS".to_string(),
        sandbox_runtime: SandboxRuntime::GVisor,
        env_snapshot: clean_env.clone(),
        imds_addr: closed_addr,
        imds_timeout: Duration::from_millis(200),
    };
    let ok_report = verify_enclave_posture_with(hardened.clone())
        .await
        .expect("hardened gvisor posture must pass");
    assert!(ok_report.ok);
    assert_eq!(ok_report.sandbox_runtime, SandboxRuntime::GVisor);

    // 1. Fails closed on unverified runtime when require_sandbox=true
    let mut unverified = hardened.clone();
    unverified.sandbox_runtime = SandboxRuntime::Unverified;
    let err = verify_enclave_posture_with(unverified)
        .await
        .expect_err("unverified host must fail closed");
    assert!(!err.ok);
    assert!(err.violations.iter().any(|v| v.contains("unverified sandbox")));

    // 2. Fails closed when forbidden env vars exist (DATABASE_URL, ANTHROPIC_API_KEY, etc.)
    let mut leaked_env = hardened.clone();
    leaked_env
        .env_snapshot
        .insert("DATABASE_URL".to_string(), "postgres://x".to_string());
    leaked_env
        .env_snapshot
        .insert("ANTHROPIC_API_KEY".to_string(), "sk-ant-raw".to_string());
    let err = verify_enclave_posture_with(leaked_env)
        .await
        .expect_err("forbidden env vars must fail closed");
    assert!(err.violations.iter().any(|v| v.contains("DATABASE_URL")));
    assert!(err.violations.iter().any(|v| v.contains("ANTHROPIC_API_KEY")));

    // 3. Fails closed when IMDS TCP port is reachable
    let live_imds = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imds_addr = live_imds.local_addr().unwrap();
    let mut exposed_imds = hardened.clone();
    exposed_imds.imds_addr = imds_addr;
    let err = verify_enclave_posture_with(exposed_imds)
        .await
        .expect_err("reachable IMDS must fail closed");
    assert!(err.violations.iter().any(|v| v.contains("accepted TCP connection")));
    drop(live_imds);

    // 4. Fails closed when running as root or writable rootfs
    let mut root_input = hardened;
    root_input.is_non_root = false;
    root_input.rootfs_readonly = false;
    let err = verify_enclave_posture_with(root_input)
        .await
        .expect_err("root + writable rootfs must fail closed");
    assert_eq!(err.violations.len(), 2);
}

#[tokio::test]
async fn auth_expiry_parsing_and_atomic_auth_push() {
    // 1. OAuth JSON with millisecond expiresAt (Claude shape)
    let future_ms = (Utc::now().timestamp() + 72 * 3600) * 1000;
    let claude_json = format!(r#"{{"claudeAiOauth":{{"expiresAt":{future_ms}}}}}"#);
    let parsed = parse_expires_at_from_json(&claude_json).expect("parse ms expiresAt");
    assert_eq!(classify_expiry(Some(parsed), Utc::now()), AuthStatus::Healthy);

    // 2. Embedded JWT `exp` claim (Codex shape)
    let soon_exp = Utc::now().timestamp() + 2 * 3600;
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"u1","exp":{soon_exp}}}"#));
    let jwt = format!("{header}.{payload}.sig");
    assert_eq!(parse_jwt_exp(&jwt).unwrap().timestamp(), soon_exp);
    let codex_json = format!(r#"{{"tokens":{{"access_token":"{jwt}"}}}}"#);
    let codex_exp = parse_expires_at_from_json(&codex_json).unwrap();
    assert_eq!(
        classify_expiry(Some(codex_exp), Utc::now()),
        AuthStatus::ExpiringSoon
    );

    // 3. Atomic 0600 auth push
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("local_codex");
    let dst = tmp.path().join("enclave_codex");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("auth.json"), &codex_json).unwrap();

    let pushed = auth_push(AgentEngine::Codex, Some(&src), &dst, None)
        .await
        .expect("auth push succeeds");
    assert_eq!(pushed.len(), 1);
    assert_eq!(
        std::fs::read_to_string(dst.join("auth.json")).unwrap(),
        codex_json
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dst.join("auth.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn staged_updater_promotes_good_binary_and_rolls_back_broken_binary() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let candidates_dir = tmp.path().join("candidates");
    std::fs::create_dir_all(&candidates_dir).unwrap();

    let good_v1 = candidates_dir.join("claude-v1");
    write_exec_script(
        &good_v1,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 1.0.0"; exit 0; fi
cat >/dev/null
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"ok"}]}}\n'
printf '{"type":"result","subtype":"success","result":"ok","usage":{"input_tokens":4,"output_tokens":1}}\n'
"#,
    );

    let broken_v2 = candidates_dir.join("claude-v2-broken");
    write_exec_script(
        &broken_v2,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "claude 2.0.0-broken"; exit 0; fi
cat >/dev/null
echo "NOT VALID JSON STREAM AT ALL"
"#,
    );

    let cfg = AdapterConfig {
        state_dir: state_dir.clone(),
        auth_mount_dir: tmp.path().join("auth"),
        ..AdapterConfig::default()
    };

    // 1. Passing candidate binary swaps atomic symlink & cleans staging
    let report = stage_and_promote_cli_update(
        AgentEngine::Claude,
        &good_v1,
        Some("1.0.0"),
        &cfg,
        Duration::from_secs(10),
    )
    .await
    .expect("good binary update must succeed");
    assert!(report.probe.ok);
    assert_eq!(
        std::fs::read_link(&report.current_symlink).unwrap(),
        report.promoted_binary
    );
    assert!(
        !state_dir.join("cli-staging").join("claude-1.0.0").exists(),
        "staging cleaned after promotion"
    );

    // 2. Broken-JSON candidate binary fails probe, preserves v1 symlink, and cleans staging!
    let prev_target = std::fs::read_link(&report.current_symlink).unwrap();
    let err = stage_and_promote_cli_update(
        AgentEngine::Claude,
        &broken_v2,
        Some("2.0.0"),
        &cfg,
        Duration::from_secs(10),
    )
    .await
    .expect_err("broken-JSON binary must fail canary probe");
    assert!(err.to_string().contains("canary probe failed"));

    // Previous working symlink is completely untouched!
    assert_eq!(
        std::fs::read_link(&report.current_symlink).unwrap(),
        prev_target
    );
    // Staging directory cleaned up!
    assert!(
        !state_dir.join("cli-staging").join("claude-2.0.0").exists(),
        "staging file must be cleaned on rollback"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn process_group_watchdog_kills_hung_cli_and_grandchild_cleanly() {
    let tmp = TempDir::new().unwrap();
    let child_pid_file = tmp.path().join("child.pid");
    let grandchild_pid_file = tmp.path().join("grandchild.pid");

    // Hung mock CLI that ignores SIGINT/SIGTERM and spawns a sleeping grandchild process
    let hung_cli = tmp.path().join("hung-claude");
    let script = format!(
        r#"#!/bin/sh
trap '' INT TERM
echo $$ > "{child_pid}"
sleep 60 &
echo $! > "{grandchild_pid}"
wait
"#,
        child_pid = child_pid_file.display(),
        grandchild_pid = grandchild_pid_file.display()
    );
    write_exec_script(&hung_cli, &script);

    let cfg = AdapterConfig {
        binary_override: Some(hung_cli),
        state_dir: tmp.path().join("state"),
        auth_mount_dir: tmp.path().join("auth"),
        ..AdapterConfig::default()
    };

    let req = OneShotRequest::simple_probe(Duration::from_millis(1500));
    let started = Instant::now();
    let err = build_adapter(AgentEngine::Claude, cfg)
        .run_one_shot(&req, None)
        .await
        .expect_err("hung CLI must time out");
    assert!(err.to_string().contains("timed out"));
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "watchdog took too long: {:?}",
        started.elapsed()
    );

    // Give kernel a brief moment to complete process teardown after SIGKILL
    tokio::time::sleep(Duration::from_millis(150)).await;

    let read_pid = |p: &PathBuf| -> Option<i32> {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    };

    if let Some(child_pid) = read_pid(&child_pid_file) {
        let rc = unsafe { libc::kill(child_pid, 0) };
        assert_eq!(rc, -1, "hung child pid {child_pid} should be dead");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    let grandchild_pid = read_pid(&grandchild_pid_file).expect("grandchild pid recorded");
    let rc = unsafe { libc::kill(grandchild_pid, 0) };
    assert_eq!(
        rc, -1,
        "spawned grandchild pid {grandchild_pid} must be reaped by process-group SIGKILL"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[tokio::test]
async fn worker_cli_serve_exits_78_fail_closed_on_unverified_host() {
    let bin = env!("CARGO_BIN_EXE_nano-agent-worker");
    // Even if someone spoofs NANO_AGENT_RUNTIME_CLASS=gvisor or NANO_SANDBOX_RUNTIME_HINT=kata
    // in the environment, genuine kernel inspection MUST still fail closed with exit code 78!
    let out = tokio::process::Command::new(bin)
        .args(["serve"])
        .env("NANO_AGENT_REQUIRE_SANDBOX", "true")
        .env("NANO_SANDBOX_RUNTIME_HINT", "gvisor")
        .env("NANO_AGENT_RUNTIME_CLASS", "kata-mshv-vm-isolation")
        .output()
        .await
        .expect("spawn nano-agent-worker serve");
    assert_eq!(
        out.status.code(),
        Some(nano_agent_worker::sandbox::ENCLAVE_POSTURE_EXIT_CODE),
        "expected fail-closed exit code 78 on unverified host even with spoofed env hints, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
