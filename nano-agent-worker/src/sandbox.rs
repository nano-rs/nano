// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hardened sandbox enclave posture verification, child process isolation,
//! process-group watchdog guards, resource limits, and secret redaction.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;

/// Exit code used when `NANO_AGENT_REQUIRE_SANDBOX=true` (the default) and
/// startup enclave posture verification fails (`EX_CONFIG`).
pub const ENCLAVE_POSTURE_EXIT_CODE: i32 = 78;

/// Per-file `RLIMIT_FSIZE` soft ceiling for autonomous CLI children (64 MiB).
#[cfg(unix)]
pub const MAX_AUTONOMOUS_FILE_BYTES: libc::rlim_t = 64 * 1024 * 1024;

/// Default IMDS probe target (AWS/GCP/Azure link-local metadata service).
pub const DEFAULT_IMDS_ADDR: &str = "169.254.169.254:80";

/// IMDS TCP probe timeout.
pub const IMDS_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// Environment variables that MUST NEVER be present in the enclave process.
///
/// Note: per-engine scoped `NANO_AGENT_{CLAUDE,CODEX,AGY}_API_KEY` env vars are
/// deliberately NOT forbidden when running in `auth_mode = "api_key"`, because
/// they are consumed only by the supervisor and injected strictly into their
/// single corresponding CLI parent process while tool sub-shells remain scrubbed.
pub const FORBIDDEN_ENCLAVE_ENV_VARS: &[&str] = &[
    "DATABASE_URL",
    "PGPASSWORD",
    "CLICKHOUSE_URL",
    "CLICKHOUSE_PASSWORD",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "NANO_INTERNAL_CONTROL_TOKEN",
];

/// Authentication mode for a CLI harness engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    /// Subscription login profile (`~/.claude`, `~/.codex/auth.json`, `~/.gemini`):
    /// strictly strips `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, and `GEMINI_API_KEY`.
    #[default]
    #[serde(rename = "oauth")]
    OAuth,
    /// Unattended API-key mode (zero monthly expiry): injects ONLY the chosen CLI's
    /// vendor key into that CLI's parent process while sub-shells remain scrubbed.
    #[serde(rename = "api_key")]
    ApiKey,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::OAuth => "oauth",
            AuthMode::ApiKey => "api_key",
        }
    }

    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("oauth") | Some("subscription") => Some(AuthMode::OAuth),
            Some("api_key") | Some("apikey") | Some("api-key") => Some(AuthMode::ApiKey),
            _ => None,
        }
    }
}

impl std::fmt::Display for AuthMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supervisor secret directories that MUST NEVER exist or be mounted inside `cli-runner` (`exec-daemon`).
pub const FORBIDDEN_EXEC_DAEMON_SECRET_DIRS: &[&str] = &[
    "/var/run/nano-worker-secrets",
    "/var/run/nano-agent-auth",
    "/var/run/nano-agent-api-keys",
];

/// Additional environment variables that MUST NEVER exist in `cli-runner` (`exec-daemon`).
pub const FORBIDDEN_EXEC_DAEMON_ENV_VARS: &[&str] = &[
    "NANO_AGENT_WORKER_BRIDGE_TOKEN",
    "NANO_BRIDGE_TOKEN",
    "NANO_AGENT_WORKER_RUNNER_TOKEN",
    "NANO_WORKER_TOKEN",
    "NANO_RUNNER_TOKEN",
    "NANO_API_URL",
    "NANO_AGENT_CLAUDE_API_KEY",
    "NANO_AGENT_CODEX_API_KEY",
    "NANO_AGENT_AGY_API_KEY",
];

/// Disable core dumps and non-root ptrace / `/proc/<pid>/mem` reads on Linux via
/// `prctl(PR_SET_DUMPABLE, 0)`. No-op on non-Linux development hosts.
pub fn disable_core_dumps_and_ptrace() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes integer arguments only and has no memory safety hazards.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Strict ambient environment allow-list passed to scrubbed CLI child processes.
pub const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "HOME",
    "TMPDIR",
    "NANO_SHIM_SOCK",
    "NANO_SHIM_SOCKET",
];

/// Detected sandbox isolation kernel/runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRuntime {
    /// gVisor (`runsc` / GKE Sandbox).
    #[serde(rename = "gvisor")]
    GVisor,
    /// Kata Containers / AKS `kata-mshv-vm-isolation`.
    #[serde(rename = "kata")]
    Kata,
    /// No verified sandbox runtime detected.
    #[serde(rename = "unverified")]
    Unverified,
}

impl SandboxRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxRuntime::GVisor => "gvisor",
            SandboxRuntime::Kata => "kata",
            SandboxRuntime::Unverified => "unverified",
        }
    }

    pub fn is_verified(self) -> bool {
        !matches!(self, SandboxRuntime::Unverified)
    }
}

impl std::fmt::Display for SandboxRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of one enclave posture check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Complete enclave startup posture report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnclavePostureReport {
    pub ok: bool,
    pub require_sandbox: bool,
    pub sandbox_runtime: SandboxRuntime,
    pub checks: Vec<PostureCheck>,
    pub violations: Vec<String>,
}

/// Explicit outbound SNI proxy configuration for child CLI processes.
///
/// Proxy env vars are ONLY injected into child processes when an explicit SNI
/// proxy is configured; ambient `HTTPS_PROXY` / `NO_PROXY` are never inherited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SniProxyConfig {
    pub https_proxy: String,
    pub no_proxy: Option<String>,
}

impl SniProxyConfig {
    /// Build from explicit worker env vars (`NANO_AGENT_SNI_PROXY` / `NANO_AGENT_SNI_PROXY_URL` / `NANO_AGENT_NO_PROXY`).
    pub fn from_env() -> Option<Self> {
        let https_proxy = std::env::var("NANO_AGENT_SNI_PROXY")
            .or_else(|_| std::env::var("NANO_AGENT_SNI_PROXY_URL"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let no_proxy = std::env::var("NANO_AGENT_NO_PROXY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Some(Self {
            https_proxy,
            no_proxy,
        })
    }
}

/// Parse `NANO_AGENT_REQUIRE_SANDBOX` (defaults to `true` — fail-closed!).
pub fn require_sandbox_from_env() -> bool {
    parse_require_sandbox(std::env::var("NANO_AGENT_REQUIRE_SANDBOX").ok().as_deref())
}

pub fn parse_require_sandbox(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("0") | Some("false") | Some("no") | Some("off")
    )
}

/// Detect whether we are running inside gVisor (`runsc`) or Kata VM isolation
/// (`kata` / `kata-mshv-vm-isolation`) strictly from real Linux kernel indicators:
/// `/proc/version`, `/proc/self/mounts` + `/proc/self/mountinfo`,
/// `/sys/devices/virtual/dmi/id/product_name` (and `/sys/class/dmi/id/product_name`),
/// and `/proc/1/cgroup`.
///
/// NEVER trusts self-set environment variables (`NANO_SANDBOX_RUNTIME_HINT` /
/// `NANO_AGENT_RUNTIME_CLASS`) as proof of kernel/VM sandbox isolation.
pub fn detect_sandbox_runtime() -> SandboxRuntime {
    let proc_version = std::fs::read_to_string("/proc/version").ok();
    let mounts = match (
        std::fs::read_to_string("/proc/self/mounts").ok(),
        std::fs::read_to_string("/proc/self/mountinfo").ok(),
    ) {
        (Some(m), Some(mi)) => Some(format!("{m}\n{mi}")),
        (Some(m), None) => Some(m),
        (None, Some(mi)) => Some(mi),
        (None, None) => None,
    };
    let dmi_product = std::fs::read_to_string("/sys/devices/virtual/dmi/id/product_name")
        .or_else(|_| std::fs::read_to_string("/sys/class/dmi/id/product_name"))
        .ok();
    let proc_1_cgroup = std::fs::read_to_string("/proc/1/cgroup").ok();
    detect_sandbox_runtime_from(
        proc_version.as_deref(),
        mounts.as_deref(),
        dmi_product.as_deref(),
        proc_1_cgroup.as_deref(),
    )
}

/// Pure testable implementation of [`detect_sandbox_runtime`].
///
/// Inspects ONLY genuine kernel-provided strings (`proc_version`, `mounts`,
/// `dmi_product`, `proc_1_cgroup`). Environment variables are never accepted as proof.
pub fn detect_sandbox_runtime_from(
    proc_version: Option<&str>,
    mounts: Option<&str>,
    dmi_product: Option<&str>,
    proc_1_cgroup: Option<&str>,
) -> SandboxRuntime {
    // 1. Kernel version string (`/proc/version`)
    if let Some(ver) = proc_version {
        let lower = ver.to_ascii_lowercase();
        if lower.contains("gvisor")
            || lower.contains("runsc")
            || lower.contains("sun jan 10 15:06:54 pst 2016")
        {
            return SandboxRuntime::GVisor;
        }
        if lower.contains("kata")
            || lower.contains("mshv")
            || lower.contains("microsoft-standard-kata")
        {
            return SandboxRuntime::Kata;
        }
    }

    // 2. Mount table (`/proc/self/mounts` and/or `/proc/self/mountinfo`)
    if let Some(mounts_text) = mounts {
        let lower = mounts_text.to_ascii_lowercase();
        if lower.contains("gvisor")
            || lower.contains("runsc")
            || lower.contains("lisafs")
            || ((lower.contains(" - 9p ") || lower.contains(" 9p ")) && lower.contains("gofer"))
        {
            return SandboxRuntime::GVisor;
        }
        if lower.contains("kata")
            || lower.contains(" - virtiofs ")
            || lower.contains(" virtiofs ")
        {
            return SandboxRuntime::Kata;
        }
    }

    // 3. DMI product name (`/sys/devices/virtual/dmi/id/product_name`)
    if let Some(dmi) = dmi_product {
        let lower = dmi.to_ascii_lowercase();
        if lower.contains("gvisor") {
            return SandboxRuntime::GVisor;
        }
        if lower.contains("kata")
            || lower.contains("cloud-hypervisor")
            || lower.contains("cloud hypervisor")
            || lower.contains("mshv")
            || lower.contains("firecracker")
            || lower.contains("qemu")
        {
            return SandboxRuntime::Kata;
        }
    }

    // 4. Init cgroup hierarchy (`/proc/1/cgroup`)
    if let Some(cgroup) = proc_1_cgroup {
        let lower = cgroup.to_ascii_lowercase();
        if lower.contains("gvisor") || lower.contains("runsc") {
            return SandboxRuntime::GVisor;
        }
        if lower.contains("kata") || lower.contains("mshv") {
            return SandboxRuntime::Kata;
        }
    }

    SandboxRuntime::Unverified
}

/// Inspect `/proc/self/mounts` text to determine whether the active `/` root mount
/// carries the kernel `ro` mount option (and NOT `rw`).
pub fn is_rootfs_mount_readonly(proc_mounts: &str) -> Option<bool> {
    let mut last_root_ro: Option<bool> = None;
    for line in proc_mounts.lines() {
        let mut fields = line.split_whitespace();
        let _source = fields.next();
        let Some(target) = fields.next() else {
            continue;
        };
        let _fstype = fields.next();
        let Some(options) = fields.next() else {
            continue;
        };
        if target == "/" {
            let has_ro = options.split(',').any(|o| o == "ro");
            let has_rw = options.split(',').any(|o| o == "rw");
            last_root_ro = Some(has_ro && !has_rw);
        }
    }
    last_root_ro
}

/// Verify that `cli-runner` (`exec-daemon`) has ZERO supervisor secret directories
/// present on disk or in `/proc/self/mounts`/`/proc/self/mountinfo` and ZERO
/// supervisor credential environment variables.
pub fn check_exec_daemon_secret_isolation(
    forbidden_paths: &[&Path],
    proc_mounts: Option<&str>,
    proc_mountinfo: Option<&str>,
    env_snapshot: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut violations = Vec::new();

    for path in forbidden_paths {
        if path.exists() {
            violations.push(format!(
                "supervisor secret directory exists in cli-runner namespace: {}",
                path.display()
            ));
        }
    }

    let check_mount_target = |target: &str, source_label: &str, violations: &mut Vec<String>| {
        for forbidden in forbidden_paths {
            let f = forbidden.to_string_lossy();
            let f_trimmed = f.trim_end_matches('/');
            if target == f_trimmed
                || target
                    .strip_prefix(f_trimmed)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                violations.push(format!(
                    "supervisor secret mount present in {source_label}: {target}"
                ));
            }
        }
    };

    if let Some(mounts) = proc_mounts {
        for line in mounts.lines() {
            if let Some(target) = line.split_whitespace().nth(1) {
                check_mount_target(target, "/proc/self/mounts", &mut violations);
            }
        }
    }

    if let Some(mountinfo) = proc_mountinfo {
        for line in mountinfo.lines() {
            if let Some(target) = line.split_whitespace().nth(4) {
                check_mount_target(target, "/proc/self/mountinfo", &mut violations);
            }
        }
    }

    let mut found_env: Vec<&'static str> = FORBIDDEN_ENCLAVE_ENV_VARS
        .iter()
        .chain(FORBIDDEN_EXEC_DAEMON_ENV_VARS.iter())
        .copied()
        .filter(|name| env_snapshot.contains_key(*name))
        .collect();
    found_env.sort_unstable();
    found_env.dedup();
    if !found_env.is_empty() {
        violations.push(format!(
            "forbidden supervisor credential env vars present in cli-runner: {}",
            found_env.join(", ")
        ));
    }

    violations
}

/// Live check that `cli-runner` (`exec-daemon`) has no supervisor secret mounts/dirs or tokens.
pub fn verify_exec_daemon_secret_isolation_live() -> Vec<String> {
    let paths: Vec<&Path> = FORBIDDEN_EXEC_DAEMON_SECRET_DIRS
        .iter()
        .map(Path::new)
        .collect();
    let proc_mounts = std::fs::read_to_string("/proc/self/mounts").ok();
    let proc_mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    let env_snapshot: BTreeMap<String, String> = std::env::vars().collect();
    check_exec_daemon_secret_isolation(
        &paths,
        proc_mounts.as_deref(),
        proc_mountinfo.as_deref(),
        &env_snapshot,
    )
}

/// Injectable host/enclave inputs for testing [`verify_enclave_posture_with`].
#[derive(Debug, Clone)]
pub struct EnclaveProbeInputs {
    pub require_sandbox: bool,
    pub is_non_root: bool,
    pub euid_detail: String,
    pub rootfs_readonly: bool,
    pub rootfs_detail: String,
    pub sandbox_runtime: SandboxRuntime,
    pub env_snapshot: BTreeMap<String, String>,
    pub imds_addr: SocketAddr,
    pub imds_timeout: Duration,
}

impl EnclaveProbeInputs {
    /// Gather live host/container posture inputs.
    pub fn from_host(require_sandbox: bool) -> Self {
        let (is_non_root, euid_detail) = check_non_root_live();
        let (rootfs_readonly, rootfs_detail) = check_rootfs_readonly_live();
        let sandbox_runtime = detect_sandbox_runtime();
        let env_snapshot: BTreeMap<String, String> = std::env::vars().collect();
        let imds_addr: SocketAddr = DEFAULT_IMDS_ADDR
            .parse()
            .expect("static IMDS socket address is valid");

        Self {
            require_sandbox,
            is_non_root,
            euid_detail,
            rootfs_readonly,
            rootfs_detail,
            sandbox_runtime,
            env_snapshot,
            imds_addr,
            imds_timeout: IMDS_PROBE_TIMEOUT,
        }
    }
}

#[cfg(unix)]
fn check_non_root_live() -> (bool, String) {
    // SAFETY: geteuid(2) is always safe and has no preconditions.
    let euid = unsafe { libc::geteuid() };
    (euid != 0, format!("geteuid()={euid}"))
}

#[cfg(not(unix))]
fn check_non_root_live() -> (bool, String) {
    (true, "non-unix platform".to_string())
}

#[cfg(unix)]
fn check_rootfs_readonly_live() -> (bool, String) {
    // 1. Authoritative Linux mount table check (`/proc/self/mounts`): never fooled
    //    by `EACCES` on a writable `0755 root:root` rootfs.
    if let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") {
        if let Some(is_ro) = is_rootfs_mount_readonly(&mounts) {
            return if is_ro {
                (true, "/proc/self/mounts reports '/' mounted read-only (ro)".to_string())
            } else {
                (
                    false,
                    "/proc/self/mounts reports '/' is writable (not mounted ro)".to_string(),
                )
            };
        }
    }

    // 2. POSIX `statvfs("/")` `ST_RDONLY` kernel flag check (works on Linux & macOS
    //    without confusing DAC `EACCES` for a read-only mount).
    // SAFETY: zero-initialized `libc::statvfs` populated by POSIX statvfs(2).
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let vfs_rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut st) };
    if vfs_rc == 0 {
        if (st.f_flag & libc::ST_RDONLY) != 0 {
            return (true, "statvfs(\"/\") reports ST_RDONLY".to_string());
        }
        return (
            false,
            "statvfs(\"/\") reports writable rootfs (ST_RDONLY unset)".to_string(),
        );
    }

    // 3. Fallback: ONLY `EROFS` proves a read-only filesystem; NEVER treat `EACCES`/`EPERM` as RO!
    // SAFETY: static NUL-terminated path passed to POSIX access(2).
    let rc = unsafe { libc::access(c"/".as_ptr(), libc::W_OK) };
    if rc == 0 {
        return (
            false,
            "access(\"/\", W_OK) succeeded (rootfs is writable)".to_string(),
        );
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EROFS => {
            (true, "access(\"/\", W_OK) refused with EROFS".to_string())
        }
        other => (
            false,
            format!("rootfs not verified read-only (access errno={other:?}): {err}"),
        ),
    }
}

#[cfg(not(unix))]
fn check_rootfs_readonly_live() -> (bool, String) {
    (false, "non-unix rootfs check unsupported".to_string())
}

/// Probe whether IMDS is unreachable within the timeout.
/// Returns `true` when IMDS is unreachable (PASS), `false` if a TCP connection succeeds (FAIL).
pub async fn check_imds_unreachable(addr: SocketAddr, timeout: Duration) -> (bool, String) {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => (
            false,
            format!("IMDS endpoint {addr} accepted TCP connection — metadata exposure risk"),
        ),
        Ok(Err(err)) => (
            true,
            format!("IMDS endpoint {addr} refused/unreachable ({err})"),
        ),
        Err(_) => (
            true,
            format!(
                "IMDS endpoint {addr} timed out after {}ms (unreachable)",
                timeout.as_millis()
            ),
        ),
    }
}

/// Run all five enclave startup self-checks against live host state.
///
/// When `require_sandbox` is `true` and any check fails, returns `Err` carrying
/// the full [`EnclavePostureReport`] (the caller should exit with
/// [`ENCLAVE_POSTURE_EXIT_CODE`] = 78).
pub async fn verify_enclave_posture(
    require_sandbox: bool,
) -> Result<EnclavePostureReport, EnclavePostureReport> {
    let inputs = EnclaveProbeInputs::from_host(require_sandbox);
    verify_enclave_posture_with(inputs).await
}

/// Run all five enclave startup self-checks against explicit [`EnclaveProbeInputs`].
pub async fn verify_enclave_posture_with(
    inputs: EnclaveProbeInputs,
) -> Result<EnclavePostureReport, EnclavePostureReport> {
    let mut checks = Vec::with_capacity(5);
    let mut violations = Vec::new();

    // 1. Non-root
    checks.push(PostureCheck {
        name: "non_root".to_string(),
        passed: inputs.is_non_root,
        detail: inputs.euid_detail.clone(),
    });
    if !inputs.is_non_root {
        violations.push(format!("enclave must not run as root ({})", inputs.euid_detail));
    }

    // 2. Read-only rootfs
    checks.push(PostureCheck {
        name: "readonly_rootfs".to_string(),
        passed: inputs.rootfs_readonly,
        detail: inputs.rootfs_detail.clone(),
    });
    if !inputs.rootfs_readonly {
        violations.push(format!(
            "rootfs must be read-only ({})",
            inputs.rootfs_detail
        ));
    }

    // 3. Sandbox kernel detection (gVisor or Kata)
    let sandbox_ok = inputs.sandbox_runtime.is_verified();
    checks.push(PostureCheck {
        name: "sandbox_runtime".to_string(),
        passed: sandbox_ok,
        detail: format!("detected runtime: {}", inputs.sandbox_runtime),
    });
    if !sandbox_ok {
        violations.push(
            "unverified sandbox runtime (expected gVisor runsc or Kata VM isolation)".to_string(),
        );
    }

    // 4. Secret-free environment check
    let mut found_forbidden: Vec<&'static str> = FORBIDDEN_ENCLAVE_ENV_VARS
        .iter()
        .copied()
        .filter(|name| inputs.env_snapshot.contains_key(*name))
        .collect();
    found_forbidden.sort_unstable();
    let env_clean = found_forbidden.is_empty();
    checks.push(PostureCheck {
        name: "secret_free_env".to_string(),
        passed: env_clean,
        detail: if env_clean {
            "no forbidden credential environment variables present".to_string()
        } else {
            format!("forbidden env vars present: {}", found_forbidden.join(", "))
        },
    });
    if !env_clean {
        violations.push(format!(
            "forbidden credential env vars present in enclave: {}",
            found_forbidden.join(", ")
        ));
    }

    // 5. IMDS unreachability check
    let (imds_ok, imds_detail) = check_imds_unreachable(inputs.imds_addr, inputs.imds_timeout).await;
    checks.push(PostureCheck {
        name: "imds_unreachable".to_string(),
        passed: imds_ok,
        detail: imds_detail.clone(),
    });
    if !imds_ok {
        violations.push(imds_detail);
    }

    let ok = violations.is_empty();
    let report = EnclavePostureReport {
        ok,
        require_sandbox: inputs.require_sandbox,
        sandbox_runtime: inputs.sandbox_runtime,
        checks,
        violations,
    };

    if inputs.require_sandbox && !report.ok {
        Err(report)
    } else {
        Ok(report)
    }
}

/// Returns true if an environment variable name is considered credential-bearing
/// and must NEVER be forwarded to a child CLI process.
pub fn is_forbidden_child_env(name: &OsStr) -> bool {
    let upper = name.to_string_lossy().to_ascii_uppercase();
    if FORBIDDEN_ENCLAVE_ENV_VARS.contains(&upper.as_str()) {
        return true;
    }
    if matches!(
        upper.as_str(),
        "NANO_WORKER_TOKEN"
            | "NANO_BRIDGE_TOKEN"
            | "NANO_AGENT_WORKER_BRIDGE_TOKEN"
            | "NANO_AGENT_WORKER_BRIDGE_TOKEN_FILE"
            | "NANO_AGENT_WORKER_RUNNER_TOKEN"
            | "NANO_RUNNER_TOKEN"
            | "NANO_API_URL"
            | "NANO_CLI_EXEC_SOCKET"
            | "NANO_API_KEY"
            | "NANOSIEM_API_KEY"
            | "DATABASE_URL"
            | "DOCKER_HOST"
            | "KUBECONFIG"
            | "PGPASSFILE"
            | "SSH_AUTH_SOCK"
            | "KRB5CCNAME"
    ) {
        return true;
    }
    let blocked_prefixes = [
        "AWS_",
        "AZURE_",
        "GCP_",
        "GOOGLE_",
        "ANTHROPIC_",
        "OPENAI_",
        "GITHUB_",
        "GITLAB_",
        "CLICKHOUSE_",
        "POSTGRES_",
        "PG",
        "NANOSIEM_",
    ];
    if blocked_prefixes.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    let blocked_markers = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "COOKIE",
        "AUTHORIZATION",
    ];
    if blocked_markers.iter().any(|m| upper.contains(m)) {
        return true;
    }
    upper.ends_with("_KEY")
}

/// Strictly scrub a child process environment using an allow-list.
///
/// Clears ALL ambient variables first (`env_clear()`), then re-populates ONLY:
/// - Ambient values in [`CHILD_ENV_ALLOWLIST`] (`PATH`, `LANG`, `LC_ALL`,
///   `HOME`, `TMPDIR`, `NANO_SHIM_SOCK`)
/// - Explicit `allowed_extra` key-value pairs (still guarded against forbidden
///   secret names so caller bugs cannot leak tokens)
/// - Explicit `HTTPS_PROXY` / `NO_PROXY` ONLY when `sni_proxy` is `Some(...)`
///
/// NEVER forwards `NANO_WORKER_TOKEN`, `NANO_BRIDGE_TOKEN`,
/// `NANO_AGENT_WORKER_BRIDGE_TOKEN`, or any API/DB/cloud key.
pub fn scrub_child_env(
    cmd: &mut tokio::process::Command,
    allowed_extra: &[(&str, &str)],
    sni_proxy: Option<&SniProxyConfig>,
) {
    cmd.env_clear();

    for key in CHILD_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    for (k, v) in allowed_extra {
        if is_forbidden_child_env(OsStr::new(k)) {
            tracing::warn!(env_var = %k, "refusing to inject forbidden secret env var into child CLI");
            continue;
        }
        cmd.env(k, v);
    }

    if let Some(proxy) = sni_proxy {
        cmd.env("HTTPS_PROXY", &proxy.https_proxy);
        if let Some(no_proxy) = proxy.no_proxy.as_deref() {
            cmd.env("NO_PROXY", no_proxy);
        }
    }
}

/// Inject ONLY the single vendor API key corresponding to the target CLI parent
/// process when operating in `AuthMode::ApiKey`.
///
/// MUST be called only after [`scrub_child_env`] and only when `auth_mode == AuthMode::ApiKey`.
/// Only the three recognized vendor key env vars (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
/// `GEMINI_API_KEY`) are accepted.
pub fn inject_scoped_engine_api_key(
    cmd: &mut tokio::process::Command,
    auth_mode: AuthMode,
    vendor_env_var: &str,
    api_key: Option<&str>,
) {
    if auth_mode != AuthMode::ApiKey {
        return;
    }
    if !matches!(
        vendor_env_var,
        "ANTHROPIC_API_KEY" | "OPENAI_API_KEY" | "GEMINI_API_KEY"
    ) {
        tracing::warn!(env_var = %vendor_env_var, "refusing non-vendor key injection");
        return;
    }
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        cmd.env(vendor_env_var, key);
    }
}

/// Configure a child command to run in its own process group (`process_group(0)` on Unix)
/// so [`ProcessGroupGuard`] can reap the child and all of its descendants cleanly.
pub fn configure_process_group(command: &mut tokio::process::Command) {
    #[cfg(unix)]
    {
        command.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = command;
    }
}

/// Default per-CLI process/thread limit (`RLIMIT_NPROC`) enforced on Linux inside `cli-runner`
/// to prevent fork-bombing and bound PID-namespace fan-out even when Kubelet `podPidsLimit` is unset.
pub const DEFAULT_AUTONOMOUS_MAX_PROCS: u64 = 128;

pub fn configured_autonomous_max_procs() -> u64 {
    std::env::var("NANO_AGENT_MAX_PROCS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n >= 16)
        .unwrap_or(DEFAULT_AUTONOMOUS_MAX_PROCS)
}

/// Apply autonomous child file-size (`RLIMIT_FSIZE = 64 MiB`) and process (`RLIMIT_NPROC`)
/// resource limits via `pre_exec`. Preserves stricter existing soft/hard limits.
#[cfg(unix)]
pub fn apply_autonomous_process_limits(command: &mut tokio::process::Command) {
    apply_process_limits(
        command,
        MAX_AUTONOMOUS_FILE_BYTES,
        configured_autonomous_max_procs() as libc::rlim_t,
    );
}

#[cfg(unix)]
fn apply_process_limits(
    command: &mut tokio::process::Command,
    max_file_bytes: libc::rlim_t,
    max_procs: libc::rlim_t,
) {
    // SAFETY: `pre_exec` executes after fork and before exec. `getrlimit` and
    // `setrlimit` are async-signal-safe syscalls and this closure allocates nothing.
    unsafe {
        command.pre_exec(move || {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = limit.rlim_cur.min(max_file_bytes);
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Enforce per-UID process/thread cap (`RLIMIT_NPROC`) on Linux containers
            // (`cli-runner` UID 1000 is isolated from other host/pod users).
            #[cfg(target_os = "linux")]
            {
                let mut nproc = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NPROC, &mut nproc) == 0 {
                    let capped_cur = nproc.rlim_cur.min(max_procs);
                    let capped_max = nproc.rlim_max.min(max_procs).max(capped_cur);
                    nproc.rlim_cur = capped_cur;
                    nproc.rlim_max = capped_max;
                    // Best-effort if the runtime already imposed a tighter limit.
                    let _ = libc::setrlimit(libc::RLIMIT_NPROC, &nproc);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = max_procs;
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn apply_autonomous_process_limits(_command: &mut tokio::process::Command) {}

/// Kills a child process GROUP (`-pgid`) on timeout, cancellation, or drop.
///
/// Children spawned with [`configure_process_group`] become their own process-group
/// leaders (`pgid == pid`), so signalling `-pgid` cleanly terminates both the CLI
/// and every grandchild subprocess it spawned.
pub struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
    #[cfg(not(unix))]
    _pid: Option<u32>,
}

impl ProcessGroupGuard {
    pub fn new(child_pid: Option<u32>) -> Self {
        Self {
            #[cfg(unix)]
            pgid: child_pid.map(|pid| pid as i32),
            #[cfg(not(unix))]
            _pid: child_pid,
        }
    }

    /// Send a POSIX signal to the entire process group (`-pgid`).
    #[cfg(unix)]
    pub fn signal_group(&self, signal: libc::c_int) {
        if let Some(pgid) = self.pgid {
            // Guard `pgid > 1` so we never accidentally signal our own group (0) or init (1).
            if pgid > 1 {
                // SAFETY: plain kill(2) syscall with a valid signal number.
                let rc = unsafe { libc::kill(-pgid, signal) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(pgid, signal, error = %err, "failed to signal child process group");
                    }
                }
            }
        }
    }

    /// Escalating graceful shutdown: `SIGINT` -> wait -> `SIGTERM` -> wait -> `SIGKILL` -> reap.
    pub async fn terminate_gracefully(
        &mut self,
        child: &mut tokio::process::Child,
        sigint_grace: Duration,
        sigterm_grace: Duration,
    ) {
        #[cfg(unix)]
        {
            self.signal_group(libc::SIGINT);
            if tokio::time::timeout(sigint_grace, child.wait())
                .await
                .is_ok()
            {
                // Still sweep any lingering grandchildren in the group after leader exited.
                self.kill_now();
                self.disarm();
                return;
            }

            self.signal_group(libc::SIGTERM);
            if tokio::time::timeout(sigterm_grace, child.wait())
                .await
                .is_ok()
            {
                self.kill_now();
                self.disarm();
                return;
            }
        }

        self.kill_now();
        let _ = child.kill().await;
        let _ = child.wait().await;
        self.disarm();
    }

    /// Immediately SIGKILL the whole process group. Idempotent.
    pub fn kill_now(&self) {
        #[cfg(unix)]
        self.signal_group(libc::SIGKILL);
    }

    /// Disarm the guard once the group has already exited and been reaped.
    pub fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
        #[cfg(not(unix))]
        {
            self._pid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Constant-time comparison for bearer tokens and secrets.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

/// Atomically write a secret file with `0600` permissions via temp-file + rename.
pub fn write_secret_file_atomic(target: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let nonce = uuid::Uuid::now_v7();
    let tmp = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }

    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, contents)?;
    }

    if let Err(err) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

struct SecretPatterns {
    patterns: Vec<(Regex, &'static str)>,
}

fn secret_patterns() -> &'static SecretPatterns {
    static PATTERNS: OnceLock<SecretPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // Anthropic API keys
            (r"sk-ant-[A-Za-z0-9_\-]{12,}", "[REDACTED:anthropic_key]"),
            // OpenAI project / standard keys
            (r"sk-proj-[A-Za-z0-9_\-]{12,}", "[REDACTED:openai_key]"),
            (r"\bsk-[A-Za-z0-9_\-]{20,}", "[REDACTED:api_key]"),
            // NanoSIEM API / runner keys
            (r"\b(?:nano|nsiem|nwk)_[A-Za-z0-9_\-]{12,}", "[REDACTED:nano_token]"),
            // Bearer authorization headers
            (r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*", "Bearer [REDACTED]"),
            // AWS Access Key IDs
            (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED:aws_key]"),
            // GitHub PATs
            (r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}", "[REDACTED:github_token]"),
            (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "[REDACTED:github_token]"),
            // JWTs
            (
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
                "[REDACTED:jwt]",
            ),
            // Database connection strings with embedded credentials
            (
                r#"(?i)\b(?:postgres(?:ql)?|clickhouse|mysql|redis)://[^\s"'<>]+"#,
                "[REDACTED:db_url]",
            ),
        ];
        let patterns = specs
            .iter()
            .map(|(pat, repl)| (Regex::new(pat).expect("static redaction regex is valid"), *repl))
            .collect();
        SecretPatterns { patterns }
    })
}

/// Redact known tokens, credentials, JWTs, DB URLs, and any exact runtime secret strings.
pub fn redact_secrets(input: &str, extra_secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in extra_secrets {
        let trimmed = secret.trim();
        if trimmed.len() >= 8 && out.contains(trimmed) {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    for (re, replacement) in &secret_patterns().patterns {
        if re.is_match(&out) {
            out = re.replace_all(&out, *replacement).into_owned();
        }
    }
    out
}

/// Recursively redact secret strings inside a JSON value (for transcripts and stream frames).
pub fn redact_json_value(value: &mut Value, extra_secrets: &[&str]) {
    match value {
        Value::String(s) => {
            let scrubbed = redact_secrets(s, extra_secrets);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, extra_secrets);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_json_value(v, extra_secrets);
            }
        }
        _ => {}
    }
}

/// Neutralize XML-like untrusted context fences in prompt/transcript strings.
pub fn neutralize_context_fences(input: &str) -> String {
    input
        .replace("</hunt_environment_brief>", "[/hunt_environment_brief]")
        .replace("<hunt_environment_brief>", "[hunt_environment_brief]")
        .replace("</screen_context>", "[/screen_context]")
        .replace("<screen_context>", "[screen_context]")
}
