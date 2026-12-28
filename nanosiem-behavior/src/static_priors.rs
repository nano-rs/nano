// SPDX-License-Identifier: AGPL-3.0-or-later

//! Compiled-in Day-0 static prior pack.
//!
//! Supplies conservative prior daily probabilities for common operation
//! families and legitimate Windows/Linux `parent -> child` process pairs during
//! cold start (Days 1–7 / new trials). Contains **zero tenant data** and carries
//! **zero cross-tenant isolation risk**.

/// Fallback Day-0 daily base rate for unrecognized operation families.
pub const DEFAULT_OPERATION_PRIOR: f64 = 0.01;
/// Fallback Day-0 daily base rate for unrecognized parent→child process pairs.
pub const DEFAULT_PROCESS_PAIR_PRIOR: f64 = 0.002;

/// Curated Day-0 base rates for canonical operation families (`(family, p_daily)`).
pub const OPERATION_FAMILY_PRIORS: &[(&str, f64)] = &[
    // Common everyday operations
    ("auth:login", 0.65),
    ("data:read", 0.55),
    ("data:write", 0.25),
    ("compute:lifecycle", 0.15),
    ("iam:role_assume", 0.20),
    // Rare / privileged capability expansions (deliberately low prior so
    // Day-1 surprises are preserved even before peer history builds).
    ("iam:policy_write", 0.005),
    ("iam:trust_policy_write", 0.002),
    ("iam:credential_create", 0.004),
    ("iam:mfa_change", 0.003),
    ("iam:oauth_grant", 0.004),
    ("iam:role_assignment", 0.005),
    ("secret:read", 0.015),
    ("audit:tamper", 0.0005),
    ("compute:exec", 0.008),
    ("network:exposure", 0.004),
    ("scm:protection_change", 0.003),
];

/// Curated legitimate **Windows** `parent -> child` process pairs (`(parent, child, p_daily)`).
pub const WINDOWS_PROCESS_PAIR_PRIORS: &[(&str, &str, f64)] = &[
    ("wininit.exe", "services.exe", 0.90),
    ("wininit.exe", "lsass.exe", 0.90),
    ("services.exe", "svchost.exe", 0.95),
    ("services.exe", "spoolsv.exe", 0.70),
    ("services.exe", "searchindexer.exe", 0.75),
    ("services.exe", "msmpeng.exe", 0.85),
    ("services.exe", "msiexec.exe", 0.45),
    ("svchost.exe", "runtimebroker.exe", 0.85),
    ("svchost.exe", "taskhostw.exe", 0.85),
    ("svchost.exe", "dllhost.exe", 0.80),
    ("svchost.exe", "backgroundtaskhost.exe", 0.80),
    ("svchost.exe", "wmiprvse.exe", 0.75),
    ("svchost.exe", "tiworker.exe", 0.70),
    ("svchost.exe", "conhost.exe", 0.75),
    ("svchost.exe", "wuauclt.exe", 0.65),
    ("svchost.exe", "usocoreworker.exe", 0.65),
    ("svchost.exe", "sihost.exe", 0.80),
    ("explorer.exe", "chrome.exe", 0.75),
    ("explorer.exe", "msedge.exe", 0.75),
    ("explorer.exe", "firefox.exe", 0.60),
    ("explorer.exe", "notepad.exe", 0.55),
    ("explorer.exe", "code.exe", 0.55),
    ("explorer.exe", "outlook.exe", 0.65),
    ("explorer.exe", "teams.exe", 0.65),
    ("explorer.exe", "slack.exe", 0.60),
    ("explorer.exe", "windowsterminal.exe", 0.45),
    ("cmd.exe", "conhost.exe", 0.80),
    ("cmd.exe", "findstr.exe", 0.45),
    ("cmd.exe", "where.exe", 0.45),
    ("powershell.exe", "conhost.exe", 0.75),
    ("pwsh.exe", "conhost.exe", 0.70),
    ("msiexec.exe", "msiexec.exe", 0.65),
    ("code.exe", "node.exe", 0.70),
    ("code.exe", "git.exe", 0.65),
    ("code.exe", "rg.exe", 0.60),
    ("chrome.exe", "chrome.exe", 0.90),
    ("msedge.exe", "msedge.exe", 0.90),
    ("firefox.exe", "firefox.exe", 0.85),
];

/// Curated legitimate **Linux** `parent -> child` process pairs (`(parent, child, p_daily)`).
pub const LINUX_PROCESS_PAIR_PRIORS: &[(&str, &str, f64)] = &[
    ("systemd", "sshd", 0.90),
    ("systemd", "cron", 0.90),
    ("systemd", "crond", 0.90),
    ("systemd", "dockerd", 0.80),
    ("systemd", "containerd", 0.85),
    ("systemd", "kubelet", 0.80),
    ("systemd", "systemd-journald", 0.95),
    ("systemd", "systemd-udevd", 0.90),
    ("systemd", "rsyslogd", 0.85),
    ("systemd", "nginx", 0.75),
    ("systemd", "postgres", 0.70),
    ("sshd", "sshd", 0.90),
    ("sshd", "bash", 0.75),
    ("sshd", "zsh", 0.65),
    ("sshd", "sh", 0.70),
    ("sshd", "sftp-server", 0.65),
    ("cron", "sh", 0.85),
    ("cron", "bash", 0.80),
    ("cron", "run-parts", 0.80),
    ("crond", "sh", 0.85),
    ("crond", "bash", 0.80),
    ("run-parts", "logrotate", 0.75),
    ("dockerd", "containerd", 0.85),
    ("containerd", "containerd-shim-runc-v2", 0.90),
    ("containerd-shim-runc-v2", "runc", 0.90),
    ("containerd-shim-runc-v2", "node", 0.65),
    ("containerd-shim-runc-v2", "python3", 0.65),
    ("containerd-shim-runc-v2", "java", 0.65),
    ("containerd-shim-runc-v2", "nginx", 0.70),
    ("containerd-shim-runc-v2", "envoy", 0.65),
    ("bash", "ls", 0.80),
    ("bash", "grep", 0.80),
    ("bash", "awk", 0.75),
    ("bash", "sed", 0.75),
    ("bash", "cat", 0.80),
    ("bash", "git", 0.75),
    ("bash", "find", 0.70),
    ("bash", "ps", 0.70),
    ("bash", "df", 0.70),
    ("bash", "du", 0.65),
    ("bash", "head", 0.75),
    ("bash", "tail", 0.75),
    ("bash", "wc", 0.75),
    ("sudo", "bash", 0.55),
    ("sudo", "sh", 0.55),
    ("sudo", "systemctl", 0.60),
    ("sudo", "apt", 0.50),
    ("sudo", "apt-get", 0.50),
    ("sudo", "yum", 0.50),
    ("sudo", "dnf", 0.50),
    ("nginx", "nginx", 0.90),
    ("postgres", "postgres", 0.90),
];

/// Look up the compiled-in Day-0 daily prior probability for an operation family.
pub fn operation_family_prior(family: &str) -> f64 {
    let lower = family.trim().to_ascii_lowercase();
    for &(fam, prior) in OPERATION_FAMILY_PRIORS {
        if fam == lower {
            return prior;
        }
    }
    DEFAULT_OPERATION_PRIOR
}

/// Strip directory prefixes (`C:\Windows\System32\`, `/usr/bin/`) and normalize
/// a process executable basename to lowercase.
fn normalize_process_basename(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    base.to_ascii_lowercase()
}

/// Look up the compiled-in Day-0 daily prior probability for a `parent -> child`
/// process pair (supports full paths on both Windows and Linux).
pub fn process_pair_prior(parent: &str, child: &str) -> f64 {
    let p = normalize_process_basename(parent);
    let c = normalize_process_basename(child);
    if p.is_empty() || c.is_empty() {
        return DEFAULT_PROCESS_PAIR_PRIOR;
    }
    for &(wp, wc, prior) in WINDOWS_PROCESS_PAIR_PRIORS {
        if wp == p && wc == c {
            return prior;
        }
    }
    for &(lp, lc, prior) in LINUX_PROCESS_PAIR_PRIORS {
        if lp == p && lc == c {
            return prior;
        }
    }
    DEFAULT_PROCESS_PAIR_PRIOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_family_priors_distinguish_routine_from_privileged() {
        assert!(operation_family_prior("auth:login") > 0.5);
        assert!(operation_family_prior("audit:tamper") < 0.001);
        assert!(operation_family_prior("iam:policy_write") < 0.01);
        assert_eq!(operation_family_prior("other:never_seen"), DEFAULT_OPERATION_PRIOR);
    }

    #[test]
    fn process_pair_priors_match_windows_and_linux_with_paths() {
        assert!(
            process_pair_prior(
                r"C:\Windows\System32\services.exe",
                r"C:\Windows\System32\svchost.exe"
            ) > 0.9
        );
        assert!(process_pair_prior("/usr/sbin/sshd", "/bin/bash") > 0.7);
        // Suspicious Office → PowerShell pair gets tiny default prior (high surprise!).
        assert_eq!(
            process_pair_prior("winword.exe", "powershell.exe"),
            DEFAULT_PROCESS_PAIR_PRIOR
        );
        // Empty input safe.
        assert_eq!(process_pair_prior("", "bash"), DEFAULT_PROCESS_PAIR_PRIOR);
    }
}
