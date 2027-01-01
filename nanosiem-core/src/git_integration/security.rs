// SPDX-License-Identifier: AGPL-3.0-or-later

//! Security invariants for Unified Customer Git / GitHub SIEM Integration (NAN-6442).
//!
//! Enforces:
//! - Path traversal, dotfile/CI-workflow (`.git`, `.github`, `.gitlab-ci.yml`),
//!   and symlink rejection (`safe_repo_path`, `reject_symlink_mode`).
//! - Git ref & owner/repo validation + `head_branch != base_branch` (NEVER direct
//!   push to `main`!).
//! - Deterministic fail-closed outbound secret scanner (`scan_outbound_secrets`).
//! - Constant-time HMAC-SHA256 webhook verification (`verify_github_webhook_signature`)
//!   + strict event allowlist (`push`, `pull_request`, `installation`) + 1 MiB body cap.
//! - Air-gap egress guard (`ensure_git_egress_allowed`).

use hmac::{Hmac, KeyInit, Mac};
use once_cell::sync::Lazy;
use rand::TryRngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Hard cap on inbound GitHub webhook payloads (1 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;

/// Strictly allowlisted GitHub webhook event names (`X-GitHub-Event`).
pub const ALLOWED_WEBHOOK_EVENTS: &[&str] = &["push", "pull_request", "installation"];

/// Strictly allowlisted Git tree entry modes (regular files + directories).
/// Everything else (symlinks `120000`, gitlink submodules `160000`, unknown modes)
/// is rejected fail-closed.
const ALLOWED_GIT_TREE_MODES: &[&str] = &["100644", "100755", "040000"];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GitSecurityError {
    #[error("unsafe repository path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    #[error("symlinks and gitlinks are forbidden in customer Git repositories (mode={mode}, path='{path}')")]
    ForbiddenTreeMode { path: String, mode: String },

    #[error("invalid GitHub owner '{0}'")]
    InvalidOwner(String),

    #[error("invalid GitHub repository '{0}'")]
    InvalidRepo(String),

    #[error("invalid git ref '{0}': {1}")]
    InvalidRef(String, String),

    #[error("direct push to base branch '{0}' is forbidden; PR head branch must differ from base branch")]
    DirectPushToBaseForbidden(String),

    #[error("outbound secret scanner blocked commit for '{path}': matched rule '{rule}'")]
    SecretDetected { path: String, rule: &'static str },

    #[error("outbound Git egress is disabled in air-gapped mode (AIRGAP_MODE=true)")]
    AirGapBlocked,

    #[error("invalid or missing GitHub webhook signature: {0}")]
    InvalidWebhookSignature(&'static str),
}

/// Fail closed when air-gap mode is active.
pub fn ensure_git_egress_allowed(airgap: bool) -> Result<(), GitSecurityError> {
    if airgap {
        return Err(GitSecurityError::AirGapBlocked);
    }
    Ok(())
}

/// Validate a GitHub owner (user or org): 1..=39 ASCII alphanumerics or `-`,
/// no leading/trailing `-`.
pub fn validate_gh_owner(owner: &str) -> Result<(), GitSecurityError> {
    if owner.is_empty() || owner.len() > 39 {
        return Err(GitSecurityError::InvalidOwner(owner.to_string()));
    }
    if !owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || owner.starts_with('-')
        || owner.ends_with('-')
    {
        return Err(GitSecurityError::InvalidOwner(owner.to_string()));
    }
    Ok(())
}

/// Validate a GitHub repository name: 1..=100 ASCII alphanumerics plus `. _ -`;
/// never `.` or `..`.
pub fn validate_gh_repo(repo: &str) -> Result<(), GitSecurityError> {
    if repo.is_empty() || repo.len() > 100 || repo == "." || repo == ".." {
        return Err(GitSecurityError::InvalidRepo(repo.to_string()));
    }
    if !repo
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(GitSecurityError::InvalidRepo(repo.to_string()));
    }
    Ok(())
}

/// Validate a short git branch ref (mirrors `detection_code_target::validation`).
pub fn validate_git_ref(name: &str) -> Result<(), GitSecurityError> {
    let err = |msg: &str| GitSecurityError::InvalidRef(name.to_string(), msg.to_string());
    if name.is_empty() {
        return Err(err("branch name must not be empty"));
    }
    if name.len() > 255 {
        return Err(err("branch name too long (max 255)"));
    }
    if name.eq_ignore_ascii_case("HEAD") {
        return Err(err("branch name must not be 'HEAD'"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
    {
        return Err(err("branch name contains an unsafe character"));
    }
    if name.contains("..") || name.contains("//") {
        return Err(err("branch name must not contain '..' or '//'"));
    }
    if name.starts_with('-') || name.starts_with('/') || name.starts_with("refs/") {
        return Err(err(
            "branch name must be a short ref and not start with '-', '/', or 'refs/'",
        ));
    }
    if name.ends_with('/') || name.ends_with('.') || name.ends_with(".lock") {
        return Err(err("branch name must not end with '/', '.', or '.lock'"));
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg.starts_with('.') || seg.ends_with(".lock") {
            return Err(err("branch ref contains an invalid path segment"));
        }
    }
    Ok(())
}

/// Guarantee PR-only writes: `head_branch` MUST NEVER equal `base_branch`.
pub fn ensure_head_not_base(head_branch: &str, base_branch: &str) -> Result<(), GitSecurityError> {
    validate_git_ref(base_branch)?;
    validate_git_ref(head_branch)?;
    if head_branch.trim() == base_branch.trim() {
        return Err(GitSecurityError::DirectPushToBaseForbidden(
            base_branch.to_string(),
        ));
    }
    Ok(())
}

/// Validate a repository-relative file or directory path.
///
/// Blocks:
/// - empty paths, > 512 bytes, absolute leading `/`, trailing `/`
/// - backslashes (`\`), null bytes, control chars, percent-encoding (`%`), `?`, `#`
/// - `.` or `..` traversal segments, empty segments (`//`)
/// - `.git`, `.github`, `.gitlab`, `.gitlab-ci.yml`, `.gitmodules`, `.gitattributes`
///   at any path segment (case-insensitive)
pub fn safe_repo_path(path: &str) -> Result<String, GitSecurityError> {
    let reject = |reason: &str| GitSecurityError::UnsafePath {
        path: path.to_string(),
        reason: reason.to_string(),
    };
    if path.is_empty() {
        return Err(reject("path must not be empty"));
    }
    if path.len() > 512 {
        return Err(reject("path exceeds 512 bytes"));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(reject("path must be relative with no leading or trailing '/'"));
    }
    if path.contains('\\') || path.contains('\0') || path.contains('%') {
        return Err(reject("path contains forbidden character ('\\', NUL, or '%')"));
    }
    if let Some(bad) = path.chars().find(|c| {
        c.is_control()
            || !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-' | '+'))
    }) {
        return Err(reject(&format!("path contains unsafe character {bad:?}")));
    }

    for seg in path.split('/') {
        if seg.is_empty() {
            return Err(reject("path contains an empty segment"));
        }
        if seg == "." || seg == ".." {
            return Err(reject("path traversal segment ('.' or '..') is forbidden"));
        }
        if seg.starts_with('.') {
            return Err(reject(&format!(
                "dot-prefixed path segment '{seg}' is forbidden"
            )));
        }
    }
    Ok(path.to_string())
}

/// Allowlist regular Git tree modes (`100644`, `100755`, `040000`); reject
/// symlinks (`120000`), gitlink submodules (`160000`), and any non-regular mode.
pub fn reject_symlink_mode(path: &str, mode: &str) -> Result<(), GitSecurityError> {
    if !ALLOWED_GIT_TREE_MODES.contains(&mode) {
        return Err(GitSecurityError::ForbiddenTreeMode {
            path: path.to_string(),
            mode: mode.to_string(),
        });
    }
    Ok(())
}

/// Validate a GitHub App slug returned by manifest conversion (`^[A-Za-z0-9-]+$`).
pub fn is_valid_github_app_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 100
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Generate a 32-byte (64-hex-char) CSPRNG state token for GitHub App Manifest CSRF protection.
pub fn generate_manifest_state_token() -> Result<String, GitSecurityError> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| GitSecurityError::InvalidWebhookSignature("OS CSPRNG unavailable"))?;
    Ok(hex::encode(bytes))
}

/// Compute lowercase hex SHA-256 digest of `input`.
pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

struct SecretPattern {
    rule: &'static str,
    regex: Regex,
}

static OUTBOUND_SECRET_PATTERNS: Lazy<Vec<SecretPattern>> = Lazy::new(|| {
    let raw: &[(&'static str, &'static str)] = &[
        // GitHub tokens (classic, OAuth, user-to-server, installation, refresh, fine-grained)
        ("github_token", r"(?:^|[^A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{16,}"),
        (
            "github_fine_grained_pat",
            r"(?:^|[^A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}",
        ),
        // AWS access key IDs & secret access key literals
        (
            "aws_access_key_id",
            r"(?:^|[^A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?:$|[^A-Za-z0-9])",
        ),
        (
            "aws_secret_access_key",
            r#"(?i)aws_secret_access_key\s*[:=]\s*["']?[A-Za-z0-9/+=]{32,}["']?"#,
        ),
        // PEM private key blocks (RSA, EC, PKCS8, OpenSSH, PGP — case-insensitive)
        (
            "private_key_pem",
            r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
        ),
        // Base64-encoded PEM headers (`-----BEGIN` -> `LS0tLS1CRUdJTi`)
        ("base64_pem", r"LS0tLS1CRUdJTi"),
        // Cloud / SaaS / AI provider API keys & Slack webhooks
        (
            "slack_token",
            r"(?:^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9\-]{10,}",
        ),
        (
            "slack_webhook",
            r"https://hooks\.slack\.com/services/T[A-Za-z0-9]{6,}/B[A-Za-z0-9]{6,}/[A-Za-z0-9]{16,}",
        ),
        (
            "stripe_live_key",
            r"(?:^|[^A-Za-z0-9])sk_live_[A-Za-z0-9]{16,}",
        ),
        (
            "openai_api_key",
            r"(?:^|[^A-Za-z0-9])sk-(?:proj-|live-)?[A-Za-z0-9_\-]{24,}",
        ),
        (
            "anthropic_api_key",
            r"(?:^|[^A-Za-z0-9])sk-ant-[A-Za-z0-9_\-]{20,}",
        ),
        (
            "gcp_api_key",
            r"(?:^|[^A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}",
        ),
        // nano SIEM ingest / API tokens
        (
            "nano_ingest_token",
            r"(?:^|[^A-Za-z0-9])nano_(?:ingest|api|pat|sk)_[A-Za-z0-9_\-]{12,}",
        ),
        // Signed JWTs (three base64url segments starting with JSON header `eyJ`)
        (
            "jwt_token",
            r"(?:^|[^A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        ),
        // Embedded Authorization headers / bearer tokens
        (
            "bearer_token",
            r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*",
        ),
        (
            "basic_auth_header",
            r"(?i)Authorization\s*:\s*Basic\s+[A-Za-z0-9+/]{16,}=*",
        ),
    ];

    raw.iter()
        .map(|(rule, pat)| SecretPattern {
            rule,
            regex: Regex::new(pat).expect("valid static outbound secret scanner regex"),
        })
        .collect()
});

/// Matches both quoted and unquoted YAML/env literal secret assignments
/// (`key: value` or `key = "value"`), excluding template placeholders
/// (`${{ ... }}`, `${...}`, `{{...}}`) in the match filter below.
static INLINE_SECRET_ASSIGNMENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:^|[^A-Za-z0-9_])(?:webhook_secret|client_secret|private_key_pem|api_secret|api_key|access_token|secret_key|password)\s*[:=]\s*["']?([^\s"'#]{12,})["']?"#,
    )
    .expect("valid inline secret assignment regex")
});

/// Matches URLs carrying embedded credentials (`https://user:pass@host`),
/// ignoring template placeholders (`${...}`, `{{...}}`).
static CREDENTIALED_URL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"https?://([^/\s:@"'`]{1,64}):([^/\s@"'`]{8,})@[A-Za-z0-9.\-]+"#)
        .expect("valid credentialed URL regex")
});

fn is_template_placeholder(val: &str) -> bool {
    let v = val.trim();
    v.starts_with("${{")
        || v.starts_with("${")
        || v.starts_with("{{")
        || v.starts_with('$')
        || v.contains("${{")
        || v.contains("{{")
        || (v.starts_with('<') && v.ends_with('>'))
}

/// Deterministic fail-closed outbound secret scanner.
///
/// MUST run over every file payload, commit message, and PR description before
/// any outbound GitHub commit or PR API call.
pub fn scan_outbound_secrets(path: &str, content: &str) -> Result<(), GitSecurityError> {
    for pattern in OUTBOUND_SECRET_PATTERNS.iter() {
        if pattern.regex.is_match(content) {
            return Err(GitSecurityError::SecretDetected {
                path: path.to_string(),
                rule: pattern.rule,
            });
        }
    }
    for cap in INLINE_SECRET_ASSIGNMENT_RE.captures_iter(content) {
        if let Some(val) = cap.get(1) {
            if !is_template_placeholder(val.as_str()) {
                return Err(GitSecurityError::SecretDetected {
                    path: path.to_string(),
                    rule: "inline_secret_literal",
                });
            }
        }
    }
    for cap in CREDENTIALED_URL_RE.captures_iter(content) {
        let user = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let pass = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if !is_template_placeholder(user) && !is_template_placeholder(pass) {
            return Err(GitSecurityError::SecretDetected {
                path: path.to_string(),
                rule: "credentialed_url",
            });
        }
    }
    Ok(())
}

/// Constant-time verification of GitHub's `X-Hub-Signature-256` header
/// (`sha256=<64-hex-chars>`) against raw request bytes.
pub fn verify_github_webhook_signature(
    secret: &str,
    payload: &[u8],
    signature_header: &str,
) -> Result<(), GitSecurityError> {
    if secret.is_empty() {
        return Err(GitSecurityError::InvalidWebhookSignature(
            "webhook secret is not configured",
        ));
    }
    let hex_sig = signature_header
        .trim()
        .strip_prefix("sha256=")
        .ok_or(GitSecurityError::InvalidWebhookSignature(
            "missing sha256= prefix",
        ))?;
    if hex_sig.len() != 64 {
        return Err(GitSecurityError::InvalidWebhookSignature(
            "invalid sha256 signature length",
        ));
    }
    let expected = hex::decode(hex_sig)
        .map_err(|_| GitSecurityError::InvalidWebhookSignature("non-hex signature"))?;

    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes())
        .map_err(|_| GitSecurityError::InvalidWebhookSignature("invalid hmac key"))?;
    mac.update(payload);
    // `Mac::verify_slice` performs constant-time comparison via `subtle`.
    mac.verify_slice(&expected)
        .map_err(|_| GitSecurityError::InvalidWebhookSignature("signature mismatch"))
}

/// True iff `event` is on the strict inbound webhook event allowlist.
pub fn is_allowed_webhook_event(event: &str) -> bool {
    let trimmed = event.trim();
    ALLOWED_WEBHOOK_EVENTS.contains(&trimmed)
}
