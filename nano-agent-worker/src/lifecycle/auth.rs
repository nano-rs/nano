// SPDX-License-Identifier: AGPL-3.0-or-later

//! Auth metadata inspection (`expires_at` from JWT/OAuth JSON), periodic refresh sync,
//! `auth status`, and atomic `0600` `auth push` (with optional k8s secret sync).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::adapters::codex::sync_newer_codex_auth;
use crate::adapters::{AdapterConfig, AgentEngine};
use crate::lifecycle::AuthStatus;
use crate::sandbox::{write_secret_file_atomic, AuthMode};

/// Threshold before expiry at which an engine is marked `expiring_soon`.
pub const EXPIRING_SOON_WINDOW_HOURS: i64 = 24;

/// Parsed credential metadata for one engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineAuthMetadata {
    pub engine: AgentEngine,
    pub auth_mode: AuthMode,
    pub status: AuthStatus,
    pub expires_at: Option<DateTime<Utc>>,
    pub credential_path: Option<PathBuf>,
    pub detail: String,
}

/// Inspect auth files / API-key configuration for a single engine across mounted RO
/// secret dir, writable state dir, and scoped env vars.
pub fn inspect_engine_auth(engine: AgentEngine, config: &AdapterConfig) -> EngineAuthMetadata {
    let (auth_mode, api_key) = config.resolve_auth_mode_and_key(engine, None);
    if auth_mode == AuthMode::ApiKey {
        if api_key.is_some() {
            let key_path = [
                config.writable_auth_state_dir(engine).join("api_key"),
                config.auth_dir_for(engine).join("api_key"),
                config.api_keys_mount_dir.join(engine.id()),
                config.api_keys_mount_dir.join(engine.vendor_api_key_filename()),
                config
                    .api_keys_mount_dir
                    .join(format!("{}_api_key", engine.id())),
                config.api_keys_mount_dir.join(engine.id()).join("api_key"),
            ]
            .into_iter()
            .find(|p| p.is_file());
            return EngineAuthMetadata {
                engine,
                auth_mode: AuthMode::ApiKey,
                status: AuthStatus::Healthy,
                expires_at: None,
                credential_path: key_path,
                detail: format!("api_key mode configured for {} (no expiry)", engine.id()),
            };
        }
        return EngineAuthMetadata {
            engine,
            auth_mode: AuthMode::ApiKey,
            status: AuthStatus::Unconfigured,
            expires_at: None,
            credential_path: None,
            detail: format!(
                "api_key mode selected for {} but no api_key file or {} set",
                engine.id(),
                engine.scoped_api_key_env()
            ),
        };
    }

    let candidates = candidate_auth_files(engine, config);
    let mut best_existing: Option<(PathBuf, Option<DateTime<Utc>>)> = None;

    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let expires = parse_expires_at_from_json(&raw);
        match &best_existing {
            None => best_existing = Some((path, expires)),
            Some((_, prev_exp)) => {
                // Prefer whichever credential file has the later expiry (newest rotation wins!)
                if expires > *prev_exp {
                    best_existing = Some((path, expires));
                }
            }
        }
    }

    let Some((cred_path, expires_at)) = best_existing else {
        return EngineAuthMetadata {
            engine,
            auth_mode: AuthMode::OAuth,
            status: AuthStatus::Unconfigured,
            expires_at: None,
            credential_path: None,
            detail: format!("no credential files found for {}", engine.id()),
        };
    };

    let now = Utc::now();
    let status = classify_expiry(expires_at, now);
    let detail = match expires_at {
        Some(exp) if exp <= now => format!("expired at {}", exp.to_rfc3339()),
        Some(exp) => {
            let rem = exp - now;
            format!(
                "valid until {} ({}h remaining)",
                exp.to_rfc3339(),
                rem.num_hours()
            )
        }
        None => "credential file present (no explicit expiry claim)".to_string(),
    };

    EngineAuthMetadata {
        engine,
        auth_mode: AuthMode::OAuth,
        status,
        expires_at,
        credential_path: Some(cred_path),
        detail,
    }
}

/// Classify a parsed expiry timestamp into [`AuthStatus`].
pub fn classify_expiry(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> AuthStatus {
    match expires_at {
        Some(exp) if exp <= now => AuthStatus::Expired,
        Some(exp) if exp - now <= Duration::hours(EXPIRING_SOON_WINDOW_HOURS) => {
            AuthStatus::ExpiringSoon
        }
        _ => AuthStatus::Healthy,
    }
}

/// Inspect all three engines (`claude`, `codex`, `agy`).
pub fn auth_status_all(config: &AdapterConfig) -> Vec<EngineAuthMetadata> {
    AgentEngine::ALL
        .iter()
        .map(|eng| inspect_engine_auth(*eng, config))
        .collect()
}

/// Periodic auth refresh sync: mirror newer mounted credentials into the writable state dir
/// using atomic `0600` temp-file + rename so running enclaves pick up pushed tokens with zero restart.
pub fn sync_mounted_auth_to_state(config: &AdapterConfig) -> Result<usize> {
    let mut synced = 0;
    for engine in AgentEngine::ALL {
        let mount_dir = config.auth_dir_for(engine);
        let state_dir = config.writable_auth_state_dir(engine);
        if !mount_dir.is_dir() {
            continue;
        }
        std::fs::create_dir_all(&state_dir)?;
        if engine == AgentEngine::Codex {
            if sync_newer_codex_auth(&mount_dir, &state_dir)? {
                synced += 1;
            }
            continue;
        }

        let effective_src = match engine {
            AgentEngine::Claude if mount_dir.join(".claude").is_dir() => mount_dir.join(".claude"),
            AgentEngine::Agy if mount_dir.join(".gemini").is_dir() => mount_dir.join(".gemini"),
            _ => mount_dir.clone(),
        };

        for entry in std::fs::read_dir(&effective_src)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("..") {
                continue;
            }
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let dst = state_dir.join(&name);
            let src_mtime = src.metadata().and_then(|m| m.modified()).ok();
            let dst_mtime = dst.metadata().and_then(|m| m.modified()).ok();
            if src_mtime.is_some() && dst_mtime >= src_mtime {
                continue;
            }
            let bytes = std::fs::read(&src)?;
            if std::fs::read(&dst).is_ok_and(|existing| existing == bytes) {
                continue;
            }
            write_secret_file_atomic(&dst, &bytes)?;
            synced += 1;
        }
    }
    Ok(synced)
}

/// Atomically push credential files for `engine` from `source_dir` into `target_dir`
/// with `0600` temp+rename, optionally syncing into a Kubernetes Secret (`<ns>/<name>`).
pub async fn auth_push(
    engine: AgentEngine,
    source_dir: Option<&Path>,
    target_dir: &Path,
    k8s_secret: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let src = match source_dir {
        Some(p) => p.to_path_buf(),
        None => default_local_auth_source(engine)?,
    };
    if !src.is_dir() {
        anyhow::bail!(
            "source auth directory for {} does not exist: {}",
            engine.id(),
            src.display()
        );
    }

    std::fs::create_dir_all(target_dir)
        .with_context(|| format!("create target auth dir {}", target_dir.display()))?;

    let mut pushed = Vec::new();
    for entry in std::fs::read_dir(&src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("..") {
            continue;
        }
        let path = entry.path();
        if !path.is_file() || !is_auth_filename(engine, &name_str) {
            continue;
        }
        let bytes = std::fs::read(&path)
            .with_context(|| format!("read auth file {}", path.display()))?;
        let dst = target_dir.join(&name);
        write_secret_file_atomic(&dst, &bytes)
            .with_context(|| format!("atomic push {}", dst.display()))?;
        pushed.push(dst);
    }

    if pushed.is_empty() {
        anyhow::bail!(
            "no credential files for {} found in {}",
            engine.id(),
            src.display()
        );
    }

    if let Some(spec) = k8s_secret {
        push_to_k8s_secret(spec, &pushed).await?;
    }

    Ok(pushed)
}

async fn push_to_k8s_secret(spec: &str, files: &[PathBuf]) -> Result<()> {
    let (namespace, name) = spec
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("--k8s-secret must be formatted as <namespace>/<name>"))?;
    if namespace.trim().is_empty() || name.trim().is_empty() {
        anyhow::bail!("--k8s-secret namespace and name must be non-empty");
    }

    let mut create = tokio::process::Command::new("kubectl");
    create
        .args(["create", "secret", "generic", name.trim(), "-n", namespace.trim()])
        .args(["--dry-run=client", "-o", "yaml"]);
    for file in files {
        create.arg(format!("--from-file={}", file.display()));
    }
    let rendered = create
        .output()
        .await
        .context("invoke kubectl create secret")?;
    if !rendered.status.success() {
        anyhow::bail!(
            "kubectl create secret failed: {}",
            String::from_utf8_lossy(&rendered.stderr).trim()
        );
    }

    let mut apply = tokio::process::Command::new("kubectl");
    apply
        .args(["apply", "-n", namespace.trim(), "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = apply.spawn().context("invoke kubectl apply")?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(&rendered.stdout).await?;
        stdin.shutdown().await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        anyhow::bail!(
            "kubectl apply secret failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn default_local_auth_source(engine: AgentEngine) -> Result<PathBuf> {
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .context("HOME is not set; pass --source-dir explicitly")?;
    let path = match engine {
        AgentEngine::Claude => home.join(".claude"),
        AgentEngine::Codex => std::env::var("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".codex")),
        AgentEngine::Agy => home.join(".gemini"),
    };
    Ok(path)
}

fn is_auth_filename(engine: AgentEngine, filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower == "api_key" {
        return true;
    }
    match engine {
        AgentEngine::Claude => matches!(
            lower.as_str(),
            ".credentials.json" | "credentials.json" | "oauth.json" | "auth.json"
        ),
        AgentEngine::Codex => matches!(lower.as_str(), "auth.json" | "credentials.json"),
        AgentEngine::Agy => matches!(
            lower.as_str(),
            "oauth_creds.json" | "credentials.json" | "auth.json" | "token.json"
        ),
    }
}

fn candidate_auth_files(engine: AgentEngine, config: &AdapterConfig) -> Vec<PathBuf> {
    let dirs = [
        config.writable_auth_state_dir(engine),
        config.auth_dir_for(engine),
    ];
    let names: &[&str] = match engine {
        AgentEngine::Claude => &[
            ".credentials.json",
            "credentials.json",
            "oauth.json",
            "auth.json",
            ".claude/.credentials.json",
            ".claude/credentials.json",
        ],
        AgentEngine::Codex => &["auth.json", "credentials.json"],
        AgentEngine::Agy => &[
            "oauth_creds.json",
            "credentials.json",
            "auth.json",
            "token.json",
            ".gemini/oauth_creds.json",
            ".gemini/credentials.json",
        ],
    };

    let mut out = Vec::new();
    for dir in dirs {
        for name in names {
            out.push(dir.join(name));
        }
    }
    out
}

/// Extract an expiration timestamp from Claude / Codex / Agy OAuth JSON or embedded JWT `exp`.
pub fn parse_expires_at_from_json(raw: &str) -> Option<DateTime<Utc>> {
    let val: Value = serde_json::from_str(raw).ok()?;

    // Direct / nested numeric or RFC3339 expiry fields
    let pointers = [
        "/claudeAiOauth/expiresAt",
        "/claudeAiOauth/expires_at",
        "/expiresAt",
        "/expires_at",
        "/expiry",
        "/expiry_date",
        "/tokens/expires_at",
        "/oauth/expires_at",
    ];
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr) {
            if let Some(ts) = parse_timestamp_value(v) {
                return Some(ts);
            }
        }
    }

    // Embedded JWTs (`access_token`, `id_token`, `tokens.access_token`, `tokens.id_token`)
    let jwt_pointers = [
        "/tokens/access_token",
        "/tokens/id_token",
        "/access_token",
        "/id_token",
        "/claudeAiOauth/accessToken",
        "/token",
    ];
    for ptr in jwt_pointers {
        if let Some(jwt) = val.pointer(ptr).and_then(Value::as_str) {
            if let Some(ts) = parse_jwt_exp(jwt) {
                return Some(ts);
            }
        }
    }

    None
}

fn parse_timestamp_value(v: &Value) -> Option<DateTime<Utc>> {
    if let Some(num) = v.as_i64() {
        return epoch_to_utc(num);
    }
    if let Some(num) = v.as_f64() {
        if num.is_finite() {
            return epoch_to_utc(num as i64);
        }
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
            return Some(dt.with_timezone(&Utc));
        }
        if let Ok(num) = trimmed.parse::<i64>() {
            return epoch_to_utc(num);
        }
    }
    None
}

fn epoch_to_utc(raw: i64) -> Option<DateTime<Utc>> {
    if raw <= 0 {
        return None;
    }
    // Milliseconds vs seconds heuristic (> year 2286 in seconds => milliseconds)
    if raw > 10_000_000_000 {
        Utc.timestamp_millis_opt(raw).single()
    } else {
        Utc.timestamp_opt(raw, 0).single()
    }
}

/// Decode the `exp` claim of an unverified JWT payload segment (metadata inspection only).
pub fn parse_jwt_exp(jwt: &str) -> Option<DateTime<Utc>> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .ok()?;
    let claims: Value = serde_json::from_slice(&decoded).ok()?;
    claims.get("exp").and_then(parse_timestamp_value)
}
